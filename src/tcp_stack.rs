use crate::packet::{parse_packet, TcpTuple, IPPROTO_TCP};
use crate::sni::{sniff_hostname, SniffResult};
use crate::socks5::{connect_tcp, TargetAddr};
use crate::windivert::{calc_checksums, WinDivertAddress, WinDivertHandle};
use parking_lot::RwLock;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{Socket as SmolTcpSocket, SocketBuffer, State as SmolTcpState};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint, Ipv4Address, Ipv6Address};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

const TCP_BUF_SIZE: usize = 128 * 1024;
const SNIFF_TIMEOUT: Duration = Duration::from_millis(150);
const SNIFF_MAX_BYTES: usize = 4096;

pub struct InterceptedTcpPacket {
    pub tuple: TcpTuple,
    pub if_idx: u32,
    pub sub_if_idx: u32,
    pub is_syn_only: bool,
    pub raw_bytes: Vec<u8>,
}

struct VirtualDevice {
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

impl VirtualDevice {
    fn new() -> Self {
        Self {
            rx_queue: VecDeque::new(),
            tx_queue: VecDeque::new(),
        }
    }
}

struct VecRxToken(Vec<u8>);

impl RxToken for VecRxToken {
    fn consume<R, F>(mut self, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        f(&mut self.0)
    }
}

struct VecTxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl<'a> TxToken for VecTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let result = f(&mut buf);
        self.0.push_back(buf);
        result
    }
}

impl Device for VirtualDevice {
    type RxToken<'a> = VecRxToken where Self: 'a;
    type TxToken<'a> = VecTxToken<'a> where Self: 'a;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((VecRxToken(pkt), VecTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(VecTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = 1500;
        // Outbound packets captured by WinDivert often have NIC-offloaded (zero/partial) checksums.
        // We compute real checksums on TX via WinDivertHelperCalcChecksums before injecting.
        caps.checksum = ChecksumCapabilities::ignored();
        caps
    }
}

enum SessionPhase {
    Sniffing {
        buf: Vec<u8>,
        started_at: Instant,
    },
    Connecting {
        target: TargetAddr,
        pending_outbound: Vec<u8>,
    },
    Bridging {
        target: TargetAddr,
        to_upstream: Option<mpsc::Sender<Vec<u8>>>,
        from_upstream: mpsc::Receiver<Vec<u8>>,
        from_upstream_buf: VecDeque<u8>,
        upstream_eof: bool,
    },
    Closing,
}

struct TcpSession {
    handle: SocketHandle,
    if_idx: u32,
    sub_if_idx: u32,
    phase: SessionPhase,
}

enum UpstreamControlMsg {
    Connected {
        tuple: TcpTuple,
        to_upstream: mpsc::Sender<Vec<u8>>,
        from_upstream: mpsc::Receiver<Vec<u8>>,
    },
    ConnectFailed {
        tuple: TcpTuple,
        target: TargetAddr,
        err: String,
    },
}

fn std_ip_to_smol(ip: IpAddr) -> IpAddress {
    match ip {
        IpAddr::V4(v4) => IpAddress::Ipv4(Ipv4Address::from_bytes(&v4.octets())),
        IpAddr::V6(v6) => IpAddress::Ipv6(Ipv6Address::from_bytes(&v6.octets())),
    }
}

pub async fn run_tcp_engine(
    mut pkt_rx: mpsc::UnboundedReceiver<InterceptedTcpPacket>,
    active_tuples: Arc<RwLock<HashSet<TcpTuple>>>,
    injector: Arc<WinDivertHandle>,
    proxy_addr: Arc<RwLock<Option<SocketAddr>>>,
) {
    let start_time = Instant::now();
    let smol_now = |start: Instant| -> SmolInstant {
        SmolInstant::from_millis(start.elapsed().as_millis() as i64)
    };

    let mut device = VirtualDevice::new();
    let mut cfg = Config::new(HardwareAddress::Ip);
    cfg.random_seed = 0x534B_5944_4956_4501;
    let mut iface = Interface::new(cfg, &mut device, smol_now(start_time));
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::v4(10, 255, 255, 1), 32));
        let _ = addrs.push(IpCidr::new(
            IpAddress::v6(0xfe80, 0, 0, 0, 0, 0, 0, 1),
            64,
        ));
    });
    // smoltcp any_ip requires the default route's router_addr to match one of iface's own ip_addrs
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(10, 255, 255, 1));
    let _ = iface
        .routes_mut()
        .add_default_ipv6_route(Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 1));

    let mut sockets = SocketSet::new(vec![]);
    let mut sessions: HashMap<TcpTuple, TcpSession> = HashMap::new();
    let mut last_if_v4: (u32, u32) = (0, 0);
    let mut last_if_v6: (u32, u32) = (0, 0);

    let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<UpstreamControlMsg>();
    let (wake_tx, mut wake_rx) = mpsc::channel::<()>(1);

    let timer = tokio::time::sleep(Duration::from_millis(50));
    tokio::pin!(timer);

    loop {
        // 1. Drain ready events non-blockingly or wait for next wakeup
        let has_sniffing = sessions
            .values()
            .any(|s| matches!(s.phase, SessionPhase::Sniffing { .. }));
        let now = smol_now(start_time);
        let delay = match iface.poll_delay(now, &sockets) {
            Some(d) => Duration::from_micros(d.total_micros()).min(Duration::from_millis(100)),
            None => Duration::from_secs(1),
        };
        let next_wait = if has_sniffing {
            delay.min(Duration::from_millis(20))
        } else {
            delay
        };
        timer
            .as_mut()
            .reset(tokio::time::Instant::now() + next_wait);

        tokio::select! {
            maybe_pkt = pkt_rx.recv() => {
                let Some(first) = maybe_pkt else {
                    break;
                };
                handle_incoming_packet(
                    first,
                    &mut iface,
                    &mut device,
                    &mut sockets,
                    &mut sessions,
                    &active_tuples,
                    &mut last_if_v4,
                    &mut last_if_v6,
                    smol_now(start_time),
                );
                // Drain a small burst for low latency
                for _ in 0..64 {
                    match pkt_rx.try_recv() {
                        Ok(pkt) => handle_incoming_packet(
                            pkt,
                            &mut iface,
                            &mut device,
                            &mut sockets,
                            &mut sessions,
                            &active_tuples,
                            &mut last_if_v4,
                            &mut last_if_v6,
                            smol_now(start_time),
                        ),
                        Err(_) => break,
                    }
                }
            }
            maybe_ctrl = ctrl_rx.recv() => {
                if let Some(msg) = maybe_ctrl {
                    handle_ctrl_msg(msg, &mut sockets, &mut sessions);
                }
                while let Ok(msg) = ctrl_rx.try_recv() {
                    handle_ctrl_msg(msg, &mut sockets, &mut sessions);
                }
            }
            Some(()) = wake_rx.recv() => {}
            () = &mut timer => {}
        }

        // 2. Poll smoltcp & advance all sessions
        let now = smol_now(start_time);
        iface.poll(now, &mut device, &mut sockets);

        advance_sessions(
            &mut sockets,
            &mut sessions,
            &active_tuples,
            &proxy_addr,
            &ctrl_tx,
            &wake_tx,
        );

        // Poll again after writing upstream data / closing sockets so TX packets emit immediately
        let now = smol_now(start_time);
        iface.poll(now, &mut device, &mut sockets);

        // 3. Inject all emitted smoltcp packets back into Windows as INBOUND packets
        drain_tx_to_windivert(
            &mut device,
            &sessions,
            &injector,
            last_if_v4,
            last_if_v6,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_incoming_packet(
    pkt: InterceptedTcpPacket,
    iface: &mut Interface,
    device: &mut VirtualDevice,
    sockets: &mut SocketSet<'_>,
    sessions: &mut HashMap<TcpTuple, TcpSession>,
    active_tuples: &Arc<RwLock<HashSet<TcpTuple>>>,
    last_if_v4: &mut (u32, u32),
    last_if_v6: &mut (u32, u32),
    now: SmolInstant,
) {
    let is_ipv6 = pkt.tuple.local_ip.is_ipv6();
    if is_ipv6 {
        *last_if_v6 = (pkt.if_idx, pkt.sub_if_idx);
    } else {
        *last_if_v4 = (pkt.if_idx, pkt.sub_if_idx);
    }

    if pkt.is_syn_only && !sessions.contains_key(&pkt.tuple) {
        let mut sock = SmolTcpSocket::new(
            SocketBuffer::new(vec![0u8; TCP_BUF_SIZE]),
            SocketBuffer::new(vec![0u8; TCP_BUF_SIZE]),
        );
        sock.set_nagle_enabled(false);
        sock.set_ack_delay(None);
        let listen_ep = IpListenEndpoint {
            addr: Some(std_ip_to_smol(pkt.tuple.remote_ip)),
            port: pkt.tuple.remote_port,
        };
        if let Err(e) = sock.listen(listen_ep) {
            warn!("smoltcp listen({:?}) failed: {:?}", listen_ep, e);
            active_tuples.write().remove(&pkt.tuple);
            return;
        }
        let handle = sockets.add(sock);
        sessions.insert(
            pkt.tuple,
            TcpSession {
                handle,
                if_idx: pkt.if_idx,
                sub_if_idx: pkt.sub_if_idx,
                phase: SessionPhase::Sniffing {
                    buf: Vec::with_capacity(1024),
                    started_at: Instant::now(),
                },
            },
        );
        active_tuples.write().insert(pkt.tuple);

        // Poll immediately on each new SYN so this listening socket binds to this exact remote
        // endpoint before any concurrent SYN to the same destination IP:port is processed.
        device.rx_queue.push_back(pkt.raw_bytes);
        iface.poll(now, device, sockets);
        return;
    }

    if sessions.contains_key(&pkt.tuple) {
        device.rx_queue.push_back(pkt.raw_bytes);
    }
}

fn handle_ctrl_msg(
    msg: UpstreamControlMsg,
    sockets: &mut SocketSet<'_>,
    sessions: &mut HashMap<TcpTuple, TcpSession>,
) {
    match msg {
        UpstreamControlMsg::Connected {
            tuple,
            to_upstream,
            from_upstream,
        } => {
            if let Some(sess) = sessions.get_mut(&tuple) {
                if let SessionPhase::Connecting {
                    target,
                    pending_outbound,
                } = &mut sess.phase
                {
                    let target_cloned = target.clone();
                    if !pending_outbound.is_empty() {
                        let data = std::mem::take(pending_outbound);
                        let _ = to_upstream.try_send(data);
                    }
                    sess.phase = SessionPhase::Bridging {
                        target: target_cloned,
                        to_upstream: Some(to_upstream),
                        from_upstream,
                        from_upstream_buf: VecDeque::new(),
                        upstream_eof: false,
                    };
                }
            }
        }
        UpstreamControlMsg::ConnectFailed { tuple, target, err } => {
            warn!(
                "TCP [{}:{}] -> {} SOCKS5 connect failed: {}",
                tuple.local_ip, tuple.local_port, target, err
            );
            if let Some(sess) = sessions.get_mut(&tuple) {
                let sock = sockets.get_mut::<SmolTcpSocket>(sess.handle);
                sock.abort();
                sess.phase = SessionPhase::Closing;
            }
        }
    }
}

fn advance_sessions(
    sockets: &mut SocketSet<'_>,
    sessions: &mut HashMap<TcpTuple, TcpSession>,
    active_tuples: &Arc<RwLock<HashSet<TcpTuple>>>,
    proxy_addr: &Arc<RwLock<Option<SocketAddr>>>,
    ctrl_tx: &mpsc::UnboundedSender<UpstreamControlMsg>,
    wake_tx: &mpsc::Sender<()>,
) {
    let mut to_remove = Vec::new();
    let mut tmp_buf = [0u8; 16384];

    for (&tuple, sess) in sessions.iter_mut() {
        let sock = sockets.get_mut::<SmolTcpSocket>(sess.handle);
        let state = sock.state();

        if state == SmolTcpState::Closed {
            to_remove.push(tuple);
            continue;
        }

        enum SniffAction {
            Wait,
            Close,
            Connect(TargetAddr),
        }

        match &mut sess.phase {
            SessionPhase::Sniffing { buf, started_at } => {
                if sock.can_recv() {
                    if let Ok(n) = sock.recv_slice(&mut tmp_buf) {
                        if n > 0 {
                            buf.extend_from_slice(&tmp_buf[..n]);
                        }
                    }
                }

                let action = if !buf.is_empty() {
                    match sniff_hostname(buf) {
                        SniffResult::Domain(host) => {
                            SniffAction::Connect(TargetAddr::Domain(host, tuple.remote_port))
                        }
                        SniffResult::NotDetected => SniffAction::Connect(TargetAddr::Socket(
                            SocketAddr::new(tuple.remote_ip, tuple.remote_port),
                        )),
                        SniffResult::NeedMoreData => {
                            if buf.len() >= SNIFF_MAX_BYTES
                                || started_at.elapsed() >= SNIFF_TIMEOUT
                                || state == SmolTcpState::CloseWait
                            {
                                SniffAction::Connect(TargetAddr::Socket(SocketAddr::new(
                                    tuple.remote_ip,
                                    tuple.remote_port,
                                )))
                            } else {
                                SniffAction::Wait
                            }
                        }
                    }
                } else if state == SmolTcpState::CloseWait {
                    SniffAction::Close
                } else if state == SmolTcpState::Established && started_at.elapsed() >= SNIFF_TIMEOUT
                {
                    // Server-speaks-first protocol: connect by IP
                    SniffAction::Connect(TargetAddr::Socket(SocketAddr::new(
                        tuple.remote_ip,
                        tuple.remote_port,
                    )))
                } else {
                    SniffAction::Wait
                };

                match action {
                    SniffAction::Wait => {}
                    SniffAction::Close => {
                        sock.close();
                        sess.phase = SessionPhase::Closing;
                    }
                    SniffAction::Connect(target) => {
                        let Some(proxy) = *proxy_addr.read() else {
                            warn!(
                                "TCP [{}:{}] -> {} aborted: no active system proxy configured",
                                tuple.local_ip, tuple.local_port, target
                            );
                            sock.abort();
                            sess.phase = SessionPhase::Closing;
                            continue;
                        };

                        info!(
                            "TCP [{}:{}] -> {} (orig {}:{}, via {})",
                            tuple.local_ip,
                            tuple.local_port,
                            target,
                            tuple.remote_ip,
                            tuple.remote_port,
                            proxy
                        );

                        let pending_outbound = std::mem::take(buf);
                        let target_for_task = target.clone();
                        sess.phase = SessionPhase::Connecting {
                            target,
                            pending_outbound,
                        };

                        let ctrl_tx_clone = ctrl_tx.clone();
                        let wake_tx_clone = wake_tx.clone();
                        tokio::spawn(async move {
                            spawn_upstream_bridge(
                                tuple,
                                proxy,
                                target_for_task,
                                ctrl_tx_clone,
                                wake_tx_clone,
                            )
                            .await;
                        });
                    }
                }
            }
            SessionPhase::Connecting {
                pending_outbound, ..
            } => {
                // Keep reading a bit while connecting if buffer is small; otherwise rely on TCP backpressure
                if pending_outbound.len() < 32 * 1024 && sock.can_recv() {
                    if let Ok(n) = sock.recv_slice(&mut tmp_buf) {
                        if n > 0 {
                            pending_outbound.extend_from_slice(&tmp_buf[..n]);
                        }
                    }
                }
            }
            SessionPhase::Bridging {
                target,
                to_upstream,
                from_upstream,
                from_upstream_buf,
                upstream_eof,
            } => {
                // App -> Upstream
                let mut drop_upstream = false;
                if let Some(tx) = to_upstream.as_ref() {
                    while sock.can_recv() {
                        match tx.try_reserve() {
                            Ok(permit) => match sock.recv_slice(&mut tmp_buf) {
                                Ok(n) if n > 0 => {
                                    permit.send(tmp_buf[..n].to_vec());
                                }
                                _ => break,
                            },
                            Err(mpsc::error::TrySendError::Full(_)) => break,
                            Err(mpsc::error::TrySendError::Closed(_)) => {
                                drop_upstream = true;
                                break;
                            }
                        }
                    }
                    if matches!(
                        state,
                        SmolTcpState::CloseWait | SmolTcpState::LastAck | SmolTcpState::Closing
                    ) && !sock.can_recv()
                    {
                        // Half-close write side to upstream
                        drop_upstream = true;
                    }
                }
                if drop_upstream {
                    *to_upstream = None;
                }

                // Upstream -> App
                if !*upstream_eof {
                    while from_upstream_buf.len() < TCP_BUF_SIZE {
                        match from_upstream.try_recv() {
                            Ok(chunk) => from_upstream_buf.extend(chunk),
                            Err(mpsc::error::TryRecvError::Empty) => break,
                            Err(mpsc::error::TryRecvError::Disconnected) => {
                                *upstream_eof = true;
                                break;
                            }
                        }
                    }
                }

                while sock.can_send() && !from_upstream_buf.is_empty() {
                    let (front, _) = from_upstream_buf.as_slices();
                    if front.is_empty() {
                        break;
                    }
                    match sock.send_slice(front) {
                        Ok(n) if n > 0 => {
                            from_upstream_buf.drain(..n);
                        }
                        _ => break,
                    }
                }

                if *upstream_eof && from_upstream_buf.is_empty() {
                    debug!(
                        "TCP [{}:{}] -> {} upstream EOF, closing local socket",
                        tuple.local_ip, tuple.local_port, target
                    );
                    sock.close();
                    sess.phase = SessionPhase::Closing;
                }
            }
            SessionPhase::Closing => {
                if sock.can_recv() {
                    let _ = sock.recv_slice(&mut tmp_buf);
                }
            }
        }
    }

    if !to_remove.is_empty() {
        let mut active = active_tuples.write();
        for tuple in to_remove {
            if let Some(sess) = sessions.remove(&tuple) {
                sockets.remove(sess.handle);
            }
            active.remove(&tuple);
        }
    }
}

async fn spawn_upstream_bridge(
    tuple: TcpTuple,
    proxy: SocketAddr,
    target: TargetAddr,
    ctrl_tx: mpsc::UnboundedSender<UpstreamControlMsg>,
    wake_tx: mpsc::Sender<()>,
) {
    let stream = match connect_tcp(proxy, &target).await {
        Ok(s) => s,
        Err(e) => {
            let _ = ctrl_tx.send(UpstreamControlMsg::ConnectFailed {
                tuple,
                target,
                err: e.to_string(),
            });
            return;
        }
    };

    let (mut reader, mut writer) = stream.into_split();
    let (to_upstream_tx, mut to_upstream_rx) = mpsc::channel::<Vec<u8>>(32);
    let (from_upstream_tx, from_upstream_rx) = mpsc::channel::<Vec<u8>>(32);

    if ctrl_tx
        .send(UpstreamControlMsg::Connected {
            tuple,
            to_upstream: to_upstream_tx,
            from_upstream: from_upstream_rx,
        })
        .is_err()
    {
        return;
    }

    // Writer task: smoltcp -> SOCKS5 upstream
    tokio::spawn(async move {
        while let Some(chunk) = to_upstream_rx.recv().await {
            if writer.write_all(&chunk).await.is_err() {
                break;
            }
        }
        let _ = writer.shutdown().await;
    });

    // Reader task: SOCKS5 upstream -> smoltcp
    let mut buf = vec![0u8; 16384];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                if from_upstream_tx.send(buf[..n].to_vec()).await.is_err() {
                    break;
                }
                let _ = wake_tx.try_send(());
            }
            Err(e) => {
                debug!("TCP upstream read error ({}): {}", target, e);
                break;
            }
        }
    }
    drop(from_upstream_tx);
    let _ = wake_tx.try_send(());
}

fn drain_tx_to_windivert(
    device: &mut VirtualDevice,
    sessions: &HashMap<TcpTuple, TcpSession>,
    injector: &Arc<WinDivertHandle>,
    last_if_v4: (u32, u32),
    last_if_v6: (u32, u32),
) {
    while let Some(mut pkt) = device.tx_queue.pop_front() {
        let Some(parsed) = parse_packet(&pkt) else {
            continue;
        };
        if parsed.protocol != IPPROTO_TCP {
            continue;
        }
        // Emitted packets travel remote -> local, so reverse to match TcpTuple
        let tuple = TcpTuple {
            local_ip: parsed.dst_ip,
            local_port: parsed.dst_port,
            remote_ip: parsed.src_ip,
            remote_port: parsed.src_port,
        };
        let (if_idx, sub_if_idx) = sessions
            .get(&tuple)
            .map(|s| (s.if_idx, s.sub_if_idx))
            .unwrap_or(if parsed.is_ipv6 {
                last_if_v6
            } else {
                last_if_v4
            });

        let mut addr = WinDivertAddress::new_inbound_network(if_idx, sub_if_idx, parsed.is_ipv6);
        calc_checksums(&mut pkt, Some(&mut addr));
        if let Err(e) = injector.send(&pkt, &addr) {
            debug!(
                "TCP inbound inject ({}:{} <- {}:{}) failed: {}",
                tuple.local_ip, tuple.local_port, tuple.remote_ip, tuple.remote_port, e
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn build_raw_ipv4_tcp(
        src: Ipv4Addr,
        src_port: u16,
        dst: Ipv4Addr,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let total_len = (20 + 20 + payload.len()) as u16;
        let mut buf = Vec::with_capacity(total_len as usize);
        buf.push(0x45);
        buf.push(0x00);
        buf.extend_from_slice(&total_len.to_be_bytes());
        buf.extend_from_slice(&1u16.to_be_bytes());
        buf.extend_from_slice(&0x4000u16.to_be_bytes());
        buf.push(64);
        buf.push(IPPROTO_TCP);
        buf.extend_from_slice(&0u16.to_be_bytes()); // intentionally zero (simulates NIC offload)
        buf.extend_from_slice(&src.octets());
        buf.extend_from_slice(&dst.octets());

        buf.extend_from_slice(&src_port.to_be_bytes());
        buf.extend_from_slice(&dst_port.to_be_bytes());
        buf.extend_from_slice(&seq.to_be_bytes());
        buf.extend_from_slice(&ack.to_be_bytes());
        buf.push(0x50); // data offset = 5 (20 bytes)
        buf.push(flags);
        buf.extend_from_slice(&65535u16.to_be_bytes());
        buf.extend_from_slice(&0u16.to_be_bytes()); // intentionally zero (simulates NIC offload)
        buf.extend_from_slice(&0u16.to_be_bytes());
        buf.extend_from_slice(payload);
        buf
    }

    #[test]
    fn smoltcp_any_ip_accepts_offloaded_syn_and_emits_syn_ack() {
        let mut device = VirtualDevice::new();
        let mut cfg = Config::new(HardwareAddress::Ip);
        cfg.random_seed = 42;
        let mut iface = Interface::new(cfg, &mut device, SmolInstant::from_millis(0));
        iface.set_any_ip(true);
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::v4(10, 255, 255, 1), 32));
        });
        iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(10, 255, 255, 1))
            .unwrap();

        let mut sockets = SocketSet::new(vec![]);
        let client_ip = Ipv4Addr::new(192, 168, 1, 10);
        let poisoned_ip = Ipv4Addr::new(162, 125, 80, 6);

        let mut sock = SmolTcpSocket::new(
            SocketBuffer::new(vec![0u8; 8192]),
            SocketBuffer::new(vec![0u8; 8192]),
        );
        sock.listen(IpListenEndpoint {
            addr: Some(IpAddress::Ipv4(Ipv4Address::from_bytes(
                &poisoned_ip.octets(),
            ))),
            port: 443,
        })
        .unwrap();
        let h = sockets.add(sock);

        // 1. Feed SYN with zeroed checksums (simulating Windows NIC checksum offload)
        let syn = build_raw_ipv4_tcp(client_ip, 55000, poisoned_ip, 443, 1000, 0, 0x02, &[]);
        device.rx_queue.push_back(syn);
        iface.poll(SmolInstant::from_millis(1), &mut device, &mut sockets);

        // 2. Verify SYN-ACK emitted from poisoned_ip:443 -> client_ip:55000
        let syn_ack_raw = device
            .tx_queue
            .pop_front()
            .expect("smoltcp must emit SYN-ACK");
        let parsed = parse_packet(&syn_ack_raw).unwrap();
        assert_eq!(parsed.src_ip, IpAddr::V4(poisoned_ip));
        assert_eq!(parsed.src_port, 443);
        assert_eq!(parsed.dst_ip, IpAddr::V4(client_ip));
        assert_eq!(parsed.dst_port, 55000);
        assert_eq!(parsed.tcp_flags & 0x12, 0x12, "Expected SYN+ACK");

        let server_seq = u32::from_be_bytes([
            syn_ack_raw[24],
            syn_ack_raw[25],
            syn_ack_raw[26],
            syn_ack_raw[27],
        ]);

        // 3. Complete handshake with ACK + HTTP payload and verify socket receives data
        let http_req = b"GET /realtime/sd HTTP/1.1\r\nHost: chatgpt.com\r\n\r\n";
        let ack_data = build_raw_ipv4_tcp(
            client_ip,
            55000,
            poisoned_ip,
            443,
            1001,
            server_seq.wrapping_add(1),
            0x18,
            http_req,
        );
        device.rx_queue.push_back(ack_data);
        iface.poll(SmolInstant::from_millis(2), &mut device, &mut sockets);

        let sock = sockets.get_mut::<SmolTcpSocket>(h);
        assert_eq!(sock.state(), SmolTcpState::Established);
        let mut recv = vec![0u8; 256];
        let n = sock.recv_slice(&mut recv).unwrap();
        assert_eq!(
            sniff_hostname(&recv[..n]),
            SniffResult::Domain("chatgpt.com".to_string())
        );
    }
}
