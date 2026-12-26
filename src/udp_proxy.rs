use crate::packet::build_udp_packet;
use crate::socks5::{decode_udp_datagram, encode_udp_datagram, udp_associate};
use crate::windivert::{calc_checksums, WinDivertAddress, WinDivertHandle};
use parking_lot::RwLock;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

const UDP_SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug)]
pub struct InterceptedUdpPacket {
    pub local_ip: IpAddr,
    pub local_port: u16,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
    pub if_idx: u32,
    pub sub_if_idx: u32,
    pub payload: Vec<u8>,
}

struct UdpOutMsg {
    remote: SocketAddr,
    if_idx: u32,
    sub_if_idx: u32,
    payload: Vec<u8>,
}

pub async fn run_udp_engine(
    mut rx: mpsc::UnboundedReceiver<InterceptedUdpPacket>,
    injector: Arc<WinDivertHandle>,
    proxy_addr: Arc<RwLock<Option<SocketAddr>>>,
) {
    // One SOCKS5 UDP ASSOCIATE session per (local_ip, local_port) to preserve
    // Endpoint-Independent Mapping required by WebRTC ICE/STUN/TURN/DTLS.
    let mut sessions: HashMap<(IpAddr, u16), mpsc::Sender<UdpOutMsg>> = HashMap::new();

    while let Some(pkt) = rx.recv().await {
        let key = (pkt.local_ip, pkt.local_port);
        let msg = UdpOutMsg {
            remote: SocketAddr::new(pkt.remote_ip, pkt.remote_port),
            if_idx: pkt.if_idx,
            sub_if_idx: pkt.sub_if_idx,
            payload: pkt.payload,
        };

        if let Some(tx) = sessions.get(&key) {
            if !tx.is_closed() {
                if let Err(mpsc::error::TrySendError::Full(_)) = tx.try_send(msg) {
                    debug!("UDP session queue full for {}:{}", key.0, key.1);
                }
                continue;
            }
            sessions.remove(&key);
        }

        let Some(proxy) = *proxy_addr.read() else {
            warn!(
                "UDP {}:{} -> {} dropped: no active system proxy configured",
                pkt.local_ip, pkt.local_port, msg.remote
            );
            continue;
        };

        let (tx, session_rx) = mpsc::channel::<UdpOutMsg>(256);
        let _ = tx.try_send(msg);
        sessions.insert(key, tx);

        // Opportunistically clean dead sessions
        if sessions.len() > 128 {
            sessions.retain(|_, s| !s.is_closed());
        }

        let injector_clone = injector.clone();
        tokio::spawn(async move {
            run_udp_session(key.0, key.1, proxy, session_rx, injector_clone).await;
        });
    }
}

async fn run_udp_session(
    local_ip: IpAddr,
    local_port: u16,
    proxy: SocketAddr,
    mut rx: mpsc::Receiver<UdpOutMsg>,
    injector: Arc<WinDivertHandle>,
) {
    let assoc = match udp_associate(proxy).await {
        Ok(a) => a,
        Err(e) => {
            warn!(
                "UDP [{}:{}] SOCKS5 UDP ASSOCIATE to {} failed: {}",
                local_ip, local_port, proxy, e
            );
            return;
        }
    };

    info!(
        "UDP [{}:{}] -> SOCKS5 relay {} established",
        local_ip, local_port, assoc.relay_addr
    );

    let is_ipv6 = local_ip.is_ipv6();
    let mut last_if_idx: u32 = 0;
    let mut last_sub_if_idx: u32 = 0;
    let mut logged_peers: HashSet<SocketAddr> = HashSet::new();
    let mut recv_buf = vec![0u8; 65535];
    let mut tx_packets: u64 = 0;
    let mut rx_packets: u64 = 0;

    // Also monitor control TCP EOF so if Clash drops the association we exit promptly
    let mut ctrl_buf = [0u8; 16];
    let mut control_tcp = assoc._control_tcp;
    let udp_sock = assoc.udp_socket;
    use tokio::io::AsyncReadExt;

    let sleep = tokio::time::sleep(UDP_SESSION_IDLE_TIMEOUT);
    tokio::pin!(sleep);

    loop {
        tokio::select! {
            maybe_out = rx.recv() => {
                let Some(out) = maybe_out else {
                    break;
                };
                last_if_idx = out.if_idx;
                last_sub_if_idx = out.sub_if_idx;
                if logged_peers.insert(out.remote) {
                    info!(
                        "UDP [{}:{}] -> {} ({} bytes, via {})",
                        local_ip, local_port, out.remote, out.payload.len(), proxy
                    );
                }
                let encoded = encode_udp_datagram(out.remote, &out.payload);
                match udp_sock.send(&encoded).await {
                    Ok(_) => {
                        tx_packets += 1;
                        sleep.as_mut().reset(tokio::time::Instant::now() + UDP_SESSION_IDLE_TIMEOUT);
                    }
                    Err(e) => {
                        debug!("UDP [{}:{}] send to relay failed: {}", local_ip, local_port, e);
                        break;
                    }
                }
            }
            res = udp_sock.recv(&mut recv_buf) => {
                match res {
                    Ok(n) if n > 0 => {
                        if let Some((remote_src, payload)) = decode_udp_datagram(&recv_buf[..n]) {
                            if remote_src.ip().is_ipv6() != is_ipv6 {
                                debug!(
                                    "UDP [{}:{}] ignoring mismatched IP family reply from {}",
                                    local_ip, local_port, remote_src
                                );
                                continue;
                            }
                            if let Some(mut raw_pkt) = build_udp_packet(
                                remote_src.ip(),
                                remote_src.port(),
                                local_ip,
                                local_port,
                                payload,
                            ) {
                                let mut addr = WinDivertAddress::new_inbound_network(
                                    last_if_idx,
                                    last_sub_if_idx,
                                    is_ipv6,
                                );
                                calc_checksums(&mut raw_pkt, Some(&mut addr));
                                if let Err(e) = injector.send(&raw_pkt, &addr) {
                                    debug!(
                                        "UDP [{}:{}] inbound inject from {} failed: {}",
                                        local_ip, local_port, remote_src, e
                                    );
                                } else {
                                    rx_packets += 1;
                                    if rx_packets == 1 {
                                        info!(
                                            "UDP [{}:{}] <- {} first reply received ({} bytes)",
                                            local_ip, local_port, remote_src, payload.len()
                                        );
                                    }
                                    sleep.as_mut().reset(tokio::time::Instant::now() + UDP_SESSION_IDLE_TIMEOUT);
                                }
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(e) => {
                        debug!("UDP [{}:{}] recv from relay failed: {}", local_ip, local_port, e);
                        break;
                    }
                }
            }
            ctrl = control_tcp.read(&mut ctrl_buf) => {
                match ctrl {
                    Ok(0) | Err(_) => {
                        debug!("UDP [{}:{}] SOCKS5 control TCP closed", local_ip, local_port);
                        break;
                    }
                    Ok(_) => {}
                }
            }
            () = &mut sleep => {
                debug!(
                    "UDP [{}:{}] idle timeout (tx={}, rx={})",
                    local_ip, local_port, tx_packets, rx_packets
                );
                break;
            }
        }
    }

    debug!(
        "UDP [{}:{}] session closed (tx={}, rx={})",
        local_ip, local_port, tx_packets, rx_packets
    );
}
