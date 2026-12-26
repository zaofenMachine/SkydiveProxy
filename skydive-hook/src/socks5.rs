use crate::fakeip::alloc_fake_v4;
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, IN6_ADDR, IN6_ADDR_0, IN_ADDR, IN_ADDR_0, INVALID_SOCKET, IPPROTO_TCP,
    SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_IN6_0, SOCKADDR_STORAGE, SOCKET, SOCKET_ERROR,
    SOCK_STREAM, SOL_SOCKET, SO_RCVTIMEO, SO_SNDTIMEO,
};

pub type FnSocket = unsafe extern "system" fn(i32, i32, i32) -> SOCKET;
pub type FnCloseSocket = unsafe extern "system" fn(SOCKET) -> i32;
pub type FnConnect = unsafe extern "system" fn(SOCKET, *const SOCKADDR, i32) -> i32;
pub type FnSend = unsafe extern "system" fn(SOCKET, *const u8, i32, i32) -> i32;
pub type FnRecv = unsafe extern "system" fn(SOCKET, *mut u8, i32, i32) -> i32;
pub type FnSetSockOpt = unsafe extern "system" fn(SOCKET, i32, i32, *const u8, i32) -> i32;

#[derive(Debug, Clone)]
pub enum Socks5Target {
    Domain(String, u16),
    Socket(SocketAddr),
}

impl std::fmt::Display for Socks5Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Socks5Target::Domain(h, p) => write!(f, "{}:{}", h, p),
            Socks5Target::Socket(s) => write!(f, "{}", s),
        }
    }
}

pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else {
                IpAddr::V6(v6)
            }
        }
        v4 => v4,
    }
}

pub unsafe fn sockaddr_to_std(sa: *const SOCKADDR, len: i32) -> Option<SocketAddr> {
    if sa.is_null() || len < 4 {
        return None;
    }
    let family = (*sa).sa_family;
    if family == AF_INET {
        if (len as usize) < size_of::<SOCKADDR_IN>() {
            return None;
        }
        let sin = &*(sa as *const SOCKADDR_IN);
        let ip = Ipv4Addr::from(sin.sin_addr.S_un.S_addr.to_ne_bytes());
        let port = u16::from_be(sin.sin_port);
        Some(SocketAddr::new(IpAddr::V4(ip), port))
    } else if family == AF_INET6 {
        if (len as usize) < size_of::<SOCKADDR_IN6>() {
            return None;
        }
        let sin6 = &*(sa as *const SOCKADDR_IN6);
        let ip = Ipv6Addr::from(sin6.sin6_addr.u.Byte);
        let port = u16::from_be(sin6.sin6_port);
        Some(SocketAddr::new(IpAddr::V6(ip), port))
    } else {
        None
    }
}

pub fn std_to_sockaddr_storage(addr: SocketAddr, target_family: u16) -> (SOCKADDR_STORAGE, i32) {
    let mut storage: SOCKADDR_STORAGE = unsafe { zeroed() };
    if target_family == AF_INET6 {
        let sin6 = unsafe { &mut *(&mut storage as *mut SOCKADDR_STORAGE as *mut SOCKADDR_IN6) };
        sin6.sin6_family = AF_INET6;
        sin6.sin6_port = addr.port().to_be();
        let v6 = match addr.ip() {
            IpAddr::V6(v6) => v6,
            IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        };
        sin6.sin6_addr = IN6_ADDR {
            u: IN6_ADDR_0 { Byte: v6.octets() },
        };
        sin6.Anonymous = SOCKADDR_IN6_0 { sin6_scope_id: 0 };
        (storage, size_of::<SOCKADDR_IN6>() as i32)
    } else {
        let sin = unsafe { &mut *(&mut storage as *mut SOCKADDR_STORAGE as *mut SOCKADDR_IN) };
        sin.sin_family = AF_INET;
        sin.sin_port = addr.port().to_be();
        let v4 = match addr.ip() {
            IpAddr::V4(v4) => v4,
            IpAddr::V6(v6) => v6.to_ipv4_mapped().unwrap_or(Ipv4Addr::UNSPECIFIED),
        };
        sin.sin_addr = IN_ADDR {
            S_un: IN_ADDR_0 {
                S_addr: u32::from_ne_bytes(v4.octets()),
            },
        };
        (storage, size_of::<SOCKADDR_IN>() as i32)
    }
}

unsafe fn send_all(fn_send: FnSend, s: SOCKET, mut data: &[u8]) -> Result<(), String> {
    while !data.is_empty() {
        let n = fn_send(s, data.as_ptr(), data.len() as i32, 0);
        if n <= 0 {
            return Err("send failed during SOCKS5 handshake".to_string());
        }
        data = &data[n as usize..];
    }
    Ok(())
}

unsafe fn recv_exact(fn_recv: FnRecv, s: SOCKET, mut buf: &mut [u8]) -> Result<(), String> {
    while !buf.is_empty() {
        let n = fn_recv(s, buf.as_mut_ptr(), buf.len() as i32, 0);
        if n <= 0 {
            return Err("recv EOF/error during SOCKS5 handshake".to_string());
        }
        buf = &mut buf[n as usize..];
    }
    Ok(())
}

unsafe fn set_socket_timeouts(fn_setsockopt: FnSetSockOpt, s: SOCKET, ms: u32) {
    let val = ms.to_ne_bytes();
    let _ = fn_setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, val.as_ptr(), 4);
    let _ = fn_setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, val.as_ptr(), 4);
}

unsafe fn read_socks5_reply(fn_recv: FnRecv, s: SOCKET) -> Result<SocketAddr, String> {
    let mut hdr = [0u8; 4];
    recv_exact(fn_recv, s, &mut hdr)?;
    if hdr[0] != 0x05 {
        return Err(format!("invalid SOCKS5 version {:#x}", hdr[0]));
    }
    if hdr[1] != 0x00 {
        return Err(format!("SOCKS5 REP={:#x}", hdr[1]));
    }
    let ip = match hdr[3] {
        0x01 => {
            let mut b = [0u8; 4];
            recv_exact(fn_recv, s, &mut b)?;
            IpAddr::V4(Ipv4Addr::from(b))
        }
        0x04 => {
            let mut b = [0u8; 16];
            recv_exact(fn_recv, s, &mut b)?;
            IpAddr::V6(Ipv6Addr::from(b))
        }
        0x03 => {
            let mut l = [0u8; 1];
            recv_exact(fn_recv, s, &mut l)?;
            let mut dom = vec![0u8; l[0] as usize];
            recv_exact(fn_recv, s, &mut dom)?;
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        }
        other => return Err(format!("unknown SOCKS5 ATYP={:#x}", other)),
    };
    let mut p = [0u8; 2];
    recv_exact(fn_recv, s, &mut p)?;
    Ok(SocketAddr::new(ip, u16::from_be_bytes(p)))
}

/// Runs a blocking SOCKS5 TCP CONNECT on an already-created socket `s`.
/// Caller is responsible for temporarily putting `s` into blocking mode before calling.
pub unsafe fn socks5_tcp_connect_on_socket(
    fn_connect: FnConnect,
    fn_send: FnSend,
    fn_recv: FnRecv,
    fn_setsockopt: FnSetSockOpt,
    s: SOCKET,
    sock_family: u16,
    proxy: SocketAddr,
    target: &Socks5Target,
) -> Result<(), String> {
    set_socket_timeouts(fn_setsockopt, s, 10_000);

    let (proxy_sa, proxy_len) = std_to_sockaddr_storage(proxy, sock_family);
    let rc = fn_connect(s, &proxy_sa as *const SOCKADDR_STORAGE as *const SOCKADDR, proxy_len);
    if rc == SOCKET_ERROR {
        set_socket_timeouts(fn_setsockopt, s, 0);
        return Err(format!("TCP connect to proxy {} failed", proxy));
    }

    let res = (|| {
        // Greeting: VER=5, NMETHODS=1, NO AUTH
        send_all(fn_send, s, &[0x05, 0x01, 0x00])?;
        let mut resp = [0u8; 2];
        recv_exact(fn_recv, s, &mut resp)?;
        if resp != [0x05, 0x00] {
            return Err(format!("SOCKS5 greeting rejected: {:02x?}", resp));
        }

        let mut req = Vec::with_capacity(64);
        req.extend_from_slice(&[0x05, 0x01, 0x00]); // VER=5, CMD=CONNECT, RSV=0
        match target {
            Socks5Target::Domain(host, port) => {
                let hb = host.as_bytes();
                if hb.len() > 255 {
                    return Err("domain too long".to_string());
                }
                req.push(0x03);
                req.push(hb.len() as u8);
                req.extend_from_slice(hb);
                req.extend_from_slice(&port.to_be_bytes());
            }
            Socks5Target::Socket(sa) => match normalize_ip(sa.ip()) {
                IpAddr::V4(v4) => {
                    req.push(0x01);
                    req.extend_from_slice(&v4.octets());
                    req.extend_from_slice(&sa.port().to_be_bytes());
                }
                IpAddr::V6(v6) => {
                    req.push(0x04);
                    req.extend_from_slice(&v6.octets());
                    req.extend_from_slice(&sa.port().to_be_bytes());
                }
            },
        }
        send_all(fn_send, s, &req)?;
        let _bnd = read_socks5_reply(fn_recv, s)?;
        Ok(())
    })();

    set_socket_timeouts(fn_setsockopt, s, 0);
    res
}

/// Opens a dedicated blocking TCP control socket to `proxy` and executes SOCKS5 `UDP ASSOCIATE`.
/// Returns `(control_tcp_socket, udp_relay_addr)`.
pub unsafe fn socks5_udp_associate(
    fn_socket: FnSocket,
    fn_closesocket: FnCloseSocket,
    fn_connect: FnConnect,
    fn_send: FnSend,
    fn_recv: FnRecv,
    fn_setsockopt: FnSetSockOpt,
    proxy: SocketAddr,
) -> Result<(SOCKET, SocketAddr), String> {
    let family = if proxy.is_ipv6() { AF_INET6 } else { AF_INET };
    let ctrl = fn_socket(family as i32, SOCK_STREAM as i32, IPPROTO_TCP);
    if ctrl == INVALID_SOCKET {
        return Err("failed to create SOCKS5 UDP control socket".to_string());
    }
    set_socket_timeouts(fn_setsockopt, ctrl, 8_000);

    let (proxy_sa, proxy_len) = std_to_sockaddr_storage(proxy, family);
    if fn_connect(
        ctrl,
        &proxy_sa as *const SOCKADDR_STORAGE as *const SOCKADDR,
        proxy_len,
    ) == SOCKET_ERROR
    {
        fn_closesocket(ctrl);
        return Err(format!("connect to proxy {} for UDP ASSOCIATE failed", proxy));
    }

    let res = (|| {
        send_all(fn_send, ctrl, &[0x05, 0x01, 0x00])?;
        let mut resp = [0u8; 2];
        recv_exact(fn_recv, ctrl, &mut resp)?;
        if resp != [0x05, 0x00] {
            return Err(format!("SOCKS5 UDP greeting rejected: {:02x?}", resp));
        }
        // CMD=3 (UDP ASSOCIATE), ATYP=1, 0.0.0.0:0
        send_all(fn_send, ctrl, &[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])?;
        let mut relay = read_socks5_reply(fn_recv, ctrl)?;
        if relay.ip().is_unspecified() {
            relay.set_ip(proxy.ip());
        }
        if relay.port() == 0 {
            return Err("SOCKS5 UDP ASSOCIATE returned relay port 0".to_string());
        }
        Ok(relay)
    })();

    match res {
        Ok(relay) => {
            set_socket_timeouts(fn_setsockopt, ctrl, 0);
            Ok((ctrl, relay))
        }
        Err(e) => {
            fn_closesocket(ctrl);
            Err(e)
        }
    }
}

pub fn encode_udp_datagram(target: &Socks5Target, payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(32 + payload.len());
    buf.extend_from_slice(&[0x00, 0x00, 0x00]); // RSV(2), FRAG(1)=0
    match target {
        Socks5Target::Domain(host, port) => {
            let hb = host.as_bytes();
            let len = hb.len().min(255);
            buf.push(0x03);
            buf.push(len as u8);
            buf.extend_from_slice(&hb[..len]);
            buf.extend_from_slice(&port.to_be_bytes());
        }
        Socks5Target::Socket(sa) => match normalize_ip(sa.ip()) {
            IpAddr::V4(v4) => {
                buf.push(0x01);
                buf.extend_from_slice(&v4.octets());
                buf.extend_from_slice(&sa.port().to_be_bytes());
            }
            IpAddr::V6(v6) => {
                buf.push(0x04);
                buf.extend_from_slice(&v6.octets());
                buf.extend_from_slice(&sa.port().to_be_bytes());
            }
        },
    }
    buf.extend_from_slice(payload);
    buf
}

pub fn decode_udp_datagram(buf: &[u8]) -> Option<(SocketAddr, &[u8])> {
    if buf.len() < 10 || buf[2] != 0x00 {
        return None;
    }
    match buf[3] {
        0x01 => {
            if buf.len() < 10 {
                return None;
            }
            let ip = IpAddr::V4(Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]));
            let port = u16::from_be_bytes([buf[8], buf[9]]);
            Some((SocketAddr::new(ip, port), &buf[10..]))
        }
        0x04 => {
            if buf.len() < 22 {
                return None;
            }
            let b: [u8; 16] = buf[4..20].try_into().ok()?;
            let ip = IpAddr::V6(Ipv6Addr::from(b));
            let port = u16::from_be_bytes([buf[20], buf[21]]);
            Some((SocketAddr::new(ip, port), &buf[22..]))
        }
        0x03 => {
            if buf.len() < 7 {
                return None;
            }
            let dlen = buf[4] as usize;
            if buf.len() < 5 + dlen + 2 {
                return None;
            }
            let dom = std::str::from_utf8(&buf[5..5 + dlen]).ok()?;
            let port = u16::from_be_bytes([buf[5 + dlen], buf[5 + dlen + 1]]);
            let fake = alloc_fake_v4(dom);
            Some((SocketAddr::new(IpAddr::V4(fake), port), &buf[7 + dlen..]))
        }
        _ => None,
    }
}

pub unsafe fn write_sockaddr_out(
    addr: SocketAddr,
    target_family: u16,
    out_sa: *mut SOCKADDR,
    out_len: *mut i32,
) {
    if out_sa.is_null() || out_len.is_null() {
        return;
    }
    let (storage, needed) = std_to_sockaddr_storage(addr, target_family);
    let avail = *out_len;
    if avail >= needed {
        std::ptr::copy_nonoverlapping(
            &storage as *const SOCKADDR_STORAGE as *const c_void as *const u8,
            out_sa as *mut u8,
            needed as usize,
        );
        *out_len = needed;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_decode_udp_variants() {
        let t4 = Socks5Target::Socket("1.1.1.1:53".parse().unwrap());
        let raw4 = encode_udp_datagram(&t4, b"dns-query");
        let (src4, pay4) = decode_udp_datagram(&raw4).unwrap();
        assert_eq!(src4, "1.1.1.1:53".parse().unwrap());
        assert_eq!(pay4, b"dns-query");

        let td = Socks5Target::Domain("stun.openai.com".to_string(), 3478);
        let rawd = encode_udp_datagram(&td, b"stun");
        let (srcd, payd) = decode_udp_datagram(&rawd).unwrap();
        assert_eq!(srcd.port(), 3478);
        assert_eq!(payd, b"stun");
    }
}
