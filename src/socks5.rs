use anyhow::{bail, Context, Result};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

#[derive(Debug, Clone)]
pub enum TargetAddr {
    Domain(String, u16),
    Socket(SocketAddr),
}

impl fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TargetAddr::Domain(host, port) => write!(f, "{}:{}", host, port),
            TargetAddr::Socket(addr) => write!(f, "{}", addr),
        }
    }
}

pub struct Socks5UdpAssociation {
    /// Kept open per RFC 1928: closing control TCP closes the UDP relay.
    pub _control_tcp: TcpStream,
    pub udp_socket: UdpSocket,
    pub relay_addr: SocketAddr,
}

async fn socks5_handshake(stream: &mut TcpStream) -> Result<()> {
    // VER=5, NMETHODS=1, METHOD=0x00 (NO AUTH)
    stream.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await?;
    if resp[0] != 0x05 {
        bail!("SOCKS5 invalid version in greeting reply: {:#x}", resp[0]);
    }
    if resp[1] != 0x00 {
        bail!("SOCKS5 proxy rejected NO AUTH (method={:#x})", resp[1]);
    }
    Ok(())
}

async fn read_socks5_reply(stream: &mut TcpStream) -> Result<SocketAddr> {
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 {
        bail!("SOCKS5 invalid version in reply: {:#x}", hdr[0]);
    }
    if hdr[1] != 0x00 {
        bail!("SOCKS5 command failed with REP={:#x}", hdr[1]);
    }
    let ip = match hdr[3] {
        0x01 => {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b).await?;
            IpAddr::V4(Ipv4Addr::from(b))
        }
        0x04 => {
            let mut b = [0u8; 16];
            stream.read_exact(&mut b).await?;
            IpAddr::V6(Ipv6Addr::from(b))
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut domain = vec![0u8; len[0] as usize];
            stream.read_exact(&mut domain).await?;
            // Rarely returned in BND.ADDR; treat as unspecified so caller substitutes proxy IP
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        }
        atyp => bail!("SOCKS5 unknown ATYP={:#x}", atyp),
    };
    let mut port_bytes = [0u8; 2];
    stream.read_exact(&mut port_bytes).await?;
    let port = u16::from_be_bytes(port_bytes);
    Ok(SocketAddr::new(ip, port))
}

pub async fn connect_tcp(proxy: SocketAddr, target: &TargetAddr) -> Result<TcpStream> {
    let mut stream = timeout(Duration::from_secs(10), TcpStream::connect(proxy))
        .await
        .with_context(|| format!("Timeout connecting to SOCKS5 proxy {}", proxy))??;
    let _ = stream.set_nodelay(true);

    timeout(Duration::from_secs(10), async {
        socks5_handshake(&mut stream).await?;

        let mut req = Vec::with_capacity(64);
        req.extend_from_slice(&[0x05, 0x01, 0x00]); // VER=5, CMD=CONNECT, RSV=0
        match target {
            TargetAddr::Domain(host, port) => {
                let hb = host.as_bytes();
                if hb.len() > 255 {
                    bail!("Domain too long for SOCKS5: {}", host);
                }
                req.push(0x03);
                req.push(hb.len() as u8);
                req.extend_from_slice(hb);
                req.extend_from_slice(&port.to_be_bytes());
            }
            TargetAddr::Socket(SocketAddr::V4(v4)) => {
                req.push(0x01);
                req.extend_from_slice(&v4.ip().octets());
                req.extend_from_slice(&v4.port().to_be_bytes());
            }
            TargetAddr::Socket(SocketAddr::V6(v6)) => {
                req.push(0x04);
                req.extend_from_slice(&v6.ip().octets());
                req.extend_from_slice(&v6.port().to_be_bytes());
            }
        }
        stream.write_all(&req).await?;
        let _bnd = read_socks5_reply(&mut stream).await?;
        Ok::<(), anyhow::Error>(())
    })
    .await
    .with_context(|| format!("SOCKS5 CONNECT timeout for {}", target))??;

    Ok(stream)
}

pub async fn udp_associate(proxy: SocketAddr) -> Result<Socks5UdpAssociation> {
    let mut control_tcp = timeout(Duration::from_secs(8), TcpStream::connect(proxy))
        .await
        .with_context(|| format!("Timeout connecting to SOCKS5 proxy {} for UDP", proxy))??;
    let _ = control_tcp.set_nodelay(true);

    let mut relay_addr = timeout(Duration::from_secs(8), async {
        socks5_handshake(&mut control_tcp).await?;
        // VER=5, CMD=3 (UDP ASSOCIATE), RSV=0, ATYP=1, 0.0.0.0:0
        control_tcp
            .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        read_socks5_reply(&mut control_tcp).await
    })
    .await
    .context("SOCKS5 UDP ASSOCIATE timeout")??;

    if relay_addr.ip().is_unspecified() {
        relay_addr.set_ip(proxy.ip());
    }
    if relay_addr.port() == 0 {
        bail!("SOCKS5 UDP ASSOCIATE returned relay port 0");
    }

    let bind_addr: SocketAddr = match relay_addr {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
    };
    let udp_socket = UdpSocket::bind(bind_addr).await?;
    udp_socket.connect(relay_addr).await?;

    Ok(Socks5UdpAssociation {
        _control_tcp: control_tcp,
        udp_socket,
        relay_addr,
    })
}

/// Encodes an RFC 1928 SOCKS5 UDP request datagram.
pub fn encode_udp_datagram(dst: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(24 + payload.len());
    buf.extend_from_slice(&[0x00, 0x00, 0x00]); // RSV(2), FRAG(1)=0
    match dst {
        SocketAddr::V4(v4) => {
            buf.push(0x01);
            buf.extend_from_slice(&v4.ip().octets());
            buf.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            buf.push(0x04);
            buf.extend_from_slice(&v6.ip().octets());
            buf.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    buf.extend_from_slice(payload);
    buf
}

/// Decodes an RFC 1928 SOCKS5 UDP response datagram into `(remote_src, payload)`.
pub fn decode_udp_datagram(buf: &[u8]) -> Option<(SocketAddr, &[u8])> {
    if buf.len() < 10 {
        return None;
    }
    // FRAG != 0 is unsupported per RFC 1928 best practices
    if buf[2] != 0x00 {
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
            let ip_bytes: [u8; 16] = buf[4..20].try_into().ok()?;
            let ip = IpAddr::V6(Ipv6Addr::from(ip_bytes));
            let port = u16::from_be_bytes([buf[20], buf[21]]);
            Some((SocketAddr::new(ip, port), &buf[22..]))
        }
        _ => None,
    }
}

pub async fn probe_proxy(proxy: SocketAddr) -> Result<SocketAddr> {
    let assoc = udp_associate(proxy).await?;
    Ok(assoc.relay_addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_datagram_roundtrip() {
        let dst4: SocketAddr = "162.159.38.136:3478".parse().unwrap();
        let raw4 = encode_udp_datagram(dst4, b"stun-ping");
        let (decoded_dst4, payload4) = decode_udp_datagram(&raw4).unwrap();
        assert_eq!(decoded_dst4, dst4);
        assert_eq!(payload4, b"stun-ping");

        let dst6: SocketAddr = "[2606:4700:50::a29f:2688]:443".parse().unwrap();
        let raw6 = encode_udp_datagram(dst6, b"quic-test");
        let (decoded_dst6, payload6) = decode_udp_datagram(&raw6).unwrap();
        assert_eq!(decoded_dst6, dst6);
        assert_eq!(payload6, b"quic-test");
    }
}
