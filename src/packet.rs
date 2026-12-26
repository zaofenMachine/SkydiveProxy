use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TcpTuple {
    pub local_ip: IpAddr,
    pub local_port: u16,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
}

#[derive(Debug, Clone, Copy)]
pub struct ParsedPacket<'a> {
    pub is_ipv6: bool,
    pub protocol: u8,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub tcp_flags: u8,
    pub payload: &'a [u8],
}

impl<'a> ParsedPacket<'a> {
    #[inline]
    pub fn is_tcp_syn_only(&self) -> bool {
        self.protocol == IPPROTO_TCP && (self.tcp_flags & 0x12) == 0x02
    }
}

pub fn parse_packet(buf: &[u8]) -> Option<ParsedPacket<'_>> {
    if buf.is_empty() {
        return None;
    }
    let version = buf[0] >> 4;
    match version {
        4 => {
            if buf.len() < 20 {
                return None;
            }
            let ihl = ((buf[0] & 0x0F) as usize) * 4;
            if ihl < 20 || buf.len() < ihl {
                return None;
            }
            let total_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
            let pkt_end = total_len.min(buf.len());
            if pkt_end < ihl {
                return None;
            }
            let protocol = buf[9];
            let src_ip = IpAddr::V4(Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]));
            let dst_ip = IpAddr::V4(Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]));
            parse_transport(false, protocol, src_ip, dst_ip, &buf[ihl..pkt_end])
        }
        6 => {
            if buf.len() < 40 {
                return None;
            }
            let payload_len = u16::from_be_bytes([buf[4], buf[5]]) as usize;
            let mut next_hdr = buf[6];
            let src_bytes: [u8; 16] = buf[8..24].try_into().ok()?;
            let dst_bytes: [u8; 16] = buf[24..40].try_into().ok()?;
            let src_ip = IpAddr::V6(Ipv6Addr::from(src_bytes));
            let dst_ip = IpAddr::V6(Ipv6Addr::from(dst_bytes));

            let mut offset = 40usize;
            let pkt_end = (40 + payload_len).min(buf.len());

            // Walk simple IPv6 extension headers if present
            for _ in 0..8 {
                if next_hdr == IPPROTO_TCP || next_hdr == IPPROTO_UDP {
                    break;
                }
                match next_hdr {
                    0 | 43 | 60 => {
                        // Hop-by-Hop, Routing, Destination Options
                        if offset + 2 > pkt_end {
                            return None;
                        }
                        let hdr_len = (buf[offset + 1] as usize + 1) * 8;
                        next_hdr = buf[offset];
                        offset += hdr_len;
                    }
                    44 => {
                        // Fragment header
                        if offset + 8 > pkt_end {
                            return None;
                        }
                        next_hdr = buf[offset];
                        offset += 8;
                    }
                    _ => return None,
                }
            }
            if offset > pkt_end {
                return None;
            }
            parse_transport(true, next_hdr, src_ip, dst_ip, &buf[offset..pkt_end])
        }
        _ => None,
    }
}

fn parse_transport<'a>(
    is_ipv6: bool,
    protocol: u8,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    l4: &'a [u8],
) -> Option<ParsedPacket<'a>> {
    match protocol {
        IPPROTO_TCP => {
            if l4.len() < 20 {
                return None;
            }
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            let data_off = ((l4[12] >> 4) as usize) * 4;
            if data_off < 20 || data_off > l4.len() {
                return None;
            }
            let tcp_flags = l4[13];
            Some(ParsedPacket {
                is_ipv6,
                protocol,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                tcp_flags,
                payload: &l4[data_off..],
            })
        }
        IPPROTO_UDP => {
            if l4.len() < 8 {
                return None;
            }
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            let udp_len = u16::from_be_bytes([l4[4], l4[5]]) as usize;
            let end = if udp_len >= 8 {
                udp_len.min(l4.len())
            } else {
                l4.len()
            };
            Some(ParsedPacket {
                is_ipv6,
                protocol,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                tcp_flags: 0,
                payload: &l4[8..end],
            })
        }
        _ => None,
    }
}

/// Returns true if destination IP is local/private/multicast and should NOT be proxied.
pub fn is_bypass_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
                // CGNAT 100.64.0.0/10 (sometimes used by Tailscale/ZeroTier/ISP local)
                || (o[0] == 100 && (o[1] & 0xC0) == 64)
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // Link-local fe80::/10
                || (seg[0] & 0xFFC0) == 0xFE80
                // Unique local fc00::/7
                || (seg[0] & 0xFE00) == 0xFC00
        }
    }
}

/// Builds a raw IPv4 or IPv6 + UDP packet (checksums zeroed; call `WinDivertHelperCalcChecksums`).
pub fn build_udp_packet(
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let udp_len = 8usize.checked_add(payload.len())?;
    if udp_len > u16::MAX as usize {
        return None;
    }

    match (src_ip, dst_ip) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            let total_len = 20usize.checked_add(udp_len)?;
            if total_len > u16::MAX as usize {
                return None;
            }
            let mut buf = Vec::with_capacity(total_len);
            // IPv4 header (20 bytes)
            buf.push(0x45); // Version=4, IHL=5
            buf.push(0x00); // DSCP/ECN
            buf.extend_from_slice(&(total_len as u16).to_be_bytes());
            buf.extend_from_slice(&0u16.to_be_bytes()); // Identification
            buf.extend_from_slice(&0x4000u16.to_be_bytes()); // DF flag
            buf.push(64); // TTL
            buf.push(IPPROTO_UDP);
            buf.extend_from_slice(&0u16.to_be_bytes()); // Checksum (computed by WinDivert)
            buf.extend_from_slice(&src.octets());
            buf.extend_from_slice(&dst.octets());

            // UDP header (8 bytes)
            buf.extend_from_slice(&src_port.to_be_bytes());
            buf.extend_from_slice(&dst_port.to_be_bytes());
            buf.extend_from_slice(&(udp_len as u16).to_be_bytes());
            buf.extend_from_slice(&0u16.to_be_bytes()); // Checksum (computed by WinDivert)
            buf.extend_from_slice(payload);
            Some(buf)
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            let total_len = 40usize.checked_add(udp_len)?;
            let mut buf = Vec::with_capacity(total_len);
            // IPv6 header (40 bytes)
            buf.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]); // Version=6
            buf.extend_from_slice(&(udp_len as u16).to_be_bytes());
            buf.push(IPPROTO_UDP); // Next Header
            buf.push(64); // Hop Limit
            buf.extend_from_slice(&src.octets());
            buf.extend_from_slice(&dst.octets());

            // UDP header (8 bytes)
            buf.extend_from_slice(&src_port.to_be_bytes());
            buf.extend_from_slice(&dst_port.to_be_bytes());
            buf.extend_from_slice(&(udp_len as u16).to_be_bytes());
            buf.extend_from_slice(&0u16.to_be_bytes());
            buf.extend_from_slice(payload);
            Some(buf)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_ipv4_and_ipv6_udp_packet() {
        let payload = b"hello-webrtc-stun";
        let v4 = build_udp_packet(
            IpAddr::V4(Ipv4Addr::new(162, 159, 38, 136)),
            3478,
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
            55123,
            payload,
        )
        .unwrap();
        let parsed = parse_packet(&v4).unwrap();
        assert!(!parsed.is_ipv6);
        assert_eq!(parsed.protocol, IPPROTO_UDP);
        assert_eq!(parsed.src_port, 3478);
        assert_eq!(parsed.dst_port, 55123);
        assert_eq!(parsed.payload, payload);

        let v6 = build_udp_packet(
            IpAddr::V6("2606:4700:50::a29f:2688".parse().unwrap()),
            443,
            IpAddr::V6("2409:8a00::1".parse().unwrap()),
            60000,
            payload,
        )
        .unwrap();
        let parsed6 = parse_packet(&v6).unwrap();
        assert!(parsed6.is_ipv6);
        assert_eq!(parsed6.protocol, IPPROTO_UDP);
        assert_eq!(parsed6.src_port, 443);
        assert_eq!(parsed6.dst_port, 60000);
        assert_eq!(parsed6.payload, payload);
    }

    #[test]
    fn bypass_ip_checks() {
        assert!(is_bypass_ip("127.0.0.1".parse().unwrap()));
        assert!(is_bypass_ip("192.168.1.1".parse().unwrap()));
        assert!(is_bypass_ip("10.0.0.5".parse().unwrap()));
        assert!(is_bypass_ip("224.0.0.251".parse().unwrap()));
        assert!(is_bypass_ip("fe80::1".parse().unwrap()));
        assert!(!is_bypass_ip("162.125.80.6".parse().unwrap()));
        assert!(!is_bypass_ip("1.1.1.1".parse().unwrap()));
        assert!(!is_bypass_ip("2606:4700:50::a29f:2688".parse().unwrap()));
    }
}
