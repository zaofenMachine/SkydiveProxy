use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::OnceLock;

/// In-process Fake-IP allocator using RFC 2544 benchmark range `198.18.0.0/15` (IPv4)
/// and private prefix `fd00:534b:5944::/48` (IPv6) so hooked DNS lookups bypass
/// poisoned local DNS and deliver the exact domain name via SOCKS5 `ATYP=0x03`.
struct FakeIpPool {
    next_id: u32,
    domain_to_v4: HashMap<String, Ipv4Addr>,
    v4_to_domain: HashMap<Ipv4Addr, String>,
    domain_to_v6: HashMap<String, Ipv6Addr>,
    v6_to_domain: HashMap<Ipv6Addr, String>,
}

impl FakeIpPool {
    fn new() -> Self {
        Self {
            next_id: 1,
            domain_to_v4: HashMap::new(),
            v4_to_domain: HashMap::new(),
            domain_to_v6: HashMap::new(),
            v6_to_domain: HashMap::new(),
        }
    }

    fn alloc_v4(&mut self, domain: &str) -> Ipv4Addr {
        let key = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if let Some(&ip) = self.domain_to_v4.get(&key) {
            return ip;
        }
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        // Range 198.18.1.1 .. 198.19.254.254
        let b1 = 18 + (((id >> 16) & 1) as u8);
        let b2 = (((id >> 8) & 0xFF) as u8).max(1);
        let b3 = ((id & 0xFF) as u8).max(1);
        let ip = Ipv4Addr::new(198, b1, b2, b3);
        self.domain_to_v4.insert(key.clone(), ip);
        self.v4_to_domain.insert(ip, key);
        ip
    }

    fn alloc_v6(&mut self, domain: &str) -> Ipv6Addr {
        let key = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if let Some(&ip) = self.domain_to_v6.get(&key) {
            return ip;
        }
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        let hi = ((id >> 16) & 0xFFFF) as u16;
        let lo = (id & 0xFFFF) as u16;
        let ip = Ipv6Addr::new(0xfd00, 0x534b, 0x5944, 0, 0, 0, hi, lo);
        self.domain_to_v6.insert(key.clone(), ip);
        self.v6_to_domain.insert(ip, key);
        ip
    }
}

fn pool() -> &'static Mutex<FakeIpPool> {
    static POOL: OnceLock<Mutex<FakeIpPool>> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new(FakeIpPool::new()))
}

pub fn should_fake_domain(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.');
    if h.is_empty() || h.len() > 253 {
        return false;
    }
    if h.eq_ignore_ascii_case("localhost")
        || h.to_ascii_lowercase().ends_with(".local")
        || h.to_ascii_lowercase().ends_with(".localhost")
    {
        return false;
    }
    if h.parse::<IpAddr>().is_ok() {
        return false;
    }
    // Must contain at least one dot (ignore single-label LAN/NetBIOS hostnames)
    h.contains('.')
}

pub fn alloc_fake_v4(domain: &str) -> Ipv4Addr {
    pool().lock().alloc_v4(domain)
}

pub fn alloc_fake_v6(domain: &str) -> Ipv6Addr {
    pool().lock().alloc_v6(domain)
}

pub fn is_fake_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 198 && (o[1] == 18 || o[1] == 19)
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            s[0] == 0xfd00 && s[1] == 0x534b && s[2] == 0x5944
        }
    }
}

pub fn lookup_fake_domain(ip: IpAddr) -> Option<String> {
    let p = pool().lock();
    match ip {
        IpAddr::V4(v4) => p.v4_to_domain.get(&v4).cloned(),
        IpAddr::V6(v6) => p.v6_to_domain.get(&v6).cloned(),
    }
}

/// Returns true for local/LAN/multicast destinations that must bypass proxy (unless Fake-IP).
pub fn is_bypass_ip(ip: IpAddr) -> bool {
    if is_fake_ip(ip) {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || (o[0] == 100 && (o[1] & 0xC0) == 64)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_bypass_ip(IpAddr::V4(v4));
            }
            let seg = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg[0] & 0xFFC0) == 0xFE80
                || (seg[0] & 0xFE00) == 0xFC00
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fake_ip_alloc_and_lookup() {
        assert!(should_fake_domain("chatgpt.com"));
        assert!(!should_fake_domain("localhost"));
        assert!(!should_fake_domain("127.0.0.1"));
        assert!(!should_fake_domain("my-pc"));

        let ip1 = alloc_fake_v4("chatgpt.com");
        let ip2 = alloc_fake_v4("CHATGPT.COM.");
        assert_eq!(ip1, ip2);
        assert!(is_fake_ip(IpAddr::V4(ip1)));
        assert!(!is_bypass_ip(IpAddr::V4(ip1)));
        assert_eq!(
            lookup_fake_domain(IpAddr::V4(ip1)).as_deref(),
            Some("chatgpt.com")
        );

        let ip6 = alloc_fake_v6("stun.openai.com");
        assert!(is_fake_ip(IpAddr::V6(ip6)));
        assert_eq!(
            lookup_fake_domain(IpAddr::V6(ip6)).as_deref(),
            Some("stun.openai.com")
        );
    }
}
