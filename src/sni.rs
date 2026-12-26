use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SniffResult {
    Domain(String),
    NeedMoreData,
    NotDetected,
}

/// Sniff hostname from either a TLS ClientHello (SNI extension) or a plain HTTP request (`Host:` header).
pub fn sniff_hostname(buf: &[u8]) -> SniffResult {
    if buf.is_empty() {
        return SniffResult::NeedMoreData;
    }

    if buf[0] == 0x16 {
        return sniff_tls_sni(buf);
    }

    if looks_like_http_prefix(buf) {
        return sniff_http_host(buf);
    }

    SniffResult::NotDetected
}

fn sniff_tls_sni(buf: &[u8]) -> SniffResult {
    // TLS record header: [ContentType(1)=0x16][Version(2)][Length(2)]
    if buf.len() < 5 {
        return SniffResult::NeedMoreData;
    }
    if buf[0] != 0x16 || buf[1] != 0x03 || buf[2] > 0x04 {
        return SniffResult::NotDetected;
    }
    let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if record_len == 0 || record_len > 16384 + 2048 {
        return SniffResult::NotDetected;
    }
    let total_needed = 5 + record_len;
    if buf.len() < total_needed {
        // Check early whether this is at least a ClientHello (handshake type 0x01)
        if buf.len() >= 6 && buf[5] != 0x01 {
            return SniffResult::NotDetected;
        }
        return SniffResult::NeedMoreData;
    }

    let payload = &buf[5..total_needed];
    // Handshake header: [Type(1)=0x01][Length(3)]
    if payload.len() < 4 || payload[0] != 0x01 {
        return SniffResult::NotDetected;
    }
    let hs_len =
        ((payload[1] as usize) << 16) | ((payload[2] as usize) << 8) | (payload[3] as usize);
    if payload.len() < 4 + hs_len {
        // Multi-record ClientHello edge case; if buffer already has more bytes, we still parse what we can
        return SniffResult::NotDetected;
    }

    let mut pos = 4;
    let end = 4 + hs_len;

    // ClientHello: legacy_version(2) + random(32)
    if pos + 34 > end {
        return SniffResult::NotDetected;
    }
    pos += 34;

    // legacy_session_id: len(1) + bytes
    if pos + 1 > end {
        return SniffResult::NotDetected;
    }
    let sid_len = payload[pos] as usize;
    pos += 1 + sid_len;
    if pos > end {
        return SniffResult::NotDetected;
    }

    // cipher_suites: len(2) + bytes
    if pos + 2 > end {
        return SniffResult::NotDetected;
    }
    let cs_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if pos > end {
        return SniffResult::NotDetected;
    }

    // legacy_compression_methods: len(1) + bytes
    if pos + 1 > end {
        return SniffResult::NotDetected;
    }
    let comp_len = payload[pos] as usize;
    pos += 1 + comp_len;
    if pos > end {
        return SniffResult::NotDetected;
    }

    // extensions: len(2) + list
    if pos + 2 > end {
        return SniffResult::NotDetected;
    }
    let ext_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_len).min(end);

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
        let e_len = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]) as usize;
        pos += 4;
        if pos + e_len > ext_end {
            break;
        }
        if ext_type == 0x0000 {
            // server_name extension
            let ext_data = &payload[pos..pos + e_len];
            if ext_data.len() < 2 {
                return SniffResult::NotDetected;
            }
            let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
            let mut ep = 2;
            let list_end = (2 + list_len).min(ext_data.len());
            while ep + 3 <= list_end {
                let name_type = ext_data[ep];
                let name_len = u16::from_be_bytes([ext_data[ep + 1], ext_data[ep + 2]]) as usize;
                ep += 3;
                if ep + name_len > list_end {
                    break;
                }
                if name_type == 0x00 {
                    if let Ok(host) = std::str::from_utf8(&ext_data[ep..ep + name_len]) {
                        let host = host.trim();
                        if is_valid_domain(host) {
                            return SniffResult::Domain(host.to_string());
                        }
                    }
                }
                ep += name_len;
            }
            return SniffResult::NotDetected;
        }
        pos += e_len;
    }

    SniffResult::NotDetected
}

const HTTP_METHODS: [&[u8]; 8] = [
    b"GET ",
    b"POST ",
    b"PUT ",
    b"HEAD ",
    b"DELETE ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
];

fn looks_like_http_prefix(buf: &[u8]) -> bool {
    HTTP_METHODS.iter().any(|m| {
        if buf.len() < m.len() {
            m.starts_with(buf)
        } else {
            buf.starts_with(m)
        }
    })
}

fn sniff_http_host(buf: &[u8]) -> SniffResult {
    let text = match std::str::from_utf8(buf) {
        Ok(s) => s,
        Err(e) => {
            let valid = e.valid_up_to();
            if valid == 0 {
                return SniffResult::NotDetected;
            }
            match std::str::from_utf8(&buf[..valid]) {
                Ok(s) => s,
                Err(_) => return SniffResult::NotDetected,
            }
        }
    };

    for line in text.split("\r\n").skip(1) {
        if line.is_empty() {
            return SniffResult::NotDetected;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("host") {
                let host = v.trim();
                // Strip optional :port (ignore IPv6 bracketed literal)
                let host_no_port = if host.starts_with('[') {
                    return SniffResult::NotDetected;
                } else {
                    host.split(':').next().unwrap_or(host).trim()
                };
                if is_valid_domain(host_no_port) {
                    return SniffResult::Domain(host_no_port.to_string());
                }
                return SniffResult::NotDetected;
            }
        }
    }

    if text.contains("\r\n\r\n") || buf.len() > 2048 {
        SniffResult::NotDetected
    } else {
        SniffResult::NeedMoreData
    }
}

fn is_valid_domain(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host.parse::<IpAddr>().is_ok() {
        return false;
    }
    host.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_fake_client_hello(sni: &str) -> Vec<u8> {
        let host_bytes = sni.as_bytes();
        // SNI extension body: list_len(2) + type(1)=0 + name_len(2) + host
        let mut sni_ext = Vec::new();
        let list_len = (1 + 2 + host_bytes.len()) as u16;
        sni_ext.extend_from_slice(&list_len.to_be_bytes());
        sni_ext.push(0x00);
        sni_ext.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(host_bytes);

        let mut exts = Vec::new();
        // Dummy extension 0x0017 (extended_master_secret, len 0)
        exts.extend_from_slice(&0x0017u16.to_be_bytes());
        exts.extend_from_slice(&0u16.to_be_bytes());
        // SNI extension 0x0000
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_ext);

        let mut ch = Vec::new();
        ch.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
        ch.extend_from_slice(&[0xAA; 32]); // random
        ch.push(0x00); // session_id len
        ch.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites len
        ch.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        ch.push(0x01); // compression_methods len
        ch.push(0x00); // null compression
        ch.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        ch.extend_from_slice(&exts);

        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let ch_len = ch.len();
        hs.push(((ch_len >> 16) & 0xFF) as u8);
        hs.push(((ch_len >> 8) & 0xFF) as u8);
        hs.push((ch_len & 0xFF) as u8);
        hs.extend_from_slice(&ch);

        let mut rec = Vec::new();
        rec.push(0x16); // Handshake
        rec.extend_from_slice(&[0x03, 0x01]); // TLS 1.0 record layer
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn extract_tls_sni_and_fragmentation() {
        let pkt = build_fake_client_hello("chatgpt.com");
        assert_eq!(sniff_hostname(&pkt[..10]), SniffResult::NeedMoreData);
        assert_eq!(
            sniff_hostname(&pkt),
            SniffResult::Domain("chatgpt.com".to_string())
        );
    }

    #[test]
    fn extract_http_host() {
        let req = b"GET /realtime/sd HTTP/1.1\r\nHost: api.openai.com:80\r\nUser-Agent: test\r\n\r\n";
        assert_eq!(
            sniff_hostname(&req[..20]),
            SniffResult::NeedMoreData
        );
        assert_eq!(
            sniff_hostname(req),
            SniffResult::Domain("api.openai.com".to_string())
        );
    }

    #[test]
    fn ignore_non_http_binary() {
        assert_eq!(sniff_hostname(&[0x00, 0x01, 0x02, 0x03]), SniffResult::NotDetected);
    }
}
