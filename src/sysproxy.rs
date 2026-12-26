use anyhow::{bail, Context, Result};
use std::ffi::OsString;
use std::net::{SocketAddr, ToSocketAddrs};
use std::os::windows::ffi::OsStringExt;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, HANDLE};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ, REG_DWORD,
    REG_EXPAND_SZ, REG_SZ,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

#[derive(Debug, Clone)]
pub struct SystemProxyInfo {
    pub enabled: bool,
    pub raw_server: Option<String>,
    pub resolved: Option<SocketAddr>,
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn is_elevated() -> bool {
    unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION) as *mut _,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

pub fn read_windows_system_proxy() -> Result<SystemProxyInfo> {
    let subkey = to_wide_null(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
    let mut hkey: HKEY = null_mut();
    let status = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) };
    if status != ERROR_SUCCESS {
        bail!("Failed to open HKCU Internet Settings key (err={})", status);
    }

    let enabled = query_reg_dword(hkey, "ProxyEnable").unwrap_or(0) != 0;
    let raw_server = query_reg_string(hkey, "ProxyServer");

    unsafe {
        RegCloseKey(hkey);
    }

    let resolved = if enabled {
        raw_server
            .as_deref()
            .and_then(|s| parse_proxy_server(s).ok())
    } else {
        None
    };

    Ok(SystemProxyInfo {
        enabled,
        raw_server,
        resolved,
    })
}

fn query_reg_dword(hkey: HKEY, name: &str) -> Option<u32> {
    let wname = to_wide_null(name);
    let mut reg_type: u32 = 0;
    let mut data: u32 = 0;
    let mut size: u32 = std::mem::size_of::<u32>() as u32;
    let status = unsafe {
        RegQueryValueExW(
            hkey,
            wname.as_ptr(),
            null(),
            &mut reg_type,
            (&mut data as *mut u32) as *mut u8,
            &mut size,
        )
    };
    if status == ERROR_SUCCESS && reg_type == REG_DWORD {
        Some(data)
    } else {
        None
    }
}

fn query_reg_string(hkey: HKEY, name: &str) -> Option<String> {
    let wname = to_wide_null(name);
    let mut reg_type: u32 = 0;
    let mut size: u32 = 0;
    let status = unsafe {
        RegQueryValueExW(
            hkey,
            wname.as_ptr(),
            null(),
            &mut reg_type,
            null_mut(),
            &mut size,
        )
    };
    if status != ERROR_SUCCESS || size == 0 || (reg_type != REG_SZ && reg_type != REG_EXPAND_SZ) {
        return None;
    }

    let mut buf: Vec<u16> = vec![0; (size as usize).div_ceil(2)];
    let status = unsafe {
        RegQueryValueExW(
            hkey,
            wname.as_ptr(),
            null(),
            &mut reg_type,
            buf.as_mut_ptr() as *mut u8,
            &mut size,
        )
    };
    if status != ERROR_SUCCESS {
        return None;
    }
    while buf.last() == Some(&0) {
        buf.pop();
    }
    let s = OsString::from_wide(&buf).to_string_lossy().trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

/// Parses Windows `ProxyServer` string formats:
/// - `127.0.0.1:7897`
/// - `http://127.0.0.1:7897` / `socks5://127.0.0.1:7897`
/// - `http=127.0.0.1:7897;https=127.0.0.1:7897;socks=127.0.0.1:7898`
pub fn parse_proxy_server(raw: &str) -> Result<SocketAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("ProxyServer is empty");
    }

    let candidate = if trimmed.contains('=') {
        let mut socks_val = None;
        let mut https_val = None;
        let mut http_val = None;
        for part in trimmed.split(';') {
            let part = part.trim();
            if let Some((scheme, val)) = part.split_once('=') {
                match scheme.trim().to_ascii_lowercase().as_str() {
                    "socks" | "socks5" => socks_val = Some(val.trim()),
                    "https" => https_val = Some(val.trim()),
                    "http" => http_val = Some(val.trim()),
                    _ => {}
                }
            }
        }
        socks_val
            .or(https_val)
            .or(http_val)
            .context("No usable proxy entry in ProxyServer")?
    } else {
        trimmed
    };

    let stripped = candidate
        .strip_prefix("socks5://")
        .or_else(|| candidate.strip_prefix("socks5h://"))
        .or_else(|| candidate.strip_prefix("socks://"))
        .or_else(|| candidate.strip_prefix("https://"))
        .or_else(|| candidate.strip_prefix("http://"))
        .unwrap_or(candidate)
        .trim_end_matches('/');

    if let Ok(addr) = stripped.parse::<SocketAddr>() {
        return Ok(addr);
    }

    stripped
        .to_socket_addrs()
        .with_context(|| format!("Failed to resolve proxy address {:?}", stripped))?
        .next()
        .with_context(|| format!("No socket address resolved for {:?}", stripped))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_simple_and_scheme_formats() {
        assert_eq!(
            parse_proxy_server("127.0.0.1:7897").unwrap(),
            "127.0.0.1:7897".parse().unwrap()
        );
        assert_eq!(
            parse_proxy_server("http://127.0.0.1:7897/").unwrap(),
            "127.0.0.1:7897".parse().unwrap()
        );
        assert_eq!(
            parse_proxy_server("http=127.0.0.1:7899;https=127.0.0.1:7899;socks=127.0.0.1:7898")
                .unwrap(),
            "127.0.0.1:7898".parse().unwrap()
        );
        assert_eq!(
            parse_proxy_server("http=127.0.0.1:7897;https=127.0.0.1:7897").unwrap(),
            "127.0.0.1:7897".parse().unwrap()
        );
    }
}
