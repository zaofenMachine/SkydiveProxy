use parking_lot::Mutex;
use std::ffi::OsString;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HMODULE};
use windows_sys::Win32::System::LibraryLoader::GetModuleFileNameW;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ, REG_DWORD,
    REG_EXPAND_SZ, REG_SZ,
};

static DLL_HMODULE: AtomicUsize = AtomicUsize::new(0);

pub fn set_dll_hmodule(h: HMODULE) {
    DLL_HMODULE.store(h as usize, Ordering::Relaxed);
}

struct CachedProxy {
    addr: Option<SocketAddr>,
    checked_at: Option<Instant>,
}

static CACHE: Mutex<CachedProxy> = Mutex::new(CachedProxy {
    addr: None,
    checked_at: None,
});

pub fn get_active_proxy() -> Option<SocketAddr> {
    let mut cache = CACHE.lock();
    if let Some(t) = cache.checked_at {
        if t.elapsed() < Duration::from_secs(3) {
            return cache.addr;
        }
    }
    let resolved = read_override_file().or_else(read_windows_system_proxy);
    cache.addr = resolved;
    cache.checked_at = Some(Instant::now());
    resolved
}

fn read_override_file() -> Option<SocketAddr> {
    let h = DLL_HMODULE.load(Ordering::Relaxed) as HMODULE;
    if h.is_null() {
        return None;
    }
    let mut buf = [0u16; 512];
    let len = unsafe { GetModuleFileNameW(h, buf.as_mut_ptr(), buf.len() as u32) };
    if len == 0 {
        return None;
    }
    let dll_path = PathBuf::from(OsString::from_wide(&buf[..len as usize]));
    let override_path = dll_path.parent()?.join("skydive-proxy.override.txt");
    let text = std::fs::read_to_string(override_path).ok()?;
    parse_proxy_server(&text)
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn read_windows_system_proxy() -> Option<SocketAddr> {
    let subkey = to_wide_null(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
    let mut hkey: HKEY = null_mut();
    let status = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) };
    if status != ERROR_SUCCESS {
        return None;
    }

    let enabled = query_reg_dword(hkey, "ProxyEnable").unwrap_or(0) != 0;
    let raw = if enabled {
        query_reg_string(hkey, "ProxyServer")
    } else {
        None
    };

    unsafe {
        RegCloseKey(hkey);
    }

    raw.as_deref().and_then(parse_proxy_server)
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

pub fn parse_proxy_server(raw: &str) -> Option<SocketAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let candidate = if trimmed.contains('=') {
        let mut socks_val = None;
        let mut https_val = None;
        let mut http_val = None;
        for part in trimmed.split(';') {
            if let Some((scheme, val)) = part.trim().split_once('=') {
                match scheme.trim().to_ascii_lowercase().as_str() {
                    "socks" | "socks5" => socks_val = Some(val.trim()),
                    "https" => https_val = Some(val.trim()),
                    "http" => http_val = Some(val.trim()),
                    _ => {}
                }
            }
        }
        socks_val.or(https_val).or(http_val)?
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
        return Some(addr);
    }
    // Handle localhost:PORT without invoking hooked getaddrinfo
    if let Some((host, port_str)) = stripped.rsplit_once(':') {
        if host.eq_ignore_ascii_case("localhost") {
            if let Ok(port) = port_str.parse::<u16>() {
                return Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
            }
        }
    }
    None
}
