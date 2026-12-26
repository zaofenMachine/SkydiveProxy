use crate::fakeip::{
    alloc_fake_v4, alloc_fake_v6, is_bypass_ip, lookup_fake_domain, should_fake_domain,
};
use crate::hook_log;
use crate::iat::patch_module_iat;
use crate::proxy_cfg::get_active_proxy;
use crate::socks5::{
    decode_udp_datagram, encode_udp_datagram, normalize_ip, sockaddr_to_std,
    socks5_tcp_connect_on_socket, socks5_udp_associate, std_to_sockaddr_storage,
    write_sockaddr_out, FnCloseSocket, FnConnect, FnRecv, FnSend, FnSetSockOpt, FnSocket,
    Socks5Target,
};
use parking_lot::Mutex;
use std::collections::{HashMap, HashSet};
use std::ffi::{c_char, c_void, CStr, OsString};
use std::mem::{size_of, zeroed};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::windows::ffi::OsStringExt;
use std::ptr::{null, null_mut};
use std::sync::OnceLock;
use windows_sys::Win32::Foundation::{GetLastError, SetLastError, HANDLE};
use windows_sys::Win32::Networking::WinSock::{
    ADDRINFOA, ADDRINFOEXW, AF_INET, AF_INET6, AI_NUMERICHOST, FIONBIO, IPPROTO_IPV6, IPPROTO_TCP,
    IPPROTO_UDP, IPV6_V6ONLY, SOCKADDR, SOCKADDR_STORAGE, SOCKET, SOCKET_ERROR, SOCK_DGRAM,
    SOCK_STREAM, SOL_SOCKET, SO_TYPE, WSAECONNREFUSED, WSAEPROTONOSUPPORT,
};
use windows_sys::Win32::System::IO::OVERLAPPED;
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};

type FnBind = unsafe extern "system" fn(SOCKET, *const SOCKADDR, i32) -> i32;
type FnGetSockName = unsafe extern "system" fn(SOCKET, *mut SOCKADDR, *mut i32) -> i32;
type FnGetPeerName = unsafe extern "system" fn(SOCKET, *mut SOCKADDR, *mut i32) -> i32;
type FnSendTo =
    unsafe extern "system" fn(SOCKET, *const u8, i32, i32, *const SOCKADDR, i32) -> i32;
type FnRecvFrom =
    unsafe extern "system" fn(SOCKET, *mut u8, i32, i32, *mut SOCKADDR, *mut i32) -> i32;
type FnIoctlSocket = unsafe extern "system" fn(SOCKET, i32, *mut u32) -> i32;
type FnGetSockOpt = unsafe extern "system" fn(SOCKET, i32, i32, *mut u8, *mut i32) -> i32;
type FnWsaEventSelect = unsafe extern "system" fn(SOCKET, HANDLE, i32) -> i32;
type FnWsaSetEvent = unsafe extern "system" fn(HANDLE) -> i32;
type FnWsaGetLastError = unsafe extern "system" fn() -> i32;
type FnWsaSetLastError = unsafe extern "system" fn(i32);
type FnGetAddrInfo =
    unsafe extern "system" fn(*const c_char, *const c_char, *const ADDRINFOA, *mut *mut ADDRINFOA) -> i32;
type FnFreeAddrInfo = unsafe extern "system" fn(*mut ADDRINFOA);
type FnGetAddrInfoExW = unsafe extern "system" fn(
    *const u16,
    *const u16,
    u32,
    *const c_void,
    *const ADDRINFOEXW,
    *mut *mut ADDRINFOEXW,
    *const c_void,
    *mut OVERLAPPED,
    *const c_void,
    *mut HANDLE,
) -> i32;
type FnFreeAddrInfoExW = unsafe extern "system" fn(*mut ADDRINFOEXW);

type FnWinHttpOpen =
    unsafe extern "system" fn(*const u16, u32, *const u16, *const u16, u32) -> *mut c_void;
type FnWinHttpSetOption =
    unsafe extern "system" fn(*mut c_void, u32, *mut c_void, u32) -> i32;
type FnWinHttpConnect = unsafe extern "system" fn(*mut c_void, *const u16, u16, u32) -> *mut c_void;
type FnWinHttpOpenRequest = unsafe extern "system" fn(
    *mut c_void,
    *const u16,
    *const u16,
    *const u16,
    *const u16,
    *const *const u16,
    u32,
) -> *mut c_void;
type FnWinHttpReceiveResponse = unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32;
type FnWinHttpQueryHeaders = unsafe extern "system" fn(
    *mut c_void,
    u32,
    *const u16,
    *mut c_void,
    *mut u32,
    *mut u32,
) -> i32;
type FnWinHttpCloseHandle = unsafe extern "system" fn(*mut c_void) -> i32;

#[repr(C)]
struct WinHttpIeProxyConfig {
    f_auto_detect: i32,
    lpsz_auto_config_url: *mut u16,
    lpsz_proxy: *mut u16,
    lpsz_proxy_bypass: *mut u16,
}
type FnWinHttpGetIeProxy = unsafe extern "system" fn(*mut WinHttpIeProxyConfig) -> i32;

struct RealWinHttp {
    open: FnWinHttpOpen,
    set_option: FnWinHttpSetOption,
    connect: FnWinHttpConnect,
    open_request: FnWinHttpOpenRequest,
    receive_response: FnWinHttpReceiveResponse,
    query_headers: FnWinHttpQueryHeaders,
    close_handle: FnWinHttpCloseHandle,
    get_ie_proxy: FnWinHttpGetIeProxy,
}

type FnOutputDebugStringA = unsafe extern "system" fn(*const c_char);
type FnOutputDebugStringW = unsafe extern "system" fn(*const u16);

struct RealDebugLog {
    out_a: Option<FnOutputDebugStringA>,
    out_w: Option<FnOutputDebugStringW>,
}

unsafe impl Send for RealDebugLog {}
unsafe impl Sync for RealDebugLog {}

static REAL_DEBUG: OnceLock<RealDebugLog> = OnceLock::new();

unsafe impl Send for RealWinHttp {}
unsafe impl Sync for RealWinHttp {}

static REAL_WINHTTP: OnceLock<RealWinHttp> = OnceLock::new();

fn winhttp_conn_map() -> &'static Mutex<HashMap<usize, String>> {
    static MAP: OnceLock<Mutex<HashMap<usize, String>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

fn winhttp_req_map() -> &'static Mutex<HashMap<usize, String>> {
    static MAP: OnceLock<Mutex<HashMap<usize, String>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

pub struct RealWs2 {
    pub socket: FnSocket,
    pub closesocket: FnCloseSocket,
    pub bind: FnBind,
    pub connect: FnConnect,
    pub send: FnSend,
    pub recv: FnRecv,
    pub sendto: FnSendTo,
    pub recvfrom: FnRecvFrom,
    pub getsockname: FnGetSockName,
    pub getpeername: FnGetPeerName,
    pub ioctlsocket: FnIoctlSocket,
    pub setsockopt: FnSetSockOpt,
    pub getsockopt: FnGetSockOpt,
    pub wsa_event_select: FnWsaEventSelect,
    pub wsa_set_event: FnWsaSetEvent,
    pub wsa_get_last_error: FnWsaGetLastError,
    pub wsa_set_last_error: FnWsaSetLastError,
    pub getaddrinfo: FnGetAddrInfo,
    pub freeaddrinfo: FnFreeAddrInfo,
    pub getaddrinfo_ex_w: FnGetAddrInfoExW,
    pub freeaddrinfo_ex_w: FnFreeAddrInfoExW,
}

unsafe impl Send for RealWs2 {}
unsafe impl Sync for RealWs2 {}

static REAL_WS2: OnceLock<RealWs2> = OnceLock::new();

#[derive(Clone)]
struct UdpAssoc {
    ctrl_socket: SOCKET,
    relay_addr: SocketAddr,
    logged_peers: HashSet<String>,
    first_rx_logged: bool,
    warned_send_err: bool,
}

#[derive(Clone)]
struct SocketMeta {
    family: u16,
    sock_type: i32,
    is_nonblocking: bool,
    wsa_event: Option<(usize, i32)>,
    virtual_bind_ip: Option<IpAddr>,
    virtual_peer: Option<SocketAddr>,
    connected_udp_target: Option<Socks5Target>,
    udp_assoc: Option<UdpAssoc>,
}

fn socket_map() -> &'static Mutex<HashMap<SOCKET, SocketMeta>> {
    static MAP: OnceLock<Mutex<HashMap<SOCKET, SocketMeta>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

struct SyntheticAddrInfoA {
    ai: ADDRINFOA,
    sa: SOCKADDR_STORAGE,
}

struct SyntheticAddrInfoExW {
    ai: ADDRINFOEXW,
    sa: SOCKADDR_STORAGE,
}

fn synthetic_ai_a() -> &'static Mutex<HashSet<usize>> {
    static SET: OnceLock<Mutex<HashSet<usize>>> = OnceLock::new();
    SET.get_or_init(|| Mutex::new(HashSet::new()))
}

fn synthetic_ai_ex_w() -> &'static Mutex<HashSet<usize>> {
    static SET: OnceLock<Mutex<HashSet<usize>>> = OnceLock::new();
    SET.get_or_init(|| Mutex::new(HashSet::new()))
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

unsafe fn get_proc<T: Copy>(hmod: windows_sys::Win32::Foundation::HMODULE, name: &str) -> Option<T> {
    let mut bytes = Vec::with_capacity(name.len() + 1);
    bytes.extend_from_slice(name.as_bytes());
    bytes.push(0);
    let ptr = GetProcAddress(hmod, bytes.as_ptr())?;
    Some(std::mem::transmute_copy(&ptr))
}

pub unsafe fn init_real_ws2() -> Result<&'static RealWs2, String> {
    if let Some(r) = REAL_WS2.get() {
        return Ok(r);
    }
    let w_ws2 = to_wide_null("ws2_32.dll");
    let h_ws2 = GetModuleHandleW(w_ws2.as_ptr());
    if h_ws2.is_null() {
        return Err("ws2_32.dll not loaded".to_string());
    }

    let real = RealWs2 {
        socket: get_proc(h_ws2, "socket").ok_or("missing socket")?,
        closesocket: get_proc(h_ws2, "closesocket").ok_or("missing closesocket")?,
        bind: get_proc(h_ws2, "bind").ok_or("missing bind")?,
        connect: get_proc(h_ws2, "connect").ok_or("missing connect")?,
        send: get_proc(h_ws2, "send").ok_or("missing send")?,
        recv: get_proc(h_ws2, "recv").ok_or("missing recv")?,
        sendto: get_proc(h_ws2, "sendto").ok_or("missing sendto")?,
        recvfrom: get_proc(h_ws2, "recvfrom").ok_or("missing recvfrom")?,
        getsockname: get_proc(h_ws2, "getsockname").ok_or("missing getsockname")?,
        getpeername: get_proc(h_ws2, "getpeername").ok_or("missing getpeername")?,
        ioctlsocket: get_proc(h_ws2, "ioctlsocket").ok_or("missing ioctlsocket")?,
        setsockopt: get_proc(h_ws2, "setsockopt").ok_or("missing setsockopt")?,
        getsockopt: get_proc(h_ws2, "getsockopt").ok_or("missing getsockopt")?,
        wsa_event_select: get_proc(h_ws2, "WSAEventSelect").ok_or("missing WSAEventSelect")?,
        wsa_set_event: get_proc(h_ws2, "WSASetEvent").ok_or("missing WSASetEvent")?,
        wsa_get_last_error: get_proc(h_ws2, "WSAGetLastError").ok_or("missing WSAGetLastError")?,
        wsa_set_last_error: get_proc(h_ws2, "WSASetLastError").ok_or("missing WSASetLastError")?,
        getaddrinfo: get_proc(h_ws2, "getaddrinfo").ok_or("missing getaddrinfo")?,
        freeaddrinfo: get_proc(h_ws2, "freeaddrinfo").ok_or("missing freeaddrinfo")?,
        getaddrinfo_ex_w: get_proc(h_ws2, "GetAddrInfoExW").ok_or("missing GetAddrInfoExW")?,
        freeaddrinfo_ex_w: get_proc(h_ws2, "FreeAddrInfoExW").ok_or("missing FreeAddrInfoExW")?,
    };
    let _ = REAL_WS2.set(real);
    Ok(REAL_WS2.get().unwrap())
}

pub unsafe fn install_all_hooks() -> Result<String, String> {
    let real = init_real_ws2()?;
    let replacements: Vec<(usize, usize, &'static str)> = vec![
        (real.socket as usize, hook_socket as *const () as usize, "socket"),
        (
            real.closesocket as usize,
            hook_closesocket as *const () as usize,
            "closesocket",
        ),
        (real.bind as usize, hook_bind as *const () as usize, "bind"),
        (real.connect as usize, hook_connect as *const () as usize, "connect"),
        (real.send as usize, hook_send as *const () as usize, "send"),
        (real.recv as usize, hook_recv as *const () as usize, "recv"),
        (real.sendto as usize, hook_sendto as *const () as usize, "sendto"),
        (real.recvfrom as usize, hook_recvfrom as *const () as usize, "recvfrom"),
        (
            real.getsockname as usize,
            hook_getsockname as *const () as usize,
            "getsockname",
        ),
        (
            real.getpeername as usize,
            hook_getpeername as *const () as usize,
            "getpeername",
        ),
        (
            real.ioctlsocket as usize,
            hook_ioctlsocket as *const () as usize,
            "ioctlsocket",
        ),
        (
            real.wsa_event_select as usize,
            hook_wsa_event_select as *const () as usize,
            "WSAEventSelect",
        ),
        (
            real.getaddrinfo as usize,
            hook_getaddrinfo as *const () as usize,
            "getaddrinfo",
        ),
        (
            real.freeaddrinfo as usize,
            hook_freeaddrinfo as *const () as usize,
            "freeaddrinfo",
        ),
        (
            real.getaddrinfo_ex_w as usize,
            hook_getaddrinfo_ex_w as *const () as usize,
            "GetAddrInfoExW",
        ),
        (
            real.freeaddrinfo_ex_w as usize,
            hook_freeaddrinfo_ex_w as *const () as usize,
            "FreeAddrInfoExW",
        ),
    ];

    let mut summary_parts = Vec::new();
    for module in ["SkydiveRTC.dll", "FoundationNetworking.dll"] {
        match patch_module_iat(Some(module), "ws2_32.dll", &replacements) {
            Ok((count, names)) => {
                summary_parts.push(format!("{}: {} ({})", module, count, names.join(",")));
            }
            Err(e) => {
                summary_parts.push(format!("{}: skipped ({})", module, e));
            }
        }
    }

    // Install read-only diagnostic observer hooks on Skydive.exe's WINHTTP.dll IAT
    if let Ok(wh_summary) = install_winhttp_observer() {
        summary_parts.push(wh_summary);
    }
    if let Ok(dbg_summary) = install_debug_observer() {
        summary_parts.push(dbg_summary);
    }

    Ok(summary_parts.join(" | "))
}

unsafe fn install_debug_observer() -> Result<String, String> {
    let mut repl: Vec<(usize, usize, &'static str)> = Vec::new();
    let mut out_a: Option<FnOutputDebugStringA> = None;
    let mut out_w: Option<FnOutputDebugStringW> = None;

    for dll in ["kernelbase.dll", "kernel32.dll"] {
        let w = to_wide_null(dll);
        let h = GetModuleHandleW(w.as_ptr());
        if h.is_null() {
            continue;
        }
        if let Some(f) = get_proc::<FnOutputDebugStringA>(h, "OutputDebugStringA") {
            if out_a.is_none() {
                out_a = Some(f);
            }
            repl.push((
                f as usize,
                hook_output_debug_string_a as *const () as usize,
                "OutputDebugStringA",
            ));
        }
        if let Some(f) = get_proc::<FnOutputDebugStringW>(h, "OutputDebugStringW") {
            if out_w.is_none() {
                out_w = Some(f);
            }
            repl.push((
                f as usize,
                hook_output_debug_string_w as *const () as usize,
                "OutputDebugStringW",
            ));
        }
    }
    let _ = REAL_DEBUG.set(RealDebugLog { out_a, out_w });
    let mut total = 0usize;
    let mut names_all = Vec::new();
    for api_set in ["api-ms-win-core-debug-l1-1-0.dll", "kernel32.dll"] {
        if let Ok((c, names)) = patch_module_iat(None, api_set, &repl) {
            total += c;
            names_all.extend(names);
        }
    }
    Ok(format!("Debug(obs): {} ({})", total, names_all.join(",")))
}

unsafe extern "system" fn hook_output_debug_string_a(s: *const c_char) {
    if !s.is_null() {
        if let Ok(msg) = CStr::from_ptr(s).to_str() {
            let trimmed = msg.trim();
            if !trimmed.is_empty() {
                hook_log!("[SKYDIVE-DBG] {}", trimmed);
            }
        }
    }
    if let Some(f) = REAL_DEBUG.get().and_then(|d| d.out_a) {
        f(s);
    }
}

unsafe extern "system" fn hook_output_debug_string_w(s: *const u16) {
    if let Some(msg) = wide_ptr_to_string(s) {
        let trimmed = msg.trim();
        if !trimmed.is_empty() {
            hook_log!("[SKYDIVE-DBG] {}", trimmed);
        }
    }
    if let Some(f) = REAL_DEBUG.get().and_then(|d| d.out_w) {
        f(s);
    }
}

unsafe fn install_winhttp_observer() -> Result<String, String> {
    let w_wh = to_wide_null("winhttp.dll");
    let h_wh = GetModuleHandleW(w_wh.as_ptr());
    if h_wh.is_null() {
        return Err("winhttp.dll not loaded".to_string());
    }
    let real_wh = RealWinHttp {
        open: get_proc(h_wh, "WinHttpOpen").ok_or("missing WinHttpOpen")?,
        set_option: get_proc(h_wh, "WinHttpSetOption").ok_or("missing WinHttpSetOption")?,
        connect: get_proc(h_wh, "WinHttpConnect").ok_or("missing WinHttpConnect")?,
        open_request: get_proc(h_wh, "WinHttpOpenRequest").ok_or("missing WinHttpOpenRequest")?,
        receive_response: get_proc(h_wh, "WinHttpReceiveResponse")
            .ok_or("missing WinHttpReceiveResponse")?,
        query_headers: get_proc(h_wh, "WinHttpQueryHeaders")
            .ok_or("missing WinHttpQueryHeaders")?,
        close_handle: get_proc(h_wh, "WinHttpCloseHandle").ok_or("missing WinHttpCloseHandle")?,
        get_ie_proxy: get_proc(h_wh, "WinHttpGetIEProxyConfigForCurrentUser")
            .ok_or("missing WinHttpGetIEProxyConfigForCurrentUser")?,
    };
    let _ = REAL_WINHTTP.set(real_wh);
    let r = REAL_WINHTTP.get().unwrap();

    let repl: Vec<(usize, usize, &'static str)> = vec![
        (
            r.open as usize,
            hook_winhttp_open as *const () as usize,
            "WinHttpOpen",
        ),
        (
            r.set_option as usize,
            hook_winhttp_set_option as *const () as usize,
            "WinHttpSetOption",
        ),
        (
            r.connect as usize,
            hook_winhttp_connect as *const () as usize,
            "WinHttpConnect",
        ),
        (
            r.open_request as usize,
            hook_winhttp_open_request as *const () as usize,
            "WinHttpOpenRequest",
        ),
        (
            r.receive_response as usize,
            hook_winhttp_receive_response as *const () as usize,
            "WinHttpReceiveResponse",
        ),
        (
            r.query_headers as usize,
            hook_winhttp_query_headers as *const () as usize,
            "WinHttpQueryHeaders",
        ),
        (
            r.close_handle as usize,
            hook_winhttp_close_handle as *const () as usize,
            "WinHttpCloseHandle",
        ),
        (
            r.get_ie_proxy as usize,
            hook_winhttp_get_ie_proxy as *const () as usize,
            "WinHttpGetIEProxyConfigForCurrentUser",
        ),
    ];

    match patch_module_iat(None, "winhttp.dll", &repl) {
        Ok((count, names)) => Ok(format!("WinHTTP(obs): {} ({})", count, names.join(","))),
        Err(e) => Err(e),
    }
}

unsafe extern "system" fn hook_winhttp_open(
    agent: *const u16,
    access_type: u32,
    proxy: *const u16,
    bypass: *const u16,
    flags: u32,
) -> *mut c_void {
    let r = REAL_WINHTTP.get().unwrap();
    let h = (r.open)(agent, access_type, proxy, bypass, flags);
    let err = GetLastError();
    let proxy_s = if proxy.is_null() {
        "<null>".to_string()
    } else if (proxy as usize) == usize::MAX {
        "<NO_PROXY_NAME>".to_string()
    } else {
        wide_ptr_to_string(proxy).unwrap_or_else(|| "?".to_string())
    };
    hook_log!(
        "[WINHTTP] WinHttpOpen(access_type={}, proxy={}, flags={:#x}) -> ok={} err={}",
        access_type,
        proxy_s,
        flags,
        !h.is_null(),
        err
    );
    SetLastError(err);
    h
}

unsafe extern "system" fn hook_winhttp_set_option(
    h: *mut c_void,
    option: u32,
    buf: *mut c_void,
    buf_len: u32,
) -> i32 {
    let r = REAL_WINHTTP.get().unwrap();
    let ok = (r.set_option)(h, option, buf, buf_len);
    let err = GetLastError();
    // WINHTTP_OPTION_DISABLE_GLOBAL_POOLING (195 / 0xC3) is Windows 11-only and returns
    // ERROR_WINHTTP_INVALID_OPTION (12009) on Windows 10 (19045), causing Skydive's
    // HostedProxyWindows to abort before WinHttpConnect. Shim it as a no-op success on Win10.
    if ok == 0 && option == 195 && err == 12009 {
        hook_log!(
            "[WINHTTP] Win10 compat shim: WINHTTP_OPTION_DISABLE_GLOBAL_POOLING(195) err=12009 -> TRUE"
        );
        SetLastError(0);
        return 1;
    }
    if ok == 0 {
        hook_log!(
            "[WINHTTP] WinHttpSetOption(opt={}, len={}) FAILED err={}",
            option,
            buf_len,
            err
        );
    }
    SetLastError(err);
    ok
}

unsafe extern "system" fn hook_winhttp_get_ie_proxy(cfg: *mut WinHttpIeProxyConfig) -> i32 {
    let r = REAL_WINHTTP.get().unwrap();
    let ok = (r.get_ie_proxy)(cfg);
    let err = GetLastError();
    if ok != 0 && !cfg.is_null() {
        let proxy = wide_ptr_to_string((*cfg).lpsz_proxy).unwrap_or_else(|| "<none>".to_string());
        let pac =
            wide_ptr_to_string((*cfg).lpsz_auto_config_url).unwrap_or_else(|| "<none>".to_string());
        hook_log!(
            "[WINHTTP] GetIEProxyConfig -> auto_detect={}, proxy={}, pac={}",
            (*cfg).f_auto_detect,
            proxy,
            pac
        );
    } else {
        hook_log!("[WINHTTP] GetIEProxyConfig failed (err={})", err);
    }
    SetLastError(err);
    ok
}

unsafe extern "system" fn hook_winhttp_connect(
    h_session: *mut c_void,
    server: *const u16,
    port: u16,
    reserved: u32,
) -> *mut c_void {
    let r = REAL_WINHTTP.get().unwrap();
    let h = (r.connect)(h_session, server, port, reserved);
    let err = GetLastError();
    if !h.is_null() {
        let host = wide_ptr_to_string(server).unwrap_or_else(|| "?".to_string());
        winhttp_conn_map()
            .lock()
            .insert(h as usize, format!("{}:{}", host, port));
    }
    SetLastError(err);
    h
}

unsafe extern "system" fn hook_winhttp_open_request(
    h_connect: *mut c_void,
    verb: *const u16,
    object_name: *const u16,
    version: *const u16,
    referrer: *const u16,
    accept_types: *const *const u16,
    flags: u32,
) -> *mut c_void {
    let r = REAL_WINHTTP.get().unwrap();
    let h = (r.open_request)(
        h_connect,
        verb,
        object_name,
        version,
        referrer,
        accept_types,
        flags,
    );
    let err = GetLastError();
    if !h.is_null() {
        let method = wide_ptr_to_string(verb).unwrap_or_else(|| "GET".to_string());
        let path = wide_ptr_to_string(object_name).unwrap_or_else(|| "/".to_string());
        let host = winhttp_conn_map()
            .lock()
            .get(&(h_connect as usize))
            .cloned()
            .unwrap_or_else(|| "?".to_string());
        let desc = format!("{} https://{}{}", method, host, path);
        hook_log!("[WINHTTP] OpenRequest {}", desc);
        winhttp_req_map().lock().insert(h as usize, desc);
    }
    SetLastError(err);
    h
}

unsafe extern "system" fn hook_winhttp_receive_response(
    h_request: *mut c_void,
    reserved: *mut c_void,
) -> i32 {
    let r = REAL_WINHTTP.get().unwrap();
    let ok = (r.receive_response)(h_request, reserved);
    let err = GetLastError();
    let desc = winhttp_req_map()
        .lock()
        .get(&(h_request as usize))
        .cloned()
        .unwrap_or_else(|| "?".to_string());
    if ok == 0 && err != 997 {
        // 997 = ERROR_IO_PENDING (normal for async WinHTTP)
        hook_log!("[WINHTTP] ReceiveResponse FAILED err={} ({})", err, desc);
    }
    SetLastError(err);
    ok
}

unsafe extern "system" fn hook_winhttp_query_headers(
    h_request: *mut c_void,
    info_level: u32,
    name: *const u16,
    buf: *mut c_void,
    buf_len: *mut u32,
    index: *mut u32,
) -> i32 {
    let r = REAL_WINHTTP.get().unwrap();
    let ok = (r.query_headers)(h_request, info_level, name, buf, buf_len, index);
    let err = GetLastError();
    // WINHTTP_QUERY_STATUS_CODE = 19, WINHTTP_QUERY_FLAG_NUMBER = 0x20000000
    if ok != 0 && (info_level & 0xFFFF) == 19 && !buf.is_null() && !buf_len.is_null() {
        let desc = winhttp_req_map()
            .lock()
            .get(&(h_request as usize))
            .cloned()
            .unwrap_or_else(|| "?".to_string());
        if (info_level & 0x2000_0000) != 0 && *buf_len >= 4 {
            let status = *(buf as *const u32);
            hook_log!("[WINHTTP] Response HTTP {} ({})", status, desc);
        } else if *buf_len >= 2 {
            let status_str = wide_ptr_to_string(buf as *const u16).unwrap_or_default();
            hook_log!("[WINHTTP] Response HTTP {} ({})", status_str, desc);
        }
    }
    SetLastError(err);
    ok
}

unsafe extern "system" fn hook_winhttp_close_handle(h: *mut c_void) -> i32 {
    let key = h as usize;
    winhttp_req_map().lock().remove(&key);
    winhttp_conn_map().lock().remove(&key);
    let r = REAL_WINHTTP.get().unwrap();
    (r.close_handle)(h)
}

#[inline]
fn real() -> &'static RealWs2 {
    REAL_WS2.get().expect("REAL_WS2 initialized before hooks")
}

unsafe fn query_socket_meta_fallback(s: SOCKET) -> SocketMeta {
    let r = real();
    let mut sock_type: i32 = SOCK_STREAM as i32;
    let mut opt_len: i32 = size_of::<i32>() as i32;
    let _ = (r.getsockopt)(
        s,
        SOL_SOCKET,
        SO_TYPE,
        (&mut sock_type as *mut i32) as *mut u8,
        &mut opt_len,
    );
    let mut storage: SOCKADDR_STORAGE = zeroed();
    let mut sa_len = size_of::<SOCKADDR_STORAGE>() as i32;
    let family = if (r.getsockname)(
        s,
        &mut storage as *mut SOCKADDR_STORAGE as *mut SOCKADDR,
        &mut sa_len,
    ) == 0
    {
        storage.ss_family
    } else {
        AF_INET
    };
    SocketMeta {
        family,
        sock_type,
        is_nonblocking: false,
        wsa_event: None,
        virtual_bind_ip: None,
        virtual_peer: None,
        connected_udp_target: None,
        udp_assoc: None,
    }
}

fn ensure_meta(s: SOCKET) -> SocketMeta {
    let map = socket_map().lock();
    if let Some(m) = map.get(&s) {
        return m.clone();
    }
    drop(map);
    let m = unsafe { query_socket_meta_fallback(s) };
    socket_map().lock().insert(s, m.clone());
    m
}

fn parse_service_port(svc: Option<&str>) -> u16 {
    let Some(s) = svc else { return 0 };
    let s = s.trim();
    if let Ok(p) = s.parse::<u16>() {
        return p;
    }
    match s.to_ascii_lowercase().as_str() {
        "https" => 443,
        "http" => 80,
        "stun" | "turn" => 3478,
        "stuns" | "turns" => 5349,
        _ => 0,
    }
}

fn target_from_sockaddr(addr: SocketAddr) -> Socks5Target {
    let norm_ip = normalize_ip(addr.ip());
    if let Some(dom) = lookup_fake_domain(norm_ip) {
        Socks5Target::Domain(dom, addr.port())
    } else {
        Socks5Target::Socket(SocketAddr::new(norm_ip, addr.port()))
    }
}

unsafe fn ensure_udp_assoc(s: SOCKET, proxy: SocketAddr) -> Result<SocketAddr, String> {
    {
        let map = socket_map().lock();
        if let Some(meta) = map.get(&s) {
            if let Some(assoc) = &meta.udp_assoc {
                return Ok(assoc.relay_addr);
            }
        }
    }

    let r = real();
    let (ctrl, relay) = socks5_udp_associate(
        r.socket,
        r.closesocket,
        r.connect,
        r.send,
        r.recv,
        r.setsockopt,
        proxy,
    )?;

    let mut map = socket_map().lock();
    let entry = map
        .entry(s)
        .or_insert_with(|| query_socket_meta_fallback(s));
    if let Some(existing) = &entry.udp_assoc {
        // Another thread raced us; close our duplicate control socket
        (r.closesocket)(ctrl);
        return Ok(existing.relay_addr);
    }
    entry.udp_assoc = Some(UdpAssoc {
        ctrl_socket: ctrl,
        relay_addr: relay,
        logged_peers: HashSet::new(),
        first_rx_logged: false,
        warned_send_err: false,
    });
    hook_log!(
        "[HOOK] UDP sock={} -> SOCKS5 UDP ASSOCIATE established (relay={})",
        s,
        relay
    );
    Ok(relay)
}

unsafe extern "system" fn hook_socket(af: i32, sock_type: i32, protocol: i32) -> SOCKET {
    let s = (real().socket)(af, sock_type, protocol);
    if s != windows_sys::Win32::Networking::WinSock::INVALID_SOCKET {
        socket_map().lock().insert(
            s,
            SocketMeta {
                family: af as u16,
                sock_type,
                is_nonblocking: false,
                wsa_event: None,
                virtual_bind_ip: None,
                virtual_peer: None,
                connected_udp_target: None,
                udp_assoc: None,
            },
        );
    }
    s
}

unsafe extern "system" fn hook_closesocket(s: SOCKET) -> i32 {
    if let Some(meta) = socket_map().lock().remove(&s) {
        if let Some(assoc) = meta.udp_assoc {
            (real().closesocket)(assoc.ctrl_socket);
        }
    }
    (real().closesocket)(s)
}

unsafe extern "system" fn hook_ioctlsocket(s: SOCKET, cmd: i32, argp: *mut u32) -> i32 {
    let rc = (real().ioctlsocket)(s, cmd, argp);
    if rc == 0 && cmd == FIONBIO && !argp.is_null() {
        let nb = *argp != 0;
        let mut map = socket_map().lock();
        if let Some(m) = map.get_mut(&s) {
            m.is_nonblocking = nb;
        }
    }
    rc
}

unsafe extern "system" fn hook_wsa_event_select(
    s: SOCKET,
    h_event: HANDLE,
    l_network_events: i32,
) -> i32 {
    let rc = (real().wsa_event_select)(s, h_event, l_network_events);
    if rc == 0 {
        let mut map = socket_map().lock();
        let m = map
            .entry(s)
            .or_insert_with(|| query_socket_meta_fallback(s));
        if l_network_events != 0 {
            m.is_nonblocking = true;
            m.wsa_event = Some((h_event as usize, l_network_events));
        } else {
            m.wsa_event = None;
        }
    }
    rc
}

unsafe extern "system" fn hook_bind(s: SOCKET, name: *const SOCKADDR, namelen: i32) -> i32 {
    let meta = ensure_meta(s);
    if meta.sock_type == SOCK_DGRAM as i32 {
        if let Some(addr) = sockaddr_to_std(name, namelen) {
            let ip = addr.ip();
            let needs_any_bind = match ip {
                IpAddr::V4(v4) => !v4.is_unspecified() && !v4.is_loopback(),
                IpAddr::V6(v6) => !v6.is_unspecified() && !v6.is_loopback(),
            };
            if needs_any_bind {
                let any_addr = match ip {
                    IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), addr.port()),
                    IpAddr::V6(_) => {
                        // Enable dual-stack so AF_INET6 UDP socket can talk to ::ffff:127.0.0.1:7897
                        let zero: i32 = 0;
                        let _ = (real().setsockopt)(
                            s,
                            IPPROTO_IPV6,
                            IPV6_V6ONLY,
                            (&zero as *const i32) as *const u8,
                            4,
                        );
                        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), addr.port())
                    }
                };
                let (sa, sa_len) = std_to_sockaddr_storage(any_addr, meta.family);
                let rc = (real().bind)(
                    s,
                    &sa as *const SOCKADDR_STORAGE as *const SOCKADDR,
                    sa_len,
                );
                if rc == 0 {
                    if let Some(m) = socket_map().lock().get_mut(&s) {
                        m.virtual_bind_ip = Some(ip);
                    }
                    hook_log!(
                        "[HOOK] UDP sock={} bind {} redirected to {} (for localhost SOCKS5 relay)",
                        s,
                        addr,
                        any_addr
                    );
                }
                return rc;
            }
        }
    }
    (real().bind)(s, name, namelen)
}

unsafe extern "system" fn hook_getsockname(
    s: SOCKET,
    name: *mut SOCKADDR,
    namelen: *mut i32,
) -> i32 {
    let rc = (real().getsockname)(s, name, namelen);
    if rc == 0 && !name.is_null() && !namelen.is_null() {
        let virtual_ip = socket_map()
            .lock()
            .get(&s)
            .and_then(|m| m.virtual_bind_ip);
        if let Some(vip) = virtual_ip {
            if let Some(actual) = sockaddr_to_std(name, *namelen) {
                if actual.ip().is_unspecified() {
                    let family = (*name).sa_family;
                    write_sockaddr_out(SocketAddr::new(vip, actual.port()), family, name, namelen);
                }
            }
        }
    }
    rc
}

unsafe extern "system" fn hook_getpeername(
    s: SOCKET,
    name: *mut SOCKADDR,
    namelen: *mut i32,
) -> i32 {
    let vpeer = socket_map()
        .lock()
        .get(&s)
        .and_then(|m| m.virtual_peer.map(|p| (p, m.family)));
    if let Some((peer, family)) = vpeer {
        if !name.is_null() && !namelen.is_null() {
            write_sockaddr_out(peer, family, name, namelen);
            return 0;
        }
    }
    (real().getpeername)(s, name, namelen)
}

unsafe extern "system" fn hook_connect(s: SOCKET, name: *const SOCKADDR, namelen: i32) -> i32 {
    let Some(dst) = sockaddr_to_std(name, namelen) else {
        return (real().connect)(s, name, namelen);
    };
    let norm_ip = normalize_ip(dst.ip());
    if is_bypass_ip(norm_ip) {
        let meta = ensure_meta(s);
        let rc = (real().connect)(s, name, namelen);
        let err = (real().wsa_get_last_error)();
        if meta.sock_type == SOCK_STREAM as i32 {
            hook_log!(
                "[HOOK] TCP(direct-bypass) sock={} -> {} (rc={}, wsa_err={})",
                s,
                dst,
                rc,
                err
            );
        }
        (real().wsa_set_last_error)(err);
        return rc;
    }

    let Some(proxy) = get_active_proxy() else {
        return (real().connect)(s, name, namelen);
    };

    let meta = ensure_meta(s);
    let target = target_from_sockaddr(dst);
    let r = real();

    if meta.sock_type == SOCK_DGRAM as i32 {
        // IMPORTANT: Google WebRTC calls `connect(UDP, 8.8.8.8:53)` and
        // `connect(UDP, [2001:4860:4860::8888]:53)` + `getsockname()` purely to discover
        // the real default local NIC IP (`QueryDefaultLocalAddress`) without sending any packet!
        // Let real `connect()` execute untouched so `getsockname()` returns the true local IP
        // (e.g. 192.168.1.10 instead of 127.0.0.1). If the app actually calls `send()` later on
        // this connected UDP socket, `hook_send` will lazily proxy it via SOCKS5 UDP ASSOCIATE.
        let rc = (r.connect)(s, name, namelen);
        if rc == 0 {
            if let Some(m) = socket_map().lock().get_mut(&s) {
                m.virtual_peer = Some(dst);
                m.connected_udp_target = Some(target);
            }
        }
        return rc;
    }

    // TCP SOCKS5 CONNECT
    if meta.family == AF_INET6 && proxy.is_ipv4() {
        let zero: i32 = 0;
        let _ = (r.setsockopt)(
            s,
            IPPROTO_IPV6,
            IPV6_V6ONLY,
            (&zero as *const i32) as *const u8,
            4,
        );
    }

    // Temporarily switch to blocking mode for clean SOCKS5 handshake
    if meta.wsa_event.is_some() {
        let _ = (r.wsa_event_select)(s, null_mut(), 0);
    }
    if meta.is_nonblocking || meta.wsa_event.is_some() {
        let mut blocking: u32 = 0;
        let _ = (r.ioctlsocket)(s, FIONBIO, &mut blocking);
    }

    let result = socks5_tcp_connect_on_socket(
        r.connect,
        r.send,
        r.recv,
        r.setsockopt,
        s,
        meta.family,
        proxy,
        &target,
    );

    // Restore non-blocking / WSAEventSelect state
    if let Some((ev_raw, mask)) = meta.wsa_event {
        let _ = (r.wsa_event_select)(s, ev_raw as HANDLE, mask);
        if result.is_ok() {
            let _ = (r.wsa_set_event)(ev_raw as HANDLE);
        }
    } else if meta.is_nonblocking {
        let mut nonblocking: u32 = 1;
        let _ = (r.ioctlsocket)(s, FIONBIO, &mut nonblocking);
    }

    match result {
        Ok(()) => {
            if let Some(m) = socket_map().lock().get_mut(&s) {
                m.virtual_peer = Some(dst);
            }
            hook_log!("[HOOK] TCP sock={} -> {} (via {})", s, target, proxy);
            0
        }
        Err(e) => {
            hook_log!("[HOOK] TCP sock={} -> {} failed: {}", s, target, e);
            (r.wsa_set_last_error)(WSAECONNREFUSED);
            SOCKET_ERROR
        }
    }
}

unsafe extern "system" fn hook_sendto(
    s: SOCKET,
    buf: *const u8,
    len: i32,
    flags: i32,
    to: *const SOCKADDR,
    tolen: i32,
) -> i32 {
    if to.is_null() {
        return hook_send(s, buf, len, flags);
    }
    let Some(dst) = sockaddr_to_std(to, tolen) else {
        return (real().sendto)(s, buf, len, flags, to, tolen);
    };
    let norm_ip = normalize_ip(dst.ip());
    if is_bypass_ip(norm_ip) {
        hook_log!("[HOOK] UDP(direct-bypass) sock={} -> {} ({} bytes)", s, dst, len);
        return (real().sendto)(s, buf, len, flags, to, tolen);
    }

    let Some(proxy) = get_active_proxy() else {
        return (real().sendto)(s, buf, len, flags, to, tolen);
    };

    let meta = ensure_meta(s);
    if meta.sock_type != SOCK_DGRAM as i32 {
        return (real().sendto)(s, buf, len, flags, to, tolen);
    }

    let target = target_from_sockaddr(dst);
    let r = real();
    let relay = match ensure_udp_assoc(s, proxy) {
        Ok(rel) => rel,
        Err(e) => {
            hook_log!("[HOOK] UDP sock={} -> {} assoc failed: {}", s, target, e);
            (r.wsa_set_last_error)(WSAECONNREFUSED);
            return SOCKET_ERROR;
        }
    };

    // Log each newly seen remote peer once
    {
        let mut map = socket_map().lock();
        if let Some(m) = map.get_mut(&s) {
            if let Some(assoc) = &mut m.udp_assoc {
                let peer_key = target.to_string();
                if assoc.logged_peers.insert(peer_key.clone()) {
                    hook_log!(
                        "[HOOK] UDP sock={} -> {} ({} bytes, via {})",
                        s,
                        peer_key,
                        len,
                        proxy
                    );
                }
            }
        }
    }

    let payload = if buf.is_null() || len <= 0 {
        &[][..]
    } else {
        std::slice::from_raw_parts(buf, len as usize)
    };
    let wrapped = encode_udp_datagram(&target, payload);
    let (relay_sa, relay_len) = std_to_sockaddr_storage(relay, meta.family);
    let rc = (r.sendto)(
        s,
        wrapped.as_ptr(),
        wrapped.len() as i32,
        flags,
        &relay_sa as *const SOCKADDR_STORAGE as *const SOCKADDR,
        relay_len,
    );
    if rc == SOCKET_ERROR {
        let err = (r.wsa_get_last_error)();
        let mut should_warn = false;
        if let Some(m) = socket_map().lock().get_mut(&s) {
            if let Some(assoc) = &mut m.udp_assoc {
                if !assoc.warned_send_err {
                    assoc.warned_send_err = true;
                    should_warn = true;
                }
            }
        }
        if should_warn {
            hook_log!(
                "[HOOK] UDP sock={} sendto relay {} failed (WSAError={})",
                s,
                relay,
                err
            );
        }
        (r.wsa_set_last_error)(err);
        SOCKET_ERROR
    } else {
        len
    }
}

unsafe extern "system" fn hook_recvfrom(
    s: SOCKET,
    buf: *mut u8,
    len: i32,
    flags: i32,
    from: *mut SOCKADDR,
    fromlen: *mut i32,
) -> i32 {
    let assoc_info = socket_map().lock().get(&s).and_then(|m| {
        m.udp_assoc
            .as_ref()
            .map(|a| (a.relay_addr, m.family))
    });
    let Some((relay_addr, sock_family)) = assoc_info else {
        return (real().recvfrom)(s, buf, len, flags, from, fromlen);
    };

    let r = real();
    let cap = (len.max(0) as usize) + 300;
    let mut stack_buf = [0u8; 4096];
    let mut heap_buf = Vec::new();
    let scratch: &mut [u8] = if cap <= stack_buf.len() {
        &mut stack_buf[..cap]
    } else {
        heap_buf.resize(cap, 0);
        &mut heap_buf
    };

    let mut actual_from: SOCKADDR_STORAGE = zeroed();
    let mut actual_fromlen = size_of::<SOCKADDR_STORAGE>() as i32;
    let n = (r.recvfrom)(
        s,
        scratch.as_mut_ptr(),
        scratch.len() as i32,
        flags,
        &mut actual_from as *mut SOCKADDR_STORAGE as *mut SOCKADDR,
        &mut actual_fromlen,
    );
    if n <= 0 {
        return n;
    }

    let recv_slice = &scratch[..n as usize];
    let sender = sockaddr_to_std(
        &actual_from as *const SOCKADDR_STORAGE as *const SOCKADDR,
        actual_fromlen,
    );
    let is_from_relay = sender
        .map(|sa| {
            sa.port() == relay_addr.port()
                && normalize_ip(sa.ip()) == normalize_ip(relay_addr.ip())
        })
        .unwrap_or(false);

    if is_from_relay {
        if let Some((orig_remote, payload)) = decode_udp_datagram(recv_slice) {
            let copy_len = payload.len().min(len.max(0) as usize);
            if !buf.is_null() && copy_len > 0 {
                std::ptr::copy_nonoverlapping(payload.as_ptr(), buf, copy_len);
            }
            write_sockaddr_out(orig_remote, sock_family, from, fromlen);

            let mut log_first = false;
            if let Some(m) = socket_map().lock().get_mut(&s) {
                if let Some(assoc) = &mut m.udp_assoc {
                    if !assoc.first_rx_logged {
                        assoc.first_rx_logged = true;
                        log_first = true;
                    }
                }
            }
            if log_first {
                hook_log!(
                    "[HOOK] UDP sock={} <- {} first reply received ({} bytes)",
                    s,
                    orig_remote,
                    copy_len
                );
            }
            return copy_len as i32;
        }
    }

    // Non-relay packet (e.g. local LAN peer): pass through raw
    let copy_len = recv_slice.len().min(len.max(0) as usize);
    if !buf.is_null() && copy_len > 0 {
        std::ptr::copy_nonoverlapping(recv_slice.as_ptr(), buf, copy_len);
    }
    if let Some(sa) = sender {
        write_sockaddr_out(sa, sock_family, from, fromlen);
    }
    copy_len as i32
}

unsafe extern "system" fn hook_send(s: SOCKET, buf: *const u8, len: i32, flags: i32) -> i32 {
    let conn_udp = socket_map()
        .lock()
        .get(&s)
        .and_then(|m| {
            m.connected_udp_target
                .clone()
                .map(|t| (t, m.family, m.udp_assoc.is_some()))
        });
    let Some((target, family, has_assoc)) = conn_udp else {
        return (real().send)(s, buf, len, flags);
    };

    let Some(proxy) = get_active_proxy() else {
        return (real().send)(s, buf, len, flags);
    };
    let r = real();
    if !has_assoc {
        match ensure_udp_assoc(s, proxy) {
            Ok(relay) => {
                if family == AF_INET6 {
                    let zero: i32 = 0;
                    let _ = (r.setsockopt)(
                        s,
                        IPPROTO_IPV6,
                        IPV6_V6ONLY,
                        (&zero as *const i32) as *const u8,
                        4,
                    );
                }
                let (relay_sa, relay_len) = std_to_sockaddr_storage(relay, family);
                let _ = (r.connect)(
                    s,
                    &relay_sa as *const SOCKADDR_STORAGE as *const SOCKADDR,
                    relay_len,
                );
                hook_log!("[HOOK] UDP(conn-send) sock={} -> {} (via {})", s, target, proxy);
            }
            Err(e) => {
                hook_log!("[HOOK] UDP(conn-send) sock={} -> {} assoc failed: {}", s, target, e);
                (r.wsa_set_last_error)(WSAECONNREFUSED);
                return SOCKET_ERROR;
            }
        }
    }

    let payload = if buf.is_null() || len <= 0 {
        &[][..]
    } else {
        std::slice::from_raw_parts(buf, len as usize)
    };
    let wrapped = encode_udp_datagram(&target, payload);
    let rc = (r.send)(s, wrapped.as_ptr(), wrapped.len() as i32, flags);
    if rc == SOCKET_ERROR {
        SOCKET_ERROR
    } else {
        len
    }
}

unsafe extern "system" fn hook_recv(s: SOCKET, buf: *mut u8, len: i32, flags: i32) -> i32 {
    let is_conn_udp = socket_map()
        .lock()
        .get(&s)
        .map(|m| m.connected_udp_target.is_some())
        .unwrap_or(false);
    if !is_conn_udp {
        return (real().recv)(s, buf, len, flags);
    }

    let cap = (len.max(0) as usize) + 300;
    let mut stack_buf = [0u8; 4096];
    let mut heap_buf = Vec::new();
    let scratch: &mut [u8] = if cap <= stack_buf.len() {
        &mut stack_buf[..cap]
    } else {
        heap_buf.resize(cap, 0);
        &mut heap_buf
    };

    let n = (real().recv)(s, scratch.as_mut_ptr(), scratch.len() as i32, flags);
    if n <= 0 {
        return n;
    }
    if let Some((_, payload)) = decode_udp_datagram(&scratch[..n as usize]) {
        let copy_len = payload.len().min(len.max(0) as usize);
        if !buf.is_null() && copy_len > 0 {
            std::ptr::copy_nonoverlapping(payload.as_ptr(), buf, copy_len);
        }
        return copy_len as i32;
    }
    let copy_len = (n as usize).min(len.max(0) as usize);
    if !buf.is_null() && copy_len > 0 {
        std::ptr::copy_nonoverlapping(scratch.as_ptr(), buf, copy_len);
    }
    copy_len as i32
}

unsafe extern "system" fn hook_getaddrinfo(
    node: *const c_char,
    service: *const c_char,
    hints: *const ADDRINFOA,
    res: *mut *mut ADDRINFOA,
) -> i32 {
    if node.is_null() || res.is_null() || get_active_proxy().is_none() {
        return (real().getaddrinfo)(node, service, hints, res);
    }
    if !hints.is_null() && ((*hints).ai_flags & (AI_NUMERICHOST as i32)) != 0 {
        return (real().getaddrinfo)(node, service, hints, res);
    }
    let Ok(host) = CStr::from_ptr(node).to_str() else {
        return (real().getaddrinfo)(node, service, hints, res);
    };
    if !should_fake_domain(host) {
        return (real().getaddrinfo)(node, service, hints, res);
    }

    let req_family = if hints.is_null() {
        0
    } else {
        (*hints).ai_family
    };
    let socktype = if hints.is_null() || (*hints).ai_socktype == 0 {
        SOCK_STREAM as i32
    } else {
        (*hints).ai_socktype
    };
    let protocol = if !hints.is_null() && (*hints).ai_protocol != 0 {
        (*hints).ai_protocol
    } else if socktype == SOCK_DGRAM as i32 {
        IPPROTO_UDP
    } else {
        IPPROTO_TCP
    };

    let svc = if service.is_null() {
        None
    } else {
        CStr::from_ptr(service).to_str().ok()
    };
    let port = parse_service_port(svc);

    let (fake_ip, family) = if req_family == AF_INET6 as i32 {
        (IpAddr::V6(alloc_fake_v6(host)), AF_INET6)
    } else if req_family == 0 || req_family == AF_INET as i32 {
        (IpAddr::V4(alloc_fake_v4(host)), AF_INET)
    } else {
        return WSAEPROTONOSUPPORT;
    };

    let (sa, sa_len) = std_to_sockaddr_storage(SocketAddr::new(fake_ip, port), family);
    let mut boxed = Box::new(SyntheticAddrInfoA {
        ai: zeroed(),
        sa,
    });
    let sa_ptr = &mut boxed.sa as *mut SOCKADDR_STORAGE as *mut SOCKADDR;
    boxed.ai.ai_family = family as i32;
    boxed.ai.ai_socktype = socktype;
    boxed.ai.ai_protocol = protocol;
    boxed.ai.ai_addrlen = sa_len as usize;
    boxed.ai.ai_addr = sa_ptr;
    boxed.ai.ai_canonname = null_mut();
    boxed.ai.ai_next = null_mut();

    let raw_ptr = Box::into_raw(boxed) as *mut ADDRINFOA;
    synthetic_ai_a().lock().insert(raw_ptr as usize);
    *res = raw_ptr;
    hook_log!("[HOOK] DNS(getaddrinfo): {} -> Fake-IP {}", host, fake_ip);
    0
}

unsafe extern "system" fn hook_freeaddrinfo(ai: *mut ADDRINFOA) {
    if ai.is_null() {
        return;
    }
    if synthetic_ai_a().lock().remove(&(ai as usize)) {
        drop(Box::from_raw(ai as *mut SyntheticAddrInfoA));
    } else {
        (real().freeaddrinfo)(ai);
    }
}

unsafe fn wide_ptr_to_string(p: *const u16) -> Option<String> {
    if p.is_null() {
        return None;
    }
    let mut len = 0usize;
    while *p.add(len) != 0 && len < 1024 {
        len += 1;
    }
    let slice = std::slice::from_raw_parts(p, len);
    Some(OsString::from_wide(slice).to_string_lossy().into_owned())
}

unsafe extern "system" fn hook_getaddrinfo_ex_w(
    p_name: *const u16,
    p_service_name: *const u16,
    dw_namespace: u32,
    lp_nsp_id: *const c_void,
    hints: *const ADDRINFOEXW,
    pp_result: *mut *mut ADDRINFOEXW,
    timeout: *const c_void,
    lp_overlapped: *mut OVERLAPPED,
    lp_completion_routine: *const c_void,
    lp_handle: *mut HANDLE,
) -> i32 {
    if p_name.is_null() || pp_result.is_null() || get_active_proxy().is_none() {
        return (real().getaddrinfo_ex_w)(
            p_name,
            p_service_name,
            dw_namespace,
            lp_nsp_id,
            hints,
            pp_result,
            timeout,
            lp_overlapped,
            lp_completion_routine,
            lp_handle,
        );
    }
    if !hints.is_null() && ((*hints).ai_flags & (AI_NUMERICHOST as i32)) != 0 {
        return (real().getaddrinfo_ex_w)(
            p_name,
            p_service_name,
            dw_namespace,
            lp_nsp_id,
            hints,
            pp_result,
            timeout,
            lp_overlapped,
            lp_completion_routine,
            lp_handle,
        );
    }
    let Some(host) = wide_ptr_to_string(p_name) else {
        return (real().getaddrinfo_ex_w)(
            p_name,
            p_service_name,
            dw_namespace,
            lp_nsp_id,
            hints,
            pp_result,
            timeout,
            lp_overlapped,
            lp_completion_routine,
            lp_handle,
        );
    };
    if !should_fake_domain(&host) {
        return (real().getaddrinfo_ex_w)(
            p_name,
            p_service_name,
            dw_namespace,
            lp_nsp_id,
            hints,
            pp_result,
            timeout,
            lp_overlapped,
            lp_completion_routine,
            lp_handle,
        );
    }

    let req_family = if hints.is_null() {
        0
    } else {
        (*hints).ai_family
    };
    let socktype = if hints.is_null() || (*hints).ai_socktype == 0 {
        SOCK_DGRAM as i32
    } else {
        (*hints).ai_socktype
    };
    let protocol = if !hints.is_null() && (*hints).ai_protocol != 0 {
        (*hints).ai_protocol
    } else if socktype == SOCK_STREAM as i32 {
        IPPROTO_TCP
    } else {
        IPPROTO_UDP
    };

    let svc = wide_ptr_to_string(p_service_name);
    let port = parse_service_port(svc.as_deref());

    let (fake_ip, family) = if req_family == AF_INET6 as i32 {
        (IpAddr::V6(alloc_fake_v6(&host)), AF_INET6)
    } else if req_family == 0 || req_family == AF_INET as i32 {
        (IpAddr::V4(alloc_fake_v4(&host)), AF_INET)
    } else {
        return WSAEPROTONOSUPPORT;
    };

    let (sa, sa_len) = std_to_sockaddr_storage(SocketAddr::new(fake_ip, port), family);
    let mut boxed = Box::new(SyntheticAddrInfoExW {
        ai: zeroed(),
        sa,
    });
    let sa_ptr = &mut boxed.sa as *mut SOCKADDR_STORAGE as *mut SOCKADDR;
    boxed.ai.ai_family = family as i32;
    boxed.ai.ai_socktype = socktype;
    boxed.ai.ai_protocol = protocol;
    boxed.ai.ai_addrlen = sa_len as usize;
    boxed.ai.ai_addr = sa_ptr;
    boxed.ai.ai_canonname = null_mut();
    boxed.ai.ai_blob = null_mut();
    boxed.ai.ai_bloblen = 0;
    boxed.ai.ai_provider = null_mut();
    boxed.ai.ai_next = null_mut();

    let raw_ptr = Box::into_raw(boxed) as *mut ADDRINFOEXW;
    synthetic_ai_ex_w().lock().insert(raw_ptr as usize);
    *pp_result = raw_ptr;
    if !lp_handle.is_null() {
        *lp_handle = null_mut();
    }
    let _ = null::<u8>();
    hook_log!(
        "[HOOK] DNS(GetAddrInfoExW): {} -> Fake-IP {} (async={})",
        host,
        fake_ip,
        !lp_completion_routine.is_null() || !lp_overlapped.is_null()
    );
    0 // NO_ERROR = synchronous completion per Microsoft GetAddrInfoExW contract
}

unsafe extern "system" fn hook_freeaddrinfo_ex_w(ai: *mut ADDRINFOEXW) {
    if ai.is_null() {
        return;
    }
    if synthetic_ai_ex_w().lock().remove(&(ai as usize)) {
        drop(Box::from_raw(ai as *mut SyntheticAddrInfoExW));
    } else {
        (real().freeaddrinfo_ex_w)(ai);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Networking::WinSock::{
        WSAStartup, WSAWaitForMultipleEvents, WSADATA, FD_READ,
    };

    #[test]
    fn live_winsock_socks5_tcp_and_udp_roundtrip_if_proxy_present() {
        let Some(proxy) = crate::proxy_cfg::read_windows_system_proxy() else {
            return;
        };
        unsafe {
            let mut wsa: WSADATA = zeroed();
            assert_eq!(WSAStartup(0x0202, &mut wsa), 0);
            let r = init_real_ws2().unwrap();

            // 1. Live SOCKS5 TCP CONNECT by domain (bypasses poisoned local DNS!)
            let tcp_s = (r.socket)(AF_INET as i32, SOCK_STREAM as i32, IPPROTO_TCP);
            assert_ne!(tcp_s, windows_sys::Win32::Networking::WinSock::INVALID_SOCKET);
            let target = Socks5Target::Domain("chatgpt.com".to_string(), 443);
            socks5_tcp_connect_on_socket(
                r.connect,
                r.send,
                r.recv,
                r.setsockopt,
                tcp_s,
                AF_INET,
                proxy,
                &target,
            )
            .expect("SOCKS5 TCP CONNECT chatgpt.com:443 via Clash Verge must succeed");
            (r.closesocket)(tcp_s);

            // 2. Live SOCKS5 UDP ASSOCIATE on a 0.0.0.0:0 socket with WSAEventSelect (exact SkydiveRTC pattern!)
            let udp_s = (r.socket)(AF_INET as i32, SOCK_DGRAM as i32, IPPROTO_UDP);
            assert_ne!(udp_s, windows_sys::Win32::Networking::WinSock::INVALID_SOCKET);
            let (any_sa, any_len) =
                std_to_sockaddr_storage(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0), AF_INET);
            assert_eq!(
                (r.bind)(udp_s, &any_sa as *const SOCKADDR_STORAGE as *const SOCKADDR, any_len),
                0
            );
            let h_ev = windows_sys::Win32::Networking::WinSock::WSACreateEvent();
            let h_ev_handle = h_ev as HANDLE;
            assert_eq!((r.wsa_event_select)(udp_s, h_ev_handle, FD_READ as i32), 0);

            let (ctrl, relay) = socks5_udp_associate(
                r.socket,
                r.closesocket,
                r.connect,
                r.send,
                r.recv,
                r.setsockopt,
                proxy,
            )
            .expect("SOCKS5 UDP ASSOCIATE must succeed");

            // Send a minimal DNS A query for "example.com" to 1.1.1.1:53 over SOCKS5 UDP
            let dns_query: [u8; 29] = [
                0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
                0x00, 0x01, 0x00, 0x01,
            ];
            let wrapped = encode_udp_datagram(
                &Socks5Target::Socket("1.1.1.1:53".parse().unwrap()),
                &dns_query,
            );
            let (rel_sa, rel_len) = std_to_sockaddr_storage(relay, AF_INET);
            let sent = (r.sendto)(
                udp_s,
                wrapped.as_ptr(),
                wrapped.len() as i32,
                0,
                &rel_sa as *const SOCKADDR_STORAGE as *const SOCKADDR,
                rel_len,
            );
            assert_eq!(sent, wrapped.len() as i32);

            let wait = WSAWaitForMultipleEvents(1, &h_ev_handle, 0, 5000, 0);
            assert_eq!(wait, 0, "Expected WSAEventSelect FD_READ within 5s");

            let mut rx_buf = [0u8; 1024];
            let mut from_sa: SOCKADDR_STORAGE = zeroed();
            let mut from_len = size_of::<SOCKADDR_STORAGE>() as i32;
            let got = (r.recvfrom)(
                udp_s,
                rx_buf.as_mut_ptr(),
                rx_buf.len() as i32,
                0,
                &mut from_sa as *mut SOCKADDR_STORAGE as *mut SOCKADDR,
                &mut from_len,
            );
            assert!(got > 12, "Expected SOCKS5 UDP DNS reply, got {}", got);
            let (orig_src, dns_resp) = decode_udp_datagram(&rx_buf[..got as usize]).unwrap();
            assert_eq!(orig_src, "1.1.1.1:53".parse().unwrap());
            assert_eq!(&dns_resp[0..2], &[0x12, 0x34], "DNS transaction ID must match");

            windows_sys::Win32::Networking::WinSock::WSACloseEvent(h_ev);
            (r.closesocket)(udp_s);
            (r.closesocket)(ctrl);
        }
    }
}
