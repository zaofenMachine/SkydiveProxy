use crate::packet::{IPPROTO_TCP, IPPROTO_UDP};
use parking_lot::{Mutex, RwLock};
use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::Path;
use std::ptr::null_mut;
use std::time::{Duration, Instant};
use tracing::{debug, trace};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_INSUFFICIENT_BUFFER, INVALID_HANDLE_VALUE, NO_ERROR,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
    MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID,
    MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcessId, OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
};

#[derive(Debug, Clone)]
struct PidEntry {
    name: String,
    is_target: bool,
    checked_at: Instant,
}

#[derive(Debug, Clone, Copy)]
struct PortOwner {
    pid: u32,
    is_target: bool,
    updated_at: Instant,
}

pub struct ProcessTracker {
    targets: HashSet<String>,
    self_pid: u32,
    pid_cache: RwLock<HashMap<u32, PidEntry>>,
    port_owners: RwLock<HashMap<(u8, u16), PortOwner>>,
    last_tcp_refresh: Mutex<Instant>,
    last_udp_refresh: Mutex<Instant>,
}

impl ProcessTracker {
    pub fn new(target_names: &[String]) -> Self {
        let targets: HashSet<String> = target_names
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        let self_pid = unsafe { GetCurrentProcessId() };
        let past = Instant::now() - Duration::from_secs(60);
        Self {
            targets,
            self_pid,
            pid_cache: RwLock::new(HashMap::new()),
            port_owners: RwLock::new(HashMap::new()),
            last_tcp_refresh: Mutex::new(past),
            last_udp_refresh: Mutex::new(past),
        }
    }

    pub fn is_target_name(&self, exe_name: &str) -> bool {
        self.targets.contains(&exe_name.to_ascii_lowercase())
    }

    /// Resolves PID to `(basename, is_target)` with caching.
    pub fn resolve_pid(&self, pid: u32) -> (String, bool) {
        if pid == 0 || pid == 4 || pid == self.self_pid {
            return (String::new(), false);
        }

        let now = Instant::now();
        {
            let cache = self.pid_cache.read();
            if let Some(entry) = cache.get(&pid) {
                if now.duration_since(entry.checked_at) < Duration::from_secs(15) {
                    return (entry.name.clone(), entry.is_target);
                }
            }
        }

        let name = query_process_basename(pid).unwrap_or_default();
        let is_target = !name.is_empty() && self.is_target_name(&name);

        {
            let mut cache = self.pid_cache.write();
            if cache.len() > 4096 {
                cache.retain(|_, v| now.duration_since(v.checked_at) < Duration::from_secs(30));
            }
            cache.insert(
                pid,
                PidEntry {
                    name: name.clone(),
                    is_target,
                    checked_at: now,
                },
            );
        }

        (name, is_target)
    }

    /// Called by `WINDIVERT_LAYER_SOCKET` listener thread on BIND / CONNECT / LISTEN / ACCEPT.
    /// Returns `true` if this event belongs to a target process.
    pub fn on_socket_open(&self, proto: u8, local_port: u16, pid: u32) -> bool {
        if local_port == 0 || (proto != IPPROTO_TCP && proto != IPPROTO_UDP) {
            return false;
        }
        let (name, is_target) = self.resolve_pid(pid);
        let now = Instant::now();

        let mut owners = self.port_owners.write();
        if owners.len() > 32768 {
            owners.retain(|_, v| now.duration_since(v.updated_at) < Duration::from_secs(300));
        }
        // If two sockets briefly overlap on the same port (e.g. dual-stack or reuse),
        // don't accidentally downgrade an active target port with a non-target bind from same tick.
        let key = (proto, local_port);
        owners.insert(
            key,
            PortOwner {
                pid,
                is_target,
                updated_at: now,
            },
        );

        if is_target {
            debug!(
                "Socket track: {} (PID {}) bound/connected proto={} local_port={}",
                name, pid, proto, local_port
            );
        }
        is_target
    }

    /// Called by `WINDIVERT_LAYER_SOCKET` listener thread on CLOSE.
    pub fn on_socket_close(&self, proto: u8, local_port: u16, pid: u32) {
        if local_port == 0 {
            return;
        }
        let mut owners = self.port_owners.write();
        if let Some(&existing) = owners.get(&(proto, local_port)) {
            if existing.pid == pid {
                owners.remove(&(proto, local_port));
                if existing.is_target {
                    trace!(
                        "Socket close: PID {} proto={} local_port={}",
                        pid,
                        proto,
                        local_port
                    );
                }
            }
        }
    }

    /// Fast hot-path check called on every captured outbound packet.
    /// Falls back to `iphlpapi` table snapshot if `SOCKET` layer event hasn't arrived yet.
    pub fn is_target_port(&self, proto: u8, local_port: u16) -> bool {
        if local_port == 0 {
            return false;
        }
        let key = (proto, local_port);
        {
            let owners = self.port_owners.read();
            if let Some(owner) = owners.get(&key) {
                return owner.is_target;
            }
        }

        // Cache miss: refresh from Windows IP Helper API (rate-limited to avoid storms)
        let should_refresh = match proto {
            IPPROTO_TCP => {
                let mut last = self.last_tcp_refresh.lock();
                if last.elapsed() >= Duration::from_millis(15) {
                    *last = Instant::now();
                    true
                } else {
                    false
                }
            }
            IPPROTO_UDP => {
                let mut last = self.last_udp_refresh.lock();
                if last.elapsed() >= Duration::from_millis(15) {
                    *last = Instant::now();
                    true
                } else {
                    false
                }
            }
            _ => false,
        };

        if should_refresh {
            match proto {
                IPPROTO_TCP => self.refresh_tcp_table(),
                IPPROTO_UDP => self.refresh_udp_table(),
                _ => {}
            }
        }

        let owners = self.port_owners.read();
        owners.get(&key).map(|o| o.is_target).unwrap_or(false)
    }

    pub fn seed_all_tables(&self) {
        self.refresh_tcp_table();
        self.refresh_udp_table();
    }

    fn refresh_tcp_table(&self) {
        let mut entries = Vec::new();
        collect_tcp4_owners(&mut entries);
        collect_tcp6_owners(&mut entries);
        self.apply_table_entries(IPPROTO_TCP, &entries);
    }

    fn refresh_udp_table(&self) {
        let mut entries = Vec::new();
        collect_udp4_owners(&mut entries);
        collect_udp6_owners(&mut entries);
        self.apply_table_entries(IPPROTO_UDP, &entries);
    }

    fn apply_table_entries(&self, proto: u8, entries: &[(u16, u32)]) {
        let now = Instant::now();
        let mut resolved: Vec<(u16, u32, bool)> = Vec::with_capacity(entries.len());
        for &(port, pid) in entries {
            if port == 0 {
                continue;
            }
            let (_, is_target) = self.resolve_pid(pid);
            resolved.push((port, pid, is_target));
        }

        let mut owners = self.port_owners.write();
        for (port, pid, is_target) in resolved {
            let key = (proto, port);
            // If multiple entries exist on same port (e.g. wildcard + specific), target wins
            match owners.get(&key) {
                Some(existing) if existing.is_target && !is_target && existing.updated_at == now => {
                    continue;
                }
                _ => {
                    owners.insert(
                        key,
                        PortOwner {
                            pid,
                            is_target,
                            updated_at: now,
                        },
                    );
                }
            }
        }
    }

    /// Scans running processes via ToolHelp32 to find any matching target processes.
    pub fn scan_running_targets(&self) -> Vec<(u32, String)> {
        let mut found = Vec::new();
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == INVALID_HANDLE_VALUE || snap.is_null() {
                return found;
            }
            let mut pe: PROCESSENTRY32W = std::mem::zeroed();
            pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            if Process32FirstW(snap, &mut pe) != 0 {
                loop {
                    let pid = pe.th32ProcessID;
                    if pid != self.self_pid {
                        let end = pe
                            .szExeFile
                            .iter()
                            .position(|&c| c == 0)
                            .unwrap_or(pe.szExeFile.len());
                        let name = OsString::from_wide(&pe.szExeFile[..end])
                            .to_string_lossy()
                            .into_owned();
                        if self.is_target_name(&name) {
                            found.push((pid, name));
                        }
                    }
                    if Process32NextW(snap, &mut pe) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
        }
        found
    }
}

fn query_process_basename(pid: u32) -> Option<String> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut buf = [0u16; 512];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len);
        CloseHandle(handle);
        if ok == 0 || len == 0 {
            return None;
        }
        let full = OsString::from_wide(&buf[..len as usize]);
        let basename = Path::new(&full)
            .file_name()?
            .to_string_lossy()
            .into_owned();
        Some(basename)
    }
}

#[inline]
fn mib_port_to_host(dw_port: u32) -> u16 {
    u16::from_be((dw_port & 0xFFFF) as u16)
}

fn collect_tcp4_owners(out: &mut Vec<(u16, u32)>) {
    unsafe {
        let mut size: u32 = 0;
        let ret = GetExtendedTcpTable(
            null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if ret != ERROR_INSUFFICIENT_BUFFER || size == 0 {
            return;
        }
        let mut buf = vec![0u8; size as usize + 1024];
        let mut actual_size = buf.len() as u32;
        if GetExtendedTcpTable(
            buf.as_mut_ptr() as *mut _,
            &mut actual_size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        ) != NO_ERROR
        {
            return;
        }
        let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
        let count = table.dwNumEntries as usize;
        let rows_ptr = table.table.as_ptr();
        let max_rows = (buf.len().saturating_sub(4)) / std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
        for i in 0..count.min(max_rows) {
            let row = &*rows_ptr.add(i);
            out.push((mib_port_to_host(row.dwLocalPort), row.dwOwningPid));
        }
    }
}

fn collect_tcp6_owners(out: &mut Vec<(u16, u32)>) {
    unsafe {
        let mut size: u32 = 0;
        let ret = GetExtendedTcpTable(
            null_mut(),
            &mut size,
            0,
            AF_INET6 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if ret != ERROR_INSUFFICIENT_BUFFER || size == 0 {
            return;
        }
        let mut buf = vec![0u8; size as usize + 1024];
        let mut actual_size = buf.len() as u32;
        if GetExtendedTcpTable(
            buf.as_mut_ptr() as *mut _,
            &mut actual_size,
            0,
            AF_INET6 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        ) != NO_ERROR
        {
            return;
        }
        let table = &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID);
        let count = table.dwNumEntries as usize;
        let rows_ptr = table.table.as_ptr();
        let max_rows = (buf.len().saturating_sub(4)) / std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>();
        for i in 0..count.min(max_rows) {
            let row = &*rows_ptr.add(i);
            out.push((mib_port_to_host(row.dwLocalPort), row.dwOwningPid));
        }
    }
}

fn collect_udp4_owners(out: &mut Vec<(u16, u32)>) {
    unsafe {
        let mut size: u32 = 0;
        let ret = GetExtendedUdpTable(
            null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if ret != ERROR_INSUFFICIENT_BUFFER || size == 0 {
            return;
        }
        let mut buf = vec![0u8; size as usize + 1024];
        let mut actual_size = buf.len() as u32;
        if GetExtendedUdpTable(
            buf.as_mut_ptr() as *mut _,
            &mut actual_size,
            0,
            AF_INET as u32,
            UDP_TABLE_OWNER_PID,
            0,
        ) != NO_ERROR
        {
            return;
        }
        let table = &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
        let count = table.dwNumEntries as usize;
        let rows_ptr = table.table.as_ptr();
        let max_rows = (buf.len().saturating_sub(4)) / std::mem::size_of::<MIB_UDPROW_OWNER_PID>();
        for i in 0..count.min(max_rows) {
            let row = &*rows_ptr.add(i);
            out.push((mib_port_to_host(row.dwLocalPort), row.dwOwningPid));
        }
    }
}

fn collect_udp6_owners(out: &mut Vec<(u16, u32)>) {
    unsafe {
        let mut size: u32 = 0;
        let ret = GetExtendedUdpTable(
            null_mut(),
            &mut size,
            0,
            AF_INET6 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if ret != ERROR_INSUFFICIENT_BUFFER || size == 0 {
            return;
        }
        let mut buf = vec![0u8; size as usize + 1024];
        let mut actual_size = buf.len() as u32;
        if GetExtendedUdpTable(
            buf.as_mut_ptr() as *mut _,
            &mut actual_size,
            0,
            AF_INET6 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        ) != NO_ERROR
        {
            return;
        }
        let table = &*(buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID);
        let count = table.dwNumEntries as usize;
        let rows_ptr = table.table.as_ptr();
        let max_rows = (buf.len().saturating_sub(4)) / std::mem::size_of::<MIB_UDP6ROW_OWNER_PID>();
        for i in 0..count.min(max_rows) {
            let row = &*rows_ptr.add(i);
            out.push((mib_port_to_host(row.dwLocalPort), row.dwOwningPid));
        }
    }
}
