use anyhow::{bail, Context, Result};
use std::ffi::{c_void, OsString};
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tracing::{debug, info, warn};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE,
    WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_WRITE, OPEN_EXISTING,
    PIPE_ACCESS_INBOUND,
};
use windows_sys::Win32::System::Diagnostics::Debug::WriteProcessMemory;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, MODULEENTRY32W, TH32CS_SNAPMODULE,
    TH32CS_SNAPMODULE32,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Memory::{
    VirtualAllocEx, VirtualFreeEx, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE,
    PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    CreateRemoteThread, GetExitCodeThread, OpenProcess, WaitForSingleObject,
    PROCESS_CREATE_THREAD, PROCESS_QUERY_INFORMATION, PROCESS_VM_OPERATION, PROCESS_VM_READ,
    PROCESS_VM_WRITE,
};

pub const LOG_PIPE_NAME: &str = r"\\.\pipe\skydive-proxy-log";

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn find_hook_dll() -> Result<PathBuf> {
    let exe = std::env::current_exe().context("Cannot determine current exe path")?;
    let dir = exe.parent().context("Cannot determine exe directory")?;
    let dll = dir.join("skydive_hook.dll");
    if !dll.exists() {
        bail!(
            "未找到 {}，请先执行 cargo build --release --workspace",
            dll.display()
        );
    }
    Ok(dll)
}

pub fn is_module_loaded(pid: u32, dll_basename: &str) -> bool {
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return false;
        }
        let mut me: MODULEENTRY32W = std::mem::zeroed();
        me.dwSize = std::mem::size_of::<MODULEENTRY32W>() as u32;
        let mut found = false;
        if Module32FirstW(snap, &mut me) != 0 {
            loop {
                let end = me
                    .szModule
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(me.szModule.len());
                let name = OsString::from_wide(&me.szModule[..end])
                    .to_string_lossy()
                    .into_owned();
                if name.eq_ignore_ascii_case(dll_basename) {
                    found = true;
                    break;
                }
                if Module32NextW(snap, &mut me) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
        found
    }
}

pub fn inject_dll(pid: u32, dll_path: &Path) -> Result<()> {
    let wide_path: Vec<u16> = dll_path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let byte_len = wide_path.len() * std::mem::size_of::<u16>();

    unsafe {
        let proc = OpenProcess(
            PROCESS_CREATE_THREAD
                | PROCESS_QUERY_INFORMATION
                | PROCESS_VM_OPERATION
                | PROCESS_VM_WRITE
                | PROCESS_VM_READ,
            0,
            pid,
        );
        if proc.is_null() {
            bail!(
                "OpenProcess(PID={}) failed: {}",
                pid,
                io::Error::last_os_error()
            );
        }

        let remote_mem = VirtualAllocEx(
            proc,
            null(),
            byte_len,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        );
        if remote_mem.is_null() {
            let err = io::Error::last_os_error();
            CloseHandle(proc);
            bail!("VirtualAllocEx(PID={}) failed: {}", pid, err);
        }

        let mut written: usize = 0;
        let write_ok = WriteProcessMemory(
            proc,
            remote_mem,
            wide_path.as_ptr() as *const c_void,
            byte_len,
            &mut written,
        );
        if write_ok == 0 {
            let err = io::Error::last_os_error();
            VirtualFreeEx(proc, remote_mem, 0, MEM_RELEASE);
            CloseHandle(proc);
            bail!("WriteProcessMemory(PID={}) failed: {}", pid, err);
        }

        let w_k32 = to_wide_null("kernel32.dll");
        let h_k32 = GetModuleHandleW(w_k32.as_ptr());
        let load_lib = GetProcAddress(h_k32, b"LoadLibraryW\0".as_ptr());
        let Some(load_lib_fn) = load_lib else {
            VirtualFreeEx(proc, remote_mem, 0, MEM_RELEASE);
            CloseHandle(proc);
            bail!("GetProcAddress(LoadLibraryW) failed");
        };

        let start_routine: unsafe extern "system" fn(*mut c_void) -> u32 =
            std::mem::transmute(load_lib_fn);
        let thread = CreateRemoteThread(
            proc,
            null(),
            0,
            Some(start_routine),
            remote_mem,
            0,
            null_mut(),
        );
        if thread.is_null() {
            let err = io::Error::last_os_error();
            VirtualFreeEx(proc, remote_mem, 0, MEM_RELEASE);
            CloseHandle(proc);
            bail!("CreateRemoteThread(PID={}) failed: {}", pid, err);
        }

        let wait_res = WaitForSingleObject(thread, 5000);
        let mut exit_code: u32 = 0;
        let got_exit = GetExitCodeThread(thread, &mut exit_code) != 0;

        CloseHandle(thread);
        VirtualFreeEx(proc, remote_mem, 0, MEM_RELEASE);
        CloseHandle(proc);

        if wait_res != WAIT_OBJECT_0 {
            bail!(
                "LoadLibraryW remote thread timed out or failed (wait={})",
                wait_res
            );
        }
        if got_exit && exit_code == 0 {
            // Note: on x64, HMODULE is 64-bit so lower 32 bits could theoretically be 0,
            // double-check via ToolHelp32 module snapshot!
            let dll_name = dll_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("skydive_hook.dll");
            if !is_module_loaded(pid, dll_name) {
                bail!("LoadLibraryW returned NULL in PID {} (DLL failed to load)", pid);
            }
        }
    }
    Ok(())
}

/// Starts a multi-client Named Pipe server receiving real-time logs from `skydive_hook.dll`
/// running inside `Skydive.exe` (including `uiAccess="true"` processes).
pub fn start_log_pipe_server(shutdown: Arc<AtomicBool>) -> Result<std::thread::JoinHandle<()>> {
    let handle = std::thread::Builder::new()
        .name("hook-log-pipe".to_string())
        .spawn(move || {
            let w_pipe = to_wide_null(LOG_PIPE_NAME);
            // Permissive local DACL + Low Mandatory Label so Skydive.exe (Medium+UIAccess) can write
            let sddl = to_wide_null("D:(A;;GRGW;;;WD)S:(ML;;NW;;;LW)");

            while !shutdown.load(Ordering::Relaxed) {
                let mut sd: *mut c_void = null_mut();
                let mut sa = SECURITY_ATTRIBUTES {
                    nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                    lpSecurityDescriptor: null_mut(),
                    bInheritHandle: 0,
                };
                let has_sd = unsafe {
                    ConvertStringSecurityDescriptorToSecurityDescriptorW(
                        sddl.as_ptr(),
                        SDDL_REVISION_1,
                        &mut sd,
                        null_mut(),
                    ) != 0
                };
                if has_sd {
                    sa.lpSecurityDescriptor = sd;
                }

                let pipe = unsafe {
                    CreateNamedPipeW(
                        w_pipe.as_ptr(),
                        PIPE_ACCESS_INBOUND,
                        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                        PIPE_UNLIMITED_INSTANCES,
                        4096,
                        16384,
                        0,
                        if has_sd { &sa } else { null() },
                    )
                };

                if has_sd && !sd.is_null() {
                    unsafe {
                        LocalFree(sd);
                    }
                }

                if pipe == INVALID_HANDLE_VALUE || pipe.is_null() {
                    warn!("CreateNamedPipeW failed: {}", io::Error::last_os_error());
                    std::thread::sleep(std::time::Duration::from_millis(500));
                    continue;
                }

                let connected = unsafe {
                    let ok = ConnectNamedPipe(pipe, null_mut());
                    ok != 0 || GetLastError() == ERROR_PIPE_CONNECTED
                };

                if !connected || shutdown.load(Ordering::Relaxed) {
                    unsafe {
                        DisconnectNamedPipe(pipe);
                        CloseHandle(pipe);
                    }
                    if shutdown.load(Ordering::Relaxed) {
                        break;
                    }
                    continue;
                }

                // Spawn reader for this connected Skydive.exe instance
                let pipe_raw = pipe as usize;
                let _ = std::thread::Builder::new()
                    .name("hook-log-client".to_string())
                    .spawn(move || {
                        read_pipe_client(pipe_raw as HANDLE);
                    });
            }
        })?;
    Ok(handle)
}

pub fn wake_log_pipe_for_shutdown() {
    let w_pipe = to_wide_null(LOG_PIPE_NAME);
    unsafe {
        let h = CreateFileW(
            w_pipe.as_ptr(),
            FILE_GENERIC_WRITE,
            0,
            null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        );
        if h != INVALID_HANDLE_VALUE && !h.is_null() {
            CloseHandle(h);
        }
    }
}

fn read_pipe_client(pipe: HANDLE) {
    let mut buf = [0u8; 4096];
    let mut pending = String::new();
    loop {
        let mut read_len: u32 = 0;
        let ok = unsafe { ReadFile(pipe, buf.as_mut_ptr(), buf.len() as u32, &mut read_len, null_mut()) };
        if ok == 0 || read_len == 0 {
            break;
        }
        let chunk = String::from_utf8_lossy(&buf[..read_len as usize]);
        pending.push_str(&chunk);
        while let Some(pos) = pending.find('\n') {
            let line = pending[..pos].trim_end_matches('\r');
            if !line.is_empty() {
                info!("{}", line);
            }
            pending.drain(..=pos);
        }
    }
    let rem = pending.trim();
    if !rem.is_empty() {
        info!("{}", rem);
    }
    unsafe {
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
    }
    debug!("Hook log pipe client disconnected");
}
