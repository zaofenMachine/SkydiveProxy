mod fakeip;
mod hooks;
mod iat;
mod logpipe;
mod proxy_cfg;
mod socks5;

use std::ffi::c_void;
use windows_sys::Win32::Foundation::{BOOL, HMODULE, TRUE};
use windows_sys::Win32::System::LibraryLoader::DisableThreadLibraryCalls;
use windows_sys::Win32::System::SystemServices::DLL_PROCESS_ATTACH;
use windows_sys::Win32::System::Threading::GetCurrentProcessId;

#[no_mangle]
pub extern "system" fn skydive_hook_version() -> u32 {
    2
}

#[no_mangle]
#[allow(non_snake_case)]
pub unsafe extern "system" fn DllMain(
    hinst_dll: HMODULE,
    fdw_reason: u32,
    _lpv_reserved: *mut c_void,
) -> BOOL {
    if fdw_reason == DLL_PROCESS_ATTACH {
        DisableThreadLibraryCalls(hinst_dll);
        proxy_cfg::set_dll_hmodule(hinst_dll);

        let install_res = hooks::install_all_hooks();
        let pid = GetCurrentProcessId();

        // Spawn a tiny one-shot thread to log startup banner outside Windows Loader Lock
        let _ = std::thread::spawn(move || {
            let proxy = proxy_cfg::get_active_proxy();
            match install_res {
                Ok(summary) => {
                    hook_log!(
                        "[HOOK] skydive_hook.dll 已加载 (PID={}, proxy={:?}) | IAT: {}",
                        pid,
                        proxy,
                        summary
                    );
                }
                Err(e) => {
                    hook_log!("[HOOK] skydive_hook.dll IAT 安装失败 (PID={}): {}", pid, e);
                }
            }
        });
    }
    TRUE
}
