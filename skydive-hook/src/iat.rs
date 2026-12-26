use std::ffi::{c_char, CStr};
use std::ptr::null;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Memory::{VirtualProtect, PAGE_PROTECTION_FLAGS, PAGE_READWRITE};

const IMAGE_DOS_SIGNATURE: u16 = 0x5A4D; // "MZ"
const IMAGE_NT_SIGNATURE: u32 = 0x0000_4550; // "PE\0\0"
const IMAGE_NT_OPTIONAL_HDR64_MAGIC: u16 = 0x020B;

#[repr(C)]
struct ImageImportDescriptor {
    original_first_thunk: u32,
    time_date_stamp: u32,
    forwarder_chain: u32,
    name: u32,
    first_thunk: u32,
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Patches all IAT slots for `target_dll` (e.g. `"ws2_32.dll"` or `"winhttp.dll"`) inside
/// `module_name` (`None` = main process executable) whose resolved address matches
/// an entry in `replacements` `(original_addr, hook_addr, fn_name)`.
/// Works identically for both named imports and ordinal-only imports (like SkydiveRTC.dll).
pub unsafe fn patch_module_iat(
    module_name: Option<&str>,
    target_dll: &str,
    replacements: &[(usize, usize, &'static str)],
) -> Result<(usize, Vec<&'static str>), String> {
    let label = module_name.unwrap_or("<main-exe>");
    let hmod = match module_name {
        Some(m) => {
            let wmod = to_wide_null(m);
            GetModuleHandleW(wmod.as_ptr())
        }
        None => GetModuleHandleW(null()),
    };
    if hmod.is_null() {
        return Err(format!("module {} not loaded", label));
    }

    let base = hmod as usize;
    let dos_magic = *(base as *const u16);
    if dos_magic != IMAGE_DOS_SIGNATURE {
        return Err(format!("{}: invalid DOS signature", label));
    }
    let e_lfanew = *((base + 0x3C) as *const i32);
    if e_lfanew <= 0 {
        return Err(format!("{}: invalid e_lfanew", label));
    }
    let nt_base = base + e_lfanew as usize;
    let nt_sig = *(nt_base as *const u32);
    if nt_sig != IMAGE_NT_SIGNATURE {
        return Err(format!("{}: invalid NT signature", label));
    }
    let opt_magic = *((nt_base + 24) as *const u16);
    if opt_magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC {
        return Err(format!("{}: not PE32+ (x64)", label));
    }

    // DataDirectory[1] (IMAGE_DIRECTORY_ENTRY_IMPORT) is at OptionalHeader + 112 + 8 = nt_base + 24 + 120
    let import_rva = *((nt_base + 24 + 120) as *const u32);
    let import_size = *((nt_base + 24 + 124) as *const u32);
    if import_rva == 0 || import_size == 0 {
        return Ok((0, Vec::new()));
    }

    let mut desc_ptr = (base + import_rva as usize) as *const ImageImportDescriptor;
    let mut patched = 0usize;
    let mut patched_names = Vec::new();

    loop {
        let desc = &*desc_ptr;
        if desc.name == 0 || desc.first_thunk == 0 {
            break;
        }
        let dll_name_ptr = (base + desc.name as usize) as *const c_char;
        let dll_name = CStr::from_ptr(dll_name_ptr).to_string_lossy();
        if dll_name.eq_ignore_ascii_case(target_dll) {
            let mut thunk_ptr = (base + desc.first_thunk as usize) as *mut usize;
            while *thunk_ptr != 0 {
                let current_fn = *thunk_ptr;
                if let Some(&(_, hook_fn, name)) =
                    replacements.iter().find(|&&(orig, _, _)| orig == current_fn)
                {
                    let mut old_prot: PAGE_PROTECTION_FLAGS = 0;
                    if VirtualProtect(
                        thunk_ptr as *const _,
                        std::mem::size_of::<usize>(),
                        PAGE_READWRITE,
                        &mut old_prot,
                    ) != 0
                    {
                        std::ptr::write_volatile(thunk_ptr, hook_fn);
                        let mut dummy: PAGE_PROTECTION_FLAGS = 0;
                        VirtualProtect(
                            thunk_ptr as *const _,
                            std::mem::size_of::<usize>(),
                            old_prot,
                            &mut dummy,
                        );
                        patched += 1;
                        patched_names.push(name);
                    }
                }
                thunk_ptr = thunk_ptr.add(1);
            }
        }
        desc_ptr = desc_ptr.add(1);
    }

    Ok((patched, patched_names))
}
