use parking_lot::Mutex;
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, WriteFile, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_WRITE, OPEN_EXISTING,
};

pub const LOG_PIPE_NAME: &str = r"\\.\pipe\skydive-proxy-log";

struct PipeState {
    handle: HANDLE,
    last_attempt: Option<Instant>,
}

unsafe impl Send for PipeState {}

static PIPE: Mutex<PipeState> = Mutex::new(PipeState {
    handle: INVALID_HANDLE_VALUE,
    last_attempt: None,
});

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn log_line(msg: &str) {
    let mut line = String::with_capacity(msg.len() + 2);
    line.push_str(msg);
    if !line.ends_with('\n') {
        line.push('\n');
    }

    let mut state = PIPE.lock();
    if state.handle == INVALID_HANDLE_VALUE {
        if let Some(last) = state.last_attempt {
            if last.elapsed() < Duration::from_secs(2) {
                return;
            }
        }
        state.last_attempt = Some(Instant::now());
        let wname = to_wide_null(LOG_PIPE_NAME);
        let h = unsafe {
            CreateFileW(
                wname.as_ptr(),
                FILE_GENERIC_WRITE,
                0,
                null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE || h.is_null() {
            return;
        }
        state.handle = h;
    }

    let bytes = line.as_bytes();
    let mut written: u32 = 0;
    let ok = unsafe {
        WriteFile(
            state.handle,
            bytes.as_ptr(),
            bytes.len() as u32,
            &mut written,
            null_mut(),
        )
    };
    if ok == 0 {
        unsafe {
            CloseHandle(state.handle);
        }
        state.handle = INVALID_HANDLE_VALUE;
    }
}

#[macro_export]
macro_rules! hook_log {
    ($($arg:tt)*) => {
        $crate::logpipe::log_line(&format!($($arg)*))
    };
}
