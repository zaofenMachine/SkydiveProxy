#![allow(dead_code)]

use anyhow::{bail, Result};
use std::ffi::{c_char, c_void, CStr, CString};
use std::io;
use std::mem::zeroed;
use std::ptr::{null, null_mut};

pub type HANDLE = *mut c_void;
pub const INVALID_HANDLE_VALUE: HANDLE = (-1isize) as HANDLE;

pub const WINDIVERT_LAYER_NETWORK: i32 = 0;
pub const WINDIVERT_LAYER_NETWORK_FORWARD: i32 = 1;
pub const WINDIVERT_LAYER_FLOW: i32 = 2;
pub const WINDIVERT_LAYER_SOCKET: i32 = 3;
pub const WINDIVERT_LAYER_REFLECT: i32 = 4;

pub const WINDIVERT_EVENT_NETWORK_PACKET: u8 = 0;
pub const WINDIVERT_EVENT_FLOW_ESTABLISHED: u8 = 1;
pub const WINDIVERT_EVENT_FLOW_DELETED: u8 = 2;
pub const WINDIVERT_EVENT_SOCKET_BIND: u8 = 3;
pub const WINDIVERT_EVENT_SOCKET_CONNECT: u8 = 4;
pub const WINDIVERT_EVENT_SOCKET_LISTEN: u8 = 5;
pub const WINDIVERT_EVENT_SOCKET_ACCEPT: u8 = 6;
pub const WINDIVERT_EVENT_SOCKET_CLOSE: u8 = 7;

pub const WINDIVERT_FLAG_SNIFF: u64 = 0x0001;
pub const WINDIVERT_FLAG_DROP: u64 = 0x0002;
pub const WINDIVERT_FLAG_RECV_ONLY: u64 = 0x0004;
pub const WINDIVERT_FLAG_SEND_ONLY: u64 = 0x0008;
pub const WINDIVERT_FLAG_NO_INSTALL: u64 = 0x0010;
pub const WINDIVERT_FLAG_FRAGMENTS: u64 = 0x0020;

pub const WINDIVERT_PARAM_QUEUE_LENGTH: i32 = 0;
pub const WINDIVERT_PARAM_QUEUE_TIME: i32 = 1;
pub const WINDIVERT_PARAM_QUEUE_SIZE: i32 = 2;

pub const WINDIVERT_SHUTDOWN_RECV: i32 = 1;
pub const WINDIVERT_SHUTDOWN_SEND: i32 = 2;
pub const WINDIVERT_SHUTDOWN_BOTH: i32 = 3;

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct WinDivertDataNetwork {
    pub if_idx: u32,
    pub sub_if_idx: u32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct WinDivertDataSocket {
    pub endpoint_id: u64,
    pub parent_endpoint_id: u64,
    pub process_id: u32,
    pub local_addr: [u32; 4],
    pub remote_addr: [u32; 4],
    pub local_port: u16,  // Host byte order in WinDivert 2.2 SOCKET layer
    pub remote_port: u16, // Host byte order in WinDivert 2.2 SOCKET layer
    pub protocol: u8,
    pub _pad: [u8; 7],
}

#[repr(C)]
#[derive(Copy, Clone)]
pub union WinDivertAddressData {
    pub network: WinDivertDataNetwork,
    pub socket: WinDivertDataSocket,
    pub reserved: [u8; 64],
}

/// Exact ABI match for `WINDIVERT_ADDRESS` in WinDivert 2.2.2 (`windivert.h`).
#[repr(C)]
#[derive(Copy, Clone)]
pub struct WinDivertAddress {
    pub timestamp: i64,
    pub flags: u32,
    pub reserved2: u32,
    pub data: WinDivertAddressData,
}

impl Default for WinDivertAddress {
    fn default() -> Self {
        unsafe { zeroed() }
    }
}

impl WinDivertAddress {
    #[inline]
    pub fn layer(&self) -> u8 {
        (self.flags & 0xFF) as u8
    }

    #[inline]
    pub fn set_layer(&mut self, layer: u8) {
        self.flags = (self.flags & !0xFF) | (layer as u32);
    }

    #[inline]
    pub fn event(&self) -> u8 {
        ((self.flags >> 8) & 0xFF) as u8
    }

    #[inline]
    pub fn sniffed(&self) -> bool {
        ((self.flags >> 16) & 1) != 0
    }

    #[inline]
    pub fn outbound(&self) -> bool {
        ((self.flags >> 17) & 1) != 0
    }

    #[inline]
    pub fn set_outbound(&mut self, val: bool) {
        if val {
            self.flags |= 1 << 17;
        } else {
            self.flags &= !(1 << 17);
        }
    }

    #[inline]
    pub fn loopback(&self) -> bool {
        ((self.flags >> 18) & 1) != 0
    }

    #[inline]
    pub fn set_loopback(&mut self, val: bool) {
        if val {
            self.flags |= 1 << 18;
        } else {
            self.flags &= !(1 << 18);
        }
    }

    #[inline]
    pub fn impostor(&self) -> bool {
        ((self.flags >> 19) & 1) != 0
    }

    #[inline]
    pub fn set_impostor(&mut self, val: bool) {
        if val {
            self.flags |= 1 << 19;
        } else {
            self.flags &= !(1 << 19);
        }
    }

    #[inline]
    pub fn ipv6(&self) -> bool {
        ((self.flags >> 20) & 1) != 0
    }

    #[inline]
    pub fn set_ipv6(&mut self, val: bool) {
        if val {
            self.flags |= 1 << 20;
        } else {
            self.flags &= !(1 << 20);
        }
    }

    #[inline]
    pub fn ip_checksum(&self) -> bool {
        ((self.flags >> 21) & 1) != 0
    }

    #[inline]
    pub fn tcp_checksum(&self) -> bool {
        ((self.flags >> 22) & 1) != 0
    }

    #[inline]
    pub fn udp_checksum(&self) -> bool {
        ((self.flags >> 23) & 1) != 0
    }

    #[inline]
    pub fn network(&self) -> WinDivertDataNetwork {
        unsafe { self.data.network }
    }

    #[inline]
    pub fn set_network(&mut self, if_idx: u32, sub_if_idx: u32) {
        self.data.network = WinDivertDataNetwork { if_idx, sub_if_idx };
    }

    #[inline]
    pub fn socket(&self) -> WinDivertDataSocket {
        unsafe { self.data.socket }
    }

    pub fn new_inbound_network(if_idx: u32, sub_if_idx: u32, is_ipv6: bool) -> Self {
        let mut addr = Self::default();
        addr.set_layer(WINDIVERT_LAYER_NETWORK as u8);
        addr.set_outbound(false);
        addr.set_loopback(false);
        addr.set_impostor(false);
        addr.set_ipv6(is_ipv6);
        addr.set_network(if_idx, sub_if_idx);
        addr
    }
}

#[link(name = "WinDivert")]
extern "system" {
    fn WinDivertOpen(filter: *const c_char, layer: i32, priority: i16, flags: u64) -> HANDLE;
    fn WinDivertRecv(
        handle: HANDLE,
        p_packet: *mut c_void,
        packet_len: u32,
        p_recv_len: *mut u32,
        p_addr: *mut WinDivertAddress,
    ) -> i32;
    fn WinDivertSend(
        handle: HANDLE,
        p_packet: *const c_void,
        packet_len: u32,
        p_send_len: *mut u32,
        p_addr: *const WinDivertAddress,
    ) -> i32;
    fn WinDivertShutdown(handle: HANDLE, how: i32) -> i32;
    fn WinDivertClose(handle: HANDLE) -> i32;
    fn WinDivertSetParam(handle: HANDLE, param: i32, value: u64) -> i32;
    fn WinDivertHelperCalcChecksums(
        p_packet: *mut c_void,
        packet_len: u32,
        p_addr: *mut WinDivertAddress,
        flags: u64,
    ) -> i32;
    fn WinDivertHelperCompileFilter(
        filter: *const c_char,
        layer: i32,
        object: *mut c_char,
        obj_len: u32,
        error_str: *mut *const c_char,
        error_pos: *mut u32,
    ) -> i32;
}

pub struct WinDivertHandle {
    raw: HANDLE,
}

unsafe impl Send for WinDivertHandle {}
unsafe impl Sync for WinDivertHandle {}

impl WinDivertHandle {
    pub fn open(filter: &str, layer: i32, priority: i16, flags: u64) -> Result<Self> {
        let c_filter = CString::new(filter)?;
        let handle = unsafe { WinDivertOpen(c_filter.as_ptr(), layer, priority, flags) };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            let err = io::Error::last_os_error();
            bail!(
                "WinDivertOpen(layer={}, filter={:?}) failed: {} (raw code {:?})",
                layer,
                filter,
                err,
                err.raw_os_error()
            );
        }
        Ok(Self { raw: handle })
    }

    pub fn set_param(&self, param: i32, value: u64) -> Result<()> {
        let ok = unsafe { WinDivertSetParam(self.raw, param, value) };
        if ok == 0 {
            bail!("WinDivertSetParam failed: {}", io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn recv(&self, buf: &mut [u8]) -> io::Result<(usize, WinDivertAddress)> {
        let mut recv_len: u32 = 0;
        let mut addr = WinDivertAddress::default();
        let ok = unsafe {
            WinDivertRecv(
                self.raw,
                if buf.is_empty() {
                    null_mut()
                } else {
                    buf.as_mut_ptr() as *mut c_void
                },
                buf.len() as u32,
                &mut recv_len,
                &mut addr,
            )
        };
        if ok == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok((recv_len as usize, addr))
        }
    }

    pub fn recv_event(&self) -> io::Result<WinDivertAddress> {
        let mut addr = WinDivertAddress::default();
        let ok = unsafe { WinDivertRecv(self.raw, null_mut(), 0, null_mut(), &mut addr) };
        if ok == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(addr)
        }
    }

    pub fn send(&self, packet: &[u8], addr: &WinDivertAddress) -> io::Result<usize> {
        let mut send_len: u32 = 0;
        let ok = unsafe {
            WinDivertSend(
                self.raw,
                packet.as_ptr() as *const c_void,
                packet.len() as u32,
                &mut send_len,
                addr,
            )
        };
        if ok == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(send_len as usize)
        }
    }

    pub fn shutdown(&self, how: i32) {
        unsafe {
            WinDivertShutdown(self.raw, how);
        }
    }
}

impl Drop for WinDivertHandle {
    fn drop(&mut self) {
        unsafe {
            WinDivertShutdown(self.raw, WINDIVERT_SHUTDOWN_BOTH);
            WinDivertClose(self.raw);
        }
    }
}

pub fn calc_checksums(packet: &mut [u8], addr: Option<&mut WinDivertAddress>) -> bool {
    let addr_ptr = match addr {
        Some(a) => a as *mut WinDivertAddress,
        None => null_mut(),
    };
    unsafe {
        WinDivertHelperCalcChecksums(
            packet.as_mut_ptr() as *mut c_void,
            packet.len() as u32,
            addr_ptr,
            0,
        ) != 0
    }
}

pub fn validate_filter(filter: &str, layer: i32) -> Result<()> {
    let c_filter = CString::new(filter)?;
    let mut err_str: *const c_char = null();
    let mut err_pos: u32 = 0;
    let ok = unsafe {
        WinDivertHelperCompileFilter(
            c_filter.as_ptr(),
            layer,
            null_mut(),
            0,
            &mut err_str,
            &mut err_pos,
        )
    };
    if ok == 0 {
        let msg = if !err_str.is_null() {
            unsafe { CStr::from_ptr(err_str).to_string_lossy().into_owned() }
        } else {
            "unknown filter error".to_string()
        };
        bail!(
            "Invalid WinDivert filter (layer={}, pos={}): {} | filter={}",
            layer,
            err_pos,
            msg,
            filter
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::size_of;

    #[test]
    fn verify_abi_sizes() {
        assert_eq!(size_of::<WinDivertDataNetwork>(), 8);
        assert_eq!(size_of::<WinDivertDataSocket>(), 64);
        assert_eq!(size_of::<WinDivertAddressData>(), 64);
        assert_eq!(size_of::<WinDivertAddress>(), 80);
    }

    #[test]
    fn verify_bitfield_helpers() {
        let mut a = WinDivertAddress::default();
        a.set_layer(WINDIVERT_LAYER_NETWORK as u8);
        a.set_outbound(true);
        a.set_ipv6(true);
        assert_eq!(a.layer(), 0);
        assert!(a.outbound());
        assert!(a.ipv6());
        assert!(!a.loopback());
        assert!(!a.impostor());
        a.set_outbound(false);
        assert!(!a.outbound());
    }

    #[test]
    fn verify_filters_compile_with_windivert_dll() {
        validate_filter("tcp or udp", WINDIVERT_LAYER_SOCKET).unwrap();
        validate_filter(
            "outbound and !loopback and (tcp or udp) and (ipv6 or (ip.DstAddr < 224.0.0.0 and (ip.DstAddr < 10.0.0.0 or ip.DstAddr > 10.255.255.255) and (ip.DstAddr < 127.0.0.0 or ip.DstAddr > 127.255.255.255) and (ip.DstAddr < 169.254.0.0 or ip.DstAddr > 169.254.255.255) and (ip.DstAddr < 172.16.0.0 or ip.DstAddr > 172.31.255.255) and (ip.DstAddr < 192.168.0.0 or ip.DstAddr > 192.168.255.255)))",
            WINDIVERT_LAYER_NETWORK,
        )
        .unwrap();
        validate_filter("false", WINDIVERT_LAYER_NETWORK).unwrap();
    }
}
