// SPDX-License-Identifier: GPL-2.0

//! QuicGuard: MASQUE VPN data path.

use core::{ffi::c_void, ptr};
use kernel::{bindings, error::to_result, prelude::*};

mod kcrypto;
use kcrypto::{selftest_header_key, selftest_packet_key};

mod conn;
use conn::selftest_engine;

/// QUIC packet engine, compiled from crates/qg-engine (see docs/kernel.md §5).
#[path = "../crates/qg-engine/src"]
pub mod engine {
    pub mod crypto;
    pub mod engine;
    pub mod error;
    pub mod header;
    pub mod pn;
    pub mod protect;
    pub mod replay;
    pub mod varint;
}

// Functions provided by qg_glue.c; must match qg_glue.h exactly.
unsafe extern "C" {
    fn qg_netdev_create(peer_ip: u32, peer_port: u16, out: *mut *mut bindings::net_device) -> c_int;
    fn qg_netdev_destroy(dev: *mut bindings::net_device);
    fn qg_udp_create(port: u16, dev: *mut bindings::net_device, out: *mut *mut c_void) -> c_int;
    fn qg_udp_destroy(sock: *mut c_void);
}

const QG_PORT: u16 = 443;

module! {
    type: QuicGuard,
    name: "quicguard",
    authors: ["QuicGuard team"],
    description: "QuicGuard MASQUE VPN data path",
    license: "GPL",

    params: {
        peer_ip: u32 {
            default: 0,
            description: "Tunnel peer IPv4 address as a hex integer, e.g 0x0a00020a for 10.0.2.10 (0 = none)",
        },
        peer_port: u16 {
            default: 443,
            description: "Tunnel peer UDP port",
        },
    },
}

struct NetDev(*mut bindings::net_device);

impl NetDev {
    fn new(peer_ip: u32, peer_port: u16) -> Result<Self> {
        let mut dev = ptr::null_mut();
        // SAFETY: `dev` is a valid place where the C side writes the new pointer.
        to_result(unsafe { qg_netdev_create(peer_ip, peer_port, &mut dev) })?;
        Ok(NetDev(dev))
    }
}

impl Drop for NetDev {
    fn drop(&mut self) {
        // SAFETY: `self.0` came from qg_netdev_create and is destroyed only once, here.
        unsafe { qg_netdev_destroy(self.0) };
    }
}

// SAFETY: the pointer is only used in `drop`, which has exclusive access.
unsafe impl Send for NetDev {}
// SAFETY: `&NetDev` gives no access to the pointer.
unsafe impl Sync for NetDev {}

/// The kernel UDP socket of the tunnel; closed when dropped.
struct UdpSocket(*mut c_void);

impl UdpSocket {
    /// Opens the tunnel socket; received packets are delivered to `netdev`.
    /// The socket must be dropped before `netdev` (see `QuicGuard` field order).
    fn new(port: u16, netdev: &NetDev) -> Result<Self> {
        let mut sock = ptr::null_mut();
        // SAFETY: `sock` is a valid place where the C side writes the new pointer.
        // `netdev.0` is a registered net_device that outlives the socket (field order in `QuicGuard`).
        to_result(unsafe { qg_udp_create(port, netdev.0, &mut sock) })?;
        Ok(UdpSocket(sock))
    }
}

impl Drop for UdpSocket {
    fn drop(&mut self) {
        // SAFETY: `self.0` came from qg_udp_create and is released only once, here.
        unsafe { qg_udp_destroy(self.0) };
    }
}

// SAFETY: the pointer is only used in `drop`, which has exclusive access.
unsafe impl Send for UdpSocket {}
// SAFETY: `&UdpSocket` gives no access to the pointer.
unsafe impl Sync for UdpSocket {}

struct QuicGuard {
    // Fields are dropped in declaration order: stop receiving first, then remove qg0.
    _udp: UdpSocket,
    _netdev: NetDev,
}

impl kernel::Module for QuicGuard {
    fn init(_module: &'static ThisModule) -> Result<Self> {
        selftest_header_key()?;
        selftest_packet_key()?;
        selftest_engine()?;

        let peer_ip = module_parameters::peer_ip.value();
        let peer_port = module_parameters::peer_port.value();

        let netdev = NetDev::new(peer_ip, peer_port)?;
        let udp = UdpSocket::new(QG_PORT, &netdev)?; // on error, `netdev` is dropped automatically

        pr_info!(
            "loaded QuicGuard, listening on UDP {}, peer {}.{}.{}.{}:{}\n",
            QG_PORT,
            peer_ip >> 24,
            (peer_ip >> 16) & 0xff,
            (peer_ip >> 8) & 0xff,
            peer_ip & 0xff,
            peer_port
        );

        Ok(QuicGuard {
            _udp: udp,
            _netdev: netdev,
        })
    }
}

impl Drop for QuicGuard {
    fn drop(&mut self) {
        pr_info!("unloaded QuicGuard\n");
        // then Rust drops `_udp`, then `_netdev`
    }
}
