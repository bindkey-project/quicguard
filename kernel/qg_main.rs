// SPDX-License-Identifier: GPL-2.0

//! QuicGuard: MASQUE VPN data path.

use core::ptr;
use kernel::{bindings, error::to_result, prelude::*};

/// QUIC packet engine, compiled from crates/qg-engine (see docs/kernel.md §5).
#[path = "../crates/qg-engine/src"]
pub mod engine {
    pub mod crypto;
}

// Functions provided by qg_glue.c; must match qg_glue.h exactly.
unsafe extern "C" {
    fn qg_glue_hello() -> c_int;
    fn qg_netdev_create(out: *mut *mut bindings::net_device) -> c_int;
    fn qg_netdev_destroy(dev: *mut bindings::net_device);
} 

module! {
    type: QuicGuard,
    name: "quicguard",
    authors: ["QuicGuard team"],
    description: "QuicGuard MASQUE VPN data path",
    license: "GPL",
}

struct QuicGuard {
    /// The qg0 interface, owned by the module from init to drop.
    netdev: *mut bindings::net_device,
}

// SAFETY: `netdev` is only used in `drop`, which has exclusive access (`&mut self`).
// No method shares it between threads.
unsafe impl Send for QuicGuard {}
// SAFETY: same reason: `&QuicGuard` gives no access to `netdev`.
unsafe impl Sync for QuicGuard {}

impl kernel::Module for QuicGuard {
    fn init(_module: &'static ThisModule) -> Result<Self> {
        pr_info!("loaded QuicGuard\n");

        // SAFETY: qg_glue_hello takes no arguments and has no preconditions.
        let ret = unsafe {
            qg_glue_hello()
        };
        pr_info!("C glue returned {}\n", ret);

        let mut netdev = ptr::null_mut();
        // SAFETY: `netdev` is a valid place where the C side writes the new pointer.
        to_result(unsafe {
            qg_netdev_create(&mut netdev)
        })?;

        Ok(QuicGuard {
            netdev
        })
    }
}

impl Drop for QuicGuard {
    fn drop(&mut self) {
        // SAFETY: `self.netdev` came from qg_netdev_create and is destroyed only once, here.
        unsafe {
            qg_netdev_destroy(self.netdev)
        };

        pr_info!("unloaded QuicGuard\n");
    }
}
