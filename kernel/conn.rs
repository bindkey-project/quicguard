// SPDX-License-Identifier: GPL-2.0

//! One QUIC 1-RTT tunnel connection: engine state and kernel keys for both directions.
//!
//! TEST ONLY: the keys and connection IDs below are public test values, hard-coded
//! until the daemon installs real ones over netlink.

use crate::engine::crypto::NONCE_LEN;
use crate::engine::engine::{decapsulate, encapsulate, ConnectionId, Event, RxState, TxState};
use crate::kcrypto::{KernelHeaderKey, KernelPacketKey};
use core::ffi::c_void;
use kernel::{new_spinlock, prelude::*, sync::SpinLock};

/// Keys of one direction (RFC 9001 §5.1): AEAD key, IV and header protection key.
struct DirectionKeys {
    key: [u8; 16],
    iv: [u8; NONCE_LEN],
    hp: [u8; 16],
}

/// Client to server: RFC 9001 Appendix A.1, client Initial keys.
const CLIENT_TO_SERVER: DirectionKeys = DirectionKeys {
    key: [
        0x1f, 0x36, 0x96, 0x13, 0xdd, 0x76, 0xd5, 0x46, 0x77, 0x30, 0xef, 0xcb, 0xe3, 0xb1, 0xa2,
        0x2d,
    ],
    iv: [
        0xfa, 0x04, 0x4b, 0x2f, 0x42, 0xa3, 0xfd, 0x3b, 0x46, 0xfb, 0x25, 0x5c,
    ],
    hp: [
        0x9f, 0x50, 0x44, 0x9e, 0x04, 0xa0, 0xe8, 0x10, 0x28, 0x3a, 0x1e, 0x99, 0x33, 0xad, 0xed,
        0xd2,
    ],
};

/// Server to client: RFC 9001 Appendix A.1, server Initial keys.
const SERVER_TO_CLIENT: DirectionKeys = DirectionKeys {
    key: [
        0xcf, 0x3a, 0x53, 0x31, 0x65, 0x3c, 0x36, 0x4c, 0x88, 0xf0, 0xf3, 0x79, 0xb6, 0x06, 0x7e,
        0x37,
    ],
    iv: [
        0x0a, 0xc1, 0x49, 0x3c, 0xa1, 0x90, 0x58, 0x53, 0xb0, 0xbb, 0xa0, 0x3e,
    ],
    hp: [
        0xc2, 0x06, 0xb8, 0xd9, 0xb9, 0xf0, 0xf3, 0x76, 0x44, 0x43, 0x0b, 0x49, 0x0e, 0xea, 0xa3,
        0x14,
    ],
};

/// Connection ID the client receives on.
const CLIENT_CID: [u8; 8] = *b"qgclient";
/// Connection ID the server receives on.
const SERVER_CID: [u8; 8] = *b"qgserver";
/// Quarter stream ID of the CONNECT-IP request (stream 0).
const QUARTER_STREAM_ID: u64 = 0;

/// Send side: packet number state and the keys we encrypt with.
struct TxSide {
    state: TxState,
    key: KernelPacketKey,
    hp: KernelHeaderKey,
}

/// Receive side: replay window and the keys we decrypt with.
struct RxSide {
    state: RxState,
    key: KernelPacketKey,
    hp: KernelHeaderKey,
}

/// One tunnel connection, shared by the send path and the receive path.
///
/// One lock per direction: sending and receiving never wait for each other, except for the
/// short `set_largest_acked` update. Both paths run with bottom halves disabled
/// (`ndo_start_xmit` and the UDP receive softirq), so a plain spinlock is enough.
#[pin_data]
pub(crate) struct Conn {
    #[pin]
    tx: SpinLock<TxSide>,
    #[pin]
    rx: SpinLock<RxSide>,
}

impl Conn {
    /// Builds a connection from the hard-coded test keys, as the client or the server.
    pub(crate) fn new_test(is_server: bool) -> Result<Pin<KBox<Self>>> {
        let (tx_keys, rx_keys, local_cid, peer_cid) = if is_server {
            (
                &SERVER_TO_CLIENT,
                &CLIENT_TO_SERVER,
                &SERVER_CID,
                &CLIENT_CID,
            )
        } else {
            (
                &CLIENT_TO_SERVER,
                &SERVER_TO_CLIENT,
                &CLIENT_CID,
                &SERVER_CID,
            )
        };
        let peer_cid = ConnectionId::new(peer_cid).map_err(|_| EINVAL)?;
        let local_cid = ConnectionId::new(local_cid).map_err(|_| EINVAL)?;

        let tx = TxSide {
            state: TxState::new(peer_cid, tx_keys.iv, QUARTER_STREAM_ID, 0).map_err(|_| EINVAL)?,
            key: KernelPacketKey::new(&tx_keys.key)?,
            hp: KernelHeaderKey::new(&tx_keys.hp)?,
        };
        let rx = RxSide {
            state: RxState::new(local_cid, rx_keys.iv, QUARTER_STREAM_ID, None).map_err(|_| EINVAL)?,
            key: KernelPacketKey::new(&rx_keys.key)?,
            hp: KernelHeaderKey::new(&rx_keys.hp)?,
        };

        KBox::pin_init(
            try_pin_init!(Conn {
                tx <- new_spinlock!(tx, "qg_conn_tx"),
                rx <- new_spinlock!(rx, "qg_conn_rx"),
            }),
            GFP_KERNEL,
        )
    }

    /// Send path: wraps one IP packet into a QUIC packet written to `out`, returns its length.
    pub(crate) fn encapsulate(&self, ip_packet: &[u8], out: &mut [u8]) -> Result<usize> {
        let mut guard = self.tx.lock();
        let tx = &mut *guard;
        encapsulate(&mut tx.state, ip_packet, out, &tx.key, &tx.hp).map_err(|_| EINVAL)
    }

    /// Receive path: decrypts one QUIC packet in place and says what to do with it.
    pub(crate) fn decapsulate<'a>(&self, packet: &'a mut [u8]) -> Result<Event<'a>> {
        let result = {
            let mut guard = self.rx.lock();
            let rx = &mut *guard;
            decapsulate(&mut rx.state, packet, &rx.key, &rx.hp).map_err(|_| EINVAL)?
        }; // RX lock released here: the two locks are never held together.

        if let Some(acked) = result.largest_acked {
            self.tx.lock().state.set_largest_acked(acked);
        }
        Ok(result.event)
    }
}

/// Send path entry point for the C side (`qg_xmit`): encrypts one IP packet.
///
/// Returns the length of the QUIC packet written to `out`, or a negative errno.
///
/// # Safety
///
/// `conn` is the pointer given to `qg_netdev_create` (a live, pinned `Conn`), `ip` is
/// readable for `ip_len` bytes, `out` is writable for `out_len` bytes, and the two
/// buffers do not overlap.
#[no_mangle]
unsafe extern "C" fn qg_conn_encap(
    conn: *mut c_void,
    ip: *const u8,
    ip_len: c_uint,
    out: *mut u8,
    out_len: c_uint,
) -> c_int {
    // SAFETY: guaranteed by the caller, see `# Safety` above.
    let (conn, ip, out) = unsafe {
        (
            &*conn.cast::<Conn>(),
            core::slice::from_raw_parts(ip, ip_len as usize),
            core::slice::from_raw_parts_mut(out, out_len as usize),
        )
    };

    match conn.encapsulate(ip, out) {
        Ok(len) => c_int::try_from(len).unwrap_or_else(|_| EINVAL.to_errno()),
        Err(e) => e.to_errno(),
    }
}

/// Receive path entry point for the C side (`qg_udp_rcv`): decrypts one QUIC packet
/// in place.
///
/// Returns the length of the inner IP packet and writes its offset in `packet` to
/// `ip_off`, 0 when there is nothing to inject into qg0, or a negative errno when the
/// packet must be dropped (forged, corrupted or replayed).
///
/// # Safety
///
/// `conn` is the pointer given to `qg_netdev_create` (a live, pinned `Conn`), `packet` is
/// readable and writable for `len` bytes, and `ip_off` is writable.
#[no_mangle]
unsafe extern "C" fn qg_conn_decap(
    conn: *mut c_void,
    packet: *mut u8,
    len: c_uint,
    ip_off: *mut c_uint,
) -> c_int {
    // SAFETY: guaranteed by the caller, see `# Safety` above.
    let (conn, packet) = unsafe {
        (
            &*conn.cast::<Conn>(),
            core::slice::from_raw_parts_mut(packet, len as usize),
        )
    };
    let start = packet.as_ptr().addr();

    let ip = match conn.decapsulate(packet) {
        Ok(Event::IpPacket(ip)) => ip,
        // ToDaemon goes to the daemon over netlink later; Nothing is PADDING/PING only.
        Ok(_) => return 0,
        Err(e) => return e.to_errno(),
    };

    // `ip` is a sub-slice of `packet`: its offset and length both fit in `len`.
    let off = ip.as_ptr().addr().wrapping_sub(start);
    match (c_uint::try_from(off), c_int::try_from(ip.len())) {
        (Ok(off), Ok(ip_len)) => {
            // SAFETY: `ip_off` is writable, guaranteed by the caller.
            unsafe { ip_off.write(off) };
            ip_len
        }
        _ => EINVAL.to_errno(),
    }
}

/// Runs the whole engine with the kernel keys: a client packet must reach the server
/// unchanged, and the same packet number must then be rejected as a replay.
pub(crate) fn selftest_engine() -> Result {
    // A minimal IPv4 header (version 4, 20 bytes); the engine does not parse it.
    const IP_PACKET: [u8; 20] = [
        0x45, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x40, 0x01, 0x00, 0x00, 0x0a, 0x63, 0x00,
        0x01, 0x0a, 0x63, 0x00, 0x02,
    ];

    let client = Conn::new_test(false)?;
    let server = Conn::new_test(true)?;

    // Heap buffers: the AEAD scatterlist cannot point to the stack (CONFIG_VMAP_STACK).
    let mut packet = KBox::new([0u8; 128], GFP_KERNEL)?;
    let mut copy = KBox::new([0u8; 128], GFP_KERNEL)?;

    let len = client.encapsulate(&IP_PACKET, &mut packet[..])?;
    copy.copy_from_slice(&packet[..]);

    let delivered = match packet.get_mut(..len) {
        Some(pkt) => matches!(
            server.decapsulate(pkt),
            Ok(Event::IpPacket(ip)) if ip == &IP_PACKET[..]
        ),
        None => false,
    };
    let replay_rejected = match copy.get_mut(..len) {
        Some(pkt) => server.decapsulate(pkt).is_err(),
        None => false,
    };

    if delivered && replay_rejected {
        pr_info!(
            "engine self-test: client to server OK ({} bytes on the wire)\n",
            len
        );
        Ok(())
    } else {
        pr_err!(
            "engine self-test FAILED (delivered {}, replay-rejected {})\n",
            delivered,
            replay_rejected
        );
        Err(EINVAL)
    }
}
