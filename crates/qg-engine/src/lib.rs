// SPDX-License-Identifier: GPL-2.0-only

//! Core-only QUIC 1-RTT packet engine shared between userspace tests and the Linux kernel module.

#![no_std]
#![forbid(unsafe_code)]

pub mod crypto;
pub mod engine;
pub mod error;
pub mod header;
pub mod pn;
pub mod protect;
pub mod replay;
pub mod varint;
