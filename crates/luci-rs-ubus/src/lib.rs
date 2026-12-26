//! Pure-Rust native OpenWrt `ubus` / `blobmsg` binary client over Unix socket.
//!
//! Speaks the `libubox` / `ubusd` wire format directly over
//! `/var/run/ubus/ubus.sock` with strict safety bounds:
//! - Maximum message length capped at 1 MiB (`UBUS_MAX_MSGLEN`).
//! - Maximum blobmsg nesting depth capped at 64 on both encode and decode.
//! - Rejects embedded NUL bytes in strings/names and out-of-range lengths.
//! - Distinguishes `Phase::Lookup` vs `Phase::Invoke` in [`StatusError`] so a
//!   transient `rpcd` restart (`Lookup` `NOT_FOUND`) is never conflated with an
//!   invalidated session (`Invoke` `NOT_FOUND`).
//! - Enforces one overall deadline across an entire RPC (never infinitely
//!   resetting the timeout per frame) and verifies response sequence numbers.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used))]

pub mod blob;
pub mod client;

pub use client::{Client, Phase, StatusError, UbusError, DEFAULT_SOCKET, DEFAULT_TIMEOUT};
