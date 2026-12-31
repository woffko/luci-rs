//! Privileged `root:root` broker daemon for `luci-rs`.
//!
//! Owns:
//! - Kernel-verified peer authentication (`SO_PEERCRED` via `libc`).
//! - Server-side session table (`opaque_cookie <-> rpcd_sid`) so `rpcd` SIDs
//!   never enter browser memory OR the unprivileged gateway process.
//! - Per-App Capability Firewall intersected with `rpcd` `session.access`.
//! - Safe bounded subprocess execution (`cgi-exec`) and archive inspection
//!   (anti-gzip-bomb, `O_NOFOLLOW | O_NONBLOCK`).

#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used))]

pub mod acme;
pub mod cli;
pub mod cmdline;
pub mod confirm;
pub mod cutover;
pub mod dhcp_backend;
pub mod fs_safe;
pub mod logging;
pub mod peercred;
pub mod plugin_ticket;
pub mod protocol;
pub mod server;
pub mod session;
pub mod tls_pair;
pub mod ubus_bridge;
