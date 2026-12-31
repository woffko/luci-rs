//! Unprivileged `luci-rs` WebUI gateway library (`#![forbid(unsafe_code)]`).
//!
//! Serves Trusted App Shell, `null`-origin per-app LuCI sandboxes, server-wrapped
//! JS modules (zero `'unsafe-eval'`), `.lmo` catalogs, `luci.main.accent` color
//! theming, single-use download tickets, streaming uploads, and authenticated
//! WebSocket proxying (`ttyd`) without any direct `ubusd` access.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used))]

pub mod assets;
pub mod broker_client;
pub mod budget;
pub mod cli;
pub mod config;
pub mod gate;
mod hybrid_kx;
pub mod js_wrap;
pub mod plugin_ws;
pub mod routes;
pub mod search;
pub mod security;
pub mod serve;
pub mod shared_answer;
pub mod shared_buf;
pub mod slots;
pub mod stored_language;
pub mod tls;
pub mod ws_proxy;
