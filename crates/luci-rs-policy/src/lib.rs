//! OpenWrt LuCI `menu.d` & `acl.d` parsers, Per-App Capability Firewall,
//! per-app CSP profiles, and validated `luci.main.accent` color theme model.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used))]

pub mod accent;
pub mod acl;
pub mod firewall;
pub mod menu;

pub use accent::{Accent, MenuLayout, Surface, ThemeConfig, ThemeMode};
pub use acl::{AclFile, AclGroup, AclSet, FilePerm};
pub use firewall::{
    is_upgrade_question_answer, requires_shell_confirm, CapabilityFirewall, CspProfile, Decision,
    PolicyMode, RpcCheck, Violation, BACKUP_COMMAND_LINE, PEER_ADDRESS_COMMAND,
};
pub use menu::{MenuAction, MenuIndex, NavNode};
