#![forbid(unsafe_code)]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use luci_rs_policy::{
    requires_shell_confirm, AclSet, CapabilityFirewall, CspProfile, Decision, FilePerm, MenuIndex,
    PolicyMode, RpcCheck,
};
use std::path::{Path, PathBuf};

#[test]
fn real_world_app_patterns_and_isolation() {
    let mut acls = AclSet::default();
    let mut menus = MenuIndex::default();

    // 1. Custom app: luci-app-kea
    acls.merge_file(
        AclSet::parse_str(
            "luci-app-kea",
            r#"{
                "luci-app-kea": {
                    "description": "Grant UCI and ubus access for Kea DHCP",
                    "read": {
                        "ubus": { "luci.kea": ["getStatus", "getLeases"] },
                        "uci": ["kea"]
                    },
                    "write": {
                        "ubus": { "luci.kea": ["reload"] },
                        "uci": ["kea"]
                    }
                }
            }"#,
        )
        .expect("kea acl"),
    );
    for e in MenuIndex::parse_str(
        "luci-app-kea",
        r#"{
            "admin/services/kea": {
                "title": "Kea DHCP",
                "order": 41,
                "action": { "type": "view", "path": "kea/overview" },
                "depends": { "acl": ["luci-app-kea"] }
            }
        }"#,
    )
    .expect("kea menu")
    {
        menus.insert(e);
    }

    // 2. Custom app: luci-app-tcpdump (uses cgi-io download + exec)
    acls.merge_file(
        AclSet::parse_str(
            "luci-app-tcpdump",
            r#"{
                "luci-app-tcpdump": {
                    "read": {
                        "cgi-io": ["download"],
                        "file": { "/tmp/tcpdump-*.pcap": ["read"] }
                    },
                    "write": {
                        "file": { "/usr/sbin/tcpdump*": ["exec"] }
                    }
                }
            }"#,
        )
        .expect("tcpdump acl"),
    );
    for e in MenuIndex::parse_str(
        "luci-app-tcpdump",
        r#"{
            "admin/network/tcpdump": {
                "title": "Packet Capture",
                "action": { "type": "view", "path": "tcpdump/capture" },
                "depends": { "acl": ["luci-app-tcpdump"] }
            }
        }"#,
    )
    .expect("tcpdump menu")
    {
        menus.insert(e);
    }

    // 3. Custom third-party app: luci-app-custom-guard (reads ubus + queries session.access)
    acls.merge_file(
        AclSet::parse_str(
            "luci-app-custom-guard",
            r#"{
                "luci-app-custom-guard": {
                    "read": {
                        "ubus": { "custom_guard": ["status", "clients"] },
                        "uci": ["custom_guard"]
                    }
                }
            }"#,
        )
        .expect("custom-guard acl"),
    );
    for e in MenuIndex::parse_str(
        "luci-app-custom-guard",
        r#"{
            "admin/services/custom-guard": {
                "title": "CustomGuard",
                "action": { "type": "view", "path": "custom-guard/status" },
                "depends": { "acl": ["luci-app-custom-guard"] }
            }
        }"#,
    )
    .expect("custom-guard menu")
    {
        menus.insert(e);
    }

    let fw = CapabilityFirewall::new(acls, &menus, PolicyMode::Enforcing);

    // Kea can read/write its own ubus & uci
    assert_eq!(
        fw.evaluate(
            "luci-app-kea",
            &RpcCheck::Ubus {
                object: "luci.kea".into(),
                method: "getLeases".into(),
            }
        ),
        Decision::Allow
    );
    // Kea CANNOT pivot into tcpdump exec or firewall UCI
    assert!(matches!(
        fw.evaluate(
            "luci-app-kea",
            &RpcCheck::File {
                path: "/usr/sbin/tcpdump -i br-lan".into(),
                perm: FilePerm::Exec,
            }
        ),
        Decision::Deny(_)
    ));
    assert!(matches!(
        fw.evaluate(
            "luci-app-kea",
            &RpcCheck::Uci {
                config: "firewall".into(),
                write: true,
            }
        ),
        Decision::Deny(_)
    ));

    // Tcpdump can use cgi-io download and read its pcap, but CANNOT read /etc/shadow
    assert_eq!(
        fw.evaluate(
            "luci-app-tcpdump",
            &RpcCheck::CgiIo {
                op: "download".into(),
            }
        ),
        Decision::Allow
    );
    assert!(matches!(
        fw.evaluate(
            "luci-app-tcpdump",
            &RpcCheck::File {
                path: "/etc/shadow".into(),
                perm: FilePerm::Read,
            }
        ),
        Decision::Deny(_)
    ));

    // CustomGuard can query session.access (which broker further intersects with rpcd),
    // but session.login/list/grant/destroy remain hard-denied.
    assert_eq!(
        fw.evaluate(
            "luci-app-custom-guard",
            &RpcCheck::Ubus {
                object: "session".into(),
                method: "access".into(),
            }
        ),
        Decision::Allow
    );
    assert!(matches!(
        fw.evaluate(
            "luci-app-custom-guard",
            &RpcCheck::Ubus {
                object: "session".into(),
                method: "list".into(),
            }
        ),
        Decision::Deny(_)
    ));

    // Per-app CSP profiles match audited matrix
    assert_eq!(
        CspProfile::for_app("luci-app-attendedsysupgrade").connect_src,
        vec![
            "https://sysupgrade.openwrt.org".to_string(),
            "https://downloads.openwrt.org".to_string(),
        ]
    );
    assert!(CspProfile::for_app("luci-app-kea").connect_src.is_empty());
    assert!(CspProfile::for_app("luci-app-ttyd").ws_proxy);
    assert_eq!(
        CspProfile::for_app("luci-app-adblock").frame_src,
        vec!["'self'".to_string()]
    );

    // High-risk shell confirmation checks
    assert!(requires_shell_confirm(&RpcCheck::Ubus {
        object: "system".into(),
        method: "reboot".into(),
    }));
    assert!(requires_shell_confirm(&RpcCheck::File {
        path: "/etc/shadow".into(),
        perm: FilePerm::Write,
    }));
    assert!(!requires_shell_confirm(&RpcCheck::Uci {
        config: "kea".into(),
        write: true,
    }));
}

fn walk_json_dirs(dir: &Path, menu_files: &mut Vec<PathBuf>, acl_files: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_dir() {
            if path.file_name().and_then(|n| n.to_str()) == Some(".git") {
                continue;
            }
            walk_json_dirs(&path, menu_files, acl_files);
        } else if ft.is_file() && path.extension().is_some_and(|e| e == "json") {
            let parent_name = path
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str());
            match parent_name {
                Some("menu.d") => menu_files.push(path),
                Some("acl.d") => acl_files.push(path),
                _ => {}
            }
        }
    }
}

/// Optional real-package corpus verification:
/// set `LUCI_RS_CORPUS_DIRS=/path/one:/path/two` to parse every real
/// `menu.d/*.json` and `acl.d/*.json` across OpenWrt 25.12 and custom feeds.
#[test]
fn parses_external_openwrt_corpus_when_env_set() {
    let Ok(raw_dirs) = std::env::var("LUCI_RS_CORPUS_DIRS") else {
        return;
    };

    let mut menu_files = Vec::new();
    let mut acl_files = Vec::new();
    for root in raw_dirs.split(':').filter(|s| !s.is_empty()) {
        walk_json_dirs(Path::new(root), &mut menu_files, &mut acl_files);
    }
    menu_files.sort();
    acl_files.sort();

    assert!(
        !menu_files.is_empty() && !acl_files.is_empty(),
        "LUCI_RS_CORPUS_DIRS was set but no menu.d/acl.d files were found"
    );

    let mut menus = MenuIndex::default();
    let mut acls = AclSet::default();
    let mut menu_errors = Vec::new();
    let mut acl_errors = Vec::new();

    for path in &menu_files {
        match MenuIndex::parse_file(path) {
            Ok(entries) => {
                for e in entries {
                    menus.insert(e);
                }
            }
            Err(e) => menu_errors.push(format!("{}: {e}", path.display())),
        }
    }
    for path in &acl_files {
        match AclSet::parse_file(path) {
            Ok(file) => acls.merge_file(file),
            Err(e) => acl_errors.push(format!("{}: {e}", path.display())),
        }
    }

    assert!(
        menu_errors.is_empty(),
        "Failed to parse menu.d files:\n{}",
        menu_errors.join("\n")
    );
    assert!(
        acl_errors.is_empty(),
        "Failed to parse acl.d files:\n{}",
        acl_errors.join("\n")
    );

    let acl_group_count = acls.groups.len();
    menus.register_builtin_native_modules(&acls);
    let tree = menus.build_tree("admin");
    assert!(!tree.is_empty(), "expected non-empty navigation tree");

    let fw = CapabilityFirewall::new(acls, &menus, PolicyMode::Enforcing);
    // Sanity checks across all real parsed packages:
    // 1. Every parsed app MUST be denied session.login and session.destroy.
    // 2. Every parsed app MUST be allowed `luci.getFeatures` and preload dir listing.
    for app_id in menus.app_acls.keys() {
        assert!(
            matches!(
                fw.evaluate(
                    app_id,
                    &RpcCheck::Ubus {
                        object: "session".into(),
                        method: "login".into(),
                    }
                ),
                Decision::Deny(_)
            ),
            "app {app_id} was not denied session.login!"
        );
        assert!(
            matches!(
                fw.evaluate(
                    app_id,
                    &RpcCheck::Ubus {
                        object: "session".into(),
                        method: "destroy".into(),
                    }
                ),
                Decision::Deny(_)
            ),
            "app {app_id} was not denied session.destroy!"
        );
        assert_eq!(
            fw.evaluate(
                app_id,
                &RpcCheck::Ubus {
                    object: "luci".into(),
                    method: "getFeatures".into(),
                }
            ),
            Decision::Allow,
            "app {app_id} must be allowed luci.getFeatures"
        );
        assert_eq!(
            fw.evaluate(
                app_id,
                &RpcCheck::File {
                    path: "/www/luci-static/resources/preload".into(),
                    perm: FilePerm::List,
                }
            ),
            Decision::Allow,
            "app {app_id} must be allowed preload directory list"
        );
    }

    // 3. Verify audited compatibility overlays across the 48-app OpenWrt 25.12 set:
    assert_eq!(
        fw.evaluate(
            "luci-app-adblock",
            &RpcCheck::Ubus {
                object: "log".into(),
                method: "read".into(),
            }
        ),
        Decision::Allow
    );
    assert_eq!(
        fw.evaluate(
            "luci-app-strongswan-swanctl",
            &RpcCheck::Uci {
                config: "network".into(),
                write: false,
            }
        ),
        Decision::Allow
    );
    // strongswan must NOT write network UCI
    assert!(matches!(
        fw.evaluate(
            "luci-app-strongswan-swanctl",
            &RpcCheck::Uci {
                config: "network".into(),
                write: true,
            }
        ),
        Decision::Deny(_)
    ));
    // Built-in native replacements activated for commands & openvpn
    assert!(matches!(
        menus
            .resolve("admin/system/commands/dashboard")
            .and_then(|e| e.action),
        Some(luci_rs_policy::MenuAction::Native { .. })
    ));
    assert!(matches!(
        menus.resolve("admin/vpn/openvpn").and_then(|e| e.action),
        Some(luci_rs_policy::MenuAction::Native { .. })
    ));
    // The notice takes the place of the page of ttyd and of both of its tabs.
    if menus.entries.contains_key("admin/services/ttyd") {
        for route in ["admin/services/ttyd/ttyd", "admin/services/ttyd/config"] {
            assert_eq!(
                menus.superseded_routes.get(route).map(String::as_str),
                Some("admin/services/ttyd")
            );
        }
        assert_eq!(menus.superseded_routes.len(), 2);
    }

    eprintln!(
        "Corpus OK: {} menu.d files ({} routes), {} acl.d files ({} ACL groups), {} top-level admin sections, {} apps checked",
        menu_files.len(),
        menus.entries.len(),
        acl_files.len(),
        acl_group_count,
        tree.len(),
        menus.app_acls.len(),
    );
}
