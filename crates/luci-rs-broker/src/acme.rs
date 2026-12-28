//! OpenWrt `acme` certificate discovery, validation, and atomic installation.
//!
//! OpenWrt's `acme-common` / `acme-acmesh` stores issued certificates under
//! `state_dir` (default `/etc/acme/<domain>{,_ecc}/`) with `0600 root:root`
//! private keys and symlinks them into `/etc/ssl/acme/`. Because the
//! unprivileged `luci-rs` gateway runs as `luci-rs:luci-rs` inside `ujail`
//! with only `/etc/luci-rs` mounted read-only, the broker validates and
//! atomically installs the selected ACME chain and private key into
//! `/etc/luci-rs/{cert,key}.pem` (`root:luci-rs`, `0644`/`0640`) and signals
//! `SIGHUP` for zero-downtime hot reload.

use crate::fs_safe::{open_regular_nofollow, SafeFsError};
use crate::peercred::lchown_path;
use crate::session::random_hex_256;
use crate::tls_pair::{check_pair, PairCheck};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use tracing::warn;

pub const DEFAULT_ACME_STATE_DIR: &str = "/etc/acme";
pub const DEFAULT_ACME_SSL_DIR: &str = "/etc/ssl/acme";
pub const DEFAULT_TLS_CERT_PATH: &str = "/etc/luci-rs/cert.pem";
pub const DEFAULT_TLS_KEY_PATH: &str = "/etc/luci-rs/key.pem";
const MAX_PEM_BYTES: u64 = 256 * 1024; // 256 KiB

/// Where the `webroot` validation of OpenWrt's `acme` puts its answers: its own
/// directory, or `/www` with the old option `webroot`.
pub const ACME_CHALLENGE_DIRS: [&str; 2] = [
    "/var/run/acme/challenge/.well-known/acme-challenge",
    "/www/.well-known/acme-challenge",
];
/// A token of 128 bits or more and a SHA-256 thumbprint, both base64url.
const MAX_CHALLENGE_BYTES: u64 = 512;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcmeCertInfo {
    pub section: String,
    pub domain: String,
    pub domains: Vec<String>,
    pub enabled: bool,
    pub ready: bool,
    pub active: bool,
}

/// Validates a domain name used to locate an OpenWrt ACME certificate directory.
/// Rejects path separators, `..`, whitespace, wildcards, and leading/trailing hyphens.
pub fn is_valid_acme_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 253 || domain.contains("..") {
        return false;
    }
    domain.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// Reads a PEM file. The checks are made on the file that was opened, so it
/// cannot be exchanged in between, and a FIFO does not hold up the caller.
/// `path` has to be canonical: a link is refused.
fn read_pem_file(path: &Path, what: &str, kind: &str) -> Result<Vec<u8>, String> {
    let file = open_regular_nofollow(path, None).map_err(|e| match e {
        SafeFsError::NotRegularFile => format!("{kind} is not a regular file"),
        e => format!("cannot read {what}: {e}"),
    })?;
    let mut bytes = Vec::new();
    file.take(MAX_PEM_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read {what}: {e}"))?;
    if bytes.is_empty() || bytes.len() as u64 > MAX_PEM_BYTES {
        return Err(format!("{kind} file size out of bounds"));
    }
    Ok(bytes)
}

/// Reads and checks a PEM certificate file (must contain `-----BEGIN CERTIFICATE-----`).
pub fn read_validated_cert_pem(path: &Path) -> Result<Vec<u8>, String> {
    let bytes = read_pem_file(path, "cert", "certificate")?;
    if !bytes
        .windows(27)
        .any(|w| w == b"-----BEGIN CERTIFICATE-----")
    {
        return Err("certificate file does not contain a PEM certificate".into());
    }
    // The certificate is installed world-readable. A file that also carries
    // a private key (the "combined" layout of some ACME clients) is refused.
    if bytes.windows(16).any(|w| w == b"PRIVATE KEY-----") {
        return Err("certificate file also contains a private key".into());
    }
    Ok(bytes)
}

/// Reads and checks a PEM private key file (`-----BEGIN ... PRIVATE KEY-----`).
pub fn read_validated_key_pem(path: &Path) -> Result<Vec<u8>, String> {
    let bytes = read_pem_file(path, "key", "private key")?;
    let has_begin = bytes.windows(11).any(|w| w == b"-----BEGIN ");
    let has_key = bytes.windows(16).any(|w| w == b"PRIVATE KEY-----");
    if !(has_begin && has_key) {
        return Err("key file does not contain a PEM private key".into());
    }
    // The gateway has no passphrase to open it with.
    if bytes
        .windows(26)
        .any(|w| w == b"ENCRYPTED PRIVATE KEY-----")
        || bytes.windows(20).any(|w| w == b"Proc-Type: 4,ENCRYPT")
    {
        return Err("private key is encrypted".into());
    }
    Ok(bytes)
}

fn is_base64url(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// The answer to an HTTP-01 challenge (RFC 8555, 8.3): `<token>.<thumbprint>`.
/// Anybody may ask for it, so a file with any other content is not there,
/// whoever has put it into the directory.
pub fn read_challenge(dirs: &[impl AsRef<Path>], token: &str) -> Option<String> {
    if !is_base64url(token) || token.len() > 128 {
        return None;
    }
    dirs.iter().find_map(|dir| {
        let file = open_regular_nofollow(&dir.as_ref().join(token), None).ok()?;
        let mut text = String::new();
        file.take(MAX_CHALLENGE_BYTES)
            .read_to_string(&mut text)
            .ok()?;
        let answer = text.trim_end();
        let thumbprint = answer.strip_prefix(token)?.strip_prefix('.')?;
        is_base64url(thumbprint).then(|| answer.to_owned())
    })
}

/// Checks that `candidate` canonicalizes inside one of the allowed ACME roots.
fn canonical_under_roots(candidate: &Path, roots: &[PathBuf]) -> Option<PathBuf> {
    let canon = fs::canonicalize(candidate).ok()?;
    let meta = fs::metadata(&canon).ok()?;
    if !meta.file_type().is_file() || meta.len() == 0 || meta.len() > MAX_PEM_BYTES {
        return None;
    }
    if roots.iter().any(|root| canon.starts_with(root)) {
        Some(canon)
    } else {
        None
    }
}

/// Locates and validates the issued `(fullchain, key)` pair for `domain` under
/// `ssl_acme_dir` (`/etc/ssl/acme`) or `state_dir` (`/etc/acme`), checking ECC
/// (`<domain>_ecc`), RSA (`<domain>`), and `/etc/ssl/acme` symlinks.
pub fn resolve_acme_cert_files(
    domain: &str,
    state_dir: &Path,
    ssl_acme_dir: &Path,
) -> Option<(PathBuf, PathBuf)> {
    if !is_valid_acme_domain(domain) {
        return None;
    }
    let mut allowed_roots = Vec::new();
    if let Ok(r) = fs::canonicalize(state_dir) {
        allowed_roots.push(r);
    }
    if let Ok(r) = fs::canonicalize(ssl_acme_dir) {
        if !allowed_roots.contains(&r) {
            allowed_roots.push(r);
        }
    }
    if allowed_roots.is_empty() {
        return None;
    }

    let candidates = [
        (
            ssl_acme_dir.join(format!("{domain}.fullchain.crt")),
            ssl_acme_dir.join(format!("{domain}.key")),
        ),
        (
            state_dir
                .join(format!("{domain}_ecc"))
                .join("fullchain.cer"),
            state_dir
                .join(format!("{domain}_ecc"))
                .join(format!("{domain}.key")),
        ),
        (
            state_dir.join(domain).join("fullchain.cer"),
            state_dir.join(domain).join(format!("{domain}.key")),
        ),
    ];

    for (cert_p, key_p) in candidates {
        let Some(cert_canon) = canonical_under_roots(&cert_p, &allowed_roots) else {
            continue;
        };
        let Some(key_canon) = canonical_under_roots(&key_p, &allowed_roots) else {
            continue;
        };
        let (Ok(cert), Ok(key)) = (
            read_validated_cert_pem(&cert_canon),
            read_validated_key_pem(&key_canon),
        ) else {
            continue;
        };
        // A client that was interrupted may have left a new key beside the
        // old certificate. Another candidate may still be complete.
        if matches!(
            check_pair(&cert, &key),
            Ok(PairCheck::Match | PairCheck::Unknown)
        ) {
            return Some((cert_canon, key_canon));
        }
    }
    None
}

/// Whether a `state_dir` from UCI may serve as a place to take certificates
/// from. The value is the operator's (anyone with `uci: acme` write), and
/// what is found below it is installed as the TLS identity by root, so it has
/// to be a directory that only its owner can write to, owned by the user the
/// broker runs as, and never the file system root.
fn is_private_state_dir(dir: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(canon) = fs::canonicalize(dir) else {
        // Not there yet: nothing can be taken from it either.
        return true;
    };
    if canon.parent().is_none() {
        return false;
    }
    let Ok(meta) = fs::metadata(&canon) else {
        return false;
    };
    let own_uid = fs::metadata("/proc/self").map(|m| m.uid()).unwrap_or(0);
    meta.is_dir() && meta.mode() & 0o022 == 0 && (meta.uid() == 0 || meta.uid() == own_uid)
}

/// Extracts ACME `state_dir` and configured `cert` sections from the JSON map
/// returned by `ubus call uci get '{"config":"acme"}'`, augmented with any
/// ready certificates already present in `ssl_acme_dir` / `state_dir`.
pub fn discover_acme_certs(
    uci_values: Option<&serde_json::Map<String, Value>>,
    active_domain: Option<&str>,
    default_state_dir: &Path,
    ssl_acme_dir: &Path,
) -> (PathBuf, Vec<AcmeCertInfo>) {
    let mut state_dir = default_state_dir.to_path_buf();
    let mut by_domain: BTreeMap<String, AcmeCertInfo> = BTreeMap::new();

    if let Some(vals) = uci_values {
        for sec in vals.values().filter_map(Value::as_object) {
            if sec.get(".type").and_then(Value::as_str) == Some("acme") {
                if let Some(sd) = sec.get("state_dir").and_then(Value::as_str) {
                    if sd.starts_with('/') && !sd.contains("..") && is_private_state_dir(sd) {
                        state_dir = PathBuf::from(sd);
                    }
                }
            }
        }
        for (sec_name, sec_val) in vals {
            let Some(sec) = sec_val.as_object() else {
                continue;
            };
            if sec.get(".type").and_then(Value::as_str) != Some("cert") {
                continue;
            }
            let enabled = sec
                .get("enabled")
                .and_then(Value::as_str)
                .is_none_or(|v| matches!(v, "1" | "true" | "yes" | "on"));
            let mut domains: Vec<String> = Vec::new();
            match sec.get("domains") {
                Some(Value::Array(arr)) => {
                    for d in arr.iter().filter_map(Value::as_str) {
                        let clean = d.trim().trim_start_matches("*.");
                        if is_valid_acme_domain(clean) {
                            domains.push(clean.to_owned());
                        }
                    }
                }
                Some(Value::String(s)) => {
                    for d in s.split_whitespace() {
                        let clean = d.trim().trim_start_matches("*.");
                        if is_valid_acme_domain(clean) {
                            domains.push(clean.to_owned());
                        }
                    }
                }
                _ => {}
            }
            let Some(main_domain) = domains.first().cloned() else {
                continue;
            };
            let ready = resolve_acme_cert_files(&main_domain, &state_dir, ssl_acme_dir).is_some();
            let active = active_domain.is_some_and(|a| a.eq_ignore_ascii_case(&main_domain));
            by_domain.insert(
                main_domain.clone(),
                AcmeCertInfo {
                    section: sec_name.clone(),
                    domain: main_domain,
                    domains,
                    enabled,
                    ready,
                    active,
                },
            );
        }
    }

    // Also detect certificates already issued under `/etc/ssl/acme` even if
    // not listed under a UCI `cert` section.
    if let Ok(entries) = fs::read_dir(ssl_acme_dir) {
        for entry in entries.flatten().take(64) {
            let name = entry.file_name();
            let Some(domain) = name.to_str().and_then(|s| s.strip_suffix(".fullchain.crt")) else {
                continue;
            };
            if !is_valid_acme_domain(domain) || by_domain.contains_key(domain) {
                continue;
            }
            if resolve_acme_cert_files(domain, &state_dir, ssl_acme_dir).is_some() {
                let active = active_domain.is_some_and(|a| a.eq_ignore_ascii_case(domain));
                by_domain.insert(
                    domain.to_owned(),
                    AcmeCertInfo {
                        section: domain.to_owned(),
                        domain: domain.to_owned(),
                        domains: vec![domain.to_owned()],
                        enabled: true,
                        ready: true,
                        active,
                    },
                );
            }
        }
    }

    (state_dir, by_domain.into_values().collect())
}

/// `true` for a file directly inside `/etc/luci-rs`: the only place where the
/// broker, the init script and the ACME hook replace TLS files. The test is
/// made on the configured text itself, so a value such as
/// `/etc/luci-rs/../shadow` or `/etc/luci-rs//cert.pem` is not accepted (the
/// init script reads the same option and applies the same rule).
pub fn is_managed_tls_path(path: &str) -> bool {
    path.strip_prefix("/etc/luci-rs/").is_some_and(|name| {
        !name.is_empty()
            && name != "."
            && name != ".."
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    })
}

/// Writes `data` to a new file beside `dest` (mode, group and content final,
/// synced) and returns its path; [`fs::rename`] then puts it in place.
fn stage_pem(
    dest: &Path,
    data: &[u8],
    mode: u32,
    group_gid: Option<u32>,
) -> Result<PathBuf, String> {
    let parent = dest
        .parent()
        .ok_or_else(|| "invalid TLS target path".to_owned())?;
    let name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "invalid TLS target filename".to_owned())?;
    fs::create_dir_all(parent).map_err(|e| format!("cannot create TLS dir: {e}"))?;

    if let Ok(meta) = fs::symlink_metadata(dest) {
        if !meta.file_type().is_file() {
            return Err("refusing to overwrite non-regular TLS target file".into());
        }
    }

    let mut suffix = random_hex_256().map_err(|e| format!("rng failed: {e}"))?;
    suffix.truncate(16);
    let tmp = parent.join(format!(".{name}.{suffix}.tmp"));

    let write_res = (|| -> Result<(), String> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)
            .map_err(|e| format!("create temp TLS file failed: {e}"))?;
        f.write_all(data)
            .map_err(|e| format!("write temp TLS file failed: {e}"))?;
        if let Some(gid) = group_gid {
            lchown_path(&tmp, None, Some(gid))
                .map_err(|e| format!("chgrp temp TLS file failed: {e}"))?;
        }
        f.set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|e| format!("chmod temp TLS file failed: {e}"))?;
        f.sync_all()
            .map_err(|e| format!("fsync temp TLS file failed: {e}"))?;
        Ok(())
    })();

    match write_res {
        Ok(()) => Ok(tmp),
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// Atomically installs a validated ACME certificate & private key pair to
/// `dest_cert` (`0644`) and `dest_key` (`0640` when `group_gid` is set, else
/// `0600`), owned by `root:<gateway_gid>`.
///
/// A key that does not belong to the certificate is refused. The gateway
/// would keep the running pair and serve a temporary self-signed certificate
/// after its next start.
pub fn install_tls_pair_atomic(
    cert_src: &Path,
    key_src: &Path,
    dest_cert: &Path,
    dest_key: &Path,
    group_gid: Option<u32>,
) -> Result<(), String> {
    let cert_bytes = read_validated_cert_pem(cert_src)?;
    let key_bytes = read_validated_key_pem(key_src)?;
    match check_pair(&cert_bytes, &key_bytes)? {
        PairCheck::Match => {}
        PairCheck::Mismatch => {
            return Err("the private key does not belong to the certificate".into());
        }
        PairCheck::Unknown => warn!(
            cert = %cert_src.display(),
            "cannot tell whether the private key belongs to this certificate; installing both"
        ),
    }
    let key_mode = if group_gid.is_some() { 0o640 } else { 0o600 };
    // Both files are complete and on disk before either takes its final
    // name: a full disk or a refused target leaves the old pair untouched,
    // not a new key beside the old certificate.
    let key_tmp = stage_pem(dest_key, &key_bytes, key_mode, group_gid)?;
    let cert_tmp = match stage_pem(dest_cert, &cert_bytes, 0o644, group_gid) {
        Ok(tmp) => tmp,
        Err(e) => {
            let _ = fs::remove_file(&key_tmp);
            return Err(e);
        }
    };
    let renamed = fs::rename(&key_tmp, dest_key)
        .and_then(|()| fs::rename(&cert_tmp, dest_cert))
        .map_err(|e| format!("rename TLS file failed: {e}"));
    if renamed.is_err() {
        let _ = fs::remove_file(&key_tmp);
        let _ = fs::remove_file(&cert_tmp);
    }
    for dir in [dest_key.parent(), dest_cert.parent()]
        .into_iter()
        .flatten()
    {
        if let Ok(dir) = File::open(dir) {
            let _ = dir.sync_all();
        }
    }
    renamed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls_pair::samples::{ec_certificate, ec_key_pem};
    use serde_json::json;
    use std::time::Duration;

    fn sample_cert() -> Vec<u8> {
        ec_certificate(1)
    }
    fn sample_key() -> Vec<u8> {
        ec_key_pem(1)
    }

    /// A new pair `src/{cert,key}.pem` and an old one `dst/{cert,key}.pem`.
    fn pair_dirs(tag: &str, cert: &[u8], key: &[u8]) -> [PathBuf; 5] {
        let root = std::env::temp_dir().join(format!("luci-rs-acme-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("dst")).unwrap();
        fs::write(root.join("src/cert.pem"), cert).unwrap();
        fs::write(root.join("src/key.pem"), key).unwrap();
        fs::write(root.join("dst/cert.pem"), b"old cert").unwrap();
        fs::write(root.join("dst/key.pem"), b"old key").unwrap();
        let files = ["src/cert.pem", "src/key.pem", "dst/cert.pem", "dst/key.pem"];
        let [a, b, c, d] = files.map(|f| root.join(f));
        [root, a, b, c, d]
    }

    /// R3-B8: the gateway cannot use such a pair.
    #[test]
    fn a_key_of_another_certificate_is_not_installed() {
        for (tag, cert, key, says) in [
            ("other", sample_cert(), ec_key_pem(2), "does not belong"),
            (
                "noder",
                b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n".to_vec(),
                sample_key(),
                "cannot be read",
            ),
        ] {
            let [root, cert_src, key_src, dest_cert, dest_key] = pair_dirs(tag, &cert, &key);
            let err = install_tls_pair_atomic(&cert_src, &key_src, &dest_cert, &dest_key, None)
                .unwrap_err();
            assert!(err.contains(says), "{err}");
            assert_eq!(fs::read(&dest_cert).unwrap(), b"old cert");
            assert_eq!(fs::read(&dest_key).unwrap(), b"old key");
            assert_eq!(fs::read_dir(root.join("dst")).unwrap().count(), 2);
            let _ = fs::remove_dir_all(&root);
        }
    }

    /// R3-B8: an unfinished renewal in one place does not hide the complete
    /// pair in another one.
    #[test]
    fn a_pair_that_does_not_match_is_not_offered() {
        let root = std::env::temp_dir().join(format!("luci-rs-acme-skip-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let (state, ssl) = (root.join("acme"), root.join("ssl"));
        let ecc = state.join("gw.example.com_ecc");
        let rsa = state.join("gw.example.com");
        for dir in [&ecc, &rsa, &ssl] {
            fs::create_dir_all(dir).unwrap();
        }
        fs::write(ecc.join("fullchain.cer"), sample_cert()).unwrap();
        fs::write(ecc.join("gw.example.com.key"), ec_key_pem(2)).unwrap();
        assert_eq!(
            resolve_acme_cert_files("gw.example.com", &state, &ssl),
            None
        );
        fs::write(rsa.join("fullchain.cer"), sample_cert()).unwrap();
        fs::write(rsa.join("gw.example.com.key"), sample_key()).unwrap();
        let (cert, _) = resolve_acme_cert_files("gw.example.com", &state, &ssl).unwrap();
        assert_eq!(cert, fs::canonicalize(rsa.join("fullchain.cer")).unwrap());
        let _ = fs::remove_dir_all(&root);
    }

    /// R3-B8: opening a FIFO waits for a writer that never comes.
    #[test]
    fn a_fifo_as_source_is_refused_at_once() {
        let [root, cert_src, ..] = pair_dirs("fifo", &sample_cert(), &sample_key());
        let fifo = root.join("src/fifo");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status();
        assert!(made.unwrap().success());
        // A check of the path before the read refuses a FIFO as well, but not
        // one that takes the place of the file after the check.
        let (tx, rx) = std::sync::mpsc::channel();
        let sources = [fifo, cert_src.with_file_name("absent"), root.join("src")];
        std::thread::spawn(move || {
            for path in sources {
                let _ = tx.send(read_pem_file(&path, "cert", "certificate"));
            }
        });
        let mut answers = Vec::new();
        for _ in 0..3 {
            answers.push(
                rx.recv_timeout(Duration::from_secs(2))
                    .expect("an answer")
                    .unwrap_err(),
            );
        }
        assert_eq!(answers[0], "certificate is not a regular file");
        assert!(answers[1].starts_with("cannot read cert: "), "{answers:?}");
        assert_eq!(answers[2], "certificate is not a regular file");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_pem_file_is_not_a_link_and_not_too_long() {
        let [root, cert_src, ..] = pair_dirs("size", &sample_cert(), &sample_key());
        let link = root.join("src/link.pem");
        std::os::unix::fs::symlink(&cert_src, &link).unwrap();
        assert!(read_validated_cert_pem(&link).is_err());
        let mut long = sample_cert();
        long.resize(MAX_PEM_BYTES as usize, b'\n');
        fs::write(&cert_src, &long).unwrap();
        assert_eq!(read_validated_cert_pem(&cert_src).unwrap(), long);
        long.push(b'\n');
        fs::write(&cert_src, &long).unwrap();
        let err = read_validated_cert_pem(&cert_src).unwrap_err();
        assert_eq!(err, "certificate file size out of bounds");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn managed_tls_path_is_a_plain_file_name_in_etc_luci_rs() {
        for ok in [
            "/etc/luci-rs/cert.pem",
            "/etc/luci-rs/key.pem",
            "/etc/luci-rs/my_cert-2.pem",
        ] {
            assert!(is_managed_tls_path(ok), "{ok}");
        }
        for bad in [
            "",
            "/etc/luci-rs",
            "/etc/luci-rs/",
            "/etc/luci-rs/.",
            "/etc/luci-rs/..",
            "/etc/luci-rs/../shadow",
            "/etc/luci-rs/../../bin/busybox",
            "/etc/luci-rs//cert.pem",
            "/etc/luci-rs/sub/cert.pem",
            "/etc/luci-rs/a:b",
            "/etc/luci-rs/a b",
            "/etc/luci-rsx/cert.pem",
            "/etc/ssl/cert.pem",
            "etc/luci-rs/cert.pem",
        ] {
            assert!(!is_managed_tls_path(bad), "{bad}");
        }
    }

    #[test]
    fn a_pair_that_cannot_be_staged_leaves_the_old_pair_untouched() {
        let root = std::env::temp_dir().join(format!("luci-rs-acme-pair-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("dst")).unwrap();
        let cert_src = root.join("src/cert.pem");
        let key_src = root.join("src/key.pem");
        fs::write(&cert_src, sample_cert()).unwrap();
        fs::write(&key_src, sample_key()).unwrap();
        let dest_key = root.join("dst/key.pem");
        fs::write(&dest_key, b"old key").unwrap();
        // The certificate target is a directory: it cannot be replaced.
        let dest_cert = root.join("dst/cert.pem");
        fs::create_dir_all(&dest_cert).unwrap();

        assert!(install_tls_pair_atomic(&cert_src, &key_src, &dest_cert, &dest_key, None).is_err());
        assert_eq!(fs::read(&dest_key).unwrap(), b"old key");
        let left: Vec<_> = fs::read_dir(root.join("dst"))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(left.len(), 2, "no temporary file is left: {left:?}");

        // A good target: both files are replaced.
        fs::remove_dir_all(&dest_cert).unwrap();
        install_tls_pair_atomic(&cert_src, &key_src, &dest_cert, &dest_key, None).unwrap();
        assert_eq!(fs::read(&dest_key).unwrap(), sample_key());
        assert_eq!(fs::read(&dest_cert).unwrap(), sample_cert());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn pem_checks_refuse_a_key_in_the_certificate_file_and_an_encrypted_key() {
        let root = std::env::temp_dir().join(format!("luci-rs-acme-pem-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let combined = root.join("combined.cer");
        fs::write(&combined, [sample_cert(), sample_key()].concat()).unwrap();
        assert!(read_validated_cert_pem(&combined).is_err());
        let plain = root.join("fullchain.cer");
        fs::write(&plain, sample_cert()).unwrap();
        assert!(read_validated_cert_pem(&plain).is_ok());

        let key = root.join("plain.key");
        fs::write(&key, sample_key()).unwrap();
        assert!(read_validated_key_pem(&key).is_ok());
        for locked in [
            &b"-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIB\n-----END ENCRYPTED PRIVATE KEY-----\n"[..],
            &b"-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00\n\nMIIB\n-----END RSA PRIVATE KEY-----\n"[..],
        ] {
            fs::write(&key, locked).unwrap();
            assert!(read_validated_key_pem(&key).is_err());
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_state_dir_others_can_write_to_is_not_taken_from_uci() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("luci-rs-acme-sd-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let private = root.join("private");
        let shared = root.join("shared");
        let fallback = root.join("default");
        for d in [&private, &shared, &fallback] {
            fs::create_dir_all(d).unwrap();
        }
        fs::set_permissions(&private, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
        let ssl = root.join("ssl");
        let chosen = |dir: &str| {
            let uci = json!({ "cfg01": { ".type": "acme", "state_dir": dir } });
            discover_acme_certs(uci.as_object(), None, &fallback, &ssl).0
        };
        assert_eq!(chosen(private.to_str().unwrap()), private);
        assert_eq!(chosen(shared.to_str().unwrap()), fallback);
        assert_eq!(chosen("/"), fallback);
        assert_eq!(chosen("/tmp"), fallback);
        assert_eq!(chosen("/etc/../tmp"), fallback);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_challenge_file_is_shown_only_when_it_is_the_answer_to_its_token() {
        let base = std::env::temp_dir().join(format!("lrs-challenge-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let dirs = [base.join("run"), base.join("www")];
        for dir in &dirs {
            fs::create_dir_all(dir).unwrap();
        }
        let read = |token: &str| read_challenge(&dirs, token);
        fs::write(dirs[0].join("tok_1-A"), "tok_1-A.thumb_print-9\n").unwrap();
        assert_eq!(read("tok_1-A").as_deref(), Some("tok_1-A.thumb_print-9"));
        fs::write(dirs[1].join("old"), "old.print").unwrap();
        assert_eq!(read("old").as_deref(), Some("old.print"));

        // Something else that got there, a link, or a name that is no token.
        let secret = base.join("secret");
        fs::write(&secret, "leaked.print").unwrap();
        std::os::unix::fs::symlink(&secret, dirs[0].join("leaked")).unwrap();
        fs::write(dirs[0].join("notes"), "root:$5$abc:1::\n").unwrap();
        fs::write(dirs[0].join("more"), "more.print\nand another line").unwrap();
        fs::write(dirs[0].join("long"), format!("long.{}", "a".repeat(600))).unwrap();
        fs::write(dirs[0].join("bytes"), b"bytes.\xff").unwrap();
        fs::write(dirs[0].join("a.b"), "a.b.print").unwrap();
        fs::create_dir(dirs[0].join("dir")).unwrap();
        for token in [
            "leaked",
            "notes",
            "more",
            "bytes",
            "a.b",
            "dir",
            "missing",
            "",
            ".",
            "..",
            "../secret",
        ] {
            assert_eq!(read(token), None, "{token:?}");
        }
        // Cut off rather than read without end, and then no answer to use.
        assert!(read("long").is_none_or(|text| text.len() <= 512));
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn domain_validation_rejects_traversal_and_accepts_hostnames() {
        assert!(is_valid_acme_domain("router.example.com"));
        assert!(is_valid_acme_domain("gw-1.lan"));
        assert!(!is_valid_acme_domain(""));
        assert!(!is_valid_acme_domain("../etc/shadow"));
        assert!(!is_valid_acme_domain("a/b"));
        assert!(!is_valid_acme_domain("-bad.example.com"));
        assert!(!is_valid_acme_domain("*.example.com"));
    }

    #[test]
    fn discovers_and_resolves_ecc_and_ssl_acme_certs_and_blocks_escapes() {
        let root = std::env::temp_dir().join(format!("luci-rs-acme-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let state_dir = root.join("acme");
        let ssl_dir = root.join("ssl_acme");
        let ecc_dir = state_dir.join("gw.example.com_ecc");
        fs::create_dir_all(&ecc_dir).unwrap();
        fs::create_dir_all(&ssl_dir).unwrap();

        fs::write(ecc_dir.join("fullchain.cer"), sample_cert()).unwrap();
        fs::write(ecc_dir.join("gw.example.com.key"), sample_key()).unwrap();

        // Escape symlink pointing outside state_dir must be rejected.
        let outside = root.join("secret.key");
        fs::write(&outside, sample_key()).unwrap();
        let evil_dir = state_dir.join("evil.example.com");
        fs::create_dir_all(&evil_dir).unwrap();
        fs::write(evil_dir.join("fullchain.cer"), sample_cert()).unwrap();
        std::os::unix::fs::symlink(&outside, evil_dir.join("evil.example.com.key")).unwrap();

        assert!(resolve_acme_cert_files("gw.example.com", &state_dir, &ssl_dir).is_some());
        assert!(resolve_acme_cert_files("evil.example.com", &state_dir, &ssl_dir).is_none());

        let uci = json!({
            "cfg01": { ".type": "acme", "state_dir": state_dir.to_str().unwrap() },
            "mycert": { ".type": "cert", "enabled": "1", "domains": ["gw.example.com"] },
            "pending": { ".type": "cert", "enabled": "1", "domains": ["pending.example.com"] },
        });
        let (_, certs) = discover_acme_certs(
            uci.as_object(),
            Some("gw.example.com"),
            &state_dir,
            &ssl_dir,
        );
        assert_eq!(certs.len(), 2);
        let gw = certs.iter().find(|c| c.domain == "gw.example.com").unwrap();
        assert!(gw.ready && gw.active);
        let pending = certs
            .iter()
            .find(|c| c.domain == "pending.example.com")
            .unwrap();
        assert!(!pending.ready && !pending.active);

        // Atomic install into target dir succeeds and rejects symlink target.
        let dest_dir = root.join("etc_luci_rs");
        let dest_cert = dest_dir.join("cert.pem");
        let dest_key = dest_dir.join("key.pem");
        let (src_c, src_k) =
            resolve_acme_cert_files("gw.example.com", &state_dir, &ssl_dir).unwrap();
        install_tls_pair_atomic(&src_c, &src_k, &dest_cert, &dest_key, None).unwrap();
        assert_eq!(fs::read(&dest_cert).unwrap(), sample_cert());
        assert_eq!(fs::read(&dest_key).unwrap(), sample_key());
        assert_eq!(
            fs::metadata(&dest_key).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let _ = fs::remove_dir_all(&root);
    }
}
