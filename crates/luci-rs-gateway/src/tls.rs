//! TLS configuration (`rustls`, TLS 1.2/1.3, HTTP/2 ALPN), cached certificate
//! metadata (zero per-request crypto), self-signed bootstrap, and SIGHUP reload.

use crate::hybrid_kx::with_hybrid_group;
use crate::security::sha256_hex;
use crate::shared_buf::read_bounded;
use luci_rs_broker::tls_pair::{check_der_pair, PairCheck};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;
use serde::Serialize;
use std::io::BufReader;
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio_rustls::TlsAcceptor;
use tracing::{error, info, warn};

#[derive(Debug, Error)]
pub enum TlsError {
    #[error("TLS I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("no certificate found in PEM file")]
    NoCertificate,
    #[error("no private key found in PEM file")]
    NoPrivateKey,
    #[error("rustls configuration error: {0}")]
    Rustls(String),
    #[error("{0}")]
    Unusable(String),
    #[error("self-signed generation failed: {0}")]
    CertGen(String),
    #[error("certificate or key file is missing: {0}")]
    Missing(String),
}

/// Cached certificate metadata exposed to the UI without per-request parsing.
#[derive(Debug, Clone, Serialize)]
pub struct CertMeta {
    pub sha256_fingerprint: String,
    pub loaded_at_unix: u64,
    pub self_signed: bool,
    pub cert_count: usize,
}

#[derive(Clone)]
pub struct TlsState {
    pub acceptor: TlsAcceptor,
    pub meta: CertMeta,
}

impl std::fmt::Debug for TlsState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsState")
            .field("meta", &self.meta)
            .finish()
    }
}

/// Reloadable TLS handle (`SIGHUP` swaps the inner `TlsState` atomically).
#[derive(Debug, Clone)]
pub struct TlsManager {
    inner: Arc<RwLock<TlsState>>,
    cert_path: std::path::PathBuf,
    key_path: std::path::PathBuf,
}

impl TlsManager {
    /// [`Self::load`] without a fallback pair.
    pub fn load_or_generate(cert_path: &Path, key_path: &Path) -> Result<Self, TlsError> {
        Self::load(cert_path, key_path, None)
    }

    /// Loads the pair on disk, or takes a temporary certificate when there
    /// is none.
    ///
    /// A pair that is there but cannot be used (cut short, a key that belongs
    /// to another certificate, a format rustls does not read) also gets a
    /// temporary certificate, with an error in the log. Refusing to start
    /// would take away the interface in which the operator can put a good
    /// pair back; with the classic interface switched off it would leave
    /// none. The pair on disk is loaded at the next reload once it is good.
    ///
    /// The temporary certificate is the `fallback` pair, which the init script
    /// makes. Without one that can be used, a build with the `ephemeral-cert`
    /// feature makes a certificate itself; any other reports what is wrong
    /// with the pair on disk.
    pub fn load(
        cert_path: &Path,
        key_path: &Path,
        fallback: Option<(&Path, &Path)>,
    ) -> Result<Self, TlsError> {
        let state = match load_tls_state(cert_path, key_path) {
            Ok(state) => state,
            Err(why) => temporary_tls_state(cert_path, key_path, fallback, why)?,
        };
        Ok(Self {
            inner: Arc::new(RwLock::new(state)),
            cert_path: cert_path.to_path_buf(),
            key_path: key_path.to_path_buf(),
        })
    }

    pub fn acceptor(&self) -> TlsAcceptor {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .acceptor
            .clone()
    }

    pub fn meta(&self) -> CertMeta {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .meta
            .clone()
    }

    /// Hot-reloads TLS cert/key from disk (e.g. on `SIGHUP` after `acme` renewal).
    ///
    /// A reload never creates a certificate. When a file is missing, unreadable
    /// or invalid, the running certificate stays in use and an error is
    /// returned (the pair may be in the middle of being replaced). Only when
    /// both are missing is the temporary self-signed certificate of this
    /// process kept silently: that is its normal state, and reloads have other
    /// reasons as well (such as `uci commit luci`). With one of the two on
    /// disk, somebody has tried to install a pair and must learn what is
    /// missing.
    pub fn reload(&self) -> Result<CertMeta, TlsError> {
        let missing = match (self.cert_path.try_exists()?, self.key_path.try_exists()?) {
            (true, true) => None,
            (true, false) => Some(&self.key_path),
            (false, true) => Some(&self.cert_path),
            (false, false) => {
                let current = self.meta();
                if current.self_signed {
                    return Ok(current);
                }
                Some(&self.cert_path)
            }
        };
        if let Some(missing) = missing {
            return Err(TlsError::Missing(missing.display().to_string()));
        }
        let next = load_tls_state(&self.cert_path, &self.key_path)?;
        let meta = next.meta.clone();
        *self.inner.write().unwrap_or_else(|e| e.into_inner()) = next;
        info!(fingerprint = %meta.sha256_fingerprint, "reloaded TLS certificate");
        Ok(meta)
    }
}

pub(crate) fn select_crypto_provider() -> rustls::crypto::CryptoProvider {
    #[cfg(feature = "tls-ring")]
    {
        // `ring` is our deliberate compact TLS provider for embedded OpenWrt routers
        // (aws-lc-rs requires CMake/heavy build tooling; mips/mipsel can enable `tls-rustcrypto`).
        #[allow(deprecated)]
        rustls::crypto::ring::default_provider()
    }
    #[cfg(all(not(feature = "tls-ring"), feature = "tls-rustcrypto"))]
    {
        rustls_rustcrypto::provider()
    }
}

fn load_tls_state(cert_path: &Path, key_path: &Path) -> Result<TlsState, TlsError> {
    let (certs, key) = load_cert_key_pair(cert_path, key_path)?;
    tls_state_from_pair(certs, key, false)
}

/// What to serve when the pair on disk cannot be loaded because of `why`.
fn temporary_tls_state(
    cert_path: &Path,
    key_path: &Path,
    fallback: Option<(&Path, &Path)>,
    why: TlsError,
) -> Result<TlsState, TlsError> {
    let prepared = fallback.and_then(|(cert, key)| {
        load_cert_key_pair(cert, key)
            .and_then(|(certs, key)| tls_state_from_pair(certs, key, true))
            .map_err(|e| warn!(cert = %cert.display(), "the fallback certificate is no help: {e}"))
            .ok()
    });
    #[cfg(feature = "ephemeral-cert")]
    let prepared = match prepared {
        None => {
            let (certs, key) = generate_ephemeral_self_signed()?;
            Some(tls_state_from_pair(certs, key, true)?)
        }
        prepared => prepared,
    };
    let Some(state) = prepared else {
        return Err(why);
    };
    let (cert, key) = (cert_path.display(), key_path.display());
    if matches!(why, TlsError::Missing(_)) {
        warn!(%cert, %key, "TLS cert/key not found; serving a temporary self-signed certificate");
    } else {
        error!(
            %cert, %key,
            "the TLS certificate and key on disk cannot be used ({why}); \
             serving a temporary self-signed certificate until they are replaced"
        );
    }
    Ok(state)
}

fn tls_state_from_pair(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    self_signed: bool,
) -> Result<TlsState, TlsError> {
    let leaf = certs.first().ok_or(TlsError::NoCertificate)?;
    // Not every provider can tell the public key of a private one. With such a
    // one rustls takes any certificate and any key, and no handshake succeeds.
    // The certificate is not checked for more than that: how a client judges
    // version 1 or an extension is up to the client, and without the listener
    // there is no page on which to replace the certificate.
    if !is_one_sequence(leaf) {
        return Err(TlsError::Unusable(
            "the certificate is cut off, or something follows it".into(),
        ));
    }
    if check_der_pair(leaf, &key).map_err(TlsError::Unusable)? == PairCheck::Mismatch {
        return Err(TlsError::Unusable(
            "the private key does not belong to the certificate".into(),
        ));
    }
    let fingerprint = sha256_hex(leaf);
    let cert_count = certs.len();

    let provider = with_hybrid_group(select_crypto_provider());
    let mut cfg = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| TlsError::Rustls(e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| TlsError::Rustls(e.to_string()))?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    let loaded_at_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    Ok(TlsState {
        acceptor: TlsAcceptor::from(Arc::new(cfg)),
        meta: CertMeta {
            sha256_fingerprint: fingerprint,
            loaded_at_unix,
            self_signed,
            cert_count,
        },
    })
}

/// Largest certificate or key file; a chain of ten certificates has 20 KiB.
const MAX_PEM_BYTES: u64 = 256 * 1024;

/// A reload runs on the only thread of the gateway: a FIFO at the configured
/// path would stop it, a huge file would take its memory.
fn read_pem_file(path: &Path) -> Result<Vec<u8>, TlsError> {
    match read_bounded(path, MAX_PEM_BYTES) {
        Ok(Some((_, data))) => Ok(data),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Err(TlsError::Missing(path.display().to_string()))
        }
        Err(e) => Err(e.into()),
        Ok(None) => Err(TlsError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "{} is not a regular file of at most {} KiB",
                path.display(),
                MAX_PEM_BYTES / 1024
            ),
        ))),
    }
}

const PEM_BEGIN: &[u8] = b"-----BEGIN ";

/// Tells PEM from DER. A DER file may hold the same words, in a comment for
/// one, but it is one sequence from its first byte to its last.
fn is_pem(data: &[u8]) -> bool {
    data.windows(PEM_BEGIN.len()).any(|w| w == PEM_BEGIN) && !is_one_sequence(data)
}

fn is_one_sequence(data: &[u8]) -> bool {
    let [0x30, first, rest @ ..] = data else {
        return false;
    };
    let count = match usize::from(*first) {
        short @ ..=0x7f => return rest.len() == short,
        long => long - 0x80,
    };
    let Some((length, value)) = rest.split_at_checked(count).filter(|_| count <= 4) else {
        return false;
    };
    let length = length.iter().fold(0u64, |n, b| n << 8 | u64::from(*b));
    value.len() as u64 == length
}

fn load_cert_key_pair(
    cert_path: &Path,
    key_path: &Path,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), TlsError> {
    let cert_bytes = read_pem_file(cert_path)?;
    let certs: Vec<CertificateDer<'static>> = if is_pem(&cert_bytes) {
        let mut reader = BufReader::new(cert_bytes.as_slice());
        rustls_pemfile::certs(&mut reader).collect::<Result<Vec<_>, _>>()?
    } else if !cert_bytes.is_empty() {
        // OpenWrt `px5g` generates raw ASN.1 DER certificates.
        vec![CertificateDer::from(cert_bytes)]
    } else {
        Vec::new()
    };
    if certs.is_empty() {
        return Err(TlsError::NoCertificate);
    }

    let key_bytes = read_pem_file(key_path)?;
    let key = if is_pem(&key_bytes) {
        let mut reader = BufReader::new(key_bytes.as_slice());
        rustls_pemfile::private_key(&mut reader)?.ok_or(TlsError::NoPrivateKey)?
    } else if !key_bytes.is_empty() {
        PrivateKeyDer::try_from(key_bytes).map_err(|_| TlsError::NoPrivateKey)?
    } else {
        return Err(TlsError::NoPrivateKey);
    };
    Ok((certs, key))
}

/// Names every generated certificate carries.
#[cfg(feature = "ephemeral-cert")]
const DEFAULT_CERT_NAMES: &[&str] = &["localhost", "127.0.0.1", "::1"];
/// Upper bound for the names of one certificate.
#[cfg(feature = "ephemeral-cert")]
const MAX_CERT_NAMES: usize = 32;
/// Validity of a generated certificate. Apple platforms refuse a server
/// certificate that is valid for more than 825 days, even one the user
/// trusted by hand. Since `not_before` starts yesterday (`today - 1`),
/// `not_after = today + (CERT_VALIDITY_DAYS - 1)` gives a strict 824-day span.
#[cfg(feature = "ephemeral-cert")]
const CERT_VALIDITY_DAYS: i64 = 824;

/// Calendar date (year, month, day) of a day number counted from 1970-01-01.
#[cfg(feature = "ephemeral-cert")]
fn civil_from_days(days: i64) -> (i32, u8, u8) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year as i32, month as u8, day as u8)
}

/// A DNS name or an IP address literal that may go into a certificate.
#[cfg(feature = "ephemeral-cert")]
fn is_valid_cert_name(name: &str) -> bool {
    if name.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// The given names (invalid ones dropped) plus the defaults, without duplicates.
#[cfg(feature = "ephemeral-cert")]
fn certificate_names(names: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for name in names
        .iter()
        .map(|n| n.trim().trim_matches(['[', ']']).to_ascii_lowercase())
        .chain(DEFAULT_CERT_NAMES.iter().map(|n| (*n).to_owned()))
    {
        if out.len() >= MAX_CERT_NAMES {
            break;
        }
        if is_valid_cert_name(&name) && !out.contains(&name) {
            out.push(name);
        }
    }
    out
}

#[cfg(feature = "ephemeral-cert")]
fn self_signed(names: &[String]) -> Result<(rcgen::Certificate, rcgen::KeyPair), TlsError> {
    let names = certificate_names(names);
    let common_name = names.first().cloned().unwrap_or_else(|| "OpenWrt".into());
    let mut params =
        rcgen::CertificateParams::new(names).map_err(|e| TlsError::CertGen(e.to_string()))?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, common_name);
    params
        .distinguished_name
        .push(rcgen::DnType::OrganizationName, "luci-rs");
    params
        .extended_key_usages
        .push(rcgen::ExtendedKeyUsagePurpose::ServerAuth);
    let today = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| (d.as_secs() / 86_400) as i64)
        .unwrap_or(0);
    let (y, m, d) = civil_from_days(today - 1);
    params.not_before = rcgen::date_time_ymd(y, m, d);
    let (y, m, d) = civil_from_days(today + CERT_VALIDITY_DAYS - 1);
    params.not_after = rcgen::date_time_ymd(y, m, d);
    let key = rcgen::KeyPair::generate().map_err(|e| TlsError::CertGen(e.to_string()))?;
    let cert = params
        .self_signed(&key)
        .map_err(|e| TlsError::CertGen(e.to_string()))?;
    Ok((cert, key))
}

#[cfg(feature = "ephemeral-cert")]
fn generate_ephemeral_self_signed(
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), TlsError> {
    let (cert, key) = self_signed(&[])?;
    let key_der = PrivateKeyDer::Pkcs8(key.serialize_der().into());
    Ok((vec![cert.der().clone()], key_der))
}

/// Writes `data` to `path` through a new file with `mode`, then renames it
/// into place, so a reader never sees a partial file and the key never exists
/// with wider permissions.
#[cfg(feature = "ephemeral-cert")]
fn write_new_file(path: &Path, data: &[u8], mode: u32) -> Result<(), TlsError> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".new");
    let tmp = std::path::PathBuf::from(tmp);
    let _ = std::fs::remove_file(&tmp);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)?;
    let written = file
        .write_all(data)
        .and_then(|()| file.sync_all())
        .and_then(|()| std::fs::rename(&tmp, path));
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    Ok(written?)
}

/// Creates a self-signed certificate for `names` and stores it with its key
/// (PEM; key mode 0600, certificate mode 0644).
///
/// For an installation that has neither `px5g` nor `openssl`, which the init
/// script of the OpenWrt package runs before the first start. A stored
/// certificate keeps its fingerprint across restarts, so the operator
/// can pin it or import it instead of accepting a new warning every time.
#[cfg(feature = "ephemeral-cert")]
pub fn generate_persistent(
    cert_path: &Path,
    key_path: &Path,
    names: &[String],
) -> Result<CertMeta, TlsError> {
    let (cert, key) = self_signed(names)?;
    write_new_file(key_path, key.serialize_pem().as_bytes(), 0o600)?;
    if let Err(e) = write_new_file(cert_path, cert.pem().as_bytes(), 0o644) {
        let _ = std::fs::remove_file(key_path);
        return Err(e);
    }
    Ok(load_tls_state(cert_path, key_path)?.meta)
}

// What the other builds have as well is in `tests/tls_pair.rs`.
#[cfg(all(test, feature = "ephemeral-cert"))]
mod tests {
    use super::*;

    #[test]
    fn generates_ephemeral_tls_state_and_caches_fingerprint() {
        let missing_cert = Path::new("/nonexistent/luci-rs-test.crt");
        let missing_key = Path::new("/nonexistent/luci-rs-test.key");
        let mgr = TlsManager::load_or_generate(missing_cert, missing_key).expect("tls");
        let meta = mgr.meta();
        assert!(meta.self_signed);
        assert_eq!(meta.cert_count, 1);
        assert_eq!(meta.sha256_fingerprint.len(), 64);
    }

    #[test]
    fn civil_dates_from_day_numbers() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
        assert_eq!(civil_from_days(19_723), (2024, 1, 1));
        assert_eq!(civil_from_days(19_782), (2024, 2, 29));
        assert_eq!(civil_from_days(19_783), (2024, 3, 1));
        assert_eq!(civil_from_days(20_088), (2024, 12, 31));
        assert_eq!(civil_from_days(47_482), (2100, 1, 1));
    }

    #[test]
    fn certificate_names_are_validated_deduplicated_and_bounded() {
        let names: Vec<String> = [
            "Router.LAN",
            "192.0.2.1",
            "2001:db8::1",
            "router.lan",
            "bad name",
            "-bad.example",
            "",
            "a/b",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        assert_eq!(
            certificate_names(&names),
            [
                "router.lan",
                "192.0.2.1",
                "2001:db8::1",
                "localhost",
                "127.0.0.1",
                "::1"
            ]
        );
        let many: Vec<String> = (0..100).map(|i| format!("host{i}.example")).collect();
        assert_eq!(certificate_names(&many).len(), MAX_CERT_NAMES);
    }

    #[test]
    fn stored_certificate_keeps_its_fingerprint_and_key_is_private() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("luci-rs-tls-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let cert = dir.join("cert.pem");
        let key = dir.join("key.pem");

        let names = ["router.lan".to_owned(), "192.0.2.1".to_owned()];
        let made = generate_persistent(&cert, &key, &names).expect("generate");
        assert!(!made.self_signed, "loaded from disk, not a temporary one");
        assert_eq!(
            std::fs::metadata(&key).expect("key").permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&cert).expect("cert").permissions().mode() & 0o777,
            0o644
        );
        assert!(!dir.join("key.pem.new").exists());

        // Two starts load the same certificate.
        let first = TlsManager::load_or_generate(&cert, &key).expect("first");
        let second = TlsManager::load_or_generate(&cert, &key).expect("second");
        assert_eq!(first.meta().sha256_fingerprint, made.sha256_fingerprint);
        assert_eq!(second.meta().sha256_fingerprint, made.sha256_fingerprint);

        // The names are in the certificate.
        let pem = std::fs::read(&cert).expect("read");
        let der = rustls_pemfile::certs(&mut pem.as_slice())
            .next()
            .expect("one certificate")
            .expect("valid PEM");
        let has = |needle: &[u8]| der.as_ref().windows(needle.len()).any(|w| w == needle);
        assert!(has(b"router.lan"));
        assert!(has(&[192, 0, 2, 1]));

        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    /// Round 2 (gateway F8): a reload while the pair on disk is incomplete or
    /// broken keeps the running certificate and reports an error. It used to
    /// swap in a temporary self-signed certificate.
    #[test]
    fn reload_keeps_the_running_certificate_when_the_pair_on_disk_is_unusable() {
        let dir = std::env::temp_dir().join(format!("luci-rs-tls-reload-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let cert = dir.join("cert.pem");
        let key = dir.join("key.pem");
        let made = generate_persistent(&cert, &key, &["router.lan".to_owned()]).expect("generate");
        let mgr = TlsManager::load_or_generate(&cert, &key).expect("load");
        let cert_pem = std::fs::read(&cert).expect("cert");
        let key_pem = std::fs::read(&key).expect("key");
        let unchanged = |what: &str| {
            let meta = mgr.meta();
            assert_eq!(meta.sha256_fingerprint, made.sha256_fingerprint, "{what}");
            assert!(!meta.self_signed, "{what}");
        };

        // The key is gone (for example between `rm` and `mv` of a renewal).
        std::fs::remove_file(&key).expect("rm key");
        assert!(matches!(mgr.reload(), Err(TlsError::Missing(_))));
        unchanged("missing key");

        // Both are gone.
        std::fs::remove_file(&cert).expect("rm cert");
        assert!(matches!(mgr.reload(), Err(TlsError::Missing(_))));
        unchanged("missing pair");

        // Present but not a certificate, or empty.
        std::fs::write(&key, &key_pem).expect("key back");
        std::fs::write(&cert, b"").expect("empty cert");
        assert!(mgr.reload().is_err());
        unchanged("empty certificate");
        std::fs::write(&cert, b"-----BEGIN CERTIFICATE-----\nnot base64\n").expect("bad cert");
        assert!(mgr.reload().is_err());
        unchanged("broken certificate");

        // A certificate with the key of another one.
        let other = dir.join("other");
        std::fs::create_dir_all(&other).expect("dir");
        generate_persistent(
            &other.join("cert.pem"),
            &other.join("key.pem"),
            &["router.lan".to_owned()],
        )
        .expect("second pair");
        std::fs::write(&cert, &cert_pem).expect("cert back");
        std::fs::copy(other.join("key.pem"), &key).expect("foreign key");
        assert!(mgr.reload().is_err());
        unchanged("mismatched pair");

        // The complete pair loads again; a new pair replaces the old one.
        std::fs::write(&key, &key_pem).expect("own key");
        let again = mgr.reload().expect("valid pair");
        assert_eq!(again.sha256_fingerprint, made.sha256_fingerprint);
        std::fs::copy(other.join("cert.pem"), &cert).expect("new cert");
        std::fs::copy(other.join("key.pem"), &key).expect("new key");
        let renewed = mgr.reload().expect("renewed pair");
        assert_ne!(renewed.sha256_fingerprint, made.sha256_fingerprint);
        assert!(!renewed.self_signed);

        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    /// A start with an unusable pair on disk serves a temporary certificate
    /// instead of failing, and takes the pair once it is good.
    #[test]
    fn start_with_an_unusable_pair_serves_a_temporary_certificate() {
        let dir = std::env::temp_dir().join(format!("luci-rs-tls-badstart-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("other")).expect("dir");
        let cert = dir.join("cert.pem");
        let key = dir.join("key.pem");
        let made = generate_persistent(&cert, &key, &["router.lan".to_owned()]).expect("generate");
        let key_pem = std::fs::read(&key).expect("key");
        generate_persistent(
            &dir.join("other/cert.pem"),
            &dir.join("other/key.pem"),
            &["router.lan".to_owned()],
        )
        .expect("second pair");

        // A key that belongs to another certificate.
        std::fs::copy(dir.join("other/key.pem"), &key).expect("foreign key");
        let mgr = TlsManager::load_or_generate(&cert, &key).expect("starts anyway");
        let temporary = mgr.meta();
        assert!(temporary.self_signed);
        assert_ne!(temporary.sha256_fingerprint, made.sha256_fingerprint);
        // Still unusable: the temporary certificate stays.
        assert!(mgr.reload().is_err());
        assert_eq!(mgr.meta().sha256_fingerprint, temporary.sha256_fingerprint);
        // Repaired: the pair on disk is served.
        std::fs::write(&key, &key_pem).expect("own key");
        let loaded = mgr.reload().expect("good pair");
        assert_eq!(loaded.sha256_fingerprint, made.sha256_fingerprint);
        assert!(!loaded.self_signed);

        // A file cut short, and an empty one.
        std::fs::write(&cert, b"-----BEGIN CERTIFICATE-----\nMIIB").expect("cut");
        assert!(
            TlsManager::load_or_generate(&cert, &key)
                .expect("cut")
                .meta()
                .self_signed
        );
        std::fs::write(&key, b"").expect("empty");
        assert!(
            TlsManager::load_or_generate(&cert, &key)
                .expect("empty")
                .meta()
                .self_signed
        );

        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    /// Round 3 (G7): with one file of the pair on disk, a gateway that serves
    /// a temporary certificate kept it without a word.
    #[test]
    fn reload_with_half_a_pair_reports_the_missing_file() {
        let dir = std::env::temp_dir().join(format!("luci-rs-tls-half-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let cert = dir.join("cert.pem");
        let key = dir.join("key.pem");
        let mgr = TlsManager::load_or_generate(&cert, &key).expect("temporary");
        let temporary = mgr.meta();
        assert!(temporary.self_signed);

        let made = generate_persistent(&cert, &key, &["router.lan".to_owned()]).expect("generate");
        for (gone, name) in [(&key, "key.pem"), (&cert, "cert.pem")] {
            let away = dir.join("away");
            std::fs::rename(gone, &away).expect("away");
            match mgr.reload() {
                Err(TlsError::Missing(path)) => assert!(path.ends_with(name), "{path}"),
                other => panic!("{name}: {other:?}"),
            }
            assert_eq!(mgr.meta().sha256_fingerprint, temporary.sha256_fingerprint);
            std::fs::rename(&away, gone).expect("back");
        }
        let loaded = mgr.reload().expect("whole pair");
        assert_eq!(loaded.sha256_fingerprint, made.sha256_fingerprint);

        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    /// Round 3 (G7): what is not a regular file of a sane size is refused
    /// without being read; the running certificate stays.
    #[test]
    fn reload_refuses_what_is_no_small_regular_file() {
        let dir = std::env::temp_dir().join(format!("luci-rs-tls-kind-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("directory")).expect("dir");
        let cert = dir.join("cert.pem");
        let key = dir.join("key.pem");
        let made = generate_persistent(&cert, &key, &["router.lan".to_owned()]).expect("generate");
        let mgr = TlsManager::load_or_generate(&cert, &key).expect("load");

        // The certificate itself, followed by more than the limit.
        let mut large = std::fs::read(&cert).expect("cert");
        large.resize(300 * 1024, b'\n');
        std::fs::write(dir.join("large"), &large).expect("large");
        let fifo = std::process::Command::new("mkfifo")
            .arg(dir.join("fifo"))
            .status()
            .expect("mkfifo");
        assert!(fifo.success());

        for path in [&cert, &key] {
            let away = dir.join("away");
            std::fs::rename(path, &away).expect("away");
            for kind in ["large", "directory", "fifo"] {
                std::os::unix::fs::symlink(dir.join(kind), path).expect("link");
                // In a thread: opening the FIFO would wait for a writer.
                let (tx, rx) = std::sync::mpsc::channel();
                let reload = mgr.clone();
                std::thread::spawn(move || tx.send(reload.reload().map_err(|e| e.to_string())));
                let result = rx
                    .recv_timeout(std::time::Duration::from_secs(5))
                    .unwrap_or_else(|_| panic!("{kind}: the reload hangs"));
                let error = result.expect_err(kind);
                assert!(error.contains("not a regular file"), "{kind}: {error}");
                assert_eq!(mgr.meta().sha256_fingerprint, made.sha256_fingerprint);
                std::fs::remove_file(path).expect("unlink");
            }
            std::fs::rename(&away, path).expect("back");
        }
        mgr.reload().expect("the good pair again");

        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    /// The temporary certificate of a start without files survives reloads.
    #[test]
    fn reload_without_files_keeps_the_temporary_certificate() {
        let mgr = TlsManager::load_or_generate(
            Path::new("/nonexistent/luci-rs-reload.crt"),
            Path::new("/nonexistent/luci-rs-reload.key"),
        )
        .expect("tls");
        let before = mgr.meta();
        let after = mgr.reload().expect("kept");
        assert!(after.self_signed);
        assert_eq!(after.sha256_fingerprint, before.sha256_fingerprint);
    }
}
