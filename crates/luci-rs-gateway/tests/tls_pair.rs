//! Pairs of a certificate and a key, as `openssl` and `px5g` write them: which
//! ones the gateway serves, with either TLS provider, and what the broker's
//! comparison (`luci_rs_broker::tls_pair`) says about them.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use luci_rs_gateway::security::sha256_hex;
use luci_rs_gateway::tls::TlsManager;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use tokio_rustls::TlsConnector;

#[cfg(feature = "ephemeral-cert")]
mod generated {
    use luci_rs_broker::tls_pair::{check_pair, PairCheck};
    use rcgen::{
        CertificateParams, KeyPair, SignatureAlgorithm, PKCS_ECDSA_P256_SHA256,
        PKCS_ECDSA_P384_SHA384, PKCS_ED25519,
    };

    fn pair(alg: &'static SignatureAlgorithm) -> (String, String) {
        let key = KeyPair::generate_for(alg).unwrap();
        let names = vec!["router.example.com".to_owned()];
        let cert = CertificateParams::new(names)
            .unwrap()
            .self_signed(&key)
            .unwrap();
        (cert.pem(), key.serialize_pem())
    }

    fn check(cert: &str, key: &str) -> PairCheck {
        check_pair(cert.as_bytes(), key.as_bytes()).unwrap()
    }

    #[test]
    fn real_pairs_are_told_apart() {
        let (cert, key) = pair(&PKCS_ECDSA_P256_SHA256);
        let (cert_384, key_384) = pair(&PKCS_ECDSA_P384_SHA384);
        let (_, other_key) = pair(&PKCS_ECDSA_P256_SHA256);
        assert_eq!(check(&cert, &key), PairCheck::Match);
        assert_eq!(check(&cert_384, &key_384), PairCheck::Match);
        assert_eq!(check(&cert, &other_key), PairCheck::Mismatch);
        assert_eq!(check(&cert, &key_384), PairCheck::Mismatch);
        let (ed_cert, ed_key) = pair(&PKCS_ED25519);
        assert_eq!(check(&ed_cert, &ed_key), PairCheck::Unknown);
    }
}

// The same choice as that of the gateway, which has the reasons.
#[allow(deprecated)]
fn provider() -> CryptoProvider {
    #[cfg(feature = "tls-ring")]
    return rustls::crypto::ring::default_provider();
    #[cfg(not(feature = "tls-ring"))]
    return rustls_rustcrypto::provider();
}

fn der(text: &str) -> Vec<u8> {
    let text: String = text.split_whitespace().collect();
    BASE64.decode(text).unwrap()
}

fn pem(label: &str, der: &[u8]) -> Vec<u8> {
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in BASE64.encode(der).as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out.into_bytes()
}

/// The files that the gateway is told to use.
struct Files {
    dir: PathBuf,
}

impl Files {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("lrs-pair-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self { dir }
    }

    fn write(&self, cert: &[u8], key: &[u8]) {
        fs::write(self.dir.join("cert"), cert).unwrap();
        fs::write(self.dir.join("key"), key).unwrap();
    }

    fn start(&self) -> Result<TlsManager, String> {
        TlsManager::load_or_generate(&self.dir.join("cert"), &self.dir.join("key"))
            .map_err(|e| e.to_string())
    }

    fn start_with(&self, fallback: &Files) -> Result<TlsManager, String> {
        let (cert, key) = (fallback.dir.join("cert"), fallback.dir.join("key"));
        TlsManager::load(
            &self.dir.join("cert"),
            &self.dir.join("key"),
            Some((&cert, &key)),
        )
        .map_err(|e| e.to_string())
    }
}

impl Drop for Files {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// A browser that trusts `cert` and no other one connects.
async fn connects(gateway: &TlsManager, cert: &[u8]) -> bool {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(cert.to_vec())).unwrap();
    let config = ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = ServerName::try_from("router.example.com").unwrap();
    let (near, far) = tokio::io::duplex(16 * 1024);
    let connector = TlsConnector::from(Arc::new(config));
    let (browser, server) = tokio::join!(
        connector.connect(name, near),
        gateway.acceptor().accept(far)
    );
    browser.is_ok() && server.is_ok()
}

#[tokio::test]
async fn pairs_that_tools_write_are_served() {
    let (ec, sec1, pkcs8) = (der(EC_CERT), der(EC_KEY_SEC1), der(EC_KEY_PKCS8));
    let (rsa, pkcs1) = (der(RSA_CERT), der(RSA_KEY_PKCS1));
    let (ed25519, comment) = (der(ED25519_CERT), der(COMMENT_CERT));
    let cert_pem = |der: &[u8]| pem("CERTIFICATE", der);
    let parameters = der("BggqhkjOPQMBBw==");
    let files = Files::new("good");
    for (what, cert, file, key) in [
        (
            "openssl req",
            &ec,
            cert_pem(&ec),
            pem("PRIVATE KEY", &pkcs8),
        ),
        (
            "openssl req -outform der",
            &ec,
            ec.clone(),
            pem("PRIVATE KEY", &pkcs8),
        ),
        ("px5g -der", &ec, ec.clone(), sec1.clone()),
        ("DER, PKCS#8", &ec, ec.clone(), pkcs8.clone()),
        (
            "openssl ecparam -genkey",
            &ec,
            cert_pem(&ec),
            [
                pem("EC PARAMETERS", &parameters),
                pem("EC PRIVATE KEY", &sec1),
            ]
            .concat(),
        ),
        // With a chain, and with the text that openssl s_client puts before.
        (
            "a chain",
            &ec,
            [
                b"0 s:CN = router.example.com\n".to_vec(),
                cert_pem(&ec),
                cert_pem(&rsa),
            ]
            .concat(),
            pem("EC PRIVATE KEY", &sec1),
        ),
        ("RSA", &rsa, cert_pem(&rsa), pem("RSA PRIVATE KEY", &pkcs1)),
        ("RSA, px5g -der", &rsa, rsa.clone(), pkcs1.clone()),
        // This key does not tell whether it belongs to the certificate.
        (
            "Ed25519",
            &ed25519,
            cert_pem(&ed25519),
            pem("PRIVATE KEY", &der(ED25519_KEY)),
        ),
        // DER, although the file has the words that begin PEM.
        ("a comment", &comment, comment.clone(), sec1.clone()),
    ] {
        files.write(&file, &key);
        let gateway = files.start().unwrap_or_else(|e| panic!("{what}: {e}"));
        let meta = gateway.meta();
        assert!(!meta.self_signed, "{what}");
        assert_eq!(meta.sha256_fingerprint, sha256_hex(cert), "{what}");
        assert!(connects(&gateway, cert).await, "{what}");
        gateway.reload().unwrap_or_else(|e| panic!("{what}: {e}"));
        assert!(connects(&gateway, cert).await, "{what}");
    }
}

/// Round 4 (G1): the provider for MIPS cannot tell whether a key belongs to a
/// certificate. A reload in the middle of a renewal, or with something else in
/// the place of the certificate, replaced a pair that worked by one that did
/// not.
#[tokio::test]
async fn a_pair_that_cannot_work_is_refused_at_the_start_and_on_reload() {
    let (ec, sec1, rsa) = (der(EC_CERT), der(EC_KEY_SEC1), der(RSA_CERT));
    let good = (pem("CERTIFICATE", &ec), pem("EC PRIVATE KEY", &sec1));
    let longer = [ec.as_slice(), &[0]].concat();
    let files = Files::new("bad");
    files.write(&good.0, &good.1);
    let gateway = files.start().unwrap();
    for (what, cert, key) in [
        ("another key", ec.clone(), der(OTHER_EC_KEY)),
        (
            "another key, PEM",
            good.0.clone(),
            pem("EC PRIVATE KEY", &der(OTHER_EC_KEY)),
        ),
        ("a key of another kind", rsa.clone(), sec1.clone()),
        ("a key of another kind", ec.clone(), der(RSA_KEY_PKCS1)),
        ("a key of another kind", ec.clone(), der(ED25519_KEY)),
        (
            "no certificate",
            b"<html>404</html>\n".to_vec(),
            sec1.clone(),
        ),
        (
            "no certificate in PEM",
            pem("CERTIFICATE", &[0x30, 3, 2, 1, 1]),
            good.1.clone(),
        ),
        (
            "half a certificate",
            ec[..ec.len() / 2].to_vec(),
            sec1.clone(),
        ),
        ("more than a certificate", longer, sec1.clone()),
        ("no key", good.0.clone(), b"secret\n".to_vec()),
        ("half a key", good.0.clone(), sec1[..40].to_vec()),
        ("the certificate twice", good.0.clone(), good.0.clone()),
    ] {
        files.write(&cert, &key);
        // The gateway starts with a certificate that it makes for itself, if
        // it can make one.
        let started = files.start().map(|g| g.meta().self_signed).ok();
        let expected = cfg!(feature = "ephemeral-cert").then_some(true);
        assert_eq!(started, expected, "{what}");
        assert!(gateway.reload().is_err(), "{what}");
        assert_eq!(gateway.meta().sha256_fingerprint, sha256_hex(&ec), "{what}");
        assert!(connects(&gateway, &ec).await, "{what}");
    }
    // The renewal is complete.
    files.write(&rsa, &der(RSA_KEY_PKCS1));
    let renewed = gateway.reload().unwrap();
    assert_eq!(renewed.sha256_fingerprint, sha256_hex(&rsa));
    assert!(connects(&gateway, &rsa).await);
    assert!(!connects(&gateway, &ec).await);
}

/// Looks at the signature of the handshake only, like an operator who goes on
/// after the warning of the browser.
#[derive(Debug)]
struct AnyCertificate(CryptoProvider);

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// `openssl x509 -req` wrote version 1 for a long time, and a certificate may
/// have an extension that nobody here knows. The build for MIPS served them
/// before and must not end over them: there would be no page left on which to
/// install another one.
#[tokio::test]
async fn a_certificate_that_only_a_browser_can_judge_is_served_where_it_can_be() {
    let files = Files::new("odd");
    let fallback = Files::new("odd-fallback");
    fallback.write(&der(RSA_CERT), &der(RSA_KEY_PKCS1));
    for (what, cert) in [
        ("version 1", der(V1_CERT)),
        ("an unknown critical extension", der(CRITICAL_CERT)),
    ] {
        files.write(&pem("CERTIFICATE", &cert), &der(EC_KEY_SEC1));
        let gateway = files
            .start_with(&fallback)
            .unwrap_or_else(|e| panic!("{what}: {e}"));
        // ring refuses it: such a build has to serve the other certificate.
        let own = cfg!(feature = "tls-ring");
        assert_eq!(gateway.meta().self_signed, own, "{what}");
        let config = ClientConfig::builder_with_provider(Arc::new(provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyCertificate(provider())))
            .with_no_client_auth();
        let name = ServerName::try_from("router.example.com").unwrap();
        let (near, far) = tokio::io::duplex(16 * 1024);
        let connector = TlsConnector::from(Arc::new(config));
        let (browser, server) = tokio::join!(
            connector.connect(name, near),
            gateway.acceptor().accept(far)
        );
        browser.unwrap_or_else(|e| panic!("{what}: {e}"));
        server.unwrap_or_else(|e| panic!("{what}: {e}"));
    }
}

/// The init script makes the pair that is served while the configured one is
/// missing or broken. Without it a build that cannot make a certificate would
/// not start, and there would be no page on which to install another one.
#[tokio::test]
async fn the_fallback_pair_is_served_until_the_configured_one_is_good() {
    let (ec, rsa) = (der(EC_CERT), der(RSA_CERT));
    let (files, fallback) = (Files::new("own"), Files::new("fallback"));
    fallback.write(&rsa, &der(RSA_KEY_PKCS1));

    let gateway = files.start_with(&fallback).unwrap();
    assert!(gateway.meta().self_signed, "no pair at all");
    assert!(connects(&gateway, &rsa).await);
    // A reload without a pair is nothing special: that is the normal state.
    assert!(gateway.reload().unwrap().self_signed);

    files.write(&ec, &der(OTHER_EC_KEY));
    let gateway = files.start_with(&fallback).unwrap();
    assert!(gateway.meta().self_signed, "another key");
    assert_eq!(gateway.meta().sha256_fingerprint, sha256_hex(&rsa));
    assert!(gateway.reload().is_err());
    assert!(connects(&gateway, &rsa).await);

    files.write(&ec, &der(EC_KEY_SEC1));
    assert!(!gateway.reload().unwrap().self_signed, "repaired");
    assert!(connects(&gateway, &ec).await);
    let gateway = files.start_with(&fallback).unwrap();
    assert!(!gateway.meta().self_signed, "a good pair comes first");
    assert_eq!(gateway.meta().sha256_fingerprint, sha256_hex(&ec));
}

/// A build that cannot make a certificate says what is wrong with the files,
/// not that it cannot make one, nor what is wrong with the fallback.
#[cfg(not(feature = "ephemeral-cert"))]
#[test]
fn a_start_without_a_usable_pair_says_why() {
    let (files, fallback) = (Files::new("why"), Files::new("why-fallback"));
    fallback.write(b"", b"");
    for start in [files.start(), files.start_with(&fallback)] {
        let missing = start.unwrap_err();
        assert!(
            missing.contains("missing") && missing.contains("/cert"),
            "{missing}"
        );
    }
    files.write(&der(EC_CERT), &der(OTHER_EC_KEY));
    for start in [files.start(), files.start_with(&fallback)] {
        let mismatch = start.unwrap_err();
        assert!(mismatch.contains("does not belong"), "{mismatch}");
    }
}

// Made with openssl for these tests, for a name that is reserved for examples.
// Valid until 2126.

const EC_CERT: &str = "
    MIIBkTCCATigAwIBAgIUE9q3Vv5uIRezeUFLCfUsSnDsXNowCgYIKoZIzj0EAwIwHTEbMBkGA1UEAwwScm91dGVyLmV4
    YW1wbGUuY29tMCAXDTI2MTIyODExNTU1MloYDzIxMjYxMjA0MTE1NTUyWjAdMRswGQYDVQQDDBJyb3V0ZXIuZXhhbXBs
    ZS5jb20wWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAR12Brn2z16VJAReYOy/tQARO4vkkfZyQJNjt27rxhyEEFAvk10
    TPFYQHkdMPwb5mMNwM0g9Ie4x8OrjDt2Rvowo1QwUjAMBgNVHRMBAf8EAjAAMCMGA1UdEQQcMBqCEnJvdXRlci5leGFt
    cGxlLmNvbYcEwAACATAdBgNVHQ4EFgQUFk57oY9eBhcoBkjHxTaXz20uW2MwCgYIKoZIzj0EAwIDRwAwRAIgC6dNaXdD
    s6mOCKV5Xm/tcsV9DP5jB0gAGPD7v4Wzq0kCICNyUnpHMjzrEIJilxVO0Bx1u5EhkHyq4uOYfDwGshxa
";
/// The key of `EC_CERT` in two forms.
const V1_CERT: &str = "
    MIIBNTCB3QIUZeQaGxauFNvfODalRMOUW3mu8rEwCgYIKoZIzj0EAwIwHTEbMBkGA1UEAwwScm91dGVyLmV4YW1wbGUu
    Y29tMCAXDTI2MTIyODEzMzMwOFoYDzIxMjYxMjA0MTMzMzA4WjAdMRswGQYDVQQDDBJyb3V0ZXIuZXhhbXBsZS5jb20w
    WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAR12Brn2z16VJAReYOy/tQARO4vkkfZyQJNjt27rxhyEEFAvk10TPFYQHkd
    MPwb5mMNwM0g9Ie4x8OrjDt2RvowMAoGCCqGSM49BAMCA0cAMEQCIFDUEpV13rea6WcJfVnm+ByVyK00LCX6yV5LckFG
    W92pAiAPcQQ+X4YrJEzUt1pMfXCCvloCvsSc3HaWrZvAmk912A==";
const CRITICAL_CERT: &str = "
    MIIBkjCCATigAwIBAgIUen1PDLBTFfb5BhjlM2NjqZ3hfL4wCgYIKoZIzj0EAwIwHTEbMBkGA1UEAwwScm91dGVyLmV4
    YW1wbGUuY29tMCAXDTI2MTIyODEzMzMwOFoYDzIxMjYxMjA0MTMzMzA4WjAdMRswGQYDVQQDDBJyb3V0ZXIuZXhhbXBs
    ZS5jb20wWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAR12Brn2z16VJAReYOy/tQARO4vkkfZyQJNjt27rxhyEEFAvk10
    TPFYQHkdMPwb5mMNwM0g9Ie4x8OrjDt2Rvowo1QwUjAdBgNVHREEFjAUghJyb3V0ZXIuZXhhbXBsZS5jb20wEgYJKwYB
    BAGDsgMBAQH/BAIFADAdBgNVHQ4EFgQUFk57oY9eBhcoBkjHxTaXz20uW2MwCgYIKoZIzj0EAwIDSAAwRQIhALQWQ1iF
    gqZCwAFJTnWSXForu2y82E+B6Q483gELTXNKAiANI7cY1zS0vI2Bmq+nUa2cPcHTS/lowV5+r55iMKngLg==";
const EC_KEY_SEC1: &str = "
    MHcCAQEEIFvWy8/dBw/rKLjrygJLjovFuThhoeZ7qYO8BWnADwULoAoGCCqGSM49AwEHoUQDQgAEddga59s9elSQEXmD
    sv7UAETuL5JH2ckCTY7du68YchBBQL5NdEzxWEB5HTD8G+ZjDcDNIPSHuMfDq4w7dkb6MA==
";
const EC_KEY_PKCS8: &str = "
    MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgW9bLz90HD+souOvKAkuOi8W5OGGh5nupg7wFacAPBQuh
    RANCAAR12Brn2z16VJAReYOy/tQARO4vkkfZyQJNjt27rxhyEEFAvk10TPFYQHkdMPwb5mMNwM0g9Ie4x8OrjDt2Rvow
";
/// For the same key, with "-----BEGIN CERTIFICATE-----" in a comment.
const COMMENT_CERT: &str = "
    MIIB0jCCAXigAwIBAgIUIefRqVihbPu3issp3morLGCopi0wCgYIKoZIzj0EAwIwHTEbMBkGA1UEAwwScm91dGVyLmV4
    YW1wbGUuY29tMCAXDTI2MTIyODExNTU1MloYDzIxMjYxMjA0MTE1NTUyWjAdMRswGQYDVQQDDBJyb3V0ZXIuZXhhbXBs
    ZS5jb20wWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAR12Brn2z16VJAReYOy/tQARO4vkkfZyQJNjt27rxhyEEFAvk10
    TPFYQHkdMPwb5mMNwM0g9Ie4x8OrjDt2Rvowo4GTMIGQMAwGA1UdEwEB/wQCMAAwIwYDVR0RBBwwGoIScm91dGVyLmV4
    YW1wbGUuY29thwTAAAIBMDwGCWCGSAGG+EIBDQQvFi0tLS0tLUJFR0lOIENFUlRJRklDQVRFLS0tLS0gaXMgaG93IFBF
    TSBzdGFydHMwHQYDVR0OBBYEFBZOe6GPXgYXKAZIx8U2l89tLltjMAoGCCqGSM49BAMCA0gAMEUCIQDm1EGYNDC+a+xh
    iho9mwuWYRHXLDVBnN5VTBQmSQC2SQIgJCaCE+KPcHTgp7WbnOpeG2EdDULmAg2YcAffSaP8w9E=
";
/// Belongs to none of the certificates.
const OTHER_EC_KEY: &str = "
    MHcCAQEEILa9o2kU6VHeS/vWpikBhoZLLC7/BstpvA0V3lrZFHDaoAoGCCqGSM49AwEHoUQDQgAEFlfSNI2tL01gDJDh
    Bqk9h8X8QA1IlQzmNDyHvJs5uKBoS0/eUevC3cUcQBaHncWvcz4kPtfbx/pcyuDwo/ZNeQ==
";
const RSA_CERT: &str = "
    MIIDHjCCAgagAwIBAgIUIGS1Qv3VHlw7dsP1qzKNmGmMi0MwDQYJKoZIhvcNAQELBQAwHTEbMBkGA1UEAwwScm91dGVy
    LmV4YW1wbGUuY29tMCAXDTI2MTIyODExNTU1MloYDzIxMjYxMjA0MTE1NTUyWjAdMRswGQYDVQQDDBJyb3V0ZXIuZXhh
    bXBsZS5jb20wggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCZRgs+vb+4d9+Pmz4H0oif0k6eewaJL9zA+dL9
    fLQgowQ07TyrflSZltAKaM/DT/YcZkDRa60dMlraKmjO5holHyk7KWLb0h0NpDi64q98RG8EW9J4nnxvh17DOWQwN6xS
    w2sAFCDGLu4ZFowJFlLg3W8wKKSZnE94T3qfu3XqoaOzoPT+Jo2kmREFWNpxxvR+8ZBd3Atoq9pYMXZjcNYjEUNRno06
    JEN5684mpOs4UCiWIMIwsmFU1XX3sbbh7MOcxDs5tGQZw750aqoWwNzYdUZ2Rt+JXnuge8WjYHqZinKiQQHth/GmvpeB
    jYAHFaFvuAGgRhnFupwBLI4qgcF/AgMBAAGjVDBSMAwGA1UdEwEB/wQCMAAwIwYDVR0RBBwwGoIScm91dGVyLmV4YW1w
    bGUuY29thwTAAAIBMB0GA1UdDgQWBBTjFZTYuBvALbUgyiT5MFMDm/7ZUjANBgkqhkiG9w0BAQsFAAOCAQEADFcV4y9h
    /kZd0r7eJ4R1DcNR4N3TZfxV4mCmTdv1cyYcCEeIrQ+PSp/tKG53BvQxMLhxwjPr7Up+0PngLS+2Y2cHGc2Tr4fX+f+N
    trOKrlcw1cF9HoAUceZqQMQk63kXsZvk85INP+g5PX4PRWQsuQEBzAinBIpCwCk4+iFRCzH+xX9DA4MZg6zZVKbEqCj1
    n2LQCkcxJUd9aEViOfUWbL8RCaiBPErmX1paO2fQWevEuNPIkQF8c2vkCp57CCo+VewDPqJ24Jb6QM5jGjhEO8D6z7pM
    irjwADozeSAqA7Uf/8lIt2GA9BSXcbr/wYKl7hRkYJbTRnIIj+WtpIpqTg==
";
const RSA_KEY_PKCS1: &str = "
    MIIEowIBAAKCAQEAmUYLPr2/uHffj5s+B9KIn9JOnnsGiS/cwPnS/Xy0IKMENO08q35UmZbQCmjPw0/2HGZA0WutHTJa
    2ipozuYaJR8pOyli29IdDaQ4uuKvfERvBFvSeJ58b4dewzlkMDesUsNrABQgxi7uGRaMCRZS4N1vMCikmZxPeE96n7t1
    6qGjs6D0/iaNpJkRBVjaccb0fvGQXdwLaKvaWDF2Y3DWIxFDUZ6NOiRDeevOJqTrOFAoliDCMLJhVNV197G24ezDnMQ7
    ObRkGcO+dGqqFsDc2HVGdkbfiV57oHvFo2B6mYpyokEB7Yfxpr6XgY2ABxWhb7gBoEYZxbqcASyOKoHBfwIDAQABAoIB
    AALJXrf3zC4G4+Yg/Oo4fiplsO85rl89IwbRI/Be3YmAXTm3HHTDubcHImYmDKzw3bkbdM855W5T9Ynk3n3wegY1wFKm
    iHkVo1iVpUBkkasxNVF/d96ghwOiEut6tiMYSAZDLkVUmFnyDXsgSVB6+uvCqtxVyNRQHrPBwil4R4cJ/Q7k2Pgv7fX9
    xMIMSJQLhPNTmWGNGnxS/agZOE6zDie/V4GLaRR0/5GRQtqt3Rr50Ig54sppS+0py5K7rvJpJKaogYyFTpv7b/oBZuJt
    7LQY41Wwc7m/XGIvY/21q60JkrzvHteGPRlpliy04uNf2IW8RngqRwbbJccSFUHWVRkCgYEA1KISKIlFHvvVOsKzopTP
    Yxr4j5PMXTi9maIYEJCobGPZBHuICTgligSyQ5+kcnSYHZ9koAC02VeG/DFvvCyuuf2qCcxQhXGGwmSyZ8ff2ipuypcK
    p86gAgR89UVKPOStdt06P1m8dKH/xhCD7ffKi5mr/e0d0rz6rsvORwxhkbkCgYEAuIi3HQUR9Sz1hbqiE1/mfOerEs4K
    FhXUsGq2J6Pd0ogApqLBZ/9mYvbtLUsCqqU6B01yU8FSOBJsEyzLxTBVxA0TDu/yE3MNMC0S2Bk0xoQAYAgagPPE//3N
    kwE8FIRcHlwZm6hL1nkoL5eyv6kUUcNl4yl9UaQNdeq8a+ADaPcCgYEAk0REq0qXUuQ8RFxBKeNC13MAoABPVGlN96/q
    Vt65p4hn79DW4PvAFB04kdlpfdP+3tVcTezvVHBojxZ2Oq//u9VSBUM6qZF9MfmoDnTCN0mYPjvqJ1rWO098dCsvRYlk
    EqUaCHJQMb9ZdIZPuWsbHyCpnE6zjxdPz+xby51pnhECgYBmNIKG9inuC0qpGKdv56u2/nEH50o61TiJxXDCH8ZaNq11
    natVOGWy5mSSs3r0nLK5HLH3pZkuKTXmoObzfkPiZANsQIVpNE3Xov9O5RcP5Eh458QWK+2ugxn7E7H9AxoqToR4bAwk
    69HQGksMUE9KwdiKqo4YS66Q4sQdU2NQHQKBgBLX5ZDb7vaAsIxQLizb9sG2EAj+ZI7t4P+mnvl7c12VL9IqvUUAtxoN
    9zPCVUz1m9U7oIfscKcamm6JZQMNHGSARvTZZu18senExb7EkPD3hwLH3q/exabGMUqhPHHPeLZs0MqNnZYFJfor27/b
    Q4vdhZItCvubE4oBEo9+Ua4h
";
const ED25519_CERT: &str = "
    MIIBUjCCAQSgAwIBAgIUHN4Xtjj0XXV36JosfDgnXxl8at8wBQYDK2VwMB0xGzAZBgNVBAMMEnJvdXRlci5leGFtcGxl
    LmNvbTAgFw0yNjEyMjgxMTU1NTJaGA8yMTI2MTIwNDExNTU1MlowHTEbMBkGA1UEAwwScm91dGVyLmV4YW1wbGUuY29t
    MCowBQYDK2VwAyEAc1XCrW3tzNxEbaoP1/BGv8C1hqeGc7K7ojGkqdbXLaWjVDBSMAwGA1UdEwEB/wQCMAAwIwYDVR0R
    BBwwGoIScm91dGVyLmV4YW1wbGUuY29thwTAAAIBMB0GA1UdDgQWBBSqvGHibjUy+PKTC11BAaOqaa3xXDAFBgMrZXAD
    QQBt+vJ3Rog4yC3+2uPwqukbmtu51QXuY7tIV37CbTOaCCfgbK+wTH/78LCWOoTU5ncjdTBGulX80RkPPIcfxRYA
";
const ED25519_KEY: &str = "
    MC4CAQAwBQYDK2VwBCIEIK/aJ51m6KQ79tYjDQ31yQf8QAIB30I0lGjp77fkC8wU
";
