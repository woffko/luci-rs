//! The key exchange of a TLS connection: with X25519MLKEM768 for a client that
//! knows it, and as before for any other one.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use luci_rs_gateway::tls::TlsManager;
use ml_kem::kem::{Decapsulate as _, KeyExport as _};
use ml_kem::ml_kem_768::DecapsulationKey;
use rustls::client::{KeyShareSelection, KeyShareSelector};
use rustls::crypto::{ActiveKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::HandshakeKind::{Full, FullWithHelloRetryRequest};
use rustls::NamedGroup::{secp256r1, X25519, X25519MLKEM768};
use rustls::{
    AlertDescription, ClientConfig, Error, HandshakeKind, NamedGroup, PeerMisbehaved,
    ProtocolVersion, RootCertStore, SupportedProtocolVersion,
};
use std::fs;
use std::sync::Arc;
use tokio_rustls::TlsConnector;

// The same choice as that of the gateway, which has the reasons.
#[allow(deprecated)]
fn provider() -> CryptoProvider {
    #[cfg(feature = "tls-ring")]
    return rustls::crypto::ring::default_provider();
    #[cfg(not(feature = "tls-ring"))]
    return rustls_rustcrypto::provider();
}

fn group(name: NamedGroup) -> &'static dyn SupportedKxGroup {
    let groups = provider().kx_groups;
    *groups.iter().find(|g| g.name() == name).unwrap()
}

/// The side of the client, which is not in the gateway. The function may
/// damage the share.
#[derive(Debug)]
struct Hybrid(fn(&mut Vec<u8>));

struct Started {
    kem: DecapsulationKey,
    x25519: Box<dyn ActiveKeyExchange>,
    share: Vec<u8>,
}

impl SupportedKxGroup for Hybrid {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let mut seed = [0; 64];
        getrandom::getrandom(&mut seed).unwrap();
        let kem = DecapsulationKey::from_seed(seed.into());
        let x25519 = group(X25519).start()?;
        let mut share = kem.encapsulation_key().to_bytes().to_vec();
        share.extend_from_slice(x25519.pub_key());
        self.0(&mut share);
        Ok(Box::new(Started { kem, x25519, share }))
    }

    fn name(&self) -> NamedGroup {
        X25519MLKEM768
    }
}

impl ActiveKeyExchange for Started {
    fn complete(self: Box<Self>, share: &[u8]) -> Result<SharedSecret, Error> {
        assert_eq!(share.len(), 1088 + 32);
        let (ciphertext, x25519) = share.split_at(1088);
        let secret = self.kem.decapsulate(ciphertext.try_into().unwrap());
        let x25519 = self.x25519.complete(x25519)?;
        Ok([secret.as_slice(), x25519.secret_bytes()].concat().into())
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn group(&self) -> NamedGroup {
        X25519MLKEM768
    }
}

static HYBRID: Hybrid = Hybrid(|_| ());

#[derive(Debug)]
struct ShareForTheFirst;

impl KeyShareSelector for ShareForTheFirst {
    fn select_key_shares(
        &self,
        _hint: Option<usize>,
        _supported: &[&'static dyn SupportedKxGroup],
    ) -> KeyShareSelection {
        KeyShareSelection::new().with(0)
    }
}

type Connected = (NamedGroup, ProtocolVersion, HandshakeKind);

/// What the gateway and a client with these groups agree on. The client sends
/// a share for the first group. Of a failure: what the
/// client says, and what the gateway says.
async fn connect(
    kx_groups: Vec<&'static dyn SupportedKxGroup>,
    versions: &[&'static SupportedProtocolVersion],
) -> Result<Connected, Vec<Error>> {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("lrs-groups-{}-{n}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let (cert, key) = (dir.join("cert"), dir.join("key"));
    let der = |text: &str| {
        let text: String = text.split_whitespace().collect();
        BASE64.decode(text).unwrap()
    };
    fs::write(&cert, der(EC_CERT)).unwrap();
    fs::write(&key, der(EC_KEY_SEC1)).unwrap();
    let gateway = TlsManager::load_or_generate(&cert, &key);
    fs::remove_dir_all(&dir).unwrap();

    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(der(EC_CERT))).unwrap();
    let provider = CryptoProvider {
        kx_groups,
        ..provider()
    };
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.kx_selector = &ShareForTheFirst;
    let name = ServerName::try_from("router.example.com").unwrap();
    let (near, far) = tokio::io::duplex(16 * 1024);
    let connector = TlsConnector::from(Arc::new(config));
    let acceptor = gateway.unwrap().acceptor();
    let (client, server) = tokio::join!(connector.connect(name, near), acceptor.accept(far));
    let why = |e: std::io::Error| e.downcast::<Error>().unwrap();
    match (client, server) {
        (Ok(client), Ok(server)) => {
            let (client, server) = (client.get_ref().1, server.get_ref().1);
            let agreed = client.negotiated_key_exchange_group().unwrap().name();
            let of_server = server.negotiated_key_exchange_group().unwrap().name();
            assert_eq!(agreed, of_server);
            let version = client.protocol_version().unwrap();
            Ok((agreed, version, client.handshake_kind().unwrap()))
        }
        (Err(client), Err(server)) => Err(vec![why(client), why(server)]),
        _ => panic!("one side is connected, the other one is not"),
    }
}

const TLS13: &SupportedProtocolVersion = &rustls::version::TLS13;
const TLS12: &SupportedProtocolVersion = &rustls::version::TLS12;

#[tokio::test]
async fn a_client_gets_the_best_group_that_it_knows() {
    use ProtocolVersion::{TLSv1_2, TLSv1_3};
    for (groups, versions, agreed) in [
        // As browsers of today, and one that wants nothing else.
        (
            vec![&HYBRID as _, group(X25519), group(secp256r1)],
            vec![TLS13, TLS12],
            (X25519MLKEM768, TLSv1_3, Full),
        ),
        (
            vec![&HYBRID as _],
            vec![TLS13],
            (X25519MLKEM768, TLSv1_3, Full),
        ),
        // The client knows the group and did not send a share for it.
        (
            vec![group(X25519), &HYBRID as _],
            vec![TLS13],
            (X25519MLKEM768, TLSv1_3, FullWithHelloRetryRequest),
        ),
        // Older ones.
        (vec![group(X25519)], vec![TLS13], (X25519, TLSv1_3, Full)),
        (
            vec![group(secp256r1)],
            vec![TLS13],
            (secp256r1, TLSv1_3, Full),
        ),
        // TLS 1.2 has no such group, whatever the client says.
        (
            vec![&HYBRID as _, group(X25519)],
            vec![TLS12],
            (X25519, TLSv1_2, Full),
        ),
    ] {
        let what = format!("{groups:?}");
        assert_eq!(connect(groups, &versions).await, Ok(agreed), "{what}");
    }
}

/// RFC 10024: each half is checked, and a fault ends the connection.
#[tokio::test]
async fn a_share_that_is_not_valid_ends_the_handshake() {
    static SHORT: Hybrid = Hybrid(|share| share.truncate(1215));
    static LONG: Hybrid = Hybrid(|share| share.push(0));
    static ONLY_X25519: Hybrid = Hybrid(|share| drop(share.drain(..1184)));
    static ONE_BYTE: Hybrid = Hybrid(|share| share.truncate(1));
    // Coefficients that are not below the modulus: FIPS 203, section 7.2.
    static NOT_REDUCED: Hybrid = Hybrid(|share| share[..3].fill(0xff));
    // The secret of X25519 would be zero, whatever the gateway chooses.
    static SMALL_ORDER: Hybrid = Hybrid(|share| share[1184..].fill(0));
    for damaged in [
        &SHORT,
        &LONG,
        &ONLY_X25519,
        &ONE_BYTE,
        &NOT_REDUCED,
        &SMALL_ORDER,
    ] {
        let said = connect(vec![damaged], &[TLS13]).await.unwrap_err();
        let alert = Error::AlertReceived(AlertDescription::IllegalParameter);
        let invalid = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);
        assert_eq!(said, [alert, invalid]);
    }
}

const EC_CERT: &str = "
    MIIBkTCCATigAwIBAgIUE9q3Vv5uIRezeUFLCfUsSnDsXNowCgYIKoZIzj0EAwIwHTEbMBkGA1UEAwwScm91dGVyLmV4
    YW1wbGUuY29tMCAXDTI2MTIyODExNTU1MloYDzIxMjYxMjA0MTE1NTUyWjAdMRswGQYDVQQDDBJyb3V0ZXIuZXhhbXBs
    ZS5jb20wWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAR12Brn2z16VJAReYOy/tQARO4vkkfZyQJNjt27rxhyEEFAvk10
    TPFYQHkdMPwb5mMNwM0g9Ie4x8OrjDt2Rvowo1QwUjAMBgNVHRMBAf8EAjAAMCMGA1UdEQQcMBqCEnJvdXRlci5leGFt
    cGxlLmNvbYcEwAACATAdBgNVHQ4EFgQUFk57oY9eBhcoBkjHxTaXz20uW2MwCgYIKoZIzj0EAwIDRwAwRAIgC6dNaXdD
    s6mOCKV5Xm/tcsV9DP5jB0gAGPD7v4Wzq0kCICNyUnpHMjzrEIJilxVO0Bx1u5EhkHyq4uOYfDwGshxa
";
const EC_KEY_SEC1: &str = "
    MHcCAQEEIFvWy8/dBw/rKLjrygJLjovFuThhoeZ7qYO8BWnADwULoAoGCCqGSM49AwEHoUQDQgAEddga59s9elSQEXmD
    sv7UAETuL5JH2ckCTY7du68YchBBQL5NdEzxWEB5HTD8G+ZjDcDNIPSHuMfDq4w7dkb6MA==
";
