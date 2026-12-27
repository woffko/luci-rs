//! The broker's comparison of certificate and key (`luci_rs_broker::tls_pair`)
//! on real pairs, as the gateway makes them for itself.
#![cfg(feature = "tls-ring")]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use luci_rs_broker::tls_pair::{check_pair, PairCheck};
use rcgen::{
    CertificateParams, KeyPair, SignatureAlgorithm, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384,
    PKCS_ED25519,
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
