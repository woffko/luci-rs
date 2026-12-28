//! Does a private key belong to a certificate?
//!
//! The answer is a comparison of the two public keys. The certificate carries
//! one, and so does the key file: an RSA key has modulus and exponent, an EC
//! key usually has its point. This needs no cryptography and works the same
//! with every TLS provider of the gateway. The one for MIPS cannot tell the
//! public key of a private one.

use rustls_pki_types::PrivateKeyDer;

/// Outcome of [`check_pair`] and [`check_der_pair`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairCheck {
    Match,
    Mismatch,
    /// The files do not tell: both of a key type this module does not read
    /// (Ed25519), or an EC key without its public part. Both are valid and
    /// must not be refused.
    Unknown,
}

const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
/// An RSA key that is for RSA-PSS only. The key file may still say just RSA.
const OID_RSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
const OID_EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];

const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OCTET_STRING: u8 = 0x04;
const OID: u8 = 0x06;
const CONTEXT_0: u8 = 0xa0;
const CONTEXT_1: u8 = 0xa1;

#[derive(Debug, PartialEq, Eq)]
enum PublicKey<'a> {
    /// Modulus and exponent without leading zero bytes.
    Rsa(&'a [u8], &'a [u8]),
    /// The encoded point, never empty, if there is one.
    Ec(Option<&'a [u8]>),
    /// The object identifier of another algorithm.
    Other(&'a [u8]),
}

impl PublicKey<'_> {
    fn check(&self, of_key: &Self) -> PairCheck {
        let same = match (self, of_key) {
            (Self::Rsa(n, e), Self::Rsa(m, f)) => n == m && e == f,
            (Self::Ec(Some(a)), Self::Ec(Some(b))) => same_point(a, b),
            (Self::Ec(_), Self::Ec(_)) => return PairCheck::Unknown,
            (Self::Other(a), Self::Other(b)) if a == b => return PairCheck::Unknown,
            (Self::Rsa(..), Self::Other(OID_RSA_PSS))
            | (Self::Other(OID_RSA_PSS), Self::Rsa(..)) => return PairCheck::Unknown,
            // Keys of two algorithms never belong together.
            _ => false,
        };
        if same {
            PairCheck::Match
        } else {
            PairCheck::Mismatch
        }
    }
}

/// Compares two encoded points (SEC 1). `4 X Y` and the compressed `2 X` or
/// `3 X` may be the same: the first byte of the latter says whether Y is odd.
fn same_point(a: &[u8], b: &[u8]) -> bool {
    match (a.split_first(), b.split_first()) {
        (Some((4, _)), Some((4, _))) | (Some((2 | 3, _)), Some((2 | 3, _))) => a == b,
        (Some((4, whole)), Some((short, x))) | (Some((short, x)), Some((4, whole))) => {
            let odd = whole.last().is_some_and(|y| y & 1 == 1);
            *short == 2 + u8::from(odd) && whole.len() == 2 * x.len() && whole.starts_with(x)
        }
        _ => false,
    }
}

/// Compares the first (leaf) certificate of `cert_pem` with the first private
/// key of `key_pem`. An error says that one of them cannot be read.
pub fn check_pair(cert_pem: &[u8], key_pem: &[u8]) -> Result<PairCheck, String> {
    let unreadable = || "the certificate or key file cannot be read as PEM".to_owned();
    let cert = first_item(cert_pem, |item| match item {
        rustls_pemfile::Item::X509Certificate(der) => Some(der),
        _ => None,
    })
    .ok_or_else(unreadable)?;
    // Other blocks may come before the key, such as EC PARAMETERS.
    let key = first_item(key_pem, |item| match item {
        rustls_pemfile::Item::Pkcs1Key(der) => Some(PrivateKeyDer::from(der)),
        rustls_pemfile::Item::Sec1Key(der) => Some(der.into()),
        rustls_pemfile::Item::Pkcs8Key(der) => Some(der.into()),
        _ => None,
    })
    .ok_or_else(unreadable)?;

    check_der_pair(&cert, &key)
}

/// [`check_pair`] for a certificate and a key that are no longer PEM.
pub fn check_der_pair(cert_der: &[u8], key: &PrivateKeyDer<'_>) -> Result<PairCheck, String> {
    let of_cert = certificate_key(cert_der).ok_or("the certificate cannot be read")?;
    let of_key = match key {
        PrivateKeyDer::Pkcs1(der) => rsa_private_key(der.secret_pkcs1_der()),
        PrivateKeyDer::Sec1(der) => ec_private_key(der.secret_sec1_der()),
        PrivateKeyDer::Pkcs8(der) => pkcs8_private_key(der.secret_pkcs8_der()),
        _ => None,
    }
    .ok_or("the private key cannot be read")?;
    Ok(of_cert.check(&of_key))
}

/// The first PEM block that `pick` accepts; `None` also when a block before
/// it is broken.
fn first_item<T>(mut pem: &[u8], pick: impl Fn(rustls_pemfile::Item) -> Option<T>) -> Option<T> {
    while let Some(item) = rustls_pemfile::read_one(&mut pem).ok()? {
        if let Some(found) = pick(item) {
            return Some(found);
        }
    }
    None
}

/// Reads DER elements one after the other. Every length is checked against
/// the bytes that are there.
struct Der<'a>(&'a [u8]);

impl<'a> Der<'a> {
    fn next(&mut self) -> Option<(u8, &'a [u8])> {
        let (&tag, rest) = self.0.split_first()?;
        let (&first, mut rest) = rest.split_first()?;
        let len = if first < 0x80 {
            usize::from(first)
        } else {
            // 0x80 alone is the indefinite length, which DER does not have.
            let count = usize::from(first & 0x7f);
            if count == 0 || count > 4 {
                return None;
            }
            let bytes = rest.get(..count)?;
            rest = &rest[count..];
            usize::try_from(bytes.iter().fold(0u32, |n, b| n << 8 | u32::from(*b))).ok()?
        };
        let value = rest.get(..len)?;
        self.0 = &rest[len..];
        Some((tag, value))
    }

    fn expect(&mut self, want: u8) -> Option<&'a [u8]> {
        self.next()
            .filter(|(tag, _)| *tag == want)
            .map(|(_, value)| value)
    }

    fn unsigned(&mut self) -> Option<&'a [u8]> {
        let value = self.expect(INTEGER)?;
        let zeros = value.iter().take_while(|b| **b == 0).count();
        Some(&value[zeros..])
    }
}

/// The content of a bit string of whole bytes.
fn whole_bytes(bits: &[u8]) -> Option<&[u8]> {
    match bits.split_first() {
        Some((0, bytes)) => Some(bytes),
        _ => None,
    }
}

/// An encoded point: whole bytes, and not none.
fn encoded_point(bits: &[u8]) -> Option<&[u8]> {
    whole_bytes(bits).filter(|point| !point.is_empty())
}

/// `subjectPublicKeyInfo` of an X.509 certificate.
fn certificate_key(der: &[u8]) -> Option<PublicKey<'_>> {
    let mut certificate = Der(Der(der).expect(SEQUENCE)?);
    let mut fields = Der(certificate.expect(SEQUENCE)?);
    // The version is optional and does not count: serial number, signature
    // algorithm, issuer, validity and subject come before the key.
    let (first, _) = fields.next()?;
    for _ in 0..if first == CONTEXT_0 { 5 } else { 4 } {
        fields.next()?;
    }
    let mut info = Der(fields.expect(SEQUENCE)?);
    let algorithm = Der(info.expect(SEQUENCE)?).expect(OID)?;
    let key = info.expect(BIT_STRING)?;
    match algorithm {
        OID_RSA => {
            let mut key = Der(Der(whole_bytes(key)?).expect(SEQUENCE)?);
            Some(PublicKey::Rsa(key.unsigned()?, key.unsigned()?))
        }
        OID_EC => Some(PublicKey::Ec(Some(encoded_point(key)?))),
        other => whole_bytes(key).map(|_| PublicKey::Other(other)),
    }
}

/// `RSAPrivateKey` (PKCS#1): version, modulus, public exponent, ...
fn rsa_private_key(der: &[u8]) -> Option<PublicKey<'_>> {
    let mut key = Der(Der(der).expect(SEQUENCE)?);
    key.expect(INTEGER)?;
    Some(PublicKey::Rsa(key.unsigned()?, key.unsigned()?))
}

/// `ECPrivateKey` (SEC 1): version, private key, then the curve `[0]` and the
/// public key `[1]`, both optional.
fn ec_private_key(der: &[u8]) -> Option<PublicKey<'_>> {
    let mut key = Der(Der(der).expect(SEQUENCE)?);
    key.expect(INTEGER)?;
    key.expect(OCTET_STRING)?;
    while !key.0.is_empty() {
        if let (CONTEXT_1, value) = key.next()? {
            let point = encoded_point(Der(value).expect(BIT_STRING)?)?;
            return Some(PublicKey::Ec(Some(point)));
        }
    }
    Some(PublicKey::Ec(None))
}

/// `PrivateKeyInfo` (PKCS#8): version, algorithm, and one of the keys above.
fn pkcs8_private_key(der: &[u8]) -> Option<PublicKey<'_>> {
    let mut info = Der(Der(der).expect(SEQUENCE)?);
    info.expect(INTEGER)?;
    let algorithm = Der(info.expect(SEQUENCE)?).expect(OID)?;
    let key = info.expect(OCTET_STRING)?;
    match algorithm {
        OID_RSA => rsa_private_key(key),
        OID_EC => ec_private_key(key),
        other => Some(PublicKey::Other(other)),
    }
}

/// Certificates and keys for the tests, put together here so that no key file
/// is kept in the repository. They have the structure of real ones, but the
/// numbers in them are made up: no signature can be made or verified.
#[cfg(test)]
pub(crate) mod samples {
    use super::*;
    use base64::Engine as _;

    pub fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
        let value = parts.concat();
        let mut out = vec![tag];
        if value.len() < 0x80 {
            out.push(value.len() as u8);
        } else {
            let len = (value.len() as u32).to_be_bytes();
            let bytes = &len[len.iter().take_while(|b| **b == 0).count()..];
            out.push(0x80 | bytes.len() as u8);
            out.extend_from_slice(bytes);
        }
        out.extend_from_slice(&value);
        out
    }

    pub fn pem(label: &str, der: &[u8]) -> Vec<u8> {
        let body = base64::engine::general_purpose::STANDARD.encode(der);
        let mut out = format!("-----BEGIN {label}-----\n");
        for line in body.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(line).unwrap());
            out.push('\n');
        }
        out.push_str(&format!("-----END {label}-----\n"));
        out.into_bytes()
    }

    fn algorithm(oid: &[u8]) -> Vec<u8> {
        der(SEQUENCE, &[&der(OID, &[oid])])
    }

    pub fn certificate(oid: &[u8], key: &[u8], with_version: bool) -> Vec<u8> {
        let version = der(CONTEXT_0, &[&der(INTEGER, &[&[2]])]);
        let empty = der(SEQUENCE, &[]);
        let info = der(SEQUENCE, &[&algorithm(oid), &der(BIT_STRING, &[&[0], key])]);
        let tbs = der(
            SEQUENCE,
            &[
                if with_version { &version } else { &[] },
                &der(INTEGER, &[&[7]]),
                &empty,
                &empty,
                &empty,
                &empty,
                &info,
            ],
        );
        pem(
            "CERTIFICATE",
            &der(SEQUENCE, &[&tbs, &empty, &der(BIT_STRING, &[&[0, 1]])]),
        )
    }

    /// A 2048-bit modulus; the leading zero byte keeps the number positive.
    pub fn modulus(seed: u8) -> Vec<u8> {
        let mut n = vec![0u8, 0xc0];
        n.extend((1..=255u8).map(|i| i.wrapping_mul(seed) | 1));
        n
    }

    pub fn rsa_certificate(seed: u8) -> Vec<u8> {
        let key = der(
            SEQUENCE,
            &[
                &der(INTEGER, &[&modulus(seed)]),
                &der(INTEGER, &[&[1, 0, 1]]),
            ],
        );
        certificate(OID_RSA, &key, true)
    }

    pub fn rsa_key(seed: u8) -> Vec<u8> {
        der(
            SEQUENCE,
            &[
                &der(INTEGER, &[&[0]]),
                &der(INTEGER, &[&modulus(seed)]),
                &der(INTEGER, &[&[1, 0, 1]]),
                &der(INTEGER, &[&[9; 256]]),
            ],
        )
    }

    pub fn point(seed: u8) -> Vec<u8> {
        let mut p = vec![4u8];
        p.extend((0..64u8).map(|i| i.wrapping_add(seed)));
        p
    }

    pub fn ec_certificate(seed: u8) -> Vec<u8> {
        certificate(OID_EC, &point(seed), true)
    }

    pub fn ec_key(public: Option<&[u8]>) -> Vec<u8> {
        let curve = der(CONTEXT_0, &[&der(OID, &[&[0x2a, 3, 4]])]);
        let public = public.map(|p| der(CONTEXT_1, &[&der(BIT_STRING, &[&[0], p])]));
        der(
            SEQUENCE,
            &[
                &der(INTEGER, &[&[1]]),
                &der(OCTET_STRING, &[&[5; 32]]),
                &curve,
                public.as_deref().unwrap_or_default(),
            ],
        )
    }

    pub fn pkcs8(oid: &[u8], key: &[u8]) -> Vec<u8> {
        let info = der(
            SEQUENCE,
            &[
                &der(INTEGER, &[&[0]]),
                &algorithm(oid),
                &der(OCTET_STRING, &[key]),
            ],
        );
        pem("PRIVATE KEY", &info)
    }

    /// The key of [`ec_certificate`] with the same `seed`.
    pub fn ec_key_pem(seed: u8) -> Vec<u8> {
        pkcs8(OID_EC, &ec_key(Some(&point(seed))))
    }
}

#[cfg(test)]
mod tests {
    use super::samples::*;
    use super::*;

    const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];

    #[test]
    fn a_key_and_its_certificate_match_in_every_pem_form() {
        let sec1 = pem("EC PRIVATE KEY", &ec_key(Some(&point(1))));
        let with_parameters = [
            pem("EC PARAMETERS", &der(OID, &[&[0x2a, 3, 4]])),
            sec1.clone(),
        ]
        .concat();
        let chain = [ec_certificate(1), rsa_certificate(9)].concat();
        for key in [&sec1, &with_parameters, &ec_key_pem(1)] {
            assert_eq!(check_pair(&ec_certificate(1), key), Ok(PairCheck::Match));
            // The first certificate of a chain is the one of this device.
            assert_eq!(check_pair(&chain, key), Ok(PairCheck::Match));
        }
        for key in [
            pem("RSA PRIVATE KEY", &rsa_key(3)),
            pkcs8(OID_RSA, &rsa_key(3)),
        ] {
            assert_eq!(check_pair(&rsa_certificate(3), &key), Ok(PairCheck::Match));
        }
        // An X.509 v1 certificate has no version field.
        let v1 = certificate(OID_EC, &point(1), false);
        assert_eq!(check_pair(&v1, &sec1), Ok(PairCheck::Match));
    }

    #[test]
    fn a_key_of_another_certificate_is_a_mismatch() {
        for (cert, key) in [
            (ec_certificate(1), ec_key_pem(2)),
            (rsa_certificate(3), pkcs8(OID_RSA, &rsa_key(5))),
            (rsa_certificate(3), ec_key_pem(1)),
            (ec_certificate(1), pem("RSA PRIVATE KEY", &rsa_key(3))),
        ] {
            assert_eq!(check_pair(&cert, &key), Ok(PairCheck::Mismatch));
        }
    }

    #[test]
    fn what_the_files_do_not_tell_is_unknown() {
        let ed25519 = certificate(OID_ED25519, &[5; 32], true);
        let pss_key = der(
            SEQUENCE,
            &[&der(INTEGER, &[&modulus(3)]), &der(INTEGER, &[&[1, 0, 1]])],
        );
        for (cert, key) in [
            (ec_certificate(1), pem("EC PRIVATE KEY", &ec_key(None))),
            (ed25519, pkcs8(OID_ED25519, &der(OCTET_STRING, &[&[5; 32]]))),
            // One RSA key, named after what it may be used for or not.
            (
                certificate(OID_RSA_PSS, &pss_key, true),
                pkcs8(OID_RSA, &rsa_key(3)),
            ),
            (rsa_certificate(3), pkcs8(OID_RSA_PSS, &rsa_key(3))),
        ] {
            assert_eq!(check_pair(&cert, &key), Ok(PairCheck::Unknown));
        }
    }

    #[test]
    fn keys_of_two_algorithms_never_match() {
        let ed25519_key = pkcs8(OID_ED25519, &der(OCTET_STRING, &[&[5; 32]]));
        let ed448 = &[0x2b, 0x65, 0x71];
        for (cert, key) in [
            (ec_certificate(1), ed25519_key.clone()),
            (rsa_certificate(3), ed25519_key.clone()),
            (certificate(ed448, &[5; 57], true), ed25519_key),
            (certificate(OID_ED25519, &[5; 32], true), ec_key_pem(1)),
            (
                certificate(OID_ED25519, &[5; 32], true),
                pkcs8(OID_RSA, &rsa_key(3)),
            ),
        ] {
            assert_eq!(check_pair(&cert, &key), Ok(PairCheck::Mismatch));
        }
    }

    #[test]
    fn a_compressed_point_is_compared_with_the_whole_one() {
        // Y ends with 64 for the seed 1, and with 65 for the seed 2.
        let x = |seed: u8| point(seed)[1..33].to_vec();
        let short = |first: u8, x: Vec<u8>| [vec![first], x].concat();
        let check = |of_cert: &[u8], of_key: &[u8]| {
            let cert = certificate(OID_EC, of_cert, true);
            check_pair(&cert, &pkcs8(OID_EC, &ec_key(Some(of_key))))
        };
        for (a, b, expected) in [
            (point(1), short(2, x(1)), PairCheck::Match),
            (short(2, x(1)), point(1), PairCheck::Match),
            (point(2), short(3, x(2)), PairCheck::Match),
            (short(3, x(2)), short(3, x(2)), PairCheck::Match),
            // The other one of the two points with this X.
            (point(1), short(3, x(1)), PairCheck::Mismatch),
            (short(2, x(1)), short(3, x(1)), PairCheck::Mismatch),
            (point(1), short(2, x(2)), PairCheck::Mismatch),
            (point(1), short(2, x(1)[..31].to_vec()), PairCheck::Mismatch),
            (point(1), vec![2], PairCheck::Mismatch),
            // No encoding begins like this.
            (point(1), short(9, x(1)), PairCheck::Mismatch),
            (short(9, x(1)), short(9, x(1)), PairCheck::Mismatch),
        ] {
            assert_eq!(check(&a, &b), Ok(expected), "{a:x?} {b:x?}");
        }
        assert!(check(&[], &point(1)).is_err());
        assert!(check(&point(1), &[]).is_err());
    }

    #[test]
    fn truncated_der_is_an_error_not_a_panic() {
        use base64::Engine as _;
        let body = |pem: &[u8]| {
            let text: String = std::str::from_utf8(pem)
                .unwrap()
                .lines()
                .filter(|l| !l.starts_with('-'))
                .collect();
            base64::engine::general_purpose::STANDARD
                .decode(text)
                .unwrap()
        };
        for (cert, key) in [
            (ec_certificate(1), ec_key_pem(1)),
            (rsa_certificate(3), pkcs8(OID_RSA, &rsa_key(3))),
        ] {
            let (cert_der, key_der) = (body(&cert), body(&key));
            for len in 0..cert_der.len() {
                let cut = pem("CERTIFICATE", &cert_der[..len]);
                assert!(check_pair(&cut, &key).is_err(), "certificate, {len} bytes");
            }
            for len in 0..key_der.len() {
                let cut = pem("PRIVATE KEY", &key_der[..len]);
                assert!(check_pair(&cert, &cut).is_err(), "key, {len} bytes");
            }
            // A wrong byte anywhere gives some answer.
            for i in 0..key_der.len() {
                for value in [0, 0x7f, 0x80, 0x84, 0xff] {
                    let mut broken = key_der.clone();
                    broken[i] = value;
                    let _ = check_pair(&cert, &pem("PRIVATE KEY", &broken));
                }
            }
        }
        assert!(check_pair(b"", &ec_key_pem(1)).is_err());
        assert!(check_pair(&ec_certificate(1), &ec_certificate(1)).is_err());
        for len in [
            &[0x30, 0x80, 0, 0][..],
            &[0x30, 0x84, 0xff, 0xff, 0xff, 0xff],
            &[0x30, 0x85, 0, 0, 0, 0, 0],
        ] {
            assert!(Der(len).next().is_none(), "{len:x?}");
        }
    }
}
