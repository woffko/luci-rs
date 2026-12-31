//! `X25519MLKEM768` (RFC 10024): a key exchange for TLS 1.3 that joins X25519
//! and ML-KEM-768 (FIPS 203). Who records a connection today and has a quantum
//! computer later needs to break both.
//!
//! In `rustls` only the `aws-lc-rs` provider has this group, and that one is
//! too large for a router. Here ML-KEM comes from the `ml-kem` crate, X25519
//! from the provider in use. The crate has had no independent audit; a fault
//! in it would leave what X25519 alone gives.

use ml_kem::ml_kem_768::EncapsulationKey;
use ml_kem::TryKeyInit as _;
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use std::sync::OnceLock;
use zeroize::Zeroizing;

const ENCAPSULATION_KEY_LEN: usize = 1184;
const X25519_LEN: usize = 32;
const INVALID_KEY_SHARE: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

/// Puts the hybrid group before the others. Clients without it go on as before.
pub(crate) fn with_hybrid_group(mut provider: CryptoProvider) -> CryptoProvider {
    static GROUP: OnceLock<X25519MlKem768> = OnceLock::new();
    let groups = &mut provider.kx_groups;
    if let Some(&x25519) = groups.iter().find(|g| g.name() == NamedGroup::X25519) {
        groups.insert(0, GROUP.get_or_init(|| X25519MlKem768 { x25519 }));
    }
    provider
}

#[derive(Debug)]
struct X25519MlKem768 {
    x25519: &'static dyn SupportedKxGroup,
}

impl SupportedKxGroup for X25519MlKem768 {
    /// Only a client starts without the share of its peer.
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        Err(Error::General("X25519MLKEM768 is for servers here".into()))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        if client_share.len() != ENCAPSULATION_KEY_LEN + X25519_LEN {
            return Err(INVALID_KEY_SHARE);
        }
        let (key, x25519_share) = client_share.split_at(ENCAPSULATION_KEY_LEN);
        let x25519 = self.x25519.start_and_complete(x25519_share)?;
        // Not every provider looks for a point of small order, as TLS demands.
        if x25519.secret.secret_bytes().iter().all(|b| *b == 0) {
            return Err(INVALID_KEY_SHARE);
        }
        // This is the check of the key by FIPS 203, section 7.2.
        let key = EncapsulationKey::new_from_slice(key).map_err(|_| INVALID_KEY_SHARE)?;
        let mut seed = Zeroizing::new([0; 32]);
        getrandom::getrandom(seed.as_mut()).map_err(|_| Error::FailedToGetRandomBytes)?;
        let (ciphertext, secret) = key.encapsulate_deterministic((&*seed).into());
        let secret = Zeroizing::new(<[u8; 32]>::from(secret));
        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key: [ciphertext.as_slice(), &x25519.pub_key].concat(),
            secret: [secret.as_slice(), x25519.secret.secret_bytes()]
                .concat()
                .into(),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

// What clients agree on with it is in `tests/tls_groups.rs`.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::tls::select_crypto_provider;
    use ml_kem::{ml_kem_768::DecapsulationKey, KeyExport as _};

    /// With a seed that somebody can guess every client would still connect,
    /// but the secret of ML-KEM could be told from a recorded connection.
    #[test]
    fn every_connection_gets_a_seed_of_its_own() {
        let group = with_hybrid_group(select_crypto_provider()).kx_groups[0];
        assert_eq!(group.name(), NamedGroup::X25519MLKEM768);
        let kem = DecapsulationKey::from_seed([7; 64].into());
        // The base point of X25519 will do as the share of the client.
        let mut share = kem.encapsulation_key().to_bytes().to_vec();
        share.push(9);
        share.extend([0; 31]);
        let answers: Vec<_> = (0..4)
            .map(|_| group.start_and_complete(&share).unwrap())
            .collect();
        for (n, one) in answers.iter().enumerate() {
            let ciphertext = &one.pub_key[..1088];
            let guessed = kem
                .encapsulation_key()
                .encapsulate_deterministic(&[0; 32].into());
            assert_ne!(ciphertext, guessed.0.as_slice());
            for other in &answers[..n] {
                assert_ne!(ciphertext, &other.pub_key[..1088]);
                let secrets = [one, other].map(|a| a.secret.secret_bytes()[..32].to_vec());
                assert_ne!(secrets[0], secrets[1]);
            }
        }
    }
}
