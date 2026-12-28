//! What the broker signs for the daemons of plugins.
//!
//! The daemon of a plugin cannot ask the broker who somebody is, and it does
//! not believe the gateway. It opens a session for a ticket of the broker, and
//! ends sessions on a notice of the broker. Both are signed with a key that
//! the gateway cannot read: `<payload>.<mac>`, each in base64url without
//! padding, where `mac = HMAC-SHA256(key, <purpose> || <payload as written>)`.

use crate::fs_safe::open_regular_nofollow;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use serde::Serialize;
use sha2::Sha256;
use std::fmt;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use zeroize::Zeroizing;

/// A ticket or notice is of no use after this many seconds.
pub const TTL_SECS: u64 = 30;
const VERSION: u8 = 1;
const KEY_BYTES: std::ops::RangeInclusive<usize> = 32..=1024;
/// Line ends that may follow a key of the full length.
const LINE_END_BYTES: usize = 2;

/// The two purposes. One can never stand for the other.
const TICKET: &[u8] = b"luci-rs-plugin-ws-ticket-v1\n";
const REVOKE: &[u8] = b"luci-rs-plugin-ws-revoke-v1\n";

/// The right to open one session of a plugin, once.
#[derive(Debug, Serialize)]
pub struct Ticket<'a> {
    pub plugin_id: &'a str,
    /// Names the session of the web interface without giving it away: neither
    /// the cookie nor the session of rpcd.
    pub session_id: &'a str,
    pub username: &'a str,
    pub client_ip: &'a str,
    pub allowed_profiles: &'a [&'a str],
    pub requested_profile: &'a str,
    /// The operator has entered the password again just now.
    pub step_up: bool,
}

/// Every session of the plugin that belongs to this web session has to end.
#[derive(Debug, Serialize)]
pub struct Revocation<'a> {
    pub plugin_id: &'a str,
    pub session_id: &'a str,
}

#[derive(Serialize)]
struct Payload<'a, T> {
    v: u8,
    jti: &'a str,
    iat: u64,
    exp: u64,
    #[serde(flatten)]
    claims: &'a T,
}

pub struct PluginKey(Zeroizing<Vec<u8>>);

impl fmt::Debug for PluginKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PluginKey(..)")
    }
}

impl PluginKey {
    /// Reads a key, and refuses one that somebody else may know or replace:
    /// `owner` is who has to own the file, `gateway_gid` the group of the
    /// gateway, which must not be able to read it.
    pub fn read(path: &Path, owner: Option<u32>, gateway_gid: Option<u32>) -> Result<Self, String> {
        let file = open_regular_nofollow(path, owner).map_err(|e| e.to_string())?;
        let meta = file.metadata().map_err(|e| e.to_string())?;
        let mode = meta.mode();
        if mode & 0o027 != 0 || (mode & 0o040 != 0 && gateway_gid == Some(meta.gid())) {
            return Err(format!("the mode {:o} is too open", mode & 0o777));
        }
        // One byte more than allowed, to see that there is more. The buffer
        // never grows, which would leave a copy of the key behind.
        let longest = KEY_BYTES.end() + LINE_END_BYTES;
        let mut key = Zeroizing::new(Vec::with_capacity(longest + 1));
        file.take(longest as u64 + 1)
            .read_to_end(&mut key)
            .map_err(|e| e.to_string())?;
        let cut = key.len() > longest;
        while matches!(key.last(), Some(b'\n' | b'\r')) {
            key.pop();
        }
        if cut || key.len() > *KEY_BYTES.end() {
            return Err("the key is too long".into());
        }
        if key.len() < *KEY_BYTES.start() {
            return Err("the key is too short".into());
        }
        Ok(Self(key))
    }

    /// `jti` is what makes the ticket usable only once, `now` the Unix time.
    pub fn sign_ticket(&self, ticket: &Ticket<'_>, jti: &str, now: u64) -> Result<String, String> {
        self.sign(TICKET, ticket, jti, now)
    }

    pub fn sign_revocation(
        &self,
        notice: &Revocation<'_>,
        jti: &str,
        now: u64,
    ) -> Result<String, String> {
        self.sign(REVOKE, notice, jti, now)
    }

    fn sign<T: Serialize>(
        &self,
        purpose: &[u8],
        claims: &T,
        jti: &str,
        now: u64,
    ) -> Result<String, String> {
        let payload = Payload {
            v: VERSION,
            jti,
            iat: now,
            exp: now.saturating_add(TTL_SECS),
            claims,
        };
        let json = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
        let payload = URL_SAFE_NO_PAD.encode(json);
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.0).map_err(|e| e.to_string())?;
        mac.update(purpose);
        mac.update(payload.as_bytes());
        let mac = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
        Ok(format!("{payload}.{mac}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    fn payload_of(token: &str) -> Value {
        let (payload, _) = token.split_once('.').unwrap();
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap()
    }

    /// The macs were computed with Python's `hmac` over the same payloads.
    #[test]
    fn tokens_have_the_agreed_form() {
        let key = PluginKey(vec![0x42; 32].into());
        let ticket = Ticket {
            plugin_id: "native-console",
            session_id: "s1",
            username: "root",
            client_ip: "192.0.2.7",
            allowed_profiles: &["view", "admin"],
            requested_profile: "view",
            step_up: false,
        };
        let token = key.sign_ticket(&ticket, "0123", 1_798_400_000).unwrap();
        assert_eq!(
            payload_of(&token),
            json!({
                "v": 1, "jti": "0123", "plugin_id": "native-console", "session_id": "s1",
                "username": "root", "client_ip": "192.0.2.7",
                "allowed_profiles": ["view", "admin"], "requested_profile": "view",
                "step_up": false, "iat": 1_798_400_000, "exp": 1_798_400_030
            })
        );
        let mac = |token: &str| token.split_once('.').unwrap().1.to_owned();
        assert_eq!(mac(&token), "Lr26DRWzSB0Pw2gfcd5uo__wcPBrei5qh1O63_JFYRc");

        let notice = Revocation {
            plugin_id: "native-console",
            session_id: "s1",
        };
        let token = key.sign_revocation(&notice, "0123", 1_798_400_000).unwrap();
        assert_eq!(
            payload_of(&token),
            json!({
                "v": 1, "jti": "0123", "plugin_id": "native-console", "session_id": "s1",
                "iat": 1_798_400_000, "exp": 1_798_400_030
            })
        );
        assert_eq!(mac(&token), "Anqdpz11p09UDZRlbLSJxpO6J4WuffgHiKOuixXcnLM");
        assert_eq!(format!("{key:?}"), "PluginKey(..)");
    }

    #[test]
    fn a_key_that_others_may_know_or_replace_is_refused() {
        let dir = std::env::temp_dir().join(format!("luci-rs-plugin-key-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("demo.key");
        let write = |data: &[u8], mode: u32| {
            fs::write(&path, data).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        };
        write(&[7; 32], 0o640);
        let meta = fs::metadata(&path).unwrap();
        let (uid, gid) = (meta.uid(), meta.gid());
        let read = |owner, gateway| PluginKey::read(&path, owner, gateway);

        assert_eq!(*read(Some(uid), Some(gid + 1)).unwrap().0, [7; 32]);
        // The gateway's group, another owner.
        assert!(read(Some(uid), Some(gid)).is_err());
        assert!(read(Some(uid + 1), None).is_err());
        write(&[7; 32], 0o600);
        assert!(read(Some(uid), Some(gid)).is_ok());
        for mode in [0o644, 0o660, 0o601, 0o620] {
            write(&[7; 32], mode);
            assert!(read(None, None).is_err(), "{mode:o}");
        }

        // The end of a line does not belong to a key, and the length counts
        // without it.
        write(b"0123456789abcdef0123456789abcdef\r\n", 0o600);
        assert_eq!(
            *read(None, None).unwrap().0,
            b"0123456789abcdef0123456789abcdef"
        );
        write(
            &[b"0123456789abcdef0123456789abcde".as_slice(), b"\n\n"].concat(),
            0o600,
        );
        assert!(read(None, None).is_err());
        write(&[7; 1024], 0o600);
        assert!(read(None, None).is_ok());
        write(&[7; 1025], 0o600);
        assert!(read(None, None).is_err());
        for end in ["\n", "\r\n"] {
            write(&[&[7; 1024], end.as_bytes()].concat(), 0o600);
            assert_eq!(read(None, None).unwrap().0.len(), 1024, "{end:?}");
        }
        // More than a line end, whatever it is.
        for end in ["7\n", "\n\n\n", "\n\n\n7"] {
            write(&[&[7; 1024], end.as_bytes()].concat(), 0o600);
            assert!(read(None, None).is_err(), "{end:?}");
        }

        // A link, a directory, nothing.
        write(&[7; 32], 0o600);
        let link = dir.join("link.key");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        for bad in [link, dir.clone(), dir.join("missing.key")] {
            assert!(PluginKey::read(&bad, None, None).is_err(), "{bad:?}");
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
