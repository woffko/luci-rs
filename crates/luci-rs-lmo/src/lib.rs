//! Pure-Rust OpenWrt LuCI `.lmo` binary translation catalog reader,
//! gettext plural-formula evaluator, and RFC 4647 `Accept-Language` negotiator.
//!
//! Wire-compatible with `luci-base/src/lib/lmo.c` (SuperFastHash + big-endian
//! sorted index table + trailing `idx_offset`).

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used))]

pub mod negotiate;
pub mod plural;

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use thiserror::Error;

/// Maximum `.lmo` file size accepted (4 MiB — real OpenWrt catalogs are < 200 KiB).
pub const MAX_LMO_BYTES: usize = 4 << 20;

/// Maximum canonicalized key length matching `lmo_canon_hash` (`char res[4096]`).
const MAX_CANON_LEN: usize = 4096;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum LmoError {
    #[error("lmo archive too small ({0} bytes)")]
    TooSmall(usize),
    #[error("lmo archive too large ({0} bytes > {MAX_LMO_BYTES})")]
    TooLarge(usize),
    #[error("lmo index offset {offset} out of bounds for size {size}")]
    BadIndexOffset { offset: usize, size: usize },
    #[error("lmo index table length is not a multiple of 16 bytes")]
    MisalignedIndex,
    #[error("lmo entry offset/length out of bounds")]
    EntryOutOfBounds,
    #[error("lmo I/O error: {0}")]
    Io(String),
}

/// Paul Hsieh's SuperFastHash — exact bit-for-bit parity with `sfh_hash` in
/// OpenWrt `luci-base/src/lib/lmo.c`.
pub fn sfh_hash(data: &[u8], init: u32) -> u32 {
    if data.is_empty() {
        return 0;
    }
    let mut hash = init;
    let rem = data.len() & 3;
    let chunks = data.len() >> 2;
    let mut i = 0usize;

    for _ in 0..chunks {
        let low = u32::from(u16::from_le_bytes([data[i], data[i + 1]]));
        let high = u32::from(u16::from_le_bytes([data[i + 2], data[i + 3]]));
        hash = hash.wrapping_add(low);
        let tmp = (high << 11) ^ hash;
        hash = (hash << 16) ^ tmp;
        hash = hash.wrapping_add(hash >> 11);
        i += 4;
    }

    match rem {
        3 => {
            let low = u32::from(u16::from_le_bytes([data[i], data[i + 1]]));
            let last = (data[i + 2] as i8) as i32 as u32;
            hash = hash.wrapping_add(low);
            hash ^= hash << 16;
            hash ^= last.wrapping_shl(18);
            hash = hash.wrapping_add(hash >> 11);
        }
        2 => {
            let low = u32::from(u16::from_le_bytes([data[i], data[i + 1]]));
            hash = hash.wrapping_add(low);
            hash ^= hash << 11;
            hash = hash.wrapping_add(hash >> 17);
        }
        1 => {
            let last = (data[i] as i8) as i32 as u32;
            hash = hash.wrapping_add(last);
            hash ^= hash << 10;
            hash = hash.wrapping_add(hash >> 1);
        }
        _ => {}
    }

    hash ^= hash << 3;
    hash = hash.wrapping_add(hash >> 5);
    hash ^= hash << 4;
    hash = hash.wrapping_add(hash >> 17);
    hash ^= hash << 25;
    hash = hash.wrapping_add(hash >> 6);
    hash
}

/// Canonicalizes `key` (plus optional gettext `ctx` and `plural` index `0..100`)
/// and computes its LMO key id, matching `lmo_canon_hash` in `lmo.c`.
pub fn canon_hash(key: &str, ctx: Option<&str>, plural: Option<u8>) -> u32 {
    let mut buf = Vec::with_capacity(key.len().min(MAX_CANON_LEN) + 16);

    if let Some(c) = ctx {
        if !push_collapsed(&mut buf, c.as_bytes()) || buf.len() >= MAX_CANON_LEN {
            return 0;
        }
        buf.push(0x01);
    }

    if !push_collapsed(&mut buf, key.as_bytes()) {
        return 0;
    }

    if let Some(p) = plural {
        if p >= 100 {
            return 0;
        }
        let suffix = format!("\x02{p}");
        if buf.len() + suffix.len() >= MAX_CANON_LEN {
            return 0;
        }
        buf.extend_from_slice(suffix.as_bytes());
    }

    sfh_hash(&buf, buf.len() as u32)
}

fn is_c_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

fn push_collapsed(dst: &mut Vec<u8>, src: &[u8]) -> bool {
    let mut prev = b' ';
    let start = dst.len();
    for &b in src {
        if dst.len() >= MAX_CANON_LEN {
            return false;
        }
        if is_c_space(b) {
            if !is_c_space(prev) {
                dst.push(b' ');
            }
        } else {
            dst.push(b);
        }
        prev = b;
    }
    if dst.len() > start && dst.last().copied().is_some_and(is_c_space) {
        dst.pop();
    }
    true
}

/// A parsed `.lmo` binary archive (`key_id -> UTF-8 string`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LmoArchive {
    entries: BTreeMap<u32, String>,
}

impl LmoArchive {
    /// Parses raw `.lmo` bytes with strict bounds verification.
    pub fn parse(bytes: &[u8]) -> Result<Self, LmoError> {
        if bytes.len() < 4 {
            return Err(LmoError::TooSmall(bytes.len()));
        }
        if bytes.len() > MAX_LMO_BYTES {
            return Err(LmoError::TooLarge(bytes.len()));
        }
        let size = bytes.len();
        let idx_offset = u32::from_be_bytes([
            bytes[size - 4],
            bytes[size - 3],
            bytes[size - 2],
            bytes[size - 1],
        ]) as usize;
        if idx_offset > size - 4 {
            return Err(LmoError::BadIndexOffset {
                offset: idx_offset,
                size,
            });
        }
        let idx_bytes = &bytes[idx_offset..size - 4];
        if !idx_bytes.len().is_multiple_of(16) {
            return Err(LmoError::MisalignedIndex);
        }

        let mut entries = BTreeMap::new();
        for chunk in idx_bytes.as_chunks::<16>().0 {
            let key_id = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            let _val_id = u32::from_be_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
            let offset = u32::from_be_bytes([chunk[8], chunk[9], chunk[10], chunk[11]]) as usize;
            let length = u32::from_be_bytes([chunk[12], chunk[13], chunk[14], chunk[15]]) as usize;

            let end = offset
                .checked_add(length)
                .ok_or(LmoError::EntryOutOfBounds)?;
            if end > idx_offset {
                return Err(LmoError::EntryOutOfBounds);
            }
            let text = String::from_utf8_lossy(&bytes[offset..end]).into_owned();
            entries.insert(key_id, text);
        }

        Ok(Self { entries })
    }

    /// Encodes a map of `(key_id -> translation)` into valid `.lmo` bytes
    /// (useful for tests and catalog builders).
    pub fn encode(entries: &BTreeMap<u32, String>) -> Vec<u8> {
        let mut out = Vec::new();
        let mut index = Vec::with_capacity(entries.len() * 16);

        for (&key_id, val) in entries {
            let offset = out.len() as u32;
            let bytes = val.as_bytes();
            let length = bytes.len() as u32;
            let val_id = sfh_hash(bytes, length);
            out.extend_from_slice(bytes);
            let pad = (4 - (bytes.len() % 4)) % 4;
            out.resize(out.len() + pad, 0);

            index.extend_from_slice(&key_id.to_be_bytes());
            index.extend_from_slice(&val_id.to_be_bytes());
            index.extend_from_slice(&offset.to_be_bytes());
            index.extend_from_slice(&length.to_be_bytes());
        }

        let idx_offset = out.len() as u32;
        out.extend_from_slice(&index);
        out.extend_from_slice(&idx_offset.to_be_bytes());
        out
    }

    pub fn get(&self, key_id: u32) -> Option<&str> {
        self.entries.get(&key_id).map(String::as_str)
    }

    pub fn entries(&self) -> &BTreeMap<u32, String> {
        &self.entries
    }
}

/// Combined catalog for one language (merged across all `*.<lang>.lmo` files).
#[derive(Debug, Clone, Default)]
pub struct Catalog {
    lang: String,
    entries: BTreeMap<u32, String>,
}

impl Catalog {
    pub fn new(lang: impl Into<String>) -> Self {
        Self {
            lang: lang.into(),
            entries: BTreeMap::new(),
        }
    }

    /// Loads all `*.<lang>.lmo` files from `dir` (skipping corrupt files rather
    /// than failing the entire catalog load).
    pub fn load_dir(dir: &Path, lang: &str) -> Result<Self, LmoError> {
        // Language codes are handled in lower case (see `discover_languages`),
        // file names may use mixed case (`base.zh_Hans.lmo`).
        let mut catalog = Self::new(negotiate::catalog_code(lang));
        let rd = fs::read_dir(dir).map_err(|e| LmoError::Io(e.to_string()))?;
        let mut paths = Vec::new();
        for entry in rd.flatten() {
            let path = entry.path();
            if path
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(catalog_language)
                .is_some_and(|code| code == catalog.lang)
            {
                paths.push(path);
            }
        }
        paths.sort();
        for path in paths {
            let Ok(meta) = fs::metadata(&path) else {
                continue;
            };
            if meta.len() as usize > MAX_LMO_BYTES {
                continue;
            }
            if let Ok(bytes) = fs::read(&path) {
                if let Ok(ar) = LmoArchive::parse(&bytes) {
                    catalog.merge(ar);
                }
            }
        }
        Ok(catalog)
    }

    /// Only fill missing keys. Installed LuCI terms and plural rules win.
    pub fn add_fallback(&mut self, path: &Path) {
        if !fs::metadata(path).is_ok_and(|m| m.is_file() && m.len() <= MAX_LMO_BYTES as u64) {
            return;
        }
        if let Ok(bytes) = fs::read(path) {
            if let Ok(archive) = LmoArchive::parse(&bytes) {
                for (id, value) in archive.entries {
                    self.entries.entry(id).or_insert(value);
                }
            }
        }
    }

    pub fn merge(&mut self, archive: LmoArchive) {
        self.entries.extend(archive.entries);
    }

    pub fn lang(&self) -> &str {
        &self.lang
    }

    pub fn translate<'a>(&'a self, key: &'a str, ctx: Option<&str>) -> &'a str {
        let id = canon_hash(key, ctx, None);
        if id == 0 {
            return key;
        }
        self.entries.get(&id).map(String::as_str).unwrap_or(key)
    }

    pub fn translate_plural<'a>(
        &'a self,
        n: i64,
        singular: &'a str,
        plural_key: &'a str,
        ctx: Option<&str>,
    ) -> &'a str {
        let pid = self
            .entries
            .get(&0)
            .and_then(|hdr| plural::eval_plural_header(hdr, n))
            .unwrap_or_else(|| plural::cldr_plural(&self.lang, n));

        if let Ok(pid_u8) = u8::try_from(pid) {
            let id = canon_hash(singular, ctx, Some(pid_u8));
            if id != 0 {
                if let Some(found) = self.entries.get(&id) {
                    return found.as_str();
                }
            }
        }
        if n == 1 {
            singular
        } else {
            plural_key
        }
    }

    /// Exports `hex(key_id) -> string` map suitable for LuCI JS runtime `L.tr`.
    pub fn to_client_map(&self) -> BTreeMap<String, String> {
        self.entries
            .iter()
            .map(|(k, v)| (format!("{k:08x}"), v.clone()))
            .collect()
    }
}

fn catalog_language(name: &str) -> Option<String> {
    let (_, lang) = name.strip_suffix(".lmo")?.rsplit_once('.')?;
    if lang.is_empty()
        || lang.len() > 16
        || !lang
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    Some(negotiate::catalog_code(lang))
}

/// Discovers installed language codes from `*.<lang>.lmo` files in `dir`.
pub fn discover_languages(dir: &Path) -> Vec<String> {
    let Ok(rd) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut langs = std::collections::BTreeSet::new();
    for entry in rd.flatten() {
        if let Some(code) = entry.file_name().to_str().and_then(catalog_language) {
            langs.insert(code);
        }
    }
    langs.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_and_loading_use_the_same_code_as_negotiation() {
        let dir = std::env::temp_dir().join(format!("lmo-lang-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let id = canon_hash("Example", None, None);
        let bytes = LmoArchive::encode(&BTreeMap::from([(id, "fixture".into())]));
        fs::write(dir.join("base.pt_BR.lmo"), bytes).unwrap();
        fs::write(dir.join("other.pt-br.lmo"), []).unwrap();
        let installed = discover_languages(&dir);
        let catalog = Catalog::load_dir(&dir, "pt-br").unwrap();
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(installed, ["pt-br"]);
        assert_eq!(catalog.translate("Example", None), "fixture");
    }

    #[test]
    fn lmo_round_trip_and_plural_translation() {
        let mut map = BTreeMap::new();
        // Russian gettext plural header
        map.insert(
            0,
            "nplurals=3; plural=(n%10==1 && n%100!=11 ? 0 : n%10>=2 && n%10<=4 && (n%100<10 || n%100>=20) ? 1 : 2);".into(),
        );
        map.insert(
            canon_hash("Save & Apply", None, None),
            "Сохранить и применить".into(),
        );
        map.insert(canon_hash("%d rule", None, Some(0)), "%d правило".into());
        map.insert(canon_hash("%d rule", None, Some(1)), "%d правила".into());
        map.insert(canon_hash("%d rule", None, Some(2)), "%d правил".into());

        let bytes = LmoArchive::encode(&map);
        let parsed = LmoArchive::parse(&bytes).expect("parse");
        let mut cat = Catalog::new("ru");
        cat.merge(parsed);

        assert_eq!(
            cat.translate("  Save   &  Apply ", None),
            "Сохранить и применить"
        );
        assert_eq!(
            cat.translate_plural(1, "%d rule", "%d rules", None),
            "%d правило"
        );
        assert_eq!(
            cat.translate_plural(2, "%d rule", "%d rules", None),
            "%d правила"
        );
        assert_eq!(
            cat.translate_plural(5, "%d rule", "%d rules", None),
            "%d правил"
        );
        assert_eq!(
            cat.translate_plural(21, "%d rule", "%d rules", None),
            "%d правило"
        );
        assert_eq!(
            cat.translate_plural(11, "%d rule", "%d rules", None),
            "%d правил"
        );
    }

    #[test]
    fn rejects_corrupt_lmo_without_panicking() {
        assert_eq!(LmoArchive::parse(&[1, 2]), Err(LmoError::TooSmall(2)));
        // idx_offset past end
        assert!(matches!(
            LmoArchive::parse(&[0, 0, 0, 0, 0, 0, 0xFF, 0xFF]),
            Err(LmoError::BadIndexOffset { .. })
        ));
    }
}
