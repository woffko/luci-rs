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
use std::io::Read;
use std::path::Path;
use thiserror::Error;

/// Maximum `.lmo` file size accepted (4 MiB — the largest one of LuCI has 320 KiB).
pub const MAX_LMO_BYTES: usize = 4 << 20;

/// What an entry takes in the map besides its text.
const ENTRY_BYTES: usize = std::mem::size_of::<(u32, String)>();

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
    #[error("lmo entries take more than {0} bytes")]
    TooMuchText(usize),
    #[error("lmo I/O error: {0}")]
    Io(String),
}

/// Paul Hsieh's SuperFastHash — exact bit-for-bit parity with `sfh_hash` in
/// OpenWrt `luci-base/src/lib/lmo.c`, from which it is adapted: see NOTICE.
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
/// and computes its LMO key id. Adapted from `lmo_canon_hash` in `lmo.c`, see NOTICE.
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

        // Entries may refer to the same bytes, so a small file could ask for any
        // amount of memory. Without that it stays below this: an entry needs 16
        // bytes in the index, and a byte that is not UTF-8 becomes three.
        let limit = size.saturating_mul(3);
        let mut decoded = 0usize;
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
            let text = String::from_utf8_lossy(&bytes[offset..end]);
            decoded = decoded.saturating_add(ENTRY_BYTES + text.len());
            if decoded > limit {
                return Err(LmoError::TooMuchText(limit));
            }
            entries.insert(key_id, text.into_owned());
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

/// Reads one catalog file. The type is looked at before the file is opened,
/// because opening a FIFO waits for a writer. No more than the limit is read,
/// although the file may be growing.
fn read_archive(path: &Path) -> Option<LmoArchive> {
    const MAX: u64 = MAX_LMO_BYTES as u64;
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX {
        return None;
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    let file = fs::File::open(path).ok()?;
    file.take(MAX + 1).read_to_end(&mut bytes).ok()?;
    LmoArchive::parse(&bytes).ok()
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
        // The packages of one language do not all count the plural forms in the
        // same way, and there is one rule for all texts. Most texts with a
        // number are in LuCI's base.
        let mut rule = None;
        for path in paths {
            let Some(archive) = read_archive(&path) else {
                continue;
            };
            let name = path.file_name().unwrap_or_default();
            if name.as_encoded_bytes().starts_with(b"base.") {
                rule = archive.get(0).map(str::to_owned).or(rule);
            }
            catalog.merge(archive);
        }
        if let Some(rule) = rule {
            catalog.entries.insert(0, rule);
        }
        Ok(catalog)
    }

    /// Only fill missing keys. Installed LuCI terms and plural rules win.
    pub fn add_fallback(&mut self, path: &Path) {
        if let Some(archive) = read_archive(path) {
            for (id, value) in archive.entries {
                self.entries.entry(id).or_insert(value);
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
        self.text(canon_hash(key, ctx, None)).unwrap_or(key)
    }

    /// The translation of a key that [`canon_hash`] gave. 0 stands for the
    /// plural rule and for what has no key.
    pub fn text(&self, id: u32) -> Option<&str> {
        let text = self.entries.get(&id).filter(|_| id != 0);
        text.map(String::as_str)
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

        // A package that counts fewer forms than the rule has a lower one.
        if let Ok(pid_u8) = u8::try_from(pid) {
            let mut forms = (0..=pid_u8.min(9)).rev();
            if let Some(found) =
                forms.find_map(|form| self.text(canon_hash(singular, ctx, Some(form))))
            {
                return found;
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

    /// Turkish: the base has one form, other packages have a rule for two.
    #[test]
    fn the_plural_rule_is_the_one_of_the_base_catalog() {
        let dir = std::env::temp_dir().join(format!("lmo-rule-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        let hours = canon_hash("%d hour", None, Some(0));
        let own = canon_hash("Own", None, None);
        for (name, rule, id, text) in [
            ("acme", "nplurals=2; plural=n != 1;", own, "acme"),
            ("base", "nplurals=1; plural=0;", hours, "%d saat"),
            ("wol", "nplurals=2; plural=n != 1;", own, "wol"),
        ] {
            let bytes = LmoArchive::encode(&BTreeMap::from([(0, rule.into()), (id, text.into())]));
            fs::write(dir.join(format!("{name}.tr.lmo")), bytes).unwrap();
        }
        let load = || Catalog::load_dir(&dir, "tr").unwrap();
        let catalog = load();
        fs::remove_file(dir.join("base.tr.lmo")).unwrap();
        let without_base = load();
        fs::remove_dir_all(&dir).unwrap();
        for n in [0, 1, 5] {
            let text = catalog.translate_plural(n, "%d hour", "%d hours", None);
            assert_eq!(text, "%d saat", "{n}");
        }
        assert_eq!(catalog.translate("Own", None), "wol");
        let rule = without_base.entries.get(&0).map(String::as_str);
        assert_eq!(rule, Some("nplurals=2; plural=n != 1;"));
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

    /// `(key_id, offset, length)` entries over `texts`.
    fn archive(texts: &[u8], entries: &[(u32, u32, u32)]) -> Vec<u8> {
        let mut out = texts.to_vec();
        for (key, offset, length) in entries {
            for field in [*key, 0, *offset, *length] {
                out.extend_from_slice(&field.to_be_bytes());
            }
        }
        out.extend_from_slice(&(texts.len() as u32).to_be_bytes());
        out
    }

    /// Round 4 (B5): entries that share their bytes do not multiply them.
    #[test]
    fn a_small_archive_cannot_ask_for_much_memory() {
        let shared: Vec<_> = (0..1000).map(|key| (key, 0, 4096)).collect();
        let bomb = archive(&[b'x'; 4096], &shared);
        let limit = 3 * bomb.len();
        let refused = LmoArchive::parse(&bomb).err();
        assert_eq!(refused, Some(LmoError::TooMuchText(limit)));
        // Two texts out of the same bytes are no reason to refuse it.
        assert!(LmoArchive::parse(&archive(&[b'x'; 4096], &shared[..2])).is_ok());

        // What the limit has to let through: nothing but empty texts, and
        // texts that are not UTF-8 at all.
        let empty: Vec<_> = (0..1000).map(|key| (key, 0, 0)).collect();
        let parsed = LmoArchive::parse(&archive(&[], &empty)).unwrap();
        assert_eq!(parsed.entries().len(), 1000);
        let latin: Vec<_> = (0..64).map(|key| (key, key * 64, 64)).collect();
        let parsed = LmoArchive::parse(&archive(&[0xe4; 4096], &latin)).unwrap();
        assert_eq!(parsed.get(63), Some("\u{fffd}".repeat(64).as_str()));
    }

    /// Round 4 (B5): only regular files are opened.
    #[test]
    fn a_fifo_between_the_catalogs_does_not_hold_up_the_others() {
        let dir = std::env::temp_dir().join(format!("lmo-fifo-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        let made = std::process::Command::new("mkfifo")
            .arg(dir.join("base.ru.lmo"))
            .status();
        assert!(made.unwrap().success());
        let bytes = LmoArchive::encode(&BTreeMap::from([(1, "text".into())]));
        fs::write(dir.join("other.ru.lmo"), bytes).unwrap();
        let (done, loaded) = std::sync::mpsc::channel();
        let from = dir.clone();
        std::thread::spawn(move || {
            let mut catalog = Catalog::load_dir(&from, "ru").unwrap();
            catalog.add_fallback(&from.join("base.ru.lmo"));
            done.send(catalog.entries).unwrap();
        });
        let entries = loaded.recv_timeout(std::time::Duration::from_secs(10));
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(entries.unwrap(), BTreeMap::from([(1, "text".into())]));
    }
}
