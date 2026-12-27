//! Response bodies that all requests for the same content share.
//!
//! A cache alone does not bound the memory of responses in flight. A buffer
//! that the cache gives up while a peer does not read its response stays
//! allocated, and the next request for the same content makes a second copy.
//! [`SharedBuffers`] therefore also remembers, weakly, every buffer that some
//! response still refers to, and hands that one out again. All responses in
//! flight together then take at most the size of the content there is, however
//! many they are.

use bytes::Bytes;
use std::borrow::Borrow;
use std::collections::HashMap;
use std::fs;
use std::hash::Hash;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, Weak};

/// Identifies one version of a file. Content that does not come from a single
/// file uses the default value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FileStamp {
    dev: u64,
    ino: u64,
    size: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
}

impl FileStamp {
    pub fn of(meta: &fs::Metadata) -> Self {
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.len(),
            mtime_sec: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
        }
    }
}

/// Reads a regular file of at most `max` bytes; `None` for anything else.
///
/// The type is looked at before the file is opened, because opening a FIFO
/// waits for a writer. What counts is the opened file: its stamp is returned,
/// and no more than `max` bytes are read although it may be growing.
pub fn read_bounded(path: &Path, max: u64) -> std::io::Result<Option<(FileStamp, Vec<u8>)>> {
    let fits = |meta: &fs::Metadata| meta.is_file() && meta.len() <= max;
    if !fits(&fs::metadata(path)?) {
        return Ok(None);
    }
    let file = fs::File::open(path)?;
    let meta = file.metadata()?;
    if !fits(&meta) {
        return Ok(None);
    }
    let mut data = Vec::with_capacity(meta.len() as usize);
    file.take(max.saturating_add(1)).read_to_end(&mut data)?;
    if data.len() as u64 > max {
        return Ok(None);
    }
    Ok(Some((FileStamp::of(&meta), data)))
}

/// The bytes sit behind a pointer of their own. In a `Weak<[u8]>` they would
/// be part of the reference count's allocation, which stays until the last
/// weak reference is gone.
#[derive(Debug)]
struct Content(Box<[u8]>);

/// What the `Bytes` of a response own.
#[derive(Debug)]
struct Share(Arc<Content>);

impl AsRef<[u8]> for Share {
    fn as_ref(&self) -> &[u8] {
        let Content(data) = &*self.0;
        data
    }
}

fn share(content: &Arc<Content>) -> Bytes {
    Bytes::from_owner(Share(Arc::clone(content)))
}

#[derive(Debug)]
struct Entry {
    stamp: FileStamp,
    live: Weak<Content>,
    /// Set while the cache itself keeps the buffer.
    kept: Option<Arc<Content>>,
}

#[derive(Debug)]
struct Inner<K> {
    entries: HashMap<K, Entry>,
    kept: usize,
    kept_bytes: usize,
}

impl<K> Inner<K> {
    /// The cache gives up its own hold on a buffer.
    fn release(&mut self, buffer: Arc<Content>) {
        self.kept -= 1;
        self.kept_bytes -= buffer.0.len();
    }
}

/// A cache of response bodies; see the module documentation.
#[derive(Debug)]
pub struct SharedBuffers<K> {
    max_kept: usize,
    max_kept_bytes: usize,
    inner: Mutex<Inner<K>>,
}

impl<K: Eq + Hash> SharedBuffers<K> {
    /// The cache itself keeps at most `max_kept` buffers with together at most
    /// `max_kept_bytes`.
    pub fn new(max_kept: usize, max_kept_bytes: usize) -> Self {
        Self {
            max_kept,
            max_kept_bytes,
            inner: Mutex::new(Inner {
                entries: HashMap::new(),
                kept: 0,
                kept_bytes: 0,
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner<K>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Bytes the cache itself keeps.
    pub fn bytes(&self) -> usize {
        self.lock().kept_bytes
    }

    /// Buffers the cache itself keeps.
    pub fn len(&self) -> usize {
        self.lock().kept
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The buffer of `key`, kept by the cache or by a response in flight.
    pub fn get<Q>(&self, key: &Q, stamp: FileStamp) -> Option<Bytes>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        let inner = self.lock();
        let entry = inner.entries.get(key).filter(|e| e.stamp == stamp)?;
        entry.live.upgrade().as_ref().map(share)
    }

    /// Takes over `data` as the content of `key` and returns it as a body.
    pub fn insert(&self, key: K, stamp: FileStamp, data: Vec<u8>) -> Bytes {
        let len = data.len();
        let content = Arc::new(Content(data.into_boxed_slice()));
        let body = share(&content);
        let keep = self.max_kept > 0 && len <= self.max_kept_bytes;

        let mut inner = self.lock();
        if let Some(old) = inner.entries.remove(&key).and_then(|e| e.kept) {
            inner.release(old);
        }
        // Make room; which buffers go does not matter, they are built again
        // on their next request.
        while keep && (inner.kept >= self.max_kept || inner.kept_bytes + len > self.max_kept_bytes)
        {
            let mut entries = inner.entries.values_mut();
            let Some(victim) = entries.find_map(|e| e.kept.take()) else {
                break;
            };
            inner.release(victim);
        }
        // Forget what nobody refers to any more.
        inner.entries.retain(|_, e| e.live.strong_count() > 0);
        if keep {
            inner.kept += 1;
            inner.kept_bytes += len;
        }
        inner.entries.insert(
            key,
            Entry {
                stamp,
                live: Arc::downgrade(&content),
                kept: keep.then_some(content),
            },
        );
        body
    }

    /// Forgets everything; responses in flight keep their buffers.
    pub fn clear(&self) {
        let mut inner = self.lock();
        inner.entries.clear();
        inner.kept = 0;
        inner.kept_bytes = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STAMP: FileStamp = FileStamp {
        dev: 0,
        ino: 0,
        size: 0,
        mtime_sec: 0,
        mtime_nsec: 0,
    };

    #[test]
    fn an_evicted_buffer_is_shared_while_any_piece_of_it_is_alive() {
        let cache: SharedBuffers<String> = SharedBuffers::new(8, 100);
        let mut first = cache.insert("a".into(), STAMP, vec![1; 60]);
        let ptr = first.as_ptr();
        // What a response in flight holds: the unsent rest of the body.
        drop(first.split_to(10));
        // "b" does not fit next to "a", so the cache gives "a" up.
        cache.insert("b".into(), STAMP, vec![2; 60]);
        assert_eq!((cache.len(), cache.bytes()), (1, 60));
        let again = cache.get("a", STAMP).expect("still alive");
        assert_eq!(again.as_ptr(), ptr, "one buffer for both responses");
        let newer = FileStamp { size: 1, ..STAMP };
        assert!(cache.get("a", newer).is_none(), "another version");
        drop(again);
        assert!(cache.get("a", STAMP).is_some(), "the rest is still alive");
        drop(first);
        assert!(cache.get("a", STAMP).is_none(), "nobody refers to it");
        // The next insertion forgets the dead entry.
        cache.insert("c".into(), STAMP, vec![3; 10]);
        assert_eq!(cache.lock().entries.len(), 2);
    }

    #[test]
    fn a_buffer_is_freed_with_its_last_response_although_its_entry_remains() {
        let cache: SharedBuffers<&str> = SharedBuffers::new(1, 100);
        let body = cache.insert("a", STAMP, vec![1; 60]);
        let live = cache.lock().entries["a"].live.clone();
        cache.insert("b", STAMP, vec![2; 60]);
        assert_eq!(live.strong_count(), 1, "only the response");
        drop(body);
        assert_eq!(live.strong_count(), 0, "the content is dropped");
        assert!(cache.lock().entries.contains_key("a"));
        assert_eq!((cache.len(), cache.bytes()), (1, 60));
        cache.clear();
        assert!(cache.is_empty() && cache.bytes() == 0);
    }

    #[test]
    fn a_buffer_above_the_limit_is_shared_but_displaces_nothing() {
        let cache: SharedBuffers<&str> = SharedBuffers::new(8, 100);
        cache.insert("small", STAMP, vec![1; 60]);
        let large = cache.insert("large", STAMP, vec![2; 101]);
        assert_eq!((cache.len(), cache.bytes()), (1, 60));
        let again = cache.get("large", STAMP).expect("in flight");
        assert_eq!(again.as_ptr(), large.as_ptr());
        // Replacing a key counts its old buffer out.
        cache.insert("small", STAMP, vec![3; 90]);
        assert_eq!((cache.len(), cache.bytes()), (1, 90));
    }

    #[test]
    fn only_regular_files_within_the_limit_are_read() {
        let dir = std::env::temp_dir().join(format!("luci-rs-read-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("dir");
        let file = dir.join("f");
        fs::write(&file, [7u8; 100]).expect("write");
        let (stamp, data) = read_bounded(&file, 100).expect("io").expect("fits");
        assert_eq!(data, [7u8; 100]);
        assert_eq!(stamp, FileStamp::of(&fs::metadata(&file).expect("stat")));
        assert!(read_bounded(&file, 99).expect("io").is_none(), "too large");
        assert!(read_bounded(&dir, 100).expect("io").is_none(), "directory");
        assert!(read_bounded(&dir.join("none"), 100).is_err(), "missing");
        // A device that never ends.
        let zero = Path::new("/dev/zero");
        assert!(read_bounded(zero, 100).expect("io").is_none());
        fs::remove_dir_all(&dir).expect("cleanup");
    }
}
