//! Hardened filesystem, backup-archive, and subprocess helpers:
//! - `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` + `fstat` regular-file verification
//! - Anti-gzip-bomb streaming backup inspection (uncompressed byte cap + tar entry/link safety)
//! - Clean-env bounded subprocess execution with `process_group(0)` + `SIGKILL` group on timeout

use crate::peercred::kill_process_group;
use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tar::{Archive, EntryType};
use thiserror::Error;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::sync::{oneshot, OwnedSemaphorePermit};

pub const SAFE_PATH_ENV: &str = "/usr/sbin:/usr/bin:/sbin:/bin";
pub const DEFAULT_MAX_BACKUP_UNCOMPRESSED: u64 = 128 * 1024 * 1024; // 128 MiB
pub const DEFAULT_MAX_BACKUP_ENTRIES: usize = 50_000;
/// Cap for the standard output of one command. Package lists of a full feed
/// (`package-manager-call list-available`) are about 10 MiB.
pub const DEFAULT_MAX_EXEC_OUTPUT: usize = 16 * 1024 * 1024;
/// Part of the standard error kept from one command.
pub const MAX_EXEC_STDERR: u64 = 64 * 1024;

#[derive(Debug, Error)]
pub enum SafeFsError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("path is not a regular file (symlink/FIFO/device rejected)")]
    NotRegularFile,
    #[error("file owner mismatch (expected uid {expected}, got {got})")]
    OwnerMismatch { expected: u32, got: u32 },
    #[error("archive exceeded uncompressed safety limit ({0} bytes)")]
    DecompressionBomb(u64),
    #[error("archive contains too many entries (> {0})")]
    TooManyEntries(usize),
    #[error("archive contains unsafe path: {0}")]
    UnsafePath(String),
    #[error("archive contains unsafe entry type or link target: {0}")]
    UnsafeEntry(String),
    #[error("archive is empty")]
    EmptyArchive,
    #[error("file changed between authorization and read (TOCTOU rejected)")]
    FileChanged,
    #[error("command timed out")]
    Timeout,
    #[error("command output exceeded cap ({0} bytes)")]
    OutputTooLarge(usize),
    #[error("path resolution failed: {0}")]
    InvalidPath(String),
}

/// Resolves intermediate directory symlinks in `clean_path` (which must already
/// be lexically canonical and absolute) without following a final-component
/// symlink.
///
/// Returns `(resolved_path, has_untrusted_symlink)`:
/// - `resolved_path` is the canonicalized parent directory joined with the
///   final file name (or `"/"` if `clean_path == "/"`).
/// - `has_untrusted_symlink` is `true` when resolving the parent directory
///   followed any symlink OTHER than OpenWrt's standard top-level `/var -> /tmp`
///   or `/var/run -> /run` OS aliases. Callers must enforce ACLs and
///   confirmation checks on `resolved_path` whenever `has_untrusted_symlink` is
///   `true` (and always check confirmation on both lexical and resolved paths).
pub fn resolve_parent_realpath(clean_path: &str) -> Result<(String, bool), SafeFsError> {
    let path = Path::new(clean_path);
    let Some(parent) = path.parent() else {
        return Ok((clean_path.to_owned(), false));
    };
    let Some(name) = path.file_name() else {
        return Ok((clean_path.to_owned(), false));
    };
    let canon_parent = fs::canonicalize(parent)?;
    let resolved = canon_parent.join(name);
    let Some(resolved_str) = resolved.to_str() else {
        return Err(SafeFsError::InvalidPath("non-UTF-8 resolved path".into()));
    };
    let untrusted = follows_untrusted_link(clean_path, resolved_str);
    Ok((resolved_str.to_owned(), untrusted))
}

/// `true` when `resolved` differs from `clean_path` by more than OpenWrt's own
/// top-level aliases `/var -> /tmp` and `/var/run -> /run`.
fn follows_untrusted_link(clean_path: &str, resolved: &str) -> bool {
    if resolved == clean_path {
        return false;
    }
    let only_os_var_alias = (clean_path.starts_with("/var/")
        && resolved == format!("/tmp/{}", &clean_path[5..]))
        || (clean_path.starts_with("/var/run/")
            && resolved == format!("/run/{}", &clean_path[9..]));
    !only_os_var_alias
}

/// Where a write to, or a removal of, a path really lands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteTarget {
    /// The path with every directory link on the way followed.
    pub path: String,
    /// A link other than the OS aliases of [`resolve_parent_realpath`] was
    /// followed on the way.
    pub untrusted_link: bool,
    /// The file the last component points to, when it is a link and the
    /// caller asked for it to be followed.
    pub link_target: Option<String>,
}

impl WriteTarget {
    /// The file the request reaches.
    pub fn lands_at(&self) -> &str {
        self.link_target.as_deref().unwrap_or(&self.path)
    }

    /// The same, but only when a link other than the OS aliases leads there.
    /// The caller did not name that place and must be allowed to use it. The
    /// name of an OS alias stays: an ACL that grants `/var/...` does not cover
    /// `/tmp/...`.
    pub fn elsewhere(&self) -> Option<&str> {
        (self.untrusted_link || self.link_target.is_some()).then(|| self.lands_at())
    }
}

/// Resolves the directory links of `clean_path` (lexically canonical and
/// absolute) for a write through rpcd, which would follow them. rpcd is given
/// the result: what remains open is a link put on the resolved path before
/// rpcd opens it, and neither `file.write` nor an upload can make a link.
///
/// Unlike [`resolve_parent_realpath`] the directories need not exist: the
/// deepest existing one is resolved and the rest is appended. With
/// `follow_final`, a last component that is a link is followed as well, as
/// `open(O_CREAT)` does; a link whose target does not resolve is an error.
pub fn resolve_write_target(
    clean_path: &str,
    follow_final: bool,
) -> Result<WriteTarget, SafeFsError> {
    let path = Path::new(clean_path);
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Ok(WriteTarget {
            path: clean_path.to_owned(),
            untrusted_link: false,
            link_target: None,
        });
    };
    let mut missing = Vec::new();
    let mut dir = parent;
    let mut resolved = loop {
        match fs::canonicalize(dir) {
            Ok(real) => break real,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                match (dir.parent(), dir.file_name()) {
                    (Some(up), Some(part)) => {
                        missing.push(part);
                        dir = up;
                    }
                    _ => return Err(SafeFsError::Io(e)),
                }
            }
            Err(e) => return Err(SafeFsError::Io(e)),
        }
    };
    for part in missing.iter().rev() {
        resolved.push(part);
    }
    resolved.push(name);
    let non_utf8 = || SafeFsError::InvalidPath("non-UTF-8 resolved path".into());
    let resolved_str = resolved.to_str().ok_or_else(non_utf8)?.to_owned();
    let untrusted_link = follows_untrusted_link(clean_path, &resolved_str);

    let mut link_target = None;
    if follow_final
        && fs::symlink_metadata(&resolved).is_ok_and(|meta| meta.file_type().is_symlink())
    {
        let real = fs::canonicalize(&resolved).map_err(|_| {
            SafeFsError::InvalidPath("the path is a link whose target does not resolve".into())
        })?;
        link_target = Some(real.to_str().ok_or_else(non_utf8)?.to_owned());
    }
    Ok(WriteTarget {
        path: resolved_str,
        untrusted_link,
        link_target,
    })
}

/// Opens an existing file strictly with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`
/// and verifies via `fstat` that it is a regular file (immune to FIFO hangs and
/// symlink TOCTOU).
pub fn open_regular_nofollow(path: &Path, expected_uid: Option<u32>) -> Result<File, SafeFsError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(SafeFsError::NotRegularFile);
    }
    if let Some(want) = expected_uid {
        if meta.uid() != want {
            return Err(SafeFsError::OwnerMismatch {
                expected: want,
                got: meta.uid(),
            });
        }
    }
    Ok(file)
}

/// Inspects an OpenWrt `.tar.gz` backup archive with a strict uncompressed byte
/// cap (blocking gzip decompression bombs), rejecting absolute paths, `..`,
/// devices, FIFOs, and symlinks/hardlinks with absolute or `..` targets.
pub fn inspect_backup_tar_gz(
    path: &Path,
    expected_uid: Option<u32>,
    max_uncompressed: u64,
    max_entries: usize,
) -> Result<usize, SafeFsError> {
    let file = open_regular_nofollow(path, expected_uid)?;
    let gz = GzDecoder::new(file);
    let mut limited = gz.take(max_uncompressed.saturating_add(1));
    let mut count = 0usize;

    let parse_res: Result<(), SafeFsError> = (|| {
        let mut archive = Archive::new(&mut limited);
        let mut total_declared: u64 = 0;
        for entry_res in archive.entries()? {
            let mut entry = entry_res?;
            count += 1;
            if count > max_entries {
                return Err(SafeFsError::TooManyEntries(max_entries));
            }
            total_declared = total_declared.saturating_add(entry.size());
            if total_declared > max_uncompressed {
                return Err(SafeFsError::DecompressionBomb(max_uncompressed));
            }
            let raw_path = entry.path_bytes();
            let path_str = String::from_utf8_lossy(&raw_path);
            if path_str.starts_with('/')
                || path_str.contains('\0')
                || path_str.split('/').any(|part| part == "..")
            {
                return Err(SafeFsError::UnsafePath(path_str.into_owned()));
            }

            let kind = entry.header().entry_type();
            match kind {
                EntryType::Regular | EntryType::Directory => {}
                EntryType::Symlink | EntryType::Link => {
                    let link_bytes = entry
                        .link_name_bytes()
                        .ok_or_else(|| SafeFsError::UnsafeEntry(path_str.clone().into_owned()))?;
                    let target = String::from_utf8_lossy(&link_bytes);
                    if target.starts_with('/')
                        || target.contains('\0')
                        || target.split('/').any(|part| part == "..")
                    {
                        return Err(SafeFsError::UnsafeEntry(format!("{path_str} -> {target}")));
                    }
                }
                _ => {
                    return Err(SafeFsError::UnsafeEntry(format!(
                        "{path_str} (disallowed type {kind:?})"
                    )));
                }
            }

            // Drain entry body so the bounded reader accounts for every uncompressed byte.
            io::copy(&mut entry, &mut io::sink())?;
        }
        Ok(())
    })();

    // If `limit()` hit 0, the stream attempted to decompress past `max_uncompressed`
    // (which can also cause `tar` to see premature EOF, so check this before `parse_res?`).
    if limited.limit() == 0 {
        return Err(SafeFsError::DecompressionBomb(max_uncompressed));
    }
    parse_res?;

    // Drain any remaining gzip stream to verify the gzip CRC32 trailer and catch
    // trailing bombs appended after the tar end-of-archive blocks.
    let drain_res = io::copy(&mut limited, &mut io::sink());
    if limited.limit() == 0 {
        return Err(SafeFsError::DecompressionBomb(max_uncompressed));
    }
    drain_res?;

    if count == 0 {
        return Err(SafeFsError::EmptyArchive);
    }
    Ok(count)
}

#[derive(Debug, Clone)]
pub struct ExecOutput {
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// The processes outside of every service. procd (since November 2026) kills
/// what is left in the cgroup of a service when the service ends.
const ROOT_CGROUP: &str = "/sys/fs/cgroup/cgroup.procs";

/// The helper of the Software page. What it installs or removes can be luci-rs
/// itself, whose scripts stop the gateway and the broker: apk has to get to its
/// end nevertheless, or neither luci-rs nor uhttpd is started again. An apk
/// that takes too long is left alone as well, as with stock LuCI: killed, it
/// leaves a package half installed.
pub(crate) fn outlives_the_broker(program: &str, args: &[String]) -> bool {
    program == "/usr/libexec/package-manager-call"
        && !args.first().is_some_and(|a| a.starts_with("list-"))
}

/// Runs an executable directly (no shell!) with `env_clear()`, fixed `PATH`,
/// its own process group (`process_group(0)`), wall-clock deadline, and capped
/// stdout/stderr. Kills the entire process group on timeout or output overflow,
/// and when the caller gives up.
pub async fn run_bounded_command(
    program: &str,
    args: &[String],
    timeout: Duration,
    max_stdout: usize,
) -> Result<ExecOutput, SafeFsError> {
    run_command(program, args, &[], timeout, max_stdout, None, None).await
}

/// The same for a command that a session asked for, of which only so many run
/// at a time. Only here the package manager may go on. `env` is added to the
/// fixed environment.
pub async fn run_session_command(
    program: &str,
    args: &[String],
    env: &[(&str, String)],
    timeout: Duration,
    place: OwnedSemaphorePermit,
) -> Result<ExecOutput, SafeFsError> {
    let goes_on = outlives_the_broker(program, args).then_some(Path::new(ROOT_CGROUP));
    let max_stdout = DEFAULT_MAX_EXEC_OUTPUT;
    run_command(
        program,
        args,
        env,
        timeout,
        max_stdout,
        goes_on,
        Some(place),
    )
    .await
}

/// With `goes_on` neither the end of the wait nor that of the caller stops the
/// command, nor the end of the broker: it moves to the cgroup of that file.
/// `place` is given back when the command has ended.
async fn run_command(
    program: &str,
    args: &[String],
    env: &[(&str, String)],
    timeout: Duration,
    max_stdout: usize,
    goes_on: Option<&Path>,
    place: Option<OwnedSemaphorePermit>,
) -> Result<ExecOutput, SafeFsError> {
    let mut cmd = match goes_on {
        None => Command::new(program),
        // It has to move before it starts anything. The text of the script is
        // fixed; the command comes as arguments, which the shell does not read.
        Some(cgroup) => {
            let mut sh = Command::new("/bin/sh");
            let script = r#"[ -w "$0" ] && echo "$$" 2>/dev/null >"$0"; exec "$@""#;
            sh.args(["-c", script]).arg(cgroup).arg(program);
            sh
        }
    };
    let goes_on = goes_on.is_some();
    cmd.args(args)
        .env_clear()
        .envs(env.iter().map(|(name, value)| (name, value)))
        .env("PATH", SAFE_PATH_ENV)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(!goes_on);
    // SAFETY: `process_group(0)` only calls `setpgid(0, 0)` in the forked child.
    cmd.as_std_mut().process_group(0);

    let mut child = cmd.spawn()?;
    let pgid = child
        .id()
        .and_then(|id| i32::try_from(id).ok())
        .unwrap_or(0);
    // When the caller gives up (its client is gone and this future is
    // dropped), the command and everything it started go with it.
    // `kill_on_drop` alone reaches only the first process.
    let mut on_drop = KillGroupOnDrop(if goes_on { 0 } else { pgid });

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

    // Kept by whoever is done last: the caller, who may give up before, or the
    // command, whose children may hold the pipes when it has ended itself.
    let place = Arc::new(place);
    let until_the_end = Arc::clone(&place);
    let (ended, status) = oneshot::channel();
    tokio::spawn(async move {
        let status = child.wait().await;
        drop(until_the_end);
        let _ = ended.send(status);
    });

    let run_future = async {
        let out_fut = async {
            let mut buf = Vec::new();
            if let Some(ref mut r) = stdout_pipe {
                r.take((max_stdout as u64).saturating_add(1))
                    .read_to_end(&mut buf)
                    .await?;
                // Over the cap: stop the command now. Waiting for it would
                // only block on the full pipe until the deadline.
                if buf.len() > max_stdout {
                    kill_process_group(pgid);
                }
            }
            Ok::<Vec<u8>, io::Error>(buf)
        };
        let err_fut = async {
            let mut buf = Vec::new();
            if let Some(ref mut r) = stderr_pipe {
                (&mut *r)
                    .take(MAX_EXEC_STDERR)
                    .read_to_end(&mut buf)
                    .await?;
                // Keep the first part and discard the rest, so a chatty
                // command never stalls on a full stderr pipe.
                tokio::io::copy(r, &mut tokio::io::sink()).await?;
            }
            Ok::<Vec<u8>, io::Error>(buf)
        };

        let (out_res, err_res, status_res) = tokio::join!(out_fut, err_fut, status);
        let stdout = out_res?;
        let stderr = err_res?;
        if stdout.len() > max_stdout {
            return Err(SafeFsError::OutputTooLarge(max_stdout));
        }
        let status = status_res.map_err(io::Error::other)??;
        Ok(ExecOutput {
            code: status.code(),
            stdout,
            stderr,
        })
    };

    let result = match tokio::time::timeout(timeout, run_future).await {
        Ok(res) => res,
        Err(_) if goes_on => Err(SafeFsError::Timeout),
        Err(_) => {
            kill_process_group(pgid);
            Err(SafeFsError::Timeout)
        }
    };
    // Only now: the end of the first process is not the end of the command.
    // A child that it left behind still holds the pipes, and is stopped with
    // the group when the caller gives up. The id cannot be reused as long as
    // a member of the group lives; from here on it may belong to another one.
    on_drop.0 = 0;
    drop(place);
    result
}

/// Kills a process group when dropped, unless disarmed by setting the id to 0.
struct KillGroupOnDrop(i32);

impl Drop for KillGroupOnDrop {
    fn drop(&mut self) {
        if self.0 > 1 {
            kill_process_group(self.0);
        }
    }
}

/// Reads up to `max_len` bytes starting at `offset` from an existing regular file
/// opened with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, verifying `(dev, ino)` to
/// prevent symlink/rename TOCTOU across chunks. Returns `(bytes, eof)`.
pub fn read_regular_chunk_locked(
    path: &Path,
    expected_dev: u64,
    expected_ino: u64,
    offset: u64,
    max_len: usize,
) -> Result<(Vec<u8>, bool), SafeFsError> {
    let mut file = open_regular_nofollow(path, None)?;
    let meta = file.metadata()?;
    if meta.dev() != expected_dev || meta.ino() != expected_ino {
        return Err(SafeFsError::FileChanged);
    }
    let file_len = meta.len();
    if file_len == 0 {
        // Pseudo-files under /proc report st_size == 0 even when readable.
        // A file that cannot seek must not answer a later chunk with its
        // start again.
        if offset > 0 {
            file.seek(SeekFrom::Start(offset))?;
        }
        let mut buf = vec![0u8; max_len];
        let mut filled = 0usize;
        let mut hit_eof = false;
        while filled < max_len {
            let n = match file.read(&mut buf[filled..]) {
                Ok(n) => n,
                // What was read so far is still good data.
                Err(_) if filled > 0 => break,
                Err(e) => return Err(SafeFsError::Io(e)),
            };
            if n == 0 {
                hit_eof = true;
                break;
            }
            filled += n;
        }
        buf.truncate(filled);
        return Ok((buf, hit_eof));
    }
    if offset >= file_len {
        return Ok((Vec::new(), true));
    }
    file.seek(SeekFrom::Start(offset))?;
    let to_read = (file_len - offset).min(max_len as u64) as usize;
    let mut buf = vec![0u8; to_read];
    let mut filled = 0usize;
    while filled < to_read {
        let n = file.read(&mut buf[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    buf.truncate(filled);
    let eof = offset.saturating_add(filled as u64) >= file_len || filled == 0;
    Ok((buf, eof))
}

/// Creates a brand-new `0600` regular staging file inside `staging_dir` using
/// `O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`.
pub fn create_staging_file(
    staging_dir: &Path,
    name: &str,
) -> Result<std::path::PathBuf, SafeFsError> {
    if !staging_dir.exists() {
        fs::create_dir_all(staging_dir)?;
        let _ = fs::set_permissions(staging_dir, fs::Permissions::from_mode(0o700));
    }
    let path = staging_dir.join(name);
    let _file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)?;
    Ok(path)
}

/// `true` when a staged file may take the place of `dest_path`: nothing is
/// there, or a regular file. A symlink, directory, FIFO or device stays.
pub fn is_replaceable(dest_path: &Path) -> bool {
    fs::symlink_metadata(dest_path).map_or(true, |meta| meta.file_type().is_file())
}

/// Commits a staged file to `dest_path`, stripping SUID/SGID/exec bits (`mode & 0o666`)
/// and rejecting symlinks, FIFOs and devices at `dest_path`.
///
/// The destination is always replaced atomically by a `rename()`: it holds
/// either the previous content or the complete new content, never a partial
/// file. Across file systems (e.g. `/var/run` tmpfs -> `/etc` overlayfs) the
/// data is first copied into a new temporary file next to the destination.
pub fn commit_staged_file(
    staged_path: &Path,
    dest_path: &Path,
    mode: Option<u32>,
) -> Result<u64, SafeFsError> {
    let safe_mode = mode.unwrap_or(0o600) & 0o666;
    let mut src = open_regular_nofollow(staged_path, None)?;
    let size = src.metadata()?.len();

    if !is_replaceable(dest_path) {
        return Err(SafeFsError::NotRegularFile);
    }

    // Final mode goes onto the staged inode through its descriptor before the
    // name changes, so the destination never appears with another mode.
    src.set_permissions(fs::Permissions::from_mode(safe_mode))?;
    // Flush staged data before renaming on the same filesystem so a crash
    // cannot leave an empty/corrupt file at `dest_path`.
    let _ = src.sync_all();

    match fs::rename(staged_path, dest_path) {
        Ok(()) => {
            sync_parent_dir(dest_path);
            Ok(size)
        }
        Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {
            copy_into_place(&mut src, dest_path, safe_mode)?;
            let _ = fs::remove_file(staged_path);
            Ok(size)
        }
        Err(e) => Err(e.into()),
    }
}

/// SHA-256 of a regular file in hexadecimal digits, as `sha256sum` prints it.
pub fn sha256_hex(path: &Path) -> Result<String, SafeFsError> {
    let mut file = open_regular_nofollow(path, None)?;
    let mut hash = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        match file.read(&mut buf)? {
            0 => break,
            n => hash.update(&buf[..n]),
        }
    }
    Ok(format!("{:x}", hash.finalize()))
}

/// Copies `src` into a new temporary file in the directory of `dest_path` and
/// renames it over `dest_path`. The temporary file is created exclusively
/// (`O_CREAT | O_EXCL | O_NOFOLLOW`) with mode `0600`; the final mode is set on
/// its descriptor after the copy. On any failure the temporary file is removed
/// and `dest_path` is left untouched.
pub fn copy_into_place(
    src: &mut File,
    dest_path: &Path,
    safe_mode: u32,
) -> Result<(), SafeFsError> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "invalid destination path");
    let dir = dest_path.parent().ok_or_else(invalid)?;
    let name = dest_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(invalid)?;

    let mut created: Option<(std::path::PathBuf, File)> = None;
    for _ in 0..4 {
        let mut suffix = crate::session::random_hex_256()?;
        suffix.truncate(16);
        let tmp_path = dir.join(format!(".{name}.{suffix}.luci-rs-tmp"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp_path)
        {
            Ok(file) => {
                created = Some((tmp_path, file));
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.into()),
        }
    }
    let Some((tmp_path, mut dst)) = created else {
        return Err(
            io::Error::new(io::ErrorKind::AlreadyExists, "temporary name collision").into(),
        );
    };

    let result = (|| -> io::Result<()> {
        src.seek(SeekFrom::Start(0))?;
        io::copy(src, &mut dst)?;
        dst.set_permissions(fs::Permissions::from_mode(safe_mode & 0o666))?;
        dst.sync_all()?;
        fs::rename(&tmp_path, dest_path)
    })();
    if let Err(e) = result {
        let _ = fs::remove_file(&tmp_path);
        return Err(e.into());
    }
    sync_parent_dir(dest_path);
    Ok(())
}

/// Best-effort `fsync` of the directory that holds `path`, making a rename durable.
fn sync_parent_dir(path: &Path) {
    if let Some(dir) = path.parent() {
        if let Ok(d) = File::open(dir) {
            let _ = d.sync_all();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;
    use tar::{Builder, Header};

    fn make_tar_gz(path: &Path, entries: &[(&str, EntryType, &[u8], Option<&str>)]) {
        let file = File::create(path).expect("create");
        let enc = GzEncoder::new(file, Compression::default());
        let mut tar = Builder::new(enc);
        for (name, kind, data, link) in entries {
            let mut hdr = Header::new_gnu();
            hdr.set_entry_type(*kind);
            hdr.set_size(data.len() as u64);
            hdr.set_mode(0o644);
            if let Some(target) = link {
                tar.append_link(&mut hdr, *name, *target).expect("link");
            } else {
                tar.append_data(&mut hdr, *name, *data).expect("data");
            }
        }
        let enc = tar.into_inner().expect("tar finish");
        let mut f = enc.finish().expect("gz finish");
        f.flush().expect("flush");
    }

    #[test]
    fn rejects_gzip_bomb_and_unsafe_symlinks_and_accepts_clean_backup() {
        let dir = std::env::temp_dir().join(format!("luci-rs-fs-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);

        // 1. Clean backup passes
        let good = dir.join("good.tar.gz");
        make_tar_gz(
            &good,
            &[(
                "etc/config/network",
                EntryType::Regular,
                b"config interface\n",
                None,
            )],
        );
        assert_eq!(
            inspect_backup_tar_gz(&good, None, 1024 * 1024, 100).expect("good"),
            1
        );

        // 2. Gzip bomb exceeds uncompressed cap
        let bomb = dir.join("bomb.tar.gz");
        let big = vec![b'A'; 512 * 1024];
        make_tar_gz(&bomb, &[("etc/big", EntryType::Regular, &big, None)]);
        assert!(matches!(
            inspect_backup_tar_gz(&bomb, None, 64 * 1024, 100),
            Err(SafeFsError::DecompressionBomb(_))
        ));

        // 3. Absolute symlink rejected
        let sym = dir.join("sym.tar.gz");
        make_tar_gz(
            &sym,
            &[("etc/evil", EntryType::Symlink, b"", Some("/etc/shadow"))],
        );
        assert!(matches!(
            inspect_backup_tar_gz(&sym, None, 1024 * 1024, 100),
            Err(SafeFsError::UnsafeEntry(_))
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn bounded_command_kills_hanging_process_group() {
        let res = run_bounded_command(
            "/bin/sh",
            &["-c".into(), "sleep 30 & sleep 30".into()],
            Duration::from_millis(200),
            1024,
        )
        .await;
        assert!(matches!(res, Err(SafeFsError::Timeout)));
    }

    #[tokio::test]
    async fn a_session_command_gets_what_was_added_and_nothing_of_the_broker() {
        let place = || {
            let places = Arc::new(tokio::sync::Semaphore::new(1));
            places.try_acquire_owned().expect("place")
        };
        let run = |env: Vec<(&'static str, String)>| async move {
            let time = Duration::from_secs(5);
            let out = run_session_command("/usr/bin/env", &[], &env, time, place())
                .await
                .expect("env");
            let mut lines: Vec<String> = String::from_utf8(out.stdout)
                .expect("text")
                .lines()
                .map(str::to_owned)
                .collect();
            lines.sort();
            lines
        };
        let path = format!("PATH={SAFE_PATH_ENV}");
        assert_eq!(run(Vec::new()).await, [path.as_str()]);
        let added = vec![
            ("REMOTE_ADDR", "192.0.2.7".to_owned()),
            ("PATH", "/tmp".to_owned()),
        ];
        assert_eq!(run(added).await, [path.as_str(), "REMOTE_ADDR=192.0.2.7"]);
    }

    /// Runs `script` (which writes the pid of a background child to `$1`),
    /// gives the call up while it runs, and expects the child to end.
    async fn assert_child_dies_with_the_call(tag: &str, script: &str) {
        let dir = std::env::temp_dir().join(format!("luci-rs-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("dir");
        let pidfile = dir.join("child.pid");
        let args = [
            "-c".to_owned(),
            script.to_owned(),
            "sh".to_owned(),
            pidfile.to_str().expect("utf-8").to_owned(),
        ];
        let call = run_bounded_command("/bin/sh", &args, Duration::from_secs(60), 1024);
        assert!(
            tokio::time::timeout(Duration::from_millis(400), call)
                .await
                .is_err(),
            "the command is still running when the caller gives up"
        );
        let child: i32 = fs::read_to_string(&pidfile)
            .expect("pid file")
            .trim()
            .parse()
            .expect("pid");
        // A killed process that nobody waited for yet shows state Z.
        let gone = |pid: i32| match fs::read_to_string(format!("/proc/{pid}/stat")) {
            Err(_) => true,
            Ok(stat) => stat
                .rsplit_once(") ")
                .is_some_and(|(_, rest)| rest.starts_with('Z')),
        };
        let mut waited = 0;
        while !gone(child) && waited < 40 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            waited += 1;
        }
        assert!(gone(child), "the background child {child} is still alive");
        let _ = fs::remove_dir_all(&dir);
    }

    /// A caller that gives up takes the command and its children with it.
    #[tokio::test]
    async fn dropping_the_call_kills_the_whole_process_group() {
        assert_child_dies_with_the_call("dropkill", "sleep 60 & echo $! > \"$1\"; sleep 60").await;
    }

    /// The first process has ended and was waited for, but its child still
    /// holds the pipes: the group must stay armed until they are closed.
    #[tokio::test]
    async fn a_background_child_dies_with_the_dropped_call_after_the_leader_left() {
        assert_child_dies_with_the_call("leaderleft", "sleep 60 & echo $! > \"$1\"").await;
    }

    /// apk may be replacing luci-rs itself: neither a client that leaves nor a
    /// broker that stops nor a long download ends it in the middle.
    #[tokio::test]
    async fn the_package_manager_gets_to_its_end() {
        let dir = std::env::temp_dir().join(format!("luci-rs-goes-on-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("dir");
        let short = Duration::from_millis(100);
        let places = Arc::new(tokio::sync::Semaphore::new(2));
        let cgroup = dir.join("cgroup.procs");
        fs::write(&cgroup, "").expect("stand-in for the root cgroup");
        let run = |mark: &Path, timeout: Duration| {
            let mark = mark.to_str().expect("utf-8").to_owned();
            let (cgroup, places) = (dir.join("cgroup.procs"), Arc::clone(&places));
            async move {
                let script = "sleep 0.5; echo $$ > \"$1\"";
                let args = ["-c".into(), script.into(), "sh".into(), mark];
                let place = places.try_acquire_owned().expect("a free place");
                run_command(
                    "/bin/sh",
                    &args,
                    &[],
                    timeout,
                    1024,
                    Some(&cgroup),
                    Some(place),
                )
                .await
            }
        };
        let (left, late) = (dir.join("left"), dir.join("late"));
        let given_up = tokio::time::timeout(short, run(&left, Duration::from_secs(60)));
        assert!(given_up.await.is_err());
        assert!(matches!(run(&late, short).await, Err(SafeFsError::Timeout)));
        // Whoever asks again and again does not get more commands than places.
        assert_eq!(places.available_permits(), 0);
        for mark in [&left, &late] {
            let mut waited = 0;
            while !mark.exists() && waited < 100 {
                tokio::time::sleep(Duration::from_millis(50)).await;
                waited += 1;
            }
            assert!(mark.exists(), "{} was not written", mark.display());
        }
        let both = tokio::time::timeout(Duration::from_secs(5), places.acquire_many(2));
        assert!(both.await.is_ok(), "the places are given back");
        // It has left the cgroup of the broker before it started anything.
        let moved = fs::read_to_string(&cgroup).expect("cgroup");
        assert_eq!(moved, fs::read_to_string(&late).expect("pid"));
        let _ = fs::remove_dir_all(&dir);

        let helper = "/usr/libexec/package-manager-call";
        for (program, action, expected) in [
            (helper, "install", true),
            (helper, "remove", true),
            (helper, "list-available", false),
            ("/bin/ping", "install", false),
        ] {
            let args = [action.to_owned(), "luci-rs".to_owned()];
            assert_eq!(outlives_the_broker(program, &args), expected, "{program}");
        }
    }

    fn commit_dir(tag: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("luci-rs-commit-test-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("staging")).expect("mkdir");
        fs::create_dir_all(dir.join("dest")).expect("mkdir");
        dir
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(dir)
            .expect("read_dir")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    #[test]
    fn commit_replaces_atomically_and_strips_unsafe_mode_bits() {
        let dir = commit_dir("rename");
        let staged = create_staging_file(&dir.join("staging"), "up.part").expect("stage");
        fs::write(&staged, b"new content").expect("write");
        let dest = dir.join("dest/file.conf");
        fs::write(&dest, b"old").expect("old");

        let size = commit_staged_file(&staged, &dest, Some(0o4755)).expect("commit");
        assert_eq!(size, 11);
        assert_eq!(fs::read(&dest).expect("read"), b"new content");
        assert_eq!(
            fs::metadata(&dest).expect("meta").permissions().mode() & 0o7777,
            0o644
        );
        assert!(!staged.exists());
        assert_eq!(names(&dir.join("dest")), vec!["file.conf"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn commit_refuses_symlink_destination_and_keeps_target() {
        let dir = commit_dir("symlink");
        let staged = create_staging_file(&dir.join("staging"), "up.part").expect("stage");
        fs::write(&staged, b"evil").expect("write");
        let target = dir.join("dest/target");
        fs::write(&target, b"keep").expect("target");
        let link = dir.join("dest/link");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");

        assert!(matches!(
            commit_staged_file(&staged, &link, None),
            Err(SafeFsError::NotRegularFile)
        ));
        assert_eq!(fs::read(&target).expect("read"), b"keep");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn copy_into_place_never_truncates_the_destination_in_place() {
        let dir = commit_dir("copy");
        let staged = create_staging_file(&dir.join("staging"), "up.part").expect("stage");
        fs::write(&staged, b"complete new content").expect("write");
        let dest = dir.join("dest/file.conf");
        fs::write(&dest, b"old").expect("old");
        let old_ino = fs::metadata(&dest).expect("meta").ino();

        let mut src = open_regular_nofollow(&staged, None).expect("open");
        copy_into_place(&mut src, &dest, 0o644).expect("copy");
        assert_eq!(fs::read(&dest).expect("read"), b"complete new content");
        // A new inode took the name: the old file was replaced, not rewritten.
        assert_ne!(fs::metadata(&dest).expect("meta").ino(), old_ino);
        assert_eq!(
            fs::metadata(&dest).expect("meta").permissions().mode() & 0o7777,
            0o644
        );
        assert_eq!(names(&dir.join("dest")), vec!["file.conf"]);

        // A failing copy leaves the previous content and no temporary file.
        let ro = dir.join("readonly");
        fs::create_dir_all(&ro).expect("mkdir");
        let ro_dest = ro.join("file.conf");
        fs::write(&ro_dest, b"previous").expect("old");
        fs::set_permissions(&ro, fs::Permissions::from_mode(0o555)).expect("chmod");
        let failed = copy_into_place(&mut src, &ro_dest, 0o644);
        fs::set_permissions(&ro, fs::Permissions::from_mode(0o755)).expect("chmod");
        // Root ignores directory permissions; the assertion applies to other users.
        if failed.is_err() {
            assert_eq!(fs::read(&ro_dest).expect("read"), b"previous");
        }
        assert_eq!(names(&ro), vec!["file.conf"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn commit_across_file_systems_goes_through_a_temporary_file() {
        // Needs two file systems; `/dev/shm` is a tmpfs on Linux hosts.
        let shm = Path::new("/dev/shm");
        let base = std::env::temp_dir();
        let (Ok(a), Ok(b)) = (fs::metadata(shm), fs::metadata(&base)) else {
            return;
        };
        if a.dev() == b.dev() {
            return;
        }
        let dir = commit_dir("xdev");
        let staging = shm.join(format!("luci-rs-commit-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&staging);
        let staged = create_staging_file(&staging, "up.part").expect("stage");
        fs::write(&staged, b"across devices").expect("write");
        let dest = dir.join("dest/file.conf");
        fs::write(&dest, b"old").expect("old");

        let size = commit_staged_file(&staged, &dest, Some(0o640)).expect("commit");
        assert_eq!(size, 14);
        assert_eq!(fs::read(&dest).expect("read"), b"across devices");
        assert_eq!(
            fs::metadata(&dest).expect("meta").permissions().mode() & 0o7777,
            0o640
        );
        assert!(!staged.exists());
        assert_eq!(names(&dir.join("dest")), vec!["file.conf"]);
        let _ = fs::remove_dir_all(&staging);
        let _ = fs::remove_dir_all(&dir);
    }
}
