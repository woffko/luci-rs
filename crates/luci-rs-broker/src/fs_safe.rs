//! Hardened filesystem, backup-archive, and subprocess helpers:
//! - `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` + `fstat` regular-file verification
//! - Anti-gzip-bomb streaming backup inspection (uncompressed byte cap + tar entry/link safety)
//! - Clean-env bounded subprocess execution with `process_group(0)` + `SIGKILL` group on timeout

use crate::peercred::kill_process_group;
use flate2::read::GzDecoder;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tar::{Archive, EntryType};
use thiserror::Error;
use tokio::io::AsyncReadExt;
use tokio::process::Command;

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

/// Runs an executable directly (no shell!) with `env_clear()`, fixed `PATH`,
/// its own process group (`process_group(0)`), wall-clock deadline, and capped
/// stdout/stderr. Kills the entire process group on timeout or output overflow.
pub async fn run_bounded_command(
    program: &str,
    args: &[String],
    timeout: Duration,
    max_stdout: usize,
) -> Result<ExecOutput, SafeFsError> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .env_clear()
        .env("PATH", SAFE_PATH_ENV)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    // SAFETY: `process_group(0)` only calls `setpgid(0, 0)` in the forked child.
    cmd.as_std_mut().process_group(0);

    let mut child = cmd.spawn()?;
    let pgid = child
        .id()
        .and_then(|id| i32::try_from(id).ok())
        .unwrap_or(0);

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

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

        let (out_res, err_res, status_res) = tokio::join!(out_fut, err_fut, child.wait());
        let stdout = out_res?;
        let stderr = err_res?;
        if stdout.len() > max_stdout {
            kill_process_group(pgid);
            return Err(SafeFsError::OutputTooLarge(max_stdout));
        }
        let status = status_res?;
        Ok(ExecOutput {
            code: status.code(),
            stdout,
            stderr,
        })
    };

    match tokio::time::timeout(timeout, run_future).await {
        Ok(res) => res,
        Err(_) => {
            kill_process_group(pgid);
            let _ = child.wait().await;
            Err(SafeFsError::Timeout)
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

/// Commits a staged file to `dest_path`, stripping SUID/SGID/exec bits (`mode & 0o666`),
/// rejecting symlinks at `dest_path`, and handling cross-filesystem moves safely
/// (e.g. `/var/run` tmpfs -> `/etc` overlayfs).
pub fn commit_staged_file(
    staged_path: &Path,
    dest_path: &Path,
    mode: Option<u32>,
) -> Result<u64, SafeFsError> {
    let safe_mode = mode.unwrap_or(0o600) & 0o666;
    let mut src = open_regular_nofollow(staged_path, None)?;
    let size = src.metadata()?.len();

    // Refuse to overwrite an existing symlink, FIFO, or device at `dest_path`.
    if let Ok(dest_meta) = fs::symlink_metadata(dest_path) {
        if !dest_meta.file_type().is_file() {
            return Err(SafeFsError::NotRegularFile);
        }
    }

    // Try fast atomic rename on same filesystem first.
    if fs::rename(staged_path, dest_path).is_ok() {
        let _ = fs::set_permissions(dest_path, fs::Permissions::from_mode(safe_mode));
        return Ok(size);
    }

    // Cross-filesystem fallback: open dest strictly with O_NOFOLLOW and copy.
    let mut dst = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(safe_mode)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dest_path)?;
    let dst_meta = dst.metadata()?;
    if !dst_meta.file_type().is_file() {
        return Err(SafeFsError::NotRegularFile);
    }
    io::copy(&mut src, &mut dst)?;
    dst.sync_data()?;
    let _ = fs::set_permissions(dest_path, fs::Permissions::from_mode(safe_mode));
    let _ = fs::remove_file(staged_path);
    Ok(size)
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
}
