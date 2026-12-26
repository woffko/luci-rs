//! Portable Linux peer-credential (`SO_PEERCRED`) and `/etc/passwd` lookup
//! helpers using `libc` constants (safe across x86_64, aarch64, arm, mips, riscv64).

use std::ffi::CString;
use std::fs;
use std::io;
use std::mem;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// Reads the kernel-authenticated `(uid, gid, pid)` of the connected Unix peer.
#[allow(unsafe_code)]
pub fn peer_credentials(fd: &impl AsRawFd) -> io::Result<(u32, u32, i32)> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `cred` and `len` are valid, aligned, writable stack values matching
    // Linux's `SO_PEERCRED` ABI (`libc::ucred`) for the target architecture.
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if (len as usize) < mem::size_of::<libc::ucred>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short SO_PEERCRED reply",
        ));
    }
    Ok((cred.uid, cred.gid, cred.pid))
}

/// Resolves `(uid, gid)` for `username` from an `/etc/passwd`-formatted file
/// (no hardcoded numeric UIDs like 6000).
pub fn lookup_account(passwd_path: &Path, username: &str) -> io::Result<Option<(u32, u32)>> {
    let text = fs::read_to_string(passwd_path)?;
    Ok(parse_passwd_account(&text, username))
}

pub fn parse_passwd_account(passwd_content: &str, username: &str) -> Option<(u32, u32)> {
    for line in passwd_content.lines() {
        let mut fields = line.split(':');
        let name = fields.next()?;
        if name != username {
            continue;
        }
        let _pw = fields.next()?;
        let uid = fields.next()?.parse::<u32>().ok()?;
        let gid = fields.next()?.parse::<u32>().ok()?;
        return Some((uid, gid));
    }
    None
}

/// Changes ownership of `path` (`lchown`, never following symlinks).
#[allow(unsafe_code)]
pub fn lchown_path(path: &Path, uid: Option<u32>, gid: Option<u32>) -> io::Result<()> {
    let cpath = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"))?;
    let raw_uid = uid.unwrap_or(u32::MAX);
    let raw_gid = gid.unwrap_or(u32::MAX);
    // SAFETY: `cpath` is a valid NUL-terminated path string.
    let rc = unsafe { libc::lchown(cpath.as_ptr(), raw_uid, raw_gid) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Sends `SIGKILL` to an entire process group (`-pgid`).
#[allow(unsafe_code)]
pub fn kill_process_group(pgid: i32) {
    if pgid > 1 {
        // SAFETY: `kill` with negative pgid signals only the child's own process group.
        unsafe {
            libc::kill(-pgid, libc::SIGKILL);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;

    #[test]
    fn reads_current_process_peer_credentials() {
        let (a, _b) = UnixStream::pair().expect("pair");
        let (uid, gid, pid) = peer_credentials(&a).expect("peercred");
        assert!(pid > 0);
        // Verify matches process real uid/gid via libc.
        #[allow(unsafe_code)]
        let (my_uid, my_gid) = unsafe { (libc::getuid(), libc::getgid()) };
        assert_eq!(uid, my_uid);
        assert_eq!(gid, my_gid);
    }

    #[test]
    fn parses_passwd_account_dynamically() {
        let sample = "root:x:0:0:root:/root:/bin/ash\nluci-rs:x:6123:6123:luci-rs:/var/run/luci-rs:/bin/false\n";
        assert_eq!(parse_passwd_account(sample, "luci-rs"), Some((6123, 6123)));
        assert_eq!(parse_passwd_account(sample, "missing"), None);
    }
}
