//! The installed layout: one executable, two links.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_luci-rs-bin");

/// A directory with the links, removed at the end.
struct Links(PathBuf);

impl Links {
    fn new(test: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("luci-rs-{test}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        for name in ["luci-rs", "luci-rs-broker"] {
            symlink(BIN, dir.join(name)).unwrap();
        }
        Self(dir)
    }

    fn gateway(&self) -> Command {
        gateway_options(Command::new(self.0.join("luci-rs")))
    }

    fn broker(&self) -> Command {
        broker_options(Command::new(self.0.join("luci-rs-broker")), &self.0)
    }
}

impl Drop for Links {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn gateway_options(mut command: Command) -> Command {
    // Plain HTTP: not every build can make a certificate.
    command
        .args(["--no-https", "--no-redirect", "--listen-http"])
        .args(["127.0.0.1:0", "--broker-sock", "/nonexistent"]);
    command
}

fn broker_options(mut command: Command, dir: &Path) -> Command {
    command
        .arg("--socket")
        .arg(dir.join("broker.sock"))
        .args(["--ubus", "/nonexistent", "--menu-dir", "/nonexistent"])
        .args(["--acl-dir", "/nonexistent", "--plugins-dir", "/nonexistent"])
        .arg("--staging-dir")
        .arg(dir.join("staging"));
    command
}

/// A started program, ended with the test.
struct Running(Child);

impl Running {
    fn start(mut command: Command) -> Self {
        let child = command.stdout(Stdio::null()).stderr(Stdio::null()).spawn();
        Self(child.unwrap())
    }

    fn proc(&self, file: &str) -> PathBuf {
        format!("/proc/{}/{file}", self.0.id()).into()
    }

    /// The signals that it catches, once it catches any that the runtime of
    /// Rust itself does not (SIGBUS and SIGSEGV).
    fn caught(&self) -> u64 {
        let started = Instant::now();
        loop {
            let status = fs::read_to_string(self.proc("status")).unwrap();
            let mask = status.lines().find_map(|l| l.strip_prefix("SigCgt:"));
            let mask = mask.and_then(|m| u64::from_str_radix(m.trim(), 16).ok());
            let mask = mask.unwrap_or(0) & !(signal(7) | signal(11));
            if mask != 0 || started.elapsed() > Duration::from_secs(10) {
                return mask;
            }
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

const fn signal(number: u32) -> u64 {
    1 << (number - 1)
}

/// `pidof luci-rs` compares the name of the process, that of its executable and
/// the one it was started with. The scripts of the package count on it to find
/// the gateway and never the broker.
#[test]
fn the_processes_have_the_names_of_the_links() {
    let links = Links::new("names");
    for (command, name) in [
        (links.gateway(), "luci-rs"),
        (links.broker(), "luci-rs-broker"),
    ] {
        let running = Running::start(command);
        assert_ne!(running.caught(), 0, "{name} does not run");
        let comm = fs::read_to_string(running.proc("comm")).unwrap();
        assert_eq!(comm.trim_end(), name);
        let exe = fs::read_link(running.proc("exe")).unwrap();
        assert_eq!(exe.file_name().unwrap(), "luci-rs-bin");
        let command_line = fs::read(running.proc("cmdline")).unwrap();
        let first = command_line.split(|b| *b == 0).next().unwrap();
        assert!(first.ends_with(format!("/{name}").as_bytes()), "{name}");
    }
}

/// Round 4: a reload that was asked for while a program started, as by the
/// script of a package that was just installed, ended it or was lost. Whatever
/// it catches first has to include SIGHUP.
#[test]
fn round4_a_reload_during_the_start_is_not_lost() {
    let links = Links::new("hup");
    for command in [links.gateway(), links.broker()] {
        let caught = Running::start(command).caught();
        assert_eq!(caught & signal(1), signal(1), "{caught:x}");
    }
}

#[test]
fn the_first_argument_selects_the_program_without_a_link() {
    let links = Links::new("argument");
    let mut gateway = Command::new(BIN);
    gateway.arg("gateway");
    let mut broker = Command::new(BIN);
    broker.arg("broker");
    for command in [gateway_options(gateway), broker_options(broker, &links.0)] {
        assert_ne!(Running::start(command).caught(), 0);
    }
    for (args, answer) in [
        (&[][..], "usage: luci-rs-bin gateway|broker"),
        (&["--help"][..], "usage: luci-rs-bin gateway|broker"),
        (&["gateway", "--help"][..], "Usage: luci-rs [OPTIONS]"),
        (&["broker", "--help"][..], "usage: luci-rs-broker "),
    ] {
        let out = Command::new(BIN).args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        let text = String::from_utf8(out.stderr).unwrap();
        assert!(text.contains(answer), "{args:?}: {text}");
    }
}
