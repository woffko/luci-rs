//! The gateway and the broker in one executable, which costs a router the
//! libraries that both use only once. The two run as separate processes, under
//! separate accounts, as before.
//!
//! The name under which it is started decides, as with BusyBox: the package
//! installs `/usr/bin/luci-rs` and `/usr/sbin/luci-rs-broker` as links. The file
//! itself has a third name, so that `pidof luci-rs`, which looks at the name of
//! the executable too, does not find the broker.

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::path::Path;
use std::process::ExitCode;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Program {
    Gateway,
    Broker,
}

/// The program that is meant and its arguments, the first of which is its name.
/// Under any other name than those of the links, the first argument names it.
fn select(mut args: Vec<OsString>) -> Option<(Program, Vec<OsString>)> {
    let name = Path::new(args.first()?).file_name()?;
    if name == "luci-rs" {
        return Some((Program::Gateway, args));
    }
    if name == "luci-rs-broker" {
        return Some((Program::Broker, args));
    }
    args.remove(0);
    let program = match args.first()?.to_str()? {
        "gateway" => Program::Gateway,
        "broker" => Program::Broker,
        _ => return None,
    };
    Some((program, args))
}

fn main() -> ExitCode {
    let Some((program, args)) = select(std::env::args_os().collect()) else {
        eprintln!("usage: luci-rs-bin gateway|broker [OPTIONS]");
        return ExitCode::from(2);
    };
    let args: Vec<String> = match args.into_iter().map(OsString::into_string).collect() {
        Ok(args) => args,
        Err(arg) => {
            eprintln!("not UTF-8: {}", arg.to_string_lossy());
            return ExitCode::from(2);
        }
    };
    match program {
        Program::Gateway => luci_rs_gateway::cli::run(args),
        Program::Broker => luci_rs_broker::cli::run(args),
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    fn selected(args: &[&str]) -> Option<(Program, String)> {
        let (program, args) = select(args.iter().map(OsString::from).collect())?;
        let args: Vec<_> = args.iter().map(|a| a.to_string_lossy()).collect();
        Some((program, args.join(" ")))
    }

    #[test]
    fn the_name_of_the_link_selects_the_program() {
        for name in ["luci-rs", "/usr/bin/luci-rs", "./luci-rs"] {
            let expected = Some((Program::Gateway, format!("{name} broker")));
            assert_eq!(selected(&[name, "broker"]), expected);
        }
        for name in ["luci-rs-broker", "/usr/sbin/luci-rs-broker"] {
            let expected = Some((Program::Broker, format!("{name} --help")));
            assert_eq!(selected(&[name, "--help"]), expected);
        }
    }

    #[test]
    fn under_its_own_name_the_first_argument_does() {
        for name in ["/usr/libexec/luci-rs-bin", "luci-rs-bin", "renamed"] {
            assert_eq!(
                selected(&[name, "gateway", "--no-http"]),
                Some((Program::Gateway, "gateway --no-http".into()))
            );
            assert_eq!(
                selected(&[name, "broker"]),
                Some((Program::Broker, "broker".into()))
            );
            assert_eq!(selected(&[name]), None);
            assert_eq!(selected(&[name, "--help"]), None);
            assert_eq!(selected(&[name, "luci-rs"]), None);
        }
        assert_eq!(selected(&[]), None);
        assert_eq!(selected(&[""]), None);
    }
}
