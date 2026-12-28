//! What the two daemons write to the log. `RUST_LOG` has the form that
//! `EnvFilter` reads, without the filters by span and field: those need a
//! library of regular expressions, for which a router has no room. A target
//! always needs a level.

use std::str::FromStr;
use tracing::level_filters::LevelFilter;
use tracing_subscriber::filter::Targets;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

/// Starts logging to the standard output, which procd passes to the system
/// log. `with_time` puts the time in front of every line.
pub fn init(with_time: bool) {
    let filter = filter_from(std::env::var("RUST_LOG").ok().as_deref());
    let registry = tracing_subscriber::registry().with(filter);
    let lines = tracing_subscriber::fmt::layer();
    if with_time {
        registry.with(lines).init();
    } else {
        registry.with(lines.without_time()).init();
    }
}

/// Reads `error`, `warn`, `info`, `debug`, `trace` or `off`, or a list like
/// `warn,luci_rs_gateway::tls=debug`. A target that the list does not name
/// gets the level that stands alone, and none if there is no such level.
/// Without a value, and with one that is not understood, the level is `info`.
fn filter_from(raw: Option<&str>) -> Targets {
    raw.and_then(parse)
        .unwrap_or_else(|| Targets::new().with_default(LevelFilter::INFO))
}

fn parse(raw: &str) -> Option<Targets> {
    let mut found = None;
    for part in raw.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let filter: Targets = found.take().unwrap_or_default();
        found = Some(match part.split_once('=') {
            None => filter.with_default(level(part)?),
            Some((target, name)) if !target.trim().is_empty() => {
                filter.with_target(target.trim(), level(name.trim())?)
            }
            Some(_) => return None,
        });
    }
    found
}

/// The upper or lower case does not matter. An empty name is `error` for
/// [`LevelFilter`].
fn level(name: &str) -> Option<LevelFilter> {
    if name.is_empty() {
        return None;
    }
    LevelFilter::from_str(name).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing::Level;

    /// The most detailed level that a target may log.
    fn seen(raw: Option<&str>, target: &str) -> Option<Level> {
        let filter = filter_from(raw);
        [
            Level::TRACE,
            Level::DEBUG,
            Level::INFO,
            Level::WARN,
            Level::ERROR,
        ]
        .into_iter()
        .find(|level| filter.would_enable(target, level))
    }

    #[test]
    fn without_a_value_the_level_is_info() {
        for raw in [None, Some(""), Some("  "), Some(",")] {
            assert_eq!(seen(raw, "luci_rs"), Some(Level::INFO), "{raw:?}");
        }
    }

    #[test]
    fn every_level_is_read_in_upper_and_lower_case() {
        for (raw, level) in [
            ("error", Some(Level::ERROR)),
            ("warn", Some(Level::WARN)),
            ("info", Some(Level::INFO)),
            ("debug", Some(Level::DEBUG)),
            ("trace", Some(Level::TRACE)),
            ("off", None),
            ("DEBUG", Some(Level::DEBUG)),
            ("Warn", Some(Level::WARN)),
            (" error ", Some(Level::ERROR)),
        ] {
            assert_eq!(seen(Some(raw), "luci_rs_broker::server"), level, "{raw}");
        }
    }

    #[test]
    fn a_target_can_have_a_level_of_its_own() {
        let raw = Some("warn, luci_rs_gateway::tls=debug,hyper=off");
        assert_eq!(seen(raw, "luci_rs_gateway::tls"), Some(Level::DEBUG));
        assert_eq!(seen(raw, "luci_rs_gateway::routes"), Some(Level::WARN));
        assert_eq!(seen(raw, "hyper::proto"), None);
        assert_eq!(seen(Some("luci_rs=debug"), "hyper"), None);
    }

    #[test]
    fn a_value_that_is_not_understood_is_info() {
        for raw in [
            "verbose",
            "warn,verbose",
            "luci_rs=loud",
            "luci_rs=",
            "=debug",
            "luci_rs[span]=debug,x",
        ] {
            assert_eq!(seen(Some(raw), "luci_rs"), Some(Level::INFO), "{raw}");
        }
    }
}
