//! Lightweight in-memory full-text settings search index across all installed
//! OpenWrt LuCI views (`view/**/*.js`), `menu.d` routes, and native `luci-rs`
//! settings (Web Server port 443 takeover, Theme & Accent, Pending UCI Changes).
//!
//! Zero external index dependencies, about 400 KiB of memory with the pages of a
//! typical router (1.6 MiB with all of LuCI), rebuilt cleanly on startup and
//! `SIGHUP`.

use crate::shared_buf::read_bounded;
use luci_rs_lmo::{canon_hash, Catalog};
use luci_rs_policy::{MenuAction, MenuIndex, NavNode};
use serde::Serialize;
use std::borrow::Cow;
use std::collections::{BTreeSet, HashSet, VecDeque};
use std::fs;
use std::path::Path;

const MAX_VIEW_BYTES: u64 = 1024 * 1024; // 1 MiB cap per JS file
/// The pages for interfaces and wireless networks have 340.
const MAX_LABELS_PER_DOC: usize = 400;
/// The page for wireless networks has 120.
const MAX_IDENT_TOKENS_PER_DOC: usize = 160;
const MAX_QUERY_LEN: usize = 128;

#[derive(Debug, Clone, Serialize)]
pub struct SearchHit {
    /// `"route"` for a LuCI/native page, `"action"` for a Shell modal/popover (`open:server`, `open:theme`, `open:pending`).
    pub kind: &'static str,
    pub target: String,
    pub app_id: String,
    pub title: String,
    pub trail: String,
    /// Up to 3 matched setting labels/descriptions inside the page.
    pub snippets: Vec<String>,
    /// Best matched setting label to scroll to & highlight inside the sandbox view.
    pub highlight: Option<String>,
    pub score: u32,
}

/// A text of a page, with what every search needs of it.
#[derive(Debug, Clone)]
struct Label {
    original: String,
    /// Folded, as the page shows it.
    lower: String,
    /// The page does not show it as it is written; see [`without_markup`].
    marked: bool,
    /// Its key in the catalogs.
    key: u32,
}

impl Label {
    fn new((original, lower): (String, String)) -> Self {
        Self {
            marked: without_markup(&original) != original.as_str(),
            key: canon_hash(&original, None, None),
            original,
            lower,
        }
    }

    fn translation<'a>(&self, catalog: Option<&'a Catalog>) -> Option<&'a str> {
        catalog?.text(self.key)
    }

    /// As the page shows it, in one spelling even when the operator searched
    /// in English.
    fn shown<'a>(&'a self, catalog: Option<&'a Catalog>) -> Cow<'a, str> {
        without_markup(self.translation(catalog).unwrap_or(&self.original))
    }

    /// What is shown, folded, unless the original says the same.
    fn localized(&self, catalog: Option<&Catalog>) -> Option<Cow<'_, str>> {
        match self.translation(catalog).map(without_markup) {
            Some(shown) => (shown != self.original).then(|| folded(&shown).into()),
            None => self.marked.then(|| self.lower.as_str().into()),
        }
    }
}

#[derive(Debug, Clone)]
struct SearchDoc {
    kind: &'static str,
    target: String,
    /// The route whose visibility decides about this document. `None`: every
    /// session may find it.
    gate: Option<String>,
    app_id: String,
    title: String,
    title_lc: String,
    trail: Vec<String>, // A title can itself contain " / ", e.g. Backup / Flash Firmware.
    trail_lc: String,
    route_lc: String,
    app_id_lc: String,
    /// Human-readable UI setting labels, headings, tabs, and descriptions (`_('...')`).
    labels: Vec<Label>,
    /// Technical UCI config/option identifiers (`syn_flood`, `zonename`, `masquerade`, ...).
    identifiers_lc: Vec<String>,
}

/// Full-text search index over all installed routes, LuCI setting labels, and native controls.
#[derive(Debug, Default)]
pub struct SearchIndex {
    docs: Vec<SearchDoc>,
}

impl SearchIndex {
    /// Builds the search index from `menu` and `<www_root>/luci-static/resources/view/**/*.js`.
    pub fn build(menu: &MenuIndex, www_root: &Path) -> Self {
        let mut docs = builtin_shell_docs();
        let resources_view_root = www_root.join("luci-static").join("resources").join("view");
        let root_canon = fs::canonicalize(&resources_view_root).ok();

        let tree = menu.build_tree("admin");
        let mut queue: VecDeque<(&NavNode, Vec<String>)> = VecDeque::new();
        for n in &tree {
            if !n.title.is_empty() {
                queue.push_back((n, vec![n.title.clone()]));
            }
        }

        let mut seen_routes = HashSet::new();
        while let Some((node, trail_parts)) = queue.pop_front() {
            if !node.title.is_empty() {
                if let Some(action) = &node.action {
                    let is_navigable =
                        matches!(action, MenuAction::View { .. } | MenuAction::Native { .. });
                    if is_navigable && seen_routes.insert(node.route.clone()) {
                        let (labels, mut identifiers_lc) = match action {
                            MenuAction::View { path } => {
                                index_view_file(root_canon.as_deref(), path)
                            }
                            MenuAction::Native { path, .. } => native_extra_terms(path),
                            _ => (Vec::new(), Vec::new()),
                        };
                        // Whoever looks for an app that left the menu finds
                        // the page that took its place.
                        let gone: BTreeSet<&str> = menu
                            .superseded_routes
                            .iter()
                            .filter(|(_, target)| **target == node.route)
                            .filter_map(|(old, _)| menu.entries.get(old))
                            .map(|old| old.app_id.as_str())
                            .collect();
                        identifiers_lc.extend(gone.into_iter().map(folded));
                        let trail = trail_parts.join(" / ");
                        docs.push(SearchDoc {
                            kind: "route",
                            target: node.route.clone(),
                            gate: Some(node.route.clone()),
                            app_id: node.app_id.clone(),
                            title: node.title.clone(),
                            title_lc: folded(&node.title),
                            trail: trail_parts.clone(),
                            trail_lc: folded(&trail),
                            route_lc: folded(&node.route),
                            app_id_lc: folded(&node.app_id),
                            labels: labels.into_iter().map(Label::new).collect(),
                            identifiers_lc,
                        });
                    }
                }
            }
            for child in &node.children {
                if !child.title.is_empty() {
                    let mut next = trail_parts.clone();
                    next.push(child.title.clone());
                    queue.push_back((child, next));
                }
            }
        }

        Self { docs }
    }

    pub fn doc_count(&self) -> usize {
        self.docs.len()
    }

    /// Executes a ranked multi-token full-text search across titles, breadcrumbs,
    /// route/app IDs, technical option names, and UI setting labels (including
    /// `.lmo`-translated labels when `catalog` is provided).
    pub fn query(
        &self,
        raw_query: &str,
        catalog: Option<&Catalog>,
        excluded_routes: &HashSet<String>,
        limit: usize,
    ) -> Vec<SearchHit> {
        let trimmed = raw_query.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_QUERY_LEN {
            return Vec::new();
        }
        let tokens: Vec<String> = trimmed
            .split_whitespace()
            .take(8)
            .map(folded)
            .filter(|t| !t.is_empty())
            .collect();
        if tokens.is_empty() {
            return Vec::new();
        }
        let full_q = tokens.join(" ");
        let max_hits = limit.clamp(1, 30);
        let mut results = Vec::new();

        for doc in &self.docs {
            let gate = doc.gate.as_deref();
            if gate.is_some_and(|route| route_is_hidden(route, excluded_routes)) {
                continue;
            }

            let title = catalog.map_or(doc.title.as_str(), |c| c.translate(&doc.title, None));
            let trail = match catalog {
                Some(c) => doc
                    .trail
                    .iter()
                    .map(|part| c.translate(part, None))
                    .collect::<Vec<_>>()
                    .join(" / "),
                None => doc.trail.join(" / "),
            };
            // What is not translated is folded in the index already.
            let (title_lc, trail_lc) = if catalog.is_some() {
                (Cow::from(folded(title)), Cow::from(folded(&trail)))
            } else {
                (Cow::from(&doc.title_lc), Cow::from(&doc.trail_lc))
            };
            let labels: Vec<_> = doc
                .labels
                .iter()
                .map(|label| (label, label.localized(catalog)))
                .collect();
            let mut score: u32 = 0;
            let mut matched_snippets: Vec<(u32, Cow<'_, str>)> = Vec::new();
            let mut all_tokens_matched = true;

            for tok in &tokens {
                let mut tok_best: u32 = 0;

                if doc.title_lc == *tok || title_lc == *tok {
                    tok_best = tok_best.max(120);
                } else if doc.title_lc.starts_with(tok) || title_lc.starts_with(tok) {
                    tok_best = tok_best.max(95);
                } else if doc.title_lc.contains(tok) || title_lc.contains(tok) {
                    tok_best = tok_best.max(75);
                }

                if doc.trail_lc.contains(tok) || trail_lc.contains(tok) {
                    tok_best = tok_best.max(60);
                }
                if doc.app_id_lc.contains(tok) || doc.route_lc.contains(tok) {
                    tok_best = tok_best.max(50);
                }

                for ident in &doc.identifiers_lc {
                    if ident == tok {
                        tok_best = tok_best.max(58);
                        break;
                    } else if ident.contains(tok) {
                        tok_best = tok_best.max(42);
                    }
                }

                for (label, localized) in &labels {
                    let english = &label.lower;
                    let points = if let Some(local) = localized.as_ref().filter(|s| s.contains(tok))
                    {
                        if local.starts_with(tok) {
                            54
                        } else {
                            42
                        }
                    } else if english.contains(tok) {
                        if english.starts_with(tok) {
                            52
                        } else {
                            40
                        }
                    } else {
                        continue;
                    };
                    tok_best = tok_best.max(points);
                    matched_snippets.push((points, label.shown(catalog)));
                }

                if tok_best == 0 {
                    all_tokens_matched = false;
                    break;
                }
                score = score.saturating_add(tok_best);
            }

            if !all_tokens_matched {
                continue;
            }

            // Phrase bonus when the full multi-word query appears contiguously.
            if tokens.len() > 1 {
                if doc.title_lc.contains(&full_q)
                    || doc.trail_lc.contains(&full_q)
                    || title_lc.contains(&full_q)
                    || trail_lc.contains(&full_q)
                {
                    score = score.saturating_add(45);
                } else if let Some((label, _)) = labels.iter().find(|(label, localized)| {
                    label.lower.contains(&full_q)
                        || localized.as_ref().is_some_and(|s| s.contains(&full_q))
                }) {
                    score = score.saturating_add(35);
                    matched_snippets.push((90, label.shown(catalog)));
                }
            }

            // Deduplicate and pick top 3 concise setting snippets.
            matched_snippets.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.len().cmp(&b.1.len())));
            let mut snippets = Vec::new();
            let mut seen_snip = HashSet::new();
            for (_, s) in matched_snippets {
                if seen_snip.insert(folded(&s)) {
                    snippets.push(s.into_owned());
                    if snippets.len() >= 3 {
                        break;
                    }
                }
            }
            let highlight = snippets.first().cloned();

            results.push(SearchHit {
                kind: doc.kind,
                target: doc.target.clone(),
                app_id: doc.app_id.clone(),
                title: title.to_owned(),
                trail,
                snippets,
                highlight,
                score,
            });
        }

        results.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.trail.cmp(&b.trail)));
        results.truncate(max_hits);
        results
    }
}

/// Lower case, for comparing. Turkish has two letters i: the capital `İ`
/// becomes an `i` with a combining dot, and `ı` has the capital `I`. All of
/// them count as one letter here.
///
/// A search in another language does this for each text of each page. Most
/// letters are small already, and to know that takes less than to look for
/// their small form.
fn folded(text: &str) -> String {
    // Only the small form of `Σ` depends on what is around it.
    let text = if text.contains('Σ') {
        Cow::from(text.to_lowercase())
    } else {
        Cow::from(text)
    };
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            'ı' => out.push('i'),
            '\u{307}' => {}
            _ if c.is_ascii() => out.push(c.to_ascii_lowercase()),
            // Chinese, Japanese and Yi have no capitals.
            '\u{2e80}'..='\u{a63f}' => out.push(c),
            _ if c.is_lowercase() => out.push(c),
            _ => out.extend(c.to_lowercase().filter(|c| *c != '\u{307}')),
        }
    }
    out
}

/// A label as the page shows it. LuCI writes `<abbr title="...">UTC</abbr>`
/// and the like into its texts, and a hit is found on the page by its text.
fn without_markup(text: &str) -> Cow<'_, str> {
    if !text.contains('<') {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find('<') {
        let tag = &rest[start + 1..];
        let end = tag
            .starts_with(|c: char| c == '/' || c.is_ascii_alphabetic())
            .then(|| tag.find('>'))
            .flatten();
        match end {
            Some(end) => {
                out.push_str(&rest[..start]);
                rest = &tag[end + 1..];
            }
            None => {
                out.push_str(&rest[..=start]);
                rest = tag;
            }
        }
    }
    out.push_str(rest);
    Cow::Owned(out)
}

/// `true` when `route` or one of its ancestors is in `hidden`. The menu drops
/// the whole subtree of a hidden route, so its pages must not be found by
/// search either.
fn route_is_hidden(route: &str, hidden: &HashSet<String>) -> bool {
    if hidden.is_empty() {
        return false;
    }
    if hidden.contains(route) {
        return true;
    }
    route
        .match_indices('/')
        .any(|(i, _)| hidden.contains(&route[..i]))
}

fn builtin_shell_docs() -> Vec<SearchDoc> {
    let make = |kind: &'static str,
                target: &str,
                gate: Option<&str>,
                app_id: &str,
                title: &str,
                trail: &[&str],
                labels: &[&str],
                idents: &[&str]| {
        SearchDoc {
            kind,
            target: target.to_owned(),
            gate: gate.map(str::to_owned),
            app_id: app_id.to_owned(),
            title: title.to_owned(),
            title_lc: folded(title),
            trail: trail.iter().map(|s| s.to_string()).collect(),
            trail_lc: folded(&trail.join(" / ")),
            route_lc: folded(target),
            app_id_lc: folded(app_id),
            labels: labels
                .iter()
                .map(|s| Label::new(((*s).to_owned(), folded(s))))
                .collect(),
            identifiers_lc: idents.iter().map(|s| folded(s)).collect(),
        }
    };

    vec![
        make(
            "route",
            "overview",
            Some("admin/status/overview"),
            "luci-mod-status-index",
            "Dashboard Overview", // i18n
            &["Dashboard", "Overview"],
            &[
                "System Overview", // i18n
                "Hostname", // i18n
                "Firmware Version", // i18n
                "Kernel Version", // i18n
                "Uptime", // i18n
                "Load Average", // i18n
                "Memory Usage", // i18n
                "Storage", // i18n
                "Network Interfaces", // i18n
                "Active DHCP Leases", // i18n
            ],
            &["overview", "dashboard", "status", "memory", "uptime", "dhcp"],
        ),
        make(
            "action",
            "open:server",
            Some("admin/services/luci-rs"),
            "luci-rs",
            "Web Server (luci-rs) — Port 443 & ACME TLS", // i18n
            &["Services", "Web Server (luci-rs)"],
            &[
                "Replace LuCI on port 443", // i18n
                "Restore LuCI coexistence (port 8443)", // i18n
                "Install ACME TLS certificate", // i18n
                "Stop and disable uhttpd", // i18n
                "HTTPS port 443 & HTTP port 80 redirect", // i18n
                "Listen address & allowed hosts", // i18n
                "Capability Firewall policy mode", // i18n
                "Active WebUI sessions", // i18n
            ],
            &[
                "443", "8443", "80", "uhttpd", "coexist", "https", "port", "redirect", "tls",
                "acme", "cert", "certificate", "listen_addr", "policy_mode", "sessions", "ttyd",
            ],
        ),
        make(
            "action",
            "open:theme",
            None,
            "luci-rs",
            "Appearance & Color Accent", // i18n
            &["luci-rs", "Appearance & Theme"],
            &[
                "Dark / Light / Auto mode", // i18n
                "Tokyo Night, Catppuccin Mocha, Warm Sand, Neutral Slate", // i18n
                "Color accent presets (blue, sky, green, red, yellow, orange, purple, teal, rose, slate)", // i18n
                "Custom hex accent (luci.main.accent)", // i18n
                "Tint header by HA cluster role", // i18n
            ],
            &[
                "theme", "dark", "light", "accent", "color", "contrast", "tokyo", "catppuccin",
                "sand", "graphite", "nord", "gruvbox", "solarized", "everforest", "rose pine",
                "atom one", "dracula", "midnight", "black", "orange", "green",
            ],
        ),
        make(
            "action",
            "open:pending",
            None,
            "luci-rs",
            "Pending UCI Changes", // i18n
            &["luci-rs", "Pending UCI Changes"],
            &[
                "Review uncommitted UCI changes", // i18n
                "Apply changes with 90s rollback", // i18n
                "Revert all pending changes", // i18n
            ],
            &["uci", "pending", "apply", "revert", "rollback", "changes"],
        ),
    ]
}

fn native_extra_terms(native_path: &str) -> (Vec<(String, String)>, Vec<String>) {
    match native_path {
        "commands" => (
            vec![
                ("Custom Commands".into(), "custom commands".into()), // i18n
                (
                    "Run router shell command".into(), // i18n
                    "run router shell command".into(),
                ),
            ],
            vec!["commands".into(), "exec".into(), "shell".into()],
        ),
        "luci-rs" => (
            vec![
                (
                    "Web Server & Port 443 Takeover".into(), // i18n
                    "web server & port 443 takeover".into(),
                ),
                ("ACME TLS Certificate".into(), "acme tls certificate".into()), // i18n
                (
                    "Capability Firewall Policy Mode".into(), // i18n
                    "capability firewall policy mode".into(),
                ),
                (
                    "Listen Address & Allowed Hosts".into(), // i18n
                    "listen address & allowed hosts".into(),
                ),
                ("Active Sessions".into(), "active sessions".into()), // i18n
            ],
            vec![
                "luci-rs".into(),
                "acme".into(),
                "tls".into(),
                "443".into(),
                "8443".into(),
                "uhttpd".into(),
                "listen_addr".into(),
                "policy_mode".into(),
                "sessions".into(),
            ],
        ),
        "openvpn" => (
            vec![
                ("OpenVPN Instances".into(), "openvpn instances".into()), // i18n
                (
                    "Start / Stop OpenVPN tunnel".into(), // i18n
                    "start / stop openvpn tunnel".into(),
                ),
            ],
            vec!["openvpn".into(), "vpn".into(), "tunnel".into()],
        ),
        _ => (Vec::new(), Vec::new()),
    }
}

fn index_view_file(
    view_root_canon: Option<&Path>,
    rel_view: &str,
) -> (Vec<(String, String)>, Vec<String>) {
    let Some(root) = view_root_canon else {
        return (Vec::new(), Vec::new());
    };
    let clean = rel_view.trim_start_matches('/').trim_end_matches(".js");
    if clean.is_empty() || clean.contains("..") || clean.contains('\\') || clean.contains('\0') {
        return (Vec::new(), Vec::new());
    }
    let candidate = root.join(format!("{clean}.js"));
    let Ok(canon) = fs::canonicalize(&candidate) else {
        return (Vec::new(), Vec::new());
    };
    if !canon.starts_with(root) {
        return (Vec::new(), Vec::new());
    }
    let Ok(Some((_, data))) = read_bounded(&canon, MAX_VIEW_BYTES) else {
        return (Vec::new(), Vec::new());
    };
    let Ok(src) = String::from_utf8(data) else {
        return (Vec::new(), Vec::new());
    };
    extract_terms_from_luci_js(&src)
}

/// Fast single-pass extractor of `_('...')` human UI labels and UCI option/config
/// identifiers from real (minified or pretty) OpenWrt LuCI `.js` view sources.
pub fn extract_terms_from_luci_js(source: &str) -> (Vec<(String, String)>, Vec<String>) {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut labels = Vec::new();
    let mut seen_labels = HashSet::new();
    let mut idents = Vec::new();
    let mut seen_idents = HashSet::new();

    let mut i = 0;
    while i < len {
        // 1. Detect `_('...')` or `_("...")` (preceded by non-identifier char).
        if bytes[i] == b'_'
            && i + 2 < len
            && bytes[i + 1] == b'('
            && (i == 0 || !is_ident_char(bytes[i - 1]))
        {
            let mut j = i + 2;
            while j < len && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < len && (bytes[j] == b'\'' || bytes[j] == b'"') {
                if let Some((text, next_i)) = parse_js_string(source, j) {
                    let clean = collapse_whitespace(&text);
                    let char_len = clean.chars().count();
                    if (2..=120).contains(&char_len)
                        && !clean.starts_with("http://")
                        && !clean.starts_with("https://")
                        && labels.len() < MAX_LABELS_PER_DOC
                    {
                        let lc = folded(&without_markup(&clean));
                        if seen_labels.insert(lc.clone()) {
                            labels.push((clean, lc));
                        }
                    }
                    i = next_i;
                    continue;
                }
            }
        }

        // 2. Detect `.option(form.X, 'opt_name'`, `.taboption('tab_id', form.X, 'opt_name'`,
        //    `new form.Map('cfg_name'` or `.tab('tab_id'`.
        if bytes[i] == b'.' && idents.len() < MAX_IDENT_TOKENS_PER_DOC {
            if let Some(rest) = source.get(i + 1..) {
                if rest.starts_with("option(") {
                    if let Some(opt) = extract_nth_string_arg(source, i + 8, 2) {
                        push_ident(&opt, &mut idents, &mut seen_idents);
                    }
                } else if rest.starts_with("taboption(") {
                    if let Some(opt) = extract_nth_string_arg(source, i + 11, 3) {
                        push_ident(&opt, &mut idents, &mut seen_idents);
                    }
                } else if rest.starts_with("Map(") || rest.starts_with("tab(") {
                    let arg_start = i + 5;
                    if let Some(id) = extract_nth_string_arg(source, arg_start, 1) {
                        push_ident(&id, &mut idents, &mut seen_idents);
                    }
                }
            }
        }

        i += 1;
    }

    (labels, idents)
}

fn push_ident(raw: &str, out: &mut Vec<String>, seen: &mut HashSet<String>) {
    let trimmed = raw.trim();
    if (2..=48).contains(&trimmed.len())
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        let lc = folded(trimmed);
        if seen.insert(lc.clone()) {
            out.push(lc);
        }
    }
}

fn extract_nth_string_arg(source: &str, start: usize, target_arg: usize) -> Option<String> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut i = start;
    let mut arg = 1usize;
    let mut depth = 0usize;

    while i < len && i < start + 160 {
        let b = bytes[i];
        if b == b'\'' || b == b'"' {
            let (s, next_i) = parse_js_string(source, i)?;
            if depth == 0 && arg == target_arg {
                return Some(s);
            }
            i = next_i;
            continue;
        }
        match b {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                if depth == 0 {
                    return None;
                }
                depth -= 1;
            }
            b',' if depth == 0 => {
                arg += 1;
                if arg > target_arg {
                    return None;
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn parse_js_string(source: &str, quote_pos: usize) -> Option<(String, usize)> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let quote = *bytes.get(quote_pos)?;
    if quote != b'\'' && quote != b'"' {
        return None;
    }
    let mut i = quote_pos + 1;
    let mut out = String::new();
    let mut chunk_start = i;

    while i < len {
        let b = bytes[i];
        if b == b'\\' {
            if let Some(slice) = source.get(chunk_start..i) {
                out.push_str(slice);
            }
            i += 1;
            if i >= len {
                return None;
            }
            match bytes[i] {
                b'n' | b'r' | b't' => out.push(' '),
                b'\'' => out.push('\''),
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                other if other.is_ascii() => out.push(other as char),
                _ => {}
            }
            i += 1;
            chunk_start = i;
            continue;
        }
        if b == quote {
            if let Some(slice) = source.get(chunk_start..i) {
                out.push_str(slice);
            }
            return Some((out, i + 1));
        }
        if b == b'\n' || b == b'\r' {
            return None;
        }
        i += 1;
    }
    None
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

fn collapse_whitespace(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_ws = true;
    for ch in s.chars() {
        if ch.is_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch);
            prev_ws = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use luci_rs_lmo::LmoArchive;

    /// A query, whether it is made in Russian, and the hits.
    const EXPECTED_HITS: &[(&str, bool, &[&str])] = &[
        (
            "lease",
            false,
            &[
                "leases 95 Active DHCP leases",
                "dhcp 54 Lease time in minutes | Lease time",
                "time 52 Lease",
            ],
        ),
        (
            "lease",
            true,
            &[
                "leases 95 Active DHCP leases",
                "dhcp 52 Время аренды | Время аренды, мин",
                "time 52 Lease",
            ],
        ),
        ("dhcp", true, &["dhcp 95 ", "leases 75 Active DHCP leases"]),
        (
            "time",
            false,
            &[
                "time 95 Time server, a < b",
                "leases 52 time left",
                "dhcp 42 Lease time in minutes | Lease time",
            ],
        ),
        (
            "lease time",
            true,
            &[
                "time 147 Lease | Сервер времени",
                "leases 147 time left | Active DHCP leases",
                "dhcp 127 Время аренды | Время аренды, мин",
            ],
        ),
        (
            "время аренды",
            true,
            &["dhcp 131 Время аренды | Время аренды, мин"],
        ),
        ("ВРЕМЯ", true, &["dhcp 54 Время аренды | Время аренды, мин"]),
        (
            "сеть dhcp",
            true,
            &["dhcp 155 ", "leases 135 Active DHCP leases"],
        ),
        ("in minutes", false, &["dhcp 127 Lease time in minutes"]),
        (
            "a < b",
            false,
            &["time 165 Time server, a < b | Lease | Zone name"],
        ),
        ("em", false, &[]),
        (
            "e",
            false,
            &[
                "leases 75 Active DHCP leases | Host name | time left",
                "time 75 Lease | Zone name | Time server, a < b",
                "dhcp 60 Lease time in minutes | Lease time",
            ],
        ),
    ];

    #[test]
    fn a_label_is_shown_as_the_page_shows_it() {
        for (text, shown) in [
            (
                r#"Time in <abbr title="Coordinated Universal Time">UTC</abbr>"#,
                "Time in UTC",
            ),
            ("Lease < 5 min, load > 3", "Lease < 5 min, load > 3"),
            ("<strong>Note</strong>: a<br />b", "Note: ab"),
            ("open <tag", "open <tag"),
            ("Имя <em>узла</em>", "Имя узла"),
        ] {
            assert_eq!(without_markup(text), shown);
        }
    }

    #[test]
    fn folding_is_lower_case_with_one_letter_i() {
        let expected = |text: &str| {
            let lower = text.to_lowercase();
            lower.replace('\u{307}', "").replace('ı', "i")
        };
        for c in '\0'..=char::MAX {
            let text = String::from_iter(['A', c, 'b']);
            assert_eq!(folded(&text), expected(&text), "{c:?}");
        }
        for text in ["ΟΔΟΣ ΣΑΣ", "Σ", "ΑΣ\u{307}İ", "I\u{307}ı"] {
            assert_eq!(folded(text), expected(text));
        }
    }

    #[test]
    fn extracts_labels_and_uci_options_from_minified_openwrt_js() {
        let src = r#"'use strict';'require view';'require form';return view.extend({render(){let m=new form.Map('firewall',_('Firewall - Zone Settings'));let s=m.section(form.NamedSection,'defaults','defaults',_('General Settings'));s.tab('general',_('General Settings'));s.option(form.Flag,'syn_flood',_('Enable SYN-flood protection'));s.option(form.ListValue,'flow_offloading',_('Flow offloading type'));}});"#;
        let (labels, idents) = extract_terms_from_luci_js(src);
        assert!(labels
            .iter()
            .any(|(l, _)| l == "Enable SYN-flood protection"));
        assert!(labels.iter().any(|(l, _)| l == "Flow offloading type"));
        assert!(idents.contains(&"firewall".to_owned()));
        assert!(idents.contains(&"syn_flood".to_owned()));
        assert!(idents.contains(&"flow_offloading".to_owned()));
        assert!(idents.contains(&"general".to_owned()));
    }

    /// Most options of the network pages stand in tabs, and these pages have
    /// more labels than any other.
    #[test]
    fn finds_the_options_in_tabs_and_all_labels_of_a_large_page() {
        let (_, idents) = extract_terms_from_luci_js(
            "s.taboption('advanced', form.Flag, 'mtu_fix', _('MSS clamping'));\
             s.taboption(tab, pick(form.Value, 'x'), \"masq\");s.taboption('general');",
        );
        assert_eq!(idents, ["mtu_fix", "masq"]);
        let page: String = (0..340)
            .map(|i| format!("s.taboption('t', form.Value, 'opt{i}', _('Label {i}'));"))
            .collect();
        let (labels, idents) = extract_terms_from_luci_js(&page);
        assert_eq!(
            (labels.len(), idents.len()),
            (340, MAX_IDENT_TOKENS_PER_DOC)
        );
    }

    #[test]
    fn searches_views_options_and_builtin_luci_rs_settings() {
        let tmp = std::env::temp_dir().join(format!("luci-rs-search-test-{}", std::process::id()));
        let view_dir = tmp.join("luci-static/resources/view/firewall");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&view_dir).expect("mkdir");
        fs::write(
            view_dir.join("zones.js"),
            r#"'use strict';let m=new form.Map('firewall');s.option(form.Flag,'syn_flood',_('Enable SYN-flood protection'));s.option(form.Flag,'utc_time',_('Time in <abbr title="Universal">UTC</abbr>'));"#,
        )
        .expect("write");

        let mut menu = MenuIndex::default();
        for e in MenuIndex::parse_str(
            "luci-app-firewall",
            r#"{
                "admin/network": { "title": "Network", "order": 30 },
                "admin/network/firewall": { "title": "Firewall / Rules", "order": 40 },
                "admin/network/firewall/zones": {
                    "title": "General Settings",
                    "action": { "type": "view", "path": "firewall/zones" }
                }
            }"#,
        )
        .expect("menu")
        {
            menu.insert(e);
        }

        let idx = SearchIndex::build(&menu, &tmp);
        let hits = idx.query("syn-flood", None, &HashSet::new(), 10);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].target, "admin/network/firewall/zones");
        assert!(hits[0]
            .snippets
            .iter()
            .any(|s| s.contains("SYN-flood protection")));

        let translations = [
            ("Network", "Section"),
            ("Firewall / Rules", "Parent"),
            ("General Settings", "Options"),
            ("Enable SYN-flood protection", "Local label"),
        ]
        .map(|(id, label)| (canon_hash(id, None, None), label.to_owned()));
        let mut catalog = Catalog::new("test");
        catalog.merge(LmoArchive::parse(&LmoArchive::encode(&translations.into())).unwrap());
        for query in [
            "network options",
            "section parent",
            "General Settings",
            "syn-flood",
            "local label",
        ] {
            let hits = idx.query(query, Some(&catalog), &HashSet::new(), 10);
            assert_eq!(hits[0].title, "Options");
            assert_eq!(hits[0].trail, "Section / Parent / Options");
            if matches!(query, "syn-flood" | "local label") {
                assert_eq!(hits[0].snippets, ["Local label"]);
                assert_eq!(hits[0].highlight.as_deref(), Some("Local label"));
            }
        }

        for catalog in [None, Some(&catalog)] {
            let hits = idx.query("time in utc", catalog, &HashSet::new(), 10);
            assert_eq!(hits[0].highlight.as_deref(), Some("Time in UTC"));
            assert!(idx.query("abbr", catalog, &HashSet::new(), 10).is_empty());
        }

        // Turkish: the capital of `i` is `İ`, and that of `ı` is `I`.
        let turkish = [(
            canon_hash("General Settings", None, None),
            "Yayılım İstatistikleri".to_owned(),
        )];
        let mut catalog = Catalog::new("tr");
        catalog.merge(LmoArchive::parse(&LmoArchive::encode(&turkish.into())).unwrap());
        let score = |query: &str| {
            let hits = idx.query(query, Some(&catalog), &HashSet::new(), 10);
            assert_eq!(hits[0].title, "Yayılım İstatistikleri", "{query}");
            hits[0].score
        };
        for query in [
            "yayılım istatistik",
            "YAYILIM İSTATİSTİK",
            "yayilim ISTATISTIK",
        ] {
            assert_eq!(score(query), score("Yayılım İstatistik"));
        }

        let port_hits = idx.query("port 443", None, &HashSet::new(), 10);
        assert!(port_hits.iter().any(|h| h.target == "open:server"));

        let theme_hits = idx.query("tokyo", None, &HashSet::new(), 10);
        assert!(theme_hits.iter().any(|h| h.target == "open:theme"));

        // Excluded routes are filtered out cleanly
        let excl = HashSet::from(["admin/network/firewall/zones".to_owned()]);
        assert!(idx.query("syn-flood", None, &excl, 10).is_empty());

        // A hidden route hides the pages below it, as in the menu. Stock
        // menus put `depends.acl` on the parent only.
        for parent in ["admin/network/firewall", "admin/network", "admin"] {
            let excl = HashSet::from([parent.to_owned()]);
            assert!(
                idx.query("syn-flood", None, &excl, 10).is_empty(),
                "hidden parent {parent}"
            );
        }
        // Only whole path segments count, and other subtrees stay visible.
        for other in [
            "admin/network/fire",
            "admin/network/firewall/zone",
            "admin/system",
        ] {
            let excl = HashSet::from([other.to_owned()]);
            assert_eq!(idx.query("syn-flood", None, &excl, 10).len(), 1, "{other}");
        }
        // The shell's own entries are no routes: their names mean nothing here.
        let excl = HashSet::from(["open:server".to_owned(), "open".to_owned()]);
        assert!(idx
            .query("port 443", None, &excl, 10)
            .iter()
            .any(|h| h.target == "open:server"));

        // One that opens a page is hidden with that page, or a parent of it.
        for (query, page, target) in [
            ("port 443", "admin/services/luci-rs", "open:server"),
            ("port 443", "admin/services", "open:server"),
            ("dashboard overview", "admin/status/overview", "overview"),
        ] {
            let found = |excl: &HashSet<String>| {
                idx.query(query, None, excl, 10)
                    .iter()
                    .any(|h| h.target == target)
            };
            assert!(found(&HashSet::new()), "{target}");
            assert!(!found(&HashSet::from([page.to_owned()])), "{target}");
        }
        // The others belong to every session.
        for (query, target) in [("tokyo", "open:theme"), ("rollback", "open:pending")] {
            let excl = HashSet::from(["admin".to_owned()]);
            let hits = idx.query(query, None, &excl, 10);
            assert!(hits.iter().any(|h| h.target == target), "{target}");
        }

        let _ = fs::remove_dir_all(&tmp);
    }

    /// Which pages are found, in which order, with which points and which
    /// label to show: in English, and in a language with some translations.
    #[test]
    fn a_search_keeps_its_order_points_and_labels() {
        let tmp = std::env::temp_dir().join(format!("luci-rs-search-order-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let views = tmp.join("luci-static/resources/view");
        fs::create_dir_all(&views).expect("mkdir");
        let mut menu = MenuIndex::default();
        for (name, title, source) in [
            (
                "dhcp",
                "DHCP and DNS",
                "new form.Map('dhcp');_('Lease time');_('Lease time in <em>minutes</em>');_('DNS forwards');",
            ),
            (
                "leases",
                "Leases",
                "s.option(form.Value,'lease_file',_('Active <b>DHCP</b> leases'));_('Host name');_('time left');",
            ),
            ("time", "Time Zone", "_('Zone name');_('Time server, a < b');_('Lease');"),
        ] {
            fs::write(views.join(format!("{name}.js")), source).expect("write");
            let entry = format!(
                r#"{{
                    "admin/net": {{ "title": "Network" }},
                    "admin/net/{name}": {{
                        "title": "{title}", "action": {{ "type": "view", "path": "{name}" }}
                    }}
                }}"#
            );
            for e in MenuIndex::parse_str(&format!("luci-app-{name}"), &entry).expect("menu") {
                menu.insert(e);
            }
        }
        let idx = SearchIndex::build(&menu, &tmp);
        fs::remove_dir_all(&tmp).expect("cleanup");
        let texts = [
            ("Network", "Сеть"),
            ("Leases", "Аренда DHCP"),
            ("Lease time", "Время аренды"),
            (
                "Lease time in <em>minutes</em>",
                "Время аренды, <em>мин</em>",
            ),
            ("Time server, a < b", "Сервер времени"),
            ("Lease", "Lease"),
        ]
        .map(|(id, text)| (canon_hash(id, None, None), text.to_owned()));
        let mut russian = Catalog::new("ru");
        russian.merge(LmoArchive::parse(&LmoArchive::encode(&texts.into())).unwrap());
        let found = |query: &str, catalog: Option<&Catalog>| -> Vec<String> {
            idx.query(query, catalog, &HashSet::new(), 30)
                .into_iter()
                .filter(|hit| hit.target.starts_with("admin/net/"))
                .map(|hit| {
                    let page = hit.target.trim_start_matches("admin/net/");
                    format!("{page} {} {}", hit.score, hit.snippets.join(" | "))
                })
                .collect()
        };
        for (query, catalog, expected) in EXPECTED_HITS {
            let catalog = catalog.then_some(&russian);
            assert_eq!(found(query, catalog), *expected, "{query}");
        }
    }

    /// A page that left the menu is not found any more; its name leads to the
    /// one that took its place.
    #[test]
    fn a_superseded_app_is_found_as_the_page_in_its_place() {
        let mut menu = MenuIndex::default();
        let ttyd = r#"{
            "admin/services": { "title": "Services", "action": { "type": "firstchild" } },
            "admin/services/ttyd": { "title": "Terminal", "action": { "type": "firstchild" } },
            "admin/services/ttyd/config": {
                "title": "Config", "action": { "type": "view", "path": "ttyd/config" }
            }
        }"#;
        let console = r#"{
            "admin/services/console": {
                "title": "Console", "action": { "type": "view", "path": "console/main" }
            }
        }"#;
        for (app, raw) in [("luci-app-ttyd", ttyd), ("console", console)] {
            for e in MenuIndex::parse_str(app, raw).expect("menu") {
                menu.insert(e);
            }
        }
        menu.register_builtin_native_modules(&luci_rs_policy::AclSet::default());
        let found = |menu: &MenuIndex, query: &str| -> Vec<String> {
            SearchIndex::build(menu, Path::new("/nonexistent"))
                .query(query, None, &HashSet::new(), 10)
                .into_iter()
                .filter(|hit| hit.kind == "route")
                .map(|hit| hit.target)
                .collect()
        };
        assert_eq!(found(&menu, "ttyd"), ["admin/services/ttyd"]);
        assert!(found(&menu, "console ttyd").is_empty());
        assert!(menu.supersede("admin/services/ttyd", "admin/services/console"));
        assert_eq!(found(&menu, "ttyd"), ["admin/services/console"]);
        assert!(found(&menu, "terminal").is_empty());
    }

    #[test]
    fn hidden_routes_cover_their_subtree() {
        let hidden = HashSet::from(["admin/a".to_owned()]);
        assert!(route_is_hidden("admin/a", &hidden));
        assert!(route_is_hidden("admin/a/b", &hidden));
        assert!(route_is_hidden("admin/a/b/c", &hidden));
        assert!(!route_is_hidden("admin/ab", &hidden));
        assert!(!route_is_hidden("admin", &hidden));
        assert!(!route_is_hidden("admin/a", &HashSet::new()));
    }
}
