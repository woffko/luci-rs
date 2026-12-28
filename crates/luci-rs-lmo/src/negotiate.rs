//! RFC 4647 / HTTP `Accept-Language` negotiation that properly honors English
//! (`en`) quality weights instead of forcing an installed non-English catalog.

/// How many languages of a browser are looked at. Anybody may send the header,
/// before the log-in too, and browsers name a handful.
const MAX_RANGES: usize = 32;
/// Longer than any language tag with its weight; the rest is no language.
const MAX_RANGE_LEN: usize = 64;

/// The only UCI value that may be exposed before login. Preserve LuCI's
/// spelling for valid codes, including the underscore in e.g. `pt_br`.
pub fn language_setting(value: &str) -> &str {
    if value.len() > 16 {
        return "auto";
    }
    let mut parts = value.split(['-', '_']);
    let language = parts.next().unwrap_or_default();
    if (2..=3).contains(&language.len())
        && language.bytes().all(|b| b.is_ascii_alphabetic())
        && parts.all(|part| {
            (2..=8).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_alphanumeric())
        })
    {
        value
    } else {
        "auto"
    }
}

fn normalized(code: &str) -> impl Iterator<Item = char> + '_ {
    code.chars().map(|ch| match ch {
        '_' => '-',
        _ => ch.to_ascii_lowercase(),
    })
}

/// The one spelling of a language code, `zh-cn` for `zh_CN`.
pub fn catalog_code(code: &str) -> String {
    let mut result = String::with_capacity(code.len());
    result.extend(normalized(code));
    result
}

/// An explicit LuCI preference takes precedence over the browser. A missing
/// explicit pack falls back to native English, even with a matching base tag.
pub fn choose_language(setting: &str, header: &str, available: &[String]) -> String {
    let setting = language_setting(setting);
    if setting == "auto" {
        return negotiate(header, available).unwrap_or_else(|| "en".into());
    }
    let lang = catalog_code(setting);
    if available
        .iter()
        .any(|code| normalized(code).eq(lang.chars()))
    {
        lang
    } else {
        "en".into()
    }
}

/// Picks the best language code for `header` given `available` installed codes
/// (excluding `"en"` or including `"en"` — `"en"` is always considered natively
/// supported as the built-in default).
///
/// Returns `None` when English (`en`) wins or no installed language matches.
pub fn negotiate(header: &str, available: &[String]) -> Option<String> {
    let header = header.trim();
    if header.is_empty() || available.is_empty() {
        return None;
    }

    let mut installed: Vec<String> = available.iter().map(|s| catalog_code(s)).collect();
    installed.sort();
    installed.dedup();

    // Track best match across BOTH installed catalogs AND built-in English.
    let mut best_lang: Option<String> = None;
    let mut best_q: f64 = -1.0;
    let mut best_exact: bool = false;

    for part in header.split(',').take(MAX_RANGES) {
        let Some((tag, q)) = parse_range(part) else {
            continue;
        };
        if q <= 0.0 || tag == "*" {
            continue;
        }
        let base = tag.split('-').next().unwrap_or("");

        // Check built-in English first as a first-class candidate.
        if base == "en" {
            let exact = tag == "en";
            if q > best_q || ((q - best_q).abs() < f64::EPSILON && exact && !best_exact) {
                best_lang = None; // English wins!
                best_q = q;
                best_exact = exact;
            }
            continue;
        }

        // Exact subtag match (e.g. zh-cn) before base-tag match (e.g. ru-ru -> ru).
        if let Some(matched) = installed.iter().find(|c| c.as_str() == tag) {
            if q > best_q || ((q - best_q).abs() < f64::EPSILON && !best_exact) {
                best_lang = Some(matched.clone());
                best_q = q;
                best_exact = true;
            }
        } else if let Some(matched) = related(&installed, &tag, base) {
            if q > best_q {
                best_lang = Some(matched.clone());
                best_q = q;
                best_exact = false;
            }
        }
    }

    if best_q > 0.0 {
        best_lang
    } else {
        None
    }
}

/// The installed code for another region of the language `base`, if possible
/// one that is written in the same way.
fn related<'a>(installed: &'a [String], tag: &str, base: &str) -> Option<&'a String> {
    let mut codes = installed
        .iter()
        .filter(|code| code.split('-').next() == Some(base));
    let first = codes.clone().next();
    codes
        .find(|code| is_traditional(code) == is_traditional(tag))
        .or(first)
}

/// Chinese has two scripts. A tag names the script, or a region that stands
/// for it.
fn is_traditional(tag: &str) -> bool {
    let has = |names: &[&str]| tag.split('-').any(|part| names.contains(&part));
    has(&["hant"]) || (has(&["tw", "hk", "mo"]) && !has(&["hans"]))
}

fn parse_range(part: &str) -> Option<(String, f64)> {
    let part = part.trim();
    if part.len() > MAX_RANGE_LEN {
        return None;
    }
    let mut iter = part.split(';');
    let raw_tag = iter.next()?.trim();
    if raw_tag.is_empty() {
        return None;
    }
    let tag = catalog_code(raw_tag);
    let mut q = 1.0f64;
    for param in iter {
        let param = param.trim();
        if let Some(val) = param
            .strip_prefix("q=")
            .or_else(|| param.strip_prefix("Q="))
        {
            match val.trim().parse::<f64>() {
                Ok(parsed) if parsed.is_finite() && (0.0..=1.0).contains(&parsed) => q = parsed,
                _ => return None,
            }
        }
    }
    Some((tag, q))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configured_language_requires_an_exact_installed_catalog() {
        let installed = vec!["ru".into(), "pt-BR".into(), "zh_cn".into()];
        for (setting, expected) in [
            ("ru", "ru"),
            ("pt_br", "pt-br"),
            ("ZH_CN", "zh-cn"),
            ("pt", "en"),
            ("ru-ru", "en"),
            ("de", "en"),
            ("en", "en"),
        ] {
            assert_eq!(choose_language(setting, "zh-CN", &installed), expected);
        }
        assert_eq!(choose_language("ru", "ru", &[]), "en");
    }

    #[test]
    fn invalid_or_automatic_settings_use_the_browser() {
        let installed = vec!["ru".into(), "pl".into()];
        for value in [
            "auto",
            "AUTO",
            "",
            " ru",
            "ru\n",
            "../ru",
            "ru--RU",
            "ru_",
            "123",
            "ru-12345678-abcdef",
            "<script>",
        ] {
            assert_eq!(language_setting(value), "auto", "{value:?}");
            assert_eq!(choose_language(value, "ru;q=0.1,pl", &installed), "pl");
            assert_eq!(choose_language(value, "en,ru;q=0.9", &installed), "en");
        }
        assert_eq!(language_setting("pt_br"), "pt_br");
        assert_eq!(language_setting("fil"), "fil");
    }

    #[test]
    fn english_first_beats_lower_ranked_installed_catalog() {
        let avail = vec!["sl".into(), "ru".into()];
        assert_eq!(negotiate("en-US,en;q=0.9,sl;q=0.5", &avail), None);
        assert_eq!(
            negotiate("ru-RU,ru;q=0.9,en;q=0.8", &avail),
            Some("ru".into())
        );
        assert_eq!(negotiate("sl-SI;q=0.8,en;q=0.5", &avail), Some("sl".into()));
        assert_eq!(negotiate("ru;q=0,en;q=0.5", &avail), None);
    }

    #[test]
    fn exact_region_tag_beats_base_tag() {
        let avail = vec!["zh-cn".into(), "zh-tw".into()];
        assert_eq!(negotiate("zh-TW,zh;q=0.8", &avail), Some("zh-tw".into()));
    }

    #[test]
    fn another_region_is_chosen_by_its_script() {
        let both = vec!["zh-cn".into(), "zh-tw".into()];
        for (header, expected) in [
            ("zh-HK,zh;q=0.9,en;q=0.8", "zh-tw"),
            ("zh-Hant-HK,en;q=0.9", "zh-tw"),
            ("zh-Hant", "zh-tw"),
            ("zh-Hans-HK", "zh-cn"),
            ("zh-SG,zh;q=0.9", "zh-cn"),
            ("zh", "zh-cn"),
        ] {
            assert_eq!(negotiate(header, &both), Some(expected.into()), "{header}");
            // The other script is better than another language.
            let one = &both[..1];
            assert_eq!(negotiate(header, one), Some("zh-cn".into()), "{header}");
        }
        let avail = vec!["pt".into(), "pt-br".into()];
        assert_eq!(negotiate("pt-PT,en;q=0.9", &avail), Some("pt".into()));
        assert_eq!(negotiate("pt-PT", &avail[1..]), Some("pt-br".into()));
    }

    /// Round 4 (G6): the work does not grow with the header, and its first
    /// languages count however long it is.
    #[test]
    fn an_over_long_header_is_judged_by_its_first_languages() {
        let avail = vec!["ru".into(), "pl".into()];
        let junk = "a,".repeat(32 * 1024);
        assert_eq!(negotiate(&junk, &avail), None);
        assert_eq!(negotiate(&format!("{junk}ru"), &avail), None);
        assert_eq!(
            negotiate(&format!("de,ru;q=0.5,pl;q=0.7,{junk}ru"), &avail),
            Some("pl".into())
        );
        assert_eq!(negotiate(&format!("en,{junk}ru"), &avail), None);
        // Sixteen languages in front do not hide the one that is installed.
        let many = format!("{}ru;q=0.1", "xx-YY;q=0.9,".repeat(16));
        assert_eq!(negotiate(&many, &avail), Some("ru".into()));
        // What is too long to be a language is left out, not cut to one.
        for long in [
            format!("pl{}", "-aaaaaaaa".repeat(7000)),
            format!("pl{}", ";q=0.9".repeat(10_000)),
        ] {
            assert_eq!(negotiate(&long, &avail), None);
            let header = format!("{long}, {} ru;q=0.5 ", " ".repeat(100));
            assert_eq!(negotiate(&header, &avail), Some("ru".into()));
        }
    }
}
