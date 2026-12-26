//! RFC 4647 / HTTP `Accept-Language` negotiation that properly honors English
//! (`en`) quality weights instead of forcing an installed non-English catalog.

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

    let mut installed: Vec<String> = available
        .iter()
        .map(|s| s.to_ascii_lowercase().replace('_', "-"))
        .collect();
    installed.sort();
    installed.dedup();

    // Track best match across BOTH installed catalogs AND built-in English.
    let mut best_lang: Option<String> = None;
    let mut best_q: f64 = -1.0;
    let mut best_exact: bool = false;

    for part in header.split(',') {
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
        } else if let Some(matched) = installed
            .iter()
            .find(|c| c.split('-').next().unwrap_or("") == base)
        {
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

fn parse_range(part: &str) -> Option<(String, f64)> {
    let mut iter = part.split(';');
    let raw_tag = iter.next()?.trim();
    if raw_tag.is_empty() {
        return None;
    }
    let tag = raw_tag.to_ascii_lowercase().replace('_', "-");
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
}
