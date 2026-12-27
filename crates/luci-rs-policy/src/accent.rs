//! Validated theme, surface, and `luci.main.accent` color model compatible with
//! `luci-color-patch` (zero CSS injection by construction).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ThemeMode {
    #[default]
    Auto,
    Light,
    Dark,
}

impl ThemeMode {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "light" => Self::Light,
            "dark" => Self::Dark,
            _ => Self::Auto,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Surface {
    #[default]
    Neutral,
    Sand,
    TokyoNight,
    CatppuccinMocha,
}

impl Surface {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "sand" => Self::Sand,
            "tokyo-night" | "tokyo-night-storm" => Self::TokyoNight,
            "catppuccin" | "catppuccin-mocha" => Self::CatppuccinMocha,
            _ => Self::Neutral,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Neutral => "neutral",
            Self::Sand => "sand",
            Self::TokyoNight => "tokyo-night",
            Self::CatppuccinMocha => "catppuccin-mocha",
        }
    }
}

/// Where the shell puts its main menu: a rail at the side (the default) or
/// a bar across the top with drop-down lists, as the stock LuCI themes do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MenuLayout {
    #[default]
    Sidebar,
    Classic,
}

impl MenuLayout {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "classic" => Self::Classic,
            _ => Self::Sidebar,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sidebar => "sidebar",
            Self::Classic => "classic",
        }
    }
}

/// Canonical accent presets (the 6 `luci-color-patch` accents plus extended
/// router tints) or a strictly validated `#RRGGBB` hex color.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "kebab-case")]
pub enum Accent {
    Preset(AccentPreset),
    CustomHex(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AccentPreset {
    #[default]
    Blue,
    Sky,
    Green,
    Red,
    Yellow,
    Orange,
    Purple,
    Teal,
    Rose,
    Slate,
}

/// High / medium / low hex shades matching `luci-color-patch` CSS variables
/// (`--primary-color-high`, `--primary-color-medium`, `--primary-color-low`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccentPalette {
    pub high: String,
    pub medium: String,
    pub low: String,
    pub on_primary: String,
}

impl Default for Accent {
    fn default() -> Self {
        Self::Preset(AccentPreset::Blue)
    }
}

impl AccentPreset {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "blue" => Some(Self::Blue),
            "sky" => Some(Self::Sky),
            "green" => Some(Self::Green),
            "red" => Some(Self::Red),
            "yellow" => Some(Self::Yellow),
            "orange" => Some(Self::Orange),
            "purple" | "indigo" => Some(Self::Purple),
            "teal" | "cyan" => Some(Self::Teal),
            "rose" | "pink" => Some(Self::Rose),
            "slate" => Some(Self::Slate),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Blue => "blue",
            Self::Sky => "sky",
            Self::Green => "green",
            Self::Red => "red",
            Self::Yellow => "yellow",
            Self::Orange => "orange",
            Self::Purple => "purple",
            Self::Teal => "teal",
            Self::Rose => "rose",
            Self::Slate => "slate",
        }
    }

    /// Exact color shades for the 6 `luci-color-patch` presets plus extended tints.
    pub fn palette(self) -> AccentPalette {
        let (h, m, l) = match self {
            Self::Blue => ("#0069d6", "#0059b8", "#004a99"),
            Self::Sky => ("#23a8e0", "#168ec1", "#0f739e"),
            Self::Green => ("#2f9f5a", "#26884b", "#1d6b3a"),
            Self::Red => ("#d84b4b", "#c53a3a", "#a92a2a"),
            Self::Yellow => ("#b08a00", "#967500", "#7b5f00"),
            Self::Orange => ("#cf7a12", "#b8670b", "#965106"),
            Self::Purple => ("#7c4dff", "#6535e8", "#5025c4"),
            Self::Teal => ("#0d9488", "#0f766e", "#115e59"),
            Self::Rose => ("#e11d48", "#be123c", "#9f1239"),
            Self::Slate => ("#475569", "#334155", "#1e293b"),
        };
        AccentPalette {
            high: h.to_owned(),
            medium: m.to_owned(),
            low: l.to_owned(),
            on_primary: "#ffffff".to_owned(),
        }
    }
}

impl Accent {
    /// Parses a preset name or a strict `#RRGGBB` hex string; returns `None`
    /// on anything else (preventing CSS injection).
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if let Some(p) = AccentPreset::parse(trimmed) {
            return Some(Self::Preset(p));
        }
        if is_valid_hex6(trimmed) {
            return Some(Self::CustomHex(trimmed.to_ascii_lowercase()));
        }
        None
    }

    pub fn parse_or_default(raw: &str) -> Self {
        Self::parse(raw).unwrap_or_default()
    }

    /// Returns the string stored in `luci.main.accent` / `data-accent`.
    pub fn as_token(&self) -> &str {
        match self {
            Self::Preset(p) => p.as_str(),
            Self::CustomHex(hex) => hex.as_str(),
        }
    }

    pub fn palette(&self) -> AccentPalette {
        match self {
            Self::Preset(p) => p.palette(),
            Self::CustomHex(hex) => derive_hex_palette(hex),
        }
    }
}

/// Optional HA cluster role (`ha-cluster` ubus object) for dynamic router tinting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HaRole {
    Master,
    Backup,
    Maintenance,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ThemeConfig {
    pub mode: ThemeMode,
    pub surface: Surface,
    pub accent: Accent,
    pub ha_role_accent: bool,
    #[serde(default)]
    pub menu: MenuLayout,
}

impl ThemeConfig {
    /// Resolves the effective accent, applying optional HA role override when enabled.
    pub fn effective_accent(&self, role: Option<HaRole>) -> Accent {
        if !self.ha_role_accent {
            return self.accent.clone();
        }
        match role {
            Some(HaRole::Backup) => Accent::Preset(AccentPreset::Orange),
            Some(HaRole::Maintenance) => Accent::Preset(AccentPreset::Red),
            Some(HaRole::Master) | None => self.accent.clone(),
        }
    }
}

fn is_valid_hex6(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() == 7 && bytes[0] == b'#' && bytes[1..].iter().all(u8::is_ascii_hexdigit)
}

fn derive_hex_palette(hex: &str) -> AccentPalette {
    let r = u8::from_str_radix(&hex[1..3], 16).unwrap_or(0);
    let g = u8::from_str_radix(&hex[3..5], 16).unwrap_or(105);
    let b = u8::from_str_radix(&hex[5..7], 16).unwrap_or(214);

    let scale =
        |c: u8, factor: f32| -> u8 { (f32::from(c) * factor).round().clamp(0.0, 255.0) as u8 };
    let fmt_rgb = |rr: u8, gg: u8, bb: u8| format!("#{rr:02x}{gg:02x}{bb:02x}");

    // Relative luminance (sRGB) to choose high-contrast foreground (#ffffff vs #111827).
    let lin = |c: u8| -> f64 {
        let s = f64::from(c) / 255.0;
        if s <= 0.03928 {
            s / 12.92
        } else {
            ((s + 0.055) / 1.055).powf(2.4)
        }
    };
    let lum = 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b);
    let on_primary = if lum > 0.36 { "#111827" } else { "#ffffff" };

    AccentPalette {
        high: fmt_rgb(r, g, b),
        medium: fmt_rgb(scale(r, 0.88), scale(g, 0.88), scale(b, 0.88)),
        low: fmt_rgb(scale(r, 0.74), scale(g, 0.74), scale(b, 0.74)),
        on_primary: on_primary.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_luci_color_patch_presets_and_rejects_css_injection() {
        for name in ["blue", "sky", "green", "red", "yellow", "orange"] {
            let acc = Accent::parse(name).expect("preset");
            assert_eq!(acc.as_token(), name);
        }
        assert_eq!(
            Accent::parse("#1A2B3C"),
            Some(Accent::CustomHex("#1a2b3c".into()))
        );
        // Reject CSS injection attempts
        assert_eq!(Accent::parse("red; background: url(evil)"), None);
        assert_eq!(Accent::parse("#123"), None);
        assert_eq!(Accent::parse("javascript:alert(1)"), None);
    }

    #[test]
    fn computes_wcag_foreground_contrast_for_custom_hex() {
        let light_yellow = Accent::parse("#facc15").expect("hex").palette();
        assert_eq!(light_yellow.on_primary, "#111827");
        let deep_indigo = Accent::parse("#312e81").expect("hex").palette();
        assert_eq!(deep_indigo.on_primary, "#ffffff");
    }

    #[test]
    fn ha_role_accent_override_respects_toggle() {
        let mut cfg = ThemeConfig {
            accent: Accent::Preset(AccentPreset::Green),
            ha_role_accent: true,
            ..Default::default()
        };
        assert_eq!(
            cfg.effective_accent(Some(HaRole::Master)),
            Accent::Preset(AccentPreset::Green)
        );
        assert_eq!(
            cfg.effective_accent(Some(HaRole::Backup)),
            Accent::Preset(AccentPreset::Orange)
        );
        assert_eq!(
            cfg.effective_accent(Some(HaRole::Maintenance)),
            Accent::Preset(AccentPreset::Red)
        );
        cfg.ha_role_accent = false;
        assert_eq!(
            cfg.effective_accent(Some(HaRole::Backup)),
            Accent::Preset(AccentPreset::Green)
        );
    }
}
