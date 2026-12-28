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

/// The palette of the surfaces. Each has a block in `themes/tokens.css`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Surface {
    #[default]
    Neutral,
    Sand,
    Graphite,
    Nord,
    Gruvbox,
    Solarized,
    Everforest,
    RosePine,
    AtomOne,
    Contrast,
    CatppuccinLatte,
    TokyoNight,
    CatppuccinMocha,
    Dracula,
    Midnight,
}

impl Surface {
    pub const ALL: &'static [Self] = &[
        Self::Neutral,
        Self::Sand,
        Self::Graphite,
        Self::Nord,
        Self::Gruvbox,
        Self::Solarized,
        Self::Everforest,
        Self::RosePine,
        Self::AtomOne,
        Self::Contrast,
        Self::CatppuccinLatte,
        Self::TokyoNight,
        Self::CatppuccinMocha,
        Self::Dracula,
        Self::Midnight,
    ];

    pub fn parse(raw: &str) -> Self {
        let name = raw.trim().to_ascii_lowercase();
        match name.as_str() {
            "tokyo-night-storm" => Self::TokyoNight,
            "catppuccin" => Self::CatppuccinMocha,
            name => Self::ALL
                .iter()
                .copied()
                .find(|s| s.as_str() == name)
                .unwrap_or_default(),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Neutral => "neutral",
            Self::Sand => "sand",
            Self::Graphite => "graphite",
            Self::Nord => "nord",
            Self::Gruvbox => "gruvbox",
            Self::Solarized => "solarized",
            Self::Everforest => "everforest",
            Self::RosePine => "rose-pine",
            Self::AtomOne => "atom-one",
            Self::Contrast => "contrast",
            Self::CatppuccinLatte => "catppuccin-latte",
            Self::TokyoNight => "tokyo-night",
            Self::CatppuccinMocha => "catppuccin-mocha",
            Self::Dracula => "dracula",
            Self::Midnight => "midnight",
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

/// A named colour or a strictly validated `#RRGGBB` hex color.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "kebab-case")]
pub enum Accent {
    Preset(AccentPreset),
    CustomHex(String),
}

macro_rules! accent_presets {
    ($($(#[$meta:meta])* $preset:ident($name:literal, $high:literal, $medium:literal, $low:literal, $on:literal),)+) => {
        /// The named colours: those of the "Interface Color" field that
        /// `luci-color-patch` adds to System > System. Stock LuCI falls back
        /// to blue for any other value of `luci.main.accent`.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
        #[serde(rename_all = "kebab-case")]
        pub enum AccentPreset {
            $($(#[$meta])* $preset,)+
        }

        impl AccentPreset {
            pub const ALL: &'static [Self] = &[$(Self::$preset),+];

            pub fn as_str(self) -> &'static str {
                match self {
                    $(Self::$preset => $name,)+
                }
            }

            /// High, medium and low shade, and the colour of text on them.
            fn shades(self) -> [&'static str; 4] {
                match self {
                    $(Self::$preset => [$high, $medium, $low, $on],)+
                }
            }
        }
    };
}

accent_presets! {
    // With the shades of luci-rs.
    #[default]
    Blue("blue", "#0069d6", "#0059b8", "#004a99", "#ffffff"),
    Sky("sky", "#23a8e0", "#168ec1", "#0f739e", "#111827"),
    Green("green", "#2f9f5a", "#26884b", "#1d6b3a", "#ffffff"),
    Red("red", "#d84b4b", "#c53a3a", "#a92a2a", "#ffffff"),
    Yellow("yellow", "#b08a00", "#967500", "#7b5f00", "#ffffff"),
    Orange("orange", "#cf7a12", "#b8670b", "#965106", "#ffffff"),
    Purple("purple", "#7c4dff", "#6535e8", "#5025c4", "#ffffff"),
    Teal("teal", "#0d9488", "#0f766e", "#115e59", "#ffffff"),
    Rose("rose", "#e11d48", "#be123c", "#9f1239", "#ffffff"),
    Slate("slate", "#475569", "#334155", "#1e293b", "#ffffff"),
    // The other colours of the System page, with the shades of its swatches.
    Cyan("cyan", "#06b6d4", "#0891b2", "#0e7490", "#111827"),
    Emerald("emerald", "#10b981", "#059669", "#047857", "#111827"),
    Mint("mint", "#34d399", "#10b981", "#059669", "#111827"),
    Lime("lime", "#84cc16", "#65a30d", "#4d7c0f", "#111827"),
    Amber("amber", "#f59e0b", "#d97706", "#b45309", "#111827"),
    Coral("coral", "#f97316", "#ea580c", "#c2410c", "#111827"),
    Pink("pink", "#ec4899", "#db2777", "#be185d", "#ffffff"),
    Fuchsia("fuchsia", "#d946ef", "#c026d3", "#a21caf", "#ffffff"),
    Violet("violet", "#8b5cf6", "#7c3aed", "#6d28d9", "#ffffff"),
    Indigo("indigo", "#6366f1", "#4f46e5", "#4338ca", "#ffffff"),
    Navy("navy", "#2563eb", "#1d4ed8", "#1e40af", "#ffffff"),
    Zinc("zinc", "#71717a", "#52525b", "#3f3f46", "#ffffff"),
    Stone("stone", "#78716c", "#57534e", "#44403c", "#ffffff"),
    Brown("brown", "#8b5e34", "#704923", "#56361a", "#ffffff"),
    White("white", "#f8fafc", "#e2e8f0", "#cbd5e1", "#111827"),
    Silver("silver", "#cbd5e1", "#94a3b8", "#64748b", "#111827"),
    Gray("gray", "#6b7280", "#4b5563", "#374151", "#ffffff"),
    Charcoal("charcoal", "#374151", "#1f2937", "#111827", "#ffffff"),
    Black("black", "#18181b", "#09090b", "#000000", "#ffffff"),
    Cream("cream", "#fff7ed", "#ffedd5", "#fed7aa", "#111827"),
    Sand("sand", "#e7e5e4", "#d6d3d1", "#a8a29e", "#111827"),
    Tan("tan", "#d2b48c", "#b88746", "#8b5e34", "#111827"),
    Gold("gold", "#facc15", "#eab308", "#ca8a04", "#111827"),
    Tangerine("tangerine", "#fb923c", "#f97316", "#ea580c", "#111827"),
    Scarlet("scarlet", "#ef4444", "#dc2626", "#b91c1c", "#ffffff"),
    Crimson("crimson", "#dc143c", "#b01030", "#8c1028", "#ffffff"),
    Maroon("maroon", "#7f1d1d", "#631717", "#450a0a", "#ffffff"),
    Orchid("orchid", "#e879f9", "#d946ef", "#c026d3", "#111827"),
    Plum("plum", "#a21caf", "#86198f", "#701a75", "#ffffff"),
    Mauve("mauve", "#c084fc", "#a855f7", "#9333ea", "#111827"),
    Lavender("lavender", "#ddd6fe", "#c4b5fd", "#a78bfa", "#111827"),
    Periwinkle("periwinkle", "#818cf8", "#6366f1", "#4f46e5", "#111827"),
    Cobalt("cobalt", "#3b82f6", "#2563eb", "#1d4ed8", "#ffffff"),
    Azure("azure", "#0ea5e9", "#0284c7", "#0369a1", "#111827"),
    Ocean("ocean", "#0891b2", "#0e7490", "#155e75", "#ffffff"),
    Petrol("petrol", "#0f766e", "#115e59", "#134e4a", "#ffffff"),
    Forest("forest", "#15803d", "#166534", "#14532d", "#ffffff"),
    Olive("olive", "#6b8e23", "#556b2f", "#3f4f24", "#ffffff"),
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
        let name = raw.trim();
        Self::ALL
            .iter()
            .copied()
            .find(|p| p.as_str().eq_ignore_ascii_case(name))
    }

    pub fn palette(self) -> AccentPalette {
        let [high, medium, low, on_primary] = self.shades().map(str::to_owned);
        AccentPalette {
            high,
            medium,
            low,
            on_primary,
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

    /// The accent in force. `shared` is `luci.main.accent`, which the System
    /// page of LuCI sets as well, `own` is `luci-rs.ui.accent`.
    ///
    /// The shared one decides, except that it can hold a name only: for a
    /// colour chosen by its value luci-rs stores the nearest name there (see
    /// [`Self::nearest_preset`]). As long as that name stands, nobody has
    /// chosen another colour since, and the exact one counts.
    pub fn in_force(shared: Option<&str>, own: Option<&str>) -> Self {
        let shared = shared.and_then(Self::parse);
        let own = own.and_then(Self::parse);
        match (shared, own) {
            (Some(Self::Preset(name)), Some(Self::CustomHex(hex)))
                if Self::CustomHex(hex.clone()).nearest_preset() == name =>
            {
                Self::CustomHex(hex)
            }
            (Some(shared), _) => shared,
            (None, own) => own.unwrap_or_default(),
        }
    }

    /// The named colour that looks most like this one.
    pub fn nearest_preset(&self) -> AccentPreset {
        let hex = match self {
            Self::Preset(p) => return *p,
            Self::CustomHex(hex) => hex,
        };
        let [r, g, b] = rgb(hex).map(i32::from);
        // The eye tells shades of green apart best and those of red least.
        let distance = |p: &AccentPreset| {
            let [pr, pg, pb] = rgb(p.shades()[0]).map(i32::from);
            2 * (r - pr).pow(2) + 4 * (g - pg).pow(2) + 3 * (b - pb).pow(2)
        };
        AccentPreset::ALL
            .iter()
            .copied()
            .min_by_key(distance)
            .unwrap_or_default()
    }

    /// The name or the `#rrggbb` value.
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

/// The parts of a `#rrggbb` value that [`is_valid_hex6`] accepts.
fn rgb(hex: &str) -> [u8; 3] {
    let value = u32::from_str_radix(&hex[1..], 16).unwrap_or(0);
    let [_, r, g, b] = value.to_be_bytes();
    [r, g, b]
}

/// The text on an accent above this luminance is dark, also while the pointer
/// is on the button and the accent a little darker. On one below it the text is
/// white, and `--accent-fill` in `themes/tokens.css` takes the accent as dark
/// as that text needs. The number stands there as well.
const DARK_TEXT_ABOVE: f64 = 0.29;

/// Relative luminance (WCAG 2) of an sRGB colour.
fn luminance(rgb: [u8; 3]) -> f64 {
    let [r, g, b] = rgb.map(|c| {
        let s = f64::from(c) / 255.0;
        if s <= 0.03928 {
            s / 12.92
        } else {
            ((s + 0.055) / 1.055).powf(2.4)
        }
    });
    0.2126 * r + 0.7152 * g + 0.0722 * b
}

fn derive_hex_palette(hex: &str) -> AccentPalette {
    let [r, g, b] = rgb(hex);

    let scale =
        |c: u8, factor: f32| -> u8 { (f32::from(c) * factor).round().clamp(0.0, 255.0) as u8 };
    let fmt_rgb = |rr: u8, gg: u8, bb: u8| format!("#{rr:02x}{gg:02x}{bb:02x}");

    let on_primary = if luminance([r, g, b]) > DARK_TEXT_ABOVE {
        "#111827"
    } else {
        "#ffffff"
    };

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
    fn every_surface_is_known_by_its_name_and_others_are_neutral() {
        for s in Surface::ALL {
            assert_eq!(Surface::parse(s.as_str()), *s);
            assert_eq!(serde_json::to_value(s).expect("name"), s.as_str());
        }
        assert_eq!(Surface::parse(" Rose-Pine "), Surface::RosePine);
        for other in ["", "red", "neutral;}", "tokyo night"] {
            assert_eq!(Surface::parse(other), Surface::Neutral);
        }
    }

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
    fn knows_every_colour_of_the_system_page() {
        assert_eq!(AccentPreset::ALL.len(), 48);
        for preset in AccentPreset::ALL {
            let accent = Accent::Preset(*preset);
            assert_eq!(Accent::parse(preset.as_str()), Some(accent.clone()));
            let p = accent.palette();
            for shade in [&p.high, &p.medium, &p.low, &p.on_primary] {
                assert!(is_valid_hex6(shade), "{preset:?}: {shade}");
            }
            assert_eq!(
                serde_json::to_value(preset).expect("json"),
                serde_json::json!(preset.as_str())
            );
        }
        // Once other names of teal, rose and purple; now colours of their own.
        for name in ["cyan", "pink", "indigo"] {
            assert_eq!(Accent::parse(name).expect("preset").as_token(), name);
        }
    }

    #[test]
    fn the_colour_chosen_last_counts_in_both_interfaces() {
        let token = |shared, own| Accent::in_force(shared, own).as_token().to_owned();
        // Chosen on the System page after one was chosen in luci-rs.
        assert_eq!(token(Some("emerald"), Some("blue")), "emerald");
        // Nothing usable there: the setting of luci-rs, then the default.
        assert_eq!(token(None, Some("teal")), "teal");
        assert_eq!(token(Some("url(x)"), Some("teal")), "teal");
        assert_eq!(token(None, None), "blue");
        // A colour by its value stands beside the nearest name ...
        let custom = Accent::parse("#ff6600").expect("hex");
        let name = custom.nearest_preset().as_str();
        assert_eq!(name, "coral");
        assert_eq!(token(Some(name), Some("#ff6600")), "#ff6600");
        // ... until another one is chosen.
        assert_eq!(token(Some("green"), Some("#ff6600")), "green");
        // Releases before this one stored the value itself.
        assert_eq!(token(Some("#123456"), Some("#123456")), "#123456");
    }

    #[test]
    fn computes_wcag_foreground_contrast_for_custom_hex() {
        let light_yellow = Accent::parse("#facc15").expect("hex").palette();
        assert_eq!(light_yellow.on_primary, "#111827");
        let deep_indigo = Accent::parse("#312e81").expect("hex").palette();
        assert_eq!(deep_indigo.on_primary, "#ffffff");
    }

    /// Round 4 (S4): white text on cyan or emerald had a contrast of 2.5.
    #[test]
    fn the_text_on_every_accent_is_the_one_that_can_be_read() {
        let contrast = |a: f64, b: f64| (a.max(b) + 0.05) / (a.min(b) + 0.05);
        let white = luminance([255; 3]);
        for preset in AccentPreset::ALL {
            let p = preset.palette();
            let on = luminance(rgb(&p.high));
            let hex = Accent::CustomHex(p.high.clone()).palette();
            assert_eq!(p.on_primary, hex.on_primary, "{preset:?}, chosen by value");
            if p.on_primary == "#ffffff" {
                // Darker ones of the same hue exist for white text only.
                assert!(on <= DARK_TEXT_ABOVE, "{preset:?}: {on}");
            } else {
                let dark = luminance(rgb(&p.on_primary));
                assert!(contrast(dark, on) >= 4.5, "{preset:?}");
                assert!(contrast(white, on) < 4.5, "{preset:?}");
            }
        }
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
