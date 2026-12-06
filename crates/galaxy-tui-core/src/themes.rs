//! All 26 built-in color themes shared across `gnat-rs`, `sparktop-rs`, and `tempo-rs`.

use ratatui::style::Color;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Default theme identifier across all Galaxy-IO TUI applications.
pub const DEFAULT_THEME: &str = "tokyonight-night";

/// Sorted list of all 26 built-in theme identifiers.
pub const THEME_NAMES: &[&str] = &[
    "catppuccin-frappe",
    "catppuccin-latte",
    "catppuccin-macchiato",
    "catppuccin-mocha",
    "dracula",
    "dracula-light",
    "everforest-dark",
    "everforest-light",
    "github-dark",
    "github-light",
    "gruvbox-dark",
    "gruvbox-light",
    "kanagawa",
    "monokai",
    "nord",
    "onedark",
    "onelight",
    "rosepine",
    "rosepine-dawn",
    "rosepine-moon",
    "solarized-dark",
    "solarized-light",
    "tokyonight-day",
    "tokyonight-moon",
    "tokyonight-night",
    "tokyonight-storm",
];

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ThemeError {
    #[error("invalid hex color: {0}")]
    InvalidHexColor(String),
    #[error("unknown theme: {0}")]
    UnknownTheme(String),
}

/// Raw hex color strings for a theme, supporting both `gnat` and `tempo` semantic fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThemeColors {
    pub bg: String,
    pub bg_light: String,
    pub bg_dark: String,
    pub fg: String,
    pub fg_dim: String,
    pub border: String,
    pub highlight: String,

    pub accent: String,
    pub accent_dim: String,

    // Gnat / Sparktop status colors
    #[serde(default)]
    pub healthy: String,
    #[serde(default)]
    pub warning: String,
    #[serde(default)]
    pub error: String,
    #[serde(default)]
    pub paused: String,
    #[serde(default)]
    pub inactive: String,

    // Tempo workflow status colors
    #[serde(default)]
    pub running: String,
    #[serde(default)]
    pub completed: String,
    #[serde(default)]
    pub failed: String,
    #[serde(default)]
    pub canceled: String,
    #[serde(default)]
    pub terminated: String,
    #[serde(default)]
    pub timed_out: String,

    // UI elements
    pub header: String,
    pub menu: String,
    pub table_header: String,
    pub key: String,
    pub crumb: String,
    pub panel_border: String,
    pub panel_title: String,
}

/// Theme definition with display name, type (`"dark"` or `"light"`), and hex colors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Theme {
    pub key: String,
    pub name: String,
    #[serde(rename = "type")]
    pub theme_type: String,
    pub colors: ThemeColors,
}

/// Parsed `ratatui::style::Color` values ready for rendering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedColors {
    pub bg: Color,
    pub bg_light: Color,
    pub bg_dark: Color,
    pub fg: Color,
    pub fg_dim: Color,
    pub border: Color,
    pub highlight: Color,

    pub accent: Color,
    pub accent_dim: Color,

    pub healthy: Color,
    pub warning: Color,
    pub error: Color,
    pub paused: Color,
    pub inactive: Color,

    pub running: Color,
    pub completed: Color,
    pub failed: Color,
    pub canceled: Color,
    pub terminated: Color,
    pub timed_out: Color,

    pub header: Color,
    pub menu: Color,
    pub table_header: Color,
    pub key: Color,
    pub crumb: Color,
    pub panel_border: Color,
    pub panel_title: Color,
}

/// Combines theme metadata with parsed `ratatui::style::Color` values and original hex strings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTheme {
    pub key: String,
    pub name: String,
    pub theme_type: String,
    pub colors: ParsedColors,
    pub tags: ThemeColors,
}

/// Parses a `#RRGGBB` or `RRGGBB` hex string into `(r, g, b)`.
pub fn parse_hex_rgb(hex: &str) -> Result<(u8, u8, u8), ThemeError> {
    let raw = hex.strip_prefix('#').unwrap_or(hex);
    if raw.len() != 6 {
        return Err(ThemeError::InvalidHexColor(hex.to_string()));
    }
    let r = u8::from_str_radix(&raw[0..2], 16)
        .map_err(|_| ThemeError::InvalidHexColor(hex.to_string()))?;
    let g = u8::from_str_radix(&raw[2..4], 16)
        .map_err(|_| ThemeError::InvalidHexColor(hex.to_string()))?;
    let b = u8::from_str_radix(&raw[4..6], 16)
        .map_err(|_| ThemeError::InvalidHexColor(hex.to_string()))?;
    Ok((r, g, b))
}

/// Parses a `#RRGGBB` or `RRGGBB` hex string into `ratatui::style::Color::Rgb(r, g, b)`.
pub fn parse_hex_color(hex: &str) -> Result<Color, ThemeError> {
    let (r, g, b) = parse_hex_rgb(hex)?;
    Ok(Color::Rgb(r, g, b))
}

/// Linearly interpolates between two `Color::Rgb` colors by `t` in `[0.0, 1.0]`.
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::many_single_char_names
)]
pub fn lerp_color(from: Color, to: Color, ratio: f64) -> Color {
    let ratio = ratio.clamp(0.0, 1.0);
    match (from, to) {
        (Color::Rgb(r1, g1, b1), Color::Rgb(r2, g2, b2)) => {
            let red = (f64::from(r1) + (f64::from(r2) - f64::from(r1)) * ratio).round() as u8;
            let green = (f64::from(g1) + (f64::from(g2) - f64::from(g1)) * ratio).round() as u8;
            let blue = (f64::from(b1) + (f64::from(b2) - f64::from(b1)) * ratio).round() as u8;
            Color::Rgb(red, green, blue)
        }
        _ => {
            if ratio < 0.5 {
                from
            } else {
                to
            }
        }
    }
}

impl Theme {
    pub fn parse(&self) -> Result<ParsedTheme, ThemeError> {
        let c = &self.colors;
        let healthy_hex = if c.healthy.is_empty() {
            &c.completed
        } else {
            &c.healthy
        };
        let warning_hex = if c.warning.is_empty() {
            &c.running
        } else {
            &c.warning
        };
        let error_hex = if c.error.is_empty() {
            &c.failed
        } else {
            &c.error
        };
        let paused_hex = if c.paused.is_empty() {
            &c.canceled
        } else {
            &c.paused
        };
        let inactive_hex = if c.inactive.is_empty() {
            &c.fg_dim
        } else {
            &c.inactive
        };
        let running_hex = if c.running.is_empty() {
            &c.warning
        } else {
            &c.running
        };
        let completed_hex = if c.completed.is_empty() {
            &c.healthy
        } else {
            &c.completed
        };
        let failed_hex = if c.failed.is_empty() {
            &c.error
        } else {
            &c.failed
        };
        let canceled_hex = if c.canceled.is_empty() {
            &c.paused
        } else {
            &c.canceled
        };
        let terminated_hex = if c.terminated.is_empty() {
            &c.accent_dim
        } else {
            &c.terminated
        };
        let timed_out_hex = if c.timed_out.is_empty() {
            &c.error
        } else {
            &c.timed_out
        };

        Ok(ParsedTheme {
            key: self.key.clone(),
            name: self.name.clone(),
            theme_type: self.theme_type.clone(),
            colors: ParsedColors {
                bg: parse_hex_color(&c.bg)?,
                bg_light: parse_hex_color(&c.bg_light)?,
                bg_dark: parse_hex_color(&c.bg_dark)?,
                fg: parse_hex_color(&c.fg)?,
                fg_dim: parse_hex_color(&c.fg_dim)?,
                border: parse_hex_color(&c.border)?,
                highlight: parse_hex_color(&c.highlight)?,
                accent: parse_hex_color(&c.accent)?,
                accent_dim: parse_hex_color(&c.accent_dim)?,
                healthy: parse_hex_color(healthy_hex)?,
                warning: parse_hex_color(warning_hex)?,
                error: parse_hex_color(error_hex)?,
                paused: parse_hex_color(paused_hex)?,
                inactive: parse_hex_color(inactive_hex)?,
                running: parse_hex_color(running_hex)?,
                completed: parse_hex_color(completed_hex)?,
                failed: parse_hex_color(failed_hex)?,
                canceled: parse_hex_color(canceled_hex)?,
                terminated: parse_hex_color(terminated_hex)?,
                timed_out: parse_hex_color(timed_out_hex)?,
                header: parse_hex_color(&c.header)?,
                menu: parse_hex_color(&c.menu)?,
                table_header: parse_hex_color(&c.table_header)?,
                key: parse_hex_color(&c.key)?,
                crumb: parse_hex_color(&c.crumb)?,
                panel_border: parse_hex_color(&c.panel_border)?,
                panel_title: parse_hex_color(&c.panel_title)?,
            },
            tags: self.colors.clone(),
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn make_theme(
    key: &str,
    name: &str,
    theme_type: &str,
    bg: &str,
    bg_light: &str,
    bg_dark: &str,
    fg: &str,
    fg_dim: &str,
    border: &str,
    highlight: &str,
    accent: &str,
    accent_dim: &str,
    healthy_completed: &str,
    warning_running: &str,
    error_failed: &str,
    paused_canceled: &str,
    terminated: &str,
    header: &str,
    menu: &str,
    table_header: &str,
    key_col: &str,
    crumb: &str,
    panel_border: &str,
    panel_title: &str,
) -> Theme {
    Theme {
        key: key.to_string(),
        name: name.to_string(),
        theme_type: theme_type.to_string(),
        colors: ThemeColors {
            bg: bg.to_string(),
            bg_light: bg_light.to_string(),
            bg_dark: bg_dark.to_string(),
            fg: fg.to_string(),
            fg_dim: fg_dim.to_string(),
            border: border.to_string(),
            highlight: highlight.to_string(),
            accent: accent.to_string(),
            accent_dim: accent_dim.to_string(),
            healthy: healthy_completed.to_string(),
            warning: warning_running.to_string(),
            error: error_failed.to_string(),
            paused: paused_canceled.to_string(),
            inactive: fg_dim.to_string(),
            running: warning_running.to_string(),
            completed: healthy_completed.to_string(),
            failed: error_failed.to_string(),
            canceled: paused_canceled.to_string(),
            terminated: terminated.to_string(),
            timed_out: error_failed.to_string(),
            header: header.to_string(),
            menu: menu.to_string(),
            table_header: table_header.to_string(),
            key: key_col.to_string(),
            crumb: crumb.to_string(),
            panel_border: panel_border.to_string(),
            panel_title: panel_title.to_string(),
        },
    }
}

/// Returns a sorted list of all 26 built-in theme names.
pub const fn theme_names() -> &'static [&'static str] {
    THEME_NAMES
}

/// Looks up one of the 26 built-in themes by key.
pub fn builtin_theme(key: &str) -> Option<Theme> {
    let t = match key {
        "tokyonight-night" => make_theme(
            "tokyonight-night",
            "TokyoNight Night",
            "dark",
            "#1a1b26",
            "#24283b",
            "#16161e",
            "#c0caf5",
            "#565f89",
            "#15161e",
            "#283457",
            "#7aa2f7",
            "#bb9af7",
            "#9ece6a",
            "#e0af68",
            "#f7768e",
            "#ff9e64",
            "#bb9af7",
            "#16161e",
            "#1a1b26",
            "#7aa2f7",
            "#bb9af7",
            "#7aa2f7",
            "#283457",
            "#7aa2f7",
        ),
        "tokyonight-storm" => make_theme(
            "tokyonight-storm",
            "TokyoNight Storm",
            "dark",
            "#24283b",
            "#292e42",
            "#1f2335",
            "#c0caf5",
            "#565f89",
            "#1d202f",
            "#292e42",
            "#7aa2f7",
            "#bb9af7",
            "#9ece6a",
            "#e0af68",
            "#f7768e",
            "#ff9e64",
            "#bb9af7",
            "#1f2335",
            "#24283b",
            "#7aa2f7",
            "#bb9af7",
            "#7aa2f7",
            "#292e42",
            "#7aa2f7",
        ),
        "tokyonight-moon" => make_theme(
            "tokyonight-moon",
            "TokyoNight Moon",
            "dark",
            "#222436",
            "#2f334d",
            "#1e2030",
            "#c8d3f5",
            "#636da6",
            "#1b1d2b",
            "#2f334d",
            "#82aaff",
            "#c099ff",
            "#c3e88d",
            "#ffc777",
            "#ff757f",
            "#ff966c",
            "#c099ff",
            "#1e2030",
            "#222436",
            "#82aaff",
            "#c099ff",
            "#82aaff",
            "#2f334d",
            "#82aaff",
        ),
        "tokyonight-day" => make_theme(
            "tokyonight-day",
            "TokyoNight Day",
            "light",
            "#e1e2e7",
            "#d0d5e3",
            "#b4b5b9",
            "#3760bf",
            "#848cb5",
            "#b4b5b9",
            "#b7c1e3",
            "#2e7de9",
            "#9854f1",
            "#587539",
            "#8c6c3e",
            "#f52a65",
            "#b15c00",
            "#7847bd",
            "#d0d5e3",
            "#e1e2e7",
            "#2e7de9",
            "#9854f1",
            "#2e7de9",
            "#b4b5b9",
            "#2e7de9",
        ),
        "catppuccin-mocha" => make_theme(
            "catppuccin-mocha",
            "Catppuccin Mocha",
            "dark",
            "#1e1e2e",
            "#313244",
            "#181825",
            "#cdd6f4",
            "#6c7086",
            "#45475a",
            "#585b70",
            "#f5c2e7",
            "#cba6f7",
            "#a6e3a1",
            "#f9e2af",
            "#f38ba8",
            "#fab387",
            "#cba6f7",
            "#181825",
            "#1e1e2e",
            "#f5c2e7",
            "#cba6f7",
            "#f5c2e7",
            "#585b70",
            "#f5c2e7",
        ),
        "catppuccin-macchiato" => make_theme(
            "catppuccin-macchiato",
            "Catppuccin Macchiato",
            "dark",
            "#24273a",
            "#363a4f",
            "#1e2030",
            "#cad3f5",
            "#6e738d",
            "#494d64",
            "#5b6078",
            "#f5bde6",
            "#c6a0f6",
            "#a6da95",
            "#eed49f",
            "#ed8796",
            "#f5a97f",
            "#c6a0f6",
            "#1e2030",
            "#24273a",
            "#f5bde6",
            "#c6a0f6",
            "#f5bde6",
            "#5b6078",
            "#f5bde6",
        ),
        "catppuccin-frappe" => make_theme(
            "catppuccin-frappe",
            "Catppuccin Frappé",
            "dark",
            "#303446",
            "#414559",
            "#292c3c",
            "#c6d0f5",
            "#737994",
            "#51576d",
            "#626880",
            "#f4b8e4",
            "#ca9ee6",
            "#a6d189",
            "#e5c890",
            "#e78284",
            "#ef9f76",
            "#ca9ee6",
            "#292c3c",
            "#303446",
            "#f4b8e4",
            "#ca9ee6",
            "#f4b8e4",
            "#626880",
            "#f4b8e4",
        ),
        "catppuccin-latte" => make_theme(
            "catppuccin-latte",
            "Catppuccin Latte",
            "light",
            "#eff1f5",
            "#ccd0da",
            "#e6e9ef",
            "#4c4f69",
            "#6c6f85",
            "#bcc0cc",
            "#acb0be",
            "#ea76cb",
            "#8839ef",
            "#40a02b",
            "#df8e1d",
            "#d20f39",
            "#fe640b",
            "#8839ef",
            "#e6e9ef",
            "#eff1f5",
            "#ea76cb",
            "#8839ef",
            "#ea76cb",
            "#acb0be",
            "#ea76cb",
        ),
        "dracula" => make_theme(
            "dracula", "Dracula", "dark", "#282a36", "#44475a", "#21222c", "#f8f8f2", "#6272a4",
            "#44475a", "#44475a", "#ff79c6", "#bd93f9", "#50fa7b", "#f1fa8c", "#ff5555", "#ffb86c",
            "#bd93f9", "#21222c", "#282a36", "#ff79c6", "#bd93f9", "#ff79c6", "#6272a4", "#ff79c6",
        ),
        "dracula-light" => make_theme(
            "dracula-light",
            "Dracula Light",
            "light",
            "#fffbeb",
            "#cfcfde",
            "#f5f5f0",
            "#1f1f1f",
            "#6c664b",
            "#cfcfde",
            "#cfcfde",
            "#a3144d",
            "#644ac9",
            "#14710a",
            "#846e15",
            "#cb3a2a",
            "#a34d14",
            "#644ac9",
            "#f5f5f0",
            "#fffbeb",
            "#a3144d",
            "#644ac9",
            "#a3144d",
            "#6c664b",
            "#a3144d",
        ),
        "nord" => make_theme(
            "nord", "Nord", "dark", "#2e3440", "#3b4252", "#242933", "#d8dee9", "#4c566a",
            "#4c566a", "#434c5e", "#88c0d0", "#81a1c1", "#a3be8c", "#ebcb8b", "#bf616a", "#d08770",
            "#b48ead", "#242933", "#2e3440", "#88c0d0", "#81a1c1", "#88c0d0", "#434c5e", "#88c0d0",
        ),
        "gruvbox-dark" => make_theme(
            "gruvbox-dark",
            "Gruvbox Dark",
            "dark",
            "#282828",
            "#3c3836",
            "#1d2021",
            "#ebdbb2",
            "#928374",
            "#504945",
            "#504945",
            "#fe8019",
            "#d3869b",
            "#b8bb26",
            "#fabd2f",
            "#fb4934",
            "#fe8019",
            "#d3869b",
            "#1d2021",
            "#282828",
            "#fe8019",
            "#d3869b",
            "#fe8019",
            "#504945",
            "#fe8019",
        ),
        "gruvbox-light" => make_theme(
            "gruvbox-light",
            "Gruvbox Light",
            "light",
            "#fbf1c7",
            "#ebdbb2",
            "#f2e5bc",
            "#3c3836",
            "#928374",
            "#d5c4a1",
            "#d5c4a1",
            "#af3a03",
            "#8f3f71",
            "#79740e",
            "#b57614",
            "#9d0006",
            "#af3a03",
            "#8f3f71",
            "#f2e5bc",
            "#fbf1c7",
            "#af3a03",
            "#8f3f71",
            "#af3a03",
            "#bdae93",
            "#af3a03",
        ),
        "onedark" => make_theme(
            "onedark", "One Dark", "dark", "#282c34", "#3e4451", "#21252b", "#abb2bf", "#5c6370",
            "#3e4451", "#3e4451", "#61afef", "#c678dd", "#98c379", "#e5c07b", "#e06c75", "#d19a66",
            "#c678dd", "#21252b", "#282c34", "#61afef", "#c678dd", "#61afef", "#3e4451", "#61afef",
        ),
        "onelight" => make_theme(
            "onelight",
            "One Light",
            "light",
            "#fafafa",
            "#eaeaeb",
            "#f0f0f0",
            "#383a42",
            "#a0a1a7",
            "#d3d3d4",
            "#e5e5e6",
            "#4078f2",
            "#a626a4",
            "#50a14f",
            "#c18401",
            "#e45649",
            "#986801",
            "#a626a4",
            "#f0f0f0",
            "#fafafa",
            "#4078f2",
            "#a626a4",
            "#4078f2",
            "#c8c8c8",
            "#4078f2",
        ),
        "solarized-dark" => make_theme(
            "solarized-dark",
            "Solarized Dark",
            "dark",
            "#002b36",
            "#073642",
            "#001e26",
            "#839496",
            "#586e75",
            "#073642",
            "#073642",
            "#268bd2",
            "#6c71c4",
            "#859900",
            "#b58900",
            "#dc322f",
            "#cb4b16",
            "#d33682",
            "#001e26",
            "#002b36",
            "#268bd2",
            "#6c71c4",
            "#268bd2",
            "#586e75",
            "#268bd2",
        ),
        "solarized-light" => make_theme(
            "solarized-light",
            "Solarized Light",
            "light",
            "#fdf6e3",
            "#eee8d5",
            "#f5efdc",
            "#657b83",
            "#93a1a1",
            "#eee8d5",
            "#eee8d5",
            "#268bd2",
            "#6c71c4",
            "#859900",
            "#b58900",
            "#dc322f",
            "#cb4b16",
            "#d33682",
            "#f5efdc",
            "#fdf6e3",
            "#268bd2",
            "#6c71c4",
            "#268bd2",
            "#93a1a1",
            "#268bd2",
        ),
        "rosepine" => make_theme(
            "rosepine",
            "Rosé Pine",
            "dark",
            "#191724",
            "#26233a",
            "#1f1d2e",
            "#e0def4",
            "#6e6a86",
            "#26233a",
            "#403d52",
            "#ebbcba",
            "#c4a7e7",
            "#9ccfd8",
            "#f6c177",
            "#eb6f92",
            "#f6c177",
            "#c4a7e7",
            "#1f1d2e",
            "#191724",
            "#ebbcba",
            "#c4a7e7",
            "#ebbcba",
            "#403d52",
            "#ebbcba",
        ),
        "rosepine-moon" => make_theme(
            "rosepine-moon",
            "Rosé Pine Moon",
            "dark",
            "#232136",
            "#2a273f",
            "#393552",
            "#e0def4",
            "#6e6a86",
            "#2a273f",
            "#44415a",
            "#ea9a97",
            "#c4a7e7",
            "#9ccfd8",
            "#f6c177",
            "#eb6f92",
            "#f6c177",
            "#c4a7e7",
            "#393552",
            "#232136",
            "#ea9a97",
            "#c4a7e7",
            "#ea9a97",
            "#44415a",
            "#ea9a97",
        ),
        "rosepine-dawn" => make_theme(
            "rosepine-dawn",
            "Rosé Pine Dawn",
            "light",
            "#faf4ed",
            "#f2e9e1",
            "#fffaf3",
            "#575279",
            "#9893a5",
            "#dfdad9",
            "#f2e9e1",
            "#d7827e",
            "#907aa9",
            "#56949f",
            "#ea9d34",
            "#b4637a",
            "#ea9d34",
            "#907aa9",
            "#fffaf3",
            "#faf4ed",
            "#d7827e",
            "#907aa9",
            "#d7827e",
            "#cecacd",
            "#d7827e",
        ),
        "kanagawa" => make_theme(
            "kanagawa", "Kanagawa", "dark", "#1f1f28", "#2a2a37", "#16161d", "#dcd7ba", "#727169",
            "#54546d", "#2d4f67", "#7e9cd8", "#957fb8", "#98bb6c", "#e6c384", "#ff5d62", "#ffa066",
            "#957fb8", "#16161d", "#1f1f28", "#7e9cd8", "#957fb8", "#7e9cd8", "#54546d", "#7e9cd8",
        ),
        "everforest-dark" => make_theme(
            "everforest-dark",
            "Everforest Dark",
            "dark",
            "#2d353b",
            "#3d484d",
            "#232a2e",
            "#d3c6aa",
            "#859289",
            "#475258",
            "#475258",
            "#a7c080",
            "#d699b6",
            "#a7c080",
            "#dbbc7f",
            "#e67e80",
            "#e69875",
            "#d699b6",
            "#232a2e",
            "#2d353b",
            "#a7c080",
            "#d699b6",
            "#a7c080",
            "#475258",
            "#a7c080",
        ),
        "everforest-light" => make_theme(
            "everforest-light",
            "Everforest Light",
            "light",
            "#fdf6e3",
            "#efebd4",
            "#f4f0d9",
            "#5c6a72",
            "#939f91",
            "#e1ddc9",
            "#e1ddc9",
            "#8da101",
            "#df69ba",
            "#8da101",
            "#dfa000",
            "#f85552",
            "#f57d26",
            "#df69ba",
            "#f4f0d9",
            "#fdf6e3",
            "#8da101",
            "#df69ba",
            "#8da101",
            "#d8d3ba",
            "#8da101",
        ),
        "monokai" => make_theme(
            "monokai",
            "Monokai Pro",
            "dark",
            "#2d2a2e",
            "#403e41",
            "#221f22",
            "#fcfcfa",
            "#727072",
            "#5b595c",
            "#5b595c",
            "#78dce8",
            "#ab9df2",
            "#a9dc76",
            "#ffd866",
            "#ff6188",
            "#fc9867",
            "#ab9df2",
            "#221f22",
            "#2d2a2e",
            "#78dce8",
            "#ab9df2",
            "#78dce8",
            "#5b595c",
            "#78dce8",
        ),
        "github-dark" => make_theme(
            "github-dark",
            "GitHub Dark",
            "dark",
            "#0d1117",
            "#161b22",
            "#010409",
            "#c9d1d9",
            "#8b949e",
            "#30363d",
            "#21262d",
            "#58a6ff",
            "#a371f7",
            "#3fb950",
            "#d29922",
            "#f85149",
            "#db6d28",
            "#a371f7",
            "#010409",
            "#0d1117",
            "#58a6ff",
            "#a371f7",
            "#58a6ff",
            "#30363d",
            "#58a6ff",
        ),
        "github-light" => make_theme(
            "github-light",
            "GitHub Light",
            "light",
            "#ffffff",
            "#f6f8fa",
            "#f0f0f0",
            "#24292f",
            "#57606a",
            "#d0d7de",
            "#f6f8fa",
            "#0969da",
            "#8250df",
            "#1a7f37",
            "#9a6700",
            "#cf222e",
            "#bc4c00",
            "#8250df",
            "#f0f0f0",
            "#ffffff",
            "#0969da",
            "#8250df",
            "#0969da",
            "#d0d7de",
            "#0969da",
        ),
        _ => return None,
    };
    Some(t)
}

/// Parses a built-in theme by key, falling back to `tokyonight-night` if unknown.
pub fn resolve_theme(key: &str) -> ParsedTheme {
    if let Some(t) = builtin_theme(key)
        && let Ok(parsed) = t.parse()
    {
        return parsed;
    }
    if let Some(default_t) = builtin_theme(DEFAULT_THEME)
        && let Ok(parsed) = default_t.parse()
    {
        return parsed;
    }
    // Fallback static colors if neither succeeded
    let fallback = Color::Rgb(26, 27, 38);
    ParsedTheme {
        key: DEFAULT_THEME.to_string(),
        name: "TokyoNight Night".to_string(),
        theme_type: "dark".to_string(),
        colors: ParsedColors {
            bg: fallback,
            bg_light: fallback,
            bg_dark: fallback,
            fg: Color::White,
            fg_dim: Color::Gray,
            border: fallback,
            highlight: Color::Blue,
            accent: Color::Cyan,
            accent_dim: Color::Magenta,
            healthy: Color::Green,
            warning: Color::Yellow,
            error: Color::Red,
            paused: Color::Yellow,
            inactive: Color::Gray,
            running: Color::Yellow,
            completed: Color::Green,
            failed: Color::Red,
            canceled: Color::Yellow,
            terminated: Color::Magenta,
            timed_out: Color::Red,
            header: fallback,
            menu: fallback,
            table_header: Color::Cyan,
            key: Color::Magenta,
            crumb: Color::Cyan,
            panel_border: Color::Blue,
            panel_title: Color::Cyan,
        },
        tags: ThemeColors {
            bg: "#1a1b26".to_string(),
            bg_light: "#24283b".to_string(),
            bg_dark: "#16161e".to_string(),
            fg: "#c0caf5".to_string(),
            fg_dim: "#565f89".to_string(),
            border: "#15161e".to_string(),
            highlight: "#283457".to_string(),
            accent: "#7aa2f7".to_string(),
            accent_dim: "#bb9af7".to_string(),
            healthy: "#9ece6a".to_string(),
            warning: "#e0af68".to_string(),
            error: "#f7768e".to_string(),
            paused: "#ff9e64".to_string(),
            inactive: "#565f89".to_string(),
            running: "#e0af68".to_string(),
            completed: "#9ece6a".to_string(),
            failed: "#f7768e".to_string(),
            canceled: "#ff9e64".to_string(),
            terminated: "#bb9af7".to_string(),
            timed_out: "#f7768e".to_string(),
            header: "#16161e".to_string(),
            menu: "#1a1b26".to_string(),
            table_header: "#7aa2f7".to_string(),
            key: "#bb9af7".to_string(),
            crumb: "#7aa2f7".to_string(),
            panel_border: "#283457".to_string(),
            panel_title: "#7aa2f7".to_string(),
        },
    }
}

/// Returns the next theme name in `THEME_NAMES` cyclically.
pub fn next_theme(current: &str) -> &'static str {
    let idx = THEME_NAMES
        .iter()
        .position(|&name| name == current)
        .map_or(0, |i| (i + 1) % THEME_NAMES.len());
    THEME_NAMES[idx]
}

/// Returns the previous theme name in `THEME_NAMES` cyclically.
pub fn prev_theme(current: &str) -> &'static str {
    let idx = THEME_NAMES
        .iter()
        .position(|&name| name == current)
        .map_or(0, |i| (i + THEME_NAMES.len() - 1) % THEME_NAMES.len());
    THEME_NAMES[idx]
}
