//! Adaptable configuration (`~/.config/nullg/bar.toml`) for `nullg-bar`.
//!
//! Zero external TOML parser dependencies: parses clean `key = value` and
//! `key = ["a", "b"]` lines fail-safely, clamping every layout scalar via
//! Lean-4-verified `shell-policy-core`.

use shell_policy_core::{
    clamp_bar_height, DEFAULT_NOTCH_HEIGHT_LOGICAL, MAX_WIDGETS_PER_WING,
};
use std::path::PathBuf;

/// Adaptable widget catalog that can be freely arranged on either bar wing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WidgetKind {
    Menu,
    Workspaces,
    Title,
    Internet,
    Mic,
    Volume,
    Battery,
    Brightness,
    Clock,
}

impl WidgetKind {
    /// Parse a widget slug from `bar.toml` (case-insensitive).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "menu" | "nullg" | "launcher" => Some(Self::Menu),
            "workspaces" | "workspace" | "ws" => Some(Self::Workspaces),
            "title" | "window" | "app" => Some(Self::Title),
            "internet" | "network" | "net" | "wifi" => Some(Self::Internet),
            "mic" | "microphone" | "input" => Some(Self::Mic),
            "volume" | "audio" | "speakers" | "speaker" => Some(Self::Volume),
            "battery" | "power" | "bat" => Some(Self::Battery),
            "brightness" | "backlight" => Some(Self::Brightness),
            "clock" | "time" | "date" => Some(Self::Clock),
            _ => None,
        }
    }
}

/// Clock display style.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockFormat {
    Hour12,
    Hour24,
}

/// ARGB8888 OLED palette for the Action Bar and interactive dropdown menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BarPalette {
    pub bg: u32,
    pub border: u32,
    pub pill_bg: u32,
    pub pill_hover: u32,
    pub pill_active: u32,
    pub text: u32,
    pub text_muted: u32,
    pub accent: u32,
    pub warn: u32,
    pub danger: u32,
    pub ok: u32,
}

impl Default for BarPalette {
    fn default() -> Self {
        Self {
            bg: 0xFF00_0000,
            border: 0xFF15_1820,
            pill_bg: 0xFF0D_1017,
            pill_hover: 0xFF17_1C28,
            pill_active: 0xFF1C_2436,
            text: 0xFFE6_EBF5,
            text_muted: 0xFF7D_889C,
            accent: 0xFF38_BDF8,
            warn: 0xFFF5_9E0B,
            danger: 0xFFEF_4444,
            ok: 0xFF10_B981,
        }
    }
}

/// Full adaptable configuration for `nullg-bar`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BarConfig {
    pub height: u32,
    pub notch_width: u32,
    pub notch_pad: u32,
    pub edge_pad: u32,
    pub widget_gap: u32,
    pub left_widgets: Vec<WidgetKind>,
    pub right_widgets: Vec<WidgetKind>,
    pub clock_format: ClockFormat,
    pub show_date: bool,
    pub palette: BarPalette,
    pub menu_label: String,
    pub font_path: String,
}

impl Default for BarConfig {
    fn default() -> Self {
        Self {
            height: DEFAULT_NOTCH_HEIGHT_LOGICAL,
            notch_width: 220,
            notch_pad: 12,
            edge_pad: 10,
            widget_gap: 8,
            left_widgets: vec![WidgetKind::Menu, WidgetKind::Workspaces],
            right_widgets: vec![
                WidgetKind::Internet,
                WidgetKind::Mic,
                WidgetKind::Volume,
                WidgetKind::Battery,
                WidgetKind::Clock,
            ],
            clock_format: ClockFormat::Hour12,
            show_date: true,
            palette: BarPalette::default(),
            menu_label: String::new(),
            font_path: "/usr/share/fonts/Adwaita/AdwaitaSans-Regular.ttf".to_string(),
        }
    }
}

/// Parse `#RRGGBB` or `#AARRGGBB` into an `ARGB8888` `u32`.
#[must_use]
pub fn parse_hex_color(raw: &str) -> Option<u32> {
    let s = raw.trim().trim_matches('"').trim_matches('\'');
    let hex = s.strip_prefix('#').unwrap_or(s);
    match hex.len() {
        6 => u32::from_str_radix(hex, 16).ok().map(|rgb| 0xFF00_0000 | rgb),
        8 => u32::from_str_radix(hex, 16).ok(),
        _ => None,
    }
}

fn strip_inline_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut quote_ch = '\0';
    for (idx, ch) in line.char_indices() {
        if in_quotes {
            if ch == quote_ch {
                in_quotes = false;
            }
        } else if ch == '"' || ch == '\'' {
            in_quotes = true;
            quote_ch = ch;
        } else if ch == '#' {
            return &line[..idx];
        }
    }
    line
}

fn parse_string_val(raw: &str) -> String {
    let t = raw.trim();
    if (t.starts_with('"') && t.ends_with('"') && t.len() >= 2)
        || (t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2)
    {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

fn parse_widget_list(raw: &str) -> Vec<WidgetKind> {
    let inner = raw.trim().trim_start_matches('[').trim_end_matches(']');
    let mut out = Vec::new();
    for part in inner.split(',') {
        let token = parse_string_val(part);
        if token.is_empty() {
            continue;
        }
        if let Some(kind) = WidgetKind::parse(&token) {
            if out.len() < MAX_WIDGETS_PER_WING as usize {
                out.push(kind);
            }
        }
    }
    out
}

impl BarConfig {
    /// Parse `bar.toml` contents layered on top of defaults.
    #[must_use]
    pub fn parse_toml(content: &str) -> Self {
        let mut cfg = Self::default();
        for raw_line in content.lines() {
            let line = strip_inline_comment(raw_line).trim();
            if line.is_empty() || line.starts_with('[') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let key = k.trim();
            let val = v.trim();
            match key {
                "height" => {
                    if let Ok(n) = val.parse::<u32>() {
                        cfg.height = clamp_bar_height(n);
                    }
                }
                "notch_width" => {
                    if let Ok(n) = val.parse::<u32>() {
                        cfg.notch_width = n.min(600);
                    }
                }
                "notch_pad" => {
                    if let Ok(n) = val.parse::<u32>() {
                        cfg.notch_pad = n.min(64);
                    }
                }
                "edge_pad" => {
                    if let Ok(n) = val.parse::<u32>() {
                        cfg.edge_pad = n.min(48);
                    }
                }
                "widget_gap" => {
                    if let Ok(n) = val.parse::<u32>() {
                        cfg.widget_gap = n.min(32);
                    }
                }
                "left_widgets" => {
                    cfg.left_widgets = parse_widget_list(val);
                }
                "right_widgets" => {
                    cfg.right_widgets = parse_widget_list(val);
                }
                "clock_format" => {
                    let s = parse_string_val(val);
                    cfg.clock_format = match s.to_ascii_lowercase().as_str() {
                        "24h" | "24" => ClockFormat::Hour24,
                        _ => ClockFormat::Hour12,
                    };
                }
                "show_date" => {
                    cfg.show_date = val.eq_ignore_ascii_case("true");
                }
                "bg_color" => {
                    if let Some(c) = parse_hex_color(val) {
                        cfg.palette.bg = c;
                    }
                }
                "border_color" => {
                    if let Some(c) = parse_hex_color(val) {
                        cfg.palette.border = c;
                    }
                }
                "pill_bg" => {
                    if let Some(c) = parse_hex_color(val) {
                        cfg.palette.pill_bg = c;
                    }
                }
                "pill_hover" => {
                    if let Some(c) = parse_hex_color(val) {
                        cfg.palette.pill_hover = c;
                    }
                }
                "pill_active" => {
                    if let Some(c) = parse_hex_color(val) {
                        cfg.palette.pill_active = c;
                    }
                }
                "text_color" => {
                    if let Some(c) = parse_hex_color(val) {
                        cfg.palette.text = c;
                    }
                }
                "text_muted" => {
                    if let Some(c) = parse_hex_color(val) {
                        cfg.palette.text_muted = c;
                    }
                }
                "accent_color" => {
                    if let Some(c) = parse_hex_color(val) {
                        cfg.palette.accent = c;
                    }
                }
                "warn_color" => {
                    if let Some(c) = parse_hex_color(val) {
                        cfg.palette.warn = c;
                    }
                }
                "danger_color" => {
                    if let Some(c) = parse_hex_color(val) {
                        cfg.palette.danger = c;
                    }
                }
                "ok_color" => {
                    if let Some(c) = parse_hex_color(val) {
                        cfg.palette.ok = c;
                    }
                }
                "menu_label" => {
                    cfg.menu_label = parse_string_val(val).chars().take(16).collect();
                }
                "font_path" => {
                    let s = parse_string_val(val);
                    if !s.is_empty() {
                        cfg.font_path = s;
                    }
                }
                _ => {}
            }
        }
        cfg
    }

    /// Resolve the default user config path (`~/.config/nullg/bar.toml`).
    #[must_use]
    pub fn default_user_path() -> Option<PathBuf> {
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
            if !xdg.trim().is_empty() {
                return Some(PathBuf::from(xdg).join("nullg").join("bar.toml"));
            }
        }
        std::env::var("HOME")
            .ok()
            .filter(|h| !h.trim().is_empty())
            .map(|h| PathBuf::from(h).join(".config").join("nullg").join("bar.toml"))
    }

    /// Load config from `explicit_path`, user `~/.config/nullg/bar.toml`, or
    /// system `/usr/share/nullg/bar.toml`, falling back cleanly to `Default`.
    #[must_use]
    pub fn load_with_fallback(explicit_path: Option<&PathBuf>) -> (Self, Option<PathBuf>) {
        if let Some(p) = explicit_path {
            if let Ok(text) = std::fs::read_to_string(p) {
                return (Self::parse_toml(&text), Some(p.clone()));
            }
            return (Self::default(), Some(p.clone()));
        }
        if let Some(user_path) = Self::default_user_path() {
            if let Ok(text) = std::fs::read_to_string(&user_path) {
                return (Self::parse_toml(&text), Some(user_path));
            }
        }
        let sys_path = PathBuf::from("/usr/share/nullg/bar.toml");
        if let Ok(text) = std::fs::read_to_string(&sys_path) {
            return (Self::parse_toml(&text), Some(sys_path));
        }
        (Self::default(), Self::default_user_path())
    }
}
