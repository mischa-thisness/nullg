//! Live system telemetry & pure parsers (`#[forbid(unsafe_code)]`) for `nullg-bar`.
//!
//! Reads:
//! - Workspaces & focused window title from `niri` JSON IPC,
//! - Internet connectivity (Ethernet vs Wi-Fi + SSID + signal %) from `/proc/net/route`,
//!   `/sys/class/net`, `/proc/net/wireless`, and `iw dev <iface> link`,
//! - Media / Speakers & Microphone state from `wpctl` (WirePlumber / PipeWire),
//! - Battery % / AC status from `/sys/class/power_supply/*` (`macsmc-battery` / `macsmc-ac`),
//! - Display brightness from `/sys/class/backlight/*` (`apple-panel-bl`),
//! - Clock string in local time (`12h` / `24h`).

use shell_policy_core::{clamp_battery_pct, clamp_brightness_pct, clamp_volume_pct};

/// Single `niri` workspace summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceInfo {
    pub id: u64,
    pub idx: u32,
    pub name: Option<String>,
    pub output: Option<String>,
    pub is_focused: bool,
    pub is_active: bool,
    pub has_window: bool,
}

/// Active internet link type for the Internet Action Bar widget.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetKind {
    Ethernet { iface: String },
    Wifi {
        iface: String,
        ssid: String,
        signal_pct: u32,
    },
    Offline,
}

/// Speaker + Microphone state for the Media widgets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudioState {
    pub speaker_pct: u32,
    pub speaker_muted: bool,
    pub headphones_active: bool,
    pub mic_pct: u32,
    pub mic_muted: bool,
}

impl Default for AudioState {
    fn default() -> Self {
        Self {
            speaker_pct: 50,
            speaker_muted: false,
            headphones_active: false,
            mic_pct: 100,
            mic_muted: false,
        }
    }
}

/// Battery & AC state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatteryState {
    pub present: bool,
    pub pct: u32,
    pub charging: bool,
    pub full: bool,
    pub ac_online: bool,
}

impl Default for BatteryState {
    fn default() -> Self {
        Self {
            present: false,
            pct: 100,
            charging: false,
            full: true,
            ac_online: true,
        }
    }
}

/// Full live telemetry snapshot rendered by `nullg-bar`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BarTelemetry {
    pub workspaces: Vec<WorkspaceInfo>,
    pub focused_title: String,
    pub net: NetKind,
    pub audio: AudioState,
    pub battery: BatteryState,
    pub brightness_pct: u32,
    pub clock_text: String,
    pub active_gen: String,
}

impl Default for BarTelemetry {
    fn default() -> Self {
        Self {
            workspaces: vec![WorkspaceInfo {
                id: 1,
                idx: 1,
                name: None,
                output: Some("eDP-1".to_string()),
                is_focused: true,
                is_active: true,
                has_window: true,
            }],
            focused_title: "Antigravity".to_string(),
            net: NetKind::Offline,
            audio: AudioState::default(),
            battery: BatteryState::default(),
            brightness_pct: 50,
            clock_text: "00:00".to_string(),
            active_gen: String::new(),
        }
    }
}

/// Parse `wpctl get-volume` output (`"Volume: 0.70"` or `"Volume: 0.70 [MUTED]"`).
#[must_use]
pub fn parse_wpctl_volume(output: &str) -> Option<(u32, bool)> {
    let trimmed = output.trim();
    let rest = trimmed.strip_prefix("Volume:")?.trim();
    let muted = rest.contains("[MUTED]");
    let num_str = rest.split_whitespace().next()?;
    let val = num_str.parse::<f32>().ok()?;
    if !val.is_finite() || val < 0.0 {
        return Some((0, muted));
    }
    let pct = (val * 100.0 + 0.5) as u32;
    Some((clamp_volume_pct(pct), muted))
}

/// Detect whether the active default PipeWire audio sink is headphones from `wpctl status`.
#[must_use]
pub fn parse_wpctl_headphones(status_output: &str) -> bool {
    let mut in_sinks = false;
    for line in status_output.lines() {
        let trimmed = line.trim();
        if trimmed.contains("Sinks:") {
            in_sinks = true;
            continue;
        }
        if in_sinks
            && (trimmed.contains("Sources:")
                || trimmed.contains("Filters:")
                || trimmed.contains("Streams:")
                || trimmed.starts_with("Video"))
        {
            break;
        }
        if in_sinks && trimmed.contains('*') {
            let lower = trimmed.to_ascii_lowercase();
            return lower.contains("headphone")
                || lower.contains("airpods")
                || lower.contains("bluetooth")
                || lower.contains("earbud")
                || lower.contains("headset");
        }
    }
    false
}

/// Parse `/proc/net/route` and return default-route interfaces ordered by lowest metric.
#[must_use]
pub fn parse_proc_net_default_routes(content: &str) -> Vec<(String, u32)> {
    let mut routes: Vec<(String, u32)> = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 {
            continue;
        }
        let iface = cols[0];
        let dest = cols[1];
        let flags = u32::from_str_radix(cols[3], 16).unwrap_or(0);
        let metric = cols[6].parse::<u32>().unwrap_or(u32::MAX);
        // RTF_UP = 0x1, default route has destination 00000000
        if dest == "00000000" && (flags & 0x1) != 0 && iface != "lo" {
            routes.push((iface.to_string(), metric));
        }
    }
    routes.sort_by_key(|(_, m)| *m);
    routes
}

/// Convert Wi-Fi RSSI in dBm (`-90..-30`) to a clamped `0..=100` percentage.
#[must_use]
pub fn rssi_dbm_to_pct(dbm: i32) -> u32 {
    if dbm <= -90 {
        0
    } else if dbm >= -40 {
        100
    } else {
        ((dbm + 90) * 2) as u32
    }
}

/// Parse `iw dev <iface> link` output into `(ssid, signal_pct)`.
#[must_use]
pub fn parse_iw_link(output: &str) -> Option<(String, u32)> {
    if output.contains("Not connected") {
        return None;
    }
    let mut ssid = String::new();
    let mut signal_pct = 75u32;
    for line in output.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("SSID:") {
            ssid = rest.trim().to_string();
        } else if let Some(rest) = t.strip_prefix("signal:") {
            if let Some(tok) = rest.split_whitespace().next() {
                if let Ok(dbm) = tok.parse::<i32>() {
                    signal_pct = rssi_dbm_to_pct(dbm);
                }
            }
        }
    }
    if ssid.is_empty() {
        None
    } else {
        Some((ssid, signal_pct))
    }
}

/// Parse `/proc/net/wireless` signal dBm for `iface`.
#[must_use]
pub fn parse_proc_net_wireless_pct(content: &str, iface: &str) -> Option<u32> {
    for line in content.lines().skip(2) {
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        if name.trim() != iface {
            continue;
        }
        let cols: Vec<&str> = rest.split_whitespace().collect();
        if cols.len() >= 3 {
            let level = cols[2].trim_end_matches('.').parse::<i32>().ok()?;
            if level < 0 {
                return Some(rssi_dbm_to_pct(level));
            }
            let qual = cols[1].trim_end_matches('.').parse::<u32>().ok()?;
            return Some(((qual * 100) / 70).min(100));
        }
    }
    None
}

/// Parse a `niri msg -j workspaces` JSON array or `WorkspacesChanged` payload.
#[must_use]
pub fn parse_niri_workspaces_json(val: &serde_json::Value) -> Vec<WorkspaceInfo> {
    let arr = if let Some(a) = val.as_array() {
        a
    } else if let Some(a) = val
        .get("WorkspacesChanged")
        .and_then(|v| v.get("workspaces"))
        .and_then(|v| v.as_array())
    {
        a
    } else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for item in arr {
        let id = item.get("id").and_then(|v| v.as_u64()).unwrap_or(0);
        let idx = item.get("idx").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
        if idx == 0 {
            continue;
        }
        let name = item
            .get("name")
            .and_then(|v| v.as_str())
            .map(ToString::to_string);
        let output = item
            .get("output")
            .and_then(|v| v.as_str())
            .map(ToString::to_string);
        let is_focused = item
            .get("is_focused")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let is_active = item
            .get("is_active")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let has_window = item
            .get("active_window_id")
            .map(|v| !v.is_null())
            .unwrap_or(false);
        out.push(WorkspaceInfo {
            id,
            idx,
            name,
            output,
            is_focused,
            is_active,
            has_window,
        });
    }
    out.sort_by_key(|w| w.idx);
    out
}

/// Extract the focused window title from a `niri` windows JSON array or event.
#[must_use]
pub fn parse_niri_focused_title(val: &serde_json::Value) -> Option<String> {
    let arr = if let Some(a) = val.as_array() {
        a
    } else {
        val.get("WindowsChanged")
            .and_then(|v| v.get("windows"))
            .and_then(|v| v.as_array())?
    };
    for w in arr {
        if w.get("is_focused").and_then(|v| v.as_bool()).unwrap_or(false) {
            if let Some(title) = w.get("title").and_then(|v| v.as_str()) {
                return Some(title.to_string());
            }
        }
    }
    Some(String::new())
}

/// Normalize a battery reading from sysfs text values.
#[must_use]
pub fn build_battery_state(capacity_raw: u32, status_raw: &str, ac_online: bool) -> BatteryState {
    let st = status_raw.trim().to_ascii_lowercase();
    BatteryState {
        present: true,
        pct: clamp_battery_pct(capacity_raw),
        charging: st == "charging",
        full: st == "full" || st == "not charging",
        ac_online,
    }
}

/// Normalize a brightness reading from `(actual, max)` sysfs values.
#[must_use]
pub fn compute_brightness_pct(actual: u32, max_val: u32) -> u32 {
    if max_val == 0 {
        return 50;
    }
    let pct = ((u64::from(actual) * 100 + u64::from(max_val) / 2) / u64::from(max_val)) as u32;
    clamp_brightness_pct(pct)
}
