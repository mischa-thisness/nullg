//! Adaptable Action Bar layout & click hit-testing (`#[forbid(unsafe_code)]`).
//!
//! Every widget rectangle and interactive action dispatch flows directly through
//! the Charon + Aeneas -> Lean 4 verified `shell-policy-core` allocator and
//! authorization gate.

use crate::config::{BarConfig, WidgetKind};
use crate::telemetry::{BarTelemetry, NetKind};
use shell_policy_core::{
    authorize_bar_action, compute_bar_geometry, hit_test_rect, place_left_widget,
    place_right_widget, ActionDecision, ActionRequest, AllowedApp, BarGeometry, ShellAction,
    WidgetRect, MAX_WORKSPACE_INDEX,
};

/// Logical geometry of a single placed interactive element on the Action Bar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlacedWidget {
    pub id: WidgetId,
    pub rect: WidgetRect,
    pub label: String,
    pub active: bool,
    pub click_action: ActionRequest,
    pub scroll_up_action: Option<ActionRequest>,
    pub scroll_down_action: Option<ActionRequest>,
}

/// Unique identity for rendering & hover-state tracking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WidgetId {
    Menu,
    Workspace(u32),
    Title,
    Internet,
    Mic,
    Volume,
    Battery,
    Brightness,
    Clock,
}

/// Complete computed bar layout for a single output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BarLayout {
    pub geometry: BarGeometry,
    pub widgets: Vec<PlacedWidget>,
}

/// Reboot target qualifier for `ShellAction::RebootSystem` menu rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RebootTarget {
    #[default]
    Default,
    MacOs,
}

/// Single interactive row in the `∅` dropdown Action Menu popup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MenuEntry {
    pub label: String,
    pub shortcut: String,
    pub divider_before: bool,
    pub destructive: bool,
    pub action: ActionRequest,
    pub reboot_target: RebootTarget,
    pub rect: WidgetRect,
}

/// Complete logical layout for the `∅` dropdown popup surface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MenuPopupLayout {
    pub width: u32,
    pub height: u32,
    pub entries: Vec<MenuEntry>,
}

/// Helper to construct an `ActionRequest` concisely.
#[must_use]
pub const fn make_action(
    action: ShellAction,
    app: AllowedApp,
    workspace_index: u32,
    step_delta: i32,
) -> ActionRequest {
    ActionRequest {
        action,
        app,
        workspace_index,
        step_delta,
    }
}

/// Estimate logical text width calibrated to 12–12.5 pt `AdwaitaSans-Regular`
/// so pill padding stays symmetrically balanced while remaining deterministic.
#[must_use]
pub fn estimate_text_width(text: &str) -> u32 {
    let mut tenths = 0u32;
    for ch in text.chars() {
        let w = match ch {
            ' ' => 36,
            'i' | 'l' | 'I' | ':' | '.' | ',' | '|' => 34,
            '1' | 't' | 'f' | 'r' | 'j' => 48,
            'm' | 'w' | 'M' | 'W' => 102,
            '%' => 98,
            'A'..='Z' => 80,
            '0'..='9' => 70,
            _ => 66,
        };
        tenths = tenths.saturating_add(w);
    }
    tenths.div_ceil(10)
}

/// Format the concise label for the Internet widget.
#[must_use]
pub fn format_net_label(net: &NetKind) -> String {
    match net {
        NetKind::Ethernet { .. } => "ETH".to_string(),
        NetKind::Wifi { ssid, .. } => {
            if ssid.is_empty() {
                "Wi-Fi".to_string()
            } else {
                let mut s: String = ssid.chars().take(14).collect();
                if ssid.chars().count() > 14 {
                    s.push('…');
                }
                s
            }
        }
        NetKind::Offline => "Offline".to_string(),
    }
}

/// Format the concise label for the Volume widget.
#[must_use]
pub fn format_volume_label(pct: u32, muted: bool) -> String {
    if muted {
        "Muted".to_string()
    } else {
        format!("{pct}%")
    }
}

/// Format the concise label for the Battery widget.
#[must_use]
pub fn format_battery_label(pct: u32, charging: bool) -> String {
    if charging {
        format!("{pct}%+")
    } else {
        format!("{pct}%")
    }
}

struct WidgetSpec {
    id: WidgetId,
    width: u32,
    label: String,
    active: bool,
    click_action: ActionRequest,
    scroll_up: Option<ActionRequest>,
    scroll_down: Option<ActionRequest>,
}

fn build_single_widget_spec(
    kind: WidgetKind,
    cfg: &BarConfig,
    tel: &BarTelemetry,
    menu_open: bool,
) -> Option<WidgetSpec> {
    match kind {
        WidgetKind::Menu => {
            let label = cfg.menu_label.clone();
            let width = if label.is_empty() {
                34
            } else {
                (34 + estimate_text_width(&label) + 8).min(140)
            };
            Some(WidgetSpec {
                id: WidgetId::Menu,
                width,
                label,
                active: menu_open,
                click_action: make_action(ShellAction::ToggleMenu, AllowedApp::Antigravity, 0, 0),
                scroll_up: None,
                scroll_down: None,
            })
        }
        WidgetKind::Workspaces => None, // Expanded per workspace in compute_bar_layout
        WidgetKind::Title => {
            let trimmed: String = tel.focused_title.chars().take(28).collect();
            if trimmed.is_empty() {
                return None;
            }
            let width = (estimate_text_width(&trimmed) + 20).clamp(64, 240);
            Some(WidgetSpec {
                id: WidgetId::Title,
                width,
                label: trimmed,
                active: false,
                click_action: make_action(ShellAction::NoOp, AllowedApp::Antigravity, 0, 0),
                scroll_up: None,
                scroll_down: None,
            })
        }
        WidgetKind::Internet => {
            let label = format_net_label(&tel.net);
            let width = (27 + estimate_text_width(&label) + 10).clamp(54, 152);
            Some(WidgetSpec {
                id: WidgetId::Internet,
                width,
                label,
                active: !matches!(tel.net, NetKind::Offline),
                click_action: make_action(
                    ShellAction::ToggleNetworkPopup,
                    AllowedApp::Antigravity,
                    0,
                    0,
                ),
                scroll_up: None,
                scroll_down: None,
            })
        }
        WidgetKind::Mic => {
            let label = if tel.audio.mic_muted {
                "Off".to_string()
            } else {
                String::new()
            };
            let width = if label.is_empty() { 32 } else { 54 };
            Some(WidgetSpec {
                id: WidgetId::Mic,
                width,
                label,
                active: !tel.audio.mic_muted,
                click_action: make_action(ShellAction::ToggleMicMute, AllowedApp::Antigravity, 0, 0),
                scroll_up: None,
                scroll_down: None,
            })
        }
        WidgetKind::Volume => {
            let label = format_volume_label(tel.audio.speaker_pct, tel.audio.speaker_muted);
            let width = (27 + estimate_text_width(&label) + 10).clamp(58, 92);
            Some(WidgetSpec {
                id: WidgetId::Volume,
                width,
                label,
                active: !tel.audio.speaker_muted,
                click_action: make_action(
                    ShellAction::ToggleSpeakerMute,
                    AllowedApp::Antigravity,
                    0,
                    0,
                ),
                scroll_up: Some(make_action(
                    ShellAction::AdjustSpeakerVolume,
                    AllowedApp::Antigravity,
                    0,
                    5,
                )),
                scroll_down: Some(make_action(
                    ShellAction::AdjustSpeakerVolume,
                    AllowedApp::Antigravity,
                    0,
                    -5,
                )),
            })
        }
        WidgetKind::Battery => {
            if !tel.battery.present {
                return None;
            }
            let label = format_battery_label(tel.battery.pct, tel.battery.charging);
            let width = (34 + estimate_text_width(&label) + 10).clamp(68, 98);
            Some(WidgetSpec {
                id: WidgetId::Battery,
                width,
                label,
                active: tel.battery.charging || tel.battery.ac_online,
                click_action: make_action(ShellAction::NoOp, AllowedApp::Antigravity, 0, 0),
                scroll_up: None,
                scroll_down: None,
            })
        }
        WidgetKind::Brightness => {
            let label = format!("{}%", tel.brightness_pct);
            let width = (26 + estimate_text_width(&label) + 10).clamp(64, 88);
            Some(WidgetSpec {
                id: WidgetId::Brightness,
                width,
                label,
                active: true,
                click_action: make_action(ShellAction::NoOp, AllowedApp::Antigravity, 0, 0),
                scroll_up: Some(make_action(
                    ShellAction::AdjustBrightness,
                    AllowedApp::Antigravity,
                    0,
                    5,
                )),
                scroll_down: Some(make_action(
                    ShellAction::AdjustBrightness,
                    AllowedApp::Antigravity,
                    0,
                    -5,
                )),
            })
        }
        WidgetKind::Clock => {
            let label = tel.clock_text.clone();
            let width = (estimate_text_width(&label) + 18).clamp(64, 220);
            Some(WidgetSpec {
                id: WidgetId::Clock,
                width,
                label,
                active: false,
                click_action: make_action(ShellAction::NoOp, AllowedApp::Antigravity, 0, 0),
                scroll_up: None,
                scroll_down: None,
            })
        }
    }
}

/// Compute the full notch-safe Action Bar layout for `output_width`, `scale`,
/// `has_notch`, current adaptable `cfg`, and live `tel`.
#[must_use]
pub fn compute_bar_layout(
    output_width: u32,
    scale: u32,
    has_notch: bool,
    cfg: &BarConfig,
    tel: &BarTelemetry,
    menu_open: bool,
) -> BarLayout {
    let geometry = compute_bar_geometry(
        output_width,
        cfg.height,
        scale,
        has_notch,
        cfg.notch_width,
        cfg.notch_pad,
    );
    let mut widgets = Vec::new();

    // --- Left wing (left-to-right up to geometry.left_limit) ---
    let mut left_cursor = cfg.edge_pad.min(geometry.left_limit);
    for &kind in &cfg.left_widgets {
        if kind == WidgetKind::Workspaces {
            let mut ws_list: Vec<_> = tel
                .workspaces
                .iter()
                .filter(|w| w.idx >= 1 && w.idx <= MAX_WORKSPACE_INDEX)
                .collect();
            if ws_list.is_empty() {
                continue;
            }
            ws_list.sort_by_key(|w| w.idx);
            let total = ws_list.len();
            for (i, ws) in ws_list.into_iter().enumerate() {
                let label = ws
                    .name
                    .clone()
                    .unwrap_or_else(|| ws.idx.to_string());
                let w = (estimate_text_width(&label) + 18).clamp(28, 72);
                let gap = if i + 1 < total { 4 } else { cfg.widget_gap };
                let placed = place_left_widget(
                    left_cursor,
                    geometry.left_limit,
                    geometry.bar_height,
                    w,
                    gap,
                );
                if placed.placed {
                    left_cursor = placed.next_cursor;
                    widgets.push(PlacedWidget {
                        id: WidgetId::Workspace(ws.idx),
                        rect: placed.rect,
                        label,
                        active: ws.is_focused || ws.is_active,
                        click_action: make_action(
                            ShellAction::FocusWorkspace,
                            AllowedApp::Antigravity,
                            ws.idx,
                            0,
                        ),
                        scroll_up_action: None,
                        scroll_down_action: None,
                    });
                }
            }
            continue;
        }

        if let Some(spec) = build_single_widget_spec(kind, cfg, tel, menu_open) {
            let placed = place_left_widget(
                left_cursor,
                geometry.left_limit,
                geometry.bar_height,
                spec.width,
                cfg.widget_gap,
            );
            if placed.placed {
                left_cursor = placed.next_cursor;
                widgets.push(PlacedWidget {
                    id: spec.id,
                    rect: placed.rect,
                    label: spec.label,
                    active: spec.active,
                    click_action: spec.click_action,
                    scroll_up_action: spec.scroll_up,
                    scroll_down_action: spec.scroll_down,
                });
            }
        }
    }

    // --- Right wing (right-to-left from output_width - edge_pad down to geometry.right_start) ---
    let mut right_cursor = geometry
        .output_width
        .saturating_sub(cfg.edge_pad)
        .max(geometry.right_start);
    let mut right_placed = Vec::new();
    for &kind in cfg.right_widgets.iter().rev() {
        if kind == WidgetKind::Workspaces {
            continue;
        }
        if let Some(spec) = build_single_widget_spec(kind, cfg, tel, menu_open) {
            let placed = place_right_widget(
                right_cursor,
                geometry.right_start,
                geometry.output_width,
                geometry.bar_height,
                spec.width,
                cfg.widget_gap,
            );
            if placed.placed {
                right_cursor = placed.next_cursor;
                right_placed.push(PlacedWidget {
                    id: spec.id,
                    rect: placed.rect,
                    label: spec.label,
                    active: spec.active,
                    click_action: spec.click_action,
                    scroll_up_action: spec.scroll_up,
                    scroll_down_action: spec.scroll_down,
                });
            }
        }
    }
    right_placed.reverse();
    widgets.extend(right_placed);

    BarLayout { geometry, widgets }
}

/// Hit-test a logical pointer coordinate `(px, py)` on the Action Bar.
#[must_use]
pub fn hit_test_bar(layout: &BarLayout, px: u32, py: u32) -> Option<&PlacedWidget> {
    layout
        .widgets
        .iter()
        .find(|w| hit_test_rect(w.rect, px, py))
}

/// Build the layout for the interactive `∅` dropdown Action Menu popup.
#[must_use]
pub fn compute_menu_popup_layout() -> MenuPopupLayout {
    let width = 236u32;
    let pad_x = 8u32;
    let row_h = 30u32;
    let mut y = 8u32;

    let specs: [(&str, &str, bool, bool, ActionRequest, RebootTarget); 9] = [
        (
            "Antigravity",
            "Mod+A",
            false,
            false,
            make_action(ShellAction::LaunchApp, AllowedApp::Antigravity, 0, 0),
            RebootTarget::Default,
        ),
        (
            "Chromium",
            "Mod+B",
            false,
            false,
            make_action(ShellAction::LaunchApp, AllowedApp::Chromium, 0, 0),
            RebootTarget::Default,
        ),
        (
            "Terminal",
            "Mod+T",
            false,
            false,
            make_action(ShellAction::LaunchApp, AllowedApp::Terminal, 0, 0),
            RebootTarget::Default,
        ),
        (
            "Lock Screen",
            "Mod+Esc",
            true,
            false,
            make_action(ShellAction::LockSession, AllowedApp::Antigravity, 0, 0),
            RebootTarget::Default,
        ),
        (
            "Sleep",
            "",
            false,
            false,
            make_action(ShellAction::SuspendSession, AllowedApp::Antigravity, 0, 0),
            RebootTarget::Default,
        ),
        (
            "Reboot",
            "",
            false,
            false,
            make_action(ShellAction::RebootSystem, AllowedApp::Antigravity, 0, 0),
            RebootTarget::Default,
        ),
        (
            "Reboot to macOS",
            "",
            false,
            false,
            make_action(ShellAction::RebootSystem, AllowedApp::Antigravity, 0, 0),
            RebootTarget::MacOs,
        ),
        (
            "Power Off",
            "",
            false,
            true,
            make_action(ShellAction::PowerOffSystem, AllowedApp::Antigravity, 0, 0),
            RebootTarget::Default,
        ),
        (
            "Reload Bar Config",
            "",
            true,
            false,
            make_action(ShellAction::ReloadConfig, AllowedApp::Antigravity, 0, 0),
            RebootTarget::Default,
        ),
    ];

    let mut entries = Vec::with_capacity(specs.len());
    for (label, shortcut, divider_before, destructive, action, reboot_target) in specs {
        if divider_before {
            y += 9;
        }
        let rect = WidgetRect {
            x0: pad_x,
            y0: y,
            x1: width - pad_x,
            y1: y + row_h,
        };
        entries.push(MenuEntry {
            label: label.to_string(),
            shortcut: shortcut.to_string(),
            divider_before,
            destructive,
            action,
            reboot_target,
            rect,
        });
        y += row_h + 2;
    }

    MenuPopupLayout {
        width,
        height: y + 6,
        entries,
    }
}

/// Hit-test a logical pointer coordinate `(px, py)` inside the `∅` dropdown popup.
#[must_use]
pub fn hit_test_menu(menu: &MenuPopupLayout, px: u32, py: u32) -> Option<(usize, &MenuEntry)> {
    menu.entries
        .iter()
        .enumerate()
        .find(|(_, e)| hit_test_rect(e.rect, px, py))
}

/// Gate an Action Bar or Menu click through Lean-4-verified `shell-policy-core`.
#[must_use]
pub fn check_action_allowed(req: ActionRequest, session_locked: bool) -> bool {
    authorize_bar_action(req, session_locked) == ActionDecision::Allow
}
