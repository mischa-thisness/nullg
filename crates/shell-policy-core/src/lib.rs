#![no_std]
#![forbid(unsafe_code)]
// Keep primitive comparisons and arithmetic explicit so Charon + Aeneas extract
// direct scalar inequalities rather than `Ord::clamp` / `Range::contains` traits.
#![allow(
    clippy::manual_range_contains,
    clippy::manual_clamp,
    clippy::implicit_saturating_sub
)]

//! NullG v3.2 `shell-policy-core` — Zero-dependency `#![no_std]` formally
//! verified desktop shell action-bar policy core.
//!
//! Governs:
//! 1. **Closed Non-Escalating Action Dispatch (`authorize_bar_action`):**
//!    Every interactive action bar trigger belongs to a closed enum of safe
//!    user-session / `logind` / Wayland actions — zero arbitrary shell strings,
//!    zero `NOPASSWD` escalation, and fail-closed denial while session-locked.
//! 2. **Hardware Safety Clamps (`step_volume_pct`, `step_brightness_pct`,
//!    `clamp_battery_pct`):** Caps audio volume at `100%` (`speakerguardd`
//!    ceiling) and floors backlight brightness at `1%` (prevents accidental
//!    blackout via bar clicks).
//! 3. **Notch-Safe Adaptable Layout & Unambiguous Hit-Testing
//!    (`compute_bar_geometry`, `place_left_widget`, `place_right_widget`,
//!    `hit_test_rect`, `rects_disjoint`):** Guarantees that any dynamic/adaptable
//!    sequence of widgets on either wing stays strictly inside `[0, W] x [0, H]`,
//!    never overlaps the Apple Silicon camera notch safe-zone `[notch_x0, notch_x1]`,
//!    never overlaps another placed widget, and keeps `exclusive_zone == bar_height`.
//! 4. **OOM Protection Bounds (`bar_oom_score_valid`):** Keeps `nullg-bar`
//!    protected above browser/Electron renderers (`-900..=-500`) without
//!    outranking the fail-closed lockscreen or compositor.
//!
//! Extracted directly to Lean 4 via pinned Charon + Aeneas
//! (`lean/Generated/ShellPolicyCore.lean`) and proved in
//! `lean/Proofs/ShellPolicyProofs.lean` with 0 `sorryAx`, 0 `Lean.ofReduceBool`,
//! and standard axioms only.

/// Native 16" MacBook Pro (`j516s`, `3456x2234` @ `scale=2`) camera-notch band
/// height in logical pixels (`74` physical px = `2234 - 2160`).
pub const DEFAULT_NOTCH_HEIGHT_LOGICAL: u32 = 37;

/// Minimum legal logical bar height (px).
pub const BAR_HEIGHT_MIN_LOGICAL: u32 = 24;

/// Maximum legal logical bar height (px).
pub const BAR_HEIGHT_MAX_LOGICAL: u32 = 64;

/// Minimum logical output width eligible for a centered notch cutout.
pub const MIN_NOTCH_OUTPUT_WIDTH: u32 = 640;

/// Minimum logical width preserved for EACH wing beside the center notch.
pub const MIN_WING_WIDTH_LOGICAL: u32 = 160;

/// Maximum logical output width supported by the layout solver (avoids overflow).
pub const MAX_OUTPUT_WIDTH_LOGICAL: u32 = 16_384;

/// Maximum integer output scale factor supported by NullG (`scale=2` on `j516s`).
pub const MAX_OUTPUT_SCALE: u32 = 4;

/// Maximum workspace index selectable directly from the Action Bar.
pub const MAX_WORKSPACE_INDEX: u32 = 9;

/// Maximum audio volume percentage (`speakerguardd` ceiling: never > 100%).
pub const VOLUME_MAX_PCT: u32 = 100;

/// Minimum display backlight percentage adjustable from the bar (never blacks out).
pub const BRIGHTNESS_MIN_PCT: u32 = 1;

/// Maximum display backlight percentage.
pub const BRIGHTNESS_MAX_PCT: u32 = 100;

/// Maximum per-click / per-scroll adjustment delta magnitude (percentage points).
pub const MAX_STEP_DELTA: i32 = 10;

/// Minimum permitted `OOMScoreAdjust` for `nullg-bar` (must not outrank lock/compositor).
pub const BAR_OOM_SCORE_MIN: i32 = -900;

/// Maximum permitted `OOMScoreAdjust` for `nullg-bar` (stays protected above renderers).
pub const BAR_OOM_SCORE_MAX: i32 = -500;

/// Maximum number of interactive widgets permitted on a single bar wing.
pub const MAX_WIDGETS_PER_WING: u32 = 16;

/// Closed allowlist of desktop applications launchable from the Action Bar menu.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub enum AllowedApp {
    Antigravity = 0,
    Chromium = 1,
    Terminal = 2,
}

/// Closed set of actions dispatchable by clicking or scrolling the Action Bar.
///
/// Notice the deliberate absence of any free-form shell command, `sudo`,
/// `bootctl`, `nftables`, or snapshot-mutation variant: privilege escalation
/// is structurally unrepresentable in the Action Bar dispatch layer.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub enum ShellAction {
    NoOp = 0,
    ToggleMenu = 1,
    LaunchApp = 2,
    FocusWorkspace = 3,
    LockSession = 4,
    SuspendSession = 5,
    RebootSystem = 6,
    PowerOffSystem = 7,
    ToggleSpeakerMute = 8,
    AdjustSpeakerVolume = 9,
    ToggleMicMute = 10,
    AdjustBrightness = 11,
    ToggleNetworkPopup = 12,
    ReloadConfig = 13,
}

/// Structured dispatch request evaluated by `authorize_bar_action`.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub struct ActionRequest {
    pub action: ShellAction,
    pub app: AllowedApp,
    pub workspace_index: u32,
    pub step_delta: i32,
}

/// Privilege boundary classification for an Action Bar request.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub enum PrivilegeClass {
    /// Purely local UI state change inside `nullg-bar`.
    UiLocal = 0,
    /// Unprivileged desktop-session IPC (`niri`, `wpctl`, `brightnessctl`, app spawn).
    UserSession = 1,
    /// Non-destructive `systemd-logind` session/power verb (lock/suspend/reboot/poweroff).
    LogindPower = 2,
    /// Root / ESP / firewall / snapshot mutation (NEVER produced by any `ShellAction`).
    ForbiddenPrivileged = 3,
}

/// Policy decision returned by `authorize_bar_action`.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub enum ActionDecision {
    Deny = 0,
    Allow = 1,
}

/// Computed logical geometry for a top-edge `zwlr_layer_shell_v1` Action Bar.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub struct BarGeometry {
    pub output_width: u32,
    pub bar_height: u32,
    pub exclusive_zone: u32,
    pub scale: u32,
    pub notch_x0: u32,
    pub notch_x1: u32,
    pub left_limit: u32,
    pub right_start: u32,
}

/// Logical axis-aligned rectangle `[x0, x1) x [y0, y1)` inside the Action Bar.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub struct WidgetRect {
    pub x0: u32,
    pub y0: u32,
    pub x1: u32,
    pub y1: u32,
}

/// Output of placing one adaptable widget on the left or right bar wing.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub struct PlacementResult {
    pub placed: bool,
    pub rect: WidgetRect,
    pub next_cursor: u32,
}

/// Classify the privilege boundary of any `ShellAction`.
///
/// Always maps into `{UiLocal, UserSession, LogindPower}` and NEVER returns
/// `PrivilegeClass::ForbiddenPrivileged`.
pub fn action_privilege_class(action: ShellAction) -> PrivilegeClass {
    match action {
        ShellAction::NoOp
        | ShellAction::ToggleMenu
        | ShellAction::ToggleNetworkPopup
        | ShellAction::ReloadConfig => PrivilegeClass::UiLocal,
        ShellAction::LaunchApp
        | ShellAction::FocusWorkspace
        | ShellAction::ToggleSpeakerMute
        | ShellAction::AdjustSpeakerVolume
        | ShellAction::ToggleMicMute
        | ShellAction::AdjustBrightness => PrivilegeClass::UserSession,
        ShellAction::LockSession
        | ShellAction::SuspendSession
        | ShellAction::RebootSystem
        | ShellAction::PowerOffSystem => PrivilegeClass::LogindPower,
    }
}

/// Decide whether an Action Bar request is authorized under the current session lock state.
///
/// Invariants:
/// - Fail-closed: when `session_locked` is `true`, EVERY request returns `Deny`.
/// - `NoOp` always returns `Deny`.
/// - `FocusWorkspace` requires `1 <= workspace_index <= MAX_WORKSPACE_INDEX`.
/// - `AdjustSpeakerVolume` and `AdjustBrightness` require `-MAX_STEP_DELTA <= step_delta <= MAX_STEP_DELTA`
///   and `step_delta != 0`.
pub fn authorize_bar_action(req: ActionRequest, session_locked: bool) -> ActionDecision {
    if session_locked {
        return ActionDecision::Deny;
    }

    match req.action {
        ShellAction::NoOp => ActionDecision::Deny,
        ShellAction::FocusWorkspace => {
            if req.workspace_index >= 1 && req.workspace_index <= MAX_WORKSPACE_INDEX {
                ActionDecision::Allow
            } else {
                ActionDecision::Deny
            }
        }
        ShellAction::AdjustSpeakerVolume | ShellAction::AdjustBrightness => {
            if req.step_delta >= -MAX_STEP_DELTA
                && req.step_delta <= MAX_STEP_DELTA
                && req.step_delta != 0
            {
                ActionDecision::Allow
            } else {
                ActionDecision::Deny
            }
        }
        ShellAction::ToggleMenu
        | ShellAction::LaunchApp
        | ShellAction::LockSession
        | ShellAction::SuspendSession
        | ShellAction::RebootSystem
        | ShellAction::PowerOffSystem
        | ShellAction::ToggleSpeakerMute
        | ShellAction::ToggleMicMute
        | ShellAction::ToggleNetworkPopup
        | ShellAction::ReloadConfig => ActionDecision::Allow,
    }
}

/// Validate `nullg-bar.service` `OOMScoreAdjust` bounds (`-900..=-500`).
pub fn bar_oom_score_valid(score: i32) -> bool {
    score >= BAR_OOM_SCORE_MIN && score <= BAR_OOM_SCORE_MAX
}

/// Clamp an audio volume percentage strictly into `0..=100` (`speakerguardd` ceiling).
pub fn clamp_volume_pct(pct: u32) -> u32 {
    if pct > VOLUME_MAX_PCT {
        VOLUME_MAX_PCT
    } else {
        pct
    }
}

/// Apply a signed delta to `current` speaker volume, clamping to `0..=100`.
pub fn step_volume_pct(current: u32, delta: i32) -> u32 {
    let base = clamp_volume_pct(current);
    if delta < 0 {
        if delta <= -100 {
            0
        } else {
            let mag = (-delta) as u32;
            if mag >= base {
                0
            } else {
                base - mag
            }
        }
    } else if delta >= 100 {
        VOLUME_MAX_PCT
    } else {
        let mag = delta as u32;
        if base + mag > VOLUME_MAX_PCT {
            VOLUME_MAX_PCT
        } else {
            base + mag
        }
    }
}

/// Clamp display backlight percentage strictly into `1..=100` (never blacks out `eDP-1`).
pub fn clamp_brightness_pct(pct: u32) -> u32 {
    if pct < BRIGHTNESS_MIN_PCT {
        BRIGHTNESS_MIN_PCT
    } else if pct > BRIGHTNESS_MAX_PCT {
        BRIGHTNESS_MAX_PCT
    } else {
        pct
    }
}

/// Apply a signed delta to `current` backlight percentage, keeping `[1, 100]`.
pub fn step_brightness_pct(current: u32, delta: i32) -> u32 {
    let base = clamp_brightness_pct(current);
    if delta < 0 {
        if delta <= -100 {
            BRIGHTNESS_MIN_PCT
        } else {
            let mag = (-delta) as u32;
            if base <= BRIGHTNESS_MIN_PCT + mag {
                BRIGHTNESS_MIN_PCT
            } else {
                base - mag
            }
        }
    } else if delta >= 100 {
        BRIGHTNESS_MAX_PCT
    } else {
        let mag = delta as u32;
        if base + mag > BRIGHTNESS_MAX_PCT {
            BRIGHTNESS_MAX_PCT
        } else {
            base + mag
        }
    }
}

/// Clamp a battery percentage reading into `0..=100`.
pub fn clamp_battery_pct(raw: u32) -> u32 {
    if raw > 100 {
        100
    } else {
        raw
    }
}

/// Clamp a requested bar height into `[BAR_HEIGHT_MIN_LOGICAL, BAR_HEIGHT_MAX_LOGICAL]`.
pub fn clamp_bar_height(requested: u32) -> u32 {
    if requested < BAR_HEIGHT_MIN_LOGICAL {
        BAR_HEIGHT_MIN_LOGICAL
    } else if requested > BAR_HEIGHT_MAX_LOGICAL {
        BAR_HEIGHT_MAX_LOGICAL
    } else {
        requested
    }
}

/// Clamp an integer output scale into `1..=MAX_OUTPUT_SCALE`.
pub fn clamp_scale(scale: u32) -> u32 {
    if scale < 1 {
        1
    } else if scale > MAX_OUTPUT_SCALE {
        MAX_OUTPUT_SCALE
    } else {
        scale
    }
}

/// Compute notch-safe Action Bar logical geometry for an output.
///
/// Guarantees:
/// - `exclusive_zone == bar_height` and `24 <= bar_height <= 64`,
/// - `1 <= scale <= 4`,
/// - `notch_x0 <= notch_x1 <= output_width`,
/// - `left_limit == notch_x0` and `right_start == notch_x1` (wings strictly outside notch).
pub fn compute_bar_geometry(
    raw_output_width: u32,
    requested_height: u32,
    raw_scale: u32,
    has_notch: bool,
    raw_notch_width: u32,
    raw_notch_pad: u32,
) -> BarGeometry {
    let output_width = if raw_output_width > MAX_OUTPUT_WIDTH_LOGICAL {
        MAX_OUTPUT_WIDTH_LOGICAL
    } else {
        raw_output_width
    };
    let bar_height = clamp_bar_height(requested_height);
    let scale = clamp_scale(raw_scale);

    if has_notch && output_width >= MIN_NOTCH_OUTPUT_WIDTH {
        let max_notch = output_width - 2 * MIN_WING_WIDTH_LOGICAL;
        let clamped_w = if raw_notch_width > max_notch {
            max_notch
        } else {
            raw_notch_width
        };
        let clamped_pad = if raw_notch_pad > 64 { 64 } else { raw_notch_pad };
        let padded = clamped_w + 2 * clamped_pad;
        let effective_notch = if padded > max_notch { max_notch } else { padded };
        let notch_x0 = (output_width - effective_notch) / 2;
        let notch_x1 = notch_x0 + effective_notch;
        BarGeometry {
            output_width,
            bar_height,
            exclusive_zone: bar_height,
            scale,
            notch_x0,
            notch_x1,
            left_limit: notch_x0,
            right_start: notch_x1,
        }
    } else {
        let mid = output_width / 2;
        BarGeometry {
            output_width,
            bar_height,
            exclusive_zone: bar_height,
            scale,
            notch_x0: mid,
            notch_x1: mid,
            left_limit: mid,
            right_start: mid,
        }
    }
}

/// Allocate the next widget sequentially on the **left wing** (`[0, left_limit)`).
///
/// Fails closed (`placed = false`) if `width == 0`, `bar_height == 0`, or the
/// widget would cross `left_limit` (entering the camera notch safe-zone).
pub fn place_left_widget(
    cursor_x: u32,
    left_limit: u32,
    bar_height: u32,
    width: u32,
    gap: u32,
) -> PlacementResult {
    let empty = WidgetRect {
        x0: 0,
        y0: 0,
        x1: 0,
        y1: 0,
    };
    if width == 0 || bar_height == 0 || width > MAX_OUTPUT_WIDTH_LOGICAL || gap > 64 {
        return PlacementResult {
            placed: false,
            rect: empty,
            next_cursor: cursor_x,
        };
    }
    if cursor_x > left_limit || width > left_limit - cursor_x {
        return PlacementResult {
            placed: false,
            rect: empty,
            next_cursor: cursor_x,
        };
    }
    let x1 = cursor_x + width;
    let next_cursor = if gap <= left_limit - x1 {
        x1 + gap
    } else {
        left_limit
    };
    PlacementResult {
        placed: true,
        rect: WidgetRect {
            x0: cursor_x,
            y0: 0,
            x1,
            y1: bar_height,
        },
        next_cursor,
    }
}

/// Allocate the next widget right-to-left on the **right wing** (`[right_start, output_width)`).
///
/// Fails closed (`placed = false`) if `width == 0`, `bar_height == 0`,
/// `cursor_x > output_width`, or the widget would cross `right_start` (entering
/// the camera notch safe-zone).
pub fn place_right_widget(
    cursor_x: u32,
    right_start: u32,
    output_width: u32,
    bar_height: u32,
    width: u32,
    gap: u32,
) -> PlacementResult {
    let empty = WidgetRect {
        x0: 0,
        y0: 0,
        x1: 0,
        y1: 0,
    };
    if width == 0
        || bar_height == 0
        || width > MAX_OUTPUT_WIDTH_LOGICAL
        || gap > 64
        || cursor_x > output_width
        || cursor_x < right_start
    {
        return PlacementResult {
            placed: false,
            rect: empty,
            next_cursor: cursor_x,
        };
    }
    if width > cursor_x - right_start {
        return PlacementResult {
            placed: false,
            rect: empty,
            next_cursor: cursor_x,
        };
    }
    let x0 = cursor_x - width;
    let next_cursor = if x0 >= right_start + gap {
        x0 - gap
    } else {
        right_start
    };
    PlacementResult {
        placed: true,
        rect: WidgetRect {
            x0,
            y0: 0,
            x1: cursor_x,
            y1: bar_height,
        },
        next_cursor,
    }
}

/// Test whether a logical pointer coordinate `(px, py)` hits `rect` (`[x0, x1) x [y0, y1)`).
pub fn hit_test_rect(rect: WidgetRect, px: u32, py: u32) -> bool {
    px >= rect.x0 && px < rect.x1 && py >= rect.y0 && py < rect.y1
}

/// Check whether two widget rectangles are strictly disjoint in 2D space.
pub fn rects_disjoint(a: WidgetRect, b: WidgetRect) -> bool {
    a.x1 <= b.x0 || b.x1 <= a.x0 || a.y1 <= b.y0 || b.y1 <= a.y0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn j516s_default_notch_geometry_matches_panel_band() {
        let g = compute_bar_geometry(1728, DEFAULT_NOTCH_HEIGHT_LOGICAL, 2, true, 220, 12);
        assert_eq!(g.output_width, 1728);
        assert_eq!(g.bar_height, 37);
        assert_eq!(g.exclusive_zone, 37);
        assert_eq!(g.scale, 2);
        // 220 + 2*12 = 244 centered on 1728 => [742, 986]
        assert_eq!(g.notch_x0, 742);
        assert_eq!(g.notch_x1, 986);
        assert_eq!(g.left_limit, 742);
        assert_eq!(g.right_start, 986);
    }

    #[test]
    fn external_monitor_has_zero_notch_cutout() {
        let g = compute_bar_geometry(3840, DEFAULT_NOTCH_HEIGHT_LOGICAL, 1, false, 220, 12);
        assert_eq!(g.notch_x0, 1920);
        assert_eq!(g.notch_x1, 1920);
        assert_eq!(g.left_limit, 1920);
        assert_eq!(g.right_start, 1920);
    }

    #[test]
    fn left_and_right_wings_never_overlap_notch_or_each_other() {
        let g = compute_bar_geometry(1728, 37, 2, true, 220, 12);
        let l1 = place_left_widget(12, g.left_limit, g.bar_height, 72, 8);
        assert!(l1.placed);
        let l2 = place_left_widget(l1.next_cursor, g.left_limit, g.bar_height, 120, 8);
        assert!(l2.placed);
        assert!(rects_disjoint(l1.rect, l2.rect));
        assert!(l2.rect.x1 <= g.notch_x0);

        // Overflow left wing fails closed instead of entering notch.
        let l_over = place_left_widget(l2.next_cursor, g.left_limit, g.bar_height, 700, 8);
        assert!(!l_over.placed);

        // Right wing right-to-left placement.
        let r1 = place_right_widget(g.output_width - 12, g.right_start, g.output_width, g.bar_height, 140, 8);
        assert!(r1.placed);
        let r2 = place_right_widget(r1.next_cursor, g.right_start, g.output_width, g.bar_height, 90, 8);
        assert!(r2.placed);
        assert!(rects_disjoint(r1.rect, r2.rect));
        assert!(rects_disjoint(l2.rect, r2.rect));
        assert!(r2.rect.x0 >= g.notch_x1);

        // Overflow right wing fails closed instead of entering notch.
        let r_over = place_right_widget(r2.next_cursor, g.right_start, g.output_width, g.bar_height, 700, 8);
        assert!(!r_over.placed);
    }

    #[test]
    fn locked_session_denies_all_bar_actions() {
        let req = ActionRequest {
            action: ShellAction::LaunchApp,
            app: AllowedApp::Antigravity,
            workspace_index: 1,
            step_delta: 5,
        };
        assert_eq!(authorize_bar_action(req, true), ActionDecision::Deny);
        assert_eq!(authorize_bar_action(req, false), ActionDecision::Allow);
    }

    #[test]
    fn volume_and_brightness_clamps_protect_hardware() {
        assert_eq!(step_volume_pct(95, 10), 100);
        assert_eq!(step_volume_pct(5, -10), 0);
        assert_eq!(step_brightness_pct(5, -10), 1);
        assert_eq!(step_brightness_pct(95, 10), 100);
        assert_eq!(clamp_battery_pct(140), 100);
    }
}
