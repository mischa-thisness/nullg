#![no_std]
#![forbid(unsafe_code)]
// Keep primitive comparisons and arithmetic explicit so Charon + Aeneas extract
// direct scalar inequalities rather than `Range::contains` / `Ord::clamp` traits.
#![allow(
    clippy::manual_range_contains,
    clippy::manual_clamp,
    clippy::implicit_saturating_sub,
    clippy::manual_is_multiple_of
)]

//! NullG v3.2 `wm-policy-core` — Zero-dependency `#![no_std]` formally verified
//! Wayland compositor (`niri` thin patch / future Phase 1 `nullg-wm`) policy core.
//!
//! Keeps DRM/EGL/Smithay event-loop plumbing honestly in the stable-Rust TCB while
//! extracting and mechanically proving the load-bearing security and geometry
//! invariants in Lean 4 (`lean/Generated/WmPolicyCore.lean` ->
//! `lean/Proofs/WmPolicyProofs.lean`, 0 `sorryAx`, 0 `Lean.ofReduceBool`):
//!
//! 1. **Client Trust Classification (`classify_client`):**
//!    Maps `(peer_uid, desktop_uid, has_security_context, verified_shell_helper)`
//!    into `{Untrusted, Sandboxed, DesktopApp, PrivilegedShell}`. Any `uid != desktop_uid`,
//!    non-human UID (`< 1000` or `>= 60000`, including root `0`), fails closed to
//!    `Untrusted`; any `wp_security_context_v1` client (`has_security_context == true`)
//!    is irrevocably `Sandboxed` even if `verified_shell_helper` were erroneously set.
//! 2. **Wayland Global Filtering (`classify_global`, `is_global_advertised`,
//!    `can_view_global`, `can_client_view_global`):**
//!    - Unconditionally bans ambient clipboard eavesdropping (`ext_data_control_manager_v1`,
//!      `zwlr_data_control_manager_v1`), fractional scaling (`wp_fractional_scale_manager_v1`),
//!      X11/XWayland interop (`xwayland_shell_v1`, `zwp_xwayland_keyboard_grab_manager_v1`,
//!      `mutter_x11_interop`), and ambient virtual input injection
//!      (`zwp_virtual_keyboard_manager_v1`, `zwlr_virtual_pointer_manager_v1`) for
//!      **every** client tier (including `PrivilegedShell`).
//!    - Confines privileged shell globals (`ext_session_lock_manager_v1`,
//!      `zwlr_layer_shell_v1`, `zwlr_screencopy_manager_v1`, `ext_image_copy_capture_manager_v1`,
//!      `ext_foreign_toplevel_list_v1`, `zwlr_output_manager_v1`, `zwlr_gamma_control_manager_v1`,
//!      `wp_drm_lease_device_v1`) strictly to `PrivilegedShell`.
//!    - Denies `wp_security_context_manager_v1` to `Sandboxed` clients (no nested
//!      context minting) while preserving the full Gate 0A positive-control protocol
//!      floor (`wl_output`, `wl_subcompositor`, `wp_viewporter`, `xdg_wm_base`, etc.)
//!      so Chromium & Antigravity never hit `CNL-20261207-A518` TB#5 hangs/crashes.
//! 3. **Output Mode, Integer Scaling & Notch-Safe Work-Area Geometry
//!    (`validate_output_mode`, `compute_output_work_area`):**
//!    Enforces zero-XWayland, exact integer scaling (`phys_w % scale == 0` and
//!    `phys_h % scale == 0`), and proves maximized-to-edges client windows never
//!    overlap the Apple Silicon camera notch or top Action Bar exclusive zone
//!    (exact `1728x1080` 16:10 canvas below the `37` logical px `j516s` notch band).
//! 4. **Compositor IPC (`$NIRI_SOCKET`), OOM & Socket UMask Policy
//!    (`authorize_compositor_ipc`, `is_compositor_oom_valid`, `is_ipc_umask_valid`):**
//!    Enforces fail-closed IPC denial for `Untrusted`/`Sandboxed` clients and locked
//!    sessions, compositor `OOMScoreAdjust` in `-1000..=-900`, and `UMask` masking
//!    all group/other bits (`0o077`).

/// Minimum regular human desktop UID (Arch/Linux `UID_MIN`).
pub const HUMAN_UID_MIN: u32 = 1000;

/// Exclusive upper bound on regular human desktop UIDs (excludes systemd dynamic/nobody).
pub const HUMAN_UID_MAX_EXCLUSIVE: u32 = 60_000;

/// Minimum legal Linux `oom_score_adj` for the compositor.
pub const COMPOSITOR_OOM_MIN: i32 = -1000;

/// Maximum permitted `oom_score_adj` for the compositor (`niri.service.d/10-nullg-oomd.conf`).
pub const COMPOSITOR_OOM_MAX: i32 = -900;

/// Maximum valid octal file mode mask (`0o777`).
pub const MAX_UMASK_OCTAL: u32 = 511;

/// Required low-6-bit remainder (`0o077 == 63`) proving zero group/other bits on `$NIRI_SOCKET`.
pub const IPC_UMASK_MODULUS: u32 = 64;
pub const IPC_UMASK_REQUIRED_REM: u32 = 63;

/// Maximum supported physical display dimension (px).
pub const MAX_OUTPUT_DIM_PX: u32 = 16_384;

/// Maximum supported integer output scale factor (`j516s` uses exact `scale=2`).
pub const MAX_OUTPUT_SCALE: u32 = 4;

/// Supported display refresh rate range in millihertz (`24 Hz..=480 Hz`).
pub const MIN_REFRESH_MHZ: u32 = 24_000;
pub const MAX_REFRESH_MHZ: u32 = 480_000;

/// Physical `j516s` (16" MacBook Pro M3 Pro `T6030`) native panel constants.
pub const J516S_PHYS_WIDTH: u32 = 3456;
pub const J516S_PHYS_HEIGHT: u32 = 2234;
pub const J516S_REFRESH_MHZ: u32 = 120_000;
pub const J516S_SCALE: u32 = 2;
pub const J516S_NOTCH_LOGICAL_H: u32 = 37;

/// Client trust tier derived from `SO_PEERCRED` + `wp_security_context_v1`.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub enum ClientTrustTier {
    /// Foreign UID, root (`uid=0`), or non-human UID — denied every global and IPC call.
    Untrusted = 0,
    /// Client connected via a `wp_security_context_v1` sandbox socket (e.g. `bwrap`/agent).
    Sandboxed = 1,
    /// Regular unsandboxed desktop GUI app on `desktop_uid` (`Antigravity`, `Chromium`, `Alacritty`).
    DesktopApp = 2,
    /// Verified first-party NullG shell component (`nullg-login`, `nullg-bar`, verified helper).
    PrivilegedShell = 3,
}

/// Verified peer metadata passed by the compositor's `GlobalDispatch::can_view` / IPC layer.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub struct ClientIdentity {
    pub peer_uid: u32,
    pub desktop_uid: u32,
    pub has_security_context: bool,
    pub verified_shell_helper: bool,
}

/// Binary allow/deny policy decision returned by the compositor policy core.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub enum PolicyDecision {
    Deny = 0,
    Allow = 1,
}

/// Security classification of a Wayland registry global.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub enum GlobalClass {
    /// Gate 0A positive-control floor required for rendering, input, and OAuth/portals.
    CoreClient = 0,
    /// Allowed for unsandboxed host apps & shell, denied to already-sandboxed clients.
    HostAppOnly = 1,
    /// Restricted exclusively to verified `PrivilegedShell` helpers (`nullg-login`, `nullg-bar`).
    PrivilegedShellOnly = 2,
    /// Hard-banned by NullG v3.2 (`CNL-20261207-A518`): NEVER advertised to any client.
    HardBanned = 3,
}

/// Closed taxonomy of Wayland globals observed on live `j516s` (`niri 26.04`) plus
/// XWayland / clipboard / input-injection protocols governed by NullG v3.2.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub enum WaylandGlobal {
    // --- Core Gate 0A positive-control floor (Chromium / Antigravity / Alacritty) ---
    WlCompositor = 0,
    WlSubcompositor = 1,
    WlShm = 2,
    LinuxDmabuf = 3,
    WlOutput = 4,
    WpViewporter = 5,
    XdgOutputManager = 6,
    XdgWmBase = 7,
    XdgDecorationManager = 8,
    WlSeat = 9,
    WlDataDeviceManager = 10,
    PrimarySelectionManager = 11,
    XdgActivation = 12,
    LinuxDrmSyncobjManager = 13,
    TextInputV3 = 14,
    CursorShape = 15,
    PointerGestures = 16,
    WpPresentation = 17,
    IdleInhibit = 18,
    IdleNotifier = 19,

    // --- Host-app security-context factory (denied to nested sandboxed clients) ---
    SecurityContextManager = 20,

    // --- Privileged desktop-shell globals (PrivilegedShell ONLY) ---
    ExtSessionLockManager = 21,
    WlrLayerShell = 22,
    WlrScreencopy = 23,
    ExtImageCopyCapture = 24,
    ForeignToplevelList = 25,
    WlrForeignToplevelManager = 26,
    ExtWorkspaceManager = 27,
    WlrOutputManager = 28,
    WlrGammaControl = 29,
    InputMethodV2 = 30,
    DrmLeaseDevice = 31,

    // --- Hard-banned globals (CNL-20261207-A518 & live j516s niri 26.04 audit) ---
    ExtDataControlManager = 32,
    WlrDataControlManager = 33,
    WpFractionalScaleManager = 34,
    XwaylandShell = 35,
    XwaylandKeyboardGrab = 36,
    MutterX11Interop = 37,
    VirtualKeyboardManager = 38,
    VirtualPointerManager = 39,
}

/// Closed set of compositor IPC (`$NIRI_SOCKET`) command categories.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub enum CompositorIpcCommand {
    QueryOutputs = 0,
    QueryWorkspaces = 1,
    FocusWorkspace = 2,
    FocusWindow = 3,
    MaximizeToEdges = 4,
    SpawnCommand = 5,
    QuitCompositor = 6,
}

/// Computed logical output work area below the top Action Bar / camera notch band.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub struct OutputWorkArea {
    pub logical_w: u32,
    pub logical_h: u32,
    pub work_y0: u32,
    pub work_h: u32,
    pub top_reserved: u32,
}

/// Classify a connecting Wayland/IPC client from verified `SO_PEERCRED` +
/// `wp_security_context_v1` metadata.
///
/// Security invariants:
/// - Any non-human `desktop_uid` (`< 1000` or `>= 60000`, including root `0`) or
///   `peer_uid != desktop_uid` fails closed to `ClientTrustTier::Untrusted`.
/// - Any client with `has_security_context == true` is ALWAYS `ClientTrustTier::Sandboxed`
///   and can never be promoted to `DesktopApp` or `PrivilegedShell`.
pub fn classify_client(id: ClientIdentity) -> ClientTrustTier {
    if id.desktop_uid < HUMAN_UID_MIN
        || id.desktop_uid >= HUMAN_UID_MAX_EXCLUSIVE
        || id.peer_uid != id.desktop_uid
    {
        return ClientTrustTier::Untrusted;
    }
    if id.has_security_context {
        return ClientTrustTier::Sandboxed;
    }
    if id.verified_shell_helper {
        ClientTrustTier::PrivilegedShell
    } else {
        ClientTrustTier::DesktopApp
    }
}

/// Classify a Wayland global into its NullG security tier.
pub fn classify_global(g: WaylandGlobal) -> GlobalClass {
    match g {
        WaylandGlobal::WlCompositor
        | WaylandGlobal::WlSubcompositor
        | WaylandGlobal::WlShm
        | WaylandGlobal::LinuxDmabuf
        | WaylandGlobal::WlOutput
        | WaylandGlobal::WpViewporter
        | WaylandGlobal::XdgOutputManager
        | WaylandGlobal::XdgWmBase
        | WaylandGlobal::XdgDecorationManager
        | WaylandGlobal::WlSeat
        | WaylandGlobal::WlDataDeviceManager
        | WaylandGlobal::PrimarySelectionManager
        | WaylandGlobal::XdgActivation
        | WaylandGlobal::LinuxDrmSyncobjManager
        | WaylandGlobal::TextInputV3
        | WaylandGlobal::CursorShape
        | WaylandGlobal::PointerGestures
        | WaylandGlobal::WpPresentation
        | WaylandGlobal::IdleInhibit
        | WaylandGlobal::IdleNotifier => GlobalClass::CoreClient,

        WaylandGlobal::SecurityContextManager => GlobalClass::HostAppOnly,

        WaylandGlobal::ExtSessionLockManager
        | WaylandGlobal::WlrLayerShell
        | WaylandGlobal::WlrScreencopy
        | WaylandGlobal::ExtImageCopyCapture
        | WaylandGlobal::ForeignToplevelList
        | WaylandGlobal::WlrForeignToplevelManager
        | WaylandGlobal::ExtWorkspaceManager
        | WaylandGlobal::WlrOutputManager
        | WaylandGlobal::WlrGammaControl
        | WaylandGlobal::InputMethodV2
        | WaylandGlobal::DrmLeaseDevice => GlobalClass::PrivilegedShellOnly,

        WaylandGlobal::ExtDataControlManager
        | WaylandGlobal::WlrDataControlManager
        | WaylandGlobal::WpFractionalScaleManager
        | WaylandGlobal::XwaylandShell
        | WaylandGlobal::XwaylandKeyboardGrab
        | WaylandGlobal::MutterX11Interop
        | WaylandGlobal::VirtualKeyboardManager
        | WaylandGlobal::VirtualPointerManager => GlobalClass::HardBanned,
    }
}

/// Return `true` iff the compositor is permitted to instantiate/advertise `g` at all.
pub fn is_global_advertised(g: WaylandGlobal) -> bool {
    match classify_global(g) {
        GlobalClass::HardBanned => false,
        GlobalClass::CoreClient
        | GlobalClass::HostAppOnly
        | GlobalClass::PrivilegedShellOnly => true,
    }
}

/// Decide whether a client at `tier` may see/bind Wayland global `g`.
pub fn can_view_global(tier: ClientTrustTier, g: WaylandGlobal) -> PolicyDecision {
    match classify_global(g) {
        GlobalClass::HardBanned => PolicyDecision::Deny,
        GlobalClass::CoreClient => match tier {
            ClientTrustTier::Untrusted => PolicyDecision::Deny,
            ClientTrustTier::Sandboxed
            | ClientTrustTier::DesktopApp
            | ClientTrustTier::PrivilegedShell => PolicyDecision::Allow,
        },
        GlobalClass::HostAppOnly => match tier {
            ClientTrustTier::Untrusted | ClientTrustTier::Sandboxed => PolicyDecision::Deny,
            ClientTrustTier::DesktopApp | ClientTrustTier::PrivilegedShell => PolicyDecision::Allow,
        },
        GlobalClass::PrivilegedShellOnly => match tier {
            ClientTrustTier::PrivilegedShell => PolicyDecision::Allow,
            ClientTrustTier::Untrusted
            | ClientTrustTier::Sandboxed
            | ClientTrustTier::DesktopApp => PolicyDecision::Deny,
        },
    }
}

/// End-to-end Smithay `GlobalDispatch::can_view` decision directly from `ClientIdentity`.
pub fn can_client_view_global(id: ClientIdentity, g: WaylandGlobal) -> PolicyDecision {
    let tier = classify_client(id);
    can_view_global(tier, g)
}

/// Validate a compositor output mode against NullG's pure-Wayland exact-integer-scale contract.
///
/// Rejects:
/// - Any XWayland-enabled configuration (`xwayland_enabled == true`),
/// - Out-of-bounds dimensions or refresh rates,
/// - Scale outside `1..=4`,
/// - Any physical resolution not evenly divisible by `scale` (zero fractional scaling).
pub fn validate_output_mode(
    phys_w: u32,
    phys_h: u32,
    refresh_mhz: u32,
    scale: u32,
    xwayland_enabled: bool,
) -> bool {
    if xwayland_enabled {
        return false;
    }
    if scale < 1 || scale > MAX_OUTPUT_SCALE {
        return false;
    }
    if phys_w == 0 || phys_w > MAX_OUTPUT_DIM_PX || phys_h == 0 || phys_h > MAX_OUTPUT_DIM_PX {
        return false;
    }
    if refresh_mhz < MIN_REFRESH_MHZ || refresh_mhz > MAX_REFRESH_MHZ {
        return false;
    }
    phys_w % scale == 0 && phys_h % scale == 0
}

/// Clamp an integer output scale into `1..=MAX_OUTPUT_SCALE`.
pub fn clamp_output_scale(scale: u32) -> u32 {
    if scale < 1 {
        1
    } else if scale > MAX_OUTPUT_SCALE {
        MAX_OUTPUT_SCALE
    } else {
        scale
    }
}

/// Compute the notch-safe usable logical work area for maximized-to-edges windows
/// (`Antigravity`, `Chromium`, `Alacritty`) below the top Action Bar & camera notch.
///
/// Guarantees:
/// - `work_y0 == top_reserved`, `work_y0 <= logical_h`, `work_y0 + work_h == logical_h`,
/// - Whenever `notch_height <= logical_h`, `work_y0 >= notch_height` (never overlaps notch),
/// - Whenever `top_exclusive_zone <= logical_h`, `work_y0 >= top_exclusive_zone`
///   (never overlaps `nullg-bar`).
pub fn compute_output_work_area(
    raw_phys_w: u32,
    raw_phys_h: u32,
    raw_scale: u32,
    top_exclusive_zone: u32,
    notch_height: u32,
) -> OutputWorkArea {
    let phys_w = if raw_phys_w > MAX_OUTPUT_DIM_PX {
        MAX_OUTPUT_DIM_PX
    } else {
        raw_phys_w
    };
    let phys_h = if raw_phys_h > MAX_OUTPUT_DIM_PX {
        MAX_OUTPUT_DIM_PX
    } else {
        raw_phys_h
    };
    let scale = clamp_output_scale(raw_scale);
    let logical_w = phys_w / scale;
    let logical_h = phys_h / scale;

    let raw_top = if top_exclusive_zone >= notch_height {
        top_exclusive_zone
    } else {
        notch_height
    };
    let top_reserved = if raw_top > logical_h {
        logical_h
    } else {
        raw_top
    };
    let work_h = logical_h - top_reserved;

    OutputWorkArea {
        logical_w,
        logical_h,
        work_y0: top_reserved,
        work_h,
        top_reserved,
    }
}

/// Authorize a compositor IPC (`$NIRI_SOCKET`) command.
///
/// Invariants:
/// - Fail-closed while `session_locked == true` (EVERY command denied).
/// - `Untrusted` and `Sandboxed` (`wp_security_context_v1`) clients are denied ALL IPC.
/// - `SpawnCommand` and `QuitCompositor` are restricted strictly to `PrivilegedShell`.
pub fn authorize_compositor_ipc(
    id: ClientIdentity,
    cmd: CompositorIpcCommand,
    session_locked: bool,
) -> PolicyDecision {
    if session_locked {
        return PolicyDecision::Deny;
    }
    let tier = classify_client(id);
    match tier {
        ClientTrustTier::Untrusted | ClientTrustTier::Sandboxed => PolicyDecision::Deny,
        ClientTrustTier::DesktopApp => match cmd {
            CompositorIpcCommand::QueryOutputs
            | CompositorIpcCommand::QueryWorkspaces
            | CompositorIpcCommand::FocusWorkspace
            | CompositorIpcCommand::FocusWindow
            | CompositorIpcCommand::MaximizeToEdges => PolicyDecision::Allow,
            CompositorIpcCommand::SpawnCommand | CompositorIpcCommand::QuitCompositor => {
                PolicyDecision::Deny
            }
        },
        ClientTrustTier::PrivilegedShell => PolicyDecision::Allow,
    }
}

/// Validate compositor `OOMScoreAdjust` bounds (`-1000..=-900`, matching
/// `overlay/usr/lib/systemd/user/niri.service.d/10-nullg-oomd.conf`).
pub fn is_compositor_oom_valid(score: i32) -> bool {
    score >= COMPOSITOR_OOM_MIN && score <= COMPOSITOR_OOM_MAX
}

/// Validate compositor systemd `UMask` (must be `<= 0o777` and mask all group/other
/// bits `0o077`, equivalently `umask % 64 == 63`, guaranteeing `0700` `$NIRI_SOCKET`).
pub fn is_ipc_umask_valid(umask: u32) -> bool {
    umask <= MAX_UMASK_OCTAL && (umask % IPC_UMASK_MODULUS == IPC_UMASK_REQUIRED_REM)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn desktop_id() -> ClientIdentity {
        ClientIdentity {
            peer_uid: 1000,
            desktop_uid: 1000,
            has_security_context: false,
            verified_shell_helper: false,
        }
    }

    fn shell_id() -> ClientIdentity {
        ClientIdentity {
            peer_uid: 1000,
            desktop_uid: 1000,
            has_security_context: false,
            verified_shell_helper: true,
        }
    }

    fn sandboxed_id() -> ClientIdentity {
        ClientIdentity {
            peer_uid: 1000,
            desktop_uid: 1000,
            has_security_context: true,
            verified_shell_helper: true, // even if mistakenly set, security context wins!
        }
    }

    #[test]
    fn banned_globals_are_denied_even_to_privileged_shell() {
        let banned = [
            WaylandGlobal::ExtDataControlManager,
            WaylandGlobal::WlrDataControlManager,
            WaylandGlobal::WpFractionalScaleManager,
            WaylandGlobal::XwaylandShell,
            WaylandGlobal::XwaylandKeyboardGrab,
            WaylandGlobal::MutterX11Interop,
            WaylandGlobal::VirtualKeyboardManager,
            WaylandGlobal::VirtualPointerManager,
        ];
        for g in banned {
            assert!(!is_global_advertised(g));
            assert_eq!(can_client_view_global(shell_id(), g), PolicyDecision::Deny);
            assert_eq!(
                can_client_view_global(desktop_id(), g),
                PolicyDecision::Deny
            );
            assert_eq!(
                can_client_view_global(sandboxed_id(), g),
                PolicyDecision::Deny
            );
        }
    }

    #[test]
    fn security_context_sandboxed_client_cannot_bind_privileged_or_nested_context() {
        assert_eq!(classify_client(sandboxed_id()), ClientTrustTier::Sandboxed);
        assert_eq!(
            can_client_view_global(sandboxed_id(), WaylandGlobal::WlCompositor),
            PolicyDecision::Allow
        );
        assert_eq!(
            can_client_view_global(sandboxed_id(), WaylandGlobal::WlOutput),
            PolicyDecision::Allow
        );
        assert_eq!(
            can_client_view_global(sandboxed_id(), WaylandGlobal::SecurityContextManager),
            PolicyDecision::Deny
        );
        assert_eq!(
            can_client_view_global(sandboxed_id(), WaylandGlobal::ExtSessionLockManager),
            PolicyDecision::Deny
        );
        assert_eq!(
            can_client_view_global(sandboxed_id(), WaylandGlobal::WlrLayerShell),
            PolicyDecision::Deny
        );
        assert_eq!(
            can_client_view_global(sandboxed_id(), WaylandGlobal::WlrScreencopy),
            PolicyDecision::Deny
        );
    }

    #[test]
    fn desktop_app_gets_gate0a_floor_but_not_lockscreen_or_screencopy() {
        assert_eq!(
            can_client_view_global(desktop_id(), WaylandGlobal::WlOutput),
            PolicyDecision::Allow
        );
        assert_eq!(
            can_client_view_global(desktop_id(), WaylandGlobal::WlSubcompositor),
            PolicyDecision::Allow
        );
        assert_eq!(
            can_client_view_global(desktop_id(), WaylandGlobal::WpViewporter),
            PolicyDecision::Allow
        );
        assert_eq!(
            can_client_view_global(desktop_id(), WaylandGlobal::SecurityContextManager),
            PolicyDecision::Allow
        );
        assert_eq!(
            can_client_view_global(desktop_id(), WaylandGlobal::ExtSessionLockManager),
            PolicyDecision::Deny
        );
        assert_eq!(
            can_client_view_global(desktop_id(), WaylandGlobal::WlrLayerShell),
            PolicyDecision::Deny
        );
        assert_eq!(
            can_client_view_global(shell_id(), WaylandGlobal::ExtSessionLockManager),
            PolicyDecision::Allow
        );
        assert_eq!(
            can_client_view_global(shell_id(), WaylandGlobal::WlrLayerShell),
            PolicyDecision::Allow
        );
    }

    #[test]
    fn root_and_foreign_uids_classify_untrusted() {
        let root = ClientIdentity {
            peer_uid: 0,
            desktop_uid: 0,
            has_security_context: false,
            verified_shell_helper: true,
        };
        let foreign = ClientIdentity {
            peer_uid: 1001,
            desktop_uid: 1000,
            has_security_context: false,
            verified_shell_helper: true,
        };
        assert_eq!(classify_client(root), ClientTrustTier::Untrusted);
        assert_eq!(classify_client(foreign), ClientTrustTier::Untrusted);
        assert_eq!(
            can_client_view_global(root, WaylandGlobal::WlCompositor),
            PolicyDecision::Deny
        );
        assert_eq!(
            can_client_view_global(foreign, WaylandGlobal::WlCompositor),
            PolicyDecision::Deny
        );
    }

    #[test]
    fn j516s_mode_and_notch_work_area_are_exact_16_10_below_bar() {
        assert!(validate_output_mode(
            J516S_PHYS_WIDTH,
            J516S_PHYS_HEIGHT,
            J516S_REFRESH_MHZ,
            J516S_SCALE,
            false
        ));
        assert!(!validate_output_mode(
            J516S_PHYS_WIDTH,
            J516S_PHYS_HEIGHT,
            J516S_REFRESH_MHZ,
            J516S_SCALE,
            true
        ));
        // Odd resolution fails integer scale=2 check.
        assert!(!validate_output_mode(3455, 2234, 120_000, 2, false));

        let area = compute_output_work_area(
            J516S_PHYS_WIDTH,
            J516S_PHYS_HEIGHT,
            J516S_SCALE,
            J516S_NOTCH_LOGICAL_H,
            J516S_NOTCH_LOGICAL_H,
        );
        assert_eq!(area.logical_w, 1728);
        assert_eq!(area.logical_h, 1117);
        assert_eq!(area.work_y0, 37);
        assert_eq!(area.work_h, 1080);
        assert_eq!(area.top_reserved, 37);

        // Even if top bar exclusive zone is 0, notch height is still preserved!
        let notch_only = compute_output_work_area(3456, 2234, 2, 0, 37);
        assert_eq!(notch_only.work_y0, 37);
        assert_eq!(notch_only.work_h, 1080);
    }

    #[test]
    fn ipc_oom_and_umask_boundaries_hold() {
        assert_eq!(
            authorize_compositor_ipc(sandboxed_id(), CompositorIpcCommand::QueryWorkspaces, false),
            PolicyDecision::Deny
        );
        assert_eq!(
            authorize_compositor_ipc(desktop_id(), CompositorIpcCommand::FocusWorkspace, false),
            PolicyDecision::Allow
        );
        assert_eq!(
            authorize_compositor_ipc(desktop_id(), CompositorIpcCommand::SpawnCommand, false),
            PolicyDecision::Deny
        );
        assert_eq!(
            authorize_compositor_ipc(shell_id(), CompositorIpcCommand::SpawnCommand, false),
            PolicyDecision::Allow
        );
        assert_eq!(
            authorize_compositor_ipc(shell_id(), CompositorIpcCommand::SpawnCommand, true),
            PolicyDecision::Deny
        );

        assert!(is_compositor_oom_valid(-900));
        assert!(is_compositor_oom_valid(-1000));
        assert!(!is_compositor_oom_valid(-500));
        assert!(!is_compositor_oom_valid(0));

        assert!(is_ipc_umask_valid(0o077));
        assert!(is_ipc_umask_valid(0o177));
        assert!(!is_ipc_umask_valid(0o022));
        assert!(!is_ipc_umask_valid(0o027));
        assert!(!is_ipc_umask_valid(0o000));
        assert!(!is_ipc_umask_valid(0o1077));
    }
}
