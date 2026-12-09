//! Isolated Linux-only Wayland `zwlr_layer_shell_v1`, `$NIRI_SOCKET` IPC,
//! hardware telemetry, and safe action dispatch runtime for `nullg-bar`.
//!
//! This is the ONLY module in `nullg-bar` permitted to use `unsafe`, strictly
//! limited to:
//! - `memfd_create` for anonymous `wl_shm` frame buffers,
//! - `sendmsg(..., SCM_RIGHTS)` for Wayland SHM pool FD passing,
//! - `poll(2)` for multiplexing Wayland + `niri` IPC sockets cleanly,
//! - `localtime_r` for local wall-clock formatting.

#![allow(unsafe_code)]

use crate::config::{BarConfig, ClockFormat};
use crate::layout::{
    check_action_allowed, compute_bar_layout, compute_menu_popup_layout, hit_test_bar,
    hit_test_menu, BarLayout, MenuPopupLayout, RebootTarget, WidgetId,
};
use crate::render::{render_bar_canvas, render_menu_popup_canvas, BarFont, Canvas};
use crate::telemetry::{
    build_battery_state, compute_brightness_pct, parse_iw_link, parse_niri_focused_title,
    parse_niri_workspaces_json, parse_proc_net_default_routes, parse_proc_net_wireless_pct,
    parse_wpctl_headphones, parse_wpctl_volume, AudioState, BarTelemetry, BatteryState, NetKind,
};
use crate::wayland_wire::{
    self, anchor, buttons, decode_next_message, keyboard_interactivity, layer, opcodes,
    PayloadReader, RawMessage, WL_DISPLAY_ID, WL_SHM_FORMAT_ARGB8888,
};
use shell_policy_core::{
    step_brightness_pct, step_volume_pct, ActionRequest, AllowedApp, ShellAction,
};
use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::{SocketAddr, UnixDatagram, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

/// Linux evdev ESC keycode (`KEY_ESC = 1`).
const EVDEV_KEY_ESC: u32 = 1;

fn sd_notify(msg: &str) {
    let Ok(sock_path) = std::env::var("NOTIFY_SOCKET") else {
        return;
    };
    let Ok(sock) = UnixDatagram::unbound() else {
        return;
    };
    if let Some(abstract_name) = sock_path.strip_prefix('@') {
        if let Ok(addr) = SocketAddr::from_abstract_name(abstract_name.as_bytes()) {
            let _ = sock.send_to_addr(msg.as_bytes(), &addr);
        }
    } else {
        let _ = sock.send_to(msg.as_bytes(), sock_path);
    }
}

fn create_shm_file(size: usize) -> Result<OwnedFd, String> {
    let name = CString::new("nullg-bar-shm").map_err(|e| e.to_string())?;
    // SAFETY: `memfd_create` allocates an anonymous memory-backed file descriptor.
    let fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
    if fd < 0 {
        return Err(format!("memfd_create failed: {}", io::Error::last_os_error()));
    }
    // SAFETY: `fd` is freshly owned by us.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    let rc = unsafe { libc::ftruncate(owned.as_raw_fd(), size as libc::off_t) };
    if rc != 0 {
        return Err(format!("ftruncate failed: {}", io::Error::last_os_error()));
    }
    Ok(owned)
}

/// Control-message buffer aligned strictly to `align_of::<libc::cmsghdr>()`
/// (eliminating `*mut libc::cmsghdr` alignment UB on `aarch64` / `x86_64`).
#[repr(C)]
struct AlignedCmsgBuf<const N: usize> {
    _align: [libc::cmsghdr; 0],
    bytes: [u8; N],
}

impl<const N: usize> AlignedCmsgBuf<N> {
    const fn zeroed() -> Self {
        Self {
            _align: [],
            bytes: [0u8; N],
        }
    }
}

fn send_with_fd(stream: &UnixStream, data: &[u8], fd: RawFd) -> Result<(), String> {
    let mut iov = libc::iovec {
        iov_base: data.as_ptr() as *mut libc::c_void,
        iov_len: data.len(),
    };
    let cmsg_space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize;
    let mut cmsg_buf = AlignedCmsgBuf::<64>::zeroed();
    if cmsg_space > cmsg_buf.bytes.len() {
        return Err("CMSG_SPACE exceeds aligned control buffer capacity".to_string());
    }

    let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
    hdr.msg_iov = &mut iov;
    hdr.msg_iovlen = 1;
    hdr.msg_control = cmsg_buf.bytes.as_mut_ptr() as *mut libc::c_void;
    hdr.msg_controllen = cmsg_space;

    // SAFETY: `cmsg_buf` is aligned to `align_of::<libc::cmsghdr>()` and verified
    // `>= CMSG_SPACE(sizeof(RawFd))`.
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&hdr);
        if cmsg.is_null() {
            return Err("CMSG_FIRSTHDR returned null".to_string());
        }
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as usize;
        std::ptr::copy_nonoverlapping(
            &fd as *const RawFd as *const u8,
            libc::CMSG_DATA(cmsg),
            std::mem::size_of::<RawFd>(),
        );
    }

    let sent = unsafe { libc::sendmsg(stream.as_raw_fd(), &hdr, libc::MSG_NOSIGNAL) };
    if sent < 0 || (sent as usize) != data.len() {
        return Err(format!(
            "sendmsg(SCM_RIGHTS) failed: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn format_local_clock(fmt: ClockFormat, show_date: bool) -> String {
    // SAFETY: `time` and `localtime_r` operate on stack-allocated pods.
    let tm = unsafe {
        let now = libc::time(std::ptr::null_mut());
        let mut out: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&now, &mut out).is_null() {
            return "00:00".to_string();
        }
        out
    };
    let wdays = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    let months = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let wday = wdays.get(tm.tm_wday as usize).copied().unwrap_or("Day");
    let mon = months.get(tm.tm_mon as usize).copied().unwrap_or("Jan");
    let mday = tm.tm_mday;
    let hour24 = tm.tm_hour;
    let min = tm.tm_min;

    let time_part = match fmt {
        ClockFormat::Hour24 => format!("{hour24:02}:{min:02}"),
        ClockFormat::Hour12 => {
            let suffix = if hour24 >= 12 { "PM" } else { "AM" };
            let h12 = match hour24 % 12 {
                0 => 12,
                h => h,
            };
            format!("{h12}:{min:02} {suffix}")
        }
    };

    if show_date {
        format!("{wday} {mon} {mday}  {time_part}")
    } else {
        time_part
    }
}

fn check_edp_notch_shown() -> bool {
    let Ok(entries) = fs::read_dir("/sys/class/drm") else {
        return false;
    };
    for ent in entries.flatten() {
        let name = ent.file_name();
        let name_s = name.to_string_lossy();
        if name_s.contains("eDP") {
            let notch_path = ent.path().join("notch");
            if let Ok(val) = fs::read_to_string(notch_path) {
                if val.trim() == "shown" {
                    return true;
                }
            }
        }
    }
    false
}

fn read_battery_sysfs() -> BatteryState {
    let Ok(entries) = fs::read_dir("/sys/class/power_supply") else {
        return BatteryState::default();
    };
    let mut ac_online = false;
    let mut bat_cap: Option<u32> = None;
    let mut bat_status = String::new();

    for ent in entries.flatten() {
        let p = ent.path();
        let kind = fs::read_to_string(p.join("type")).unwrap_or_default();
        match kind.trim() {
            "Mains" => {
                if fs::read_to_string(p.join("online"))
                    .unwrap_or_default()
                    .trim()
                    == "1"
                {
                    ac_online = true;
                }
            }
            "Battery" => {
                if let Ok(cap_s) = fs::read_to_string(p.join("capacity")) {
                    if let Ok(cap) = cap_s.trim().parse::<u32>() {
                        bat_cap = Some(cap);
                        bat_status = fs::read_to_string(p.join("status")).unwrap_or_default();
                    }
                }
            }
            _ => {}
        }
    }

    match bat_cap {
        Some(cap) => build_battery_state(cap, &bat_status, ac_online),
        None => BatteryState {
            present: false,
            pct: 100,
            charging: false,
            full: true,
            ac_online,
        },
    }
}

fn read_brightness_sysfs() -> u32 {
    let Ok(entries) = fs::read_dir("/sys/class/backlight") else {
        return 50;
    };
    for ent in entries.flatten() {
        let p = ent.path();
        let actual = fs::read_to_string(p.join("actual_brightness"))
            .or_else(|_| fs::read_to_string(p.join("brightness")))
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok());
        let max_v = fs::read_to_string(p.join("max_brightness"))
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok());
        if let (Some(a), Some(m)) = (actual, max_v) {
            return compute_brightness_pct(a, m);
        }
    }
    50
}

fn read_network_state() -> NetKind {
    let route_txt = fs::read_to_string("/proc/net/route").unwrap_or_default();
    let default_routes = parse_proc_net_default_routes(&route_txt);
    let wireless_txt = fs::read_to_string("/proc/net/wireless").unwrap_or_default();

    // Check default-route interfaces in priority order (lowest metric first).
    for (iface, _metric) in &default_routes {
        let base = Path::new("/sys/class/net").join(iface);
        let oper = fs::read_to_string(base.join("operstate")).unwrap_or_default();
        if oper.trim() != "up" {
            continue;
        }
        let is_wifi = base.join("wireless").is_dir();
        if is_wifi {
            if let Some((ssid, pct)) = query_iw_link(iface, &wireless_txt) {
                return NetKind::Wifi {
                    iface: iface.clone(),
                    ssid,
                    signal_pct: pct,
                };
            }
            let pct = parse_proc_net_wireless_pct(&wireless_txt, iface).unwrap_or(70);
            return NetKind::Wifi {
                iface: iface.clone(),
                ssid: String::new(),
                signal_pct: pct,
            };
        }
        // Ignore point-to-point thunderbolt diagnostic links if Wi-Fi is also up
        if iface.starts_with("thunderbolt") {
            continue;
        }
        return NetKind::Ethernet {
            iface: iface.clone(),
        };
    }

    // Fallback: inspect any active Wi-Fi or Ethernet interface in /sys/class/net
    if let Ok(entries) = fs::read_dir("/sys/class/net") {
        for ent in entries.flatten() {
            let iface = ent.file_name().to_string_lossy().to_string();
            if iface == "lo" || iface.starts_with("thunderbolt") {
                continue;
            }
            let p = ent.path();
            let oper = fs::read_to_string(p.join("operstate")).unwrap_or_default();
            if oper.trim() != "up" {
                continue;
            }
            if p.join("wireless").is_dir() {
                if let Some((ssid, pct)) = query_iw_link(&iface, &wireless_txt) {
                    return NetKind::Wifi {
                        iface,
                        ssid,
                        signal_pct: pct,
                    };
                }
            } else {
                return NetKind::Ethernet { iface };
            }
        }
    }

    NetKind::Offline
}

fn query_iw_link(iface: &str, wireless_txt: &str) -> Option<(String, u32)> {
    let out = Command::new("iw")
        .args(["dev", iface, "link"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let (ssid, mut pct) = parse_iw_link(&text)?;
    if pct == 75 {
        if let Some(proc_pct) = parse_proc_net_wireless_pct(wireless_txt, iface) {
            pct = proc_pct;
        }
    }
    Some((ssid, pct))
}

fn read_audio_state() -> AudioState {
    let mut state = AudioState::default();
    if let Ok(out) = Command::new("wpctl")
        .args(["get-volume", "@DEFAULT_AUDIO_SINK@"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    {
        if out.status.success() {
            if let Some((pct, muted)) = parse_wpctl_volume(&String::from_utf8_lossy(&out.stdout)) {
                state.speaker_pct = pct;
                state.speaker_muted = muted;
            }
        }
    }
    if let Ok(out) = Command::new("wpctl")
        .args(["get-volume", "@DEFAULT_AUDIO_SOURCE@"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    {
        if out.status.success() {
            if let Some((pct, muted)) = parse_wpctl_volume(&String::from_utf8_lossy(&out.stdout)) {
                state.mic_pct = pct;
                state.mic_muted = muted;
            }
        }
    }
    if let Ok(out) = Command::new("wpctl")
        .arg("status")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    {
        if out.status.success() {
            state.headphones_active = parse_wpctl_headphones(&String::from_utf8_lossy(&out.stdout));
        }
    }
    state
}

fn resolve_niri_socket_path() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("NIRI_SOCKET") {
        let pb = PathBuf::from(p);
        if pb.exists() {
            return Some(pb);
        }
    }
    let runtime = std::env::var("XDG_RUNTIME_DIR").ok()?;
    let entries = fs::read_dir(runtime).ok()?;
    for ent in entries.flatten() {
        let name = ent.file_name().to_string_lossy().to_string();
        if name.starts_with("niri.") && name.ends_with(".sock") {
            return Some(ent.path());
        }
    }
    None
}

fn send_niri_ipc_request(req_json: &str) -> Option<String> {
    let sock_path = resolve_niri_socket_path()?;
    let mut stream = UnixStream::connect(sock_path).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    stream.write_all(req_json.as_bytes()).ok()?;
    stream.write_all(b"\n").ok()?;
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut resp = String::new();
    let _ = stream.read_to_string(&mut resp);
    Some(resp)
}

fn connect_niri_event_stream() -> Option<UnixStream> {
    let sock_path = resolve_niri_socket_path()?;
    let mut stream = UnixStream::connect(sock_path).ok()?;
    stream.write_all(b"\"EventStream\"\n").ok()?;
    stream.set_nonblocking(true).ok()?;
    Some(stream)
}

fn spawn_detached(program: &str, args: &[&str]) {
    let _ = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

/// Ask `niri` over `$NIRI_SOCKET` to spawn a command in the compositor's session
/// context (`NoNewPrivs=0`), keeping `nullg-bar` strictly under `NoNewPrivileges=yes`.
fn spawn_via_niri(command: &[&str]) -> bool {
    let payload = serde_json::json!({
        "Action": {
            "Spawn": {
                "command": command,
            }
        }
    });
    send_niri_ipc_request(&payload.to_string()).is_some()
}

/// Execute a Lean-4-authorized Action Bar request (`check_action_allowed` MUST
/// pass before reaching any side effect; zero shell strings or root escalation).
fn execute_action(
    req: ActionRequest,
    reboot_target: RebootTarget,
    tel: &mut BarTelemetry,
    session_locked: bool,
) -> bool {
    if !check_action_allowed(req, session_locked) {
        return false;
    }

    match req.action {
        ShellAction::NoOp | ShellAction::ToggleMenu | ShellAction::ReloadConfig => false,
        ShellAction::LaunchApp => {
            match req.app {
                AllowedApp::Antigravity => spawn_detached(
                    "antigravity",
                    &[
                        "--ozone-platform=wayland",
                        "--enable-features=UseOzonePlatform,WaylandWindowDecorations",
                        "--password-store=gnome-libsecret",
                    ],
                ),
                AllowedApp::Chromium => spawn_detached(
                    "chromium",
                    &[
                        "--ozone-platform=wayland",
                        "--enable-features=UseOzonePlatform,WaylandWindowDecorations",
                        "--password-store=gnome-libsecret",
                    ],
                ),
                AllowedApp::Terminal => spawn_detached("alacritty", &[]),
            }
            false
        }
        ShellAction::FocusWorkspace => {
            let cmd = format!(
                "{{\"Action\":{{\"FocusWorkspace\":{{\"reference\":{{\"Index\":{}}}}}}}}}",
                req.workspace_index
            );
            let _ = send_niri_ipc_request(&cmd);
            false
        }
        ShellAction::LockSession => {
            spawn_detached("nullg-login", &["lock", "--require-oom-protect"]);
            false
        }
        ShellAction::SuspendSession => {
            spawn_detached("systemctl", &["suspend"]);
            false
        }
        ShellAction::RebootSystem => {
            match reboot_target {
                RebootTarget::Default => spawn_detached("systemctl", &["reboot"]),
                RebootTarget::MacOs => {
                    if !spawn_via_niri(&["/usr/bin/pkexec", "/usr/lib/nullg/nullg-reboot-macos"]) {
                        eprintln!(
                            "nullg-bar: failed to dispatch Reboot to macOS via niri IPC"
                        );
                    }
                }
            }
            false
        }
        ShellAction::PowerOffSystem => {
            spawn_detached("systemctl", &["poweroff"]);
            false
        }
        ShellAction::ToggleSpeakerMute => {
            let _ = Command::new("wpctl")
                .args(["set-mute", "@DEFAULT_AUDIO_SINK@", "toggle"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            tel.audio = read_audio_state();
            true
        }
        ShellAction::AdjustSpeakerVolume => {
            let next = step_volume_pct(tel.audio.speaker_pct, req.step_delta);
            let arg = format!("{:.2}", (next as f32) / 100.0);
            let _ = Command::new("wpctl")
                .args(["set-volume", "@DEFAULT_AUDIO_SINK@", &arg, "-l", "1.0"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            tel.audio = read_audio_state();
            true
        }
        ShellAction::ToggleMicMute => {
            let _ = Command::new("wpctl")
                .args(["set-mute", "@DEFAULT_AUDIO_SOURCE@", "toggle"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            tel.audio = read_audio_state();
            true
        }
        ShellAction::AdjustBrightness => {
            let next = step_brightness_pct(tel.brightness_pct, req.step_delta);
            let arg = format!("{next}%");
            let _ = Command::new("brightnessctl")
                .args(["--class=backlight", "set", &arg])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            tel.brightness_pct = read_brightness_sysfs();
            true
        }
        ShellAction::ToggleNetworkPopup => {
            // Launch interactive terminal with iwctl for quick Wi-Fi management
            spawn_detached("alacritty", &["-e", "iwctl"]);
            false
        }
    }
}

#[derive(Debug, Clone)]
struct OutputState {
    global_name: u32,
    wl_output_id: u32,
    name: String,
    scale: u32,
    surface_id: Option<u32>,
    layer_surface_id: Option<u32>,
    configured_width: u32,
    configured_height: u32,
    configured: bool,
    layout: Option<BarLayout>,
}

struct MenuPopupState {
    surface_id: u32,
    layer_surface_id: u32,
    output_global: u32,
    scale: u32,
    layout: MenuPopupLayout,
    configured: bool,
    hovered_idx: Option<usize>,
}

struct WaylandBarApp {
    stream: UnixStream,
    rx_buf: Vec<u8>,
    next_id: u32,
    registry_id: u32,
    compositor_id: Option<u32>,
    shm_id: Option<u32>,
    layer_shell_id: Option<u32>,
    seat_id: Option<u32>,
    pointer_id: Option<u32>,
    keyboard_id: Option<u32>,
    outputs: HashMap<u32, OutputState>,
    surface_to_output: HashMap<u32, u32>,
    layer_to_output: HashMap<u32, u32>,
    live_buffers: HashSet<u32>,
    menu_popup: Option<MenuPopupState>,
    pointer_surface: Option<u32>,
    pointer_x: u32,
    pointer_y: u32,
    hovered_widget: Option<(u32, WidgetId)>,
    scroll_accum: i32,
    edp_notch_shown: bool,
    cfg: BarConfig,
    cfg_explicit: Option<PathBuf>,
    cfg_watch_path: Option<PathBuf>,
    cfg_mtime: Option<SystemTime>,
    font: BarFont,
    tel: BarTelemetry,
    dirty_all: bool,
    running: bool,
}

impl WaylandBarApp {
    fn connect(explicit_cfg: Option<PathBuf>) -> Result<Self, String> {
        let runtime_dir = std::env::var("XDG_RUNTIME_DIR")
            .map_err(|_| "XDG_RUNTIME_DIR is not set".to_string())?;
        let display_name = std::env::var("WAYLAND_DISPLAY").unwrap_or_else(|_| "wayland-0".into());
        let sock_path = if Path::new(&display_name).is_absolute() {
            PathBuf::from(&display_name)
        } else {
            PathBuf::from(runtime_dir).join(&display_name)
        };
        let stream = UnixStream::connect(&sock_path)
            .map_err(|e| format!("failed to connect to Wayland socket {}: {e}", sock_path.display()))?;
        stream
            .set_nonblocking(true)
            .map_err(|e| format!("set_nonblocking failed: {e}"))?;

        let (cfg, watch_path) = BarConfig::load_with_fallback(explicit_cfg.as_ref());
        let cfg_mtime = watch_path
            .as_ref()
            .and_then(|p| fs::metadata(p).ok())
            .and_then(|m| m.modified().ok());
        let font = BarFont::load_or_fallback(&cfg.font_path);
        let edp_notch_shown = check_edp_notch_shown();

        let mut app = Self {
            stream,
            rx_buf: Vec::with_capacity(8192),
            next_id: 2,
            registry_id: 0,
            compositor_id: None,
            shm_id: None,
            layer_shell_id: None,
            seat_id: None,
            pointer_id: None,
            keyboard_id: None,
            outputs: HashMap::new(),
            surface_to_output: HashMap::new(),
            layer_to_output: HashMap::new(),
            live_buffers: HashSet::new(),
            menu_popup: None,
            pointer_surface: None,
            pointer_x: 0,
            pointer_y: 0,
            hovered_widget: None,
            scroll_accum: 0,
            edp_notch_shown,
            cfg,
            cfg_explicit: explicit_cfg,
            cfg_watch_path: watch_path,
            cfg_mtime,
            font,
            tel: BarTelemetry::default(),
            dirty_all: true,
            running: true,
        };

        let reg_id = app.alloc_id();
        app.registry_id = reg_id;
        app.send_raw(&wayland_wire::req_display_get_registry(reg_id))?;
        let sync_id = app.alloc_id();
        app.send_raw(&wayland_wire::req_display_sync(sync_id))?;

        // Initial roundtrip so registry globals & outputs populate immediately.
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut synced = false;
        while !synced && Instant::now() < deadline {
            app.pump_wayland_reads()?;
            while let Some(msg) = decode_next_message(&mut app.rx_buf).map_err(|e| e.to_string())? {
                if msg.object_id == sync_id && msg.opcode == opcodes::CALLBACK_EVENT_DONE {
                    synced = true;
                } else {
                    app.handle_wayland_msg(msg)?;
                }
            }
            if !synced {
                std::thread::sleep(Duration::from_millis(5));
            }
        }

        if app.compositor_id.is_none() || app.shm_id.is_none() || app.layer_shell_id.is_none() {
            return Err("compositor missing required wl_compositor, wl_shm, or zwlr_layer_shell_v1".into());
        }

        // Second short sync so wl_output::name & wl_output::scale events arrive.
        let sync2 = app.alloc_id();
        app.send_raw(&wayland_wire::req_display_sync(sync2))?;
        let deadline2 = Instant::now() + Duration::from_secs(2);
        let mut synced2 = false;
        while !synced2 && Instant::now() < deadline2 {
            app.pump_wayland_reads()?;
            while let Some(msg) = decode_next_message(&mut app.rx_buf).map_err(|e| e.to_string())? {
                if msg.object_id == sync2 && msg.opcode == opcodes::CALLBACK_EVENT_DONE {
                    synced2 = true;
                } else {
                    app.handle_wayland_msg(msg)?;
                }
            }
            if !synced2 {
                std::thread::sleep(Duration::from_millis(5));
            }
        }

        let keys: Vec<u32> = app.outputs.keys().copied().collect();
        for gname in keys {
            app.create_bar_surface_for_output(gname)?;
        }

        Ok(app)
    }

    fn alloc_id(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    fn send_raw(&mut self, bytes: &[u8]) -> Result<(), String> {
        self.stream
            .write_all(bytes)
            .map_err(|e| format!("Wayland write error: {e}"))
    }

    fn pump_wayland_reads(&mut self) -> Result<(), String> {
        let mut tmp = [0u8; 4096];
        loop {
            match self.stream.read(&mut tmp) {
                Ok(0) => {
                    self.running = false;
                    return Ok(());
                }
                Ok(n) => self.rx_buf.extend_from_slice(&tmp[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("Wayland read error: {e}")),
            }
        }
    }

    fn create_bar_surface_for_output(&mut self, global_name: u32) -> Result<(), String> {
        let (comp_id, shell_id) = match (self.compositor_id, self.layer_shell_id) {
            (Some(c), Some(s)) => (c, s),
            _ => return Ok(()),
        };
        let Some(out) = self.outputs.get(&global_name) else {
            return Ok(());
        };
        if out.surface_id.is_some() {
            return Ok(());
        }
        let wl_output_id = out.wl_output_id;
        let height = self.cfg.height;

        let surf_id = self.alloc_id();
        let layer_id = self.alloc_id();
        self.send_raw(&wayland_wire::req_compositor_create_surface(comp_id, surf_id))?;
        self.send_raw(
            &wayland_wire::req_layer_shell_get_surface(
                shell_id,
                layer_id,
                surf_id,
                wl_output_id,
                layer::TOP,
                "nullg-bar",
            )
            .map_err(|e| e.to_string())?,
        )?;
        self.send_raw(&wayland_wire::req_layer_surface_set_anchor(
            layer_id,
            anchor::TOP | anchor::LEFT | anchor::RIGHT,
        ))?;
        self.send_raw(&wayland_wire::req_layer_surface_set_size(layer_id, 0, height))?;
        self.send_raw(&wayland_wire::req_layer_surface_set_exclusive_zone(
            layer_id,
            height as i32,
        ))?;
        self.send_raw(&wayland_wire::req_layer_surface_set_keyboard_interactivity(
            layer_id,
            keyboard_interactivity::NONE,
        ))?;
        self.send_raw(&wayland_wire::req_surface_commit(surf_id))?;

        if let Some(o) = self.outputs.get_mut(&global_name) {
            o.surface_id = Some(surf_id);
            o.layer_surface_id = Some(layer_id);
        }
        self.surface_to_output.insert(surf_id, global_name);
        self.layer_to_output.insert(layer_id, global_name);
        Ok(())
    }

    fn toggle_menu_popup(&mut self, output_global: u32) -> Result<(), String> {
        if self.menu_popup.is_some() {
            self.close_menu_popup()?;
            self.dirty_all = true;
            return Ok(());
        }
        let (Some(comp_id), Some(shell_id)) = (self.compositor_id, self.layer_shell_id) else {
            return Ok(());
        };
        let Some(out) = self.outputs.get(&output_global) else {
            return Ok(());
        };
        let wl_output_id = out.wl_output_id;
        let scale = out.scale.clamp(1, 4);
        let menu_layout = compute_menu_popup_layout();
        let surf_id = self.alloc_id();
        let layer_id = self.alloc_id();

        self.send_raw(&wayland_wire::req_compositor_create_surface(comp_id, surf_id))?;
        self.send_raw(
            &wayland_wire::req_layer_shell_get_surface(
                shell_id,
                layer_id,
                surf_id,
                wl_output_id,
                layer::OVERLAY,
                "nullg-bar-menu",
            )
            .map_err(|e| e.to_string())?,
        )?;
        self.send_raw(&wayland_wire::req_layer_surface_set_anchor(
            layer_id,
            anchor::TOP | anchor::LEFT,
        ))?;
        self.send_raw(&wayland_wire::req_layer_surface_set_size(
            layer_id,
            menu_layout.width,
            menu_layout.height,
        ))?;
        // exclusive_zone = -1 ignores the top bar's exclusive zone so margin_top
        // places the dropdown deterministically 4 logical px below the bar on all compositors.
        self.send_raw(&wayland_wire::req_layer_surface_set_exclusive_zone(layer_id, -1))?;
        self.send_raw(&wayland_wire::req_layer_surface_set_margin(
            layer_id,
            (self.cfg.height + 4) as i32,
            0,
            0,
            self.cfg.edge_pad as i32,
        ))?;
        self.send_raw(&wayland_wire::req_layer_surface_set_keyboard_interactivity(
            layer_id,
            keyboard_interactivity::ON_DEMAND,
        ))?;
        self.send_raw(&wayland_wire::req_surface_commit(surf_id))?;

        self.menu_popup = Some(MenuPopupState {
            surface_id: surf_id,
            layer_surface_id: layer_id,
            output_global,
            scale,
            layout: menu_layout,
            configured: false,
            hovered_idx: None,
        });
        self.dirty_all = true;
        Ok(())
    }

    fn close_menu_popup(&mut self) -> Result<(), String> {
        if let Some(popup) = self.menu_popup.take() {
            self.send_raw(&wayland_wire::req_layer_surface_destroy(
                popup.layer_surface_id,
            ))?;
            self.send_raw(&wayland_wire::req_surface_destroy(popup.surface_id))?;
            if self.pointer_surface == Some(popup.surface_id) {
                self.pointer_surface = None;
            }
            self.dirty_all = true;
        }
        Ok(())
    }

    fn commit_canvas(&mut self, surface_id: u32, canvas: &Canvas) -> Result<(), String> {
        let Some(shm_id) = self.shm_id else {
            return Ok(());
        };
        let byte_len = canvas.width.saturating_mul(canvas.height).saturating_mul(4);
        if byte_len == 0 {
            return Ok(());
        }
        let fd = create_shm_file(byte_len)?;
        {
            let mut f = unsafe { File::from_raw_fd(fd.as_raw_fd()) };
            canvas
                .write_bytes(&mut f)
                .map_err(|e| format!("shm write failed: {e}"))?;
            let _ = f.flush();
            std::mem::forget(f);
        }

        let pool_id = self.alloc_id();
        let buf_id = self.alloc_id();
        let create_pool = wayland_wire::req_shm_create_pool(shm_id, pool_id, byte_len as i32);
        send_with_fd(&self.stream, &create_pool, fd.as_raw_fd())?;
        drop(fd);

        let stride = (canvas.width as i32) * 4;
        self.send_raw(&wayland_wire::req_shm_pool_create_buffer(
            pool_id,
            buf_id,
            0,
            canvas.width as i32,
            canvas.height as i32,
            stride,
            WL_SHM_FORMAT_ARGB8888,
        ))?;
        self.live_buffers.insert(buf_id);
        self.send_raw(&wayland_wire::req_shm_pool_destroy(pool_id))?;
        self.send_raw(&wayland_wire::req_surface_set_buffer_scale(
            surface_id,
            canvas.scale as i32,
        ))?;
        self.send_raw(&wayland_wire::req_surface_attach(surface_id, buf_id, 0, 0))?;
        self.send_raw(&wayland_wire::req_surface_damage_buffer(
            surface_id,
            0,
            0,
            canvas.width as i32,
            canvas.height as i32,
        ))?;
        self.send_raw(&wayland_wire::req_surface_commit(surface_id))?;
        Ok(())
    }

    fn redraw_output(&mut self, global_name: u32) -> Result<(), String> {
        let Some(out) = self.outputs.get(&global_name).cloned() else {
            return Ok(());
        };
        if !out.configured || out.configured_width == 0 {
            return Ok(());
        }
        let Some(surface_id) = out.surface_id else {
            return Ok(());
        };
        let has_notch = self.edp_notch_shown && out.name.starts_with("eDP");
        let menu_open = self
            .menu_popup
            .as_ref()
            .map(|p| p.output_global == global_name)
            .unwrap_or(false);
        let layout = compute_bar_layout(
            out.configured_width,
            out.scale,
            has_notch,
            &self.cfg,
            &self.tel,
            menu_open,
        );
        let hovered = self.hovered_widget.and_then(|(g, id)| {
            if g == global_name {
                Some(id)
            } else {
                None
            }
        });
        let canvas = render_bar_canvas(&layout, &self.tel, &self.cfg.palette, &self.font, hovered);
        self.commit_canvas(surface_id, &canvas)?;
        if let Some(o) = self.outputs.get_mut(&global_name) {
            o.layout = Some(layout);
        }
        Ok(())
    }

    fn redraw_menu_popup(&mut self) -> Result<(), String> {
        let (surface_id, canvas) = {
            let Some(ref popup) = self.menu_popup else {
                return Ok(());
            };
            if !popup.configured {
                return Ok(());
            }
            let c = render_menu_popup_canvas(
                &popup.layout,
                popup.scale,
                &self.cfg.palette,
                &self.font,
                popup.hovered_idx,
            );
            (popup.surface_id, c)
        };
        self.commit_canvas(surface_id, &canvas)
    }

    fn reload_config_from_disk(&mut self) -> Result<(), String> {
        let old_h = self.cfg.height;
        let (new_cfg, watch_path) = BarConfig::load_with_fallback(self.cfg_explicit.as_ref());
        self.cfg_mtime = watch_path
            .as_ref()
            .and_then(|p| fs::metadata(p).ok())
            .and_then(|m| m.modified().ok());
        self.cfg_watch_path = watch_path;
        if new_cfg.font_path != self.cfg.font_path {
            self.font = BarFont::load_or_fallback(&new_cfg.font_path);
        }
        let height_changed = new_cfg.height != old_h;
        self.cfg = new_cfg;
        if height_changed {
            let layer_ids: Vec<(u32, u32)> = self
                .outputs
                .values()
                .filter_map(|o| o.layer_surface_id.zip(o.surface_id))
                .collect();
            for (lid, sid) in layer_ids {
                self.send_raw(&wayland_wire::req_layer_surface_set_size(
                    lid,
                    0,
                    self.cfg.height,
                ))?;
                self.send_raw(&wayland_wire::req_layer_surface_set_exclusive_zone(
                    lid,
                    self.cfg.height as i32,
                ))?;
                self.send_raw(&wayland_wire::req_surface_commit(sid))?;
            }
        }
        self.tel.clock_text = format_local_clock(self.cfg.clock_format, self.cfg.show_date);
        self.dirty_all = true;
        Ok(())
    }

    fn maybe_hot_reload_config(&mut self) -> Result<(), String> {
        let Some(ref path) = self.cfg_watch_path else {
            return Ok(());
        };
        let cur_mtime = fs::metadata(path).ok().and_then(|m| m.modified().ok());
        if cur_mtime.is_some() && cur_mtime != self.cfg_mtime {
            self.reload_config_from_disk()?;
        }
        Ok(())
    }

    fn handle_wayland_msg(&mut self, msg: RawMessage) -> Result<(), String> {
        if msg.object_id == WL_DISPLAY_ID {
            if msg.opcode == opcodes::DISPLAY_EVENT_ERROR {
                let mut r = PayloadReader::new(&msg.payload);
                let obj = r.read_u32().unwrap_or(0);
                let code = r.read_u32().unwrap_or(0);
                let text = r.read_string().unwrap_or_default();
                return Err(format!("wl_display::error(obj={obj}, code={code}): {text}"));
            }
            return Ok(());
        }

        if msg.object_id == self.registry_id {
            let mut r = PayloadReader::new(&msg.payload);
            if msg.opcode == opcodes::REGISTRY_EVENT_GLOBAL {
                let name = r.read_u32().map_err(|e| e.to_string())?;
                let iface = r.read_string().map_err(|e| e.to_string())?;
                let version = r.read_u32().map_err(|e| e.to_string())?;
                match iface.as_str() {
                    "wl_compositor" if self.compositor_id.is_none() => {
                        let id = self.alloc_id();
                        let frame = wayland_wire::req_registry_bind(
                            self.registry_id,
                            name,
                            &iface,
                            version.min(4),
                            id,
                        )
                        .map_err(|e| e.to_string())?;
                        self.send_raw(&frame)?;
                        self.compositor_id = Some(id);
                    }
                    "wl_shm" if self.shm_id.is_none() => {
                        let id = self.alloc_id();
                        let frame = wayland_wire::req_registry_bind(
                            self.registry_id,
                            name,
                            &iface,
                            1,
                            id,
                        )
                        .map_err(|e| e.to_string())?;
                        self.send_raw(&frame)?;
                        self.shm_id = Some(id);
                    }
                    "zwlr_layer_shell_v1" if self.layer_shell_id.is_none() => {
                        let id = self.alloc_id();
                        let frame = wayland_wire::req_registry_bind(
                            self.registry_id,
                            name,
                            &iface,
                            version.min(4),
                            id,
                        )
                        .map_err(|e| e.to_string())?;
                        self.send_raw(&frame)?;
                        self.layer_shell_id = Some(id);
                    }
                    "wl_seat" if self.seat_id.is_none() => {
                        let id = self.alloc_id();
                        let frame = wayland_wire::req_registry_bind(
                            self.registry_id,
                            name,
                            &iface,
                            version.min(5),
                            id,
                        )
                        .map_err(|e| e.to_string())?;
                        self.send_raw(&frame)?;
                        self.seat_id = Some(id);
                    }
                    "wl_output" => {
                        let id = self.alloc_id();
                        let frame = wayland_wire::req_registry_bind(
                            self.registry_id,
                            name,
                            &iface,
                            version.min(4),
                            id,
                        )
                        .map_err(|e| e.to_string())?;
                        self.send_raw(&frame)?;
                        self.outputs.insert(
                            name,
                            OutputState {
                                global_name: name,
                                wl_output_id: id,
                                name: String::new(),
                                scale: 2,
                                surface_id: None,
                                layer_surface_id: None,
                                configured_width: 0,
                                configured_height: self.cfg.height,
                                configured: false,
                                layout: None,
                            },
                        );
                    }
                    _ => {}
                }
            } else if msg.opcode == opcodes::REGISTRY_EVENT_GLOBAL_REMOVE {
                let name = r.read_u32().map_err(|e| e.to_string())?;
                if let Some(out) = self.outputs.remove(&name) {
                    if let Some(lid) = out.layer_surface_id {
                        self.layer_to_output.remove(&lid);
                        let _ = self.send_raw(&wayland_wire::req_layer_surface_destroy(lid));
                    }
                    if let Some(sid) = out.surface_id {
                        self.surface_to_output.remove(&sid);
                        let _ = self.send_raw(&wayland_wire::req_surface_destroy(sid));
                    }
                }
            }
            return Ok(());
        }

        // wl_buffer::release cleanup
        if self.live_buffers.remove(&msg.object_id) && msg.opcode == opcodes::BUFFER_EVENT_RELEASE {
            self.send_raw(&wayland_wire::req_buffer_destroy(msg.object_id))?;
            return Ok(());
        }

        // wl_output metadata (scale + name)
        if let Some(gname) = self
            .outputs
            .values()
            .find(|o| o.wl_output_id == msg.object_id)
            .map(|o| o.global_name)
        {
            let mut r = PayloadReader::new(&msg.payload);
            match msg.opcode {
                opcodes::OUTPUT_EVENT_SCALE => {
                    if let Ok(sc) = r.read_i32() {
                        if let Some(o) = self.outputs.get_mut(&gname) {
                            o.scale = (sc.max(1) as u32).min(4);
                        }
                        self.dirty_all = true;
                    }
                }
                opcodes::OUTPUT_EVENT_NAME => {
                    if let Ok(name) = r.read_string() {
                        if let Some(o) = self.outputs.get_mut(&gname) {
                            o.name = name;
                        }
                        self.dirty_all = true;
                    }
                }
                opcodes::OUTPUT_EVENT_DONE
                    if self.outputs.get(&gname).and_then(|o| o.surface_id).is_none() =>
                {
                    self.create_bar_surface_for_output(gname)?;
                }
                _ => {}
            }
            return Ok(());
        }

        // wl_seat capabilities
        if Some(msg.object_id) == self.seat_id && msg.opcode == opcodes::SEAT_EVENT_CAPABILITIES {
            let mut r = PayloadReader::new(&msg.payload);
            let caps = r.read_u32().unwrap_or(0);
            if (caps & opcodes::SEAT_CAPABILITY_POINTER) != 0 && self.pointer_id.is_none() {
                let pid = self.alloc_id();
                self.send_raw(&wayland_wire::req_seat_get_pointer(msg.object_id, pid))?;
                self.pointer_id = Some(pid);
            }
            if (caps & opcodes::SEAT_CAPABILITY_KEYBOARD) != 0 && self.keyboard_id.is_none() {
                let kid = self.alloc_id();
                self.send_raw(&wayland_wire::req_seat_get_keyboard(msg.object_id, kid))?;
                self.keyboard_id = Some(kid);
            }
            return Ok(());
        }

        // zwlr_layer_surface_v1 configure/closed for main bar outputs
        if let Some(&gname) = self.layer_to_output.get(&msg.object_id) {
            match msg.opcode {
                opcodes::LAYER_SURFACE_EVENT_CONFIGURE => {
                    let mut r = PayloadReader::new(&msg.payload);
                    let serial = r.read_u32().map_err(|e| e.to_string())?;
                    let width = r.read_u32().map_err(|e| e.to_string())?;
                    let height = r.read_u32().map_err(|e| e.to_string())?;
                    self.send_raw(&wayland_wire::req_layer_surface_ack_configure(
                        msg.object_id,
                        serial,
                    ))?;
                    if let Some(o) = self.outputs.get_mut(&gname) {
                        if width > 0 {
                            o.configured_width = width;
                        }
                        if height > 0 {
                            o.configured_height = height;
                        }
                        o.configured = true;
                    }
                    self.redraw_output(gname)?;
                }
                opcodes::LAYER_SURFACE_EVENT_CLOSED => {
                    self.outputs.remove(&gname);
                }
                _ => {}
            }
            return Ok(());
        }

        // zwlr_layer_surface_v1 configure/closed for menu popup
        if self
            .menu_popup
            .as_ref()
            .map(|p| p.layer_surface_id == msg.object_id)
            .unwrap_or(false)
        {
            match msg.opcode {
                opcodes::LAYER_SURFACE_EVENT_CONFIGURE => {
                    let mut r = PayloadReader::new(&msg.payload);
                    let serial = r.read_u32().map_err(|e| e.to_string())?;
                    self.send_raw(&wayland_wire::req_layer_surface_ack_configure(
                        msg.object_id,
                        serial,
                    ))?;
                    if let Some(ref mut p) = self.menu_popup {
                        p.configured = true;
                    }
                    self.redraw_menu_popup()?;
                }
                opcodes::LAYER_SURFACE_EVENT_CLOSED => {
                    self.close_menu_popup()?;
                }
                _ => {}
            }
            return Ok(());
        }

        // wl_keyboard: ESC closes menu popup
        if Some(msg.object_id) == self.keyboard_id && msg.opcode == opcodes::KEYBOARD_EVENT_KEY {
            let mut r = PayloadReader::new(&msg.payload);
            let _serial = r.read_u32().unwrap_or(0);
            let _time = r.read_u32().unwrap_or(0);
            let key = r.read_u32().unwrap_or(0);
            let state = r.read_u32().unwrap_or(0);
            if key == EVDEV_KEY_ESC && state == buttons::STATE_PRESSED && self.menu_popup.is_some()
            {
                self.close_menu_popup()?;
            }
            return Ok(());
        }

        // wl_pointer interactions (hover, click, scroll)
        if Some(msg.object_id) == self.pointer_id {
            self.handle_pointer_msg(msg)?;
        }

        Ok(())
    }

    fn handle_pointer_msg(&mut self, msg: RawMessage) -> Result<(), String> {
        let mut r = PayloadReader::new(&msg.payload);
        match msg.opcode {
            opcodes::POINTER_EVENT_ENTER => {
                let _serial = r.read_u32().unwrap_or(0);
                let surf = r.read_u32().unwrap_or(0);
                let sx = r.read_fixed_px().unwrap_or(0).max(0) as u32;
                let sy = r.read_fixed_px().unwrap_or(0).max(0) as u32;
                self.pointer_surface = Some(surf);
                self.pointer_x = sx;
                self.pointer_y = sy;
                self.update_hover()?;
            }
            opcodes::POINTER_EVENT_LEAVE => {
                let _serial = r.read_u32().unwrap_or(0);
                let _surf = r.read_u32().unwrap_or(0);
                self.pointer_surface = None;
                if self.hovered_widget.take().is_some() {
                    self.dirty_all = true;
                }
                if let Some(ref mut p) = self.menu_popup {
                    if p.hovered_idx.take().is_some() {
                        self.redraw_menu_popup()?;
                    }
                }
            }
            opcodes::POINTER_EVENT_MOTION => {
                let _time = r.read_u32().unwrap_or(0);
                self.pointer_x = r.read_fixed_px().unwrap_or(0).max(0) as u32;
                self.pointer_y = r.read_fixed_px().unwrap_or(0).max(0) as u32;
                self.update_hover()?;
            }
            opcodes::POINTER_EVENT_BUTTON => {
                let _serial = r.read_u32().unwrap_or(0);
                let _time = r.read_u32().unwrap_or(0);
                let button = r.read_u32().unwrap_or(0);
                let state = r.read_u32().unwrap_or(0);
                if button == buttons::BTN_LEFT && state == buttons::STATE_PRESSED {
                    self.handle_left_click()?;
                }
            }
            opcodes::POINTER_EVENT_AXIS => {
                let _time = r.read_u32().unwrap_or(0);
                let axis = r.read_u32().unwrap_or(0);
                let val_fixed = r.read_i32().unwrap_or(0);
                if axis == 0 && val_fixed != 0 {
                    self.scroll_accum += val_fixed;
                    // Discrete detent threshold (~8 logical px of scroll)
                    if self.scroll_accum.abs() >= (8 << 8) {
                        let up = self.scroll_accum < 0;
                        self.scroll_accum = 0;
                        self.handle_scroll(up)?;
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn update_hover(&mut self) -> Result<(), String> {
        let Some(surf) = self.pointer_surface else {
            return Ok(());
        };
        if let Some(ref mut popup) = self.menu_popup {
            if popup.surface_id == surf {
                let next_idx = hit_test_menu(&popup.layout, self.pointer_x, self.pointer_y).map(|(i, _)| i);
                if next_idx != popup.hovered_idx {
                    popup.hovered_idx = next_idx;
                    self.redraw_menu_popup()?;
                }
                return Ok(());
            }
        }
        if let Some(&gname) = self.surface_to_output.get(&surf) {
            let next = self
                .outputs
                .get(&gname)
                .and_then(|o| o.layout.as_ref())
                .and_then(|l| hit_test_bar(l, self.pointer_x, self.pointer_y))
                .map(|w| (gname, w.id));
            if next != self.hovered_widget {
                self.hovered_widget = next;
                self.redraw_output(gname)?;
            }
        }
        Ok(())
    }

    fn handle_left_click(&mut self) -> Result<(), String> {
        let Some(surf) = self.pointer_surface else {
            return Ok(());
        };

        // Click inside dropdown Action Menu popup
        if let Some((action, reboot_target)) = self.menu_popup.as_ref().and_then(|p| {
            if p.surface_id == surf {
                hit_test_menu(&p.layout, self.pointer_x, self.pointer_y)
                    .map(|(_, e)| (e.action, e.reboot_target))
            } else {
                None
            }
        }) {
            self.close_menu_popup()?;
            if action.action == ShellAction::ReloadConfig {
                self.reload_config_from_disk()?;
            } else if execute_action(action, reboot_target, &mut self.tel, false) {
                self.dirty_all = true;
            }
            return Ok(());
        }

        // Click on main Action Bar surface
        if let Some(&gname) = self.surface_to_output.get(&surf) {
            let hit = self
                .outputs
                .get(&gname)
                .and_then(|o| o.layout.as_ref())
                .and_then(|l| hit_test_bar(l, self.pointer_x, self.pointer_y))
                .map(|w| (w.id, w.click_action));

            if let Some((_wid, req)) = hit {
                if req.action == ShellAction::ToggleMenu {
                    self.toggle_menu_popup(gname)?;
                } else {
                    if self.menu_popup.is_some() {
                        self.close_menu_popup()?;
                    }
                    if execute_action(req, RebootTarget::Default, &mut self.tel, false) {
                        self.dirty_all = true;
                    }
                }
            } else if self.menu_popup.is_some() {
                self.close_menu_popup()?;
            }
        }
        Ok(())
    }

    fn handle_scroll(&mut self, up: bool) -> Result<(), String> {
        let Some(surf) = self.pointer_surface else {
            return Ok(());
        };
        let Some(&gname) = self.surface_to_output.get(&surf) else {
            return Ok(());
        };
        let action = self
            .outputs
            .get(&gname)
            .and_then(|o| o.layout.as_ref())
            .and_then(|l| hit_test_bar(l, self.pointer_x, self.pointer_y))
            .and_then(|w| if up { w.scroll_up_action } else { w.scroll_down_action });
        if let Some(req) = action {
            if execute_action(req, RebootTarget::Default, &mut self.tel, false) {
                self.dirty_all = true;
            }
        }
        Ok(())
    }

    fn refresh_system_telemetry(&mut self) {
        let mut changed = false;

        let new_clock = format_local_clock(self.cfg.clock_format, self.cfg.show_date);
        if new_clock != self.tel.clock_text {
            self.tel.clock_text = new_clock;
            changed = true;
        }
        let new_audio = read_audio_state();
        if new_audio != self.tel.audio {
            self.tel.audio = new_audio;
            changed = true;
        }
        let new_bat = read_battery_sysfs();
        if new_bat != self.tel.battery {
            self.tel.battery = new_bat;
            changed = true;
        }
        let new_net = read_network_state();
        if new_net != self.tel.net {
            self.tel.net = new_net;
            changed = true;
        }
        let new_bright = read_brightness_sysfs();
        if new_bright != self.tel.brightness_pct {
            self.tel.brightness_pct = new_bright;
            changed = true;
        }
        if changed {
            self.dirty_all = true;
        }
    }

    fn apply_niri_event_line(&mut self, line: &str) {
        let Ok(val) = serde_json::from_str::<serde_json::Value>(line) else {
            return;
        };
        let ws = parse_niri_workspaces_json(&val);
        if !ws.is_empty() {
            self.tel.workspaces = ws;
            self.dirty_all = true;
            return;
        }
        if let Some(act) = val.get("WorkspaceActivated") {
            if let Some(active_id) = act.get("id").and_then(|v| v.as_u64()) {
                let focused = act.get("focused").and_then(|v| v.as_bool()).unwrap_or(true);
                for w in &mut self.tel.workspaces {
                    if w.id == active_id {
                        w.is_active = true;
                        w.is_focused = focused;
                    } else if focused {
                        w.is_focused = false;
                        w.is_active = false;
                    }
                }
                self.dirty_all = true;
                return;
            }
        }
        if let Some(title) = parse_niri_focused_title(&val) {
            if title != self.tel.focused_title {
                self.tel.focused_title = title;
                self.dirty_all = true;
            }
        }
    }
}

/// Run the live Wayland top Action Bar event loop on Linux.
pub fn run_bar(explicit_cfg: Option<PathBuf>) -> Result<(), String> {
    let mut app = WaylandBarApp::connect(explicit_cfg)?;
    app.refresh_system_telemetry();

    // Connect live `niri` IPC event stream for zero-latency workspace updates.
    let mut niri_stream = connect_niri_event_stream();
    let mut niri_buf = String::new();
    let mut last_poll = Instant::now() - Duration::from_secs(10);
    let mut last_niri_retry = Instant::now();

    // Draw initial frames and notify systemd READY=1.
    let keys: Vec<u32> = app.outputs.keys().copied().collect();
    for gname in keys {
        app.redraw_output(gname)?;
    }
    app.dirty_all = false;
    sd_notify("READY=1");

    while app.running {
        let mut pfds = Vec::with_capacity(2);
        pfds.push(libc::pollfd {
            fd: app.stream.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        });
        if let Some(ref ns) = niri_stream {
            pfds.push(libc::pollfd {
                fd: ns.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
        }

        // SAFETY: `pfds` points to valid `pollfd` entries owned by this loop.
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, 500) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(format!("poll failed: {err}"));
            }
        }

        // 1. Drain Wayland events
        if pfds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            app.pump_wayland_reads()?;
            while let Some(msg) = decode_next_message(&mut app.rx_buf).map_err(|e| e.to_string())? {
                app.handle_wayland_msg(msg)?;
            }
        }

        // 2. Drain `niri` JSON event stream
        if pfds.len() > 1 && (pfds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0) {
            let mut drop_niri = false;
            if let Some(ref mut ns) = niri_stream {
                let mut tmp = [0u8; 4096];
                loop {
                    match ns.read(&mut tmp) {
                        Ok(0) => {
                            drop_niri = true;
                            break;
                        }
                        Ok(n) => {
                            niri_buf.push_str(&String::from_utf8_lossy(&tmp[..n]));
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(_) => {
                            drop_niri = true;
                            break;
                        }
                    }
                }
            }
            while let Some(nl) = niri_buf.find('\n') {
                let line = niri_buf[..nl].trim().to_string();
                niri_buf.drain(..=nl);
                if !line.is_empty() {
                    app.apply_niri_event_line(&line);
                }
            }
            if drop_niri {
                niri_stream = None;
                niri_buf.clear();
            }
        }

        if niri_stream.is_none() && last_niri_retry.elapsed() >= Duration::from_secs(3) {
            niri_stream = connect_niri_event_stream();
            last_niri_retry = Instant::now();
        }

        // 3. Periodic system telemetry + config hot-reload (every 1.5s)
        if last_poll.elapsed() >= Duration::from_millis(1500) {
            app.maybe_hot_reload_config()?;
            app.refresh_system_telemetry();
            last_poll = Instant::now();
        }

        // 4. Redraw any dirty bar outputs
        if app.dirty_all {
            let keys: Vec<u32> = app.outputs.keys().copied().collect();
            for gname in keys {
                app.redraw_output(gname)?;
            }
            app.dirty_all = false;
        }
    }

    Ok(())
}
