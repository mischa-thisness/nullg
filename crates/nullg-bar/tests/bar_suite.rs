#![forbid(unsafe_code)]

use nullg_bar::config::{BarConfig, ClockFormat, WidgetKind};
use nullg_bar::layout::{
    check_action_allowed, compute_bar_layout, compute_menu_popup_layout, hit_test_bar,
    hit_test_menu, make_action, RebootTarget, WidgetId,
};
use nullg_bar::macos_boot::{
    is_linux_volume_name, parse_bless_volumes, select_macos_volume, verify_boot_target_output,
};
use nullg_bar::oom::verify_oom_score_str;
use nullg_bar::render::{render_bar_canvas, render_menu_popup_canvas, BarFont};
use nullg_bar::telemetry::{
    build_battery_state, compute_brightness_pct, parse_iw_link, parse_niri_focused_title,
    parse_niri_workspaces_json, parse_proc_net_default_routes, parse_proc_net_wireless_pct,
    parse_wpctl_headphones, parse_wpctl_volume, AudioState, BarTelemetry, NetKind, WorkspaceInfo,
};
use nullg_bar::wayland_wire::{
    anchor, decode_next_message, layer, opcodes, req_layer_shell_get_surface,
    req_layer_surface_set_anchor, req_layer_surface_set_exclusive_zone,
    req_surface_set_buffer_scale, PayloadReader, WireError,
};
use shell_policy_core::{
    action_privilege_class, rects_disjoint, AllowedApp, PrivilegeClass, ShellAction,
};

fn sample_j516s_telemetry() -> BarTelemetry {
    BarTelemetry {
        workspaces: vec![
            WorkspaceInfo {
                id: 1,
                idx: 1,
                name: None,
                output: Some("eDP-1".into()),
                is_focused: true,
                is_active: true,
                has_window: true,
            },
            WorkspaceInfo {
                id: 2,
                idx: 2,
                name: None,
                output: Some("eDP-1".into()),
                is_focused: false,
                is_active: false,
                has_window: false,
            },
        ],
        focused_title: "Antigravity".into(),
        net: NetKind::Wifi {
            iface: "wld0".into(),
            ssid: "compassion".into(),
            signal_pct: 62,
        },
        audio: AudioState {
            speaker_pct: 70,
            speaker_muted: false,
            headphones_active: false,
            mic_pct: 70,
            mic_muted: false,
        },
        battery: build_battery_state(100, "Full", true),
        brightness_pct: 35,
        clock_text: "Tue Dec 8  9:45 PM".into(),
        active_gen: "gen-0004".into(),
    }
}

#[test]
fn j516s_layout_keeps_every_widget_out_of_notch_and_disjoint() {
    let cfg = BarConfig::default();
    let tel = sample_j516s_telemetry();
    let layout = compute_bar_layout(1728, 2, true, &cfg, &tel, false);

    assert_eq!(layout.geometry.bar_height, 37);
    assert_eq!(layout.geometry.exclusive_zone, 37);
    assert_eq!(layout.geometry.notch_x0, 742);
    assert_eq!(layout.geometry.notch_x1, 986);

    // Expect Menu + 2 Workspaces on left; Internet + Mic + Volume + Battery + Clock on right
    assert_eq!(layout.widgets.len(), 8);
    assert!(layout.widgets.iter().any(|w| w.id == WidgetId::Menu));
    assert!(layout.widgets.iter().any(|w| w.id == WidgetId::Workspace(1)));
    assert!(layout.widgets.iter().any(|w| w.id == WidgetId::Workspace(2)));
    assert!(layout.widgets.iter().any(|w| w.id == WidgetId::Internet));
    assert!(layout.widgets.iter().any(|w| w.id == WidgetId::Mic));
    assert!(layout.widgets.iter().any(|w| w.id == WidgetId::Volume));
    assert!(layout.widgets.iter().any(|w| w.id == WidgetId::Battery));
    assert!(layout.widgets.iter().any(|w| w.id == WidgetId::Clock));

    // Notch avoidance & strict pairwise disjointness
    for (i, a) in layout.widgets.iter().enumerate() {
        assert!(a.rect.x0 < a.rect.x1);
        assert!(a.rect.x1 <= layout.geometry.output_width);
        let outside_notch =
            a.rect.x1 <= layout.geometry.notch_x0 || a.rect.x0 >= layout.geometry.notch_x1;
        assert!(
            outside_notch,
            "widget {:?} ({:?}) overlapped notch [{}, {})",
            a.id, a.rect, layout.geometry.notch_x0, layout.geometry.notch_x1
        );
        for b in layout.widgets.iter().skip(i + 1) {
            assert!(
                rects_disjoint(a.rect, b.rect),
                "widgets {:?} and {:?} overlap",
                a.id,
                b.id
            );
        }
    }

    // Clicking inside notch hits NOTHING
    assert!(hit_test_bar(&layout, 864, 18).is_none());
    // Clicking center of Menu widget hits Menu
    let menu = layout
        .widgets
        .iter()
        .find(|w| w.id == WidgetId::Menu)
        .unwrap();
    let hit = hit_test_bar(&layout, (menu.rect.x0 + menu.rect.x1) / 2, 18).unwrap();
    assert_eq!(hit.id, WidgetId::Menu);
}

#[test]
fn adaptable_bar_toml_reorders_and_clamps_safely() {
    let custom = r##"
        height = 999
        notch_width = 240
        left_widgets = ["menu", "workspaces", "title"]
        right_widgets = ["brightness", "internet", "mic", "volume", "battery", "clock"]
        clock_format = "24h"
        show_date = false
        accent_color = "#00e5ff"
        menu_label = "0g"
    "##;
    let cfg = BarConfig::parse_toml(custom);
    assert_eq!(cfg.height, 64); // clamped by shell-policy-core BAR_HEIGHT_MAX_LOGICAL
    assert_eq!(
        cfg.left_widgets,
        vec![WidgetKind::Menu, WidgetKind::Workspaces, WidgetKind::Title]
    );
    assert_eq!(
        cfg.right_widgets,
        vec![
            WidgetKind::Brightness,
            WidgetKind::Internet,
            WidgetKind::Mic,
            WidgetKind::Volume,
            WidgetKind::Battery,
            WidgetKind::Clock
        ]
    );
    assert_eq!(cfg.clock_format, ClockFormat::Hour24);
    assert!(!cfg.show_date);
    assert_eq!(cfg.palette.accent, 0xFF00_E5FF);
    assert_eq!(cfg.menu_label, "0g");

    // Even with extreme widget load on a narrow 900px notched screen, zero notch overlap occurs
    let tel = sample_j516s_telemetry();
    let layout = compute_bar_layout(900, 2, true, &cfg, &tel, false);
    for w in &layout.widgets {
        assert!(w.rect.x1 <= layout.geometry.notch_x0 || w.rect.x0 >= layout.geometry.notch_x1);
    }
}

#[test]
fn menu_popup_actions_are_non_escalating_and_hit_testable() {
    let menu = compute_menu_popup_layout();
    assert_eq!(menu.entries.len(), 9);
    let macos_entry = menu
        .entries
        .iter()
        .find(|e| e.label == "Reboot to macOS")
        .expect("Reboot to macOS entry must exist in Action Menu");
    assert_eq!(macos_entry.action.action, ShellAction::RebootSystem);
    assert_eq!(macos_entry.reboot_target, RebootTarget::MacOs);
    assert!(!macos_entry.destructive);
    assert_eq!(
        menu.entries
            .iter()
            .filter(|e| e.reboot_target == RebootTarget::MacOs)
            .count(),
        1
    );
    for (i, e) in menu.entries.iter().enumerate() {
        assert_ne!(
            action_privilege_class(e.action.action),
            PrivilegeClass::ForbiddenPrivileged
        );
        assert!(check_action_allowed(e.action, false));
        assert!(!check_action_allowed(e.action, true)); // fail-closed when locked
        let hit = hit_test_menu(&menu, (e.rect.x0 + e.rect.x1) / 2, (e.rect.y0 + e.rect.y1) / 2)
            .unwrap();
        assert_eq!(hit.0, i);
    }

    // Invalid workspace index or oversized volume step fails closed
    assert!(!check_action_allowed(
        make_action(ShellAction::FocusWorkspace, AllowedApp::Antigravity, 0, 0),
        false
    ));
    assert!(!check_action_allowed(
        make_action(
            ShellAction::AdjustSpeakerVolume,
            AllowedApp::Antigravity,
            0,
            25
        ),
        false
    ));
}

#[test]
fn render_hidpi_scale2_bar_and_menu_dimensions_exact() {
    let cfg = BarConfig::default();
    let tel = sample_j516s_telemetry();
    let layout = compute_bar_layout(1728, 2, true, &cfg, &tel, true);
    let font = BarFont::fallback_only();

    let bar_canvas = render_bar_canvas(&layout, &tel, &cfg.palette, &font, Some(WidgetId::Volume));
    assert_eq!(bar_canvas.width, 3456);
    assert_eq!(bar_canvas.height, 74);
    assert_eq!(bar_canvas.pixels.len(), 3456 * 74);

    // Center notch pixels (y=20..50, x=1728) remain pure OLED black (#000000)
    assert_eq!(bar_canvas.pixels[30 * 3456 + 1728], 0xFF00_0000);

    let menu = compute_menu_popup_layout();
    let menu_canvas = render_menu_popup_canvas(&menu, 2, &cfg.palette, &font, Some(0));
    assert_eq!(menu_canvas.width, (menu.width * 2) as usize);
    assert_eq!(menu_canvas.height, (menu.height * 2) as usize);
}

#[test]
fn telemetry_parsers_match_live_j516s_outputs() {
    assert_eq!(parse_wpctl_volume("Volume: 0.70\n"), Some((70, false)));
    assert_eq!(
        parse_wpctl_volume("Volume: 0.45 [MUTED]\n"),
        Some((45, true))
    );
    assert_eq!(parse_wpctl_volume("Volume: 1.50\n"), Some((100, false)));

    let wpctl_status = r#"
Audio
 ├─ Sinks:
 │  *   64. Built-in Audio Speakers             [vol: 0.70]
 │      65. Headphones                          [vol: 0.40]
 ├─ Sources:
"#;
    assert!(!parse_wpctl_headphones(wpctl_status));
    let wpctl_hp = wpctl_status.replace("*   64.", "    64.").replace("    65.", "*   65.");
    assert!(parse_wpctl_headphones(&wpctl_hp));

    let proc_route = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n\
                      enu1u2\t00000000\t01002A0A\t0003\t0\t0\t102\t00000000\n\
                      wld0\t00000000\t0104A8C0\t0003\t0\t0\t600\t00000000\n";
    let routes = parse_proc_net_default_routes(proc_route);
    assert_eq!(routes[0], ("enu1u2".to_string(), 102));
    assert_eq!(routes[1], ("wld0".to_string(), 600));

    let iw_out = "Connected to dc:69:b5:08:2a:a6 (on wld0)\n\tSSID: compassion\n\tsignal: -59 dBm\n";
    assert_eq!(parse_iw_link(iw_out), Some(("compassion".to_string(), 62)));

    let proc_wireless = "Inter-| sta-|   Quality\n face | tus | link level noise\n  wld0: 0000   51.  -59.  -256\n";
    assert_eq!(parse_proc_net_wireless_pct(proc_wireless, "wld0"), Some(62));

    let niri_ws: serde_json::Value = serde_json::from_str(
        r#"{"WorkspacesChanged":{"workspaces":[{"id":1,"idx":1,"name":null,"output":"eDP-1","is_urgent":false,"is_active":true,"is_focused":true,"active_window_id":2},{"id":2,"idx":2,"name":null,"output":"eDP-1","is_urgent":false,"is_active":false,"is_focused":false,"active_window_id":null}]}}"#,
    )
    .unwrap();
    let parsed_ws = parse_niri_workspaces_json(&niri_ws);
    assert_eq!(parsed_ws.len(), 2);
    assert!(parsed_ws[0].is_focused);
    assert!(!parsed_ws[1].has_window);

    let niri_win: serde_json::Value = serde_json::from_str(
        r#"{"WindowsChanged":{"windows":[{"id":2,"title":"Antigravity","app_id":"antigravity","is_focused":true}]}}"#,
    )
    .unwrap();
    assert_eq!(
        parse_niri_focused_title(&niri_win),
        Some("Antigravity".to_string())
    );

    assert_eq!(compute_brightness_pct(0, 500), 1); // floored at 1%
    assert_eq!(compute_brightness_pct(500, 500), 100);
}

#[test]
fn wayland_layer_shell_wire_codec_roundtrips_and_rejects_malformed() {
    let mut stream = Vec::new();
    stream.extend_from_slice(
        &req_layer_shell_get_surface(6, 10, 9, 44, layer::TOP, "nullg-bar").unwrap(),
    );
    stream.extend_from_slice(&req_layer_surface_set_anchor(
        10,
        anchor::TOP | anchor::LEFT | anchor::RIGHT,
    ));
    stream.extend_from_slice(&req_layer_surface_set_exclusive_zone(10, 37));
    stream.extend_from_slice(&req_surface_set_buffer_scale(9, 2));

    let m1 = decode_next_message(&mut stream).unwrap().unwrap();
    assert_eq!(m1.object_id, 6);
    assert_eq!(m1.opcode, opcodes::LAYER_SHELL_GET_LAYER_SURFACE);
    let mut r = PayloadReader::new(&m1.payload);
    assert_eq!(r.read_u32().unwrap(), 10);
    assert_eq!(r.read_u32().unwrap(), 9);
    assert_eq!(r.read_u32().unwrap(), 44);
    assert_eq!(r.read_u32().unwrap(), layer::TOP);
    assert_eq!(r.read_string().unwrap(), "nullg-bar");

    let m2 = decode_next_message(&mut stream).unwrap().unwrap();
    assert_eq!(m2.opcode, opcodes::LAYER_SURFACE_SET_ANCHOR);
    let m3 = decode_next_message(&mut stream).unwrap().unwrap();
    assert_eq!(m3.opcode, opcodes::LAYER_SURFACE_SET_EXCLUSIVE_ZONE);
    let m4 = decode_next_message(&mut stream).unwrap().unwrap();
    assert_eq!(m4.opcode, opcodes::SURFACE_SET_BUFFER_SCALE);
    assert!(decode_next_message(&mut stream).unwrap().is_none());

    // Malformed unaligned size rejected fail-closed
    let mut bad = vec![1, 0, 0, 0, 0, 0, 9, 0, 0];
    assert_eq!(
        decode_next_message(&mut bad),
        Err(WireError::InvalidHeaderSize(9))
    );
}

#[test]
fn oom_score_guard_enforces_shell_policy_core_band() {
    assert_eq!(verify_oom_score_str("-500\n"), Ok(-500));
    assert_eq!(verify_oom_score_str("-900"), Ok(-900));
    assert!(verify_oom_score_str("0").is_err());
    assert!(verify_oom_score_str("-1000").is_err());
}

#[test]
fn macos_boot_volume_selector_handles_custom_names_and_fails_closed_on_ambiguity() {
    // Live j516s dual-boot layout with custom macOS volume name ("m-book HD")
    let j516s_out = " 1) m-book HD\n*2) Aurora Alarm\n";
    let cands = parse_bless_volumes(j516s_out);
    assert_eq!(cands.len(), 2);
    assert_eq!(cands[0].index, 1);
    assert_eq!(cands[0].name, "m-book HD");
    assert!(!cands[0].is_default);
    assert_eq!(cands[1].index, 2);
    assert_eq!(cands[1].name, "Aurora Alarm");
    assert!(cands[1].is_default);
    assert_eq!(select_macos_volume(&cands).unwrap().name, "m-book HD");

    // Still selects macOS even if macOS is already marked default (*)
    let already_macos = parse_bless_volumes("*1) m-book HD\n 2) Aurora Alarm\n");
    assert_eq!(select_macos_volume(&already_macos).unwrap().name, "m-book HD");

    // Standard "Macintosh HD" alongside multi-Linux dual boot
    let stock_mac = parse_bless_volumes(
        " 1) Macintosh HD\n*2) Aurora Alarm\n 3) Fedora Asahi Remix\n",
    );
    assert_eq!(select_macos_volume(&stock_mac).unwrap().name, "Macintosh HD");

    // Whole-word Linux token matching avoids false positives like "Archive HD"
    assert!(!is_linux_volume_name("Archive HD"));
    assert!(!is_linux_volume_name("m-book HD"));
    assert!(is_linux_volume_name("Aurora Alarm"));
    assert!(is_linux_volume_name("Arch Linux ARM"));
    assert!(is_linux_volume_name("NullG"));

    // Ambiguous multiple non-Linux volumes fail closed
    let ambiguous = parse_bless_volumes(
        " 1) m-book HD\n 2) macOS Beta\n*3) Aurora Alarm\n",
    );
    assert_eq!(select_macos_volume(&ambiguous).unwrap().name, "macOS Beta");

    let ambiguous_two_custom = parse_bless_volumes(
        " 1) Work HD\n 2) Personal HD\n*3) Aurora Alarm\n",
    );
    assert!(select_macos_volume(&ambiguous_two_custom).is_err());

    // Single Linux-only volume fails closed
    let linux_only = parse_bless_volumes("*1) Aurora Alarm\n");
    assert!(select_macos_volume(&linux_only).is_err());

    // Empty output fails closed
    assert!(select_macos_volume(&parse_bless_volumes("")).is_err());

    // Boot target verification
    assert!(verify_boot_target_output("m-book HD\n", "m-book HD"));
    assert!(verify_boot_target_output("  M-Book HD ", "m-book HD"));
    assert!(!verify_boot_target_output("Aurora Alarm\n", "m-book HD"));
    assert!(!verify_boot_target_output("", "m-book HD"));
}
