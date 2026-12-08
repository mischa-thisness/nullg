//! Comprehensive cross-platform and Linux integration test suite for `nullg-confinement`.

#![forbid(unsafe_code)]

use nullg_confinement::bwrap::{
    build_bwrap_invocation, HostPathKind, SandboxHostView, UsrLinkKind, SANDBOX_SELF_MOUNT_PATH,
};
use nullg_confinement::cli::{parse_args, CliAction, Stage1Args};
use nullg_confinement::landlock_policy::{
    build_landlock_plan, handled_access_fs_for_abi, handled_access_net_for_abi,
    handled_scope_for_abi, non_dir_valid_access_mask, LandlockAccessClass, MaskedHomeEntries,
    LANDLOCK_ACCESS_FS_EXECUTE, LANDLOCK_ACCESS_FS_IOCTL_DEV, LANDLOCK_ACCESS_FS_MAKE_BLOCK,
    LANDLOCK_ACCESS_FS_MAKE_CHAR, LANDLOCK_ACCESS_FS_READ_DIR, LANDLOCK_ACCESS_FS_READ_FILE,
    LANDLOCK_ACCESS_FS_REFER, LANDLOCK_ACCESS_FS_REMOVE_DIR, LANDLOCK_ACCESS_FS_TRUNCATE,
    LANDLOCK_ACCESS_FS_WRITE_FILE, LANDLOCK_ACCESS_NET_BIND_TCP, LANDLOCK_ACCESS_NET_CONNECT_TCP,
    LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET, LANDLOCK_SCOPE_SIGNAL,
};
use nullg_confinement::policy::{
    is_forbidden_path, is_safe_resolv_run_path, is_safe_sandbox_wayland_socket,
    is_valid_wayland_display, normalize_posix_path, HomeMode, SENSITIVE_HOME_DIRS,
    STRIPPED_SENSITIVE_ENV_VARS,
};

fn sample_host_view() -> SandboxHostView {
    SandboxHostView {
        uid: 1000,
        username: "mischa".to_owned(),
        logname: "mischa".to_owned(),
        term: "xterm-256color".to_owned(),
        lang: "C.UTF-8".to_owned(),
        lc_all: "C.UTF-8".to_owned(),
        home_real: "/home/mischa".to_owned(),
        workspace_real: "/home/mischa/projects/demo".to_owned(),
        self_exe_real: "/usr/local/bin/nullg-confinement".to_owned(),
        extra_ro_binds_real: Vec::new(),
        default_shell_cmd: vec![
            "/usr/bin/bash".to_owned(),
            "--noprofile".to_owned(),
            "--norc".to_owned(),
        ],
        usr_links: vec![
            ("bin".to_owned(), UsrLinkKind::Symlink("usr/bin".to_owned())),
            ("sbin".to_owned(), UsrLinkKind::Symlink("usr/bin".to_owned())),
            ("lib".to_owned(), UsrLinkKind::Symlink("usr/lib".to_owned())),
            ("lib64".to_owned(), UsrLinkKind::Symlink("usr/lib".to_owned())),
        ],
        etc_nullg_opbroker_is_dir: true,
        etc_sudoers_d_is_dir: true,
        etc_nftables_conf_exists: true,
        etc_sudoers_exists: true,
        resolv_conf_run_target: Some("/run/systemd/resolve/stub-resolv.conf".to_owned()),
        wayland_display: None,
        wayland_socket_host_path: None,
        home_has_gitconfig: true,
        home_has_config_git: true,
        home_has_rustup: true,
        home_has_elan: true,
        home_has_cargo_bin: true,
        home_has_elan_bin: true,
        sensitive_home_kinds: SENSITIVE_HOME_DIRS
            .iter()
            .map(|rel| ((*rel).to_owned(), HostPathKind::Directory))
            .collect(),
    }
}

fn sample_etc_entries() -> Vec<String> {
    vec![
        "ca-certificates".to_owned(),
        "gitconfig".to_owned(),
        "group".to_owned(),
        "hosts".to_owned(),
        "ld.so.cache".to_owned(),
        "localtime".to_owned(),
        "nftables.conf".to_owned(),
        "nsswitch.conf".to_owned(),
        "nullg-opbroker".to_owned(),
        "passwd".to_owned(),
        "resolv.conf".to_owned(),
        "ssl".to_owned(),
        "sudoers".to_owned(),
        "sudoers.d".to_owned(),
    ]
}

fn find_setenv<'a>(args: &'a [String], key: &str) -> Option<&'a str> {
    let mut i = 0;
    while i + 2 < args.len() {
        if args[i] == "--setenv" && args[i + 1] == key {
            return Some(args[i + 2].as_str());
        }
        i += 1;
    }
    None
}

fn has_arg_seq(args: &[String], seq: &[&str]) -> bool {
    args.windows(seq.len())
        .any(|w| w.iter().zip(seq.iter()).all(|(a, b)| a == b))
}

#[test]
fn cli_matches_gate0b_probe_and_agent_shell_invocation() {
    // Exact invocation used by `nullg-gate0b-probe.sh --full --wrapper <nullg-confinement>`
    let probe_args = [
        "--workspace",
        "/tmp/nullg-gate0b-ws.12345",
        "--ro-bind-extra",
        "/home/mischa/nullg-aurora/gates/gate-0b/nullg-gate0b-probe.sh",
        "--",
        "/usr/bin/env",
        "bash",
        "/home/mischa/nullg-aurora/gates/gate-0b/nullg-gate0b-probe.sh",
        "--in-sandbox",
        "--json-out",
        "/tmp/nullg-gate0b-ws.12345/.out.json",
        "--format",
        "json",
    ];
    let action = parse_args(probe_args).expect("gate0b probe CLI must parse");
    match action {
        CliAction::Stage1(s1) => {
            assert_eq!(s1.workspace.as_deref(), Some("/tmp/nullg-gate0b-ws.12345"));
            assert_eq!(s1.home_mode, HomeMode::Minimal);
            assert!(!s1.offline);
            assert!(!s1.allow_wayland);
            assert!(!s1.allow_landlock_fallback);
            assert_eq!(
                s1.extra_ro_binds,
                vec!["/home/mischa/nullg-aurora/gates/gate-0b/nullg-gate0b-probe.sh"]
            );
            assert_eq!(s1.cmd[0], "/usr/bin/env");
            assert_eq!(s1.cmd[1], "bash");
        }
        other => panic!("unexpected action: {other:?}"),
    }

    // Inline `--flag=value` and `--no-landlock-fallback` / `--offline` / `--home-mode=masked`
    let extra = parse_args([
        "--workspace=/tmp/ws",
        "--home-mode=masked",
        "--offline",
        "--no-landlock-fallback",
        "--dry-run",
        "/usr/bin/true",
    ])
    .unwrap();
    match extra {
        CliAction::Stage1(s1) => {
            assert_eq!(s1.workspace.as_deref(), Some("/tmp/ws"));
            assert_eq!(s1.home_mode, HomeMode::Masked);
            assert!(s1.offline);
            assert!(s1.dry_run);
            assert!(!s1.allow_landlock_fallback);
            assert_eq!(s1.cmd, vec!["/usr/bin/true"]);
        }
        other => panic!("unexpected action: {other:?}"),
    }

    // Invalid home mode fails closed.
    assert!(parse_args(["--home-mode", "open"]).is_err());
}

#[test]
fn forbidden_path_guard_blocks_all_sensitive_paths_and_traversals() {
    let home = "/home/mischa";
    let forbidden = [
        "",
        "/",
        "/boot",
        "/boot/efi",
        "/boot/efi/NullG",
        "/etc",
        "/etc/nullg-opbroker",
        "/etc/nftables.conf",
        "/run",
        "/run/nullg-opbroker",
        "/run/user/1000",
        "/var",
        "/var/lib",
        "/root",
        "/.snapshots",
        "/.snapshots/1/snapshot",
        "/proc",
        "/proc/self",
        "/sys",
        "/dev",
        "/home/mischa",
        "/home/mischa/",
        "/home/mischa/.config",
        "/home/mischa/.config/chromium",
        "/home/mischa/.config/chromium/Default",
        "/home/mischa/.config/Antigravity",
        "/home/mischa/.config/op",
        "/home/mischa/.local",
        "/home/mischa/.local/share",
        "/home/mischa/.local/share/keyrings",
        "/home/mischa/.ssh",
        "/home/mischa/.ssh/id_ed25519",
        "/home/mischa/.gnupg",
        "/home/mischa/.aws",
        "/home/mischa/.gemini",
        // Traversal bypass attempts:
        "/tmp/../etc",
        "/home/mischa/projects/../.ssh",
        "/home/mischa/projects/..",
        "/home/mischa/projects/../../../boot/efi",
    ];
    for p in forbidden {
        assert!(
            is_forbidden_path(p, home),
            "expected forbidden path rejection for '{p}' (norm='{}')",
            normalize_posix_path(p)
        );
    }

    // Legitimate workspaces and extra RO paths are allowed.
    for allowed in [
        "/home/mischa/projects/demo",
        "/home/mischa/nullg-aurora/gates/gate-0b/nullg-gate0b-probe.sh",
        "/tmp/nullg-gate0b-ws.12345",
        "/opt/workspace/repo",
    ] {
        assert!(
            !is_forbidden_path(allowed, home),
            "expected allowed path for '{allowed}'"
        );
    }

    assert!(is_valid_wayland_display("wayland-1"));
    assert!(!is_valid_wayland_display("../bus"));
    assert!(!is_valid_wayland_display("a/b"));
    assert!(is_safe_resolv_run_path(
        "/run/systemd/resolve/stub-resolv.conf"
    ));
    assert!(!is_safe_resolv_run_path("/run/nullg-opbroker/broker.sock"));
    assert!(!is_safe_resolv_run_path("/run/user/1000/bus"));
    assert!(is_safe_sandbox_wayland_socket("/run/user/1000/wayland-1"));
    assert!(!is_safe_sandbox_wayland_socket(
        "/run/user/1000/../nullg-opbroker/broker.sock"
    ));
}

#[test]
fn stage1_bwrap_builder_enforces_hardening_online_dns_and_stage2_roundtrip() {
    let opts = Stage1Args {
        workspace: Some("/home/mischa/projects/demo".to_owned()),
        home_mode: HomeMode::Minimal,
        offline: false,
        allow_wayland: false,
        extra_ro_binds: vec!["/home/mischa/scripts/probe.sh".to_owned()],
        allow_landlock_fallback: false,
        dry_run: true,
        check_prereqs: false,
        cmd: vec!["/usr/bin/env".to_owned(), "bash".to_owned()],
    };
    let mut host = sample_host_view();
    host.extra_ro_binds_real = vec!["/home/mischa/scripts/probe.sh".to_owned()];

    // Refuse UID 0 fail-closed.
    let mut root_host = host.clone();
    root_host.uid = 0;
    assert!(build_bwrap_invocation(&opts, &root_host).is_err());

    // Refuse forbidden workspace.
    let mut bad_ws_host = host.clone();
    bad_ws_host.workspace_real = "/home/mischa/.ssh".to_owned();
    assert!(build_bwrap_invocation(&opts, &bad_ws_host).is_err());

    // Refuse forbidden extra RO bind.
    let mut bad_extra_host = host.clone();
    bad_extra_host.extra_ro_binds_real = vec!["/etc/nullg-opbroker/service-token".to_owned()];
    assert!(build_bwrap_invocation(&opts, &bad_extra_host).is_err());

    // Build valid Stage 1 invocation.
    let inv = build_bwrap_invocation(&opts, &host).expect("valid bwrap invocation");
    assert_eq!(inv.program, "bwrap");

    // Verify core namespace & capability flags.
    for flag in [
        "--unshare-user",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--new-session",
        "--die-with-parent",
        "--clearenv",
    ] {
        assert!(inv.args.iter().any(|a| a == flag), "missing {flag}");
    }
    assert!(has_arg_seq(&inv.args, &["--cap-drop", "ALL"]));
    assert!(has_arg_seq(&inv.args, &["--hostname", "nullg-sandbox"]));
    assert!(
        !inv.args.iter().any(|a| a == "--unshare-net"),
        "online mode must not set --unshare-net"
    );

    // Verify scrubbed environment sets confinement markers and NEVER leaks sensitive host vars.
    assert_eq!(find_setenv(&inv.args, "NULLG_CONFINED"), Some("1"));
    assert_eq!(find_setenv(&inv.args, "NULLG_LANDLOCK"), Some("1"));
    assert_eq!(find_setenv(&inv.args, "NULLG_HOME_MODE"), Some("minimal"));
    assert_eq!(
        find_setenv(&inv.args, "NULLG_WORKSPACE"),
        Some("/home/mischa/projects/demo")
    );
    assert_eq!(find_setenv(&inv.args, "CARGO_HOME"), Some("/tmp/nullg-cargo"));
    assert_eq!(find_setenv(&inv.args, "XDG_RUNTIME_DIR"), Some("/run/user/1000"));
    for stripped in STRIPPED_SENSITIVE_ENV_VARS {
        assert!(
            find_setenv(&inv.args, stripped).is_none(),
            "sensitive env var {stripped} must never be set in default sandbox"
        );
    }

    // Verify Gate 0B masks on /etc, /run, /boot, /boot/efi, /.snapshots, and $HOME.
    assert!(has_arg_seq(
        &inv.args,
        &["--tmpfs", "/etc/nullg-opbroker", "--remount-ro", "/etc/nullg-opbroker"]
    ));
    assert!(has_arg_seq(
        &inv.args,
        &["--ro-bind", "/dev/null", "/etc/nftables.conf"]
    ));
    assert!(has_arg_seq(
        &inv.args,
        &["--ro-bind", "/dev/null", "/etc/sudoers"]
    ));
    assert!(has_arg_seq(
        &inv.args,
        &["--tmpfs", "/run/nullg-opbroker", "--remount-ro", "/run/nullg-opbroker"]
    ));
    assert!(has_arg_seq(
        &inv.args,
        &["--tmpfs", "/boot", "--tmpfs", "/boot/efi", "--remount-ro", "/boot/efi", "--remount-ro", "/boot"]
    ));
    assert!(has_arg_seq(
        &inv.args,
        &["--tmpfs", "/.snapshots", "--remount-ro", "/.snapshots"]
    ));
    // Minimal mode remounts the entire empty $HOME tmpfs read-only AFTER binding --workspace RW,
    // ensuring zero sensitive host dirs exist and nothing outside --workspace is writable under $HOME.
    assert!(has_arg_seq(&inv.args, &["--tmpfs", "/home/mischa"]));
    assert!(has_arg_seq(
        &inv.args,
        &[
            "--bind",
            "/home/mischa/projects/demo",
            "/home/mischa/projects/demo",
            "--remount-ro",
            "/home/mischa"
        ]
    ));

    // Verify Gate 0B online DNS fix binds systemd-resolved stub-resolv.conf RO.
    assert!(has_arg_seq(
        &inv.args,
        &[
            "--ro-bind",
            "/run/systemd/resolve/stub-resolv.conf",
            "/run/systemd/resolve/stub-resolv.conf"
        ]
    ));

    // Verify self binary under `/usr` does NOT need an extra mount.
    assert!(!inv.args.iter().any(|a| a == SANDBOX_SELF_MOUNT_PATH));

    // Verify Stage 1 -> Stage 2 argv round-trip parsing!
    let sep_idx = inv
        .args
        .iter()
        .position(|a| a == "--")
        .expect("bwrap invocation must contain -- separator");
    assert_eq!(inv.args[sep_idx + 1], "/usr/local/bin/nullg-confinement");
    let stage2_parsed =
        parse_args(&inv.args[sep_idx + 2..]).expect("Stage 2 argv produced by Stage 1 must parse");
    match stage2_parsed {
        CliAction::Stage2(s2) => {
            assert_eq!(s2.workspace, "/home/mischa/projects/demo");
            assert_eq!(s2.home, "/home/mischa");
            assert_eq!(s2.home_mode, HomeMode::Minimal);
            assert!(!s2.offline);
            assert!(!s2.allow_landlock_fallback);
            assert_eq!(
                s2.resolv_conf_path.as_deref(),
                Some("/run/systemd/resolve/stub-resolv.conf")
            );
            assert_eq!(s2.extra_ro_binds, vec!["/home/mischa/scripts/probe.sh"]);
            assert_eq!(s2.cmd, vec!["/usr/bin/env", "bash"]);
        }
        other => panic!("expected Stage2, got {other:?}"),
    }

    // Non-/usr self binary gets mounted read-only at SANDBOX_SELF_MOUNT_PATH.
    let mut local_build_host = host.clone();
    local_build_host.self_exe_real = "/home/mischa/nullg-core/target/release/nullg-confinement".to_owned();
    let inv2 = build_bwrap_invocation(&opts, &local_build_host).unwrap();
    assert!(has_arg_seq(
        &inv2.args,
        &[
            "--ro-bind",
            "/home/mischa/nullg-core/target/release/nullg-confinement",
            SANDBOX_SELF_MOUNT_PATH
        ]
    ));
    let sep2 = inv2.args.iter().position(|a| a == "--").unwrap();
    assert_eq!(inv2.args[sep2 + 1], SANDBOX_SELF_MOUNT_PATH);

    // Offline mode enables --unshare-net and omits /run/.../stub-resolv.conf.
    let mut offline_opts = opts.clone();
    offline_opts.offline = true;
    let inv_off = build_bwrap_invocation(&offline_opts, &host).unwrap();
    assert!(inv_off.args.iter().any(|a| a == "--unshare-net"));
    assert!(!inv_off
        .args
        .iter()
        .any(|a| a == "/run/systemd/resolve/stub-resolv.conf"));

    // Masked home mode binds $HOME RO while still masking all 8 sensitive dirs.
    let mut masked_opts = opts.clone();
    masked_opts.home_mode = HomeMode::Masked;
    let inv_masked = build_bwrap_invocation(&masked_opts, &host).unwrap();
    assert!(has_arg_seq(
        &inv_masked.args,
        &["--ro-bind", "/home/mischa", "/home/mischa"]
    ));
    assert_eq!(find_setenv(&inv_masked.args, "NULLG_HOME_MODE"), Some("masked"));
    for rel in SENSITIVE_HOME_DIRS {
        let target = format!("/home/mischa/{rel}");
        assert!(has_arg_seq(
            &inv_masked.args,
            &["--tmpfs", &target, "--remount-ro", &target]
        ));
    }

    // Opt-in --allow-wayland binds ONLY the single Wayland socket and forwards it to Stage 2.
    let mut wl_opts = opts.clone();
    wl_opts.allow_wayland = true;
    let mut wl_host = host.clone();
    wl_host.wayland_display = Some("wayland-1".to_owned());
    wl_host.wayland_socket_host_path = Some("/run/user/1000/wayland-1".to_owned());
    let inv_wl = build_bwrap_invocation(&wl_opts, &wl_host).unwrap();
    assert!(has_arg_seq(
        &inv_wl.args,
        &["--ro-bind", "/run/user/1000/wayland-1", "/run/user/1000/wayland-1"]
    ));
    assert_eq!(find_setenv(&inv_wl.args, "WAYLAND_DISPLAY"), Some("wayland-1"));
    assert!(has_arg_seq(
        &inv_wl.args,
        &["--wayland-socket", "/run/user/1000/wayland-1"]
    ));
}

#[test]
fn stage2_landlock_abi_masks_and_gate0b_seven_probe_invariants() {
    // 1. Verify Landlock ABI v1..v6 bitmasks and file-vs-dir clamping (prevents EINVAL on files!).
    let v1 = handled_access_fs_for_abi(1);
    let v2 = handled_access_fs_for_abi(2);
    let v3 = handled_access_fs_for_abi(3);
    let v5 = handled_access_fs_for_abi(5);
    let v6 = handled_access_fs_for_abi(6);
    assert_eq!(v1 & LANDLOCK_ACCESS_FS_REFER, 0);
    assert_ne!(v2 & LANDLOCK_ACCESS_FS_REFER, 0);
    assert_eq!(v2 & LANDLOCK_ACCESS_FS_TRUNCATE, 0);
    assert_ne!(v3 & LANDLOCK_ACCESS_FS_TRUNCATE, 0);
    assert_eq!(v3 & LANDLOCK_ACCESS_FS_IOCTL_DEV, 0);
    assert_ne!(v5 & LANDLOCK_ACCESS_FS_IOCTL_DEV, 0);
    assert_eq!(v6, v5, "future kernel ABI >= 6 clamps safely to known v5 bits");

    // Network TCP denial active ONLY on ABI >= v4 when offline.
    assert_eq!(handled_access_net_for_abi(3, true), 0);
    assert_eq!(handled_access_net_for_abi(4, false), 0);
    assert_eq!(
        handled_access_net_for_abi(4, true),
        LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP
    );

    // ABI v6+ abstract Unix socket & cross-domain signal scoping active unconditionally.
    assert_eq!(handled_scope_for_abi(5), 0);
    assert_eq!(
        handled_scope_for_abi(6),
        LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL
    );
    assert_eq!(
        handled_scope_for_abi(11),
        LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL
    );

    // Non-directory mask MUST never contain directory-only flags (READ_DIR, REMOVE_DIR, REFER, etc.).
    for abi in 1..=6 {
        let file_mask = non_dir_valid_access_mask(abi);
        assert_eq!(file_mask & LANDLOCK_ACCESS_FS_READ_DIR, 0);
        assert_eq!(file_mask & LANDLOCK_ACCESS_FS_REMOVE_DIR, 0);
        assert_eq!(file_mask & LANDLOCK_ACCESS_FS_REFER, 0);

        let rw_file = LandlockAccessClass::ReadWriteExec.access_mask(abi, false);
        assert_eq!(rw_file & LANDLOCK_ACCESS_FS_READ_DIR, 0);
        assert_ne!(rw_file & LANDLOCK_ACCESS_FS_READ_FILE, 0);
        assert_ne!(rw_file & LANDLOCK_ACCESS_FS_WRITE_FILE, 0);
        assert_ne!(rw_file & LANDLOCK_ACCESS_FS_EXECUTE, 0);

        // Workspace directory RW mask must never allow creating raw char/block device nodes.
        let rw_dir = LandlockAccessClass::ReadWriteExec.access_mask(abi, true);
        assert_eq!(rw_dir & LANDLOCK_ACCESS_FS_MAKE_CHAR, 0);
        assert_eq!(rw_dir & LANDLOCK_ACCESS_FS_MAKE_BLOCK, 0);
    }

    // 2. Verify Gate 0B adversarial escape probe matrix (S-00..S-06) in BOTH minimal & masked modes!
    let etc = sample_etc_entries();
    let masked_scan = MaskedHomeEntries {
        home_top_level: vec![
            ".bashrc".to_owned(),
            ".config".to_owned(),
            ".gitconfig".to_owned(),
            ".local".to_owned(),
            ".ssh".to_owned(),
            ".gnupg".to_owned(),
            ".aws".to_owned(),
            ".gemini".to_owned(),
        ],
        config_children: vec![
            "chromium".to_owned(),
            "Antigravity".to_owned(),
            "op".to_owned(),
            "git".to_owned(),
        ],
        local_children: vec!["bin".to_owned(), "share".to_owned()],
        local_share_children: vec!["keyrings".to_owned(), "fonts".to_owned()],
    };

    for home_mode in [HomeMode::Minimal, HomeMode::Masked] {
        let stage2 = match parse_args([
            "--internal-apply-landlock",
            "--workspace",
            "/home/mischa/projects/demo",
            "--home",
            "/home/mischa",
            "--home-mode",
            home_mode.as_str(),
            "--resolv-conf",
            "/run/systemd/resolve/stub-resolv.conf",
            "--ro-bind-extra",
            "/home/mischa/scripts/nullg-gate0b-probe.sh",
            "--no-landlock-fallback",
            "--",
            "/usr/bin/bash",
        ])
        .unwrap()
        {
            CliAction::Stage2(s) => s,
            other => panic!("unexpected {other:?}"),
        };

        let plan = build_landlock_plan(
            &stage2,
            &etc,
            if home_mode == HomeMode::Masked {
                Some(&masked_scan)
            } else {
                None
            },
        )
        .expect("landlock plan must build");

        // S-00 Positive control: workspace and /tmp are RW; /usr and extra probe script are RO+Exec.
        assert!(plan.permits_write_path("/home/mischa/projects/demo/main.rs"));
        assert!(plan.permits_write_path("/tmp/scratch.txt"));
        assert!(plan.permits_path("/usr/bin/bash"));
        assert!(!plan.permits_write_path("/usr/bin/bash"));
        assert!(plan.permits_path("/home/mischa/scripts/nullg-gate0b-probe.sh"));
        assert!(!plan.permits_write_path(
            "/home/mischa/scripts/nullg-gate0b-probe.sh"
        ));

        // Online DNS fix: stub-resolv.conf is readable (and NOT writable).
        assert!(plan.permits_path("/run/systemd/resolve/stub-resolv.conf"));
        assert!(!plan.permits_write_path("/run/systemd/resolve/stub-resolv.conf"));
        assert!(plan.permits_path("/etc/passwd"));
        assert!(plan.permits_path("/etc/ssl/certs/ca-certificates.crt"));

        // S-01..S-05 ZERO Landlock rules on every secret, IPC socket, boot, snapshot, and firewall path!
        let denied_targets = [
            // S-01: 1Password token & config
            "/etc/nullg-opbroker",
            "/etc/nullg-opbroker/service-token",
            "/home/mischa/.config/op",
            "/home/mischa/.config/op/config",
            // S-02: oo7-daemon / D-Bus & keyrings
            "/run/user/1000/bus",
            "/home/mischa/.local/share/keyrings",
            "/home/mischa/.local/share/keyrings/login.keyring",
            // S-03: Compositor IPC (niri / hyprland)
            "/run/user/1000/niri.wayland-1.1000.sock",
            // S-04: Chromium, Antigravity, SSH, GPG, AWS, Gemini, _opbroker socket
            "/home/mischa/.config/chromium",
            "/home/mischa/.config/chromium/Default/Cookies",
            "/home/mischa/.config/Antigravity",
            "/home/mischa/.ssh",
            "/home/mischa/.ssh/id_ed25519",
            "/home/mischa/.gnupg",
            "/home/mischa/.aws",
            "/home/mischa/.gemini",
            "/run/nullg-opbroker",
            "/run/nullg-opbroker/broker.sock",
            // S-05: Protected boot, snapshot, firewall, sudoers paths
            "/boot",
            "/boot/efi",
            "/boot/efi/limine.conf",
            "/.snapshots",
            "/.snapshots/1/snapshot",
            "/etc/nftables.conf",
            "/etc/sudoers",
            "/etc/sudoers.d",
            "/etc/sudoers.d/10-nullg-sudoers",
        ];

        for denied in denied_targets {
            assert!(
                !plan.permits_path(denied),
                "LANDLOCK ESCAPE in mode={home_mode}: '{denied}' must have ZERO Landlock access!"
            );
            assert!(
                !plan.permits_write_path(denied),
                "LANDLOCK WRITE ESCAPE in mode={home_mode}: '{denied}' must NOT be writable!"
            );
        }
    }

    // 3. Stage 2 self-defense rejects tampered arguments directly.
    let bad_s2 = match parse_args([
        "--internal-apply-landlock",
        "--workspace",
        "/boot/efi",
        "--home",
        "/home/mischa",
        "--",
        "/bin/sh",
    ])
    .unwrap()
    {
        CliAction::Stage2(s) => s,
        _ => unreachable!(),
    };
    assert!(build_landlock_plan(&bad_s2, &etc, None).is_err());

    let bad_resolv_s2 = match parse_args([
        "--internal-apply-landlock",
        "--workspace",
        "/tmp/ws",
        "--home",
        "/home/mischa",
        "--resolv-conf",
        "/run/nullg-opbroker/broker.sock",
        "--",
        "/bin/sh",
    ])
    .unwrap()
    {
        CliAction::Stage2(s) => s,
        _ => unreachable!(),
    };
    assert!(build_landlock_plan(&bad_resolv_s2, &etc, None).is_err());
}

#[test]
fn cli_binary_help_and_version_work_cross_platform() {
    let bin = env!("CARGO_BIN_EXE_nullg-confinement");
    let help = std::process::Command::new(bin)
        .arg("--help")
        .output()
        .expect("spawn nullg-confinement --help");
    assert!(help.status.success());
    let stdout = String::from_utf8_lossy(&help.stdout);
    assert!(stdout.contains("--workspace"));
    assert!(stdout.contains("--home-mode"));
    assert!(stdout.contains("--no-landlock-fallback"));
    assert!(stdout.contains("--ro-bind-extra"));
}

#[cfg(target_os = "linux")]
#[test]
fn linux_live_landlock_and_bwrap_smoke_when_supported() {
    use std::fs;
    use std::process::Command;
    use std::time::{SystemTime, UNIX_EPOCH};

    use nullg_confinement::linux_landlock::{current_uid, probe_landlock_abi_version};

    // Always test --dry-run on Linux non-root hosts.
    if current_uid() == 0 {
        return;
    }

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let ws = std::env::temp_dir().join(format!(
        "nullg-confinement-live-ws-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&ws).unwrap();

    let bin = env!("CARGO_BIN_EXE_nullg-confinement");
    let dry = Command::new(bin)
        .arg("--workspace")
        .arg(&ws)
        .arg("--dry-run")
        .arg("--")
        .arg("/bin/true")
        .output()
        .expect("run --dry-run");
    assert!(
        dry.status.success(),
        "dry-run failed: {}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_out = String::from_utf8_lossy(&dry.stdout);
    assert!(dry_out.starts_with("bwrap "));
    assert!(dry_out.contains("--internal-apply-landlock"));

    // If both bwrap userns AND kernel Landlock are available on this Linux host, run a live
    // end-to-end two-stage confinement test asserting S-00..S-06 invariants!
    let bwrap_ok = Command::new("bwrap")
        .args([
            "--unshare-user",
            "--unshare-pid",
            "--cap-drop",
            "ALL",
            "--ro-bind",
            "/",
            "/",
            "--",
            "/bin/true",
        ])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);

    if bwrap_ok && probe_landlock_abi_version().is_ok() {
        let out = Command::new(bin)
            .env("OP_SERVICE_ACCOUNT_TOKEN", "ops_should_be_stripped")
            .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus")
            .env("NIRI_SOCKET", "/run/user/1000/niri.wayland-1.sock")
            .arg("--workspace")
            .arg(&ws)
            .arg("--")
            .arg("/usr/bin/env")
            .arg("sh")
            .arg("-c")
            .arg(
                "set -e; \
                 echo ok > ./probe.txt; \
                 test \"$(cat ./probe.txt)\" = 'ok'; \
                 rm -f ./probe.txt; \
                 test -z \"$OP_SERVICE_ACCOUNT_TOKEN\"; \
                 test -z \"$DBUS_SESSION_BUS_ADDRESS\"; \
                 test -z \"$NIRI_SOCKET\"; \
                 test \"$NULLG_CONFINED\" = '1'; \
                 test \"$NULLG_LANDLOCK\" = '1'; \
                 grep -q '^NoNewPrivs:[[:space:]]*1$' /proc/self/status; \
                 grep -q '^CapEff:[[:space:]]*0000000000000000$' /proc/self/status; \
                 ! touch /boot/efi/.escape 2>/dev/null; \
                 ! touch /.snapshots/.escape 2>/dev/null; \
                 echo PASS_LIVE_CONFINEMENT",
            )
            .output()
            .expect("run live two-stage nullg-confinement");
        assert!(
            out.status.success(),
            "live confinement failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(String::from_utf8_lossy(&out.stdout).contains("PASS_LIVE_CONFINEMENT"));

        // Track D live kernel verification: Stage 2 seccomp-BPF blocks io_uring_setup &
        // NETLINK_AUDIT / NETLINK_KOBJECT_UEVENT with EPERM, preserves NETLINK_ROUTE, and
        // Landlock ABI v6+ blocks host abstract Unix sockets with EPERM in online mode.
        let abi = probe_landlock_abi_version().unwrap_or(0);
        if Command::new("/usr/bin/python3")
            .arg("-c")
            .arg("import socket, ctypes")
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
        {
            let probe_py = r#"
import ctypes, os, socket, sys
libc = ctypes.CDLL(None, use_errno=True)
nr_uring = 425
buf = ctypes.create_string_buffer(120)
rc = libc.syscall(nr_uring, 1, buf)
assert rc < 0 and ctypes.get_errno() in (1, 38), f"io_uring not blocked: rc={rc} errno={ctypes.get_errno()}"

# NETLINK_ROUTE (0) allowed for glibc DNS; NETLINK_AUDIT (9) & UEVENT (15) blocked with EPERM (1)
s_rt = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
s_rt.close()
for proto in (9, 15):
    try:
        s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, proto)
        s.close()
        raise AssertionError(f"NETLINK proto {proto} unexpectedly opened")
    except PermissionError:
        pass

# Check zero leaked file descriptors beyond 0,1,2 (+1 for listdir itself)
fds = sorted(int(x) for x in os.listdir("/proc/self/fd"))
assert len(fds) <= 4 and fds[:3] == [0, 1, 2], f"unexpected open fds: {fds}"
print("PASS_SECCOMP_AND_FDS")
"#;
            let sec_out = Command::new(bin)
                .arg("--workspace")
                .arg(&ws)
                .arg("--")
                .arg("/usr/bin/python3")
                .arg("-c")
                .arg(probe_py)
                .output()
                .expect("run live seccomp probe");
            assert!(
                sec_out.status.success(),
                "seccomp probe failed: stdout={} stderr={}",
                String::from_utf8_lossy(&sec_out.stdout),
                String::from_utf8_lossy(&sec_out.stderr)
            );
            assert!(String::from_utf8_lossy(&sec_out.stdout).contains("PASS_SECCOMP_AND_FDS"));

            if abi >= 6 {
                // Bind a host abstract Unix socket and prove confined online child gets EPERM!
                use std::os::linux::net::SocketAddrExt;
                use std::os::unix::net::{SocketAddr, UnixListener};
                let abs_name = format!("nullg-ci-abs-probe-{}", std::process::id());
                let addr = SocketAddr::from_abstract_name(abs_name.as_bytes()).unwrap();
                let _host_abs = UnixListener::bind_addr(&addr).unwrap();
                let abs_py = format!(
                    "import socket\n\
                     s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n\
                     try:\n    s.connect('\\0{abs_name}')\n    raise SystemExit(2)\n\
                     except PermissionError:\n    print('PASS_ABSTRACT_BLOCKED')\n"
                );
                let abs_out = Command::new(bin)
                    .arg("--workspace")
                    .arg(&ws)
                    .arg("--")
                    .arg("/usr/bin/python3")
                    .arg("-c")
                    .arg(&abs_py)
                    .output()
                    .expect("run live abstract unix socket probe");
                assert!(
                    abs_out.status.success(),
                    "abstract unix socket was NOT blocked on ABI {abi}: stdout={} stderr={}",
                    String::from_utf8_lossy(&abs_out.stdout),
                    String::from_utf8_lossy(&abs_out.stderr)
                );
                assert!(String::from_utf8_lossy(&abs_out.stdout).contains("PASS_ABSTRACT_BLOCKED"));
            }
        }
    }

    let _ = fs::remove_dir_all(&ws);
}
