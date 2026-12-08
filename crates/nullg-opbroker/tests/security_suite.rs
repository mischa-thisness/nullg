//! Comprehensive unit and integration security test suite for `nullg-opbroker`.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use nullg_opbroker::audit::{format_unix_secs_utc, sanitize_ref_for_audit};
use nullg_opbroker::broker::{parse_wire_request, BrokerResponse, BrokerService};
use nullg_opbroker::cli::{parse_args, CliAction, ListenMode};
use nullg_opbroker::op_runner::SecretFetcher;
use nullg_opbroker::peer::{
    evaluate_peer, is_confined_cgroup, is_hard_blocked_exe, parse_proc_environ_confined,
    parse_proc_status_no_new_privs, BrokerNamespaces, DenyReason, PeerCredentials, PeerInspection,
    PeerPolicySettings,
};
use nullg_opbroker::policy::{
    parse_allowlist_toml, validate_allowlist_file_security, validate_op_ref, OpSecretRef,
};
use nullg_opbroker::ratelimit::{Clock, PerUidRateLimiter, RateLimitConfig};
use nullg_opbroker::secret::{
    check_no_ambient_op_env_iter, load_token_from_file, validate_token_file_mode,
    validate_token_file_mode_for_context, SecretBytes, SecretLoadError, SecretString,
};

const SERVICE_TOKEN_SENTINEL: &str = "ops_NULLG_TEST_SERVICE_TOKEN_987654321_NEVER_LOG";
const SECRET_PAYLOAD_SENTINEL: &str = "SECRET_VALUE_ALPHA_773311_MUST_NOT_APPEAR_IN_LOGS";

#[derive(Clone, Default)]
struct MockClock {
    now_ms: Arc<AtomicU64>,
}

impl MockClock {
    fn new(start_ms: u64) -> Self {
        Self {
            now_ms: Arc::new(AtomicU64::new(start_ms)),
        }
    }

    fn advance(&self, delta_ms: u64) {
        self.now_ms.fetch_add(delta_ms, Ordering::SeqCst);
    }
}

impl Clock for MockClock {
    fn now_millis(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

struct MockFetcher {
    secrets: HashMap<String, Vec<u8>>,
}

impl MockFetcher {
    fn with_secret(reference: &str, payload: &[u8]) -> Self {
        let mut secrets = HashMap::new();
        secrets.insert(reference.to_owned(), payload.to_vec());
        Self { secrets }
    }
}

impl SecretFetcher for MockFetcher {
    fn fetch_secret(
        &self,
        secret_ref: &OpSecretRef,
        token: &SecretString,
    ) -> Result<SecretBytes, DenyReason> {
        assert_eq!(token.expose_secret(), SERVICE_TOKEN_SENTINEL);
        self.secrets
            .get(secret_ref.as_str())
            .map(|b| SecretBytes::new(b.clone()))
            .ok_or(DenyReason::OpExecutionFailed)
    }
}

fn sample_allowlist_toml() -> &'static str {
    r#"
[policy]
allow_root_peer = false
reject_no_new_privs = true
require_peer_exe = true
require_peer_cgroup = true
require_matching_namespaces = true
denied_cgroup_substrings = ["nullg-agent", "nullg-sandbox", "bwrap"]

[rate_limit]
requests_per_minute = 10
burst = 3

[[rules]]
name = "dev-helper"
allowed_uids = [1000]
allowed_gids = [1000]
allowed_exes = ["/usr/local/bin/nullg-op-helper"]
allowed_refs = [
    "op://DevVault/github-cli/token",
    "op://DevVault/signing/section_a/passphrase",
]
"#
}

fn host_namespaces() -> BrokerNamespaces {
    BrokerNamespaces {
        pid_ns: Some("pid:[4026531836]".to_owned()),
        user_ns: Some("user:[4026531837]".to_owned()),
    }
}

fn valid_peer() -> PeerInspection {
    PeerInspection {
        creds: PeerCredentials {
            uid: 1000,
            gid: 1000,
            pid: 4242,
        },
        exe_path: Some("/usr/local/bin/nullg-op-helper".to_owned()),
        cgroup: Some("0::/user.slice/user-1000.slice/session-1.scope".to_owned()),
        no_new_privs: Some(false),
        pid_ns: Some("pid:[4026531836]".to_owned()),
        user_ns: Some("user:[4026531837]".to_owned()),
        environ_confined: Some(false),
    }
}

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "nullg-opbroker-test-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn cli_matches_systemd_service_invocation() {
    let args = [
        "--socket-activation",
        "--token-file=/run/credentials/nullg-opbroker.service/op_token",
        "--allowlist=/etc/nullg-opbroker/allowlist.toml",
    ];
    let action = parse_args(args).expect("service CLI args should parse");
    match action {
        CliAction::Run(cfg) => {
            assert_eq!(cfg.listen_mode, Some(ListenMode::SocketActivation));
            assert_eq!(
                cfg.token_file,
                PathBuf::from("/run/credentials/nullg-opbroker.service/op_token")
            );
            assert_eq!(
                cfg.allowlist,
                PathBuf::from("/etc/nullg-opbroker/allowlist.toml")
            );
            assert_eq!(cfg.op_bin, PathBuf::from("/usr/local/bin/op"));
            assert!(!cfg.allow_test_perms);
        }
        other => panic!("unexpected CLI action: {other:?}"),
    }

    // Mutually exclusive socket flags fail closed.
    let conflict = parse_args([
        "--socket-activation",
        "--socket",
        "/tmp/broker.sock",
        "--token-file",
        "/tmp/tok",
        "--allowlist",
        "/tmp/allow.toml",
    ]);
    assert!(conflict.is_err());
}

#[test]
fn example_allowlist_template_parses_cleanly() {
    let template = include_str!("../templates/allowlist.toml.example");
    let cfg = parse_allowlist_toml(template).expect("example allowlist must parse cleanly");
    assert!(!cfg.policy.allow_root_peer);
    assert!(cfg.policy.reject_no_new_privs);
    assert_eq!(cfg.rate_limit.requests_per_minute, 10);
    assert_eq!(cfg.rate_limit.burst, 3);
    assert_eq!(cfg.rules.len(), 1);
    assert_eq!(cfg.rules[0].allowed_refs.len(), 2);
}

#[test]
fn secret_ref_validation_accepts_explicit_and_rejects_attacks() {
    // Valid 3-segment and 4-segment references
    assert!(validate_op_ref("op://DevVault/github-cli/token").is_ok());
    assert!(validate_op_ref("op://DevVault/signing/section.1/api_key-2").is_ok());

    // Wildcards, path traversal, shell metacharacters, non-read op commands, token reflection
    let forbidden = [
        "",
        "op://",
        "op://Vault/Item",
        "op://Vault/Item/Sec/Field/Extra",
        "op://Vault/*/token",
        "op://Vault/Item/*",
        "op://Vault/Item/tok?n",
        "op://Vault/../Other/token",
        "op://Vault/Item/..",
        "op://Vault/Item/.",
        "op://Vault/Item/a..b",
        "op://Vault/Item/-flag",
        "op://Vault/Item/field;id",
        "op://Vault/Item/$(whoami)",
        "op://Vault/Item/`id`",
        "op://Vault/Item/field|cat",
        "op://Vault/Item/field&id",
        "op://Vault/Item/field with space",
        "op://Vault/Item/field\ninjected",
        "op item list",
        "op vault list",
        "op whoami",
        "OP_SERVICE_ACCOUNT_TOKEN",
        "op://Vault/Item/OP_SERVICE_ACCOUNT_TOKEN",
        "op://Vault/Item/OP_SESSION_personal",
    ];

    for bad in forbidden {
        assert_eq!(
            validate_op_ref(bad),
            Err(DenyReason::InvalidSecretRef),
            "expected rejection for '{bad}'"
        );
    }
}

#[test]
fn allowlist_rejects_wildcards_unknown_keys_and_browser_exes() {
    let wildcard_cfg = r#"
[[rules]]
name = "bad-wildcard"
allowed_uids = [1000]
allowed_refs = ["op://Vault/*/token"]
"#;
    assert!(parse_allowlist_toml(wildcard_cfg).is_err());

    let browser_cfg = r#"
[[rules]]
name = "bad-browser"
allowed_uids = [1000]
allowed_exes = ["/usr/lib/chromium/chromium"]
allowed_refs = ["op://Vault/Item/token"]
"#;
    assert!(parse_allowlist_toml(browser_cfg).is_err());

    let unknown_key_cfg = r#"
[policy]
secret_backdoor = true
"#;
    assert!(parse_allowlist_toml(unknown_key_cfg).is_err());

    let no_identity_cfg = r#"
[[rules]]
name = "open-rule"
allowed_refs = ["op://Vault/Item/token"]
"#;
    assert!(parse_allowlist_toml(no_identity_cfg).is_err());
}

#[test]
fn peer_verification_blocks_browsers_electron_root_and_confined_sandboxes() {
    let policy = PeerPolicySettings::default();
    let ns = host_namespaces();

    // Baseline valid peer passes.
    assert_eq!(evaluate_peer(&valid_peer(), &ns, &policy), Ok(()));

    // UID 0 fallback denied by default.
    let mut root_peer = valid_peer();
    root_peer.creds.uid = 0;
    assert_eq!(
        evaluate_peer(&root_peer, &ns, &policy),
        Err(DenyReason::RootPeerDenied)
    );

    // Hard-blocked browsers and Electron renderers.
    for exe in [
        "/usr/lib/chromium/chromium",
        "/usr/bin/chrome",
        "/usr/bin/google-chrome-stable",
        "/usr/lib/electron44/electron",
        "/opt/Antigravity/antigravity",
        "/usr/bin/code",
        "/usr/bin/firefox",
        "/opt/Antigravity/resources/app/helper",
    ] {
        assert!(is_hard_blocked_exe(exe), "should hard-block {exe}");
        let mut p = valid_peer();
        p.exe_path = Some(exe.to_owned());
        assert_eq!(
            evaluate_peer(&p, &ns, &policy),
            Err(DenyReason::PeerExeBlocked),
            "expected PeerExeBlocked for {exe}"
        );
    }

    // Deleted executable rejected.
    let mut deleted = valid_peer();
    deleted.exe_path = Some("/usr/local/bin/nullg-op-helper (deleted)".to_owned());
    assert_eq!(
        evaluate_peer(&deleted, &ns, &policy),
        Err(DenyReason::PeerExeDeleted)
    );

    // Unreadable /proc/<pid>/exe rejected fail-closed.
    let mut no_exe = valid_peer();
    no_exe.exe_path = None;
    assert_eq!(
        evaluate_peer(&no_exe, &ns, &policy),
        Err(DenyReason::PeerExeUnreadable)
    );

    // Confined cgroup rejected.
    let mut cg_peer = valid_peer();
    cg_peer.cgroup =
        Some("0::/user.slice/user-1000.slice/app.slice/nullg-agent-sandbox.scope".to_owned());
    assert_eq!(
        evaluate_peer(&cg_peer, &ns, &policy),
        Err(DenyReason::PeerCgroupConfined)
    );
    assert!(is_confined_cgroup(
        "0::/user.slice/bwrap-1234.scope",
        &policy.denied_cgroup_substrings
    ));

    // Confined interactive shells (bash/fish/sh) rejected with PeerShellConfined.
    for shell in ["/usr/bin/bash", "/usr/bin/fish", "/bin/sh"] {
        let mut sh_peer = valid_peer();
        sh_peer.exe_path = Some(shell.to_owned());
        sh_peer.no_new_privs = Some(true);
        assert_eq!(
            evaluate_peer(&sh_peer, &ns, &policy),
            Err(DenyReason::PeerShellConfined)
        );
    }

    // Non-shell process with NoNewPrivs: 1 rejected.
    let mut nnp_peer = valid_peer();
    nnp_peer.no_new_privs = Some(true);
    assert_eq!(
        evaluate_peer(&nnp_peer, &ns, &policy),
        Err(DenyReason::PeerNoNewPrivsSet)
    );

    // PID namespace mismatch rejected.
    let mut pid_ns_peer = valid_peer();
    pid_ns_peer.pid_ns = Some("pid:[4026539999]".to_owned());
    assert_eq!(
        evaluate_peer(&pid_ns_peer, &ns, &policy),
        Err(DenyReason::PeerNamespaceMismatch)
    );

    // User namespace mismatch rejected.
    let mut user_ns_peer = valid_peer();
    user_ns_peer.user_ns = Some("user:[4026539999]".to_owned());
    assert_eq!(
        evaluate_peer(&user_ns_peer, &ns, &policy),
        Err(DenyReason::PeerNamespaceMismatch)
    );

    // NULLG_CONFINED=1 in /proc/<pid>/environ rejected.
    let mut env_peer = valid_peer();
    env_peer.environ_confined = Some(true);
    assert_eq!(
        evaluate_peer(&env_peer, &ns, &policy),
        Err(DenyReason::PeerEnvConfined)
    );

    // Unit checks on /proc parsers.
    assert_eq!(
        parse_proc_status_no_new_privs("Name:\tbash\nNoNewPrivs:\t1\nCapEff:\t0\n"),
        Some(true)
    );
    assert_eq!(
        parse_proc_status_no_new_privs("Name:\thelper\nNoNewPrivs:\t0\n"),
        Some(false)
    );
    assert!(parse_proc_environ_confined(
        b"PATH=/usr/bin\0NULLG_CONFINED=1\0HOME=/tmp\0"
    ));
    assert!(parse_proc_environ_confined(b"NULLG_LANDLOCK=1\0"));
    assert!(!parse_proc_environ_confined(
        b"PATH=/usr/bin\0NULLG_CONFINED=0\0USER=mischa\0"
    ));
}

#[test]
fn per_uid_rate_limiter_enforces_burst_and_exact_refill() {
    let clock = MockClock::new(1_000);
    let mut rl = PerUidRateLimiter::new(
        RateLimitConfig {
            requests_per_minute: 10,
            burst: 3,
        },
        clock.clone(),
    )
    .unwrap();

    // 3 burst requests allowed immediately for UID 1000.
    assert!(rl.check_and_consume(1000));
    assert!(rl.check_and_consume(1000));
    assert!(rl.check_and_consume(1000));
    // 4th denied immediately.
    assert!(!rl.check_and_consume(1000));

    // UID 1001 has an independent full bucket.
    assert!(rl.check_and_consume(1001));

    // At 10 req/min, 1 token refills every 6_000 ms.
    clock.advance(5_999);
    assert!(!rl.check_and_consume(1000));

    clock.advance(1);
    assert!(rl.check_and_consume(1000));
    assert!(!rl.check_and_consume(1000));

    // Full refill after 18_000 ms restores burst capacity (3), capped at burst.
    clock.advance(60_000);
    assert!(rl.check_and_consume(1000));
    assert!(rl.check_and_consume(1000));
    assert!(rl.check_and_consume(1000));
    assert!(!rl.check_and_consume(1000));
}

#[test]
fn token_permissions_ambient_env_and_redaction() {
    // Ambient environment check rejects OP_SERVICE_ACCOUNT_TOKEN and OP_SESSION_*.
    assert!(check_no_ambient_op_env_iter(["PATH", "HOME", "USER"]).is_ok());
    assert!(matches!(
        check_no_ambient_op_env_iter(["PATH", "OP_SERVICE_ACCOUNT_TOKEN"]),
        Err(SecretLoadError::AmbientOpEnvPresent(_))
    ));
    assert!(matches!(
        check_no_ambient_op_env_iter(["OP_SESSION_work"]),
        Err(SecretLoadError::AmbientOpEnvPresent(_))
    ));

    // Token file mode validation: strictly 0600 or 0400 standalone.
    assert!(validate_token_file_mode(0o100600).is_ok());
    assert!(validate_token_file_mode(0o100400).is_ok());
    for bad_mode in [0o100644, 0o100640, 0o100660, 0o100440, 0o100700, 0o100777, 0o104600] {
        assert!(
            matches!(
                validate_token_file_mode(bad_mode),
                Err(SecretLoadError::InsecurePermissions { .. })
            ),
            "mode 0o{bad_mode:o} should be rejected"
        );
    }

    // Systemd LoadCredential context permits root-owned read-only 0440/0400 inside private
    // CREDENTIALS_DIRECTORY, while rejecting non-root 0440, writable 0640/0460, world 0444, or setuid.
    assert!(validate_token_file_mode_for_context(0o100440, true, 0).is_ok());
    assert!(validate_token_file_mode_for_context(0o100400, true, 0).is_ok());
    assert!(validate_token_file_mode_for_context(0o100440, true, 1000).is_err());
    assert!(validate_token_file_mode_for_context(0o100440, false, 0).is_err());
    for bad_cred_mode in [0o100640, 0o100460, 0o100444, 0o100540, 0o104440] {
        assert!(
            validate_token_file_mode_for_context(bad_cred_mode, true, 0).is_err(),
            "systemd credential mode 0o{bad_cred_mode:o} should be rejected"
        );
    }

    // Allowlist ownership/mode validation: root-owned and non-group/world-writable.
    assert!(validate_allowlist_file_security(0, 0o100644).is_ok());
    assert!(validate_allowlist_file_security(0, 0o100600).is_ok());
    assert!(validate_allowlist_file_security(1000, 0o100644).is_err());
    assert!(validate_allowlist_file_security(0, 0o100664).is_err());
    assert!(validate_allowlist_file_security(0, 0o100646).is_err());

    // Secret buffers never expose raw bytes in Debug.
    let tok = SecretString::new(format!("{SERVICE_TOKEN_SENTINEL}\r\n")).unwrap();
    assert_eq!(tok.expose_secret(), SERVICE_TOKEN_SENTINEL);
    let tok_dbg = format!("{tok:?}");
    assert!(!tok_dbg.contains(SERVICE_TOKEN_SENTINEL));
    assert!(tok_dbg.contains("REDACTED"));

    let sec = SecretBytes::new(SECRET_PAYLOAD_SENTINEL.as_bytes().to_vec());
    let sec_dbg = format!("{sec:?}");
    assert!(!sec_dbg.contains(SECRET_PAYLOAD_SENTINEL));
    assert!(sec_dbg.contains("REDACTED"));

    // Real file load check.
    let dir = unique_temp_dir("token-load");
    let tok_path = dir.join("service-token");
    fs::write(&tok_path, format!("{SERVICE_TOKEN_SENTINEL}\n")).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // 0644 must fail closed.
        fs::set_permissions(&tok_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            load_token_from_file(&tok_path),
            Err(SecretLoadError::InsecurePermissions { .. })
        ));
        // 0600 succeeds.
        fs::set_permissions(&tok_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let loaded = load_token_from_file(&tok_path).expect("valid token file should load");
    assert_eq!(loaded.expose_secret(), SERVICE_TOKEN_SENTINEL);

    // Empty token file fails closed.
    let empty_path = dir.join("empty-token");
    fs::write(&empty_path, "\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&empty_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(matches!(
        load_token_from_file(&empty_path),
        Err(SecretLoadError::InvalidTokenContent(_))
    ));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn broker_pipeline_and_zero_secret_leakage_in_audit_logs() {
    let cfg = parse_allowlist_toml(sample_allowlist_toml()).unwrap();
    let token = SecretString::new(SERVICE_TOKEN_SENTINEL.to_owned()).unwrap();
    let fetcher = MockFetcher::with_secret(
        "op://DevVault/github-cli/token",
        SECRET_PAYLOAD_SENTINEL.as_bytes(),
    );
    let clock = MockClock::new(10_000);
    let audit_buf: Vec<u8> = Vec::new();

    let svc = BrokerService::new(cfg, token, host_namespaces(), fetcher, clock.clone(), audit_buf)
        .unwrap();

    // 1. Authorized request succeeds and returns exact wire frame `OK <len>\n<secret>`.
    let resp = svc.handle_request(
        Some(&valid_peer()),
        b"op://DevVault/github-cli/token\n",
    );
    let mut wire = Vec::new();
    resp.write_wire(&mut wire).unwrap();
    let expected_wire = format!(
        "OK {}\n{}",
        SECRET_PAYLOAD_SENTINEL.len(),
        SECRET_PAYLOAD_SENTINEL
    );
    assert_eq!(String::from_utf8(wire).unwrap(), expected_wire);

    // 2. READ prefix syntax also works for allowed refs.
    let resp2 = svc.handle_request(
        Some(&valid_peer()),
        b"READ op://DevVault/github-cli/token\n",
    );
    assert!(matches!(resp2, BrokerResponse::Allow(_)));

    // 3. Unlisted ref denied.
    let resp3 = svc.handle_request(
        Some(&valid_peer()),
        b"op://DevVault/other-secret/password\n",
    );
    let mut err_wire = Vec::new();
    resp3.write_wire(&mut err_wire).unwrap();
    let err_str = String::from_utf8(err_wire).unwrap();
    assert!(err_str.starts_with("ERR denied_allowlist "));
    assert!(!err_str.contains(SERVICE_TOKEN_SENTINEL));
    assert!(!err_str.contains(SECRET_PAYLOAD_SENTINEL));

    // 4. 4th request from UID 1000 hits rate limit (burst=3 exhausted).
    let resp4 = svc.handle_request(
        Some(&valid_peer()),
        b"op://DevVault/github-cli/token\n",
    );
    assert!(matches!(
        resp4,
        BrokerResponse::Deny(DenyReason::RateLimited)
    ));

    // 5. Advance clock 6s so UID 1000 refills 1 token, then try hostile token-echo probe.
    clock.advance(6_000);
    let hostile_req = format!("{SERVICE_TOKEN_SENTINEL}\n");
    let resp5 = svc.handle_request(Some(&valid_peer()), hostile_req.as_bytes());
    assert!(matches!(
        resp5,
        BrokerResponse::Deny(DenyReason::InvalidSecretRef)
    ));

    // 6. Browser peer denied before consuming allowlist.
    let mut browser_peer = valid_peer();
    browser_peer.creds.uid = 1001;
    browser_peer.exe_path = Some("/usr/lib/chromium/chromium".to_owned());
    let resp6 = svc.handle_request(
        Some(&browser_peer),
        b"op://DevVault/github-cli/token\n",
    );
    assert!(matches!(
        resp6,
        BrokerResponse::Deny(DenyReason::PeerExeBlocked)
    ));

    // 7. Confined sandbox peer denied.
    let mut sandbox_peer = valid_peer();
    sandbox_peer.creds.uid = 1002;
    sandbox_peer.environ_confined = Some(true);
    let resp7 = svc.handle_request(
        Some(&sandbox_peer),
        b"op://DevVault/github-cli/token\n",
    );
    assert!(matches!(
        resp7,
        BrokerResponse::Deny(DenyReason::PeerEnvConfined)
    ));

    // Verify audit log invariants:
    // - Exactly 7 single-line JSON entries
    // - Contains required structured fields
    // - ZERO bytes of SERVICE_TOKEN_SENTINEL or SECRET_PAYLOAD_SENTINEL anywhere!
    let log_bytes = svc.into_audit_writer().unwrap();
    let log_text = String::from_utf8(log_bytes).unwrap();
    assert!(
        !log_text.contains(SERVICE_TOKEN_SENTINEL),
        "SECURITY VIOLATION: service token leaked into audit log!"
    );
    assert!(
        !log_text.contains(SECRET_PAYLOAD_SENTINEL),
        "SECURITY VIOLATION: secret payload leaked into audit log!"
    );

    let lines: Vec<&str> = log_text.lines().collect();
    assert_eq!(lines.len(), 7);
    for line in &lines {
        assert!(line.starts_with('{') && line.ends_with('}'));
        for field in [
            "\"timestamp_utc\":",
            "\"peer_uid\":",
            "\"peer_gid\":",
            "\"peer_pid\":",
            "\"peer_exe\":",
            "\"peer_cgroup\":",
            "\"requested_ref\":",
            "\"decision\":",
            "\"reason\":",
        ] {
            assert!(line.contains(field), "missing field {field} in {line}");
        }
    }
    assert!(lines[0].contains("\"decision\":\"allow\""));
    assert!(lines[2].contains("\"decision\":\"deny\""));
    assert!(lines[3].contains("\"reason\":\"denied_rate_limit\""));
    assert!(lines[4].contains("[REDACTED_SECRET]"));
    assert!(lines[5].contains("\"reason\":\"denied_peer_exe_blocked\""));
    assert!(lines[6].contains("\"reason\":\"denied_peer_env_confined\""));
}

#[test]
fn wire_parser_and_audit_helpers() {
    assert_eq!(
        parse_wire_request(b"op://V/I/f\n"),
        Ok("op://V/I/f")
    );
    assert_eq!(
        parse_wire_request(b"READ op://V/I/f\r\n"),
        Ok("op://V/I/f")
    );
    assert_eq!(
        parse_wire_request(b""),
        Err(DenyReason::RequestMalformed)
    );
    assert_eq!(
        parse_wire_request(b"op://V/I/f\nextra\n"),
        Err(DenyReason::RequestMalformed)
    );

    // Check deterministic UTC formatting for known epoch timestamp: 2026-12-07T00:00:00Z.
    assert_eq!(format_unix_secs_utc(0), "1970-01-01T00:00:00Z");
    assert_eq!(format_unix_secs_utc(1_796_601_600), "2026-12-07T00:00:00Z");

    assert_eq!(
        sanitize_ref_for_audit("ops_12345_secret", None),
        "[REDACTED_TOKEN_ATTEMPT]"
    );
}

#[test]
fn cli_binary_rejects_ambient_token_and_validates_clean_config() {
    let dir = unique_temp_dir("cli-bin");
    let tok_path = dir.join("service-token");
    let allow_path = dir.join("allowlist.toml");
    fs::write(&tok_path, format!("{SERVICE_TOKEN_SENTINEL}\n")).unwrap();
    fs::write(&allow_path, sample_allowlist_toml()).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tok_path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&allow_path, fs::Permissions::from_mode(0o644)).unwrap();
    }

    let bin = env!("CARGO_BIN_EXE_nullg-opbroker");

    // 1. Clean env + --validate-only + --allow-test-perms succeeds.
    let ok = std::process::Command::new(bin)
        .env_remove("OP_SERVICE_ACCOUNT_TOKEN")
        .arg("--validate-only")
        .arg("--allow-test-perms")
        .arg("--token-file")
        .arg(&tok_path)
        .arg("--allowlist")
        .arg(&allow_path)
        .output()
        .expect("spawn nullg-opbroker");
    assert!(
        ok.status.success(),
        "expected validate-only success; stderr={}",
        String::from_utf8_lossy(&ok.stderr)
    );

    // 2. Ambient OP_SERVICE_ACCOUNT_TOKEN in broker env MUST fail closed without echoing the token!
    let bad = std::process::Command::new(bin)
        .env("OP_SERVICE_ACCOUNT_TOKEN", SERVICE_TOKEN_SENTINEL)
        .arg("--validate-only")
        .arg("--allow-test-perms")
        .arg("--token-file")
        .arg(&tok_path)
        .arg("--allowlist")
        .arg(&allow_path)
        .output()
        .expect("spawn nullg-opbroker with ambient token");
    assert!(!bad.status.success());
    let stderr = String::from_utf8_lossy(&bad.stderr);
    assert!(stderr.contains("OP_SERVICE_ACCOUNT_TOKEN"));
    assert!(
        !stderr.contains(SERVICE_TOKEN_SENTINEL),
        "ambient token value must NEVER appear in error output!"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(target_os = "linux")]
#[test]
fn live_linux_unix_socket_peercred_and_op_child_integration() {
    use std::io::{Read, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::AtomicBool;
    use std::thread;
    use std::time::Duration;

    use nullg_opbroker::cli::ListenMode;
    use nullg_opbroker::op_runner::OpCliFetcher;
    use nullg_opbroker::peer::read_self_namespaces;
    use nullg_opbroker::ratelimit::SystemClock;
    use nullg_opbroker::server::{bind_listener, serve_until};

    let dir = unique_temp_dir("linux-socket");
    let sock_path = dir.join("broker.sock");
    let fake_op = dir.join("fake-op.sh");

    // Fake `op` script verifying:
    // 1. Receives `read --no-newline op://LiveVault/ci/token`
    // 2. Receives OP_SERVICE_ACCOUNT_TOKEN strictly matching SERVICE_TOKEN_SENTINEL
    // 3. Does NOT inherit arbitrary host env vars (env_clear enforced)
    let script = format!(
        "#!/bin/sh\n\
         if [ \"$1\" != \"read\" ] || [ \"$2\" != \"--no-newline\" ]; then exit 2; fi\n\
         if [ \"$OP_SERVICE_ACCOUNT_TOKEN\" != \"{SERVICE_TOKEN_SENTINEL}\" ]; then exit 3; fi\n\
         if [ -n \"$NULLG_SHOULD_NOT_LEAK\" ]; then exit 4; fi\n\
         if [ \"$3\" = \"op://LiveVault/ci/token\" ]; then\n\
           printf '%s' '{SECRET_PAYLOAD_SENTINEL}'\n\
           exit 0\n\
         fi\n\
         exit 1\n"
    );
    fs::write(&fake_op, script).unwrap();
    fs::set_permissions(&fake_op, fs::Permissions::from_mode(0o700)).unwrap();

    // Determine current process UID/GID/exe so our live SO_PEERCRED test authorizes this test runner.
    let self_exe = fs::read_link("/proc/self/exe")
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let self_uid = fs::metadata("/proc/self").unwrap();
    use std::os::unix::fs::MetadataExt;
    let uid = self_uid.uid();
    let gid = self_uid.gid();

    let self_cgroup = fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    let self_in_container_cg = is_confined_cgroup(&self_cgroup, &[]);
    let self_nnp = fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| parse_proc_status_no_new_privs(&s))
        .unwrap_or(false);

    let policy_toml = format!(
        r#"
[policy]
allow_root_peer = {allow_root}
reject_no_new_privs = {reject_nnp}
require_peer_exe = true
require_peer_cgroup = {req_cg}
require_matching_namespaces = true

[rate_limit]
requests_per_minute = 10
burst = 2

[[rules]]
name = "live-test-runner"
allowed_uids = [{uid}]
allowed_gids = [{gid}]
allowed_exes = ["{self_exe}"]
allowed_refs = ["op://LiveVault/ci/token"]
"#,
        allow_root = uid == 0,
        reject_nnp = !self_nnp,
        req_cg = !self_in_container_cg,
    );

    let cfg = parse_allowlist_toml(&policy_toml).unwrap();
    let token = SecretString::new(SERVICE_TOKEN_SENTINEL.to_owned()).unwrap();
    let fetcher = OpCliFetcher::new(fake_op, Duration::from_secs(5), 4096);

    let shared_audit = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    struct SharedWriter(Arc<std::sync::Mutex<Vec<u8>>>);
    impl Write for SharedWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let listener = bind_listener(&ListenMode::DirectSocket(sock_path.clone())).unwrap();
    let sock_mode = fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(sock_mode, 0o660, "broker socket must be mode 0660");

    let service = Arc::new(
        BrokerService::new(
            cfg,
            token,
            read_self_namespaces(),
            fetcher,
            SystemClock::new(),
            SharedWriter(Arc::clone(&shared_audit)),
        )
        .unwrap(),
    );
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_srv = Arc::clone(&shutdown);
    let srv_handle = thread::spawn(move || {
        serve_until(listener, service, shutdown_srv).unwrap();
    });

    let send_req = |req: &str| -> String {
        let mut s = UnixStream::connect(&sock_path).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        resp
    };

    // 1. Allowed request over real Unix socket with real SO_PEERCRED + /proc inspection.
    let ok_resp = send_req("op://LiveVault/ci/token\n");
    assert_eq!(
        ok_resp,
        format!(
            "OK {}\n{}",
            SECRET_PAYLOAD_SENTINEL.len(),
            SECRET_PAYLOAD_SENTINEL
        )
    );

    // 2. Denied unlisted reference.
    let deny_resp = send_req("op://LiveVault/ci/other\n");
    assert!(deny_resp.starts_with("ERR denied_allowlist "));

    // 3. Burst (2) now exhausted -> rate limited!
    let rl_resp = send_req("op://LiveVault/ci/token\n");
    assert!(rl_resp.starts_with("ERR denied_rate_limit "));

    shutdown.store(true, Ordering::SeqCst);
    srv_handle.join().unwrap();

    // Verify audit log captured all 3 requests with ZERO secret leakage.
    let audit_text = String::from_utf8(shared_audit.lock().unwrap().clone()).unwrap();
    assert!(!audit_text.contains(SERVICE_TOKEN_SENTINEL));
    assert!(!audit_text.contains(SECRET_PAYLOAD_SENTINEL));
    assert_eq!(audit_text.lines().count(), 3);

    let _ = fs::remove_dir_all(&dir);
}
