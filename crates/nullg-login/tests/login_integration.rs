#![forbid(unsafe_code)]

use nullg_login::auth::{validate_username, AuthBackend, AuthError};
use nullg_login::greetd::{
    default_wayland_session_env, encode_frame, read_framed_json, read_response, run_greeter_once,
    write_request, AuthMessageType, ErrorType, GreetdClient, GreetdError, GreeterConfig,
    GreeterPrompt, Request, Response, MAX_IPC_FRAME_BYTES,
};
use nullg_login::lock_state::{
    BestEffortVtGuard, LockBackend, LockController, LockError, LockEvent, LockState,
    LockVisualStatus, OutputId, VtGuard,
};
use nullg_login::oom::{
    check_oom_score_adj, parse_oom_score_adj, validate_embedded_templates, OomError,
    OOM_SCORE_ADJ_REQUIRED, TEMPLATE_GREETD_CONFIG, TEMPLATE_GREETD_SYSTEMD_DROPIN,
    TEMPLATE_LOCK_SERVICE, TEMPLATE_PAM_GREETD, TEMPLATE_SLEEP_GUARD_SERVICE,
};
use nullg_login::render::{palette_for_status, write_lock_frame};
use nullg_login::secret::{scrub_bytes, SecretString};
use nullg_login::wayland_wire::{
    self, decode_next_message, map_evdev_key, map_evdev_key_with_mods, opcodes, EvdevKeyAction,
    PayloadReader, WireError, WL_DISPLAY_ID,
};
use std::collections::VecDeque;
use std::io::{self, Cursor, Read, Write};
use std::sync::{Arc, Mutex};

// ============================================================================
// Mock greetd IPC transport & prompt
// ============================================================================

struct MockGreetdTransport {
    sent_requests: Vec<Request>,
    queued_responses: VecDeque<Vec<u8>>,
    write_buf: Vec<u8>,
    read_buf: VecDeque<u8>,
}

impl MockGreetdTransport {
    fn new(responses: Vec<Response>) -> Self {
        let queued_responses = responses
            .into_iter()
            .map(|r| encode_frame(&r).expect("encode response"))
            .collect();
        Self {
            sent_requests: Vec::new(),
            queued_responses,
            write_buf: Vec::new(),
            read_buf: VecDeque::new(),
        }
    }
}

impl Write for MockGreetdTransport {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_buf.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.write_buf.len() >= 4 {
            let mut cursor = Cursor::new(&self.write_buf);
            if let Ok(req) = read_framed_json::<_, Request>(&mut cursor) {
                let consumed = cursor.position() as usize;
                self.write_buf.drain(..consumed);
                self.sent_requests.push(req);
                if let Some(resp_bytes) = self.queued_responses.pop_front() {
                    self.read_buf.extend(resp_bytes);
                }
            }
        }
        Ok(())
    }
}

impl Read for MockGreetdTransport {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = buf.len().min(self.read_buf.len());
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "no queued mock response",
            ));
        }
        for slot in buf.iter_mut().take(n) {
            *slot = self.read_buf.pop_front().expect("checked length");
        }
        Ok(n)
    }
}

struct MockPrompt {
    visible_answers: VecDeque<String>,
    secret_answers: VecDeque<String>,
    infos: Vec<String>,
    errors: Vec<String>,
}

impl MockPrompt {
    fn new(visible: Vec<&str>, secrets: Vec<&str>) -> Self {
        Self {
            visible_answers: visible.into_iter().map(str::to_owned).collect(),
            secret_answers: secrets.into_iter().map(str::to_owned).collect(),
            infos: Vec::new(),
            errors: Vec::new(),
        }
    }
}

impl GreeterPrompt for MockPrompt {
    fn prompt_visible(&mut self, _prompt: &str) -> Result<String, GreetdError> {
        self.visible_answers
            .pop_front()
            .ok_or_else(|| GreetdError::Io("no mock visible answer".to_owned()))
    }

    fn prompt_secret(&mut self, _prompt: &str) -> Result<SecretString, GreetdError> {
        self.secret_answers
            .pop_front()
            .map(SecretString::new)
            .ok_or_else(|| GreetdError::Io("no mock secret answer".to_owned()))
    }

    fn show_info(&mut self, msg: &str) {
        self.infos.push(msg.to_owned());
    }

    fn show_error(&mut self, msg: &str) {
        self.errors.push(msg.to_owned());
    }
}

// ============================================================================
// 1. greetd IPC framing & protocol tests
// ============================================================================

#[test]
fn greetd_ipc_framing_roundtrip_and_length_prefix() {
    let req = Request::CreateSession {
        username: "mischa".to_owned(),
    };
    let mut wire = Vec::new();
    write_request(&mut wire, &req).expect("write request");

    let expected_len = u32::from_ne_bytes([wire[0], wire[1], wire[2], wire[3]]) as usize;
    assert_eq!(expected_len, wire.len() - 4);
    let json_text = std::str::from_utf8(&wire[4..]).expect("utf8 json");
    assert!(json_text.contains("\"type\":\"create_session\""));
    assert!(json_text.contains("\"username\":\"mischa\""));

    let mut cur = Cursor::new(&wire);
    let decoded: Request = read_framed_json(&mut cur).expect("decode request");
    assert_eq!(decoded, req);

    // Response roundtrip
    let resp = Response::AuthMessage {
        auth_message_type: AuthMessageType::Secret,
        auth_message: "Password: ".to_owned(),
    };
    let resp_frame = encode_frame(&resp).expect("encode resp");
    let mut rcur = Cursor::new(&resp_frame);
    let decoded_resp = read_response(&mut rcur).expect("read resp");
    assert_eq!(decoded_resp, resp);
}

#[test]
fn greetd_rejects_oversized_empty_and_malformed_frames() {
    // Oversized frame header
    let too_big = ((MAX_IPC_FRAME_BYTES + 1) as u32).to_ne_bytes();
    let mut cur = Cursor::new(&too_big[..]);
    let err = read_response(&mut cur).expect_err("must reject oversized frame");
    assert_eq!(
        err,
        GreetdError::FrameTooLarge {
            len: MAX_IPC_FRAME_BYTES + 1,
            max: MAX_IPC_FRAME_BYTES
        }
    );

    // Zero-length frame
    let zero = 0u32.to_ne_bytes();
    let mut cur = Cursor::new(&zero[..]);
    assert_eq!(read_response(&mut cur).unwrap_err(), GreetdError::EmptyFrame);

    // Malformed JSON payload
    let bad_json = b"{not-json";
    let mut frame = Vec::new();
    frame.extend_from_slice(&(bad_json.len() as u32).to_ne_bytes());
    frame.extend_from_slice(bad_json);
    let mut cur = Cursor::new(&frame);
    assert!(matches!(
        read_response(&mut cur).unwrap_err(),
        GreetdError::Codec(_)
    ));

    // Encoding an oversized request fails closed
    let huge = Request::CreateSession {
        username: "a".repeat(MAX_IPC_FRAME_BYTES + 16),
    };
    assert!(matches!(
        encode_frame(&huge).unwrap_err(),
        GreetdError::FrameTooLarge { .. }
    ));
}

#[test]
fn greetd_multi_challenge_auth_flow_launches_wayland_niri() {
    let transport = MockGreetdTransport::new(vec![
        Response::AuthMessage {
            auth_message_type: AuthMessageType::Info,
            auth_message: "NullG password authentication".to_owned(),
        },
        Response::AuthMessage {
            auth_message_type: AuthMessageType::Visible,
            auth_message: "Verification tag: ".to_owned(),
        },
        Response::AuthMessage {
            auth_message_type: AuthMessageType::Secret,
            auth_message: "Password: ".to_owned(),
        },
        Response::Success, // Auth succeeded (pam_oo7.so unlocked oo7-daemon)
        Response::Success, // StartSession succeeded
    ]);
    let mut client = GreetdClient::new(transport);
    let mut prompt = MockPrompt::new(vec!["mischa", "local"], vec!["s3cr3t-pass"]);
    let cfg = GreeterConfig::default();

    run_greeter_once(&mut client, &mut prompt, &cfg).expect("greeter flow must succeed");
    assert_eq!(prompt.infos, vec!["NullG password authentication"]);

    let sent = client.into_inner().sent_requests;
    assert_eq!(sent.len(), 5);
    assert_eq!(
        sent[0],
        Request::CreateSession {
            username: "mischa".to_owned()
        }
    );
    assert_eq!(sent[1], Request::PostAuthMessageResponse { response: None });
    assert_eq!(
        sent[2],
        Request::PostAuthMessageResponse {
            response: Some("local".to_owned())
        }
    );
    assert_eq!(
        sent[3],
        Request::PostAuthMessageResponse {
            response: Some("s3cr3t-pass".to_owned())
        }
    );
    assert_eq!(
        sent[4],
        Request::StartSession {
            cmd: vec!["niri-session".to_owned()],
            env: default_wayland_session_env(),
        }
    );
    // Pure Wayland invariant: zero DISPLAY in session env.
    assert!(default_wayland_session_env()
        .iter()
        .all(|kv| !kv.starts_with("DISPLAY=")));
}

#[test]
fn greetd_cancels_session_on_auth_failure_and_rejects_xwayland_display() {
    let transport = MockGreetdTransport::new(vec![
        Response::AuthMessage {
            auth_message_type: AuthMessageType::Secret,
            auth_message: "Password: ".to_owned(),
        },
        Response::Error {
            error_type: ErrorType::AuthError,
            description: "Authentication failure".to_owned(),
        },
        Response::Success, // CancelSession ack
    ]);
    let mut client = GreetdClient::new(transport);
    let mut prompt = MockPrompt::new(vec![], vec!["wrong-password"]);
    let cfg = GreeterConfig {
        default_username: Some("mischa".to_owned()),
        ..GreeterConfig::default()
    };

    let err = run_greeter_once(&mut client, &mut prompt, &cfg).expect_err("auth must fail");
    assert_eq!(err, GreetdError::AuthFailed("Authentication failure".to_owned()));
    let sent = client.into_inner().sent_requests;
    assert_eq!(sent.last(), Some(&Request::CancelSession));

    // Reject XWayland DISPLAY injection in config
    let mut bad_cfg = GreeterConfig::default();
    bad_cfg.session_env.push("DISPLAY=:0".to_owned());
    let mut dummy_client = GreetdClient::new(MockGreetdTransport::new(vec![]));
    let mut dummy_prompt = MockPrompt::new(vec!["mischa"], vec![]);
    assert!(matches!(
        run_greeter_once(&mut dummy_client, &mut dummy_prompt, &bad_cfg).unwrap_err(),
        GreetdError::InvalidSessionConfig(_)
    ));
}

#[test]
fn password_buffers_zeroize_and_redact_in_debug() {
    let mut secret = SecretString::from("super-secret-password");
    assert_eq!(format!("{secret:?}"), "SecretString(<redacted>)");
    assert_eq!(format!("{secret}"), "<redacted>");
    assert!(!format!("{secret:?}").contains("super-secret"));

    let req = Request::PostAuthMessageResponse {
        response: Some("super-secret-password".to_owned()),
    };
    assert!(!format!("{req:?}").contains("super-secret"));

    secret.clear();
    assert!(secret.is_empty());
    assert_eq!(secret.expose_secret(), "");

    let mut raw = b"sensitive-bytes-1234".to_vec();
    scrub_bytes(&mut raw);
    assert!(raw.iter().all(|&b| b == 0));

    assert!(validate_username("mischa").is_ok());
    assert!(validate_username("").is_err());
    assert!(validate_username("-root").is_err());
    assert!(validate_username("bad/user").is_err());
}

// ============================================================================
// 2. Wayland wire codec tests
// ============================================================================

#[test]
fn wayland_wire_encode_decode_and_evdev_mapping() {
    let bind = wayland_wire::req_registry_bind(2, 7, "ext_session_lock_manager_v1", 1, 5)
        .expect("encode bind");
    // Partial prefix returns Ok(None)
    assert_eq!(decode_next_message(&bind[..4]).unwrap(), None);
    assert_eq!(decode_next_message(&bind[..bind.len() - 1]).unwrap(), None);

    let (msg, consumed) = decode_next_message(&bind)
        .expect("decode")
        .expect("complete message");
    assert_eq!(consumed, bind.len());
    assert_eq!(msg.object_id, 2);
    assert_eq!(msg.opcode, opcodes::REGISTRY_BIND);

    let mut r = PayloadReader::new(&msg.payload);
    assert_eq!(r.read_u32().unwrap(), 7);
    assert_eq!(r.read_string().unwrap(), "ext_session_lock_manager_v1");
    assert_eq!(r.read_u32().unwrap(), 1);
    assert_eq!(r.read_u32().unwrap(), 5);

    // Unlock request has exact 8-byte header
    let unlock = wayland_wire::req_lock_unlock_and_destroy(9);
    let (umsg, ulen) = decode_next_message(&unlock).unwrap().unwrap();
    assert_eq!(ulen, 8);
    assert_eq!(umsg.object_id, 9);
    assert_eq!(umsg.opcode, opcodes::LOCK_UNLOCK_AND_DESTROY);

    // Invalid size (<8) rejected
    let mut bad = Vec::new();
    bad.extend_from_slice(&WL_DISPLAY_ID.to_ne_bytes());
    bad.extend_from_slice(&(4u32 << 16).to_ne_bytes());
    assert_eq!(
        decode_next_message(&bad).unwrap_err(),
        WireError::InvalidHeaderSize(4)
    );

    // Evdev mapping
    assert_eq!(map_evdev_key(30, true, false), EvdevKeyAction::Char('a'));
    assert_eq!(map_evdev_key(30, true, true), EvdevKeyAction::Char('A'));
    assert_eq!(map_evdev_key(2, true, true), EvdevKeyAction::Char('!'));
    assert_eq!(map_evdev_key(14, true, false), EvdevKeyAction::Backspace);
    assert_eq!(map_evdev_key(28, true, false), EvdevKeyAction::Submit);
    assert_eq!(map_evdev_key(1, true, false), EvdevKeyAction::Clear);
    assert_eq!(map_evdev_key(42, true, false), EvdevKeyAction::ShiftDown);
    assert_eq!(map_evdev_key(42, false, true), EvdevKeyAction::ShiftUp);
}

// ============================================================================
// 3. Fail-closed ext_session_lock_v1 state machine + VT_LOCKSWITCH ordering
// ============================================================================

#[derive(Clone, Default)]
struct TraceLog {
    entries: Arc<Mutex<Vec<String>>>,
}

impl TraceLog {
    fn push(&self, item: impl Into<String>) {
        self.entries.lock().unwrap().push(item.into());
    }

    fn snapshot(&self) -> Vec<String> {
        self.entries.lock().unwrap().clone()
    }
}

struct MockVtGuard {
    trace: TraceLog,
    locked: bool,
    fail_lock: bool,
}

impl VtGuard for MockVtGuard {
    fn lock_vt_switch(&mut self) -> Result<(), String> {
        if self.fail_lock {
            return Err("EPERM".to_owned());
        }
        self.locked = true;
        self.trace.push("VT_LOCKSWITCH");
        Ok(())
    }

    fn unlock_vt_switch(&mut self) -> Result<(), String> {
        self.locked = false;
        self.trace.push("VT_UNLOCKSWITCH");
        Ok(())
    }

    fn is_vt_locked(&self) -> bool {
        self.locked
    }
}

struct MockLockBackend {
    trace: TraceLog,
    outputs: Vec<OutputId>,
    events: VecDeque<LockEvent>,
    fail_start: bool,
    fail_attach: bool,
    unlocked_called: bool,
    statuses: Vec<LockVisualStatus>,
}

impl LockBackend for MockLockBackend {
    fn start_lock(&mut self) -> Result<Vec<OutputId>, String> {
        self.trace.push("WAYLAND_START_LOCK");
        if self.fail_start {
            return Err("ext_session_lock_manager_v1 missing".to_owned());
        }
        Ok(self.outputs.clone())
    }

    fn attach_output_surface(&mut self, output: OutputId) -> Result<(), String> {
        self.trace.push(format!("ATTACH_OUTPUT:{output}"));
        if self.fail_attach {
            return Err("surface attach failed".to_owned());
        }
        Ok(())
    }

    fn render_status(&mut self, status: LockVisualStatus) -> Result<(), String> {
        self.statuses.push(status);
        Ok(())
    }

    fn unlock_and_destroy(&mut self) -> Result<(), String> {
        self.unlocked_called = true;
        self.trace.push("WAYLAND_UNLOCK_AND_DESTROY");
        Ok(())
    }

    fn next_event(&mut self) -> Result<LockEvent, String> {
        self.events
            .pop_front()
            .ok_or_else(|| "mock event queue exhausted".to_owned())
    }
}

struct MockAuth {
    trace: TraceLog,
    expected_user: String,
    expected_password: String,
    force_error: bool,
}

impl AuthBackend for MockAuth {
    fn verify_password(&self, username: &str, password: &SecretString) -> Result<bool, AuthError> {
        self.trace.push("AUTH_VERIFY");
        if self.force_error {
            return Err(AuthError::BackendUnavailable("pam helper missing".to_owned()));
        }
        Ok(username == self.expected_user && password.expose_secret() == self.expected_password)
    }
}

#[test]
fn lockscreen_vt_lockswitch_before_locked_and_unlock_strictly_after_auth() {
    let trace = TraceLog::default();
    let backend = MockLockBackend {
        trace: trace.clone(),
        outputs: vec![1],
        events: VecDeque::from(vec![
            LockEvent::Locked,
            // Wrong password "no"
            LockEvent::InputChar('n'),
            LockEvent::InputChar('o'),
            LockEvent::InputSubmit,
            // Correct password "ok"
            LockEvent::InputChar('o'),
            LockEvent::InputChar('k'),
            LockEvent::InputSubmit,
        ]),
        fail_start: false,
        fail_attach: false,
        unlocked_called: false,
        statuses: Vec::new(),
    };
    let vt = MockVtGuard {
        trace: trace.clone(),
        locked: false,
        fail_lock: false,
    };
    let auth = MockAuth {
        trace: trace.clone(),
        expected_user: "mischa".to_owned(),
        expected_password: "ok".to_owned(),
        force_error: false,
    };

    let mut ctrl = LockController::new("mischa".to_owned(), backend, vt, auth);
    ctrl.run_until_unlocked().expect("authenticated unlock must succeed");

    assert_eq!(ctrl.state(), LockState::Unlocked);
    assert_eq!(ctrl.failed_attempts(), 1);
    assert!(!ctrl.vt_guard().is_vt_locked());
    assert!(ctrl.backend().unlocked_called);

    // Strict security ordering check:
    // VT_LOCKSWITCH -> WAYLAND_START_LOCK -> AUTH_VERIFY (fail) -> AUTH_VERIFY (ok)
    // -> WAYLAND_UNLOCK_AND_DESTROY -> VT_UNLOCKSWITCH
    assert_eq!(
        trace.snapshot(),
        vec![
            "VT_LOCKSWITCH",
            "WAYLAND_START_LOCK",
            "AUTH_VERIFY",
            "AUTH_VERIFY",
            "WAYLAND_UNLOCK_AND_DESTROY",
            "VT_UNLOCKSWITCH",
        ]
    );
}

#[test]
fn lockscreen_finished_before_auth_fails_closed_and_keeps_vt_locked() {
    // Case A: compositor immediately sends `finished` while Locking (denies lock)
    let trace = TraceLog::default();
    let backend = MockLockBackend {
        trace: trace.clone(),
        outputs: vec![1],
        events: VecDeque::from(vec![LockEvent::Finished]),
        fail_start: false,
        fail_attach: false,
        unlocked_called: false,
        statuses: Vec::new(),
    };
    let vt = MockVtGuard {
        trace: trace.clone(),
        locked: false,
        fail_lock: false,
    };
    let auth = MockAuth {
        trace: trace.clone(),
        expected_user: "mischa".to_owned(),
        expected_password: "ok".to_owned(),
        force_error: false,
    };

    let mut ctrl = LockController::new("mischa".to_owned(), backend, vt, auth);
    let err = ctrl
        .run_until_unlocked()
        .expect_err("finished before auth MUST fail closed");
    assert!(matches!(err, LockError::FailClosed(_)));
    assert_eq!(ctrl.state(), LockState::FailedClosed);
    // CRITICAL: VT_LOCKSWITCH was NOT released and unlock_and_destroy was NOT called!
    assert!(ctrl.vt_guard().is_vt_locked());
    assert!(!ctrl.backend().unlocked_called);
    assert!(!trace.snapshot().iter().any(|s| s == "VT_UNLOCKSWITCH"));

    // Case B: compositor sends `finished` AFTER reaching Locked without auth
    let trace2 = TraceLog::default();
    let backend2 = MockLockBackend {
        trace: trace2.clone(),
        outputs: vec![1],
        events: VecDeque::from(vec![LockEvent::Locked, LockEvent::Finished]),
        fail_start: false,
        fail_attach: false,
        unlocked_called: false,
        statuses: Vec::new(),
    };
    let vt2 = MockVtGuard {
        trace: trace2.clone(),
        locked: false,
        fail_lock: false,
    };
    let auth2 = MockAuth {
        trace: trace2.clone(),
        expected_user: "mischa".to_owned(),
        expected_password: "ok".to_owned(),
        force_error: false,
    };
    let mut ctrl2 = LockController::new("mischa".to_owned(), backend2, vt2, auth2);
    let err2 = ctrl2
        .run_until_unlocked()
        .expect_err("finished while locked MUST fail closed");
    assert!(matches!(err2, LockError::FailClosed(_)));
    assert_eq!(ctrl2.state(), LockState::FailedClosed);
    assert!(ctrl2.vt_guard().is_vt_locked());
    assert!(!trace2.snapshot().iter().any(|s| s == "VT_UNLOCKSWITCH"));
}

#[test]
fn lockscreen_surface_and_auth_backend_errors_fail_closed() {
    let trace = TraceLog::default();
    let backend = MockLockBackend {
        trace: trace.clone(),
        outputs: vec![1],
        events: VecDeque::new(),
        fail_start: false,
        fail_attach: true,
        unlocked_called: false,
        statuses: Vec::new(),
    };
    let vt = MockVtGuard {
        trace: trace.clone(),
        locked: false,
        fail_lock: false,
    };
    let auth = MockAuth {
        trace: trace.clone(),
        expected_user: "mischa".to_owned(),
        expected_password: "ok".to_owned(),
        force_error: true,
    };

    let mut ctrl = LockController::new("mischa".to_owned(), backend, vt, auth);
    ctrl.begin_lock().expect("start locking");
    ctrl.handle_event(LockEvent::Locked).expect("locked");
    assert_eq!(ctrl.state(), LockState::Locked);

    // Auth backend failure keeps screen strictly Locked (NOT Unlocked!)
    let auth_err = ctrl
        .submit_password(SecretString::from("ok"))
        .expect_err("auth error must fail closed");
    assert!(matches!(auth_err, LockError::Auth(_)));
    assert_eq!(ctrl.state(), LockState::Locked);
    assert!(ctrl.vt_guard().is_vt_locked());

    // Hotplug surface failure transitions strictly to FailedClosed
    let surf_err = ctrl
        .handle_event(LockEvent::OutputAdded(2))
        .expect_err("hotplug attach failure must fail closed");
    assert!(matches!(surf_err, LockError::FailClosed(_)));
    assert_eq!(ctrl.state(), LockState::FailedClosed);
    assert!(ctrl.vt_guard().is_vt_locked());
}

// ============================================================================
// 4. OOMScoreAdjust=-900 & pam_oo7.so template contract tests
// ============================================================================

#[test]
fn oom_score_adj_and_templates_satisfy_nullg_v32_contract() {
    assert_eq!(OOM_SCORE_ADJ_REQUIRED, -900);
    assert_eq!(parse_oom_score_adj("-900\n").unwrap(), -900);
    assert!(check_oom_score_adj(-900).is_ok());
    assert!(check_oom_score_adj(-1000).is_ok());
    assert_eq!(
        check_oom_score_adj(-899).unwrap_err(),
        OomError::InsufficientProtection {
            current: -899,
            required_max: -900,
        }
    );
    assert!(check_oom_score_adj(0).is_err());
    assert!(parse_oom_score_adj("1001").is_err());

    validate_embedded_templates().expect("all NullG v3.2 login templates must validate");
    assert!(TEMPLATE_PAM_GREETD.contains("pam_oo7.so"));
    assert!(TEMPLATE_GREETD_SYSTEMD_DROPIN.contains("OOMScoreAdjust=-900"));
    assert!(TEMPLATE_GREETD_SYSTEMD_DROPIN.contains("WantedBy=graphical.target"));
    assert!(TEMPLATE_LOCK_SERVICE.contains("OOMScoreAdjust=-900"));
    assert!(TEMPLATE_SLEEP_GUARD_SERVICE.contains("OOMScoreAdjust=-900"));
    assert!(TEMPLATE_SLEEP_GUARD_SERVICE.contains("ManagedOOMPreference=omit"));
    assert!(TEMPLATE_SLEEP_GUARD_SERVICE.contains("/usr/bin/nullg-login sleep-guard"));
    assert!(TEMPLATE_GREETD_CONFIG.contains("niri-session"));
}

// ============================================================================
// 5. Track D Adversarial Wire & State-Machine Fuzzing Suite
// ============================================================================

#[test]
fn fuzz_wayland_ext_session_lock_wire_frames_zero_panics() {
    // 5a. Explicit malformed header & string edge cases.
    for bad_size in [0u32, 1, 4, 7, 9, 10, 11, 13, 65_535] {
        let mut frame = Vec::new();
        frame.extend_from_slice(&1u32.to_ne_bytes());
        frame.extend_from_slice(&(bad_size << 16).to_ne_bytes());
        frame.resize(128, 0);
        assert!(
            decode_next_message(&frame).is_err(),
            "size={bad_size} must be rejected"
        );
    }

    // String with missing NUL terminator, invalid UTF-8, and u32::MAX length overflow.
    for bad_payload in [
        // len=4, "abcd" without trailing NUL
        [4u32.to_ne_bytes().as_slice(), b"abcd"].concat(),
        // len=4, invalid UTF-8 + NUL
        [4u32.to_ne_bytes().as_slice(), &[0xFF, 0xFE, 0xFD, 0x00]].concat(),
        // len=u32::MAX (must not panic/overflow on (len + 3) & !3!)
        u32::MAX.to_ne_bytes().to_vec(),
        // len=100000 > buf.len()
        100_000u32.to_ne_bytes().to_vec(),
        // truncated u32 (only 3 bytes)
        vec![1, 2, 3],
    ] {
        let mut r = PayloadReader::new(&bad_payload);
        assert!(r.read_string().is_err(), "malformed wire string must fail");
    }

    // 5b. Deterministic xorshift64 fuzzer over 512 mutated Wayland frames (zero panics).
    let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next_u64 = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };

    for _ in 0..512 {
        let len = (next_u64() % 192) as usize;
        let mut buf = vec![0u8; len];
        for b in &mut buf {
            *b = (next_u64() & 0xFF) as u8;
        }
        if let Ok(Some((msg, consumed))) = decode_next_message(&buf) {
            assert!(consumed >= 8 && consumed <= buf.len() && consumed % 4 == 0);
            assert_eq!(msg.payload.len(), consumed - 8);
            let mut reader = PayloadReader::new(&msg.payload);
            let _ = reader.read_u32();
            let _ = reader.read_string();
        }
    }
}

#[test]
fn fuzz_greetd_ipc_truncated_oversized_and_auth_round_flood() {
    use nullg_login::greetd::MAX_AUTH_ROUNDS;

    // 1. Truncated 0..3 byte headers and truncated bodies fail closed with GreetdError::Io.
    for prefix_len in 0..4 {
        let bytes = vec![0x10u8; prefix_len];
        let mut cur = Cursor::new(&bytes);
        assert!(matches!(
            read_response(&mut cur).unwrap_err(),
            GreetdError::Io(_)
        ));
    }
    let mut trunc_body = Vec::new();
    trunc_body.extend_from_slice(&128u32.to_ne_bytes());
    trunc_body.extend_from_slice(b"{\"type\":\"suc");
    let mut cur = Cursor::new(&trunc_body);
    assert!(matches!(
        read_response(&mut cur).unwrap_err(),
        GreetdError::Io(_)
    ));

    // 2. Oversized u32::MAX frame rejected immediately without allocating 4 GiB!
    let huge_hdr = u32::MAX.to_ne_bytes();
    let mut cur = Cursor::new(&huge_hdr[..]);
    assert!(matches!(
        read_response(&mut cur).unwrap_err(),
        GreetdError::FrameTooLarge { .. }
    ));

    // 3. Unknown JSON tag / invalid UTF-8 fail closed with GreetdError::Codec.
    for bad_body in [
        b"{\"type\":\"bogus_variant\"}".as_slice(),
        &[0xFF, 0xFE, 0x00, 0x01],
    ] {
        let mut frame = Vec::new();
        frame.extend_from_slice(&(bad_body.len() as u32).to_ne_bytes());
        frame.extend_from_slice(bad_body);
        let mut cur = Cursor::new(&frame);
        assert!(matches!(
            read_response(&mut cur).unwrap_err(),
            GreetdError::Codec(_)
        ));
    }

    // 4. Infinite PAM challenge flood (> MAX_AUTH_ROUNDS) aborts with TooManyAuthRounds & cancels!
    let mut flood_responses = Vec::new();
    for _ in 0..=(MAX_AUTH_ROUNDS + 2) {
        flood_responses.push(Response::AuthMessage {
            auth_message_type: AuthMessageType::Info,
            auth_message: "challenge".to_owned(),
        });
    }
    let mut client = GreetdClient::new(MockGreetdTransport::new(flood_responses));
    let mut prompt = MockPrompt::new(vec![], vec![]);
    let cfg = GreeterConfig {
        default_username: Some("mischa".to_owned()),
        ..GreeterConfig::default()
    };
    let err = run_greeter_once(&mut client, &mut prompt, &cfg).unwrap_err();
    assert_eq!(err, GreetdError::TooManyAuthRounds);
    assert_eq!(
        client.into_inner().sent_requests.last(),
        Some(&Request::CancelSession)
    );
}

#[test]
fn adversarial_pam_auth_failure_flood_and_input_cap_keep_lock_closed() {
    let trace = TraceLog::default();
    let backend = MockLockBackend {
        trace: trace.clone(),
        outputs: vec![1, 2],
        events: VecDeque::new(),
        fail_start: false,
        fail_attach: false,
        unlocked_called: false,
        statuses: Vec::new(),
    };
    let vt = MockVtGuard {
        trace: trace.clone(),
        locked: false,
        fail_lock: false,
    };
    let auth = MockAuth {
        trace: trace.clone(),
        expected_user: "mischa".to_owned(),
        expected_password: "correct-horse-battery".to_owned(),
        force_error: false,
    };

    let mut ctrl = LockController::new("mischa".to_owned(), backend, vt, auth);
    ctrl.begin_lock().expect("begin lock");
    ctrl.handle_event(LockEvent::Locked).expect("locked");

    // 1. Flood > 1024 input characters -> capped cleanly, never OOMs, remains Locked.
    for _ in 0..1500 {
        assert!(!ctrl.handle_event(LockEvent::InputChar('x')).unwrap());
    }
    assert!(!ctrl.handle_event(LockEvent::InputSubmit).unwrap());
    assert_eq!(ctrl.state(), LockState::Locked);
    assert_eq!(ctrl.failed_attempts(), 1);
    assert!(ctrl.vt_guard().is_vt_locked());

    // 2. Flood 256 consecutive wrong passwords -> always remains Locked, never releases VT!
    for i in 0u32..256 {
        let unlocked = ctrl
            .submit_password(SecretString::from(format!("wrong-attempt-{i}")))
            .expect("wrong password returns Ok(false)");
        assert!(!unlocked);
        assert_eq!(ctrl.state(), LockState::Locked);
        assert!(ctrl.vt_guard().is_vt_locked());
        assert!(!ctrl.backend().unlocked_called);
    }
    assert_eq!(ctrl.failed_attempts(), 257);
    assert!(!trace.snapshot().iter().any(|e| e == "VT_UNLOCKSWITCH"));

    // 3. Unexpected compositor `Finished` mid-lock transitions strictly to FailedClosed
    //    and rejects all subsequent submit attempts!
    let err = ctrl
        .handle_event(LockEvent::Finished)
        .expect_err("Finished before unlock must fail closed");
    assert!(matches!(err, LockError::FailClosed(_)));
    assert_eq!(ctrl.state(), LockState::FailedClosed);
    assert!(ctrl.vt_guard().is_vt_locked());
    assert!(ctrl
        .submit_password(SecretString::from("correct-horse-battery"))
        .is_err());

    // 4. Exhaustive OOMScoreAdjust boundary sweep (-1000..=1000 + out-of-range).
    for score in [-1000, -950, -900] {
        assert!(check_oom_score_adj(score).is_ok());
    }
    for weak in [-899, -500, 0, 100, 1000] {
        assert!(check_oom_score_adj(weak).is_err());
    }
    for bad_raw in ["", "-1001", "1001", "abc", "-900x"] {
        assert!(parse_oom_score_adj(bad_raw).is_err());
    }
}

// ============================================================================
// 6. Step 4.6 Live-Hardware Regression Tests (UID 1000 VT fallback, CapsLock,
//    SHM wl_buffer lifecycle, and OLED Neon ARGB8888 lock frame renderer)
// ============================================================================

#[test]
fn best_effort_vt_guard_falls_back_unprivileged_and_enforces_when_privileged() {
    // Case A: unprivileged UID 1000 (`ioctl(VT_LOCKSWITCH)` returns EPERM) falls
    // back cleanly while preserving full `ext_session_lock_v1` fail-closed state machine.
    let trace = TraceLog::default();
    let vt_unpriv = BestEffortVtGuard::with_guard(MockVtGuard {
        trace: trace.clone(),
        locked: false,
        fail_lock: true,
    });
    let backend = MockLockBackend {
        trace: trace.clone(),
        outputs: vec![1],
        events: VecDeque::from(vec![
            LockEvent::Locked,
            LockEvent::InputChar('o'),
            LockEvent::InputChar('k'),
            LockEvent::InputSubmit,
        ]),
        fail_start: false,
        fail_attach: false,
        unlocked_called: false,
        statuses: Vec::new(),
    };
    let auth = MockAuth {
        trace: trace.clone(),
        expected_user: "mischa".to_owned(),
        expected_password: "ok".to_owned(),
        force_error: false,
    };

    let mut ctrl = LockController::new("mischa".to_owned(), backend, vt_unpriv, auth);
    ctrl.run_until_unlocked()
        .expect("UID 1000 lock must succeed via ext_session_lock_v1 fallback");
    assert_eq!(ctrl.state(), LockState::Unlocked);
    assert!(!ctrl.vt_guard().is_native_vt_locked());
    assert_eq!(ctrl.vt_guard().fallback_reason(), Some("EPERM"));
    assert!(ctrl.backend().unlocked_called);

    // Case B: privileged caller (`CAP_SYS_TTY_CONFIG`) enforces real VT_LOCKSWITCH
    // and NEVER releases it on unexpected compositor `Finished`!
    let trace_priv = TraceLog::default();
    let vt_priv = BestEffortVtGuard::with_guard(MockVtGuard {
        trace: trace_priv.clone(),
        locked: false,
        fail_lock: false,
    });
    let backend_priv = MockLockBackend {
        trace: trace_priv.clone(),
        outputs: vec![1],
        events: VecDeque::from(vec![LockEvent::Locked, LockEvent::Finished]),
        fail_start: false,
        fail_attach: false,
        unlocked_called: false,
        statuses: Vec::new(),
    };
    let auth_priv = MockAuth {
        trace: trace_priv.clone(),
        expected_user: "mischa".to_owned(),
        expected_password: "ok".to_owned(),
        force_error: false,
    };

    let mut ctrl_priv = LockController::new("mischa".to_owned(), backend_priv, vt_priv, auth_priv);
    let err = ctrl_priv
        .run_until_unlocked()
        .expect_err("Finished before auth must fail closed");
    assert!(matches!(err, LockError::FailClosed(_)));
    assert!(ctrl_priv.vt_guard().is_native_vt_locked());
    assert!(ctrl_priv.vt_guard().is_vt_locked());
    assert!(!trace_priv.snapshot().iter().any(|s| s == "VT_UNLOCKSWITCH"));
}

#[test]
fn wayland_wire_destroy_requests_and_caps_ctrl_modifiers() {
    // Buffer/surface/lock-surface destroy wire frames are exact 8-byte headers.
    let buf_del = wayland_wire::req_buffer_destroy(42);
    let (m, n) = decode_next_message(&buf_del).unwrap().unwrap();
    assert_eq!(n, 8);
    assert_eq!(m.object_id, 42);
    assert_eq!(m.opcode, opcodes::BUFFER_DESTROY);

    let surf_del = wayland_wire::req_surface_destroy(17);
    let (m, n) = decode_next_message(&surf_del).unwrap().unwrap();
    assert_eq!(n, 8);
    assert_eq!(m.object_id, 17);
    assert_eq!(m.opcode, opcodes::SURFACE_DESTROY);

    let ls_del = wayland_wire::req_lock_surface_destroy(18);
    let (m, n) = decode_next_message(&ls_del).unwrap().unwrap();
    assert_eq!(n, 8);
    assert_eq!(m.object_id, 18);
    assert_eq!(m.opcode, opcodes::LOCK_SURFACE_DESTROY);

    // CapsLock affects letters via XOR with Shift, NOT digits/symbols.
    assert_eq!(
        map_evdev_key_with_mods(30, true, false, true, false),
        EvdevKeyAction::Char('A')
    );
    assert_eq!(
        map_evdev_key_with_mods(30, true, true, true, false),
        EvdevKeyAction::Char('a')
    );
    assert_eq!(
        map_evdev_key_with_mods(2, true, false, true, false),
        EvdevKeyAction::Char('1')
    );
    assert_eq!(
        map_evdev_key_with_mods(2, true, true, true, false),
        EvdevKeyAction::Char('!')
    );
    // Ctrl+U and Ctrl+Backspace clear buffered password cleanly.
    assert_eq!(
        map_evdev_key_with_mods(22, true, false, false, true),
        EvdevKeyAction::Clear
    );
    assert_eq!(
        map_evdev_key_with_mods(14, true, false, false, true),
        EvdevKeyAction::Clear
    );
    assert_eq!(
        map_evdev_key_with_mods(30, true, false, false, true),
        EvdevKeyAction::Ignore
    );
}

#[test]
fn oled_lock_frame_renderer_dimensions_and_non_echo_dot_states() {
    let mut idle = Vec::new();
    write_lock_frame(&mut idle, 480, 240, LockVisualStatus::Locked { input_len: 0 })
        .expect("render idle");
    assert_eq!(idle.len(), 480 * 240 * 4);

    let mut typed = Vec::new();
    write_lock_frame(&mut typed, 480, 240, LockVisualStatus::Locked { input_len: 5 })
        .expect("render typed");
    assert_eq!(typed.len(), 480 * 240 * 4);
    assert_ne!(idle, typed, "typing must update non-echo bullet indicators");

    let mut denied = Vec::new();
    write_lock_frame(
        &mut denied,
        480,
        240,
        LockVisualStatus::AuthDenied { failed_attempts: 1 },
    )
    .expect("render denied");
    assert_eq!(denied.len(), 480 * 240 * 4);
    let corner_denied = u32::from_ne_bytes([denied[0], denied[1], denied[2], denied[3]]);
    assert_eq!(
        corner_denied,
        palette_for_status(LockVisualStatus::AuthDenied { failed_attempts: 1 }).background
    );

    // Tiny degenerate surface never panics and writes exact byte length.
    let mut tiny = Vec::new();
    write_lock_frame(&mut tiny, 8, 8, LockVisualStatus::FailedClosed).expect("render tiny");
    assert_eq!(tiny.len(), 8 * 8 * 4);
}

#[test]
fn discover_single_human_user_handles_single_zero_and_multi_user_passwd() {
    use nullg_login::greetd::discover_single_human_user;

    let single = "\
root:x:0:0:root:/root:/usr/bin/bash
greeter:x:966:966:greetd:/var/lib/greetd:/usr/bin/nologin
_opbroker:x:965:965:opbroker:/nonexistent:/usr/bin/nologin
nobody:x:65534:65534:Nobody:/:/usr/bin/nologin
svc1001:x:1001:1001:Service:/var/empty:/usr/bin/false
alice:x:1000:1000:Alice:/home/alice:/usr/bin/fish
";
    assert_eq!(discover_single_human_user(single), Some("alice".to_owned()));

    let multi = format!("{single}bob:x:1002:1002:Bob:/home/bob:/usr/bin/bash\n");
    assert_eq!(
        discover_single_human_user(&multi),
        None,
        "multi-user hosts must prompt interactively"
    );

    let none = "\
root:x:0:0:root:/root:/usr/bin/bash
nobody:x:65534:65534:Nobody:/:/usr/bin/nologin
";
    assert_eq!(discover_single_human_user(none), None);
}

#[test]
fn greeter_zero_prompt_luks_sso_starts_session_immediately() {
    let mut transport = MockGreetdTransport::new(vec![Response::Success, Response::Success]);
    let mut client = GreetdClient::new(&mut transport);
    let mut prompt = MockPrompt::new(vec![], vec![]);
    let cfg = GreeterConfig {
        default_username: Some("alice".to_owned()),
        ..GreeterConfig::default()
    };

    run_greeter_once(&mut client, &mut prompt, &cfg)
        .expect("immediate PAM success from pam_systemd_loadkey must start session with zero prompts");

    assert_eq!(transport.sent_requests.len(), 2);
    assert!(matches!(
        &transport.sent_requests[0],
        Request::CreateSession { username } if username == "alice"
    ));
    assert!(matches!(
        &transport.sent_requests[1],
        Request::StartSession { cmd, .. } if *cmd == vec!["niri-session".to_owned()]
    ));
}

// ============================================================================
// 6. Zero-shell PAM cryptkey revocation & pure-Rust initrd unlock tests
// ============================================================================

struct MockKeyring {
    serial: Option<i32>,
    revoked: Mutex<Vec<i32>>,
    fail_revoke: bool,
}

impl nullg_login::cryptkey::KeyringBackend for MockKeyring {
    fn find_user_key(&self, key_type: &str, desc: &str) -> Option<i32> {
        assert_eq!(key_type, "user");
        assert_eq!(desc, "cryptsetup");
        self.serial
    }

    fn revoke_key(&self, serial: i32) -> Result<(), String> {
        if self.fail_revoke {
            return Err("EPERM".to_owned());
        }
        self.revoked.lock().unwrap().push(serial);
        Ok(())
    }
}

#[test]
fn clear_cryptkey_protects_greeter_and_root_and_revokes_human_open_session() {
    use auth_policy_core::CryptkeyAction;
    use nullg_login::cryptkey::run_clear_cryptkey;

    let passwd = "\
root:x:0:0:root:/root:/usr/bin/bash
greeter:x:960:960:greetd:/var/lib/greetd:/usr/bin/nologin
alice:x:1000:1000:Alice:/home/alice:/usr/bin/fish
nobody:x:65534:65534:Nobody:/:/usr/bin/nologin
";

    let kr = MockKeyring {
        serial: Some(4242),
        revoked: Mutex::new(Vec::new()),
        fail_revoke: false,
    };

    // Greeter session open MUST NOT revoke cryptsetup (eliminates premature wipe race).
    assert_eq!(
        run_clear_cryptkey(Some("open_session"), Some("greeter"), passwd, &kr).unwrap(),
        CryptkeyAction::Keep
    );
    // Root and nobody MUST NOT revoke.
    assert_eq!(
        run_clear_cryptkey(Some("open_session"), Some("root"), passwd, &kr).unwrap(),
        CryptkeyAction::Keep
    );
    assert_eq!(
        run_clear_cryptkey(Some("open_session"), Some("nobody"), passwd, &kr).unwrap(),
        CryptkeyAction::Keep
    );
    // Non-open_session hooks for human user MUST NOT revoke.
    assert_eq!(
        run_clear_cryptkey(Some("close_session"), Some("alice"), passwd, &kr).unwrap(),
        CryptkeyAction::Keep
    );
    assert_eq!(
        run_clear_cryptkey(Some("auth"), Some("alice"), passwd, &kr).unwrap(),
        CryptkeyAction::Keep
    );
    assert!(kr.revoked.lock().unwrap().is_empty());

    // Authentic human open_session MUST revoke immediately.
    assert_eq!(
        run_clear_cryptkey(Some("open_session"), Some("alice"), passwd, &kr).unwrap(),
        CryptkeyAction::Revoke
    );
    assert_eq!(*kr.revoked.lock().unwrap(), vec![4242]);

    // Missing key returns Keep cleanly with zero errors.
    let empty_kr = MockKeyring {
        serial: None,
        revoked: Mutex::new(Vec::new()),
        fail_revoke: false,
    };
    assert_eq!(
        run_clear_cryptkey(Some("open_session"), Some("alice"), passwd, &empty_kr).unwrap(),
        CryptkeyAction::Keep
    );
    assert!(empty_kr.revoked.lock().unwrap().is_empty());
}

#[test]
fn initrd_unlock_cli_allowlist_ini_parser_and_datagram_zeroize() {
    use auth_policy_core::InitrdAction;
    use nullg_login::initrd_unlock::{
        build_ask_password_datagram, classify_initrd_invocation, parse_ask_socket_from_ini,
        scrub_datagram,
    };

    assert_eq!(
        classify_initrd_invocation(&["-c".to_owned(), "status".to_owned()], false),
        InitrdAction::RunStatus
    );
    assert_eq!(
        classify_initrd_invocation(&["-c".to_owned(), "unlock".to_owned()], false),
        InitrdAction::RunUnlockPipe
    );
    assert_eq!(
        classify_initrd_invocation(&[], true),
        InitrdAction::RunUnlockTty
    );
    // Arbitrary shell commands MUST fail closed to Reject.
    for bad in [
        vec!["-c".to_owned(), "/bin/sh".to_owned()],
        vec!["-c".to_owned(), "cat /etc/shadow".to_owned()],
        vec!["-c".to_owned(), "unlock; id".to_owned()],
        vec!["status".to_owned(), "extra".to_owned()],
    ] {
        assert_eq!(
            classify_initrd_invocation(&bad, false),
            InitrdAction::Reject,
            "must reject {bad:?}"
        );
    }

    let ask_ini = "\
[Ask]
PID=215
Socket=/run/systemd/ask-password/sck.1234567890abcdef
Message=Please enter passphrase for disk aurora-root:
";
    assert_eq!(
        parse_ask_socket_from_ini(ask_ini).as_deref(),
        Some("/run/systemd/ask-password/sck.1234567890abcdef")
    );
    assert_eq!(parse_ask_socket_from_ini("Socket=relative/path\n"), None);

    let mut dgram = build_ask_password_datagram("my-luks-pass\r\n").expect("valid datagram");
    assert_eq!(dgram, b"+my-luks-pass");
    scrub_datagram(&mut dgram);
    assert!(dgram.is_empty());
    assert!(build_ask_password_datagram("\r\n").is_none());
}

// ============================================================================
// 7. Pure-Rust D-Bus 1.0 Wire Codec & Lean-4-Governed Sleep Guard Tests
// ============================================================================

#[test]
fn dbus_wire_encode_decode_roundtrip_and_fuzzing() {
    use nullg_login::dbus_wire::{
        decode_next_message as decode_dbus, encode_add_match, encode_hello, encode_inhibit_sleep,
        encode_sasl_external, encode_signal_for_test, DbusWireError, MATCH_PREPARE_FOR_SLEEP,
        MAX_DBUS_MSG_BYTES, MSG_METHOD_CALL, MSG_SIGNAL,
    };

    // 1. SASL EXTERNAL line for UID 1000 ("1000" -> hex "31303030").
    assert_eq!(encode_sasl_external(1000), b"\0AUTH EXTERNAL 31303030\r\n");

    // 2. Method calls encode cleanly and decode back with matching metadata.
    let hello = encode_hello(1);
    assert_eq!(decode_dbus(&hello[..15]).unwrap(), None);
    let (hmsg, hlen) = decode_dbus(&hello).unwrap().expect("complete hello");
    assert_eq!(hlen, hello.len());
    assert_eq!(hmsg.msg_type, MSG_METHOD_CALL);
    assert_eq!(hmsg.serial, 1);
    assert_eq!(hmsg.interface.as_deref(), Some("org.freedesktop.DBus"));
    assert_eq!(hmsg.member.as_deref(), Some("Hello"));
    assert!(hmsg.body.is_empty());

    let add_match = encode_add_match(2, MATCH_PREPARE_FOR_SLEEP);
    let (mmsg, mlen) = decode_dbus(&add_match).unwrap().expect("complete add_match");
    assert_eq!(mlen, add_match.len());
    assert_eq!(mmsg.member.as_deref(), Some("AddMatch"));
    assert_eq!(mmsg.signature.as_deref(), Some("s"));
    assert_eq!(mmsg.body_string().unwrap(), MATCH_PREPARE_FOR_SLEEP);

    let inhibit = encode_inhibit_sleep(3, "NullG Sleep Guard", "Lock before sleep");
    let (imsg, ilen) = decode_dbus(&inhibit).unwrap().expect("complete inhibit");
    assert_eq!(ilen, inhibit.len());
    assert_eq!(imsg.member.as_deref(), Some("Inhibit"));
    assert_eq!(imsg.signature.as_deref(), Some("ssss"));
    assert_eq!(imsg.body_string().unwrap(), "sleep");

    // 3. PrepareForSleep(true/false) & Session::Lock signal roundtrips.
    let sig_true = encode_signal_for_test(
        10,
        "/org/freedesktop/login1",
        "org.freedesktop.login1.Manager",
        "PrepareForSleep",
        Some(true),
    );
    let (s1, l1) = decode_dbus(&sig_true).unwrap().expect("signal true");
    assert_eq!(l1, sig_true.len());
    assert_eq!(s1.msg_type, MSG_SIGNAL);
    assert_eq!(s1.member.as_deref(), Some("PrepareForSleep"));
    assert!(s1.body_bool().unwrap());

    let sig_false = encode_signal_for_test(
        11,
        "/org/freedesktop/login1",
        "org.freedesktop.login1.Manager",
        "PrepareForSleep",
        Some(false),
    );
    let (s2, _) = decode_dbus(&sig_false).unwrap().expect("signal false");
    assert!(!s2.body_bool().unwrap());

    let sig_lock = encode_signal_for_test(
        12,
        "/org/freedesktop/login1/session/c1",
        "org.freedesktop.login1.Session",
        "Lock",
        None,
    );
    let (s3, _) = decode_dbus(&sig_lock).unwrap().expect("session lock");
    assert_eq!(s3.interface.as_deref(), Some("org.freedesktop.login1.Session"));
    assert_eq!(s3.member.as_deref(), Some("Lock"));
    assert!(s3.body.is_empty());

    // 4. Reject invalid endianness, unsupported protocol version, and oversized frames.
    let mut bad_end = hello.clone();
    bad_end[0] = b'X';
    assert_eq!(
        decode_dbus(&bad_end).unwrap_err(),
        DbusWireError::InvalidEndianness(b'X')
    );

    let mut bad_ver = hello.clone();
    bad_ver[3] = 2;
    assert_eq!(
        decode_dbus(&bad_ver).unwrap_err(),
        DbusWireError::UnsupportedVersion(2)
    );

    let mut oversized = [0u8; 16];
    oversized[0] = b'l';
    oversized[1] = MSG_SIGNAL;
    oversized[3] = 1;
    let huge_body = (MAX_DBUS_MSG_BYTES as u32) + 64;
    oversized[4..8].copy_from_slice(&huge_body.to_le_bytes());
    assert!(matches!(
        decode_dbus(&oversized).unwrap_err(),
        DbusWireError::OversizedFrame(_)
    ));

    // 5. Deterministic 256-iteration wire fuzzer: zero panics on arbitrary bytes.
    let mut seed: u64 = 0x517C_C1B7_2722_0A95;
    let mut next_u64 = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for _ in 0..256 {
        let len = (next_u64() % 256) as usize;
        let mut buf = vec![0u8; len];
        for b in &mut buf {
            *b = (next_u64() & 0xFF) as u8;
        }
        if let Ok(Some((msg, consumed))) = decode_dbus(&buf) {
            assert!(consumed >= 16 && consumed <= buf.len());
            let _ = msg.body_bool();
            let _ = msg.body_u32();
            let _ = msg.body_string();
        }
    }
}

struct MockSleepBackend {
    trace: TraceLog,
    next_fd_id: u32,
    lock_active: bool,
    start_lock_result: Result<bool, String>,
    fail_acquire: bool,
    ready_notified: bool,
}

impl nullg_login::sleep_guard::SleepGuardBackend for MockSleepBackend {
    type Inhibitor = u32;

    fn acquire_sleep_inhibitor(&mut self) -> Result<Self::Inhibitor, String> {
        if self.fail_acquire {
            self.trace.push("ACQUIRE_FAIL");
            return Err("logind unavailable".to_owned());
        }
        self.next_fd_id += 1;
        let id = self.next_fd_id;
        self.trace.push(format!("ACQUIRE:{id}"));
        Ok(id)
    }

    fn release_sleep_inhibitor(&mut self, handle: Self::Inhibitor) {
        self.trace.push(format!("RELEASE:{handle}"));
    }

    fn is_lock_active(&self) -> bool {
        self.lock_active
    }

    fn start_lock_and_wait_ready(&mut self, timeout_secs: u32) -> Result<bool, String> {
        self.trace.push(format!("START_LOCK:{timeout_secs}"));
        match &self.start_lock_result {
            Ok(true) => {
                self.lock_active = true;
                Ok(true)
            }
            Ok(false) => Ok(false),
            Err(e) => Err(e.clone()),
        }
    }

    fn next_signal(&mut self) -> Result<nullg_login::sleep_guard::LogindSignal, String> {
        Err("eof".to_owned())
    }

    fn on_ready(&mut self) {
        self.ready_notified = true;
        self.trace.push("SD_READY");
    }
}

#[test]
fn sleep_guard_locks_before_releasing_inhibitor_rearms_and_fails_closed() {
    use auth_policy_core::SleepGuardPhase;
    use nullg_login::sleep_guard::{
        LogindSignal, SleepGuardController, SleepGuardError, DEFAULT_SLEEP_LOCK_TIMEOUT_SECS,
    };

    // 1. Timeout validation mirrors Lean-4-verified `is_sleep_lock_timeout_valid` (1..=15).
    let make_backend = |trace: TraceLog, lock_active: bool, start_ok: Result<bool, String>| {
        MockSleepBackend {
            trace,
            next_fd_id: 0,
            lock_active,
            start_lock_result: start_ok,
            fail_acquire: false,
            ready_notified: false,
        }
    };
    assert!(matches!(
        SleepGuardController::new(make_backend(TraceLog::default(), false, Ok(true)), 0),
        Err(SleepGuardError::InvalidTimeout(0))
    ));
    assert!(matches!(
        SleepGuardController::new(make_backend(TraceLog::default(), false, Ok(true)), 16),
        Err(SleepGuardError::InvalidTimeout(16))
    ));

    // 2. Full suspend -> lock -> release -> resume -> re-arm lifecycle (unlocked start).
    let trace = TraceLog::default();
    let mut ctrl = SleepGuardController::new(
        make_backend(trace.clone(), false, Ok(true)),
        DEFAULT_SLEEP_LOCK_TIMEOUT_SECS,
    )
    .expect("valid controller");
    ctrl.arm_initial().expect("arm initial inhibitor");
    assert_eq!(ctrl.phase(), SleepGuardPhase::Armed);
    assert!(ctrl.holds_inhibitor());
    assert!(ctrl.backend().ready_notified);

    // PrepareForSleep(true) MUST start lock FIRST, and ONLY release inhibitor AFTER confirmed active!
    ctrl.handle_signal(LogindSignal::PrepareForSleep(true))
        .expect("handle suspend");
    assert_eq!(ctrl.phase(), SleepGuardPhase::Sleeping);
    assert!(!ctrl.holds_inhibitor());

    // PrepareForSleep(false) MUST immediately re-acquire a fresh delay inhibitor FD!
    ctrl.handle_signal(LogindSignal::PrepareForSleep(false))
        .expect("handle resume");
    assert_eq!(ctrl.phase(), SleepGuardPhase::Armed);
    assert!(ctrl.holds_inhibitor());

    // Second sleep while ALREADY locked skips redundant start_lock and releases immediately!
    ctrl.handle_signal(LogindSignal::PrepareForSleep(true))
        .expect("second suspend while locked");
    assert_eq!(ctrl.phase(), SleepGuardPhase::Sleeping);
    assert!(!ctrl.holds_inhibitor());

    assert_eq!(
        trace.snapshot(),
        vec![
            "ACQUIRE:1",
            "SD_READY",
            "START_LOCK:10",
            "RELEASE:1",
            "ACQUIRE:2",
            "RELEASE:2",
        ]
    );

    // 3. Fail-closed test: if nullg-lock.service fails/times out, inhibitor MUST remain held!
    let fc_trace = TraceLog::default();
    let mut fc = SleepGuardController::new(make_backend(fc_trace.clone(), false, Ok(false)), 5)
        .expect("valid controller");
    fc.arm_initial().expect("arm");
    fc.handle_signal(LogindSignal::PrepareForSleep(true))
        .expect("fail-closed hold returns Ok while keeping FD");
    assert_eq!(fc.phase(), SleepGuardPhase::FailClosedHold);
    assert!(
        fc.holds_inhibitor(),
        "CRITICAL: sleep inhibitor FD MUST NEVER be released when lock failed/timed out!"
    );
    assert!(!fc_trace.snapshot().iter().any(|s| s.starts_with("RELEASE:")));

    // Resume from FailClosedHold cleanly releases stale FD and re-arms a fresh inhibitor!
    fc.handle_signal(LogindSignal::PrepareForSleep(false))
        .expect("recover on resume");
    assert_eq!(fc.phase(), SleepGuardPhase::Armed);
    assert!(fc.holds_inhibitor());

    // 4. Session::Lock starts nullg-lock.service WITHOUT dropping the delay sleep inhibitor!
    let lock_trace = TraceLog::default();
    let mut sl = SleepGuardController::new(make_backend(lock_trace.clone(), false, Ok(true)), 10)
        .expect("valid controller");
    sl.arm_initial().expect("arm");
    sl.handle_signal(LogindSignal::SessionLock)
        .expect("session lock");
    assert_eq!(sl.phase(), SleepGuardPhase::Armed);
    assert!(sl.holds_inhibitor());
    assert_eq!(lock_trace.snapshot(), vec!["ACQUIRE:1", "SD_READY", "START_LOCK:10"]);
}
