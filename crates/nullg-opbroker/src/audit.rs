//! Non-secret structured single-line JSON audit logger (`stderr` / `journald`).
//!
//! HARD INVARIANT: Neither 1Password secret payloads nor the service-account token
//! may EVER appear in serialized audit records.

use std::fmt::Write as _;
use std::io::{self, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::peer::PeerInspection;

/// Maximum length of `requested_ref` echoed into audit logs.
const MAX_AUDIT_REF_LEN: usize = 128;

/// Broker authorization decision recorded in every audit entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditDecision {
    Allow,
    Deny,
}

impl AuditDecision {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        }
    }
}

/// Structured non-secret audit record emitted as a single JSON line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    pub timestamp_utc: String,
    pub peer_uid: Option<u32>,
    pub peer_gid: Option<u32>,
    pub peer_pid: Option<u32>,
    pub peer_exe: Option<String>,
    pub peer_cgroup: Option<String>,
    pub requested_ref: String,
    pub decision: AuditDecision,
    pub reason: &'static str,
}

impl AuditRecord {
    /// Builds an `AuditRecord` from an optional `PeerInspection` and sanitized request ref.
    pub fn from_peer(
        peer: Option<&PeerInspection>,
        requested_ref: &str,
        service_token_for_redaction: Option<&str>,
        decision: AuditDecision,
        reason: &'static str,
    ) -> Self {
        Self {
            timestamp_utc: current_utc_rfc3339(),
            peer_uid: peer.map(|p| p.creds.uid),
            peer_gid: peer.map(|p| p.creds.gid),
            peer_pid: peer.map(|p| p.creds.pid),
            peer_exe: peer.and_then(|p| p.exe_path.clone()),
            peer_cgroup: peer.and_then(|p| p.cgroup.clone()),
            requested_ref: sanitize_ref_for_audit(requested_ref, service_token_for_redaction),
            decision,
            reason,
        }
    }

    /// Serializes the audit record as a deterministic single-line JSON object (no trailing newline).
    pub fn to_json_line(&self) -> String {
        let mut out = String::with_capacity(256);
        out.push('{');
        push_str_field(&mut out, "timestamp_utc", &self.timestamp_utc, false);
        push_opt_u32_field(&mut out, "peer_uid", self.peer_uid);
        push_opt_u32_field(&mut out, "peer_gid", self.peer_gid);
        push_opt_u32_field(&mut out, "peer_pid", self.peer_pid);
        push_opt_str_field(&mut out, "peer_exe", self.peer_exe.as_deref());
        push_opt_str_field(&mut out, "peer_cgroup", self.peer_cgroup.as_deref());
        push_str_field(&mut out, "requested_ref", &self.requested_ref, true);
        push_str_field(&mut out, "decision", self.decision.as_str(), true);
        push_str_field(&mut out, "reason", self.reason, true);
        out.push('}');
        out
    }
}

/// Sanitizes an untrusted requested reference before writing to logs so a malicious peer
/// cannot inject newlines, control bytes, or trick the broker into logging token material.
pub fn sanitize_ref_for_audit(raw: &str, service_token: Option<&str>) -> String {
    if let Some(tok) = service_token {
        if !tok.is_empty() && raw.contains(tok) {
            return "[REDACTED_SECRET]".to_owned();
        }
    }
    let lower = raw.to_ascii_lowercase();
    if lower.contains("ops_") || lower.contains("op_service_account_token") {
        return "[REDACTED_TOKEN_ATTEMPT]".to_owned();
    }

    let mut clean = String::with_capacity(raw.len().min(MAX_AUDIT_REF_LEN));
    for ch in raw.chars() {
        if clean.len() >= MAX_AUDIT_REF_LEN {
            break;
        }
        if ch.is_ascii_graphic() || ch == ' ' {
            clean.push(ch);
        } else {
            clean.push('?');
        }
    }
    clean
}

/// Sink writing one JSON audit line per broker decision.
pub struct AuditLogger<W: Write> {
    writer: W,
}

impl<W: Write> AuditLogger<W> {
    /// Creates an audit logger backed by `writer`.
    pub fn new(writer: W) -> Self {
        Self { writer }
    }

    /// Emits a single-line JSON audit record followed by `\n`.
    pub fn log(&mut self, record: &AuditRecord) -> io::Result<()> {
        let line = record.to_json_line();
        self.writer.write_all(line.as_bytes())?;
        self.writer.write_all(b"\n")?;
        self.writer.flush()
    }

    /// Consumes the logger and returns the inner writer (useful for tests).
    pub fn into_inner(self) -> W {
        self.writer
    }

    /// Returns a shared reference to the inner writer.
    pub fn inner(&self) -> &W {
        &self.writer
    }
}

/// Formats the current UTC wall-clock time as RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn current_utc_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_unix_secs_utc(secs)
}

/// Converts Unix epoch seconds into an RFC 3339 UTC timestamp using Hinnant's civil algorithm.
pub fn format_unix_secs_utc(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Escapes an arbitrary string as a valid RFC 8259 JSON string body (without surrounding quotes).
pub fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn push_str_field(out: &mut String, key: &str, val: &str, leading_comma: bool) {
    if leading_comma {
        out.push(',');
    }
    out.push('"');
    out.push_str(key);
    out.push_str("\":\"");
    out.push_str(&json_escape(val));
    out.push('"');
}

fn push_opt_str_field(out: &mut String, key: &str, val: Option<&str>) {
    out.push(',');
    out.push('"');
    out.push_str(key);
    out.push_str("\":");
    match val {
        Some(s) => {
            out.push('"');
            out.push_str(&json_escape(s));
            out.push('"');
        }
        None => out.push_str("null"),
    }
}

fn push_opt_u32_field(out: &mut String, key: &str, val: Option<u32>) {
    out.push(',');
    out.push('"');
    out.push_str(key);
    out.push_str("\":");
    match val {
        Some(n) => {
            let _ = write!(out, "{n}");
        }
        None => out.push_str("null"),
    }
}
