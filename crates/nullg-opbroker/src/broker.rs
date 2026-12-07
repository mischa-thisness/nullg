//! Core portable broker request pipeline (peer checks -> rate limit -> ref validation ->
//! allowlist match -> headless `op` fetch -> non-secret JSON audit logging).

use std::io::{self, BufRead, Read, Write};
use std::sync::Mutex;

use crate::audit::{AuditDecision, AuditLogger, AuditRecord};
use crate::op_runner::SecretFetcher;
use crate::peer::{evaluate_peer, BrokerNamespaces, DenyReason, PeerInspection};
use crate::policy::{validate_op_ref, AllowlistConfig};
use crate::ratelimit::{Clock, PerUidRateLimiter};
use crate::secret::{SecretBytes, SecretString};

/// Maximum single-line wire request length in bytes (prevents slowloris / memory exhaustion).
pub const MAX_REQUEST_BYTES: usize = 512;

/// Outcome of handling a single secret-broker request.
#[derive(Debug)]
pub enum BrokerResponse {
    Allow(SecretBytes),
    Deny(DenyReason),
}

impl BrokerResponse {
    /// Writes the wire-protocol response (`OK <len>\n<bytes>` or `ERR <code> <msg>\n`).
    pub fn write_wire<W: Write>(&self, writer: &mut W) -> io::Result<()> {
        match self {
            Self::Allow(secret) => {
                let header = format!("OK {}\n", secret.len());
                writer.write_all(header.as_bytes())?;
                writer.write_all(secret.as_bytes())?;
                writer.flush()
            }
            Self::Deny(reason) => {
                let line = format!("ERR {} {}\n", reason.code(), reason.safe_message());
                writer.write_all(line.as_bytes())?;
                writer.flush()
            }
        }
    }
}

/// Reads a single bounded newline-terminated wire request line from `reader`.
pub fn read_bounded_request_line<R: Read>(reader: R) -> Result<Vec<u8>, DenyReason> {
    let mut limited = io::BufReader::new(reader.take((MAX_REQUEST_BYTES as u64) + 1));
    let mut buf = Vec::with_capacity(128);
    let n = limited
        .read_until(b'\n', &mut buf)
        .map_err(|_| DenyReason::RequestMalformed)?;
    if n == 0 || buf.len() > MAX_REQUEST_BYTES {
        return Err(DenyReason::RequestMalformed);
    }
    Ok(buf)
}

/// Extracts the candidate reference string from a raw single-line wire request.
pub fn parse_wire_request(raw_line: &[u8]) -> Result<&str, DenyReason> {
    if raw_line.is_empty() || raw_line.len() > MAX_REQUEST_BYTES {
        return Err(DenyReason::RequestMalformed);
    }
    let text = std::str::from_utf8(raw_line).map_err(|_| DenyReason::RequestMalformed)?;
    let trimmed = text
        .strip_suffix('\n')
        .unwrap_or(text)
        .strip_suffix('\r')
        .unwrap_or_else(|| text.strip_suffix('\n').unwrap_or(text));

    if trimmed.is_empty() || trimmed.contains('\n') || trimmed.contains('\r') || trimmed.contains('\0')
    {
        return Err(DenyReason::RequestMalformed);
    }

    if let Some(rest) = trimmed.strip_prefix("READ ") {
        Ok(rest)
    } else {
        Ok(trimmed)
    }
}

/// Thread-safe core broker engine executing all policy, rate-limiting, fetching, and auditing.
pub struct BrokerService<F: SecretFetcher, C: Clock, W: Write + Send> {
    config: AllowlistConfig,
    token: SecretString,
    broker_ns: BrokerNamespaces,
    fetcher: F,
    rate_limiter: Mutex<PerUidRateLimiter<C>>,
    audit: Mutex<AuditLogger<W>>,
}

impl<F: SecretFetcher, C: Clock, W: Write + Send> BrokerService<F, C, W> {
    /// Constructs a new `BrokerService`.
    pub fn new(
        config: AllowlistConfig,
        token: SecretString,
        broker_ns: BrokerNamespaces,
        fetcher: F,
        clock: C,
        audit_writer: W,
    ) -> Result<Self, &'static str> {
        let limiter = PerUidRateLimiter::new(config.rate_limit, clock)?;
        Ok(Self {
            config,
            token,
            broker_ns,
            fetcher,
            rate_limiter: Mutex::new(limiter),
            audit: Mutex::new(AuditLogger::new(audit_writer)),
        })
    }

    /// Returns a reference to the loaded allowlist policy.
    pub fn config(&self) -> &AllowlistConfig {
        &self.config
    }

    /// Handles a single broker request end-to-end and emits exactly one JSON audit record.
    pub fn handle_request(
        &self,
        peer: Option<&PeerInspection>,
        raw_request: &[u8],
    ) -> BrokerResponse {
        let display_ref = parse_wire_request(raw_request).unwrap_or("<malformed>");

        let result = self.authorize_and_fetch(peer, raw_request);

        let (decision, reason_code) = match &result {
            BrokerResponse::Allow(_) => (AuditDecision::Allow, "ok"),
            BrokerResponse::Deny(reason) => (AuditDecision::Deny, reason.code()),
        };

        let record = AuditRecord::from_peer(
            peer,
            display_ref,
            Some(self.token.expose_secret()),
            decision,
            reason_code,
        );
        if let Ok(mut guard) = self.audit.lock() {
            let _ = guard.log(&record);
        }

        result
    }

    fn authorize_and_fetch(
        &self,
        peer: Option<&PeerInspection>,
        raw_request: &[u8],
    ) -> BrokerResponse {
        // 1. Peer credentials MUST be present.
        let Some(peer) = peer else {
            return BrokerResponse::Deny(DenyReason::PeerCredUnavailable);
        };

        // 2. Multi-layer peer identity & confinement checks.
        if let Err(reason) = evaluate_peer(peer, &self.broker_ns, &self.config.policy) {
            return BrokerResponse::Deny(reason);
        }

        // 3. Per-UID token-bucket rate limiting (blocks both scraping and allowlist probing).
        let rate_ok = match self.rate_limiter.lock() {
            Ok(mut limiter) => limiter.check_and_consume(peer.creds.uid),
            Err(_) => false,
        };
        if !rate_ok {
            return BrokerResponse::Deny(DenyReason::RateLimited);
        }

        // 4. Parse & strictly validate requested `op://` reference.
        let candidate = match parse_wire_request(raw_request) {
            Ok(s) => s,
            Err(reason) => return BrokerResponse::Deny(reason),
        };
        let secret_ref = match validate_op_ref(candidate) {
            Ok(r) => r,
            Err(reason) => return BrokerResponse::Deny(reason),
        };

        // 5. Enforce explicit allowlist.toml rule match.
        if !self.config.is_allowed(peer, &secret_ref) {
            return BrokerResponse::Deny(DenyReason::NotAllowlisted);
        }

        // 6. Execute headless `op read --no-newline <ref>` with scrubbed child env.
        match self.fetcher.fetch_secret(&secret_ref, &self.token) {
            Ok(secret) => BrokerResponse::Allow(secret),
            Err(reason) => BrokerResponse::Deny(reason),
        }
    }

    /// Consumes the service and returns the underlying audit writer (for deterministic tests).
    pub fn into_audit_writer(self) -> Option<W> {
        self.audit.into_inner().ok().map(AuditLogger::into_inner)
    }
}
