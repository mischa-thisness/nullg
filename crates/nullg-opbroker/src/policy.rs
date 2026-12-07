//! Strict `allowlist.toml` policy engine and `op://` reference validator.

use std::fmt;
use std::fs;
use std::path::Path;

use crate::peer::{is_hard_blocked_exe, DenyReason, PeerInspection, PeerPolicySettings};
use crate::ratelimit::RateLimitConfig;
use crate::toml_parser::{parse_toml, TomlTable, TomlValue};

/// Maximum length of an `op://` secret reference.
pub const MAX_OP_REF_LEN: usize = 256;

/// Validated, canonical `op://<vault>/<item>/<field>` or `op://<vault>/<item>/<section>/<field>`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OpSecretRef {
    raw: String,
}

impl OpSecretRef {
    /// Returns the validated `op://...` string slice.
    #[inline]
    pub fn as_str(&self) -> &str {
        &self.raw
    }
}

impl fmt::Display for OpSecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

/// Validates a candidate 1Password reference strictly.
///
/// Accepts ONLY explicit 3-segment (`op://<vault>/<item>/<field>`) or 4-segment
/// (`op://<vault>/<item>/<section>/<field>`) references whose segments contain strictly
/// `[A-Za-z0-9._-]`, never `.` or `..`, never starting with `-`, and free of wildcards,
/// path traversal, shell metacharacters, or `op` subcommands / token-reflection attempts.
pub fn validate_op_ref(candidate: &str) -> Result<OpSecretRef, DenyReason> {
    if candidate.is_empty() || candidate.len() > MAX_OP_REF_LEN {
        return Err(DenyReason::InvalidSecretRef);
    }

    if candidate.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(DenyReason::InvalidSecretRef);
    }

    let upper = candidate.to_ascii_uppercase();
    if upper.contains("OP_SERVICE_ACCOUNT_TOKEN") || upper.contains("OP_SESSION_") {
        return Err(DenyReason::InvalidSecretRef);
    }

    let Some(rest) = candidate.strip_prefix("op://") else {
        return Err(DenyReason::InvalidSecretRef);
    };

    let segments: Vec<&str> = rest.split('/').collect();
    if segments.len() != 3 && segments.len() != 4 {
        return Err(DenyReason::InvalidSecretRef);
    }

    for seg in segments {
        if !is_valid_op_segment(seg) {
            return Err(DenyReason::InvalidSecretRef);
        }
    }

    Ok(OpSecretRef {
        raw: candidate.to_owned(),
    })
}

fn is_valid_op_segment(seg: &str) -> bool {
    if seg.is_empty() || seg == "." || seg == ".." {
        return false;
    }
    if seg.starts_with('-') || seg.contains("..") {
        return false;
    }
    seg.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

/// Single caller -> secret-reference allowlist rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowRule {
    pub name: String,
    pub allowed_uids: Vec<u32>,
    pub allowed_gids: Vec<u32>,
    pub allowed_exes: Vec<String>,
    pub allowed_refs: Vec<OpSecretRef>,
}

impl AllowRule {
    /// Returns `true` iff `peer` and `secret_ref` satisfy every constraint on this rule.
    pub fn matches(&self, peer: &PeerInspection, secret_ref: &OpSecretRef) -> bool {
        if !self.allowed_uids.is_empty() && !self.allowed_uids.contains(&peer.creds.uid) {
            return false;
        }
        if !self.allowed_gids.is_empty() && !self.allowed_gids.contains(&peer.creds.gid) {
            return false;
        }
        if !self.allowed_exes.is_empty() {
            let Some(exe) = peer.exe_path.as_deref() else {
                return false;
            };
            if !self.allowed_exes.iter().any(|allowed| allowed == exe) {
                return false;
            }
        }
        self.allowed_refs.iter().any(|r| r == secret_ref)
    }
}

/// Complete parsed and validated `allowlist.toml` policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowlistConfig {
    pub policy: PeerPolicySettings,
    pub rate_limit: RateLimitConfig,
    pub rules: Vec<AllowRule>,
}

impl AllowlistConfig {
    /// Evaluates whether `peer` is permitted to read `secret_ref` by at least one rule.
    pub fn is_allowed(&self, peer: &PeerInspection, secret_ref: &OpSecretRef) -> bool {
        self.rules.iter().any(|rule| rule.matches(peer, secret_ref))
    }
}

/// Errors encountered while loading or validating `allowlist.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyLoadError {
    Io(String),
    NotRegularFile,
    InsecureOwnership { uid: u32 },
    InsecurePermissions { mode: u32 },
    Parse(String),
    InvalidConfig(String),
}

impl fmt::Display for PolicyLoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "failed to read allowlist file: {msg}"),
            Self::NotRegularFile => {
                write!(f, "allowlist file must be a regular non-symlink file")
            }
            Self::InsecureOwnership { uid } => write!(
                f,
                "allowlist file is owned by UID {uid}; expected root (UID 0)"
            ),
            Self::InsecurePermissions { mode } => write!(
                f,
                "allowlist file has group/world-writable mode 0o{mode:04o}; expected non-writable by group/other"
            ),
            Self::Parse(msg) => write!(f, "allowlist parse error: {msg}"),
            Self::InvalidConfig(msg) => write!(f, "invalid allowlist configuration: {msg}"),
        }
    }
}

impl std::error::Error for PolicyLoadError {}

/// Pure helper validating POSIX ownership and mode of `allowlist.toml`.
pub fn validate_allowlist_file_security(uid: u32, raw_mode: u32) -> Result<(), PolicyLoadError> {
    if uid != 0 {
        return Err(PolicyLoadError::InsecureOwnership { uid });
    }
    let perm = raw_mode & 0o7777;
    if (perm & 0o022) != 0 {
        return Err(PolicyLoadError::InsecurePermissions { mode: perm });
    }
    Ok(())
}

/// Loads and validates `allowlist.toml` from disk.
///
/// On Unix/Linux, verifies root ownership (`uid == 0`) and non-group/world-writable mode
/// (`mode & 0o022 == 0`) unless `allow_test_perms` is `true`.
pub fn load_allowlist_from_file(
    path: &Path,
    allow_test_perms: bool,
) -> Result<AllowlistConfig, PolicyLoadError> {
    let sym_meta = fs::symlink_metadata(path).map_err(|e| PolicyLoadError::Io(e.to_string()))?;
    if sym_meta.file_type().is_symlink() || !sym_meta.file_type().is_file() {
        return Err(PolicyLoadError::NotRegularFile);
    }

    #[cfg(unix)]
    if !allow_test_perms {
        use std::os::unix::fs::MetadataExt;
        validate_allowlist_file_security(sym_meta.uid(), sym_meta.mode())?;
    }
    #[cfg(not(unix))]
    let _ = allow_test_perms;

    let raw = fs::read_to_string(path).map_err(|e| PolicyLoadError::Io(e.to_string()))?;
    parse_allowlist_toml(&raw)
}

/// Parses and validates an `allowlist.toml` document string.
pub fn parse_allowlist_toml(input: &str) -> Result<AllowlistConfig, PolicyLoadError> {
    let doc = parse_toml(input).map_err(|e| PolicyLoadError::Parse(e.to_string()))?;

    if !doc.root.is_empty() {
        let keys: Vec<&String> = doc.root.keys().collect();
        return Err(PolicyLoadError::InvalidConfig(format!(
            "unexpected top-level keys outside [policy]/[rate_limit]/[[rules]]: {keys:?}"
        )));
    }

    for table_name in doc.tables.keys() {
        if table_name != "policy" && table_name != "rate_limit" {
            return Err(PolicyLoadError::InvalidConfig(format!(
                "unknown TOML section [{table_name}]"
            )));
        }
    }
    for array_name in doc.array_tables.keys() {
        if array_name != "rules" {
            return Err(PolicyLoadError::InvalidConfig(format!(
                "unknown TOML array table [[{array_name}]]"
            )));
        }
    }

    let mut policy = PeerPolicySettings::default();
    if let Some(tbl) = doc.tables.get("policy") {
        parse_policy_table(tbl, &mut policy)?;
    }

    let mut rate_limit = RateLimitConfig::default();
    if let Some(tbl) = doc.tables.get("rate_limit") {
        parse_rate_limit_table(tbl, &mut rate_limit)?;
    }

    let mut rules = Vec::new();
    if let Some(raw_rules) = doc.array_tables.get("rules") {
        for (idx, tbl) in raw_rules.iter().enumerate() {
            rules.push(parse_rule_table(idx, tbl)?);
        }
    }

    Ok(AllowlistConfig {
        policy,
        rate_limit,
        rules,
    })
}

fn parse_policy_table(
    tbl: &TomlTable,
    policy: &mut PeerPolicySettings,
) -> Result<(), PolicyLoadError> {
    for (k, v) in tbl {
        match k.as_str() {
            "allow_root_peer" => policy.allow_root_peer = expect_bool(k, v)?,
            "reject_no_new_privs" => policy.reject_no_new_privs = expect_bool(k, v)?,
            "require_peer_exe" => policy.require_peer_exe = expect_bool(k, v)?,
            "require_peer_cgroup" => policy.require_peer_cgroup = expect_bool(k, v)?,
            "require_matching_namespaces" => {
                policy.require_matching_namespaces = expect_bool(k, v)?
            }
            "denied_cgroup_substrings" => {
                policy.denied_cgroup_substrings = expect_string_array(k, v)?;
            }
            other => {
                return Err(PolicyLoadError::InvalidConfig(format!(
                    "unknown key '{other}' in [policy]"
                )));
            }
        }
    }
    Ok(())
}

fn parse_rate_limit_table(
    tbl: &TomlTable,
    rl: &mut RateLimitConfig,
) -> Result<(), PolicyLoadError> {
    for (k, v) in tbl {
        match k.as_str() {
            "requests_per_minute" => {
                let n = expect_u32(k, v)?;
                if n == 0 {
                    return Err(PolicyLoadError::InvalidConfig(
                        "rate_limit.requests_per_minute must be >= 1".to_owned(),
                    ));
                }
                rl.requests_per_minute = n;
            }
            "burst" => {
                let n = expect_u32(k, v)?;
                if n == 0 {
                    return Err(PolicyLoadError::InvalidConfig(
                        "rate_limit.burst must be >= 1".to_owned(),
                    ));
                }
                rl.burst = n;
            }
            other => {
                return Err(PolicyLoadError::InvalidConfig(format!(
                    "unknown key '{other}' in [rate_limit]"
                )));
            }
        }
    }
    Ok(())
}

fn parse_rule_table(idx: usize, tbl: &TomlTable) -> Result<AllowRule, PolicyLoadError> {
    let mut name = format!("rule-{idx}");
    let mut allowed_uids = Vec::new();
    let mut allowed_gids = Vec::new();
    let mut allowed_exes = Vec::new();
    let mut allowed_refs = Vec::new();

    for (k, v) in tbl {
        match k.as_str() {
            "name" => name = expect_string(k, v)?,
            "allowed_uids" => allowed_uids = expect_u32_array(k, v)?,
            "allowed_gids" => allowed_gids = expect_u32_array(k, v)?,
            "allowed_exes" => allowed_exes = expect_string_array(k, v)?,
            "allowed_refs" => {
                let raw_refs = expect_string_array(k, v)?;
                for raw in raw_refs {
                    let parsed = validate_op_ref(&raw).map_err(|_| {
                        PolicyLoadError::InvalidConfig(format!(
                            "rule '{name}' contains invalid or forbidden reference '{raw}'"
                        ))
                    })?;
                    allowed_refs.push(parsed);
                }
            }
            other => {
                return Err(PolicyLoadError::InvalidConfig(format!(
                    "unknown key '{other}' in [[rules]] entry #{idx}"
                )));
            }
        }
    }

    if allowed_uids.is_empty() && allowed_gids.is_empty() {
        return Err(PolicyLoadError::InvalidConfig(format!(
            "rule '{name}' must constrain at least one of allowed_uids or allowed_gids"
        )));
    }
    if allowed_refs.is_empty() {
        return Err(PolicyLoadError::InvalidConfig(format!(
            "rule '{name}' must specify at least one explicit allowed_refs entry"
        )));
    }
    for exe in &allowed_exes {
        if !exe.starts_with('/') {
            return Err(PolicyLoadError::InvalidConfig(format!(
                "rule '{name}' allowed_exes entry '{exe}' must be an absolute path"
            )));
        }
        if is_hard_blocked_exe(exe) {
            return Err(PolicyLoadError::InvalidConfig(format!(
                "rule '{name}' cannot allowlist hard-blocked browser/Electron binary '{exe}'"
            )));
        }
    }

    Ok(AllowRule {
        name,
        allowed_uids,
        allowed_gids,
        allowed_exes,
        allowed_refs,
    })
}

fn expect_bool(key: &str, v: &TomlValue) -> Result<bool, PolicyLoadError> {
    match v {
        TomlValue::Bool(b) => Ok(*b),
        _ => Err(PolicyLoadError::InvalidConfig(format!(
            "key '{key}' must be a boolean"
        ))),
    }
}

fn expect_string(key: &str, v: &TomlValue) -> Result<String, PolicyLoadError> {
    match v {
        TomlValue::String(s) => Ok(s.clone()),
        _ => Err(PolicyLoadError::InvalidConfig(format!(
            "key '{key}' must be a string"
        ))),
    }
}

fn expect_u32(key: &str, v: &TomlValue) -> Result<u32, PolicyLoadError> {
    match v {
        TomlValue::Integer(n) => u32::try_from(*n).map_err(|_| {
            PolicyLoadError::InvalidConfig(format!("key '{key}' must be a non-negative u32"))
        }),
        _ => Err(PolicyLoadError::InvalidConfig(format!(
            "key '{key}' must be an integer"
        ))),
    }
}

fn expect_string_array(key: &str, v: &TomlValue) -> Result<Vec<String>, PolicyLoadError> {
    match v {
        TomlValue::Array(items) => items
            .iter()
            .map(|item| match item {
                TomlValue::String(s) => Ok(s.clone()),
                _ => Err(PolicyLoadError::InvalidConfig(format!(
                    "key '{key}' must be an array of strings"
                ))),
            })
            .collect(),
        _ => Err(PolicyLoadError::InvalidConfig(format!(
            "key '{key}' must be an array"
        ))),
    }
}

fn expect_u32_array(key: &str, v: &TomlValue) -> Result<Vec<u32>, PolicyLoadError> {
    match v {
        TomlValue::Array(items) => items
            .iter()
            .map(|item| match item {
                TomlValue::Integer(n) => u32::try_from(*n).map_err(|_| {
                    PolicyLoadError::InvalidConfig(format!(
                        "key '{key}' entries must be non-negative u32 values"
                    ))
                }),
                _ => Err(PolicyLoadError::InvalidConfig(format!(
                    "key '{key}' must be an array of integers"
                ))),
            })
            .collect(),
        _ => Err(PolicyLoadError::InvalidConfig(format!(
            "key '{key}' must be an array"
        ))),
    }
}
