//! CLI argument parser for `nullg-confinement` (100% drop-in compatible with
//! `nullg-agent-shell.sh` and `nullg-gate0b-probe.sh`).

use std::fmt;

use crate::policy::HomeMode;

/// Stage 1 outer wrapper options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stage1Args {
    pub workspace: Option<String>,
    pub home_mode: HomeMode,
    pub offline: bool,
    pub allow_wayland: bool,
    pub extra_ro_binds: Vec<String>,
    pub allow_landlock_fallback: bool,
    pub dry_run: bool,
    pub check_prereqs: bool,
    pub cmd: Vec<String>,
}

/// Stage 2 inner Landlock-application arguments (invoked inside `bwrap` right before `exec`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stage2Args {
    pub workspace: String,
    pub home: String,
    pub home_mode: HomeMode,
    pub offline: bool,
    pub extra_ro_binds: Vec<String>,
    pub resolv_conf_path: Option<String>,
    pub wayland_socket_path: Option<String>,
    pub allow_landlock_fallback: bool,
    pub cmd: Vec<String>,
}

/// Parsed CLI invocation action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliAction {
    Stage1(Stage1Args),
    Stage2(Stage2Args),
    PrintHelp,
    PrintVersion,
}

/// CLI argument parsing error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliError(pub String);

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CliError {}

/// Usage text matching `nullg-agent-shell.sh` plus Landlock options.
pub fn usage_text() -> &'static str {
    "\
Usage: nullg-confinement [OPTIONS] [-- COMMAND [ARGS...]]

Options:
  --workspace DIR             Authorized workspace directory to bind RW (default: $PWD)
  --home-mode MODE            $HOME isolation mode: minimal (default) | masked
  --offline                   Unshare network namespace (--unshare-net) and deny Landlock TCP (ABI >= v4)
  --allow-wayland             Opt-in: bind ONLY $WAYLAND_DISPLAY socket (default: stripped)
  --ro-bind-extra PATH        Bind an extra non-sensitive file/dir read-only (repeatable)
  --no-landlock-fallback      Fail closed if kernel Landlock is unavailable (default)
  --allow-landlock-fallback   Dev/test override: continue with bwrap alone if Landlock unavailable
  --check-prereqs             Verify bwrap, kernel config, Landlock ABI, and unprivileged UserNS
  --dry-run                   Print the exact bwrap command without executing it
  -h, --help                  Show this help text
  -V, --version               Show version

If COMMAND is omitted, launches /usr/bin/bash --noprofile --norc (or /bin/sh) inside the sandbox.
"
}

/// Parses CLI arguments (excluding `argv[0]`). Supports both `--flag val` and `--flag=val`.
pub fn parse_args<I, S>(args: I) -> Result<CliAction, CliError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let items: Vec<String> = args.into_iter().map(|s| s.as_ref().to_owned()).collect();
    if items.first().map(String::as_str) == Some("--internal-apply-landlock") {
        return parse_stage2(&items[1..]);
    }
    parse_stage1(&items)
}

fn parse_stage1(items: &[String]) -> Result<CliAction, CliError> {
    let mut i = 0usize;
    let mut workspace: Option<String> = None;
    let mut home_mode = HomeMode::Minimal;
    let mut offline = false;
    let mut allow_wayland = false;
    let mut extra_ro_binds = Vec::new();
    let mut allow_landlock_fallback = false;
    let mut dry_run = false;
    let mut check_prereqs = false;
    let mut cmd: Vec<String> = Vec::new();

    while i < items.len() {
        let arg = &items[i];
        if arg == "--" {
            cmd = items[i + 1..].to_vec();
            break;
        }
        if !arg.starts_with('-') {
            cmd = items[i..].to_vec();
            break;
        }

        let (flag, inline_val) = match arg.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k, Some(v)),
            _ => (arg.as_str(), None),
        };

        let mut next_val = |flag_name: &str| -> Result<String, CliError> {
            if let Some(v) = inline_val {
                Ok(v.to_owned())
            } else {
                i += 1;
                items
                    .get(i)
                    .cloned()
                    .ok_or_else(|| CliError(format!("{flag_name} requires an argument")))
            }
        };

        match flag {
            "-h" | "--help" => return Ok(CliAction::PrintHelp),
            "-V" | "--version" => return Ok(CliAction::PrintVersion),
            "--workspace" => {
                workspace = Some(next_val("--workspace")?);
            }
            "--home-mode" => {
                let raw = next_val("--home-mode")?;
                home_mode = HomeMode::parse(&raw).ok_or_else(|| {
                    CliError(format!(
                        "invalid --home-mode '{raw}' (expected 'minimal' or 'masked')"
                    ))
                })?;
            }
            "--offline" => {
                ensure_no_val(flag, inline_val)?;
                offline = true;
            }
            "--allow-wayland" => {
                ensure_no_val(flag, inline_val)?;
                allow_wayland = true;
            }
            "--ro-bind-extra" => {
                extra_ro_binds.push(next_val("--ro-bind-extra")?);
            }
            "--no-landlock-fallback" => {
                ensure_no_val(flag, inline_val)?;
                allow_landlock_fallback = false;
            }
            "--allow-landlock-fallback" => {
                ensure_no_val(flag, inline_val)?;
                allow_landlock_fallback = true;
            }
            "--dry-run" => {
                ensure_no_val(flag, inline_val)?;
                dry_run = true;
            }
            "--check-prereqs" => {
                ensure_no_val(flag, inline_val)?;
                check_prereqs = true;
            }
            "--internal-apply-landlock" => {
                return Err(CliError(
                    "--internal-apply-landlock must be the first argument".to_owned(),
                ));
            }
            other => {
                return Err(CliError(format!("unknown option: {other} (use --help)")));
            }
        }
        i += 1;
    }

    Ok(CliAction::Stage1(Stage1Args {
        workspace,
        home_mode,
        offline,
        allow_wayland,
        extra_ro_binds,
        allow_landlock_fallback,
        dry_run,
        check_prereqs,
        cmd,
    }))
}

fn parse_stage2(items: &[String]) -> Result<CliAction, CliError> {
    let mut i = 0usize;
    let mut workspace: Option<String> = None;
    let mut home: Option<String> = None;
    let mut home_mode = HomeMode::Minimal;
    let mut offline = false;
    let mut extra_ro_binds = Vec::new();
    let mut resolv_conf_path: Option<String> = None;
    let mut wayland_socket_path: Option<String> = None;
    let mut allow_landlock_fallback = false;
    let mut cmd: Vec<String> = Vec::new();

    while i < items.len() {
        let arg = &items[i];
        if arg == "--" {
            cmd = items[i + 1..].to_vec();
            break;
        }

        let (flag, inline_val) = match arg.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k, Some(v)),
            _ => (arg.as_str(), None),
        };

        let mut next_val = |flag_name: &str| -> Result<String, CliError> {
            if let Some(v) = inline_val {
                Ok(v.to_owned())
            } else {
                i += 1;
                items
                    .get(i)
                    .cloned()
                    .ok_or_else(|| CliError(format!("{flag_name} requires an argument")))
            }
        };

        match flag {
            "--workspace" => workspace = Some(next_val("--workspace")?),
            "--home" => home = Some(next_val("--home")?),
            "--home-mode" => {
                let raw = next_val("--home-mode")?;
                home_mode = HomeMode::parse(&raw)
                    .ok_or_else(|| CliError(format!("invalid --home-mode '{raw}'")))?;
            }
            "--offline" => {
                ensure_no_val(flag, inline_val)?;
                offline = true;
            }
            "--ro-bind-extra" => extra_ro_binds.push(next_val("--ro-bind-extra")?),
            "--resolv-conf" => resolv_conf_path = Some(next_val("--resolv-conf")?),
            "--wayland-socket" => wayland_socket_path = Some(next_val("--wayland-socket")?),
            "--no-landlock-fallback" => {
                ensure_no_val(flag, inline_val)?;
                allow_landlock_fallback = false;
            }
            "--allow-landlock-fallback" => {
                ensure_no_val(flag, inline_val)?;
                allow_landlock_fallback = true;
            }
            other => {
                return Err(CliError(format!("unknown stage2 option: {other}")));
            }
        }
        i += 1;
    }

    let workspace = workspace
        .ok_or_else(|| CliError("--internal-apply-landlock requires --workspace".to_owned()))?;
    let home =
        home.ok_or_else(|| CliError("--internal-apply-landlock requires --home".to_owned()))?;
    if cmd.is_empty() {
        return Err(CliError(
            "--internal-apply-landlock requires a command after --".to_owned(),
        ));
    }

    Ok(CliAction::Stage2(Stage2Args {
        workspace,
        home,
        home_mode,
        offline,
        extra_ro_binds,
        resolv_conf_path,
        wayland_socket_path,
        allow_landlock_fallback,
        cmd,
    }))
}

fn ensure_no_val(flag: &str, inline_val: Option<&str>) -> Result<(), CliError> {
    if inline_val.is_some() {
        Err(CliError(format!("{flag} takes no value")))
    } else {
        Ok(())
    }
}
