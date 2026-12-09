//! Apple Silicon macOS boot-volume discovery and selection (`#[forbid(unsafe_code)]`).
//!
//! Parses `aurora-bless --list-volumes` / `asahi-bless --list-volumes` output
//! and selects the unambiguous macOS startup volume without relying solely on
//! the hardcoded `"Macintosh*"` prefix (supporting custom-named macOS volumes
//! such as `"m-book HD"` while failing closed on ambiguity).

/// Parsed boot candidate row from `aurora-bless --list-volumes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootVolumeCandidate {
    pub index: u32,
    pub name: String,
    pub is_default: bool,
}

/// Known whole-word tokens indicating a Linux / Asahi / Aurora / NullG OS volume.
const LINUX_VOLUME_TOKENS: &[&str] = &[
    "alarm",
    "arch",
    "archlinux",
    "asahi",
    "aurora",
    "cachy",
    "cachyos",
    "debian",
    "endeavour",
    "endeavouros",
    "fedora",
    "gentoo",
    "kali",
    "linux",
    "manjaro",
    "nixos",
    "nullg",
    "omarchy",
    "opensuse",
    "ubuntu",
];

/// Parse `aurora-bless --list-volumes` stdout into structured candidates.
///
/// Expected line shape:
/// ```text
///  1) m-book HD
/// *2) Aurora Alarm
/// ```
#[must_use]
pub fn parse_bless_volumes(output: &str) -> Vec<BootVolumeCandidate> {
    let mut out = Vec::new();
    for raw_line in output.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (is_default, rest) = if let Some(after_star) = trimmed.strip_prefix('*') {
            (true, after_star.trim_start())
        } else {
            (false, trimmed)
        };
        let Some((idx_str, name_str)) = rest.split_once(')') else {
            continue;
        };
        let Ok(index) = idx_str.trim().parse::<u32>() else {
            continue;
        };
        if index == 0 {
            continue;
        }
        let name = name_str.trim();
        if name.is_empty() {
            continue;
        }
        out.push(BootVolumeCandidate {
            index,
            name: name.to_string(),
            is_default,
        });
    }
    out
}

/// Returns `true` if `name` contains a whole-word token identifying a Linux/Asahi/Aurora/NullG volume.
#[must_use]
pub fn is_linux_volume_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|tok| !tok.is_empty())
        .any(|tok| LINUX_VOLUME_TOKENS.contains(&tok))
}

fn is_explicit_macos_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    lower.starts_with("macintosh") || lower.starts_with("macos") || lower.starts_with("os x")
}

fn format_candidate_list(candidates: &[BootVolumeCandidate]) -> String {
    candidates
        .iter()
        .map(|c| {
            let star = if c.is_default { "*" } else { "" };
            format!("{star}{}) {}", c.index, c.name)
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Deterministically select the unambiguous macOS startup volume, or fail closed.
///
/// Selection precedence:
/// 1. Explicit macOS name (`Macintosh*`, `macOS*`, `OS X*`): if unique, return it
///    (or if multiple exist, require a unique non-default entry).
/// 2. Non-Linux volume (`!is_linux_volume_name`): if unique (e.g. `"m-book HD"`
///    alongside `"Aurora Alarm"`), return it even if already marked default;
///    if multiple exist, require a unique non-default entry.
/// 3. Fallback when exactly 2 volumes exist (1 default + 1 non-default): return
///    the single non-default volume.
/// 4. Otherwise fail closed with an explicit diagnostic error.
pub fn select_macos_volume(
    candidates: &[BootVolumeCandidate],
) -> Result<&BootVolumeCandidate, String> {
    if candidates.is_empty() {
        return Err("no Apple Silicon boot volume candidates found".to_string());
    }

    let explicit_macos: Vec<&BootVolumeCandidate> = candidates
        .iter()
        .filter(|c| is_explicit_macos_name(&c.name))
        .collect();
    if explicit_macos.len() == 1 {
        return Ok(explicit_macos[0]);
    }
    if explicit_macos.len() > 1 {
        let non_def: Vec<&BootVolumeCandidate> = explicit_macos
            .into_iter()
            .filter(|c| !c.is_default)
            .collect();
        if non_def.len() == 1 {
            return Ok(non_def[0]);
        }
        return Err(format!(
            "ambiguous macOS boot volumes: [{}]",
            format_candidate_list(candidates)
        ));
    }

    let non_linux: Vec<&BootVolumeCandidate> = candidates
        .iter()
        .filter(|c| !is_linux_volume_name(&c.name))
        .collect();
    if non_linux.len() == 1 {
        return Ok(non_linux[0]);
    }
    if non_linux.len() > 1 {
        let non_def: Vec<&BootVolumeCandidate> = non_linux
            .into_iter()
            .filter(|c| !c.is_default)
            .collect();
        if non_def.len() == 1 {
            return Ok(non_def[0]);
        }
        return Err(format!(
            "ambiguous non-Linux boot volumes: [{}]",
            format_candidate_list(candidates)
        ));
    }

    if candidates.len() == 2 {
        let non_def: Vec<&BootVolumeCandidate> =
            candidates.iter().filter(|c| !c.is_default).collect();
        if non_def.len() == 1 {
            return Ok(non_def[0]);
        }
    }

    Err(format!(
        "unable to unambiguously identify macOS boot volume from: [{}]",
        format_candidate_list(candidates)
    ))
}

/// Verify that `aurora-bless --get-boot` output matches the selected volume name.
#[must_use]
pub fn verify_boot_target_output(get_boot_output: &str, expected_name: &str) -> bool {
    let actual = get_boot_output.trim();
    let expected = expected_name.trim();
    !actual.is_empty() && actual.eq_ignore_ascii_case(expected)
}
