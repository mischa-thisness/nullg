//! Isolated, strictly audited Linux Landlock & UID syscall module.
//!
//! Together with `linux_seccomp`, this is one of the two isolated Linux syscall modules in
//! `nullg-confinement` permitted to use `unsafe`. Every `unsafe` block carries an explicit
//! `// SAFETY:` justification.

#![allow(unsafe_code)]

use std::collections::HashMap;
use std::ffi::CString;
use std::fmt;
use std::io;
use std::mem;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::ptr;

use crate::landlock_policy::{
    handled_access_fs_for_abi, handled_access_net_for_abi, handled_scope_for_abi,
    LandlockRulePlan, LANDLOCK_CREATE_RULESET_VERSION, LANDLOCK_RULE_PATH_BENEATH,
};

/// Linux UAPI `struct landlock_ruleset_attr` (ABI v1..v6+, 24 bytes).
#[repr(C)]
pub struct LandlockRulesetAttr {
    pub handled_access_fs: u64,
    pub handled_access_net: u64,
    pub scoped: u64,
}

/// Linux UAPI `struct landlock_path_beneath_attr` (`__attribute__((packed))`, 12 bytes).
#[repr(C, packed)]
pub struct LandlockPathBeneathAttr {
    pub allowed_access: u64,
    pub parent_fd: i32,
}

/// RAII file descriptor closed automatically on drop.
struct OwnedFd(libc::c_int);

impl OwnedFd {
    fn as_raw(&self) -> libc::c_int {
        self.0
    }
}

impl Drop for OwnedFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe {
                // SAFETY: `self.0` is an exclusively owned open file descriptor.
                libc::close(self.0);
            }
        }
    }
}

/// Outcome of applying kernel Landlock confinement in Stage 2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LandlockOutcome {
    Enforced {
        abi_version: u32,
        rules_applied: usize,
        tcp_denied: bool,
        scoped_ipc_and_signals: bool,
    },
    FallbackUnrestricted,
}

/// Errors encountered while applying Linux kernel Landlock rules.
#[derive(Debug)]
pub enum LandlockError {
    /// Kernel does not support Landlock (`ENOSYS` / `EOPNOTSUPP`).
    Unsupported(io::Error),
    /// A Landlock or `prctl` syscall failed.
    Syscall { op: &'static str, err: io::Error },
    /// A mandatory path could not be opened or added to the Landlock ruleset.
    MandatoryRuleFailed { path: String, err: io::Error },
}

impl fmt::Display for LandlockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported(e) => write!(f, "kernel Landlock is unavailable: {e}"),
            Self::Syscall { op, err } => write!(f, "Landlock syscall '{op}' failed: {err}"),
            Self::MandatoryRuleFailed { path, err } => {
                write!(f, "failed to add mandatory Landlock rule for '{path}': {err}")
            }
        }
    }
}

impl std::error::Error for LandlockError {}

/// Returns the calling process's real UID.
pub fn current_uid() -> u32 {
    unsafe {
        // SAFETY: `getuid()` has no preconditions and always succeeds.
        libc::getuid()
    }
}

/// Returns the calling process's effective UID.
pub fn current_euid() -> u32 {
    unsafe {
        // SAFETY: `geteuid()` has no preconditions and always succeeds.
        libc::geteuid()
    }
}

/// Probes the running Linux kernel's Landlock ABI version via `LANDLOCK_CREATE_RULESET_VERSION`.
pub fn probe_landlock_abi_version() -> Result<u32, LandlockError> {
    let rc = unsafe {
        // SAFETY: Querying Landlock ABI version with NULL attr, size 0, and
        // `LANDLOCK_CREATE_RULESET_VERSION` is explicitly defined by the Linux Landlock UAPI.
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            ptr::null::<LandlockRulesetAttr>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if rc < 0 {
        let err = io::Error::last_os_error();
        return match err.raw_os_error() {
            Some(libc::ENOSYS) | Some(libc::EOPNOTSUPP) => Err(LandlockError::Unsupported(err)),
            _ => Err(LandlockError::Syscall {
                op: "landlock_create_ruleset(VERSION)",
                err,
            }),
        };
    }
    Ok(rc as u32)
}

/// Applies `plan` to the current thread/process via:
/// `landlock_create_ruleset` -> `landlock_add_rule` -> `prctl(PR_SET_NO_NEW_PRIVS, 1)` ->
/// `landlock_restrict_self`.
///
/// Fails closed if Landlock is unavailable unless `allow_fallback` is explicitly `true`.
pub fn apply_landlock_plan(
    plan: &LandlockRulePlan,
    allow_fallback: bool,
) -> Result<LandlockOutcome, LandlockError> {
    apply_landlock_plan_with_hints(plan, allow_fallback, &HashMap::new())
}

/// Optimized variant of `apply_landlock_plan` accepting optional pre-resolved `is_dir`
/// hints (from `getdents64` `d_type` for non-symlink entries) to skip redundant `fstat()`
/// syscalls while enforcing the exact same Landlock ruleset bit-for-bit.
pub fn apply_landlock_plan_with_hints(
    plan: &LandlockRulePlan,
    allow_fallback: bool,
    dir_hints: &HashMap<String, bool>,
) -> Result<LandlockOutcome, LandlockError> {
    let abi_version = match probe_landlock_abi_version() {
        Ok(v) if v >= 1 => v,
        Ok(_) => {
            let err = io::Error::from_raw_os_error(libc::EOPNOTSUPP);
            if allow_fallback {
                eprintln!(
                    "nullg-confinement: WARNING: Landlock ABI < 1; continuing with bwrap only (--allow-landlock-fallback)"
                );
                return Ok(LandlockOutcome::FallbackUnrestricted);
            }
            return Err(LandlockError::Unsupported(err));
        }
        Err(LandlockError::Unsupported(err)) if allow_fallback => {
            eprintln!(
                "nullg-confinement: WARNING: kernel Landlock unavailable ({err}); continuing with bwrap only (--allow-landlock-fallback)"
            );
            return Ok(LandlockOutcome::FallbackUnrestricted);
        }
        Err(e) => return Err(e),
    };

    let handled_fs = handled_access_fs_for_abi(abi_version);
    let handled_net = handled_access_net_for_abi(abi_version, plan.offline);
    let scoped = handled_scope_for_abi(abi_version);
    let attr = LandlockRulesetAttr {
        handled_access_fs: handled_fs,
        handled_access_net: handled_net,
        scoped,
    };
    // Pass 8 bytes on ABI v1..v3, 16 bytes on ABI v4..v5, and 24 bytes on ABI v6+.
    let attr_size: usize = if abi_version >= 6 {
        mem::size_of::<LandlockRulesetAttr>()
    } else if abi_version >= 4 {
        2 * mem::size_of::<u64>()
    } else {
        mem::size_of::<u64>()
    };

    let ruleset_raw = unsafe {
        // SAFETY: `attr` is initialized stack storage and `attr_size` is <= `size_of::<LandlockRulesetAttr>()`.
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            (&attr as *const LandlockRulesetAttr).cast::<libc::c_void>(),
            attr_size,
            0u32,
        )
    };
    if ruleset_raw < 0 {
        return Err(LandlockError::Syscall {
            op: "landlock_create_ruleset",
            err: io::Error::last_os_error(),
        });
    }
    let ruleset_fd = OwnedFd(ruleset_raw as libc::c_int);

    let mut rules_applied = 0usize;
    for entry in &plan.entries {
        let hint = dir_hints.get(&entry.path).copied();
        match open_path_fd(Path::new(&entry.path), hint) {
            Ok((path_fd, is_dir)) => {
                let allowed_access = entry.access.access_mask(abi_version, is_dir);
                if allowed_access == 0 {
                    continue;
                }
                let path_attr = LandlockPathBeneathAttr {
                    allowed_access,
                    parent_fd: path_fd.as_raw(),
                };
                let rc = unsafe {
                    // SAFETY: `ruleset_fd` and `path_fd` are open fds; `path_attr` is an
                    // initialized packed 12-byte `landlock_path_beneath_attr`.
                    libc::syscall(
                        libc::SYS_landlock_add_rule,
                        ruleset_fd.as_raw(),
                        LANDLOCK_RULE_PATH_BENEATH,
                        (&path_attr as *const LandlockPathBeneathAttr).cast::<libc::c_void>(),
                        0u32,
                    )
                };
                if rc < 0 {
                    let err = io::Error::last_os_error();
                    if entry.mandatory {
                        return Err(LandlockError::MandatoryRuleFailed {
                            path: entry.path.clone(),
                            err,
                        });
                    }
                } else {
                    rules_applied += 1;
                }
            }
            Err(err) => {
                if entry.mandatory {
                    return Err(LandlockError::MandatoryRuleFailed {
                        path: entry.path.clone(),
                        err,
                    });
                }
            }
        }
    }

    // Kernel requires NoNewPrivs before `landlock_restrict_self`.
    let nnp_rc = unsafe {
        // SAFETY: `PR_SET_NO_NEW_PRIVS` takes scalar `c_ulong` arguments only.
        libc::prctl(
            libc::PR_SET_NO_NEW_PRIVS,
            1 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    };
    if nnp_rc != 0 {
        return Err(LandlockError::Syscall {
            op: "prctl(PR_SET_NO_NEW_PRIVS)",
            err: io::Error::last_os_error(),
        });
    }

    let restrict_rc = unsafe {
        // SAFETY: `ruleset_fd` is a valid Landlock ruleset descriptor and NoNewPrivs is active.
        libc::syscall(libc::SYS_landlock_restrict_self, ruleset_fd.as_raw(), 0u32)
    };
    if restrict_rc != 0 {
        return Err(LandlockError::Syscall {
            op: "landlock_restrict_self",
            err: io::Error::last_os_error(),
        });
    }

    Ok(LandlockOutcome::Enforced {
        abi_version,
        rules_applied,
        tcp_denied: handled_net != 0,
        scoped_ipc_and_signals: scoped != 0,
    })
}

fn open_path_fd(path: &Path, is_dir_hint: Option<bool>) -> io::Result<(OwnedFd, bool)> {
    let raw_bytes = path.as_os_str().as_bytes();
    if raw_bytes.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path contains NUL byte",
        ));
    }

    let fd = if raw_bytes.len() < 4096 {
        let mut stack_buf = [0u8; 4096];
        stack_buf[..raw_bytes.len()].copy_from_slice(raw_bytes);
        stack_buf[raw_bytes.len()] = 0;
        unsafe {
            // SAFETY: `stack_buf` is NUL-terminated at `raw_bytes.len()` and has no interior NUL.
            libc::open(
                stack_buf.as_ptr().cast::<libc::c_char>(),
                libc::O_PATH | libc::O_CLOEXEC,
            )
        }
    } else {
        let cstr = CString::new(raw_bytes)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL byte"))?;
        unsafe {
            // SAFETY: `cstr` is a valid NUL-terminated path string; `O_PATH | O_CLOEXEC` opens a
            // path reference without reading/writing contents and closes on exec.
            libc::open(cstr.as_ptr(), libc::O_PATH | libc::O_CLOEXEC)
        }
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let owned = OwnedFd(fd);

    if let Some(known_is_dir) = is_dir_hint {
        return Ok((owned, known_is_dir));
    }

    let mut st: libc::stat = unsafe {
        // SAFETY: `libc::stat` is a plain C POD struct valid when zero-initialized prior to `fstat`.
        mem::zeroed()
    };
    let stat_rc = unsafe {
        // SAFETY: `owned.as_raw()` is an open fd and `st` points to writable `libc::stat` storage.
        libc::fstat(owned.as_raw(), &mut st)
    };
    if stat_rc != 0 {
        return Err(io::Error::last_os_error());
    }

    let is_dir = (st.st_mode & libc::S_IFMT) == libc::S_IFDIR;
    Ok((owned, is_dir))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uapi_struct_sizes_match_linux_kernel() {
        assert_eq!(mem::size_of::<LandlockRulesetAttr>(), 24);
        assert_eq!(mem::size_of::<LandlockPathBeneathAttr>(), 12);
    }
}
