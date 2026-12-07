//! `--check-prereqs` host capability checker (bwrap, `/proc/config.gz`, LSM, Landlock ABI,
//! and unprivileged user+pid namespace smoke test).

#[cfg(target_os = "linux")]
pub fn run_check_prereqs() -> bool {
    use std::fs;
    use std::path::Path;
    use std::process::{Command, Stdio};

    use crate::linux_landlock::probe_landlock_abi_version;

    let mut ok = true;
    let mut cfg_found = false;
    println!("=== NullG Gate 0B Confinement Prerequisite Check ===");

    // 1. bwrap availability
    let bwrap_available = match Command::new("bwrap").arg("--version").output() {
        Ok(out) if out.status.success() => {
            let ver = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            println!("[PASS] bwrap available ({ver})");
            true
        }
        _ => {
            println!("[FAIL] bwrap is not installed (install bubblewrap)");
            ok = false;
            false
        }
    };

    // 2. /proc/config.gz flags
    if Path::new("/proc/config.gz").exists() {
        cfg_found = true;
        let flags = [
            "CONFIG_SECURITY_LANDLOCK",
            "CONFIG_USER_NS",
            "CONFIG_OVERLAY_FS",
            "CONFIG_ZRAM",
            "CONFIG_USB4_NET",
        ];
        for flag in flags {
            let pattern = format!("^{flag}=[ym]$");
            let found = Command::new("zgrep")
                .args(["-E", &pattern, "/proc/config.gz"])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
                .filter(|s| !s.is_empty());

            if let Some(val) = found {
                println!("[PASS] /proc/config.gz: {val}");
            } else {
                println!("[FAIL] /proc/config.gz: {flag} is NOT enabled");
                ok = false;
            }
        }
    } else {
        println!("[WARN] /proc/config.gz not readable on this host");
    }

    // 3. /sys/kernel/security/lsm contains landlock
    match fs::read_to_string("/sys/kernel/security/lsm") {
        Ok(raw) => {
            let lsms = raw.trim();
            if lsms.split(',').any(|entry| entry == "landlock") {
                println!("[PASS] Landlock active in /sys/kernel/security/lsm ({lsms})");
            } else {
                println!("[FAIL] Landlock NOT active in /sys/kernel/security/lsm ({lsms})");
                ok = false;
            }
        }
        Err(_) if !cfg_found => {
            println!("[WARN] /sys/kernel/security/lsm not readable");
        }
        Err(_) => {}
    }

    // 4. Live kernel Landlock ABI version probe
    match probe_landlock_abi_version() {
        Ok(abi) => println!("[PASS] Kernel Landlock syscall active (ABI v{abi})"),
        Err(err) => {
            println!("[FAIL] Kernel Landlock syscall unavailable: {err}");
            ok = false;
        }
    }

    // 5. Unprivileged bwrap user+pid namespace smoke test
    if bwrap_available {
        let smoke = Command::new("bwrap")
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
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        match smoke {
            Ok(st) if st.success() => {
                println!("[PASS] Unprivileged bwrap user+pid namespace smoke test succeeded");
            }
            _ => {
                println!("[FAIL] Unprivileged bwrap user+pid namespace smoke test failed");
                ok = false;
            }
        }
    }

    ok
}

#[cfg(not(target_os = "linux"))]
pub fn run_check_prereqs() -> bool {
    eprintln!("nullg-confinement: --check-prereqs requires Linux with bwrap and kernel Landlock");
    false
}
