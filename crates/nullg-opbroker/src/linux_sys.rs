//! Isolated, strictly audited Linux syscall/socket-option wrappers for `nullg-opbroker`.
//!
//! This is the ONLY module in `nullg-opbroker` permitted to use `unsafe`. Every `unsafe`
//! block carries an explicit `// SAFETY:` justification.

#![allow(unsafe_code)]

use std::io;
use std::mem;
use std::os::unix::io::{FromRawFd, RawFd};
use std::os::unix::net::UnixListener;

use crate::peer::PeerCredentials;

/// First file descriptor passed by systemd socket activation (`SD_LISTEN_FDS_START`).
const SD_LISTEN_FDS_START: RawFd = 3;

/// Extracts kernel-authenticated peer `(uid, gid, pid)` via `SO_PEERCRED`.
pub fn peer_credentials(fd: RawFd) -> io::Result<PeerCredentials> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = mem::size_of::<libc::ucred>() as libc::socklen_t;

    let rc = unsafe {
        // SAFETY: `fd` is a valid open Unix domain stream socket descriptor owned by the caller;
        // `cred` is properly initialized stack storage of size `len` (`size_of::<libc::ucred>()`).
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast::<libc::c_void>(),
            &mut len,
        )
    };

    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if (len as usize) != mem::size_of::<libc::ucred>() || cred.pid <= 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "invalid SO_PEERCRED payload",
        ));
    }

    Ok(PeerCredentials {
        uid: cred.uid,
        gid: cred.gid,
        pid: cred.pid as u32,
    })
}

/// Sets `FD_CLOEXEC` on `fd` so spawned child processes (`op`) never inherit the descriptor.
pub fn set_cloexec(fd: RawFd) -> io::Result<()> {
    let flags = unsafe {
        // SAFETY: `fcntl(F_GETFD)` takes no pointer arguments and validates `fd` in the kernel.
        libc::fcntl(fd, libc::F_GETFD)
    };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    let rc = unsafe {
        // SAFETY: `fcntl(F_SETFD)` sets only descriptor flags (`FD_CLOEXEC`) on an open fd.
        libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC)
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Validates and adopts systemd's socket-activated listening `AF_UNIX` `SOCK_STREAM` fd (fd 3).
pub fn take_systemd_unix_listener() -> io::Result<UnixListener> {
    let expected_pid = std::process::id().to_string();
    let listen_pid = std::env::var("LISTEN_PID").map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "LISTEN_PID is not set for --socket-activation",
        )
    })?;
    if listen_pid.trim() != expected_pid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "LISTEN_PID does not match current broker PID",
        ));
    }

    let listen_fds = std::env::var("LISTEN_FDS").map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "LISTEN_FDS is not set for --socket-activation",
        )
    })?;
    let count: u32 = listen_fds.trim().parse().map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidInput, "LISTEN_FDS is not a valid u32")
    })?;
    if count != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("expected LISTEN_FDS=1, got {count}"),
        ));
    }

    let fd = SD_LISTEN_FDS_START;
    set_cloexec(fd)?;

    // Confirm fd 3 is actually an AF_UNIX SOCK_STREAM socket before adopting it.
    let domain = get_socket_int_opt(fd, libc::SO_DOMAIN)?;
    if domain != libc::AF_UNIX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "systemd fd 3 is not an AF_UNIX socket",
        ));
    }
    let sock_type = get_socket_int_opt(fd, libc::SO_TYPE)?;
    if sock_type != libc::SOCK_STREAM {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "systemd fd 3 is not a SOCK_STREAM socket",
        ));
    }

    let listener = unsafe {
        // SAFETY: `fd == 3` was handed exclusively to this PID by systemd (`LISTEN_PID` and
        // `LISTEN_FDS=1` verified), marked `FD_CLOEXEC`, and verified to be `AF_UNIX`/`SOCK_STREAM`.
        UnixListener::from_raw_fd(fd)
    };
    Ok(listener)
}

fn get_socket_int_opt(fd: RawFd, optname: libc::c_int) -> io::Result<libc::c_int> {
    let mut val: libc::c_int = 0;
    let mut len = mem::size_of::<libc::c_int>() as libc::socklen_t;
    let rc = unsafe {
        // SAFETY: `val` is initialized stack storage of size `len` (`size_of::<c_int>()`).
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            optname,
            (&mut val as *mut libc::c_int).cast::<libc::c_void>(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(val)
}

/// Blocks efficiently in the kernel via `poll(2)` until `fd` is readable or `timeout_ms` elapses.
///
/// Replaces busy-sleep polling so incoming connections wake in microseconds while idle CPU
/// wakeups drop to ~4 Hz (`timeout_ms = 250`).
pub fn wait_readable(fd: RawFd, timeout_ms: i32) -> io::Result<bool> {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let rc = unsafe {
        // SAFETY: `pfd` is a valid stack-allocated `pollfd` array of length 1.
        libc::poll(&mut pfd as *mut libc::pollfd, 1, timeout_ms)
    };
    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            return Ok(false);
        }
        return Err(err);
    }
    Ok(rc > 0)
}
