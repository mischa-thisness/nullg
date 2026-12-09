//! Isolated, audited Linux-only OS syscall/ioctl/socket module for `nullg-login`.
//!
//! This is the ONLY module in `nullg-login` permitted to use `unsafe`, strictly
//! compiled under `#[cfg(target_os = "linux")]`:
//! 1. `VT_LOCKSWITCH` (`0x560B`) / `VT_UNLOCKSWITCH` (`0x560C`) ioctls on the
//!    active virtual terminal device.
//! 2. `termios` `ECHO` suppression guard for zero-echo password entry in `greetd`.
//! 3. Pure-Rust `AF_UNIX` + `SCM_RIGHTS` + `memfd_create` Wayland `ext_session_lock_v1`
//!    client backend (zero C `libwayland-client.so` build dependencies!).

#![allow(unsafe_code)]

use crate::cryptkey::KeyringBackend;
use crate::dbus_wire::{
    self, decode_next_message as decode_dbus_message, DbusMessage, MATCH_PREPARE_FOR_SLEEP,
    MATCH_SESSION_LOCK, MSG_ERROR, MSG_METHOD_RETURN, MSG_SIGNAL,
};
use crate::greetd::{GreetdClient, GreetdError, GreeterPrompt};
use crate::lock_state::{LockBackend, LockEvent, LockVisualStatus, OutputId, VtGuard};
use crate::render::write_lock_frame;
use crate::secret::SecretString;
use crate::sleep_guard::{LogindSignal, SleepGuardBackend};
use crate::wayland_wire::{
    self, decode_next_message, map_evdev_key_with_mods, opcodes, EvdevKeyAction, PayloadReader,
    RawMessage, WL_DISPLAY_ID, WL_SHM_FORMAT_ARGB8888,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, Write};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::{SocketAddr, UnixDatagram, UnixStream};
use std::path::PathBuf;

/// Linux `<linux/keyctl.h>` constants (architecture-independent across `x86_64` and `aarch64`).
const KEY_SPEC_USER_KEYRING: libc::c_long = -4;
const KEYCTL_REVOKE: libc::c_long = 3;
const KEYCTL_SEARCH: libc::c_long = 10;

/// Returns `true` iff stdin (fd 0) is attached to a POSIX TTY.
#[must_use]
pub fn stdin_is_tty() -> bool {
    // SAFETY: `isatty` is a standard read-only POSIX query on fd 0.
    unsafe { libc::isatty(libc::STDIN_FILENO) != 0 }
}

/// Direct Linux kernel keyring backend using `SYS_keyctl` (zero `/bin/sh` or
/// `/usr/bin/keyctl` subprocess forks).
pub struct LinuxKeyringBackend;

impl KeyringBackend for LinuxKeyringBackend {
    fn find_user_key(&self, key_type: &str, desc: &str) -> Option<i32> {
        let c_type = CString::new(key_type).ok()?;
        let c_desc = CString::new(desc).ok()?;
        // SAFETY: `SYS_keyctl(KEYCTL_SEARCH, ring, type, desc, dest_ring=0)` takes
        // valid NUL-terminated C string pointers and returns a positive key serial
        // or -1 on error (ENOKEY / EKEYREVOKED / EACCES).
        let res = unsafe {
            libc::syscall(
                libc::SYS_keyctl,
                KEYCTL_SEARCH,
                KEY_SPEC_USER_KEYRING,
                c_type.as_ptr(),
                c_desc.as_ptr(),
                0 as libc::c_long,
            )
        };
        if res > 0 {
            i32::try_from(res).ok()
        } else {
            None
        }
    }

    fn revoke_key(&self, serial: i32) -> Result<(), String> {
        // SAFETY: `SYS_keyctl(KEYCTL_REVOKE, serial)` passes only integer arguments
        // with no pointer dereferences by the kernel.
        let res = unsafe { libc::syscall(libc::SYS_keyctl, KEYCTL_REVOKE, serial as libc::c_long) };
        if res == 0 {
            Ok(())
        } else {
            Err(format!(
                "keyctl(KEYCTL_REVOKE, {serial}) failed: {}",
                io::Error::last_os_error()
            ))
        }
    }
}

/// Linux `<linux/vt.h>` ioctl numbers (identical on `x86_64` and `aarch64`).
const VT_LOCKSWITCH: libc::Ioctl = 0x560B as libc::Ioctl;
const VT_UNLOCKSWITCH: libc::Ioctl = 0x560C as libc::Ioctl;

/// Linux `VT_LOCKSWITCH` / `VT_UNLOCKSWITCH` guard.
pub struct LinuxVtGuard {
    tty: File,
    locked: bool,
}

impl LinuxVtGuard {
    /// Open the controlling VT device (`/dev/tty0`, `/dev/tty`, or `/dev/console`).
    pub fn open_default() -> Result<Self, String> {
        for candidate in ["/dev/tty0", "/dev/tty", "/dev/console"] {
            if let Ok(tty) = OpenOptions::new().read(true).write(true).open(candidate) {
                return Ok(Self { tty, locked: false });
            }
        }
        Err("unable to open /dev/tty0, /dev/tty, or /dev/console for VT_LOCKSWITCH".to_owned())
    }
}

impl VtGuard for LinuxVtGuard {
    fn lock_vt_switch(&mut self) -> Result<(), String> {
        let fd = self.tty.as_raw_fd();
        // SAFETY: `fd` is an open file descriptor owned by `self.tty`, and
        // `VT_LOCKSWITCH` takes a single integer argument (`1`) with no pointer
        // dereference by the kernel.
        let rc = unsafe { libc::ioctl(fd, VT_LOCKSWITCH, 1 as libc::c_int) };
        if rc != 0 {
            return Err(format!(
                "ioctl(VT_LOCKSWITCH) failed: {}",
                io::Error::last_os_error()
            ));
        }
        self.locked = true;
        Ok(())
    }

    fn unlock_vt_switch(&mut self) -> Result<(), String> {
        let fd = self.tty.as_raw_fd();
        // SAFETY: `fd` is an open file descriptor owned by `self.tty`, and
        // `VT_UNLOCKSWITCH` takes a single integer argument (`1`) with no pointer
        // dereference by the kernel.
        let rc = unsafe { libc::ioctl(fd, VT_UNLOCKSWITCH, 1 as libc::c_int) };
        if rc != 0 {
            return Err(format!(
                "ioctl(VT_UNLOCKSWITCH) failed: {}",
                io::Error::last_os_error()
            ));
        }
        self.locked = false;
        Ok(())
    }

    fn is_vt_locked(&self) -> bool {
        self.locked
    }
}

/// RAII terminal echo suppressor using POSIX `termios` on stdin.
struct NoEchoGuard {
    fd: RawFd,
    original: libc::termios,
    active: bool,
}

impl NoEchoGuard {
    fn disable_echo(fd: RawFd) -> io::Result<Self> {
        // SAFETY: `termios` is a plain-old-data C struct initialized via `tcgetattr`.
        let mut orig: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: `fd` is stdin; `orig` is a valid mutable pointer.
        if unsafe { libc::tcgetattr(fd, &mut orig) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut modified = orig;
        modified.c_lflag &= !libc::ECHO;
        // SAFETY: `modified` is a valid `termios` struct initialized from `tcgetattr`.
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &modified) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            fd,
            original: orig,
            active: true,
        })
    }
}

impl Drop for NoEchoGuard {
    fn drop(&mut self) {
        if self.active {
            // SAFETY: Restores the exact `termios` struct read before disabling ECHO.
            let _ = unsafe { libc::tcsetattr(self.fd, libc::TCSANOW, &self.original) };
            self.active = false;
        }
    }
}

/// Connect to `greetd` via `GREETD_SOCK` (or an explicit socket path).
pub fn connect_greetd(sock_override: Option<&str>) -> Result<GreetdClient<UnixStream>, GreetdError> {
    let sock_path = match sock_override {
        Some(p) => p.to_owned(),
        None => std::env::var("GREETD_SOCK").map_err(|_| GreetdError::MissingSocketEnv)?,
    };
    let stream = UnixStream::connect(&sock_path)
        .map_err(|e| GreetdError::Io(format!("connect({sock_path}): {e}")))?;
    Ok(GreetdClient::new(stream))
}

/// Linux TTY interactive greeter frontend with guaranteed zero password echo.
pub struct TtyGreeterPrompt;

impl GreeterPrompt for TtyGreeterPrompt {
    fn prompt_visible(&mut self, prompt: &str) -> Result<String, GreetdError> {
        let mut stdout = io::stdout();
        stdout
            .write_all(prompt.as_bytes())
            .and_then(|()| stdout.flush())
            .map_err(|e| GreetdError::Io(e.to_string()))?;
        let mut line = String::new();
        let n = io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|e| GreetdError::Io(e.to_string()))?;
        if n == 0 {
            return Err(GreetdError::Io("unexpected EOF on greeter TTY".to_owned()));
        }
        Ok(line.trim_end_matches(&['\r', '\n'][..]).to_owned())
    }

    fn prompt_secret(&mut self, prompt: &str) -> Result<SecretString, GreetdError> {
        let mut stdout = io::stdout();
        stdout
            .write_all(prompt.as_bytes())
            .and_then(|()| stdout.flush())
            .map_err(|e| GreetdError::Io(e.to_string()))?;

        let stdin = io::stdin();
        let fd = stdin.as_raw_fd();
        // SAFETY: `isatty` is a standard read-only POSIX query on stdin fd.
        let is_tty = unsafe { libc::isatty(fd) } != 0;
        let _no_echo = match NoEchoGuard::disable_echo(fd) {
            Ok(g) => Some(g),
            Err(e) if is_tty => {
                return Err(GreetdError::Io(format!(
                    "refusing password prompt: failed to disable TTY echo: {e}"
                )));
            }
            Err(_) => None,
        };
        let mut line = String::new();
        let read_res = stdin.lock().read_line(&mut line);
        drop(_no_echo);
        let _ = stdout.write_all(b"\n").and_then(|()| stdout.flush());
        let n = read_res.map_err(|e| GreetdError::Io(e.to_string()))?;
        if n == 0 {
            return Err(GreetdError::Io("unexpected EOF reading password".to_owned()));
        }

        while matches!(line.bytes().last(), Some(b'\n' | b'\r')) {
            line.pop();
        }
        Ok(SecretString::new(line))
    }

    fn show_info(&mut self, msg: &str) {
        let _ = writeln!(io::stdout(), "{msg}");
    }

    fn show_error(&mut self, msg: &str) {
        let _ = writeln!(io::stderr(), "error: {msg}");
    }
}

/// Notify systemd (`Type=notify`) that the session lock is active (`READY=1`).
fn sd_notify_ready() {
    let Ok(sock_path) = std::env::var("NOTIFY_SOCKET") else {
        return;
    };
    if sock_path.is_empty() {
        return;
    }
    let Ok(dgram) = UnixDatagram::unbound() else {
        return;
    };
    if let Some(abstract_name) = sock_path.strip_prefix('@') {
        if let Ok(addr) = SocketAddr::from_abstract_name(abstract_name.as_bytes()) {
            let _ = dgram.send_to_addr(b"READY=1\n", &addr);
        }
    } else {
        let _ = dgram.send_to(b"READY=1\n", &sock_path);
    }
}

/// Create an anonymous Linux `memfd` rendered with the OLED Neon lockscreen UI.
fn create_lock_shm_fd(
    width: u32,
    height: u32,
    status: LockVisualStatus,
) -> Result<(OwnedFd, i32), String> {
    let pixel_count = (width as usize)
        .checked_mul(height as usize)
        .ok_or_else(|| "surface dimensions overflow".to_owned())?;
    let byte_len = pixel_count
        .checked_mul(4)
        .ok_or_else(|| "surface byte size overflow".to_owned())?;
    let size_i32 = i32::try_from(byte_len).map_err(|_| "surface too large for wl_shm".to_owned())?;

    let name = CString::new("nullg-lock-shm").expect("static cstr");
    // SAFETY: `name` is a valid NUL-terminated C string; `MFD_CLOEXEC` is a valid flag.
    let raw_fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
    if raw_fd < 0 {
        return Err(format!("memfd_create failed: {}", io::Error::last_os_error()));
    }
    // SAFETY: `raw_fd` is a newly created owned file descriptor from `memfd_create`.
    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    let mut file = File::from(owned);
    write_lock_frame(&mut file, width, height, status)
        .map_err(|e| format!("memfd render write failed: {e}"))?;
    file.flush()
        .map_err(|e| format!("memfd flush failed: {e}"))?;

    Ok((OwnedFd::from(file), size_i32))
}

/// Stack control-message buffer guaranteed to satisfy `align_of::<libc::cmsghdr>()`
/// on every target ABI, preventing misaligned `*mut libc::cmsghdr` dereferences in
/// `CMSG_FIRSTHDR` / `CMSG_NXTHDR`.
#[repr(C)]
struct AlignedCmsgBuf<const BYTES: usize> {
    _align: [libc::cmsghdr; 0],
    bytes: [u8; BYTES],
}

impl<const BYTES: usize> AlignedCmsgBuf<BYTES> {
    const fn zeroed() -> Self {
        Self {
            _align: [],
            bytes: [0u8; BYTES],
        }
    }

    fn as_mut_ptr(&mut self) -> *mut libc::c_void {
        self.bytes.as_mut_ptr().cast::<libc::c_void>()
    }

    const fn len(&self) -> usize {
        BYTES
    }
}

/// Send a Wayland message with one `SCM_RIGHTS` file descriptor over an `AF_UNIX` socket.
fn send_with_fd(stream: &UnixStream, data: &[u8], fd_to_send: RawFd) -> Result<(), String> {
    let iov = libc::iovec {
        iov_base: data.as_ptr() as *mut libc::c_void,
        iov_len: data.len(),
    };

    // SAFETY: `CMSG_SPACE` is a pure size calculation for one `RawFd`.
    let cmsg_space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize;
    let mut cmsg_buf = AlignedCmsgBuf::<64>::zeroed();
    if cmsg_space > cmsg_buf.len() {
        return Err(format!(
            "CMSG_SPACE(RawFd) = {cmsg_space} exceeds aligned control buffer ({})",
            cmsg_buf.len()
        ));
    }

    // SAFETY: `msghdr` is zero-initialized POD and populated with valid, `cmsghdr`-aligned
    // pointers living for the duration of `sendmsg`.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &iov as *const libc::iovec as *mut libc::iovec;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr();
    msg.msg_controllen = cmsg_space as _;

    // SAFETY: `msg_control` has exact `CMSG_SPACE(sizeof(RawFd))` capacity.
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            return Err("CMSG_FIRSTHDR returned null".to_owned());
        }
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as _;
        std::ptr::copy_nonoverlapping(
            &fd_to_send as *const RawFd as *const u8,
            libc::CMSG_DATA(cmsg),
            std::mem::size_of::<RawFd>(),
        );
    }

    // SAFETY: `stream.as_raw_fd()` is a live Unix socket; `msg` and its buffers
    // remain valid across the blocking `sendmsg` call.
    let sent = unsafe { libc::sendmsg(stream.as_raw_fd(), &msg, libc::MSG_NOSIGNAL) };
    if sent < 0 {
        return Err(format!("sendmsg(SCM_RIGHTS) failed: {}", io::Error::last_os_error()));
    }
    if sent as usize != data.len() {
        return Err(format!("short sendmsg: {sent} / {}", data.len()));
    }
    Ok(())
}

/// Receive bytes from a Wayland Unix socket, closing any unexpected ancillary
/// fds (e.g. `wl_keyboard::keymap` fd) so file descriptors never leak.
fn recv_wayland_chunk(stream: &UnixStream, out: &mut Vec<u8>) -> Result<usize, String> {
    let mut data_buf = [0u8; 4096];
    let mut cmsg_buf = AlignedCmsgBuf::<256>::zeroed();
    let mut iov = libc::iovec {
        iov_base: data_buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: data_buf.len(),
    };
    // SAFETY: POD `msghdr` initialized with `cmsghdr`-aligned stack buffers valid for `recvmsg`.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr();
    msg.msg_controllen = cmsg_buf.len() as _;

    // SAFETY: `stream` is open; `msg` buffers are valid and writable.
    let n = unsafe { libc::recvmsg(stream.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) };
    if n < 0 {
        return Err(format!("recvmsg failed: {}", io::Error::last_os_error()));
    }
    if n == 0 {
        return Err("Wayland display closed connection (EOF)".to_owned());
    }

    // Close any received SCM_RIGHTS fds (such as keymap fds we do not mmap).
    // SAFETY: Iterating `CMSG_FIRSTHDR` / `CMSG_NXTHDR` over kernel-populated `msg_control`.
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let data_ptr = libc::CMSG_DATA(cmsg);
                let header_len = libc::CMSG_LEN(0) as usize;
                let total_len = (*cmsg).cmsg_len as usize;
                if total_len >= header_len {
                    let fd_count = (total_len - header_len) / std::mem::size_of::<RawFd>();
                    for i in 0..fd_count {
                        let mut rfd: RawFd = -1;
                        std::ptr::copy_nonoverlapping(
                            data_ptr.add(i * std::mem::size_of::<RawFd>()),
                            &mut rfd as *mut RawFd as *mut u8,
                            std::mem::size_of::<RawFd>(),
                        );
                        if rfd >= 0 {
                            let _ = libc::close(rfd);
                        }
                    }
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }

    out.extend_from_slice(&data_buf[..n as usize]);
    Ok(n as usize)
}

#[derive(Debug, Clone)]
struct LockSurfaceEntry {
    wl_surface_id: u32,
    width: u32,
    height: u32,
    configured: bool,
}

/// Pure-Rust Linux Wayland `ext_session_lock_v1` backend over `AF_UNIX`.
pub struct WaylandLockBackend {
    stream: UnixStream,
    next_id: u32,
    rx_buf: Vec<u8>,
    pending_events: VecDeque<LockEvent>,
    registry_id: u32,
    compositor_id: Option<u32>,
    shm_id: Option<u32>,
    lock_manager_id: Option<u32>,
    seat_id: Option<u32>,
    keyboard_id: Option<u32>,
    lock_id: Option<u32>,
    /// `wl_output` global name -> bound `wl_output` object ID.
    outputs: HashMap<OutputId, u32>,
    /// `ext_session_lock_surface_v1` object ID -> surface tracking.
    lock_surfaces: HashMap<u32, LockSurfaceEntry>,
    /// Live `wl_buffer` IDs awaiting compositor `wl_buffer::release` destruction.
    live_buffers: HashSet<u32>,
    shift_held: bool,
    caps_lock: bool,
    ctrl_held: bool,
    current_status: LockVisualStatus,
}

impl WaylandLockBackend {
    /// Connect to the Wayland compositor via `$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY`.
    pub fn connect_env() -> Result<Self, String> {
        let display = std::env::var("WAYLAND_DISPLAY")
            .map_err(|_| "WAYLAND_DISPLAY is not set".to_owned())?;
        let sock_path = if display.starts_with('/') {
            PathBuf::from(display)
        } else {
            let runtime_dir = std::env::var("XDG_RUNTIME_DIR")
                .map_err(|_| "XDG_RUNTIME_DIR is not set".to_owned())?;
            PathBuf::from(runtime_dir).join(display)
        };
        let stream = UnixStream::connect(&sock_path)
            .map_err(|e| format!("connect({}): {e}", sock_path.display()))?;
        Ok(Self {
            stream,
            next_id: 2,
            rx_buf: Vec::with_capacity(4096),
            pending_events: VecDeque::new(),
            registry_id: 0,
            compositor_id: None,
            shm_id: None,
            lock_manager_id: None,
            seat_id: None,
            keyboard_id: None,
            lock_id: None,
            outputs: HashMap::new(),
            lock_surfaces: HashMap::new(),
            live_buffers: HashSet::new(),
            shift_held: false,
            caps_lock: false,
            ctrl_held: false,
            current_status: LockVisualStatus::Locking,
        })
    }

    fn alloc_id(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(2);
        id
    }

    fn send_raw(&mut self, bytes: &[u8]) -> Result<(), String> {
        self.stream
            .write_all(bytes)
            .and_then(|()| self.stream.flush())
            .map_err(|e| format!("Wayland write failed: {e}"))
    }

    fn pump_one_message(&mut self) -> Result<RawMessage, String> {
        loop {
            match decode_next_message(&self.rx_buf) {
                Ok(Some((msg, consumed))) => {
                    self.rx_buf.drain(..consumed);
                    return Ok(msg);
                }
                Ok(None) => {
                    recv_wayland_chunk(&self.stream, &mut self.rx_buf)?;
                }
                Err(e) => return Err(e.to_string()),
            }
        }
    }

    fn roundtrip(&mut self) -> Result<(), String> {
        let cb_id = self.alloc_id();
        self.send_raw(&wayland_wire::req_display_sync(cb_id))?;
        loop {
            let msg = self.pump_one_message()?;
            if msg.object_id == cb_id && msg.opcode == opcodes::CALLBACK_EVENT_DONE {
                return Ok(());
            }
            self.dispatch_message(msg)?;
        }
    }

    fn commit_lock_buffer(&mut self, surface_id: u32, width: u32, height: u32) -> Result<(), String> {
        let shm_id = self
            .shm_id
            .ok_or_else(|| "wl_shm not bound".to_owned())?;
        let w = width.max(1);
        let h = height.max(1);
        let (fd, size) = create_lock_shm_fd(w, h, self.current_status)?;
        let pool_id = self.alloc_id();
        let buf_id = self.alloc_id();

        let create_pool = wayland_wire::req_shm_create_pool(shm_id, pool_id, size);
        send_with_fd(&self.stream, &create_pool, fd.as_raw_fd())?;
        drop(fd);

        let stride = (w as i32) * 4;
        self.send_raw(&wayland_wire::req_shm_pool_create_buffer(
            pool_id,
            buf_id,
            0,
            w as i32,
            h as i32,
            stride,
            WL_SHM_FORMAT_ARGB8888,
        ))?;
        self.live_buffers.insert(buf_id);
        self.send_raw(&wayland_wire::req_shm_pool_destroy(pool_id))?;
        self.send_raw(&wayland_wire::req_surface_attach(surface_id, buf_id, 0, 0))?;
        self.send_raw(&wayland_wire::req_surface_damage_buffer(
            surface_id, 0, 0, w as i32, h as i32,
        ))?;
        self.send_raw(&wayland_wire::req_surface_commit(surface_id))?;
        Ok(())
    }

    fn dispatch_message(&mut self, msg: RawMessage) -> Result<(), String> {
        if msg.object_id == WL_DISPLAY_ID {
            if msg.opcode == opcodes::DISPLAY_EVENT_ERROR {
                let mut r = PayloadReader::new(&msg.payload);
                let obj = r.read_u32().unwrap_or(0);
                let code = r.read_u32().unwrap_or(0);
                let text = r.read_string().unwrap_or_default();
                return Err(format!("wl_display::error(obj={obj}, code={code}): {text}"));
            }
            return Ok(());
        }

        if msg.object_id == self.registry_id {
            let mut r = PayloadReader::new(&msg.payload);
            if msg.opcode == opcodes::REGISTRY_EVENT_GLOBAL {
                let name = r.read_u32().map_err(|e| e.to_string())?;
                let iface = r.read_string().map_err(|e| e.to_string())?;
                let version = r.read_u32().map_err(|e| e.to_string())?;
                match iface.as_str() {
                    "wl_compositor" if self.compositor_id.is_none() => {
                        let id = self.alloc_id();
                        let frame = wayland_wire::req_registry_bind(
                            self.registry_id,
                            name,
                            &iface,
                            version.min(4),
                            id,
                        )
                        .map_err(|e| e.to_string())?;
                        self.send_raw(&frame)?;
                        self.compositor_id = Some(id);
                    }
                    "wl_shm" if self.shm_id.is_none() => {
                        let id = self.alloc_id();
                        let frame = wayland_wire::req_registry_bind(
                            self.registry_id,
                            name,
                            &iface,
                            1,
                            id,
                        )
                        .map_err(|e| e.to_string())?;
                        self.send_raw(&frame)?;
                        self.shm_id = Some(id);
                    }
                    "ext_session_lock_manager_v1" if self.lock_manager_id.is_none() => {
                        let id = self.alloc_id();
                        let frame = wayland_wire::req_registry_bind(
                            self.registry_id,
                            name,
                            &iface,
                            1,
                            id,
                        )
                        .map_err(|e| e.to_string())?;
                        self.send_raw(&frame)?;
                        self.lock_manager_id = Some(id);
                    }
                    "wl_seat" if self.seat_id.is_none() => {
                        let id = self.alloc_id();
                        let frame = wayland_wire::req_registry_bind(
                            self.registry_id,
                            name,
                            &iface,
                            version.min(5),
                            id,
                        )
                        .map_err(|e| e.to_string())?;
                        self.send_raw(&frame)?;
                        self.seat_id = Some(id);
                    }
                    "wl_output" => {
                        let id = self.alloc_id();
                        let frame = wayland_wire::req_registry_bind(
                            self.registry_id,
                            name,
                            &iface,
                            version.min(4),
                            id,
                        )
                        .map_err(|e| e.to_string())?;
                        self.send_raw(&frame)?;
                        self.outputs.insert(name, id);
                        if self.lock_id.is_some() {
                            self.pending_events.push_back(LockEvent::OutputAdded(name));
                        }
                    }
                    _ => {}
                }
            } else if msg.opcode == opcodes::REGISTRY_EVENT_GLOBAL_REMOVE {
                let name = r.read_u32().map_err(|e| e.to_string())?;
                if self.outputs.remove(&name).is_some() {
                    self.pending_events.push_back(LockEvent::OutputRemoved(name));
                }
            }
            return Ok(());
        }

        if Some(msg.object_id) == self.seat_id && msg.opcode == opcodes::SEAT_EVENT_CAPABILITIES {
            let mut r = PayloadReader::new(&msg.payload);
            let caps = r.read_u32().map_err(|e| e.to_string())?;
            if (caps & opcodes::SEAT_CAPABILITY_KEYBOARD) != 0 && self.keyboard_id.is_none() {
                let kb_id = self.alloc_id();
                self.send_raw(&wayland_wire::req_seat_get_keyboard(msg.object_id, kb_id))?;
                self.keyboard_id = Some(kb_id);
            }
            return Ok(());
        }

        if Some(msg.object_id) == self.lock_id {
            match msg.opcode {
                opcodes::LOCK_EVENT_LOCKED => {
                    self.pending_events.push_back(LockEvent::Locked);
                }
                opcodes::LOCK_EVENT_FINISHED => {
                    self.pending_events.push_back(LockEvent::Finished);
                }
                _ => {}
            }
            return Ok(());
        }

        if self.live_buffers.contains(&msg.object_id) {
            if msg.opcode == opcodes::BUFFER_EVENT_RELEASE {
                self.live_buffers.remove(&msg.object_id);
                let _ = self.send_raw(&wayland_wire::req_buffer_destroy(msg.object_id));
            }
            return Ok(());
        }

        if self.lock_surfaces.contains_key(&msg.object_id) {
            if msg.opcode == opcodes::LOCK_SURFACE_EVENT_CONFIGURE {
                let mut r = PayloadReader::new(&msg.payload);
                let serial = r.read_u32().map_err(|e| e.to_string())?;
                let width = r.read_u32().map_err(|e| e.to_string())?;
                let height = r.read_u32().map_err(|e| e.to_string())?;
                let surface_id = {
                    let entry = self
                        .lock_surfaces
                        .get_mut(&msg.object_id)
                        .expect("checked contains_key");
                    entry.width = width;
                    entry.height = height;
                    entry.configured = true;
                    entry.wl_surface_id
                };
                self.send_raw(&wayland_wire::req_lock_surface_ack_configure(
                    msg.object_id,
                    serial,
                ))?;
                if let Err(e) = self.commit_lock_buffer(surface_id, width, height) {
                    self.pending_events
                        .push_back(LockEvent::SurfaceFailure(e));
                }
            }
            return Ok(());
        }

        if Some(msg.object_id) == self.keyboard_id {
            if msg.opcode == opcodes::KEYBOARD_EVENT_KEY {
                let mut r = PayloadReader::new(&msg.payload);
                let _serial = r.read_u32().map_err(|e| e.to_string())?;
                let _time = r.read_u32().map_err(|e| e.to_string())?;
                let keycode = r.read_u32().map_err(|e| e.to_string())?;
                let state = r.read_u32().map_err(|e| e.to_string())?;
                match map_evdev_key_with_mods(
                    keycode,
                    state == 1,
                    self.shift_held,
                    self.caps_lock,
                    self.ctrl_held,
                ) {
                    EvdevKeyAction::ShiftDown => self.shift_held = true,
                    EvdevKeyAction::ShiftUp => self.shift_held = false,
                    EvdevKeyAction::Char(c) => {
                        self.pending_events.push_back(LockEvent::InputChar(c));
                    }
                    EvdevKeyAction::Backspace => {
                        self.pending_events.push_back(LockEvent::InputBackspace);
                    }
                    EvdevKeyAction::Clear => {
                        self.pending_events.push_back(LockEvent::InputClear);
                    }
                    EvdevKeyAction::Submit => {
                        self.pending_events.push_back(LockEvent::InputSubmit);
                    }
                    EvdevKeyAction::Ignore => {}
                }
            } else if msg.opcode == opcodes::KEYBOARD_EVENT_MODIFIERS {
                let mut r = PayloadReader::new(&msg.payload);
                let _serial = r.read_u32().map_err(|e| e.to_string())?;
                let depressed = r.read_u32().map_err(|e| e.to_string())?;
                let _latched = r.read_u32().unwrap_or(0);
                let locked = r.read_u32().unwrap_or(0);
                // XKB modifier masks: bit 0 = Shift, bit 1 = CapsLock, bit 2 = Control.
                self.shift_held = (depressed & 1) != 0;
                self.caps_lock = (locked & 2) != 0;
                self.ctrl_held = (depressed & 4) != 0;
            }
        }

        Ok(())
    }
}

impl LockBackend for WaylandLockBackend {
    fn start_lock(&mut self) -> Result<Vec<OutputId>, String> {
        let reg_id = self.alloc_id();
        self.registry_id = reg_id;
        self.send_raw(&wayland_wire::req_display_get_registry(reg_id))?;
        self.roundtrip()?;
        // Second roundtrip collects seat capabilities and output globals.
        self.roundtrip()?;

        let manager_id = self.lock_manager_id.ok_or_else(|| {
            "compositor does not advertise ext_session_lock_manager_v1".to_owned()
        })?;
        if self.compositor_id.is_none() || self.shm_id.is_none() {
            return Err("compositor missing wl_compositor or wl_shm".to_owned());
        }

        let lock_id = self.alloc_id();
        self.send_raw(&wayland_wire::req_lock_manager_lock(manager_id, lock_id))?;
        self.lock_id = Some(lock_id);

        let output_globals: Vec<OutputId> = self.outputs.keys().copied().collect();
        for output_global in &output_globals {
            self.attach_output_surface(*output_global)?;
        }
        Ok(output_globals)
    }

    fn attach_output_surface(&mut self, output: OutputId) -> Result<(), String> {
        let compositor_id = self
            .compositor_id
            .ok_or_else(|| "wl_compositor not bound".to_owned())?;
        let lock_id = self
            .lock_id
            .ok_or_else(|| "ext_session_lock_v1 not created".to_owned())?;
        let wl_output_id = *self
            .outputs
            .get(&output)
            .ok_or_else(|| format!("unknown wl_output global {output}"))?;

        let surface_id = self.alloc_id();
        let lock_surface_id = self.alloc_id();
        self.send_raw(&wayland_wire::req_compositor_create_surface(
            compositor_id,
            surface_id,
        ))?;
        self.send_raw(&wayland_wire::req_lock_get_surface(
            lock_id,
            lock_surface_id,
            surface_id,
            wl_output_id,
        ))?;
        self.lock_surfaces.insert(
            lock_surface_id,
            LockSurfaceEntry {
                wl_surface_id: surface_id,
                width: 0,
                height: 0,
                configured: false,
            },
        );
        Ok(())
    }

    fn render_status(&mut self, status: LockVisualStatus) -> Result<(), String> {
        self.current_status = status;
        let surfaces: Vec<(u32, u32, u32)> = self
            .lock_surfaces
            .values()
            .filter(|s| s.configured && s.width > 0 && s.height > 0)
            .map(|s| (s.wl_surface_id, s.width, s.height))
            .collect();
        for (surface_id, w, h) in surfaces {
            self.commit_lock_buffer(surface_id, w, h)?;
        }
        Ok(())
    }

    fn unlock_and_destroy(&mut self) -> Result<(), String> {
        if let Some(lock_id) = self.lock_id.take() {
            self.send_raw(&wayland_wire::req_lock_unlock_and_destroy(lock_id))?;
            let entries: Vec<(u32, u32)> = self
                .lock_surfaces
                .drain()
                .map(|(ls_id, entry)| (ls_id, entry.wl_surface_id))
                .collect();
            for (ls_id, surf_id) in entries {
                let _ = self.send_raw(&wayland_wire::req_lock_surface_destroy(ls_id));
                let _ = self.send_raw(&wayland_wire::req_surface_destroy(surf_id));
            }
            let buf_ids: Vec<u32> = self.live_buffers.drain().collect();
            for buf_id in buf_ids {
                let _ = self.send_raw(&wayland_wire::req_buffer_destroy(buf_id));
            }
            self.roundtrip()?;
        }
        Ok(())
    }

    fn next_event(&mut self) -> Result<LockEvent, String> {
        loop {
            if let Some(ev) = self.pending_events.pop_front() {
                return Ok(ev);
            }
            let msg = self.pump_one_message()?;
            self.dispatch_message(msg)?;
        }
    }

    fn on_locked_confirmed(&mut self) {
        sd_notify_ready();
    }
}

/// Read a single CRLF-terminated SASL line byte-by-byte so we never over-read
/// into subsequent binary D-Bus frames after `BEGIN\r\n`.
fn read_sasl_line(stream: &mut UnixStream) -> Result<String, String> {
    use std::io::Read;
    let mut line = Vec::with_capacity(128);
    let mut byte = [0u8; 1];
    loop {
        let n = stream
            .read(&mut byte)
            .map_err(|e| format!("D-Bus SASL read failed: {e}"))?;
        if n == 0 {
            return Err("D-Bus SASL EOF before newline".to_owned());
        }
        line.push(byte[0]);
        if byte[0] == b'\n' {
            break;
        }
        if line.len() > 1024 {
            return Err("D-Bus SASL reply line exceeded 1024 bytes".to_owned());
        }
    }
    String::from_utf8(line).map_err(|_| "non-UTF-8 D-Bus SASL line".to_owned())
}

/// Receive bytes and any `SCM_RIGHTS` file descriptors from the system D-Bus Unix socket.
fn recv_dbus_chunk(
    stream: &UnixStream,
    out_bytes: &mut Vec<u8>,
    out_fds: &mut VecDeque<OwnedFd>,
) -> Result<usize, String> {
    let mut data_buf = [0u8; 4096];
    let mut cmsg_buf = AlignedCmsgBuf::<256>::zeroed();
    let mut iov = libc::iovec {
        iov_base: data_buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: data_buf.len(),
    };
    let (n, msg) = loop {
        // SAFETY: POD `msghdr` initialized with `cmsghdr`-aligned stack buffers valid for `recvmsg`.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.as_mut_ptr();
        msg.msg_controllen = cmsg_buf.len() as _;

        // SAFETY: `stream` is open; `msg` buffers are valid and writable.
        let n = unsafe { libc::recvmsg(stream.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("D-Bus recvmsg failed: {err}"));
        }
        break (n, msg);
    };
    if n == 0 {
        return Err("system D-Bus connection closed (EOF)".to_owned());
    }

    // SAFETY: Walk ancillary `SCM_RIGHTS` messages and wrap each received FD in `OwnedFd`.
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let data_ptr = libc::CMSG_DATA(cmsg);
                let header_len = libc::CMSG_LEN(0) as usize;
                let total_len = (*cmsg).cmsg_len as usize;
                if total_len >= header_len {
                    let payload_bytes = total_len - header_len;
                    let fd_count = payload_bytes / std::mem::size_of::<RawFd>();
                    for i in 0..fd_count {
                        let mut raw_fd: RawFd = -1;
                        std::ptr::copy_nonoverlapping(
                            data_ptr.add(i * std::mem::size_of::<RawFd>()),
                            &mut raw_fd as *mut RawFd as *mut u8,
                            std::mem::size_of::<RawFd>(),
                        );
                        if raw_fd >= 0 {
                            out_fds.push_back(OwnedFd::from_raw_fd(raw_fd));
                        }
                    }
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }

    let count = n as usize;
    out_bytes.extend_from_slice(&data_buf[..count]);
    Ok(count)
}

/// Pure-Rust Linux system D-Bus backend for `nullg-login sleep-guard`.
pub struct LinuxDbusSleepGuardBackend {
    stream: UnixStream,
    next_serial: u32,
    rx_bytes: Vec<u8>,
    rx_fds: VecDeque<OwnedFd>,
    pending_signals: VecDeque<LogindSignal>,
}

impl LinuxDbusSleepGuardBackend {
    /// Connect to `sock_path` (default `/run/dbus/system_bus_socket`), authenticate
    /// via SASL `EXTERNAL` + `NEGOTIATE_UNIX_FD`, register with `org.freedesktop.DBus`,
    /// and subscribe to `PrepareForSleep` and `Session::Lock`.
    pub fn connect(sock_path: &str) -> Result<Self, String> {
        let mut stream = UnixStream::connect(sock_path)
            .map_err(|e| format!("connect({sock_path}): {e}"))?;

        // SAFETY: `geteuid` is an always-safe POSIX process query.
        let uid = unsafe { libc::geteuid() };
        stream
            .write_all(&dbus_wire::encode_sasl_external(uid))
            .and_then(|()| stream.flush())
            .map_err(|e| format!("D-Bus AUTH EXTERNAL write failed: {e}"))?;
        let auth_reply = read_sasl_line(&mut stream)?;
        if !auth_reply.starts_with("OK ") {
            return Err(format!(
                "D-Bus SASL EXTERNAL rejected: {}",
                auth_reply.trim()
            ));
        }

        stream
            .write_all(b"NEGOTIATE_UNIX_FD\r\n")
            .and_then(|()| stream.flush())
            .map_err(|e| format!("D-Bus NEGOTIATE_UNIX_FD write failed: {e}"))?;
        let fd_reply = read_sasl_line(&mut stream)?;
        if !fd_reply.starts_with("AGREE_UNIX_FD") {
            return Err(format!(
                "D-Bus UNIX_FD negotiation rejected: {}",
                fd_reply.trim()
            ));
        }

        stream
            .write_all(b"BEGIN\r\n")
            .and_then(|()| stream.flush())
            .map_err(|e| format!("D-Bus BEGIN write failed: {e}"))?;

        let mut backend = Self {
            stream,
            next_serial: 1,
            rx_bytes: Vec::with_capacity(4096),
            rx_fds: VecDeque::new(),
            pending_signals: VecDeque::new(),
        };

        let hello_serial = backend.alloc_serial();
        backend.send_raw(&dbus_wire::encode_hello(hello_serial))?;
        let _ = backend.wait_for_reply(hello_serial)?;

        let m1 = backend.alloc_serial();
        backend.send_raw(&dbus_wire::encode_add_match(m1, MATCH_PREPARE_FOR_SLEEP))?;
        let _ = backend.wait_for_reply(m1)?;

        let m2 = backend.alloc_serial();
        backend.send_raw(&dbus_wire::encode_add_match(m2, MATCH_SESSION_LOCK))?;
        let _ = backend.wait_for_reply(m2)?;

        Ok(backend)
    }

    fn alloc_serial(&mut self) -> u32 {
        let s = self.next_serial;
        self.next_serial = self.next_serial.wrapping_add(1).max(1);
        s
    }

    fn send_raw(&mut self, bytes: &[u8]) -> Result<(), String> {
        self.stream
            .write_all(bytes)
            .and_then(|()| self.stream.flush())
            .map_err(|e| format!("D-Bus write failed: {e}"))
    }

    fn pump_one_message(&mut self) -> Result<(DbusMessage, Vec<OwnedFd>), String> {
        loop {
            match decode_dbus_message(&self.rx_bytes) {
                Ok(Some((msg, consumed))) => {
                    self.rx_bytes.drain(..consumed);
                    let mut msg_fds = Vec::with_capacity(msg.unix_fds as usize);
                    for _ in 0..msg.unix_fds {
                        if let Some(fd) = self.rx_fds.pop_front() {
                            msg_fds.push(fd);
                        }
                    }
                    return Ok((msg, msg_fds));
                }
                Ok(None) => {
                    recv_dbus_chunk(&self.stream, &mut self.rx_bytes, &mut self.rx_fds)?;
                }
                Err(e) => return Err(e.to_string()),
            }
        }
    }

    fn queue_if_signal(&mut self, msg: &DbusMessage) {
        if msg.msg_type != MSG_SIGNAL {
            return;
        }
        match (msg.interface.as_deref(), msg.member.as_deref()) {
            (Some("org.freedesktop.login1.Manager"), Some("PrepareForSleep")) => {
                if let Ok(active) = msg.body_bool() {
                    self.pending_signals
                        .push_back(LogindSignal::PrepareForSleep(active));
                }
            }
            (Some("org.freedesktop.login1.Session"), Some("Lock")) => {
                self.pending_signals.push_back(LogindSignal::SessionLock);
            }
            _ => {}
        }
    }

    fn wait_for_reply(&mut self, expected_serial: u32) -> Result<(DbusMessage, Vec<OwnedFd>), String> {
        loop {
            let (msg, fds) = self.pump_one_message()?;
            if msg.reply_serial == Some(expected_serial) {
                if msg.msg_type == MSG_ERROR {
                    let err_name = msg.error_name.as_deref().unwrap_or("unknown");
                    let detail = msg.body_string().unwrap_or_default();
                    return Err(format!("D-Bus error {err_name}: {detail}"));
                }
                if msg.msg_type == MSG_METHOD_RETURN {
                    return Ok((msg, fds));
                }
            }
            self.queue_if_signal(&msg);
        }
    }
}

impl SleepGuardBackend for LinuxDbusSleepGuardBackend {
    type Inhibitor = OwnedFd;

    fn acquire_sleep_inhibitor(&mut self) -> Result<Self::Inhibitor, String> {
        let serial = self.alloc_serial();
        let frame = dbus_wire::encode_inhibit_sleep(
            serial,
            "NullG Sleep Guard",
            "Lock Wayland session via ext_session_lock_v1 before sleep",
        );
        self.send_raw(&frame)?;
        let (reply, mut fds) = self.wait_for_reply(serial)?;
        let idx = reply.body_u32().map_err(|e| e.to_string())? as usize;
        if idx >= fds.len() {
            return Err(format!(
                "logind Inhibit reply referenced fd index {idx} but only {} fd(s) received",
                fds.len()
            ));
        }
        Ok(fds.swap_remove(idx))
    }

    fn release_sleep_inhibitor(&mut self, handle: Self::Inhibitor) {
        drop(handle);
    }

    fn is_lock_active(&self) -> bool {
        std::process::Command::new("/usr/bin/systemctl")
            .args(["--user", "is-active", "--quiet", "nullg-lock.service"])
            .status()
            .is_ok_and(|s| s.success())
    }

    fn start_lock_and_wait_ready(&mut self, timeout_secs: u32) -> Result<bool, String> {
        let mut child = std::process::Command::new("/usr/bin/systemctl")
            .args(["--user", "start", "nullg-lock.service"])
            .spawn()
            .map_err(|e| format!("failed to spawn systemctl --user start nullg-lock.service: {e}"))?;

        let deadline =
            std::time::Instant::now() + std::time::Duration::from_secs(u64::from(timeout_secs));
        loop {
            match child.try_wait() {
                Ok(Some(status)) => return Ok(status.success() && self.is_lock_active()),
                Ok(None) => {
                    if std::time::Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Ok(false);
                    }
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("systemctl wait failed: {e}"));
                }
            }
        }
    }

    fn next_signal(&mut self) -> Result<LogindSignal, String> {
        loop {
            if let Some(sig) = self.pending_signals.pop_front() {
                return Ok(sig);
            }
            let (msg, _fds) = self.pump_one_message()?;
            self.queue_if_signal(&msg);
        }
    }

    fn on_ready(&mut self) {
        sd_notify_ready();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aligned_cmsg_buf_satisfies_cmsghdr_alignment_and_capacity() {
        let req_align = std::mem::align_of::<libc::cmsghdr>();
        assert!(std::mem::align_of::<AlignedCmsgBuf<64>>() >= req_align);
        assert!(std::mem::align_of::<AlignedCmsgBuf<256>>() >= req_align);

        let mut tx = AlignedCmsgBuf::<64>::zeroed();
        let mut rx = AlignedCmsgBuf::<256>::zeroed();
        assert_eq!((tx.as_mut_ptr() as usize) % req_align, 0);
        assert_eq!((rx.as_mut_ptr() as usize) % req_align, 0);

        // SAFETY: `CMSG_SPACE` is a pure size calculation for one `RawFd`.
        let cmsg_space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize;
        assert!(cmsg_space <= tx.len());
    }

    #[test]
    fn send_with_fd_and_recv_wayland_chunk_roundtrip_aligned() {
        let (tx, rx) = UnixStream::pair().expect("UnixStream::pair");
        let (payload_a, _payload_b) = UnixStream::pair().expect("fd pair");
        send_with_fd(&tx, b"nullg-cmsg", payload_a.as_raw_fd()).expect("send_with_fd");

        let mut received = Vec::new();
        let n = recv_wayland_chunk(&rx, &mut received).expect("recv_wayland_chunk");
        assert_eq!(n, b"nullg-cmsg".len());
        assert_eq!(received, b"nullg-cmsg");
    }
}
