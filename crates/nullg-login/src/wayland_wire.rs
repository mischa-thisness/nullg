//! Pure-Rust Wayland wire protocol codec for `ext_session_lock_v1`.
//!
//! Implements the exact binary wire framing (`object_id: u32`, `(size<<16)|opcode: u32`,
//! 4-byte aligned arguments) for `wl_display`, `wl_registry`, `wl_compositor`,
//! `wl_shm`, `wl_shm_pool`, `wl_surface`, `wl_output`, `wl_seat`, `wl_keyboard`,
//! `ext_session_lock_manager_v1`, `ext_session_lock_v1`, and
//! `ext_session_lock_surface_v1`.
//!
//! Zero C library dependencies -> cross-compiles cleanly to `aarch64-unknown-linux-gnu`
//! without target `libwayland-client.so` headers and unit-tests cleanly on any host.

use core::fmt;

/// Fixed object ID of `wl_display`.
pub const WL_DISPLAY_ID: u32 = 1;

/// `wl_shm` ARGB8888 pixel format constant.
pub const WL_SHM_FORMAT_ARGB8888: u32 = 0;

/// Maximum Wayland message size accepted by the wire decoder (64 KiB).
pub const MAX_WAYLAND_MSG_BYTES: usize = 64 * 1024;

/// Wayland wire opcodes used by the fail-closed session lockscreen.
pub mod opcodes {
    // wl_display
    pub const DISPLAY_SYNC: u16 = 0;
    pub const DISPLAY_GET_REGISTRY: u16 = 1;
    pub const DISPLAY_EVENT_ERROR: u16 = 0;
    pub const DISPLAY_EVENT_DELETE_ID: u16 = 1;

    // wl_callback
    pub const CALLBACK_EVENT_DONE: u16 = 0;

    // wl_registry
    pub const REGISTRY_BIND: u16 = 0;
    pub const REGISTRY_EVENT_GLOBAL: u16 = 0;
    pub const REGISTRY_EVENT_GLOBAL_REMOVE: u16 = 1;

    // wl_compositor
    pub const COMPOSITOR_CREATE_SURFACE: u16 = 0;

    // wl_shm
    pub const SHM_CREATE_POOL: u16 = 0;

    // wl_shm_pool
    pub const SHM_POOL_CREATE_BUFFER: u16 = 0;
    pub const SHM_POOL_DESTROY: u16 = 1;

    // wl_buffer
    pub const BUFFER_DESTROY: u16 = 0;
    pub const BUFFER_EVENT_RELEASE: u16 = 0;

    // wl_surface
    pub const SURFACE_DESTROY: u16 = 0;
    pub const SURFACE_ATTACH: u16 = 1;
    pub const SURFACE_COMMIT: u16 = 6;
    pub const SURFACE_DAMAGE_BUFFER: u16 = 9;

    // wl_seat
    pub const SEAT_GET_KEYBOARD: u16 = 1;
    pub const SEAT_EVENT_CAPABILITIES: u16 = 0;
    pub const SEAT_CAPABILITY_KEYBOARD: u32 = 2;

    // wl_keyboard
    pub const KEYBOARD_RELEASE: u16 = 0;
    pub const KEYBOARD_EVENT_KEY: u16 = 3;
    pub const KEYBOARD_EVENT_MODIFIERS: u16 = 4;

    // ext_session_lock_manager_v1
    pub const LOCK_MANAGER_DESTROY: u16 = 0;
    pub const LOCK_MANAGER_LOCK: u16 = 1;

    // ext_session_lock_v1
    pub const LOCK_DESTROY: u16 = 0;
    pub const LOCK_GET_LOCK_SURFACE: u16 = 1;
    pub const LOCK_UNLOCK_AND_DESTROY: u16 = 2;
    pub const LOCK_EVENT_LOCKED: u16 = 0;
    pub const LOCK_EVENT_FINISHED: u16 = 1;

    // ext_session_lock_surface_v1
    pub const LOCK_SURFACE_DESTROY: u16 = 0;
    pub const LOCK_SURFACE_ACK_CONFIGURE: u16 = 1;
    pub const LOCK_SURFACE_EVENT_CONFIGURE: u16 = 0;
}

/// Wire protocol framing or decoding error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    /// Header declared a message shorter than 8 bytes or unaligned to 4 bytes.
    InvalidHeaderSize(usize),
    /// Message exceeds `MAX_WAYLAND_MSG_BYTES`.
    MessageTooLarge(usize),
    /// Buffer ended before all bytes of the message/field were read.
    Truncated,
    /// Invalid UTF-8 or missing trailing NUL byte in a Wayland wire string.
    InvalidString,
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHeaderSize(n) => write!(f, "invalid Wayland message size {n}"),
            Self::MessageTooLarge(n) => write!(f, "Wayland message size {n} exceeds limit"),
            Self::Truncated => f.write_str("truncated Wayland wire message"),
            Self::InvalidString => f.write_str("invalid Wayland wire string"),
        }
    }
}

impl std::error::Error for WireError {}

/// A decoded raw Wayland wire message (header + 4-byte aligned payload).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawMessage {
    pub object_id: u32,
    pub opcode: u16,
    pub payload: Vec<u8>,
}

/// Encode a Wayland wire message header + payload.
#[allow(clippy::manual_is_multiple_of)]
pub fn encode_message(object_id: u32, opcode: u16, payload: &[u8]) -> Result<Vec<u8>, WireError> {
    if payload.len() % 4 != 0 {
        return Err(WireError::InvalidHeaderSize(8 + payload.len()));
    }
    let total = 8usize
        .checked_add(payload.len())
        .ok_or(WireError::MessageTooLarge(usize::MAX))?;
    if total > MAX_WAYLAND_MSG_BYTES || total > u16::MAX as usize {
        return Err(WireError::MessageTooLarge(total));
    }
    let size_and_op: u32 = ((total as u32) << 16) | u32::from(opcode);
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&object_id.to_ne_bytes());
    out.extend_from_slice(&size_and_op.to_ne_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decode one message from the front of `buf`, returning `(message, bytes_consumed)`.
/// Returns `Ok(None)` when `buf` contains an incomplete prefix (need more bytes).
#[allow(clippy::manual_is_multiple_of)]
pub fn decode_next_message(buf: &[u8]) -> Result<Option<(RawMessage, usize)>, WireError> {
    if buf.len() < 8 {
        return Ok(None);
    }
    let object_id = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let word1 = u32::from_ne_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let size = (word1 >> 16) as usize;
    let opcode = (word1 & 0xFFFF) as u16;
    if size < 8 || size % 4 != 0 {
        return Err(WireError::InvalidHeaderSize(size));
    }
    if size > MAX_WAYLAND_MSG_BYTES {
        return Err(WireError::MessageTooLarge(size));
    }
    if buf.len() < size {
        return Ok(None);
    }
    let payload = buf[8..size].to_vec();
    Ok(Some((
        RawMessage {
            object_id,
            opcode,
            payload,
        },
        size,
    )))
}

/// Append a `u32` argument in native endian.
pub fn push_u32(buf: &mut Vec<u8>, val: u32) {
    buf.extend_from_slice(&val.to_ne_bytes());
}

/// Append an `i32` argument in native endian.
pub fn push_i32(buf: &mut Vec<u8>, val: i32) {
    buf.extend_from_slice(&val.to_ne_bytes());
}

/// Append a NUL-terminated, 4-byte-padded Wayland wire string.
#[allow(clippy::manual_is_multiple_of)]
pub fn push_string(buf: &mut Vec<u8>, s: &str) {
    let len_with_nul = (s.len() + 1) as u32;
    push_u32(buf, len_with_nul);
    buf.extend_from_slice(s.as_bytes());
    buf.push(0);
    while buf.len() % 4 != 0 {
        buf.push(0);
    }
}

/// Cursor for reading arguments from a `RawMessage::payload`.
pub struct PayloadReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> PayloadReader<'a> {
    #[must_use]
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn read_u32(&mut self) -> Result<u32, WireError> {
        if self.pos + 4 > self.buf.len() {
            return Err(WireError::Truncated);
        }
        let v = u32::from_ne_bytes([
            self.buf[self.pos],
            self.buf[self.pos + 1],
            self.buf[self.pos + 2],
            self.buf[self.pos + 3],
        ]);
        self.pos += 4;
        Ok(v)
    }

    pub fn read_string(&mut self) -> Result<String, WireError> {
        let len = self.read_u32()? as usize;
        if len == 0 {
            return Ok(String::new());
        }
        if len > MAX_WAYLAND_MSG_BYTES {
            return Err(WireError::Truncated);
        }
        let padded = len
            .checked_add(3)
            .map(|n| n & !3)
            .ok_or(WireError::Truncated)?;
        let end = self.pos.checked_add(padded).ok_or(WireError::Truncated)?;
        if end > self.buf.len() {
            return Err(WireError::Truncated);
        }
        let raw = &self.buf[self.pos..self.pos + len];
        self.pos = end;
        if *raw.last().unwrap_or(&1) != 0 {
            return Err(WireError::InvalidString);
        }
        let s = std::str::from_utf8(&raw[..len - 1]).map_err(|_| WireError::InvalidString)?;
        Ok(s.to_owned())
    }
}

// --- Typed request encoders ---

pub fn req_display_sync(callback_id: u32) -> Vec<u8> {
    let mut p = Vec::with_capacity(4);
    push_u32(&mut p, callback_id);
    encode_message(WL_DISPLAY_ID, opcodes::DISPLAY_SYNC, &p).expect("fixed 12-byte frame")
}

pub fn req_display_get_registry(registry_id: u32) -> Vec<u8> {
    let mut p = Vec::with_capacity(4);
    push_u32(&mut p, registry_id);
    encode_message(WL_DISPLAY_ID, opcodes::DISPLAY_GET_REGISTRY, &p).expect("fixed 12-byte frame")
}

pub fn req_registry_bind(
    registry_id: u32,
    global_name: u32,
    interface: &str,
    version: u32,
    new_id: u32,
) -> Result<Vec<u8>, WireError> {
    let mut p = Vec::with_capacity(24 + interface.len());
    push_u32(&mut p, global_name);
    push_string(&mut p, interface);
    push_u32(&mut p, version);
    push_u32(&mut p, new_id);
    encode_message(registry_id, opcodes::REGISTRY_BIND, &p)
}

pub fn req_compositor_create_surface(compositor_id: u32, surface_id: u32) -> Vec<u8> {
    let mut p = Vec::with_capacity(4);
    push_u32(&mut p, surface_id);
    encode_message(compositor_id, opcodes::COMPOSITOR_CREATE_SURFACE, &p)
        .expect("fixed 12-byte frame")
}

pub fn req_shm_create_pool(shm_id: u32, pool_id: u32, size: i32) -> Vec<u8> {
    let mut p = Vec::with_capacity(8);
    push_u32(&mut p, pool_id);
    push_i32(&mut p, size);
    encode_message(shm_id, opcodes::SHM_CREATE_POOL, &p).expect("fixed 16-byte frame")
}

pub fn req_shm_pool_create_buffer(
    pool_id: u32,
    buffer_id: u32,
    offset: i32,
    width: i32,
    height: i32,
    stride: i32,
    format: u32,
) -> Vec<u8> {
    let mut p = Vec::with_capacity(24);
    push_u32(&mut p, buffer_id);
    push_i32(&mut p, offset);
    push_i32(&mut p, width);
    push_i32(&mut p, height);
    push_i32(&mut p, stride);
    push_u32(&mut p, format);
    encode_message(pool_id, opcodes::SHM_POOL_CREATE_BUFFER, &p).expect("fixed 32-byte frame")
}

pub fn req_shm_pool_destroy(pool_id: u32) -> Vec<u8> {
    encode_message(pool_id, opcodes::SHM_POOL_DESTROY, &[]).expect("fixed 8-byte frame")
}

pub fn req_buffer_destroy(buffer_id: u32) -> Vec<u8> {
    encode_message(buffer_id, opcodes::BUFFER_DESTROY, &[]).expect("fixed 8-byte frame")
}

pub fn req_surface_destroy(surface_id: u32) -> Vec<u8> {
    encode_message(surface_id, opcodes::SURFACE_DESTROY, &[]).expect("fixed 8-byte frame")
}

pub fn req_surface_attach(surface_id: u32, buffer_id: u32, x: i32, y: i32) -> Vec<u8> {
    let mut p = Vec::with_capacity(12);
    push_u32(&mut p, buffer_id);
    push_i32(&mut p, x);
    push_i32(&mut p, y);
    encode_message(surface_id, opcodes::SURFACE_ATTACH, &p).expect("fixed 20-byte frame")
}

pub fn req_surface_damage_buffer(
    surface_id: u32,
    x: i32,
    y: i32,
    width: i32,
    height: i32,
) -> Vec<u8> {
    let mut p = Vec::with_capacity(16);
    push_i32(&mut p, x);
    push_i32(&mut p, y);
    push_i32(&mut p, width);
    push_i32(&mut p, height);
    encode_message(surface_id, opcodes::SURFACE_DAMAGE_BUFFER, &p).expect("fixed 24-byte frame")
}

pub fn req_surface_commit(surface_id: u32) -> Vec<u8> {
    encode_message(surface_id, opcodes::SURFACE_COMMIT, &[]).expect("fixed 8-byte frame")
}

pub fn req_seat_get_keyboard(seat_id: u32, keyboard_id: u32) -> Vec<u8> {
    let mut p = Vec::with_capacity(4);
    push_u32(&mut p, keyboard_id);
    encode_message(seat_id, opcodes::SEAT_GET_KEYBOARD, &p).expect("fixed 12-byte frame")
}

pub fn req_lock_manager_lock(manager_id: u32, lock_id: u32) -> Vec<u8> {
    let mut p = Vec::with_capacity(4);
    push_u32(&mut p, lock_id);
    encode_message(manager_id, opcodes::LOCK_MANAGER_LOCK, &p).expect("fixed 12-byte frame")
}

pub fn req_lock_get_surface(
    lock_id: u32,
    lock_surface_id: u32,
    surface_id: u32,
    output_id: u32,
) -> Vec<u8> {
    let mut p = Vec::with_capacity(12);
    push_u32(&mut p, lock_surface_id);
    push_u32(&mut p, surface_id);
    push_u32(&mut p, output_id);
    encode_message(lock_id, opcodes::LOCK_GET_LOCK_SURFACE, &p).expect("fixed 20-byte frame")
}

pub fn req_lock_unlock_and_destroy(lock_id: u32) -> Vec<u8> {
    encode_message(lock_id, opcodes::LOCK_UNLOCK_AND_DESTROY, &[]).expect("fixed 8-byte frame")
}

pub fn req_lock_destroy(lock_id: u32) -> Vec<u8> {
    encode_message(lock_id, opcodes::LOCK_DESTROY, &[]).expect("fixed 8-byte frame")
}

pub fn req_lock_surface_destroy(lock_surface_id: u32) -> Vec<u8> {
    encode_message(lock_surface_id, opcodes::LOCK_SURFACE_DESTROY, &[]).expect("fixed 8-byte frame")
}

pub fn req_lock_surface_ack_configure(lock_surface_id: u32, serial: u32) -> Vec<u8> {
    let mut p = Vec::with_capacity(4);
    push_u32(&mut p, serial);
    encode_message(lock_surface_id, opcodes::LOCK_SURFACE_ACK_CONFIGURE, &p)
        .expect("fixed 12-byte frame")
}

/// Decoded key action from Linux evdev scancodes (US ANSI fallback for minimal
/// zero-C-dep `wl_keyboard` password entry).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvdevKeyAction {
    Char(char),
    Backspace,
    Submit,
    Clear,
    ShiftDown,
    ShiftUp,
    Ignore,
}

/// Map a Linux evdev keycode (`KEY_*` from `linux/input-event-codes.h`) and
/// press/release state (`pressed = true` when Wayland key state == 1) with
/// current Shift modifier state to a lockscreen input action.
#[must_use]
pub fn map_evdev_key(keycode: u32, pressed: bool, shift: bool) -> EvdevKeyAction {
    map_evdev_key_with_mods(keycode, pressed, shift, false, false)
}

/// Map a Linux evdev keycode with full Shift, CapsLock, and Ctrl modifier state.
///
/// Letters respect `shift ^ caps_lock`; digits and punctuation respect `shift`
/// only (standard US ANSI). `Ctrl+U` and `Ctrl+Backspace` emit `Clear`.
#[must_use]
pub fn map_evdev_key_with_mods(
    keycode: u32,
    pressed: bool,
    shift: bool,
    caps_lock: bool,
    ctrl: bool,
) -> EvdevKeyAction {
    // Left Shift (42) / Right Shift (54)
    if keycode == 42 || keycode == 54 {
        return if pressed {
            EvdevKeyAction::ShiftDown
        } else {
            EvdevKeyAction::ShiftUp
        };
    }
    if !pressed {
        return EvdevKeyAction::Ignore;
    }
    if ctrl {
        return match keycode {
            14 | 22 => EvdevKeyAction::Clear, // Ctrl+Backspace / Ctrl+U
            _ => EvdevKeyAction::Ignore,
        };
    }
    let alpha_upper = shift ^ caps_lock;
    match keycode {
        1 => EvdevKeyAction::Clear,        // KEY_ESC
        14 => EvdevKeyAction::Backspace,   // KEY_BACKSPACE
        28 | 96 => EvdevKeyAction::Submit, // KEY_ENTER / KEY_KPENTER
        57 => EvdevKeyAction::Char(' '),   // KEY_SPACE
        2 => EvdevKeyAction::Char(if shift { '!' } else { '1' }),
        3 => EvdevKeyAction::Char(if shift { '@' } else { '2' }),
        4 => EvdevKeyAction::Char(if shift { '#' } else { '3' }),
        5 => EvdevKeyAction::Char(if shift { '$' } else { '4' }),
        6 => EvdevKeyAction::Char(if shift { '%' } else { '5' }),
        7 => EvdevKeyAction::Char(if shift { '^' } else { '6' }),
        8 => EvdevKeyAction::Char(if shift { '&' } else { '7' }),
        9 => EvdevKeyAction::Char(if shift { '*' } else { '8' }),
        10 => EvdevKeyAction::Char(if shift { '(' } else { '9' }),
        11 => EvdevKeyAction::Char(if shift { ')' } else { '0' }),
        12 => EvdevKeyAction::Char(if shift { '_' } else { '-' }),
        13 => EvdevKeyAction::Char(if shift { '+' } else { '=' }),
        16 => EvdevKeyAction::Char(if alpha_upper { 'Q' } else { 'q' }),
        17 => EvdevKeyAction::Char(if alpha_upper { 'W' } else { 'w' }),
        18 => EvdevKeyAction::Char(if alpha_upper { 'E' } else { 'e' }),
        19 => EvdevKeyAction::Char(if alpha_upper { 'R' } else { 'r' }),
        20 => EvdevKeyAction::Char(if alpha_upper { 'T' } else { 't' }),
        21 => EvdevKeyAction::Char(if alpha_upper { 'Y' } else { 'y' }),
        22 => EvdevKeyAction::Char(if alpha_upper { 'U' } else { 'u' }),
        23 => EvdevKeyAction::Char(if alpha_upper { 'I' } else { 'i' }),
        24 => EvdevKeyAction::Char(if alpha_upper { 'O' } else { 'o' }),
        25 => EvdevKeyAction::Char(if alpha_upper { 'P' } else { 'p' }),
        26 => EvdevKeyAction::Char(if shift { '{' } else { '[' }),
        27 => EvdevKeyAction::Char(if shift { '}' } else { ']' }),
        30 => EvdevKeyAction::Char(if alpha_upper { 'A' } else { 'a' }),
        31 => EvdevKeyAction::Char(if alpha_upper { 'S' } else { 's' }),
        32 => EvdevKeyAction::Char(if alpha_upper { 'D' } else { 'd' }),
        33 => EvdevKeyAction::Char(if alpha_upper { 'F' } else { 'f' }),
        34 => EvdevKeyAction::Char(if alpha_upper { 'G' } else { 'g' }),
        35 => EvdevKeyAction::Char(if alpha_upper { 'H' } else { 'h' }),
        36 => EvdevKeyAction::Char(if alpha_upper { 'J' } else { 'j' }),
        37 => EvdevKeyAction::Char(if alpha_upper { 'K' } else { 'k' }),
        38 => EvdevKeyAction::Char(if alpha_upper { 'L' } else { 'l' }),
        39 => EvdevKeyAction::Char(if shift { ':' } else { ';' }),
        40 => EvdevKeyAction::Char(if shift { '"' } else { '\'' }),
        41 => EvdevKeyAction::Char(if shift { '~' } else { '`' }),
        43 => EvdevKeyAction::Char(if shift { '|' } else { '\\' }),
        44 => EvdevKeyAction::Char(if alpha_upper { 'Z' } else { 'z' }),
        45 => EvdevKeyAction::Char(if alpha_upper { 'X' } else { 'x' }),
        46 => EvdevKeyAction::Char(if alpha_upper { 'C' } else { 'c' }),
        47 => EvdevKeyAction::Char(if alpha_upper { 'V' } else { 'v' }),
        48 => EvdevKeyAction::Char(if alpha_upper { 'B' } else { 'b' }),
        49 => EvdevKeyAction::Char(if alpha_upper { 'N' } else { 'n' }),
        50 => EvdevKeyAction::Char(if alpha_upper { 'M' } else { 'm' }),
        51 => EvdevKeyAction::Char(if shift { '<' } else { ',' }),
        52 => EvdevKeyAction::Char(if shift { '>' } else { '.' }),
        53 => EvdevKeyAction::Char(if shift { '?' } else { '/' }),
        _ => EvdevKeyAction::Ignore,
    }
}
