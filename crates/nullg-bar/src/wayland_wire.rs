//! Pure-Rust Wayland wire protocol codec for `zwlr_layer_shell_v1` (`#[forbid(unsafe_code)]`).
//!
//! Zero C `libwayland-client` dependencies — encodes and decodes exact Wayland
//! binary framing (`object_id: u32`, `(size << 16) | opcode: u32`, 4-byte aligned
//! arguments) for `wl_display`, `wl_registry`, `wl_compositor`, `wl_shm`,
//! `wl_shm_pool`, `wl_buffer`, `wl_surface` (`set_buffer_scale`, `damage_buffer`),
//! `wl_output` (v4 `scale`, `name`, `mode`, `done`), `wl_seat`, `wl_pointer`
//! (`enter`, `leave`, `motion`, `button`, `axis`), `wl_keyboard` (`key`),
//! `zwlr_layer_shell_v1`, and `zwlr_layer_surface_v1`.

use core::fmt;

/// Fixed object ID of `wl_display`.
pub const WL_DISPLAY_ID: u32 = 1;

/// `wl_shm` ARGB8888 pixel format.
pub const WL_SHM_FORMAT_ARGB8888: u32 = 0;

/// Maximum Wayland wire message length accepted by the decoder (64 KiB).
pub const MAX_WAYLAND_MSG_BYTES: usize = 64 * 1024;

/// `zwlr_layer_shell_v1::layer` enum values.
pub mod layer {
    pub const BACKGROUND: u32 = 0;
    pub const BOTTOM: u32 = 1;
    pub const TOP: u32 = 2;
    pub const OVERLAY: u32 = 3;
}

/// `zwlr_layer_surface_v1::anchor` bitmask values.
pub mod anchor {
    pub const TOP: u32 = 1;
    pub const BOTTOM: u32 = 2;
    pub const LEFT: u32 = 4;
    pub const RIGHT: u32 = 8;
}

/// `zwlr_layer_surface_v1::keyboard_interactivity` enum values.
pub mod keyboard_interactivity {
    pub const NONE: u32 = 0;
    pub const EXCLUSIVE: u32 = 1;
    pub const ON_DEMAND: u32 = 2;
}

/// Linux evdev pointer button codes.
pub mod buttons {
    pub const BTN_LEFT: u32 = 0x110;
    pub const BTN_RIGHT: u32 = 0x111;
    pub const BTN_MIDDLE: u32 = 0x112;
    pub const STATE_RELEASED: u32 = 0;
    pub const STATE_PRESSED: u32 = 1;
}

/// Wayland wire opcodes used by `nullg-bar`.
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
    pub const SURFACE_SET_BUFFER_SCALE: u16 = 8;
    pub const SURFACE_DAMAGE_BUFFER: u16 = 9;

    // wl_output (v4)
    pub const OUTPUT_EVENT_GEOMETRY: u16 = 0;
    pub const OUTPUT_EVENT_MODE: u16 = 1;
    pub const OUTPUT_EVENT_DONE: u16 = 2;
    pub const OUTPUT_EVENT_SCALE: u16 = 3;
    pub const OUTPUT_EVENT_NAME: u16 = 4;

    // wl_seat
    pub const SEAT_GET_POINTER: u16 = 0;
    pub const SEAT_GET_KEYBOARD: u16 = 1;
    pub const SEAT_EVENT_CAPABILITIES: u16 = 0;
    pub const SEAT_CAPABILITY_POINTER: u32 = 1;
    pub const SEAT_CAPABILITY_KEYBOARD: u32 = 2;

    // wl_pointer
    pub const POINTER_RELEASE: u16 = 1;
    pub const POINTER_EVENT_ENTER: u16 = 0;
    pub const POINTER_EVENT_LEAVE: u16 = 1;
    pub const POINTER_EVENT_MOTION: u16 = 2;
    pub const POINTER_EVENT_BUTTON: u16 = 3;
    pub const POINTER_EVENT_AXIS: u16 = 4;
    pub const POINTER_EVENT_FRAME: u16 = 5;

    // wl_keyboard
    pub const KEYBOARD_RELEASE: u16 = 0;
    pub const KEYBOARD_EVENT_KEY: u16 = 3;

    // zwlr_layer_shell_v1
    pub const LAYER_SHELL_GET_LAYER_SURFACE: u16 = 0;
    pub const LAYER_SHELL_DESTROY: u16 = 1;

    // zwlr_layer_surface_v1
    pub const LAYER_SURFACE_SET_SIZE: u16 = 0;
    pub const LAYER_SURFACE_SET_ANCHOR: u16 = 1;
    pub const LAYER_SURFACE_SET_EXCLUSIVE_ZONE: u16 = 2;
    pub const LAYER_SURFACE_SET_MARGIN: u16 = 3;
    pub const LAYER_SURFACE_SET_KEYBOARD_INTERACTIVITY: u16 = 4;
    pub const LAYER_SURFACE_ACK_CONFIGURE: u16 = 6;
    pub const LAYER_SURFACE_DESTROY: u16 = 7;
    pub const LAYER_SURFACE_EVENT_CONFIGURE: u16 = 0;
    pub const LAYER_SURFACE_EVENT_CLOSED: u16 = 1;
}

/// Wire framing or decoding error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    InvalidHeaderSize(usize),
    MessageTooLarge(usize),
    Truncated,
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

/// A decoded raw Wayland wire message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawMessage {
    pub object_id: u32,
    pub opcode: u16,
    pub payload: Vec<u8>,
}

/// Encode a Wayland message header + 4-byte aligned payload.
#[must_use]
pub fn encode_message(object_id: u32, opcode: u16, payload: &[u8]) -> Vec<u8> {
    let total_size = 8 + payload.len();
    debug_assert!(total_size <= u16::MAX as usize && total_size.is_multiple_of(4));
    let size_and_op = ((total_size as u32) << 16) | u32::from(opcode);
    let mut out = Vec::with_capacity(total_size);
    out.extend_from_slice(&object_id.to_ne_bytes());
    out.extend_from_slice(&size_and_op.to_ne_bytes());
    out.extend_from_slice(payload);
    out
}

/// Append a NUL-terminated, 4-byte padded Wayland string to `buf`.
pub fn push_wl_string(buf: &mut Vec<u8>, s: &str) -> Result<(), WireError> {
    let bytes = s.as_bytes();
    if bytes.contains(&0) {
        return Err(WireError::InvalidString);
    }
    let len_with_nul = bytes.len() + 1;
    buf.extend_from_slice(&(len_with_nul as u32).to_ne_bytes());
    buf.extend_from_slice(bytes);
    buf.push(0);
    let pad = (4 - (len_with_nul % 4)) % 4;
    for _ in 0..pad {
        buf.push(0);
    }
    Ok(())
}

/// Decode the next complete message from `buf`, returning `Ok(None)` if more
/// bytes are required.
pub fn decode_next_message(buf: &mut Vec<u8>) -> Result<Option<RawMessage>, WireError> {
    if buf.len() < 8 {
        return Ok(None);
    }
    let object_id = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let size_and_op = u32::from_ne_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let size = (size_and_op >> 16) as usize;
    let opcode = (size_and_op & 0xFFFF) as u16;
    if size < 8 || !size.is_multiple_of(4) {
        return Err(WireError::InvalidHeaderSize(size));
    }
    if size > MAX_WAYLAND_MSG_BYTES {
        return Err(WireError::MessageTooLarge(size));
    }
    if buf.len() < size {
        return Ok(None);
    }
    let payload = buf[8..size].to_vec();
    buf.drain(..size);
    Ok(Some(RawMessage {
        object_id,
        opcode,
        payload,
    }))
}

/// Cursor reader for 4-byte aligned Wayland payload fields.
pub struct PayloadReader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> PayloadReader<'a> {
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    pub fn read_u32(&mut self) -> Result<u32, WireError> {
        if self.offset + 4 > self.bytes.len() {
            return Err(WireError::Truncated);
        }
        let val = u32::from_ne_bytes([
            self.bytes[self.offset],
            self.bytes[self.offset + 1],
            self.bytes[self.offset + 2],
            self.bytes[self.offset + 3],
        ]);
        self.offset += 4;
        Ok(val)
    }

    pub fn read_i32(&mut self) -> Result<i32, WireError> {
        self.read_u32().map(|v| v as i32)
    }

    /// Read a Wayland `wl_fixed_t` (24.8 signed fixed point) as rounded integer logical px.
    pub fn read_fixed_px(&mut self) -> Result<i32, WireError> {
        self.read_i32().map(|v| v >> 8)
    }

    pub fn read_string(&mut self) -> Result<String, WireError> {
        let len = self.read_u32()? as usize;
        if len == 0 {
            return Ok(String::new());
        }
        let padded = (len + 3) & !3;
        if self.offset + padded > self.bytes.len() {
            return Err(WireError::Truncated);
        }
        let slice = &self.bytes[self.offset..self.offset + len];
        self.offset += padded;
        if *slice.last().unwrap_or(&1) != 0 {
            return Err(WireError::InvalidString);
        }
        let s = core::str::from_utf8(&slice[..len - 1]).map_err(|_| WireError::InvalidString)?;
        Ok(s.to_string())
    }
}

// --- Request Encoders ---

#[must_use]
pub fn req_display_sync(callback_id: u32) -> Vec<u8> {
    encode_message(WL_DISPLAY_ID, opcodes::DISPLAY_SYNC, &callback_id.to_ne_bytes())
}

#[must_use]
pub fn req_display_get_registry(registry_id: u32) -> Vec<u8> {
    encode_message(
        WL_DISPLAY_ID,
        opcodes::DISPLAY_GET_REGISTRY,
        &registry_id.to_ne_bytes(),
    )
}

pub fn req_registry_bind(
    registry_id: u32,
    global_name: u32,
    interface: &str,
    version: u32,
    new_id: u32,
) -> Result<Vec<u8>, WireError> {
    let mut p = Vec::with_capacity(24 + interface.len());
    p.extend_from_slice(&global_name.to_ne_bytes());
    push_wl_string(&mut p, interface)?;
    p.extend_from_slice(&version.to_ne_bytes());
    p.extend_from_slice(&new_id.to_ne_bytes());
    Ok(encode_message(registry_id, opcodes::REGISTRY_BIND, &p))
}

#[must_use]
pub fn req_compositor_create_surface(compositor_id: u32, surface_id: u32) -> Vec<u8> {
    encode_message(
        compositor_id,
        opcodes::COMPOSITOR_CREATE_SURFACE,
        &surface_id.to_ne_bytes(),
    )
}

#[must_use]
pub fn req_shm_create_pool(shm_id: u32, pool_id: u32, size: i32) -> Vec<u8> {
    let mut p = Vec::with_capacity(8);
    p.extend_from_slice(&pool_id.to_ne_bytes());
    p.extend_from_slice(&size.to_ne_bytes());
    encode_message(shm_id, opcodes::SHM_CREATE_POOL, &p)
}

#[must_use]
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
    p.extend_from_slice(&buffer_id.to_ne_bytes());
    p.extend_from_slice(&offset.to_ne_bytes());
    p.extend_from_slice(&width.to_ne_bytes());
    p.extend_from_slice(&height.to_ne_bytes());
    p.extend_from_slice(&stride.to_ne_bytes());
    p.extend_from_slice(&format.to_ne_bytes());
    encode_message(pool_id, opcodes::SHM_POOL_CREATE_BUFFER, &p)
}

#[must_use]
pub fn req_shm_pool_destroy(pool_id: u32) -> Vec<u8> {
    encode_message(pool_id, opcodes::SHM_POOL_DESTROY, &[])
}

#[must_use]
pub fn req_buffer_destroy(buffer_id: u32) -> Vec<u8> {
    encode_message(buffer_id, opcodes::BUFFER_DESTROY, &[])
}

#[must_use]
pub fn req_surface_destroy(surface_id: u32) -> Vec<u8> {
    encode_message(surface_id, opcodes::SURFACE_DESTROY, &[])
}

#[must_use]
pub fn req_surface_attach(surface_id: u32, buffer_id: u32, x: i32, y: i32) -> Vec<u8> {
    let mut p = Vec::with_capacity(12);
    p.extend_from_slice(&buffer_id.to_ne_bytes());
    p.extend_from_slice(&x.to_ne_bytes());
    p.extend_from_slice(&y.to_ne_bytes());
    encode_message(surface_id, opcodes::SURFACE_ATTACH, &p)
}

#[must_use]
pub fn req_surface_set_buffer_scale(surface_id: u32, scale: i32) -> Vec<u8> {
    encode_message(
        surface_id,
        opcodes::SURFACE_SET_BUFFER_SCALE,
        &scale.to_ne_bytes(),
    )
}

#[must_use]
pub fn req_surface_damage_buffer(
    surface_id: u32,
    x: i32,
    y: i32,
    width: i32,
    height: i32,
) -> Vec<u8> {
    let mut p = Vec::with_capacity(16);
    p.extend_from_slice(&x.to_ne_bytes());
    p.extend_from_slice(&y.to_ne_bytes());
    p.extend_from_slice(&width.to_ne_bytes());
    p.extend_from_slice(&height.to_ne_bytes());
    encode_message(surface_id, opcodes::SURFACE_DAMAGE_BUFFER, &p)
}

#[must_use]
pub fn req_surface_commit(surface_id: u32) -> Vec<u8> {
    encode_message(surface_id, opcodes::SURFACE_COMMIT, &[])
}

#[must_use]
pub fn req_seat_get_pointer(seat_id: u32, pointer_id: u32) -> Vec<u8> {
    encode_message(
        seat_id,
        opcodes::SEAT_GET_POINTER,
        &pointer_id.to_ne_bytes(),
    )
}

#[must_use]
pub fn req_seat_get_keyboard(seat_id: u32, keyboard_id: u32) -> Vec<u8> {
    encode_message(
        seat_id,
        opcodes::SEAT_GET_KEYBOARD,
        &keyboard_id.to_ne_bytes(),
    )
}

pub fn req_layer_shell_get_surface(
    layer_shell_id: u32,
    layer_surface_id: u32,
    surface_id: u32,
    output_id: u32,
    layer_level: u32,
    namespace: &str,
) -> Result<Vec<u8>, WireError> {
    let mut p = Vec::with_capacity(24 + namespace.len());
    p.extend_from_slice(&layer_surface_id.to_ne_bytes());
    p.extend_from_slice(&surface_id.to_ne_bytes());
    p.extend_from_slice(&output_id.to_ne_bytes());
    p.extend_from_slice(&layer_level.to_ne_bytes());
    push_wl_string(&mut p, namespace)?;
    Ok(encode_message(
        layer_shell_id,
        opcodes::LAYER_SHELL_GET_LAYER_SURFACE,
        &p,
    ))
}

#[must_use]
pub fn req_layer_surface_set_size(layer_surface_id: u32, width: u32, height: u32) -> Vec<u8> {
    let mut p = Vec::with_capacity(8);
    p.extend_from_slice(&width.to_ne_bytes());
    p.extend_from_slice(&height.to_ne_bytes());
    encode_message(layer_surface_id, opcodes::LAYER_SURFACE_SET_SIZE, &p)
}

#[must_use]
pub fn req_layer_surface_set_anchor(layer_surface_id: u32, anchor_bits: u32) -> Vec<u8> {
    encode_message(
        layer_surface_id,
        opcodes::LAYER_SURFACE_SET_ANCHOR,
        &anchor_bits.to_ne_bytes(),
    )
}

#[must_use]
pub fn req_layer_surface_set_exclusive_zone(layer_surface_id: u32, zone: i32) -> Vec<u8> {
    encode_message(
        layer_surface_id,
        opcodes::LAYER_SURFACE_SET_EXCLUSIVE_ZONE,
        &zone.to_ne_bytes(),
    )
}

#[must_use]
pub fn req_layer_surface_set_margin(
    layer_surface_id: u32,
    top: i32,
    right: i32,
    bottom: i32,
    left: i32,
) -> Vec<u8> {
    let mut p = Vec::with_capacity(16);
    p.extend_from_slice(&top.to_ne_bytes());
    p.extend_from_slice(&right.to_ne_bytes());
    p.extend_from_slice(&bottom.to_ne_bytes());
    p.extend_from_slice(&left.to_ne_bytes());
    encode_message(layer_surface_id, opcodes::LAYER_SURFACE_SET_MARGIN, &p)
}

#[must_use]
pub fn req_layer_surface_set_keyboard_interactivity(
    layer_surface_id: u32,
    mode: u32,
) -> Vec<u8> {
    encode_message(
        layer_surface_id,
        opcodes::LAYER_SURFACE_SET_KEYBOARD_INTERACTIVITY,
        &mode.to_ne_bytes(),
    )
}

#[must_use]
pub fn req_layer_surface_ack_configure(layer_surface_id: u32, serial: u32) -> Vec<u8> {
    encode_message(
        layer_surface_id,
        opcodes::LAYER_SURFACE_ACK_CONFIGURE,
        &serial.to_ne_bytes(),
    )
}

#[must_use]
pub fn req_layer_surface_destroy(layer_surface_id: u32) -> Vec<u8> {
    encode_message(layer_surface_id, opcodes::LAYER_SURFACE_DESTROY, &[])
}
