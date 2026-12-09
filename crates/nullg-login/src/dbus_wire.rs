//! Minimal pure-Rust D-Bus 1.0 binary wire protocol codec (`#[forbid(unsafe_code)]`)
//! for `nullg-login sleep-guard`.
//!
//! Speaks strictly the subset required for `systemd-logind` delay sleep inhibition
//! over `/run/dbus/system_bus_socket`:
//! - SASL `EXTERNAL` + `NEGOTIATE_UNIX_FD` + `BEGIN`
//! - `org.freedesktop.DBus.Hello`
//! - `org.freedesktop.DBus.AddMatch`
//! - `org.freedesktop.login1.Manager.Inhibit("sleep", who, why, "delay")`
//! - Decoding `METHOD_RETURN`, `ERROR`, and `SIGNAL` (`PrepareForSleep(b)`, `Lock()`).
//!
//! Zero external D-Bus crates or C libraries required.

use core::fmt;

/// Maximum D-Bus message frame size accepted by `decode_next_message` (256 KiB).
pub const MAX_DBUS_MSG_BYTES: usize = 256 * 1024;

/// D-Bus message types.
pub const MSG_METHOD_CALL: u8 = 1;
pub const MSG_METHOD_RETURN: u8 = 2;
pub const MSG_ERROR: u8 = 3;
pub const MSG_SIGNAL: u8 = 4;

/// D-Bus header field codes.
const HDR_PATH: u8 = 1;
const HDR_INTERFACE: u8 = 2;
const HDR_MEMBER: u8 = 3;
const HDR_ERROR_NAME: u8 = 4;
const HDR_REPLY_SERIAL: u8 = 5;
const HDR_DESTINATION: u8 = 6;
const HDR_SENDER: u8 = 7;
const HDR_SIGNATURE: u8 = 8;
const HDR_UNIX_FDS: u8 = 9;

/// D-Bus match rule for `org.freedesktop.login1.Manager::PrepareForSleep`.
pub const MATCH_PREPARE_FOR_SLEEP: &str =
    "type='signal',interface='org.freedesktop.login1.Manager',member='PrepareForSleep'";

/// D-Bus match rule for `org.freedesktop.login1.Session::Lock`.
pub const MATCH_SESSION_LOCK: &str =
    "type='signal',interface='org.freedesktop.login1.Session',member='Lock'";

/// Errors returned while decoding D-Bus wire messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DbusWireError {
    InvalidEndianness(u8),
    UnsupportedVersion(u8),
    OversizedFrame(usize),
    MalformedHeader(String),
    MalformedBody(String),
}

impl fmt::Display for DbusWireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEndianness(b) => write!(f, "invalid D-Bus endianness byte 0x{b:02x}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported D-Bus protocol version {v}"),
            Self::OversizedFrame(n) => write!(f, "D-Bus message exceeds cap ({n} bytes)"),
            Self::MalformedHeader(msg) => write!(f, "malformed D-Bus header: {msg}"),
            Self::MalformedBody(msg) => write!(f, "malformed D-Bus body: {msg}"),
        }
    }
}

impl std::error::Error for DbusWireError {}

/// Decoded D-Bus binary message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbusMessage {
    pub little_endian: bool,
    pub msg_type: u8,
    pub serial: u32,
    pub reply_serial: Option<u32>,
    pub interface: Option<String>,
    pub member: Option<String>,
    pub error_name: Option<String>,
    pub signature: Option<String>,
    pub unix_fds: u32,
    pub body: Vec<u8>,
}

impl DbusMessage {
    /// Decode a single D-Bus `BOOLEAN` (`u32`, `0` or `1`) from the body.
    pub fn body_bool(&self) -> Result<bool, DbusWireError> {
        let v = self.body_u32()?;
        match v {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(DbusWireError::MalformedBody(format!(
                "invalid D-Bus boolean word {other}"
            ))),
        }
    }

    /// Decode a single D-Bus `UINT32` / `UNIX_FD` index from the body.
    pub fn body_u32(&self) -> Result<u32, DbusWireError> {
        if self.body.len() < 4 {
            return Err(DbusWireError::MalformedBody(
                "truncated u32 body".to_owned(),
            ));
        }
        let arr: [u8; 4] = [self.body[0], self.body[1], self.body[2], self.body[3]];
        Ok(if self.little_endian {
            u32::from_le_bytes(arr)
        } else {
            u32::from_be_bytes(arr)
        })
    }

    /// Decode a leading D-Bus `STRING` from the body (used for `ERROR` text or `Hello` bus name).
    pub fn body_string(&self) -> Result<String, DbusWireError> {
        let len = self.body_u32()? as usize;
        let end = 4usize
            .checked_add(len)
            .and_then(|v| v.checked_add(1))
            .ok_or_else(|| DbusWireError::MalformedBody("string length overflow".to_owned()))?;
        if end > self.body.len() || self.body[4 + len] != 0 {
            return Err(DbusWireError::MalformedBody(
                "truncated or non-NUL-terminated string".to_owned(),
            ));
        }
        String::from_utf8(self.body[4..4 + len].to_vec())
            .map_err(|_| DbusWireError::MalformedBody("non-UTF-8 D-Bus string".to_owned()))
    }
}

/// Format the SASL `EXTERNAL` initial handshake line for `uid`.
///
/// Includes leading NUL byte (`\0`) required by the D-Bus Unix-domain transport.
#[must_use]
pub fn encode_sasl_external(uid: u32) -> Vec<u8> {
    let uid_dec = uid.to_string();
    let mut hex_uid = String::with_capacity(uid_dec.len() * 2);
    for b in uid_dec.bytes() {
        hex_uid.push_str(&format!("{b:02x}"));
    }
    let mut out = Vec::with_capacity(1 + 14 + hex_uid.len() + 2);
    out.push(0);
    out.extend_from_slice(b"AUTH EXTERNAL ");
    out.extend_from_slice(hex_uid.as_bytes());
    out.extend_from_slice(b"\r\n");
    out
}

fn pad_to(buf: &mut Vec<u8>, align: usize) {
    let rem = buf.len() % align;
    if rem != 0 {
        buf.resize(buf.len() + (align - rem), 0);
    }
}

fn push_string_le(buf: &mut Vec<u8>, s: &str) {
    pad_to(buf, 4);
    let len = u32::try_from(s.len()).expect("D-Bus string length fits u32");
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
    buf.push(0);
}

fn push_signature(buf: &mut Vec<u8>, sig: &str) {
    let len = u8::try_from(sig.len()).expect("D-Bus signature length fits u8");
    buf.push(len);
    buf.extend_from_slice(sig.as_bytes());
    buf.push(0);
}

fn push_hdr_field_str(fields: &mut Vec<u8>, code: u8, variant_sig: &str, val: &str) {
    pad_to(fields, 8);
    fields.push(code);
    push_signature(fields, variant_sig);
    push_string_le(fields, val);
}

fn push_hdr_field_sig(fields: &mut Vec<u8>, code: u8, sig_val: &str) {
    pad_to(fields, 8);
    fields.push(code);
    push_signature(fields, "g");
    push_signature(fields, sig_val);
}

fn encode_method_call(
    serial: u32,
    destination: &str,
    path: &str,
    interface: &str,
    member: &str,
    body_sig: Option<&str>,
    body: &[u8],
) -> Vec<u8> {
    let mut fields = Vec::with_capacity(128);
    push_hdr_field_str(&mut fields, HDR_PATH, "o", path);
    push_hdr_field_str(&mut fields, HDR_INTERFACE, "s", interface);
    push_hdr_field_str(&mut fields, HDR_MEMBER, "s", member);
    push_hdr_field_str(&mut fields, HDR_DESTINATION, "s", destination);
    if let Some(sig) = body_sig {
        push_hdr_field_sig(&mut fields, HDR_SIGNATURE, sig);
    }

    let body_len = u32::try_from(body.len()).expect("body length fits u32");
    let fields_len = u32::try_from(fields.len()).expect("header fields length fits u32");

    let mut out = Vec::with_capacity(16 + fields.len() + 8 + body.len());
    out.push(b'l'); // little-endian
    out.push(MSG_METHOD_CALL);
    out.push(0); // flags
    out.push(1); // protocol version 1
    out.extend_from_slice(&body_len.to_le_bytes());
    out.extend_from_slice(&serial.to_le_bytes());
    out.extend_from_slice(&fields_len.to_le_bytes());
    out.extend_from_slice(&fields);
    pad_to(&mut out, 8);
    out.extend_from_slice(body);
    out
}

/// Encode `org.freedesktop.DBus.Hello()`.
#[must_use]
pub fn encode_hello(serial: u32) -> Vec<u8> {
    encode_method_call(
        serial,
        "org.freedesktop.DBus",
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
        "Hello",
        None,
        &[],
    )
}

/// Encode `org.freedesktop.DBus.AddMatch(rule)`.
#[must_use]
pub fn encode_add_match(serial: u32, rule: &str) -> Vec<u8> {
    let mut body = Vec::with_capacity(rule.len() + 8);
    push_string_le(&mut body, rule);
    encode_method_call(
        serial,
        "org.freedesktop.DBus",
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
        "AddMatch",
        Some("s"),
        &body,
    )
}

/// Encode `org.freedesktop.login1.Manager.Inhibit("sleep", who, why, "delay")`.
#[must_use]
pub fn encode_inhibit_sleep(serial: u32, who: &str, why: &str) -> Vec<u8> {
    let mut body = Vec::with_capacity(64 + who.len() + why.len());
    push_string_le(&mut body, "sleep");
    push_string_le(&mut body, who);
    push_string_le(&mut body, why);
    push_string_le(&mut body, "delay");
    encode_method_call(
        serial,
        "org.freedesktop.login1",
        "/org/freedesktop/login1",
        "org.freedesktop.login1.Manager",
        "Inhibit",
        Some("ssss"),
        &body,
    )
}

/// Encode a synthetic D-Bus `SIGNAL` with an optional boolean body (used for wire tests).
#[must_use]
pub fn encode_signal_for_test(
    serial: u32,
    path: &str,
    interface: &str,
    member: &str,
    bool_arg: Option<bool>,
) -> Vec<u8> {
    let mut fields = Vec::with_capacity(128);
    push_hdr_field_str(&mut fields, HDR_PATH, "o", path);
    push_hdr_field_str(&mut fields, HDR_INTERFACE, "s", interface);
    push_hdr_field_str(&mut fields, HDR_MEMBER, "s", member);
    let mut body = Vec::new();
    if let Some(b) = bool_arg {
        push_hdr_field_sig(&mut fields, HDR_SIGNATURE, "b");
        body.extend_from_slice(&(u32::from(b)).to_le_bytes());
    }
    let body_len = u32::try_from(body.len()).expect("body fits u32");
    let fields_len = u32::try_from(fields.len()).expect("fields fit u32");
    let mut out = Vec::with_capacity(16 + fields.len() + 8 + body.len());
    out.push(b'l');
    out.push(MSG_SIGNAL);
    out.push(0);
    out.push(1);
    out.extend_from_slice(&body_len.to_le_bytes());
    out.extend_from_slice(&serial.to_le_bytes());
    out.extend_from_slice(&fields_len.to_le_bytes());
    out.extend_from_slice(&fields);
    pad_to(&mut out, 8);
    out.extend_from_slice(&body);
    out
}

fn read_u32(buf: &[u8], off: usize, le: bool) -> Result<u32, DbusWireError> {
    let end = off
        .checked_add(4)
        .ok_or_else(|| DbusWireError::MalformedHeader("offset overflow".to_owned()))?;
    if end > buf.len() {
        return Err(DbusWireError::MalformedHeader("truncated u32".to_owned()));
    }
    let arr: [u8; 4] = [buf[off], buf[off + 1], buf[off + 2], buf[off + 3]];
    Ok(if le {
        u32::from_le_bytes(arr)
    } else {
        u32::from_be_bytes(arr)
    })
}

fn align_up(off: usize, align: usize) -> Result<usize, DbusWireError> {
    let rem = off % align;
    if rem == 0 {
        Ok(off)
    } else {
        off.checked_add(align - rem)
            .ok_or_else(|| DbusWireError::MalformedHeader("alignment overflow".to_owned()))
    }
}

fn read_string(buf: &[u8], off: &mut usize, le: bool) -> Result<String, DbusWireError> {
    *off = align_up(*off, 4)?;
    let len = read_u32(buf, *off, le)? as usize;
    *off = off
        .checked_add(4)
        .ok_or_else(|| DbusWireError::MalformedHeader("string offset overflow".to_owned()))?;
    let end = off
        .checked_add(len)
        .and_then(|v| v.checked_add(1))
        .ok_or_else(|| DbusWireError::MalformedHeader("string end overflow".to_owned()))?;
    if end > buf.len() || buf[*off + len] != 0 {
        return Err(DbusWireError::MalformedHeader(
            "truncated or non-NUL-terminated header string".to_owned(),
        ));
    }
    let s = String::from_utf8(buf[*off..*off + len].to_vec())
        .map_err(|_| DbusWireError::MalformedHeader("non-UTF-8 header string".to_owned()))?;
    *off = end;
    Ok(s)
}

fn read_signature(buf: &[u8], off: &mut usize) -> Result<String, DbusWireError> {
    if *off >= buf.len() {
        return Err(DbusWireError::MalformedHeader(
            "truncated signature length".to_owned(),
        ));
    }
    let len = buf[*off] as usize;
    *off += 1;
    let end = off
        .checked_add(len)
        .and_then(|v| v.checked_add(1))
        .ok_or_else(|| DbusWireError::MalformedHeader("signature end overflow".to_owned()))?;
    if end > buf.len() || buf[*off + len] != 0 {
        return Err(DbusWireError::MalformedHeader(
            "truncated or non-NUL-terminated signature".to_owned(),
        ));
    }
    let s = String::from_utf8(buf[*off..*off + len].to_vec())
        .map_err(|_| DbusWireError::MalformedHeader("non-UTF-8 signature".to_owned()))?;
    *off = end;
    Ok(s)
}

/// Attempt to decode one complete D-Bus message from `buf`.
///
/// Returns `Ok(None)` if `buf` does not yet hold the complete frame.
pub fn decode_next_message(buf: &[u8]) -> Result<Option<(DbusMessage, usize)>, DbusWireError> {
    if buf.len() < 16 {
        return Ok(None);
    }
    let little_endian = match buf[0] {
        b'l' => true,
        b'B' => false,
        other => return Err(DbusWireError::InvalidEndianness(other)),
    };
    let msg_type = buf[1];
    let version = buf[3];
    if version != 1 {
        return Err(DbusWireError::UnsupportedVersion(version));
    }
    let body_len = read_u32(buf, 4, little_endian)? as usize;
    let serial = read_u32(buf, 8, little_endian)?;
    let fields_len = read_u32(buf, 12, little_endian)? as usize;

    let fields_end = 16usize
        .checked_add(fields_len)
        .ok_or_else(|| DbusWireError::MalformedHeader("fields length overflow".to_owned()))?;
    let body_start = align_up(fields_end, 8)?;
    let total_len = body_start
        .checked_add(body_len)
        .ok_or_else(|| DbusWireError::MalformedHeader("total frame length overflow".to_owned()))?;
    if total_len > MAX_DBUS_MSG_BYTES {
        return Err(DbusWireError::OversizedFrame(total_len));
    }
    if buf.len() < total_len {
        return Ok(None);
    }

    let mut reply_serial = None;
    let mut interface = None;
    let mut member = None;
    let mut error_name = None;
    let mut signature = None;
    let mut unix_fds = 0u32;

    let header_fields = &buf[..fields_end];
    let mut off = 16usize;
    while off < fields_end {
        off = align_up(off, 8)?;
        if off >= fields_end {
            break;
        }
        let code = header_fields[off];
        off += 1;
        let vsig = read_signature(header_fields, &mut off)?;
        match vsig.as_str() {
            "s" | "o" => {
                let s = read_string(header_fields, &mut off, little_endian)?;
                match code {
                    HDR_INTERFACE => interface = Some(s),
                    HDR_MEMBER => member = Some(s),
                    HDR_ERROR_NAME => error_name = Some(s),
                    HDR_PATH | HDR_DESTINATION | HDR_SENDER => {}
                    _ => {}
                }
            }
            "g" => {
                let sig = read_signature(header_fields, &mut off)?;
                if code == HDR_SIGNATURE {
                    signature = Some(sig);
                }
            }
            "u" => {
                off = align_up(off, 4)?;
                let val = read_u32(header_fields, off, little_endian)?;
                off += 4;
                match code {
                    HDR_REPLY_SERIAL => reply_serial = Some(val),
                    HDR_UNIX_FDS => unix_fds = val,
                    _ => {}
                }
            }
            other => {
                return Err(DbusWireError::MalformedHeader(format!(
                    "unsupported header variant signature {other:?} for field {code}"
                )));
            }
        }
    }

    let body = buf[body_start..total_len].to_vec();
    Ok(Some((
        DbusMessage {
            little_endian,
            msg_type,
            serial,
            reply_serial,
            interface,
            member,
            error_name,
            signature,
            unix_fds,
            body,
        },
        total_len,
    )))
}
