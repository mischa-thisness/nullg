//! Minimal, strict, zero-dependency TOML subset parser for `allowlist.toml`.
//!
//! Supports comments (`#`), `[table]` headers, `[[array_of_tables]]` headers,
//! double-quoted basic strings, single-quoted literal strings, booleans, unsigned
//! integers (with optional `_` separators), and single- or multi-line homogeneous
//! arrays. Rejects duplicate keys, unknown syntax, and unterminated constructs.

use std::collections::BTreeMap;
use std::fmt;

/// A parsed TOML value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TomlValue {
    String(String),
    Integer(i64),
    Bool(bool),
    Array(Vec<TomlValue>),
}

/// A parsed TOML table mapping key -> value.
pub type TomlTable = BTreeMap<String, TomlValue>;

/// Top-level parsed TOML document structured for `allowlist.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TomlDocument {
    pub root: TomlTable,
    pub tables: BTreeMap<String, TomlTable>,
    pub array_tables: BTreeMap<String, Vec<TomlTable>>,
}

/// Error returned while parsing TOML configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TomlError {
    pub line: usize,
    pub message: String,
}

impl TomlError {
    fn new(line: usize, message: impl Into<String>) -> Self {
        Self {
            line,
            message: message.into(),
        }
    }
}

impl fmt::Display for TomlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TOML parse error at line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for TomlError {}

enum SectionTarget {
    Root,
    Table(String),
    ArrayTable(String, usize),
}

/// Parses a strict TOML document.
pub fn parse_toml(input: &str) -> Result<TomlDocument, TomlError> {
    let mut doc = TomlDocument::default();
    let mut target = SectionTarget::Root;

    let lines: Vec<&str> = input.lines().collect();
    let mut idx = 0usize;

    while idx < lines.len() {
        let line_no = idx + 1;
        let stripped = strip_comment_outside_strings(lines[idx], line_no)?;
        let trimmed = stripped.trim();

        if trimmed.is_empty() {
            idx += 1;
            continue;
        }

        if trimmed.starts_with("[[") {
            if !trimmed.ends_with("]]") {
                return Err(TomlError::new(
                    line_no,
                    "unterminated [[array_of_tables]] header",
                ));
            }
            let name = trimmed[2..trimmed.len() - 2].trim();
            validate_key_name(name, line_no)?;
            if doc.tables.contains_key(name) {
                return Err(TomlError::new(
                    line_no,
                    format!("cannot redefine table [{name}] as [[{name}]]"),
                ));
            }
            let list = doc.array_tables.entry(name.to_owned()).or_default();
            list.push(TomlTable::new());
            target = SectionTarget::ArrayTable(name.to_owned(), list.len() - 1);
            idx += 1;
            continue;
        }

        if trimmed.starts_with('[') {
            if !trimmed.ends_with(']') {
                return Err(TomlError::new(line_no, "unterminated [table] header"));
            }
            let name = trimmed[1..trimmed.len() - 1].trim();
            validate_key_name(name, line_no)?;
            if doc.tables.contains_key(name) || doc.array_tables.contains_key(name) {
                return Err(TomlError::new(
                    line_no,
                    format!("duplicate table definition [{name}]"),
                ));
            }
            doc.tables.insert(name.to_owned(), TomlTable::new());
            target = SectionTarget::Table(name.to_owned());
            idx += 1;
            continue;
        }

        // Key = Value assignment (possibly a multi-line array).
        let eq_pos = trimmed
            .find('=')
            .ok_or_else(|| TomlError::new(line_no, "expected '=' in key-value pair"))?;
        let key = trimmed[..eq_pos].trim();
        validate_key_name(key, line_no)?;

        let mut raw_val = trimmed[eq_pos + 1..].trim().to_owned();
        if raw_val.is_empty() {
            return Err(TomlError::new(line_no, format!("missing value for '{key}'")));
        }

        // Accumulate lines if an array spans multiple lines.
        if raw_val.starts_with('[') {
            while !is_array_balanced(&raw_val, line_no)? {
                idx += 1;
                if idx >= lines.len() {
                    return Err(TomlError::new(
                        line_no,
                        format!("unterminated array for key '{key}'"),
                    ));
                }
                let next_clean = strip_comment_outside_strings(lines[idx], idx + 1)?;
                raw_val.push(' ');
                raw_val.push_str(next_clean.trim());
            }
        }

        let value = parse_value(raw_val.trim(), line_no)?;
        let table = match &target {
            SectionTarget::Root => &mut doc.root,
            SectionTarget::Table(name) => doc
                .tables
                .get_mut(name)
                .ok_or_else(|| TomlError::new(line_no, "internal table missing"))?,
            SectionTarget::ArrayTable(name, pos) => doc
                .array_tables
                .get_mut(name)
                .and_then(|v| v.get_mut(*pos))
                .ok_or_else(|| TomlError::new(line_no, "internal array table missing"))?,
        };

        if table.contains_key(key) {
            return Err(TomlError::new(
                line_no,
                format!("duplicate key '{key}' in section"),
            ));
        }
        table.insert(key.to_owned(), value);
        idx += 1;
    }

    Ok(doc)
}

fn validate_key_name(name: &str, line_no: usize) -> Result<(), TomlError> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(TomlError::new(
            line_no,
            format!("invalid TOML identifier '{name}'"),
        ));
    }
    Ok(())
}

fn strip_comment_outside_strings(line: &str, line_no: usize) -> Result<String, TomlError> {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    let mut in_double = false;
    let mut in_single = false;

    while let Some(c) = chars.next() {
        if in_double {
            out.push(c);
            if c == '\\' {
                if let Some(esc) = chars.next() {
                    out.push(esc);
                } else {
                    return Err(TomlError::new(line_no, "trailing backslash in string"));
                }
            } else if c == '"' {
                in_double = false;
            }
        } else if in_single {
            out.push(c);
            if c == '\'' {
                in_single = false;
            }
        } else {
            match c {
                '#' => break,
                '"' => {
                    in_double = true;
                    out.push(c);
                }
                '\'' => {
                    in_single = true;
                    out.push(c);
                }
                _ => out.push(c),
            }
        }
    }

    if in_double || in_single {
        return Err(TomlError::new(line_no, "unterminated string literal"));
    }

    Ok(out)
}

fn is_array_balanced(s: &str, line_no: usize) -> Result<bool, TomlError> {
    let mut depth = 0i32;
    let mut in_double = false;
    let mut in_single = false;
    let mut chars = s.chars();

    while let Some(c) = chars.next() {
        if in_double {
            if c == '\\' {
                let _ = chars.next();
            } else if c == '"' {
                in_double = false;
            }
        } else if in_single {
            if c == '\'' {
                in_single = false;
            }
        } else {
            match c {
                '"' => in_double = true,
                '\'' => in_single = true,
                '[' => depth += 1,
                ']' => {
                    depth -= 1;
                    if depth < 0 {
                        return Err(TomlError::new(line_no, "unexpected ']' in array"));
                    }
                }
                _ => {}
            }
        }
    }

    Ok(depth == 0)
}

fn parse_value(raw: &str, line_no: usize) -> Result<TomlValue, TomlError> {
    if raw.starts_with('"') {
        return Ok(TomlValue::String(parse_double_string(raw, line_no)?));
    }
    if raw.starts_with('\'') {
        return Ok(TomlValue::String(parse_single_string(raw, line_no)?));
    }
    if raw == "true" {
        return Ok(TomlValue::Bool(true));
    }
    if raw == "false" {
        return Ok(TomlValue::Bool(false));
    }
    if raw.starts_with('[') {
        return Ok(TomlValue::Array(parse_array(raw, line_no)?));
    }

    // Integer (allow optional leading +/- and underscores between digits).
    if raw.starts_with('_') || raw.ends_with('_') || raw.contains("__") {
        return Err(TomlError::new(
            line_no,
            format!("invalid integer literal '{raw}'"),
        ));
    }
    let clean: String = raw.chars().filter(|&c| c != '_').collect();
    let val = clean
        .parse::<i64>()
        .map_err(|_| TomlError::new(line_no, format!("unsupported TOML value '{raw}'")))?;
    Ok(TomlValue::Integer(val))
}

fn parse_double_string(raw: &str, line_no: usize) -> Result<String, TomlError> {
    if raw.len() < 2 || !raw.ends_with('"') {
        return Err(TomlError::new(line_no, "unterminated double-quoted string"));
    }
    let inner = &raw[1..raw.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            let esc = chars
                .next()
                .ok_or_else(|| TomlError::new(line_no, "incomplete escape sequence"))?;
            match esc {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'b' => out.push('\u{0008}'),
                'f' => out.push('\u{000C}'),
                other => {
                    return Err(TomlError::new(
                        line_no,
                        format!("unsupported escape sequence '\\{other}'"),
                    ));
                }
            }
        } else if c == '"' {
            return Err(TomlError::new(
                line_no,
                "unescaped quote inside double-quoted string",
            ));
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

fn parse_single_string(raw: &str, line_no: usize) -> Result<String, TomlError> {
    if raw.len() < 2 || !raw.ends_with('\'') {
        return Err(TomlError::new(line_no, "unterminated single-quoted string"));
    }
    let inner = &raw[1..raw.len() - 1];
    if inner.contains('\'') {
        return Err(TomlError::new(
            line_no,
            "unexpected quote inside single-quoted string",
        ));
    }
    Ok(inner.to_owned())
}

fn parse_array(raw: &str, line_no: usize) -> Result<Vec<TomlValue>, TomlError> {
    if raw.len() < 2 || !raw.starts_with('[') || !raw.ends_with(']') {
        return Err(TomlError::new(line_no, "malformed array literal"));
    }
    let inner = raw[1..raw.len() - 1].trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }

    let mut items = Vec::new();
    let mut current = String::new();
    let mut in_double = false;
    let mut in_single = false;
    let mut depth = 0i32;
    let mut chars = inner.chars();

    while let Some(c) = chars.next() {
        if in_double {
            current.push(c);
            if c == '\\' {
                if let Some(esc) = chars.next() {
                    current.push(esc);
                }
            } else if c == '"' {
                in_double = false;
            }
        } else if in_single {
            current.push(c);
            if c == '\'' {
                in_single = false;
            }
        } else {
            match c {
                '"' => {
                    in_double = true;
                    current.push(c);
                }
                '\'' => {
                    in_single = true;
                    current.push(c);
                }
                '[' => {
                    depth += 1;
                    current.push(c);
                }
                ']' => {
                    depth -= 1;
                    current.push(c);
                }
                ',' if depth == 0 => {
                    let item = current.trim();
                    if item.is_empty() {
                        return Err(TomlError::new(line_no, "empty element in array"));
                    }
                    items.push(parse_value(item, line_no)?);
                    current.clear();
                }
                _ => current.push(c),
            }
        }
    }

    let tail = current.trim();
    if !tail.is_empty() {
        items.push(parse_value(tail, line_no)?);
    }

    Ok(items)
}
