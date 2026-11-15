//! Text, path and input helpers shared by the findings and coverage-ledger validators.
//!
//! Port of the helpers that `validate-findings.cjs` and `validate-coverage-ledger.cjs` in
//! cloudflare/security-audit-skill (MIT, Copyright (c) 2025-2026 Cloudflare, Inc.) duplicate. The
//! upstream test asserts the two copies stay identical; here there is one copy, so that test is
//! satisfied by construction.
//!
//! JavaScript-vs-Rust differences that matter, and how they are handled:
//! * JS strings are UTF-16 and may hold lone surrogates; Rust strings cannot. [`mask_lone_surrogates`]
//!   rewrites a lone `\uD800`..`\uDFFF` escape in the raw JSON text to [`LONE_SURROGATE_SENTINEL`]
//!   before parsing, and [`has_valid_scalar_values`] treats that sentinel as the invalid-scalar case.
//!   Consequence (a stated divergence): a genuine U+10FFFF in prose is rejected too.
//! * JS `.length` counts UTF-16 code units; [`utf16_len`] reproduces that for the length limits.
//! * JS `trim()` strips U+FEFF and keeps U+0085; Rust's `trim()` is the opposite. [`js_trim`] is exact.

use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::OnceLock;

use regex::Regex;
use serde_json::Value;

/// Maximum input size, nesting depth and reported-error count shared by both validators.
pub const MAX_INPUT_BYTES: u64 = 5 * 1024 * 1024;
pub const NESTING_DEPTH: usize = 64;
pub const VALIDATION_ERRORS: usize = 100;
/// Maximum characters of a quoted string in a diagnostic.
pub const MAX_DIAGNOSTIC_STRING_LENGTH: usize = 256;
/// Stand-in for a lone UTF-16 surrogate, which Rust strings cannot represent.
pub const LONE_SURROGATE_SENTINEL: char = '\u{10FFFF}';

fn re(cell: &'static OnceLock<Regex>, pattern: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pattern).expect("static regex is valid"))
}

fn visible_content() -> &'static Regex {
    static C: OnceLock<Regex> = OnceLock::new();
    re(
        &C,
        r"[^\p{White_Space}\p{Cc}\p{Cf}\p{Default_Ignorable_Code_Point}]",
    )
}

fn path_forbidden() -> &'static Regex {
    static C: OnceLock<Regex> = OnceLock::new();
    re(&C, r"[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]")
}

fn unsafe_diagnostic() -> &'static Regex {
    static C: OnceLock<Regex> = OnceLock::new();
    re(&C, r"[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]")
}

fn windows_reserved_component() -> &'static Regex {
    static C: OnceLock<Regex> = OnceLock::new();
    re(
        &C,
        r"(?iu)^(?:con|prn|aux|nul|clock\$|conin\$|conout\$|com[1-9\x{b9}\x{b2}\x{b3}]|lpt[1-9\x{b9}\x{b2}\x{b3}])(?:\.|$)",
    )
}

fn windows_reserved_agent_id() -> &'static Regex {
    static C: OnceLock<Regex> = OnceLock::new();
    re(&C, r"^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])$")
}

fn agent_id_pattern() -> &'static Regex {
    static C: OnceLock<Regex> = OnceLock::new();
    re(&C, r"^[a-z0-9][a-z0-9_-]{0,63}$")
}

fn fingerprint_pattern() -> &'static Regex {
    static C: OnceLock<Regex> = OnceLock::new();
    re(&C, r"^[A-Za-z0-9][A-Za-z0-9._:/@+-]*$")
}

/// JS `String.prototype.length`: UTF-16 code units.
pub fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

/// JS `String.prototype.length` for a number of code points (`minLength` counts code points).
pub fn code_point_len(s: &str) -> usize {
    s.chars().count()
}

fn is_js_whitespace(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n' | '\u{0b}' | '\u{0c}' | '\r' | ' ' | '\u{a0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}' | '\u{feff}'
    )
}

/// JS `String.prototype.trim()`.
pub fn js_trim(s: &str) -> &str {
    s.trim_matches(is_js_whitespace)
}

pub fn has_valid_scalar_values(s: &str) -> bool {
    !s.contains(LONE_SURROGATE_SENTINEL)
}

pub fn has_visible_prose(s: &str) -> bool {
    has_valid_scalar_values(s) && visible_content().is_match(s)
}

/// `isVisibleText`: non-empty, within `max_len` UTF-16 units, untrimmed, visible.
pub fn is_visible_text(v: &Value, max_len: usize) -> bool {
    match v.as_str() {
        Some(s) => !s.is_empty() && utf16_len(s) <= max_len && js_trim(s) == s && has_visible_prose(s),
        None => false,
    }
}

pub fn is_canonical_ref(v: &Value) -> bool {
    use unicode_normalization::UnicodeNormalization;
    if !is_visible_text(v, 1024) {
        return false;
    }
    match v.as_str() {
        Some(s) => !path_forbidden().is_match(s) && s.nfc().collect::<String>() == s,
        None => false,
    }
}

/// `isSafeRelativePath` / `isSafeRelativeSourcePath`.
pub fn is_safe_relative_path(v: &Value) -> bool {
    let Some(s) = v.as_str() else { return false };
    if s.is_empty()
        || !has_valid_scalar_values(s)
        || js_trim(s) != s
        || path_forbidden().is_match(s)
        || s.contains('\\')
        || s.contains(':')
    {
        return false;
    }
    if s.starts_with('/') || s.starts_with('~') {
        return false;
    }
    s.split('/').all(|seg| {
        !seg.is_empty()
            && seg != "."
            && seg != ".."
            && !seg.ends_with(' ')
            && !seg.ends_with('.')
            && !windows_reserved_component().is_match(seg)
    })
}

pub fn is_safe_agent_id(v: &Value) -> bool {
    match v.as_str() {
        Some(s) => agent_id_pattern().is_match(s) && !windows_reserved_agent_id().is_match(s),
        None => false,
    }
}

pub fn matches_fingerprint(s: &str) -> bool {
    fingerprint_pattern().is_match(s)
}

/// `escapeUnsafeDiagnosticCharacters`: no terminal-control, bidi or invisible character reaches output.
pub fn escape_unsafe_diagnostic(s: &str) -> String {
    let replaced = unsafe_diagnostic().replace_all(s, |caps: &regex::Captures<'_>| {
        let c = caps[0].chars().next().unwrap_or('\0');
        let cp = c as u32;
        if cp <= 0xffff {
            format!("\\u{cp:04x}")
        } else {
            format!("\\u{{{cp:x}}}")
        }
    });
    replaced.replace(LONE_SURROGATE_SENTINEL, "\\ud800")
}

/// JS `String(number)` for the values a JSON document can hold.
pub fn js_number_string(f: f64) -> String {
    if f == 0.0 {
        return "0".to_owned();
    }
    if f.is_finite() && f.fract() == 0.0 && f.abs() < 1e21 {
        return format!("{f:.0}");
    }
    format!("{f}")
}

pub fn is_integer(v: &Value) -> bool {
    match v {
        Value::Number(n) => {
            if n.is_i64() || n.is_u64() {
                return true;
            }
            n.as_f64().is_some_and(|f| f.is_finite() && f.fract() == 0.0)
        }
        _ => false,
    }
}

/// `safeQuote`.
pub fn safe_quote(v: &Value) -> String {
    let serialized = match v {
        Value::String(s) => {
            let mut units = 0usize;
            let mut clipped = String::new();
            let mut over = false;
            for ch in s.chars() {
                units += ch.len_utf16();
                if units > MAX_DIAGNOSTIC_STRING_LENGTH {
                    over = true;
                    break;
                }
                clipped.push(ch);
            }
            if over {
                clipped.push_str("...");
            }
            serde_json::to_string(&clipped).unwrap_or_else(|_| "\"\"".to_owned())
        }
        Value::Null => "null".to_owned(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => js_number_string(n.as_f64().unwrap_or(0.0)),
        Value::Array(_) => "\"<array>\"".to_owned(),
        Value::Object(_) => "\"<object>\"".to_owned(),
    };
    escape_unsafe_diagnostic(&serialized)
}

pub fn safe_quote_str(s: &str) -> String {
    safe_quote(&Value::String(s.to_owned()))
}

/// A bounded error list; every message is escaped as it is pushed.
#[derive(Debug, Default, Clone)]
pub struct Errors {
    items: Vec<String>,
}

impl Errors {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn push(&mut self, message: impl AsRef<str>) {
        if self.items.len() < VALIDATION_ERRORS {
            self.items.push(escape_unsafe_diagnostic(message.as_ref()));
        }
    }
    pub fn extend(&mut self, other: Errors) {
        for m in other.items {
            self.push(m);
        }
    }
    pub fn len(&self) -> usize {
        self.items.len()
    }
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
    pub fn full(&self) -> bool {
        self.items.len() >= VALIDATION_ERRORS
    }
    pub fn into_vec(self) -> Vec<String> {
        self.items
    }
    pub fn as_slice(&self) -> &[String] {
        &self.items
    }
    pub fn any_contains(&self, needle: &str) -> bool {
        self.items.iter().any(|e| e.contains(needle))
    }
}

/// Why an input could not be used. `Display` is the exact upstream reason text.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InputError {
    #[error("input must not be a symlink")]
    Symlink,
    #[error("input must be a regular file")]
    NotRegular,
    #[error("input exceeds {MAX_INPUT_BYTES} byte limit")]
    TooLarge,
    #[error("input is not valid UTF-8")]
    NotUtf8,
    #[error("input could not be opened or read safely")]
    Unreadable,
}

/// `readFileWithinLimit`: open with `O_NOFOLLOW | O_NONBLOCK`, `fstat` the descriptor, refuse
/// non-regular files and oversized input, decode strictly as UTF-8.
pub fn read_file_within_limit(path: &std::path::Path) -> Result<String, InputError> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| match e.raw_os_error() {
            Some(libc::ELOOP) | Some(libc::EMLINK) => InputError::Symlink,
            _ => InputError::Unreadable,
        })?;
    let meta = file.metadata().map_err(|_| InputError::Unreadable)?;
    if !meta.is_file() {
        return Err(InputError::NotRegular);
    }
    if meta.len() > MAX_INPUT_BYTES {
        return Err(InputError::TooLarge);
    }
    let mut bytes = Vec::new();
    file.take(MAX_INPUT_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| InputError::Unreadable)?;
    if bytes.len() as u64 > MAX_INPUT_BYTES {
        return Err(InputError::TooLarge);
    }
    String::from_utf8(bytes).map_err(|_| InputError::NotUtf8)
}

/// Rewrite every lone UTF-16 surrogate `\uXXXX` escape inside JSON strings to the literal
/// [`LONE_SURROGATE_SENTINEL`], so `serde_json` (which rejects them) can parse documents the
/// upstream validators accept. Valid pairs are left alone.
pub fn mask_lone_surrogates(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    let mut in_string = false;
    let hex4 = |at: usize| -> Option<u32> {
        if at + 4 > chars.len() {
            return None;
        }
        let s: String = chars[at..at + 4].iter().collect();
        if s.chars().all(|c| c.is_ascii_hexdigit()) {
            u32::from_str_radix(&s, 16).ok()
        } else {
            None
        }
    };
    while i < chars.len() {
        let c = chars[i];
        if !in_string {
            if c == '"' {
                in_string = true;
            }
            out.push(c);
            i += 1;
            continue;
        }
        if c == '"' {
            in_string = false;
            out.push(c);
            i += 1;
        } else if c == '\\' && i + 1 < chars.len() {
            if chars[i + 1] == 'u' {
                if let Some(cp) = hex4(i + 2) {
                    let is_high = (0xd800..=0xdbff).contains(&cp);
                    let is_low = (0xdc00..=0xdfff).contains(&cp);
                    if is_high {
                        let next_low = i + 12 <= chars.len()
                            && chars[i + 6] == '\\'
                            && chars[i + 7] == 'u'
                            && hex4(i + 8).is_some_and(|n| (0xdc00..=0xdfff).contains(&n));
                        if next_low {
                            out.extend(&chars[i..i + 12]);
                            i += 12;
                            continue;
                        }
                        out.push(LONE_SURROGATE_SENTINEL);
                        i += 6;
                        continue;
                    }
                    if is_low {
                        out.push(LONE_SURROGATE_SENTINEL);
                        i += 6;
                        continue;
                    }
                }
            }
            out.push(c);
            out.push(chars[i + 1]);
            i += 2;
        } else {
            out.push(c);
            i += 1;
        }
    }
    out
}

/// The JSON text is not valid JSON. Deliberately carries no parser text (it can echo input).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid JSON syntax")]
pub struct JsonSyntaxError;

/// Parse already-preflighted JSON text.
pub fn parse_json(text: &str) -> Result<Value, JsonSyntaxError> {
    serde_json::from_str(&mask_lone_surrogates(text)).map_err(|_| JsonSyntaxError)
}
