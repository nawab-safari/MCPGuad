//! Reporting utilities: escape control, ANSI, bidi and invisible characters before printing.

pub mod audit;
pub mod sarif;

pub use audit::{record as audit_record, AuditEntry};
pub use sarif::{sarif_from_findings, validate_sarif};

/// Escape control and ANSI sequences for safe terminal output.
/// Handles: C0/C1 controls, ANSI ESC sequences, bidi overrides, invisibles, and non-printable Unicode.
#[must_use]
pub fn escape_for_display(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            // C0 controls and DEL
            '\u{0000}'..='\u{001F}' | '\u{007F}' => {
                out.push_str(&format!("\\x{:02x}", ch as u32));
            }
            // C1 controls
            '\u{0080}'..='\u{009F}' => {
                out.push_str(&format!("\\u{{{:04x}}}", ch as u32));
            }
            // ANSI ESC is already covered, but keep explicit
            // Bidi overrides and isolates
            '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202C}'
            | '\u{206A}'..='\u{206F}' => {
                out.push_str(&format!("\\u{{{:04x}}}", ch as u32));
            }
            // Zero-width and invisibles
            '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{FEFF}' | '\u{00AD}' | '\u{180E}'
            | '\u{2060}' => {
                out.push_str(&format!("\\u{{{:04x}}}", ch as u32));
            }
            // Other non-printable or suspicious: soft hyphen, etc.
            ch if ch.is_control() => {
                out.push_str(&format!("\\u{{{:04x}}}", ch as u32));
            }
            _ => out.push(ch),
        }
    }
    out
}

/// Escape JSON string for logs without leaking raw control bytes.
#[must_use]
pub fn escape_json_value(value: &serde_json::Value) -> String {
    let s = value.to_string();
    escape_for_display(&s)
}

/// Report container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub text: String,
}

impl Report {
    #[must_use]
    pub fn new(text: impl Into<String>) -> Self {
        Self { text: text.into() }
    }

    #[must_use]
    pub fn escaped(&self) -> String {
        escape_for_display(&self.text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_control_chars() {
        let s = "hello\x01world\x1b[31m";
        let escaped = escape_for_display(s);
        assert!(escaped.contains("\\x01"));
        assert!(escaped.contains("\\x1b"));
        assert!(!escaped.contains('\x01'));
    }

    #[test]
    fn normal_text_unchanged() {
        assert_eq!(escape_for_display("hello world"), "hello world");
    }

    #[test]
    fn report_escaped() {
        let r = Report::new("test\x07");
        assert!(r.escaped().contains("\\x07"));
    }

    #[test]
    fn escapes_bidi() {
        let s = "a\u{202E}b"; // right-to-left override
        let escaped = escape_for_display(s);
        assert!(escaped.contains("\\u{202e}") || escaped.contains("\\u{202E}"));
        assert!(!escaped.contains('\u{202E}'));
    }

    #[test]
    fn escapes_invisible() {
        let s = "a\u{200B}b"; // zero-width space
        let escaped = escape_for_display(s);
        assert!(escaped.contains("200b") || escaped.contains("200B"));
    }

    #[test]
    fn escapes_c1() {
        let s = "a\u{0085}b";
        let escaped = escape_for_display(s);
        assert!(escaped.contains("\\u{"));
    }
}
