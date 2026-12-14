//! Reporting utilities (stub for Part 1).
//! Will escape control, ANSI, bidi and invisible characters before printing.

/// Escape control and ANSI sequences for safe terminal output.
/// This is a simplified version for Part 1; Part 2 will handle bidi and invisibles fully.
#[must_use]
pub fn escape_for_display(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\u{0000}'..='\u{001F}' | '\u{007F}' => {
                // Control characters -> escaped hex (includes ESC \x1b)
                out.push_str(&format!("\\x{:02x}", ch as u32));
            }
            _ => out.push(ch),
        }
    }
    out
}

/// Report stub.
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
        // The ESC char is \x1b (27) which is in control range, so also escaped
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
}
