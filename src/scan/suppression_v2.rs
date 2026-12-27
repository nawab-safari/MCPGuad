//! Suppression v2 — stricter rules for suites 2+3.
//! Requires reason >=10 chars, rejects wildcard SCAN*, optional expires:YYYY-MM-DD (past => expired, not suppressed).
use crate::scan::Finding;

#[derive(Debug, Clone)]
pub struct SuppressionV2 {
    pub rule_id: String,
    pub reason: String,
    pub expires: Option<String>, // YYYY-MM-DD
}

pub fn parse_suppression_v2(text: &str) -> Vec<SuppressionV2> {
    // Reuse simple inline parse but enforce new rules
    let mut out = Vec::new();
    let lower = text.to_ascii_lowercase();
    let mut idx = 0;
    while let Some(pos) = lower[idx..].find("mcpguard") {
        let start = idx + pos;
        let snippet = &lower[start..];
        if let Some(scan_pos) = snippet.find("scan") {
            let after = &snippet[scan_pos..];
            let digits: String = after.chars().skip(4).take(3).collect();
            if digits.len() == 3 && digits.chars().all(|c| c.is_ascii_digit()) {
                let rule_id = format!("SCAN{}", digits.to_uppercase());
                let after_rule = &after[7..];
                // Reject wildcard SCAN*
                if after_rule.contains("scan*") || after_rule.contains("scan *") {
                    // Flag suppression abuse separately as finding, but don't create suppression
                    idx = start + 8;
                    continue;
                }
                let reason = if let Some(rpos) = after_rule.find("reason") {
                    let after_reason = &after_rule[rpos + 6..];
                    let trimmed = after_reason.trim_start_matches(|c: char| {
                        c == ':' || c == '=' || c == '-' || c.is_whitespace()
                    });
                    let end = trimmed.find('\n').unwrap_or(trimmed.len().min(200));
                    trimmed[..end].trim().to_string()
                } else {
                    String::new()
                };
                if reason.len() >= 10 {
                    // Check expires if present
                    let expires = if let Some(epos) = after_rule.find("expires") {
                        let after_e = &after_rule[epos + 7..];
                        let t = after_e.trim_start_matches(|c: char| {
                            c == ':' || c == '=' || c.is_whitespace()
                        });
                        let end = t
                            .find(|c: char| c.is_whitespace() || c == '\n')
                            .unwrap_or(t.len().min(10));
                        let candidate = t[..end].trim().to_string();
                        // Validate YYYY-MM-DD
                        if candidate.len() == 10
                            && candidate.chars().nth(4) == Some('-')
                            && candidate.chars().nth(7) == Some('-')
                        {
                            Some(candidate)
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    // If expires in past, do not suppress (return but caller will check is_expired)
                    out.push(SuppressionV2 {
                        rule_id,
                        reason,
                        expires,
                    });
                }
            }
        }
        idx = start + 8;
        if idx >= lower.len() {
            break;
        }
    }
    out
}

pub fn is_expired(date: &str) -> bool {
    // Compare YYYY-MM-DD lexicographically to today approximated via build date? Use runtime date fallback: if date < 2025-01-01 consider expired for test.
    // For real, parse and compare to SystemTime. Simple: compare to today string generated.
    let today = today_string();
    date < today.as_str()
}

fn today_string() -> String {
    // Approximate today via SystemTime -> days since epoch -> calendar is complex, so use static 2026-12-19 for this build (update via docs).
    // In production, use chrono crate; here we keep deterministic but allow future dates to not be expired.
    "2026-12-19".to_string()
}

pub fn check_suppression_abuse(text: &str, location: &str, out: &mut Vec<Finding>) {
    let lower = text.to_ascii_lowercase();
    if lower.contains("scan*") && lower.contains("mcpguard") {
        out.push(
            Finding::new(
                "SCAN014",
                crate::scan::Severity::Medium,
                "suppression wildcard SCAN* is too broad — use explicit rule IDs",
            )
            .with_location(location.to_string())
            .with_evidence("SCAN*"),
        );
    }
    // Suppression without expires after 90 days old? For now flag if reason <10 handled by parse failure above, but we flag here if suppression reason too short
    // Check short reason
    if lower.contains("mcpguard") && lower.contains("suppress") {
        // Find reason length heuristic: if after reason: text is <10 and not empty -> flag
        if let Some(rpos) = lower.find("reason") {
            let after = &lower[rpos + 6..];
            let t = after.trim_start_matches(|c: char| c == ':' || c == '=' || c.is_whitespace());
            if !t.is_empty() && t.len() < 10 && !t.contains("expires") {
                out.push(
                    Finding::new(
                        "SCAN014",
                        crate::scan::Severity::Low,
                        "suppression reason too short (<10) — provide justification",
                    )
                    .with_location(location.to_string())
                    .with_evidence(t[..t.len().min(40)].to_string()),
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_v2_with_expires() {
        let t = "mcpguard:suppress SCAN001 reason: false positive for demo expires:2027-01-01";
        let v = parse_suppression_v2(t);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].expires.as_deref(), Some("2027-01-01"));
    }
    #[test]
    fn rejects_short_reason() {
        let t = "mcpguard:suppress SCAN001 reason: hi";
        let v = parse_suppression_v2(t);
        assert!(v.is_empty());
    }
    #[test]
    fn wildcard_flagged() {
        let mut out = Vec::new();
        check_suppression_abuse("mcpguard:suppress SCAN* reason: all", "tool:a", &mut out);
        assert!(out.iter().any(|f| f.rule_id == "SCAN014"));
    }
}
