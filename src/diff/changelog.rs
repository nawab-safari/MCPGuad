//! Auto-changelog generator for Diff — Markdown.
use crate::diff::{
    impact::{classify_diff, Impact},
    DiffResult,
};

pub fn generate_changelog(
    diff: &DiffResult,
    from_version: Option<&str>,
    to_version: Option<&str>,
) -> String {
    if !diff.has_changes {
        return "No changes.\n".to_string();
    }
    let impact = classify_diff(diff);
    let mut out = String::new();
    out.push_str(&format!(
        "# Changelog {} -> {}\n\n",
        from_version.unwrap_or("snapshot"),
        to_version.unwrap_or("snapshot")
    ));
    out.push_str(&format!("**Impact: {}** — {}\n\n", impact, diff.summary));
    if impact == Impact::Breaking {
        out.push_str("> [!CAUTION]\n> This release contains **BREAKING** changes. Review before merging.\n\n");
    }
    if !diff.added_tools.is_empty() {
        out.push_str("### Added tools\n");
        for t in &diff.added_tools {
            out.push_str(&format!("- `{}`\n", crate::report::escape_for_display(t)));
        }
        out.push('\n');
    }
    if !diff.removed_tools.is_empty() {
        out.push_str("### Removed tools\n");
        for t in &diff.removed_tools {
            out.push_str(&format!("- `{}`\n", crate::report::escape_for_display(t)));
        }
        out.push('\n');
    }
    if !diff.modified_tools.is_empty() {
        out.push_str("### Modified tools\n");
        for t in &diff.modified_tools {
            out.push_str(&format!("- `{}`\n", crate::report::escape_for_display(t)));
        }
        out.push('\n');
    }
    if !diff.schema_changes.is_empty() {
        out.push_str("### Schema changes\n");
        for sc in &diff.schema_changes {
            let imp = crate::diff::impact::classify_change(sc);
            out.push_str(&format!(
                "- [{} {}] `{}`: {} ({})\n",
                imp,
                sc.severity,
                crate::report::escape_for_display(&sc.path),
                crate::report::escape_for_display(&sc.message),
                sc.rule_id
            ));
        }
        out.push('\n');
    }
    if !diff.description_diffs.is_empty() {
        out.push_str("### Description changes\n");
        for wd in &diff.description_diffs {
            out.push_str(&format!(
                "- {}: {}\n",
                crate::report::escape_for_display(&wd.tool),
                crate::report::escape_for_display(&wd.summary)
            ));
        }
        out.push('\n');
    }
    // Extended entities (Suite1): show if present via summary already, but include placeholder
    if !diff.added_resources.is_empty() || !diff.removed_resources.is_empty() {
        out.push_str("### Resources\n");
        for r in &diff.added_resources {
            out.push_str(&format!(
                "- added `{}`\n",
                crate::report::escape_for_display(r)
            ));
        }
        for r in &diff.removed_resources {
            out.push_str(&format!(
                "- removed `{}`\n",
                crate::report::escape_for_display(r)
            ));
        }
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::DiffResult;
    #[test]
    fn changelog_for_clean() {
        let d = DiffResult::clean();
        assert!(generate_changelog(&d, None, None).contains("No changes"));
    }
    #[test]
    fn changelog_breaking() {
        let mut d = DiffResult::with_changes("breaking");
        d.removed_tools.push("old_tool".to_string());
        let md = generate_changelog(&d, Some("v1"), Some("v2"));
        assert!(md.contains("BREAKING"));
        assert!(md.contains("old_tool"));
        assert!(md.contains("v1 -> v2"));
    }
}
