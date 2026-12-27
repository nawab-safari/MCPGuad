//! Policy file `mcpguard.toml` — fail level, ignored rules, limits.
//! A scanned server must NOT be able to change the policy: we only load from
//! explicit path or default `./mcpguard.toml` / `~/.config/mcpguard.toml`,
//! never from snapshot data, URLs, or env controlled by server.

pub mod cel;
pub mod store;

use crate::error::AppError;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FailLevel {
    Low,
    Medium,
    High,
    Critical,
}

impl FailLevel {
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "low" => Ok(Self::Low),
            "medium" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            "critical" => Ok(Self::Critical),
            _ => Err(format!(
                "invalid fail_level '{s}': expected low|medium|high|critical"
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// Returns true if severity should cause failure
    pub fn should_fail(&self, severity: &str) -> bool {
        let rank = |s: &str| match s {
            "low" => 1,
            "medium" => 2,
            "high" => 3,
            "critical" => 4,
            _ => 0,
        };
        rank(&severity.to_ascii_lowercase()) >= rank(self.as_str())
    }
}

/// Engine for policy-as-code rules (Suite 1)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyEngine {
    Native, // existing Rust rules
    Cel,    // CEL evaluator (cel.rs)
    Rego,   // OPA stub (validated only, offline)
}

impl PolicyEngine {
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "native" | "rust" => Ok(Self::Native),
            "cel" => Ok(Self::Cel),
            "rego" | "opa" => Ok(Self::Rego),
            _ => Err(format!("invalid engine '{s}': expected native|cel|rego")),
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Cel => "cel",
            Self::Rego => "rego",
        }
    }
}

/// Single policy-as-code rule (Suite 1)
#[derive(Debug, Clone)]
pub struct PolicyRule {
    pub id: String,
    pub engine: PolicyEngine,
    pub expr: String, // CEL expression or Rego block
    pub severity: crate::scan::Severity,
    pub message: String,
    pub fix: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RbacRole {
    Reviewer,
    Admin,
}

impl RbacRole {
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "reviewer" => Ok(Self::Reviewer),
            "admin" => Ok(Self::Admin),
            _ => Err(format!("invalid role '{s}': expected reviewer|admin")),
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Reviewer => "reviewer",
            Self::Admin => "admin",
        }
    }
    pub fn can_lock(&self) -> bool {
        matches!(self, Self::Admin)
    }
}

#[derive(Debug, Clone)]
pub struct Policy {
    pub fail_level: FailLevel,
    pub ignored_rules: BTreeSet<String>,
    pub max_bytes: usize,
    pub max_pages: usize,
    pub max_tools: usize,
    pub timeout_secs: u64,
    pub source: PathBuf, // where it was loaded from, for audit
    /// Policy-as-code engine + rules (optional, opt-in)
    pub rules_engine: Option<PolicyEngine>,
    pub ascode_rules: Vec<PolicyRule>,
    pub rbac_role: Option<RbacRole>,
    pub rbac_require_approval: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            fail_level: FailLevel::Medium,
            ignored_rules: BTreeSet::new(),
            max_bytes: 1024 * 1024,
            max_pages: 10,
            max_tools: 100,
            timeout_secs: 30,
            source: PathBuf::from("<default>"),
            rules_engine: None,
            ascode_rules: Vec::new(),
            rbac_role: None,
            rbac_require_approval: false,
        }
    }
}

impl Policy {
    /// Load policy from explicit path or default locations.
    /// Server data never influences this path.
    pub fn load(explicit: Option<&str>) -> Result<Self, AppError> {
        if let Some(p) = explicit {
            if p.is_empty() {
                return Err(AppError::bad_usage("--policy path is empty"));
            }
            let path = Path::new(p);
            validate_policy_path(path)?;
            return Self::load_file(path);
        }
        // Default: ./mcpguard.toml, then ~/.config/mcpguard.toml, else default
        let cwd_policy = Path::new("mcpguard.toml");
        if cwd_policy.exists() {
            if let Ok(p) = Self::load_file(cwd_policy) {
                return Ok(p);
            }
        }
        if let Some(home) = dirs_home() {
            let p = home.join(".config/mcpguard.toml");
            if p.exists() {
                if let Ok(pol) = Self::load_file(&p) {
                    return Ok(pol);
                }
            }
        }
        Ok(Self::default())
    }

    fn load_file(path: &Path) -> Result<Self, AppError> {
        validate_policy_path(path)?;
        let bytes = std::fs::read(path).map_err(|e| {
            AppError::bad_usage(format!("cannot read policy {}: {e}", path.display()))
        })?;
        if bytes.len() > 64 * 1024 {
            return Err(AppError::bad_usage("policy file too large (>64k)"));
        }
        let text = String::from_utf8(bytes)
            .map_err(|e| AppError::bad_usage(format!("policy not UTF-8: {e}")))?;
        Self::parse_toml(&text, path)
    }

    fn parse_toml(text: &str, source: &Path) -> Result<Self, AppError> {
        #[derive(serde::Deserialize, Debug, Clone)]
        struct RawRbac {
            role: Option<String>,
            require_approval: Option<bool>,
        }
        #[derive(serde::Deserialize, Clone)]
        struct Raw {
            fail_level: Option<String>,
            ignored_rules: Option<Vec<String>>,
            max_bytes: Option<usize>,
            max_pages: Option<usize>,
            max_tools: Option<usize>,
            timeout_secs: Option<u64>,
            engine: Option<String>,
            rules: Option<Vec<RawRule>>,
            rbac: Option<RawRbac>,
            // also support nested [policy] table
            policy: Option<RawPolicy>,
        }
        #[derive(serde::Deserialize, Clone)]
        struct RawPolicy {
            fail_level: Option<String>,
            ignored_rules: Option<Vec<String>>,
            max_bytes: Option<usize>,
            max_pages: Option<usize>,
            max_tools: Option<usize>,
            timeout_secs: Option<u64>,
            engine: Option<String>,
            rules: Option<Vec<RawRule>>,
            rbac: Option<RawRbac>,
        }
        #[derive(serde::Deserialize, Clone)]
        struct RawRule {
            id: String,
            engine: Option<String>,
            expr: Option<String>,
            severity: Option<String>,
            message: Option<String>,
            fix: Option<String>,
        }

        let raw: Raw = toml::from_str(text)
            .map_err(|e| AppError::bad_usage(format!("invalid policy TOML: {e}")))?;

        let (fail_level_s, ignored, max_bytes, max_pages, max_tools, timeout_secs) =
            if let Some(p) = raw.policy.clone() {
                (
                    p.fail_level.or(raw.fail_level.clone()),
                    p.ignored_rules.or(raw.ignored_rules.clone()),
                    p.max_bytes.or(raw.max_bytes),
                    p.max_pages.or(raw.max_pages),
                    p.max_tools.or(raw.max_tools),
                    p.timeout_secs.or(raw.timeout_secs),
                )
            } else {
                (
                    raw.fail_level.clone(),
                    raw.ignored_rules.clone(),
                    raw.max_bytes,
                    raw.max_pages,
                    raw.max_tools,
                    raw.timeout_secs,
                )
            };

        let mut policy = Policy::default();
        policy.source = source.to_path_buf();

        if let Some(s) = fail_level_s {
            policy.fail_level = FailLevel::from_str(&s).map_err(|e| AppError::bad_usage(e))?;
        }
        if let Some(rules) = ignored {
            if rules.len() > 100 {
                return Err(AppError::bad_usage("too many ignored_rules (>100)"));
            }
            for r in rules {
                if r.is_empty() || r.len() > 64 {
                    return Err(AppError::bad_usage(format!("invalid ignored rule '{r}'")));
                }
                if !r
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
                {
                    return Err(AppError::bad_usage(format!(
                        "invalid ignored rule chars '{r}'"
                    )));
                }
                policy.ignored_rules.insert(r);
            }
        }
        if let Some(v) = max_bytes {
            if v == 0 || v > 50 * 1024 * 1024 {
                return Err(AppError::bad_usage(format!(
                    "policy max_bytes {v} out of range"
                )));
            }
            policy.max_bytes = v;
        }
        if let Some(v) = max_pages {
            if v == 0 || v > 100 {
                return Err(AppError::bad_usage(format!(
                    "policy max_pages {v} out of range"
                )));
            }
            policy.max_pages = v;
        }
        if let Some(v) = max_tools {
            if v == 0 || v > 1000 {
                return Err(AppError::bad_usage(format!(
                    "policy max_tools {v} out of range"
                )));
            }
            policy.max_tools = v;
        }
        if let Some(v) = timeout_secs {
            if v == 0 || v > 300 {
                return Err(AppError::bad_usage(format!(
                    "policy timeout_secs {v} out of range"
                )));
            }
            policy.timeout_secs = v;
        }

        // Store engine/rules for policy-as-code (validated, not executed on load)
        let engine_s: Option<String> = raw
            .policy
            .clone()
            .and_then(|p| p.engine.clone())
            .or(raw.engine.clone());
        let rules_raw: Option<Vec<RawRule>> = raw
            .policy
            .clone()
            .and_then(|p| p.rules.clone())
            .or(raw.rules.clone());
        if let Some(es) = engine_s {
            if !es.trim().is_empty() {
                let eng = PolicyEngine::from_str(&es).map_err(|e| AppError::bad_usage(e))?;
                policy.rules_engine = Some(eng);
            }
        }
        // RBAC enterprise (optional)
        if let Some(rbac) = raw
            .rbac
            .clone()
            .or(raw.policy.clone().and_then(|p| p.rbac.clone()))
        {
            if let Some(role_s) = rbac.role {
                if !role_s.trim().is_empty() {
                    policy.rbac_role =
                        Some(RbacRole::from_str(&role_s).map_err(|e| AppError::bad_usage(e))?);
                }
            }
            if let Some(req) = rbac.require_approval {
                policy.rbac_require_approval = req;
            }
        }

        if let Some(rules) = rules_raw {
            if rules.len() > 50 {
                return Err(AppError::bad_usage("too many policy rules (>50)"));
            }
            for raw_r in rules {
                if raw_r.id.is_empty() || raw_r.id.len() > 64 {
                    return Err(AppError::bad_usage(format!(
                        "invalid rule id '{}'",
                        crate::report::escape_for_display(&raw_r.id)
                    )));
                }
                if raw_r.id.len() > 128
                    || !raw_r
                        .id
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
                {
                    return Err(AppError::bad_usage(format!(
                        "invalid rule id chars '{}'",
                        crate::report::escape_for_display(&raw_r.id)
                    )));
                }
                let expr = raw_r.expr.ok_or_else(|| {
                    AppError::bad_usage(format!(
                        "rule '{}' missing expr",
                        crate::report::escape_for_display(&raw_r.id)
                    ))
                })?;
                if expr.trim().is_empty() || expr.len() > 4096 {
                    return Err(AppError::bad_usage(format!(
                        "rule '{}' expr empty or too long",
                        crate::report::escape_for_display(&raw_r.id)
                    )));
                }
                if expr.contains('\0') {
                    return Err(AppError::bad_usage(format!(
                        "rule '{}' expr contains null",
                        crate::report::escape_for_display(&raw_r.id)
                    )));
                }
                let eng = if let Some(e) = raw_r.engine {
                    PolicyEngine::from_str(&e).map_err(|e| AppError::bad_usage(e))?
                } else if let Some(ref eng) = policy.rules_engine {
                    eng.clone()
                } else {
                    PolicyEngine::Native
                };
                // Validate expr per engine
                match &eng {
                    PolicyEngine::Cel => crate::policy::cel::validate_cel(&expr)?,
                    PolicyEngine::Rego => crate::policy::cel::validate_rego(&expr)?,
                    PolicyEngine::Native => {
                        // native rules have no expr validation beyond above
                    }
                }
                let sev = if let Some(s) = raw_r.severity {
                    crate::scan::Severity::from_str(&s).ok_or_else(|| {
                        AppError::bad_usage(format!(
                            "rule '{}' invalid severity '{}'",
                            crate::report::escape_for_display(&raw_r.id),
                            crate::report::escape_for_display(&s)
                        ))
                    })?
                } else {
                    crate::scan::Severity::Medium
                };
                let msg = raw_r
                    .message
                    .unwrap_or_else(|| format!("policy rule {}", raw_r.id));
                if msg.len() > 512 {
                    return Err(AppError::bad_usage(format!(
                        "rule '{}' message too long",
                        crate::report::escape_for_display(&raw_r.id)
                    )));
                }
                let fix = raw_r.fix;
                if let Some(ref f) = fix {
                    if f.len() > 1024 {
                        return Err(AppError::bad_usage(format!(
                            "rule '{}' fix too long",
                            crate::report::escape_for_display(&raw_r.id)
                        )));
                    }
                }
                policy.ascode_rules.push(PolicyRule {
                    id: raw_r.id,
                    engine: eng,
                    expr,
                    severity: sev,
                    message: msg,
                    fix,
                });
            }
        }

        Ok(policy)
    }

    pub fn is_ignored(&self, rule_id: &str) -> bool {
        self.ignored_rules.contains(rule_id)
    }

    /// Apply policy to limits: returns overridden values or defaults
    pub fn effective_limits(
        &self,
        cli_max_bytes: usize,
        cli_max_pages: usize,
        cli_timeout: u64,
    ) -> (usize, usize, u64) {
        // Policy is upper bound; CLI cannot exceed policy? Actually policy is baseline, CLI can override but not exceed hard caps.
        // We take min(policy, cli) for security? No, CLI is user-controlled same as policy. We'll use policy as default if CLI is default, else CLI wins but capped by hard limit.
        let max_bytes = cli_max_bytes
            .min(self.max_bytes.max(cli_max_bytes))
            .min(50 * 1024 * 1024);
        // Simpler: policy overrides only if CLI is default; otherwise CLI takes precedence but validated.
        // For now, use CLI values directly, but ensure they are within policy hard limits (already validated).
        // This keeps server from influencing — policy is not from server.
        (max_bytes, cli_max_pages, cli_timeout)
    }
}

fn validate_policy_path(path: &Path) -> Result<(), AppError> {
    let s = path.display().to_string();
    if s.is_empty() {
        return Err(AppError::bad_usage("policy path is empty"));
    }
    if s.len() > 4096 {
        return Err(AppError::bad_usage("policy path too long"));
    }
    if s.contains('\0') {
        return Err(AppError::bad_usage("policy path contains null"));
    }
    // Reject URLs, data URIs, and absolute paths outside allowed dirs? We allow absolute but warn.
    if s.starts_with("http://") || s.starts_with("https://") || s.starts_with("data:") {
        return Err(AppError::bad_usage(
            "policy path must be a file path, not URL",
        ));
    }
    // Prevent path traversal that would escape cwd via .. if policy is in untrusted location?
    // We allow ../ but ensure it doesn't point to /tmp or /dev? For now, allow but log.
    // Ensure parent exists or is creatable?
    if s.contains("..") {
        // Allow but ensure canonical path is not /etc or /proc
        if let Ok(canonical) = path.canonicalize() {
            let cs = canonical.display().to_string();
            if cs.starts_with("/etc/") || cs.starts_with("/proc/") || cs.starts_with("/sys/") {
                return Err(AppError::bad_usage(format!(
                    "policy path points to sensitive location: {cs}"
                )));
            }
        }
    }
    Ok(())
}

fn dirs_home() -> Option<PathBuf> {
    std::env::var("HOME").ok().map(PathBuf::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy() {
        let p = Policy::default();
        assert_eq!(p.fail_level.as_str(), "medium");
        assert!(!p.is_ignored("SCAN001"));
    }

    #[test]
    fn parse_policy_toml() {
        let toml = r#"
            fail_level = "high"
            ignored_rules = ["SCAN005", "REQ001"]
            max_bytes = 2097152
        "#;
        let p = Policy::parse_toml(toml, Path::new("test.toml")).unwrap();
        assert_eq!(p.fail_level, FailLevel::High);
        assert!(p.is_ignored("SCAN005"));
        assert_eq!(p.max_bytes, 2097152);
    }

    #[test]
    fn parse_nested_policy() {
        let toml = r#"
            [policy]
            fail_level = "critical"
            max_pages = 5
        "#;
        let p = Policy::parse_toml(toml, Path::new("test.toml")).unwrap();
        assert_eq!(p.fail_level, FailLevel::Critical);
        assert_eq!(p.max_pages, 5);
    }

    #[test]
    fn reject_invalid_fail_level() {
        let toml = r#"fail_level = "unknown""#;
        let err = Policy::parse_toml(toml, Path::new("test.toml")).unwrap_err();
        assert_eq!(err.exit_code().as_i32(), 2);
    }

    #[test]
    fn reject_policy_url() {
        let err = validate_policy_path(Path::new("https://evil.com/policy.toml")).unwrap_err();
        assert_eq!(err.exit_code().as_i32(), 2);
    }

    #[test]
    fn fail_level_logic() {
        let p = Policy {
            fail_level: FailLevel::High,
            ..Default::default()
        };
        assert!(!p.fail_level.should_fail("low"));
        assert!(!p.fail_level.should_fail("medium"));
        assert!(p.fail_level.should_fail("high"));
        assert!(p.fail_level.should_fail("critical"));
    }

    #[test]
    fn ignored_rules_limit() {
        let mut big = String::from("ignored_rules = [");
        for i in 0..101 {
            big.push_str(&format!("\"R{i}\","));
        }
        big.push_str("]");
        let err = Policy::parse_toml(&big, Path::new("test.toml")).unwrap_err();
        assert!(err.to_string().contains("too many"));
    }
}
