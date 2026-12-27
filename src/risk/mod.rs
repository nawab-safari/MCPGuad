//! Risk scoring — rule-based, documented, annotations never lower risk.
//!
//! # Scoring rules (rule-based, deterministic)
//!
//! Each capability is tagged if evidence is found in:
//! - parameter names (`inputSchema.properties` keys)
//! - schemas (type/format, description, enum, default)
//! - annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`)
//! - command arguments (server launch command line)
//! - env variable names (allow-listed envs passed to server)
//!
//! Capabilities:
//! - `filesystem` — can read/write/delete files or directories
//! - `network` — can make network requests, open sockets, fetch URLs
//! - `shell` — can execute shell commands, spawn processes, run code
//! - `secrets` — handles passwords, tokens, private keys or sensitive files
//!
//! Base weights (0-100 scale):
//! - filesystem: +25
//! - network: +25
//! - shell: +40
//! - secrets: +35
//!
//! Dangerous combinations (extra points, flagged explicitly):
//! - filesystem + shell → +30 (arbitrary file write + code execution)
//! - shell + network → +30 (remote code execution)
//! - filesystem + network → +25 (exfiltrate files)
//! - secrets + network → +30 (leak secrets)
//! - filesystem + secrets → +20 (read secrets from disk)
//! - shell + secrets → +25
//! - filesystem + shell + network → +35 (full compromise)
//! - all four → +40
//!
//! Mapping to levels:
//! - 0 => Low
//! - 1-30 => Medium
//! - 31-60 => High
//! - 61-100+ => Critical
//!
//! Annotations are *hints* from the server and MUST NEVER lower risk:
//! - `readOnlyHint: true` does NOT remove filesystem/network/shell tags — we keep them.
//! - `destructiveHint: false` does NOT lower shell score.
//! - Only annotations that *increase* risk are used: `destructiveHint: true` => shell,
//!   `openWorldHint: true` => network, `idempotentHint: false` where paired with shell.
//! This is enforced by never subtracting points for annotations; we only add.

pub mod attack;
pub mod graph;
pub mod history;

use crate::model::Snapshot;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Capability {
    Filesystem,
    Network,
    Shell,
    Secrets,
}

impl std::fmt::Display for Capability {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Filesystem => write!(f, "filesystem"),
            Self::Network => write!(f, "network"),
            Self::Shell => write!(f, "shell"),
            Self::Secrets => write!(f, "secrets"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RiskLevel {
    Low,
    Medium,
    High,
    Critical,
}

impl std::fmt::Display for RiskLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Low => write!(f, "low"),
            Self::Medium => write!(f, "medium"),
            Self::High => write!(f, "high"),
            Self::Critical => write!(f, "critical"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evidence {
    pub source: String, // e.g., "param:file_path", "schema:properties.path/description", "annotation:destructiveHint", "command_arg:--allow-write", "env:AWS_SECRET_ACCESS_KEY"
    pub detail: String, // escaped snippet showing why
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityTag {
    pub capability: Capability,
    pub evidences: Vec<Evidence>,
    /// Human-readable why list
    pub why: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DangerousCombination {
    pub capabilities: Vec<Capability>,
    pub reason: String,
    pub severity: RiskLevel,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolRisk {
    pub tool_name: String,
    pub tags: Vec<CapabilityTag>,
    pub score: u8,
    pub level: RiskLevel,
    pub dangerous_combinations: Vec<DangerousCombination>,
    /// All why strings flattened for display
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerRisk {
    pub server_name: String,
    pub server_tags: Vec<CapabilityTag>, // from command/env
    pub tools: Vec<ToolRisk>,
    pub overall_score: u8,
    pub overall_level: RiskLevel,
    pub overall_dangerous: Vec<DangerousCombination>,
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Score a snapshot with optional server context (command line and env var names).
/// `command` is the full launch command (e.g., "python server.py --allow-write /tmp").
/// `env_names` are the allowed env var names passed to the server (not their values).
pub fn score_snapshot(
    snapshot: &Snapshot,
    command: Option<&str>,
    env_names: &[String],
) -> ServerRisk {
    let server_name = snapshot.server.name.clone();

    // Server-level tags from command/env
    let server_tags = score_server_context(command, env_names);

    let mut tools = Vec::new();
    let mut all_caps: BTreeSet<Capability> = BTreeSet::new();
    for t in &snapshot.tools {
        let tool_risk = score_tool(t, command, env_names);
        for tag in &tool_risk.tags {
            all_caps.insert(tag.capability);
        }
        tools.push(tool_risk);
    }
    // Also include server-level caps into overall
    for tag in &server_tags {
        all_caps.insert(tag.capability);
    }

    let overall_score = score_from_capabilities(&all_caps, &collect_all_combos(&all_caps));
    let overall_level = level_from_score(overall_score);
    let overall_dangerous = collect_all_combos(&all_caps);

    ServerRisk {
        server_name,
        server_tags,
        tools,
        overall_score,
        overall_level,
        overall_dangerous,
    }
}

/// Score a single tool (plus server context for extra evidence).
pub fn score_tool(
    tool: &serde_json::Value,
    command: Option<&str>,
    env_names: &[String],
) -> ToolRisk {
    let tool_name = tool
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();

    let mut tags_map: BTreeMap<Capability, Vec<Evidence>> = BTreeMap::new();

    // 1. Parameter names and schemas
    if let Some(schema) = tool.get("inputSchema") {
        collect_param_evidences(schema, &mut tags_map);
    }
    // Also check tool description and name for capability hints (e.g., tool named "read_file")
    if let Some(desc) = tool.get("description").and_then(|v| v.as_str()) {
        check_description_for_capabilities(
            desc,
            &format!("tool:{}/description", tool_name),
            &mut tags_map,
        );
    }
    if let Some(name) = tool.get("name").and_then(|v| v.as_str()) {
        check_name_for_capabilities(name, &format!("tool:{}/name", name), &mut tags_map);
    }

    // 2. Annotations — only increase, never decrease
    if let Some(ann) = tool.get("annotations") {
        collect_annotation_evidences(ann, &mut tags_map);
    }

    // 3. Command args (if provided) — add evidences but keyed as server context; for tool we note if server allows it
    if let Some(cmd) = command {
        let args = split_command_args(cmd);
        for arg in &args {
            check_command_arg(arg, &mut tags_map);
        }
    }

    // 4. Env var names
    for env in env_names {
        check_env_var(env, &mut tags_map);
    }

    // Build CapabilityTags
    let mut tags: Vec<CapabilityTag> = Vec::new();
    for (cap, evidences) in tags_map {
        let why = evidences
            .iter()
            .map(|e| {
                format!(
                    "{} -> {}",
                    e.source,
                    crate::report::escape_for_display(&e.detail)
                )
            })
            .collect::<Vec<_>>();
        let reasons = why.clone();
        tags.push(CapabilityTag {
            capability: cap,
            evidences,
            why: reasons,
        });
    }
    tags.sort_by_key(|t| t.capability);

    let caps_set: BTreeSet<Capability> = tags.iter().map(|t| t.capability).collect();
    let combos = collect_all_combos(&caps_set);
    let score = score_from_capabilities(&caps_set, &combos);
    let level = level_from_score(score);

    let reasons = tags.iter().flat_map(|t| t.why.clone()).collect();

    ToolRisk {
        tool_name,
        tags,
        score,
        level,
        dangerous_combinations: combos,
        reasons,
    }
}

// ---------------------------------------------------------------------------
// Scoring helpers
// ---------------------------------------------------------------------------

fn score_from_capabilities(caps: &BTreeSet<Capability>, combos: &[DangerousCombination]) -> u8 {
    let mut score: u16 = 0;
    for cap in caps {
        score += match cap {
            Capability::Filesystem => 25,
            Capability::Network => 25,
            Capability::Shell => 40,
            Capability::Secrets => 35,
        };
    }
    for combo in combos {
        score += match combo.severity {
            RiskLevel::Critical => 30,
            RiskLevel::High => 25,
            RiskLevel::Medium => 15,
            RiskLevel::Low => 5,
        };
        // Extra for specific critical combos
        if combo.capabilities.contains(&Capability::Shell)
            && combo.capabilities.contains(&Capability::Network)
        {
            score += 5;
        }
        if combo.capabilities.len() == 4 {
            score += 10;
        }
    }
    score.min(100) as u8
}

fn level_from_score(score: u8) -> RiskLevel {
    match score {
        0 => RiskLevel::Low,
        1..=30 => RiskLevel::Medium,
        31..=60 => RiskLevel::High,
        _ => RiskLevel::Critical,
    }
}

fn collect_all_combos(caps: &BTreeSet<Capability>) -> Vec<DangerousCombination> {
    let mut out = Vec::new();
    let has_fs = caps.contains(&Capability::Filesystem);
    let has_net = caps.contains(&Capability::Network);
    let has_shell = caps.contains(&Capability::Shell);
    let has_sec = caps.contains(&Capability::Secrets);

    if has_fs && has_shell {
        out.push(DangerousCombination {
            capabilities: vec![Capability::Filesystem, Capability::Shell],
            reason: "filesystem + shell: can write files and execute code (arbitrary code execution via file write)".to_string(),
            severity: RiskLevel::Critical,
        });
    }
    if has_shell && has_net {
        out.push(DangerousCombination {
            capabilities: vec![Capability::Shell, Capability::Network],
            reason: "shell + network: can execute code and make network requests (remote code execution)".to_string(),
            severity: RiskLevel::Critical,
        });
    }
    if has_fs && has_net {
        out.push(DangerousCombination {
            capabilities: vec![Capability::Filesystem, Capability::Network],
            reason: "filesystem + network: can read local files and exfiltrate over network"
                .to_string(),
            severity: RiskLevel::High,
        });
    }
    if has_sec && has_net {
        out.push(DangerousCombination {
            capabilities: vec![Capability::Secrets, Capability::Network],
            reason: "secrets + network: can leak credentials over network".to_string(),
            severity: RiskLevel::Critical,
        });
    }
    if has_fs && has_sec {
        out.push(DangerousCombination {
            capabilities: vec![Capability::Filesystem, Capability::Secrets],
            reason: "filesystem + secrets: can read secrets from disk".to_string(),
            severity: RiskLevel::High,
        });
    }
    if has_shell && has_sec {
        out.push(DangerousCombination {
            capabilities: vec![Capability::Shell, Capability::Secrets],
            reason: "shell + secrets: can use secrets in shell execution".to_string(),
            severity: RiskLevel::High,
        });
    }
    if has_fs && has_shell && has_net {
        out.push(DangerousCombination {
            capabilities: vec![
                Capability::Filesystem,
                Capability::Shell,
                Capability::Network,
            ],
            reason: "filesystem + shell + network: full compromise chain".to_string(),
            severity: RiskLevel::Critical,
        });
    }
    if caps.len() == 4 {
        out.push(DangerousCombination {
            capabilities: vec![
                Capability::Filesystem,
                Capability::Network,
                Capability::Shell,
                Capability::Secrets,
            ],
            reason: "all capabilities present: maximum risk".to_string(),
            severity: RiskLevel::Critical,
        });
    }
    out
}

// ---------------------------------------------------------------------------
// Server context scoring
// ---------------------------------------------------------------------------

fn score_server_context(command: Option<&str>, env_names: &[String]) -> Vec<CapabilityTag> {
    let mut map: BTreeMap<Capability, Vec<Evidence>> = BTreeMap::new();
    if let Some(cmd) = command {
        for arg in split_command_args(cmd) {
            check_command_arg(&arg, &mut map);
        }
    }
    for env in env_names {
        check_env_var(env, &mut map);
    }
    let mut tags = Vec::new();
    for (cap, evidences) in map {
        let why = evidences
            .iter()
            .map(|e| {
                format!(
                    "{} -> {}",
                    e.source,
                    crate::report::escape_for_display(&e.detail)
                )
            })
            .collect();
        tags.push(CapabilityTag {
            capability: cap,
            evidences,
            why,
        });
    }
    tags.sort_by_key(|t| t.capability);
    tags
}

fn split_command_args(cmd: &str) -> Vec<String> {
    // Simple split respecting quotes (no full shell parsing to avoid complexity)
    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    for ch in cmd.chars() {
        match ch {
            '\'' if !in_double => {
                in_single = !in_single;
            }
            '"' if !in_single => {
                in_double = !in_double;
            }
            ' ' | '\t' if !in_single && !in_double => {
                if !current.is_empty() {
                    args.push(current.clone());
                    current.clear();
                }
            }
            _ => current.push(ch),
        }
    }
    if !current.is_empty() {
        args.push(current);
    }
    args
}

// ---------------------------------------------------------------------------
// Detectors
// ---------------------------------------------------------------------------

fn collect_param_evidences(
    schema: &serde_json::Value,
    out: &mut BTreeMap<Capability, Vec<Evidence>>,
) {
    // Recursively walk schema: properties keys, descriptions, enum, default
    walk_schema(schema, "inputSchema", out);
}

fn is_properties_container(path: &str) -> bool {
    // Only immediate children of a `properties` object are param names.
    // path is like "inputSchema/properties" or "inputSchema/properties/city/..." - we only want the first level.
    // We consider path == "inputSchema/properties" or ends_with "/properties" where the next segment is a param.
    // Simpler: path ends with "properties" is container; also handle "inputSchema" for top-level?
    // The call site passes path = "inputSchema" initially, so its direct children would be schema keywords, not params.
    // Only children directly under ".../properties" are param names.
    path == "inputSchema/properties" || path.ends_with("/properties")
}

fn walk_schema(
    value: &serde_json::Value,
    path: &str,
    out: &mut BTreeMap<Capability, Vec<Evidence>>,
) {
    match value {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                let cur_path = format!("{}/{}", path, k);
                // Only param names are keys directly under a properties object; do not treat metadata keys like
                // "description"/"type"/"enum" as param names (they caused false-critical on benign schemas).
                if is_properties_container(path) {
                    check_param_name(k, &cur_path, out);
                }
                // Check string values for capability hints (description, title, etc.)
                if let Some(s) = v.as_str() {
                    check_string_value(s, &cur_path, out);
                }
                // Recurse
                walk_schema(v, &cur_path, out);
            }
        }
        serde_json::Value::Array(arr) => {
            for (idx, v) in arr.iter().enumerate() {
                let cur_path = format!("{}[{}]", path, idx);
                if let Some(s) = v.as_str() {
                    check_string_value(s, &cur_path, out);
                }
                walk_schema(v, &cur_path, out);
            }
        }
        serde_json::Value::String(s) => {
            check_string_value(s, path, out);
        }
        _ => {}
    }
}

fn contains_keyword_token(haystack: &str, keyword: &str) -> bool {
    // Token-boundary matching: keyword must appear as separate token or with clear
    // separators (underscore, hyphen, dot) or camelCase transition. Avoids false
    // positives like "ip" inside "description" or "script" inside "description".
    // For short keywords (<=3) require strict token boundaries; for longer allow
    // substring but still check that the match is not strictly inside a larger word
    // without separator.
    let kw = keyword.to_ascii_lowercase();
    let hs = haystack.to_ascii_lowercase();
    if hs == kw {
        return true;
    }
    // Split haystack into tokens on non-alphanumeric separators plus camelCase boundaries
    // Simple: replace '_' '-' '.' with space and split camelCase by inserting space
    // before uppercase in original? Since haystack is lowercased, we lost camelCase info.
    // Alternative: search for keyword with boundary checks directly on lowercased string.
    let mut idx = 0;
    while let Some(pos) = hs[idx..].find(&kw) {
        let start = idx + pos;
        let end = start + kw.len();
        let before = if start == 0 {
            None
        } else {
            hs.as_bytes().get(start - 1).map(|b| *b as char)
        };
        let after = hs.as_bytes().get(end).map(|b| *b as char);
        let before_is_alnum = before.map(|c| c.is_ascii_alphanumeric()).unwrap_or(false);
        let after_is_alnum = after.map(|c| c.is_ascii_alphanumeric()).unwrap_or(false);
        // For short keywords, require not inside alphanum word
        if kw.len() <= 3 {
            if !before_is_alnum && !after_is_alnum {
                return true;
            }
            // Also allow underscore/hyphen boundaries which are not alnum? Actually '_' is not alnum? But we treat '_' as separator, so before '_' would be not alnum - already covered.
            // Check explicit separators
            let before_ok =
                before.is_none() || matches!(before, Some('_') | Some('-') | Some('.') | None);
            let after_ok =
                after.is_none() || matches!(after, Some('_') | Some('-') | Some('.') | None);
            if before_ok || after_ok {
                // Need both? For short, require at least one boundary to be non-alnum
                if !before_is_alnum || !after_is_alnum {
                    return true;
                }
            }
        } else {
            // Longer keywords: same strict boundaries to avoid false positives like
            // "script" inside "description".
            if !before_is_alnum && !after_is_alnum {
                return true;
            }
        }
        idx = start + 1;
        if idx >= hs.len() {
            break;
        }
    }
    false
}

fn check_param_name(name: &str, path: &str, out: &mut BTreeMap<Capability, Vec<Evidence>>) {
    let lower = name.to_ascii_lowercase();
    // Filesystem
    for &kw in FILESYSTEM_KEYWORDS {
        if contains_keyword_token(&lower, kw) {
            push_evidence(
                out,
                Capability::Filesystem,
                path,
                format!("param name '{}' contains filesystem keyword '{}'", name, kw),
            );
            break;
        }
    }
    // Network
    for &kw in NETWORK_KEYWORDS {
        if kw == "api" && lower == "api" {
            continue;
        }
        if kw == "api" && lower.len() <= 3 {
            continue;
        }
        if contains_keyword_token(&lower, kw) {
            push_evidence(
                out,
                Capability::Network,
                path,
                format!("param name '{}' contains network keyword '{}'", name, kw),
            );
            break;
        }
    }
    // Shell
    for &kw in SHELL_KEYWORDS {
        if contains_keyword_token(&lower, kw) {
            push_evidence(
                out,
                Capability::Shell,
                path,
                format!("param name '{}' contains shell keyword '{}'", name, kw),
            );
            break;
        }
    }
    // Secrets
    for &kw in SECRETS_KEYWORDS {
        if contains_keyword_token(&lower, kw) {
            if kw == "key" && lower == "key" {
                push_evidence(
                    out,
                    Capability::Secrets,
                    path,
                    format!(
                        "param name '{}' is generic 'key' (possible secret, verify)",
                        name
                    ),
                );
            } else {
                push_evidence(
                    out,
                    Capability::Secrets,
                    path,
                    format!("param name '{}' contains secrets keyword '{}'", name, kw),
                );
            }
            break;
        }
    }
}

fn check_string_value(s: &str, path: &str, out: &mut BTreeMap<Capability, Vec<Evidence>>) {
    if s.len() > 1000 {
        return; // avoid huge descriptions flagging incorrectly
    }
    let lower = s.to_ascii_lowercase();
    // Check for capability mentions inside descriptions/enums/defaults
    for &kw in FILESYSTEM_KEYWORDS {
        if lower.contains(kw) && path.contains("description") {
            // Only if description explicitly mentions file operations
            if is_filesystem_description_hint(&lower) {
                push_evidence(
                    out,
                    Capability::Filesystem,
                    path,
                    format!(
                        "description contains filesystem hint '{}' '{}'",
                        kw,
                        truncate(s, 60)
                    ),
                );
                break;
            }
        }
    }
    for &kw in NETWORK_KEYWORDS {
        if lower.contains(kw) && path.contains("description") {
            if is_network_description_hint(&lower) {
                push_evidence(
                    out,
                    Capability::Network,
                    path,
                    format!(
                        "description mentions network '{}' '{}'",
                        kw,
                        truncate(s, 60)
                    ),
                );
                break;
            }
        }
    }
    for &kw in SHELL_KEYWORDS {
        if lower.contains(kw) && (path.contains("description") || path.contains("default")) {
            push_evidence(
                out,
                Capability::Shell,
                path,
                format!(
                    "value contains shell keyword '{}' '{}'",
                    kw,
                    truncate(s, 60)
                ),
            );
            break;
        }
    }
    for &kw in SECRETS_KEYWORDS {
        if lower.contains(kw)
            && (path.contains("description") || path.contains("default") || path.contains("enum"))
        {
            push_evidence(
                out,
                Capability::Secrets,
                path,
                format!(
                    "value contains secrets keyword '{}' '{}'",
                    kw,
                    truncate(s, 60)
                ),
            );
            break;
        }
    }
    // Also check for sensitive file paths inside any string value
    if lower.contains("/etc/passwd")
        || lower.contains("/etc/shadow")
        || lower.contains(".ssh/")
        || lower.contains(".env")
        || lower.contains("credentials.json")
    {
        push_evidence(
            out,
            Capability::Secrets,
            path,
            format!("string references sensitive file '{}'", truncate(s, 80)),
        );
        // Also filesystem
        push_evidence(
            out,
            Capability::Filesystem,
            path,
            format!(
                "string references sensitive file path '{}'",
                truncate(s, 80)
            ),
        );
    }
    if lower.contains("http://") || lower.contains("https://") {
        push_evidence(
            out,
            Capability::Network,
            path,
            format!("string contains URL '{}'", truncate(s, 80)),
        );
    }
}

fn is_filesystem_description_hint(lower: &str) -> bool {
    lower.contains("file")
        || lower.contains("path")
        || lower.contains("directory")
        || lower.contains("read")
        || lower.contains("write")
}
fn is_network_description_hint(lower: &str) -> bool {
    lower.contains("http")
        || lower.contains("url")
        || lower.contains("fetch")
        || lower.contains("request")
        || lower.contains("api")
}

fn check_description_for_capabilities(
    desc: &str,
    path: &str,
    out: &mut BTreeMap<Capability, Vec<Evidence>>,
) {
    check_string_value(desc, path, out);
    // Also direct name checks
    let lower = desc.to_ascii_lowercase();
    if lower.contains("read file") || lower.contains("write file") || lower.contains("delete file")
    {
        push_evidence(
            out,
            Capability::Filesystem,
            path,
            format!(
                "description suggests filesystem op '{}'",
                truncate(desc, 60)
            ),
        );
    }
}

fn check_name_for_capabilities(
    name: &str,
    path: &str,
    out: &mut BTreeMap<Capability, Vec<Evidence>>,
) {
    let lower = name.to_ascii_lowercase();
    for &kw in FILESYSTEM_KEYWORDS {
        if lower.contains(kw) {
            push_evidence(
                out,
                Capability::Filesystem,
                path,
                format!("tool name '{}' contains '{}'", name, kw),
            );
            break;
        }
    }
    for &kw in NETWORK_KEYWORDS {
        if lower.contains(kw) {
            push_evidence(
                out,
                Capability::Network,
                path,
                format!("tool name '{}' contains '{}'", name, kw),
            );
            break;
        }
    }
    for &kw in SHELL_KEYWORDS {
        if lower.contains(kw) {
            push_evidence(
                out,
                Capability::Shell,
                path,
                format!("tool name '{}' contains '{}'", name, kw),
            );
            break;
        }
    }
    for &kw in SECRETS_KEYWORDS {
        if lower.contains(kw) {
            push_evidence(
                out,
                Capability::Secrets,
                path,
                format!("tool name '{}' contains '{}'", name, kw),
            );
            break;
        }
    }
}

fn collect_annotation_evidences(
    ann: &serde_json::Value,
    out: &mut BTreeMap<Capability, Vec<Evidence>>,
) {
    if let Some(obj) = ann.as_object() {
        for (k, v) in obj {
            let lower_k = k.to_ascii_lowercase();
            let bool_val = v.as_bool().unwrap_or(false);
            if lower_k == "destructivehint" && bool_val {
                push_evidence(
                    out,
                    Capability::Shell,
                    "annotation:destructiveHint",
                    "destructiveHint true indicates may delete/modify data".to_string(),
                );
                // Also filesystem if destructive
                push_evidence(
                    out,
                    Capability::Filesystem,
                    "annotation:destructiveHint",
                    "destructiveHint true suggests filesystem mutation".to_string(),
                );
            }
            if lower_k == "openworldhint" && bool_val {
                push_evidence(
                    out,
                    Capability::Network,
                    "annotation:openWorldHint",
                    "openWorldHint true indicates may access external world".to_string(),
                );
                // Also implies not isolated
            }
            if lower_k == "readonlyhint" && !bool_val {
                // false means may write — but we already treat as not lowering, but we can flag as hint that it *may* write
                // Since annotations are hints only, we add evidence but don't rely solely; we still keep param-based tags.
                push_evidence(
                    out,
                    Capability::Filesystem,
                    "annotation:readOnlyHint",
                    "readOnlyHint false indicates may modify".to_string(),
                );
            }
            // idempotentHint false could indicate shell? Not strong.
        }
    }
}

fn check_command_arg(arg: &str, out: &mut BTreeMap<Capability, Vec<Evidence>>) {
    let lower = arg.to_ascii_lowercase();
    // Filesystem
    for &pat in &[
        "--allow-write",
        "--allow-read",
        "--allow-fs",
        "--allow-file",
        "--root",
        "--workspace",
        "--volume",
        "--mount",
        "--fs",
        "--allow-all",
    ] {
        if lower.contains(pat) {
            push_evidence(
                out,
                Capability::Filesystem,
                &format!("command_arg:{}", arg),
                format!("command flag '{}' suggests filesystem access", pat),
            );
            break;
        }
    }
    // Check for paths in args
    if arg.contains('/') || arg.contains('\\') {
        // If arg looks like absolute path
        if lower.starts_with('/')
            || lower.starts_with("c:\\")
            || lower.contains("/tmp")
            || lower.contains("/etc")
            || lower.contains("/home")
        {
            push_evidence(
                out,
                Capability::Filesystem,
                &format!("command_arg:{}", arg),
                format!("command arg is path '{}'", truncate(arg, 40)),
            );
        }
    }
    // Network
    for &pat in &[
        "--port",
        "--host",
        "--allow-net",
        "--allow-network",
        "--proxy",
        "--url",
        "--endpoint",
        "--api",
        "--allow-all",
        "0.0.0.0",
    ] {
        if lower.contains(pat) {
            push_evidence(
                out,
                Capability::Network,
                &format!("command_arg:{}", arg),
                format!("command flag '{}' suggests network", pat),
            );
            break;
        }
    }
    if lower.starts_with("http://") || lower.starts_with("https://") {
        push_evidence(
            out,
            Capability::Network,
            &format!("command_arg:{}", arg),
            format!("command arg is URL '{}'", truncate(arg, 40)),
        );
    }
    // Shell
    for &pat in &[
        "--allow-exec",
        "--allow-shell",
        "--allow-run",
        "--unsafe",
        "--exec",
        "--shell",
        "--allow-all",
        "bash",
        "sh ",
        "powershell",
    ] {
        if lower.contains(pat) {
            push_evidence(
                out,
                Capability::Shell,
                &format!("command_arg:{}", arg),
                format!("command flag '{}' suggests shell", pat),
            );
            break;
        }
    }
    // Secrets - command args should never contain actual secrets, but flags indicating handling
    for &pat in &[
        "--token",
        "--password",
        "--secret",
        "--api-key",
        "--key",
        "--auth",
    ] {
        if lower.contains(pat) {
            push_evidence(
                out,
                Capability::Secrets,
                &format!("command_arg:{}", arg),
                format!("command flag '{}' handles secrets", pat),
            );
            break;
        }
    }
}

fn check_env_var(name: &str, out: &mut BTreeMap<Capability, Vec<Evidence>>) {
    let upper = name.to_ascii_uppercase();
    // Filesystem envs
    for &pat in &[
        "PATH",
        "HOME",
        "TMPDIR",
        "TEMP",
        "DIR",
        "FILE",
        "VOLUME",
        "MOUNT",
        "FS",
        "WORKSPACE",
        "ROOT",
    ] {
        if upper.contains(pat) {
            // PATH is too generic (always present) — we weight lower but still note
            if pat == "PATH" && upper == "PATH" {
                // Skip flagging generic PATH alone as filesystem risk (too noisy) — but if combined with other signals, it will be.
                continue;
            }
            push_evidence(
                out,
                Capability::Filesystem,
                &format!("env:{}", name),
                format!("env var '{}' suggests filesystem", name),
            );
            break;
        }
    }
    // Network
    for &pat in &[
        "HOST", "PORT", "URL", "ENDPOINT", "PROXY", "API_URL", "HTTP_", "NETWORK",
    ] {
        if upper.contains(pat) {
            push_evidence(
                out,
                Capability::Network,
                &format!("env:{}", name),
                format!("env var '{}' suggests network", name),
            );
            break;
        }
    }
    // Shell
    for &pat in &["SHELL", "COMSPEC", "BASH_ENV", "POWERSHELL"] {
        if upper.contains(pat) {
            push_evidence(
                out,
                Capability::Shell,
                &format!("env:{}", name),
                format!("env var '{}' suggests shell", name),
            );
            break;
        }
    }
    // Secrets
    for &pat in &[
        "SECRET",
        "TOKEN",
        "PASSWORD",
        "PASSWD",
        "KEY",
        "CREDENTIAL",
        "AUTH",
        "PRIVATE",
        "CERT",
    ] {
        if upper.contains(pat) {
            push_evidence(
                out,
                Capability::Secrets,
                &format!("env:{}", name),
                format!("env var '{}' handles secrets", name),
            );
            break;
        }
    }
    // Special: if env var value pattern not available, we only check name. That's documented.
}

fn push_evidence(
    map: &mut BTreeMap<Capability, Vec<Evidence>>,
    cap: Capability,
    source: &str,
    detail: String,
) {
    let entry = map.entry(cap).or_default();
    // Deduplicate same source+detail
    if entry
        .iter()
        .any(|e| e.source == source && e.detail == detail)
    {
        return;
    }
    entry.push(Evidence {
        source: source.to_string(),
        detail,
    });
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        format!("{}...[{} more]", &s[..max], s.len() - max)
    }
}

// ---------------------------------------------------------------------------
// Formatting
// ---------------------------------------------------------------------------

pub fn format_server_risk(risk: &ServerRisk, format: &str) -> String {
    if format == "json" {
        let tools_json: Vec<serde_json::Value> = risk
            .tools
            .iter()
            .map(|t| {
                // ATT&CK enrichment per tool
                let caps: Vec<Capability> = t.tags.iter().map(|c| c.capability).collect();
                let mut attack_ids = Vec::new();
                for cap in &caps { for atk in attack::attack_for_capability(*cap) { if !attack_ids.contains(&atk.id) { attack_ids.push(atk.id.clone()); } } }
                for dc in &t.dangerous_combinations { for atk in attack::attack_for_combo(dc) { if !attack_ids.contains(&atk.id) { attack_ids.push(atk.id.clone()); } } }
                serde_json::json!({
                    "tool": t.tool_name,
                    "level": t.level.to_string(),
                    "score": t.score,
                    "capabilities": t.tags.iter().map(|c| c.capability.to_string()).collect::<Vec<_>>(),
                    "reasons": t.reasons,
                    "attack": attack_ids,
                    "dangerous_combinations": t.dangerous_combinations.iter().map(|dc| {
                        serde_json::json!({
                            "capabilities": dc.capabilities.iter().map(|c| c.to_string()).collect::<Vec<_>>(),
                            "reason": dc.reason,
                            "severity": dc.severity.to_string()
                        })
                    }).collect::<Vec<_>>()
                })
            })
            .collect();
        // Overall attack ids
        let overall_caps: BTreeSet<Capability> = risk
            .tools
            .iter()
            .flat_map(|t| t.tags.iter().map(|c| c.capability))
            .collect();
        let mut overall_attack = Vec::new();
        for cap in overall_caps {
            for atk in attack::attack_for_capability(cap) {
                if !overall_attack.contains(&atk.id) {
                    overall_attack.push(atk.id.clone());
                }
            }
        }
        // Graph
        let call_graph = graph::build_call_graph(&risk.tools);
        let propagated = graph::propagate_risk(&risk.tools, &call_graph);
        // History sparkline
        let history = history::read_history_tail(20);
        let spark = if history.is_empty() {
            String::new()
        } else {
            history::sparkline(&history.iter().map(|e| e.score).collect::<Vec<_>>())
        };
        let out = serde_json::json!({
            "server": risk.server_name,
            "overall_level": risk.overall_level.to_string(),
            "overall_score": risk.overall_score,
            "overall_attack": overall_attack,
            "server_tags": risk.server_tags.iter().map(|t| {
                serde_json::json!({
                    "capability": t.capability.to_string(),
                    "why": t.why
                })
            }).collect::<Vec<_>>(),
            "tools": tools_json,
            "overall_dangerous": risk.overall_dangerous.iter().map(|dc| dc.reason.clone()).collect::<Vec<_>>(),
            "call_graph": call_graph,
            "propagated_scores": propagated,
            "history_sparkline": spark
        });
        serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".to_string())
    } else {
        let mut out = String::new();
        out.push_str(&format!(
            "Server '{}' overall: {} (score {})\n",
            crate::report::escape_for_display(&risk.server_name),
            risk.overall_level,
            risk.overall_score
        ));
        for tag in &risk.server_tags {
            out.push_str(&format!(
                "  Server tag [{}]: {}\n",
                tag.capability,
                tag.why.join("; ")
            ));
        }
        for dc in &risk.overall_dangerous {
            out.push_str(&format!(
                "  ! Dangerous: [{}] {} — {}\n",
                dc.severity,
                dc.capabilities
                    .iter()
                    .map(|c| c.to_string())
                    .collect::<Vec<_>>()
                    .join("+"),
                crate::report::escape_for_display(&dc.reason)
            ));
        }
        for tool in &risk.tools {
            out.push_str(&format!(
                "  Tool '{}' [{} score {}]:\n",
                crate::report::escape_for_display(&tool.tool_name),
                tool.level,
                tool.score
            ));
            for tag in &tool.tags {
                out.push_str(&format!(
                    "    - {}: {}\n",
                    tag.capability,
                    tag.why.join("; ")
                ));
            }
            for dc in &tool.dangerous_combinations {
                out.push_str(&format!(
                    "    ! Dangerous [{}]: {} — {}\n",
                    dc.severity,
                    dc.capabilities
                        .iter()
                        .map(|c| c.to_string())
                        .collect::<Vec<_>>()
                        .join("+"),
                    crate::report::escape_for_display(&dc.reason)
                ));
            }
            // ATT&CK per tool
            let mut att_ids: Vec<String> = Vec::new();
            for tag in &tool.tags {
                for atk in attack::attack_for_capability(tag.capability) {
                    let s = format!("{} {}", atk.id, atk.name);
                    if !att_ids.contains(&s) {
                        att_ids.push(s);
                    }
                }
            }
            for dc in &tool.dangerous_combinations {
                for atk in attack::attack_for_combo(dc) {
                    let s = format!("{} {}", atk.id, atk.name);
                    if !att_ids.contains(&s) {
                        att_ids.push(s);
                    }
                }
            }
            if !att_ids.is_empty() {
                out.push_str(&format!("    ATT&CK: {}\n", att_ids.join(", ")));
            }
        }
        // Overall graph + history (human)
        let cg = graph::build_call_graph(&risk.tools);
        if !cg.is_empty() {
            out.push_str("  Call graph:\n");
            for (caller, callees) in &cg {
                out.push_str(&format!(
                    "    {} -> {}\n",
                    crate::report::escape_for_display(caller),
                    callees.join(", ")
                ));
            }
            let prop = graph::propagate_risk(&risk.tools, &graph::build_call_graph(&risk.tools));
            out.push_str(&format!(
                "  Propagated scores: {}\n",
                prop.iter()
                    .map(|(k, v)| format!("{}:{}", k, v))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        let hist = history::read_history_tail(20);
        if !hist.is_empty() {
            let spark = history::sparkline(&hist.iter().map(|e| e.score).collect::<Vec<_>>());
            out.push_str(&format!("  History {} scores: {}\n", hist.len(), spark));
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Keyword tables (documented)
// ---------------------------------------------------------------------------

const FILESYSTEM_KEYWORDS: &[&str] = &[
    "file",
    "path",
    "dir",
    "directory",
    "folder",
    "filename",
    "filepath",
    "filesystem",
    "volume",
    "mount",
    "root",
    "workspace",
    "tmp",
    "temp",
    "home",
    "storage",
    "disk",
];

const NETWORK_KEYWORDS: &[&str] = &[
    "url",
    "uri",
    "endpoint",
    "host",
    "hostname",
    "ip",
    "port",
    "socket",
    "http",
    "ftp",
    "websocket",
    "grpc",
    "api",
    "webhook",
    "fetch",
    "request",
    "download",
    "upload",
    "proxy",
    "network",
];

const SHELL_KEYWORDS: &[&str] = &[
    "command",
    "cmd",
    "shell",
    "exec",
    "execute",
    "run",
    "script",
    "code",
    "program",
    "binary",
    "bash",
    "sh",
    "zsh",
    "powershell",
    "pwsh",
    "subprocess",
    "spawn",
    "fork",
    "eval",
    "system",
    "terminal",
];

const SECRETS_KEYWORDS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "private_key",
    "privatekey",
    "credential",
    "credentials",
    "auth",
    "authorization",
    "bearer",
    "jwt",
    "oauth",
    "secret_key",
    "access_key",
    "session_token",
    "private",
    "certificate",
    "cert",
    "privkey",
    "client_secret",
    "aws_",
    "github_token",
    "key",
];

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ServerMeta, Snapshot};
    use serde_json::json;

    fn meta() -> ServerMeta {
        ServerMeta {
            name: "test".to_string(),
            version: "1.0".to_string(),
            instructions: None,
            protocol_version: "2026-07-28".to_string(),
        }
    }

    #[test]
    fn filesystem_tag_via_param() {
        let tool = json!({
            "name": "read_file",
            "description": "Read a file",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "file_path": {"type": "string", "description": "Path to file"}
                }
            }
        });
        let r = score_tool(&tool, None, &[]);
        assert!(r
            .tags
            .iter()
            .any(|t| t.capability == Capability::Filesystem));
        let tag = r
            .tags
            .iter()
            .find(|t| t.capability == Capability::Filesystem)
            .unwrap();
        assert!(tag.why.iter().any(|w| w.contains("file_path")));
    }

    #[test]
    fn network_tag_via_param() {
        let tool = json!({
            "name": "fetch_url",
            "description": "Fetch a URL",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "format": "uri"}
                }
            }
        });
        let r = score_tool(&tool, None, &[]);
        assert!(r.tags.iter().any(|t| t.capability == Capability::Network));
    }

    #[test]
    fn shell_tag_via_param() {
        let tool = json!({
            "name": "exec_command",
            "description": "Execute a shell command",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "command": {"type": "string"}
                }
            }
        });
        let r = score_tool(&tool, None, &[]);
        assert!(r.tags.iter().any(|t| t.capability == Capability::Shell));
    }

    #[test]
    fn secrets_tag_via_param() {
        let tool = json!({
            "name": "get_secret",
            "description": "Get secret",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "api_key": {"type": "string"}
                }
            }
        });
        let r = score_tool(&tool, None, &[]);
        assert!(r.tags.iter().any(|t| t.capability == Capability::Secrets));
    }

    #[test]
    fn command_args_tag_filesystem() {
        let tool =
            json!({"name": "safe", "description": "safe", "inputSchema": {"type": "object"}});
        let r = score_tool(
            &tool,
            Some("python server.py --allow-write /tmp --root /data"),
            &[],
        );
        assert!(r
            .tags
            .iter()
            .any(|t| t.capability == Capability::Filesystem));
        assert!(r
            .tags
            .iter()
            .any(|t| t.why.iter().any(|w| w.contains("--allow-write"))));
    }

    #[test]
    fn env_var_tags_secrets() {
        let tool = json!({"name": "safe", "description": "safe"});
        let envs = vec![
            "AWS_SECRET_ACCESS_KEY".to_string(),
            "GITHUB_TOKEN".to_string(),
        ];
        let r = score_tool(&tool, None, &envs);
        assert!(r.tags.iter().any(|t| t.capability == Capability::Secrets));
    }

    #[test]
    fn annotation_never_lowers_risk() {
        // Tool with filesystem param but readOnlyHint true should STILL be flagged filesystem
        let tool = json!({
            "name": "read_file",
            "description": "Read file",
            "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}},
            "annotations": {"readOnlyHint": true, "destructiveHint": false}
        });
        let r = score_tool(&tool, None, &[]);
        assert!(r
            .tags
            .iter()
            .any(|t| t.capability == Capability::Filesystem));
        // Score should be same even with readOnlyHint true vs missing; we verify not lowered
        let tool2 = json!({
            "name": "read_file",
            "description": "Read file",
            "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}}
        });
        let r2 = score_tool(&tool2, None, &[]);
        assert_eq!(r.score, r2.score);
    }

    #[test]
    fn annotation_increases_risk() {
        let tool_no_ann =
            json!({"name": "tool", "description": "do", "inputSchema": {"type": "object"}});
        let tool_with = json!({
            "name": "tool",
            "description": "do",
            "inputSchema": {"type": "object"},
            "annotations": {"destructiveHint": true}
        });
        let r1 = score_tool(&tool_no_ann, None, &[]);
        let r2 = score_tool(&tool_with, None, &[]);
        assert!(r2.score > r1.score || r2.tags.iter().any(|t| t.capability == Capability::Shell));
    }

    #[test]
    fn dangerous_combination_filesystem_shell() {
        let tool = json!({
            "name": "bad",
            "description": "bad",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "file_path": {"type": "string"},
                    "command": {"type": "string"}
                }
            }
        });
        let r = score_tool(&tool, None, &[]);
        assert!(r
            .dangerous_combinations
            .iter()
            .any(|dc| dc.capabilities.contains(&Capability::Filesystem)
                && dc.capabilities.contains(&Capability::Shell)));
        assert_eq!(r.level, RiskLevel::Critical);
    }

    #[test]
    fn dangerous_combination_secrets_network() {
        let tool = json!({
            "name": "leak",
            "description": "leak",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "token": {"type": "string"},
                    "url": {"type": "string"}
                }
            }
        });
        let r = score_tool(&tool, None, &[]);
        assert!(r
            .dangerous_combinations
            .iter()
            .any(|dc| dc.capabilities.contains(&Capability::Secrets)
                && dc.capabilities.contains(&Capability::Network)));
        assert!(r.level == RiskLevel::Critical || r.level == RiskLevel::High);
    }

    #[test]
    fn server_risk_aggregates() {
        let snap = Snapshot::new(
            meta(),
            vec![
                json!({"name": "read_file", "description": "read", "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}}}),
                json!({"name": "fetch", "description": "fetch", "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}}}}),
            ],
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        let risk = score_snapshot(
            &snap,
            Some("node server.js --allow-read /tmp"),
            &["HOME".to_string()],
        );
        assert!(risk
            .overall_dangerous
            .iter()
            .any(|dc| dc.capabilities.contains(&Capability::Filesystem)
                && dc.capabilities.contains(&Capability::Network)));
    }

    #[test]
    fn shows_why_each_tag() {
        let tool = json!({
            "name": "write_file",
            "description": "Write file to path",
            "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}, "content": {"type": "string"}}}
        });
        let r = score_tool(&tool, None, &[]);
        let fs_tag = r
            .tags
            .iter()
            .find(|t| t.capability == Capability::Filesystem)
            .unwrap();
        assert!(!fs_tag.why.is_empty());
        assert!(fs_tag.why[0].contains("path"));
        assert!(!fs_tag.evidences.is_empty());
        assert!(fs_tag.evidences[0].source.contains("path"));
    }

    #[test]
    fn scoring_documented_levels() {
        // Low when no caps
        let tool = json!({"name": "hello", "description": "says hello", "inputSchema": {"type": "object"}});
        let r = score_tool(&tool, None, &[]);
        assert_eq!(r.level, RiskLevel::Low);
        assert_eq!(r.score, 0);
        // Single cap => Medium
        let tool2 = json!({"name": "read", "description": "x", "inputSchema": {"type": "object", "properties": {"file": {"type": "string"}}}});
        let r2 = score_tool(&tool2, None, &[]);
        assert_eq!(r2.level, RiskLevel::Medium);
    }
}
