//! SARIF 2.1.0 generation and validation.
//! JSON goes to stdout, logs to stderr.

use crate::scan::{Finding, Severity};

/// Minimal SARIF 2.1.0 structure
#[derive(serde::Serialize)]
struct Sarif {
    #[serde(rename = "$schema")]
    schema: String,
    version: String,
    runs: Vec<Run>,
}

#[derive(serde::Serialize)]
struct Run {
    tool: Tool,
    results: Vec<SarifResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    invocations: Option<Vec<Invocation>>,
}

#[derive(serde::Serialize)]
struct Tool {
    driver: Driver,
}

#[derive(serde::Serialize)]
struct Driver {
    name: String,
    version: String,
    #[allow(non_snake_case)]
    informationUri: String,
    rules: Vec<Rule>,
}

#[derive(serde::Serialize)]
struct Rule {
    id: String,
    name: String,
    #[allow(non_snake_case)]
    shortDescription: Message,
    #[allow(non_snake_case)]
    fullDescription: Message,
    #[serde(rename = "defaultConfiguration")]
    default_configuration: RuleConfig,
    properties: RuleProps,
}

#[derive(serde::Serialize)]
struct RuleConfig {
    level: String,
}

#[derive(serde::Serialize)]
struct RuleProps {
    tags: Vec<String>,
    severity: String,
}

#[derive(serde::Serialize)]
struct SarifResult {
    #[serde(rename = "ruleId")]
    rule_id: String,
    level: String,
    message: Message,
    locations: Vec<Location>,
    properties: ResultProps,
}

#[derive(serde::Serialize)]
struct ResultProps {
    severity: String,
    evidence: String,
}

#[derive(serde::Serialize)]
struct Location {
    #[serde(rename = "physicalLocation")]
    physical_location: PhysicalLocation,
}

#[derive(serde::Serialize)]
struct PhysicalLocation {
    #[serde(rename = "artifactLocation")]
    artifact_location: ArtifactLocation,
    region: Option<Region>,
}

#[derive(serde::Serialize)]
struct ArtifactLocation {
    uri: String,
}

#[derive(serde::Serialize)]
struct Region {
    #[serde(rename = "startLine")]
    start_line: u32,
}

#[derive(serde::Serialize)]
struct Message {
    text: String,
}

#[derive(serde::Serialize)]
struct Invocation {
    #[serde(rename = "executionSuccessful")]
    execution_successful: bool,
}

/// Generate SARIF from scan findings
pub fn sarif_from_findings(findings: &[Finding], tool_name: &str) -> String {
    let rules = collect_rules(findings);
    let results = findings
        .iter()
        .map(|f| SarifResult {
            rule_id: f.rule_id.clone(),
            level: sarif_level(f.severity),
            message: Message {
                text: f.message.clone(),
            },
            locations: vec![Location {
                physical_location: PhysicalLocation {
                    artifact_location: ArtifactLocation {
                        uri: f.location.clone(),
                    },
                    region: None,
                },
            }],
            properties: ResultProps {
                severity: f.severity.to_string(),
                evidence: f.evidence.clone(),
            },
        })
        .collect();

    let sarif = Sarif {
        schema: "https://json.schemastore.org/sarif-2.1.0.json".to_string(),
        version: "2.1.0".to_string(),
        runs: vec![Run {
            tool: Tool {
                driver: Driver {
                    name: tool_name.to_string(),
                    version: env!("CARGO_PKG_VERSION").to_string(),
                    informationUri: "https://github.com/nawab-safari/MCPGuad".to_string(),
                    rules,
                },
            },
            results,
            invocations: Some(vec![Invocation {
                execution_successful: true,
            }]),
        }],
    };

    serde_json::to_string_pretty(&sarif).unwrap_or_else(|_| "{}".to_string())
}

fn collect_rules(findings: &[Finding]) -> Vec<Rule> {
    let mut seen = std::collections::BTreeSet::new();
    let mut rules = Vec::new();
    for f in findings {
        if seen.insert(f.rule_id.clone()) {
            rules.push(Rule {
                id: f.rule_id.clone(),
                name: f.rule_id.clone(),
                shortDescription: Message {
                    text: f.message.clone(),
                },
                fullDescription: Message {
                    text: f.message.clone(),
                },
                default_configuration: RuleConfig {
                    level: sarif_level(f.severity),
                },
                properties: RuleProps {
                    tags: vec!["security".to_string(), f.severity.to_string()],
                    severity: f.severity.to_string(),
                },
            });
        }
    }
    if rules.is_empty() {
        // At least one rule for empty results to satisfy schema
        rules.push(Rule {
            id: "MC0001".to_string(),
            name: "no-findings".to_string(),
            shortDescription: Message {
                text: "No findings".to_string(),
            },
            fullDescription: Message {
                text: "Scan completed with no findings".to_string(),
            },
            default_configuration: RuleConfig {
                level: "note".to_string(),
            },
            properties: RuleProps {
                tags: vec!["security".to_string()],
                severity: "low".to_string(),
            },
        });
    }
    rules
}

fn sarif_level(sev: Severity) -> String {
    match sev {
        Severity::Critical => "error".to_string(),
        Severity::High => "error".to_string(),
        Severity::Medium => "warning".to_string(),
        Severity::Low => "note".to_string(),
    }
}

/// Validate SARIF against 2.1.0 schema (minimal structural validation)
pub fn validate_sarif(json_str: &str) -> Result<(), String> {
    let v: serde_json::Value =
        serde_json::from_str(json_str).map_err(|e| format!("invalid JSON: {e}"))?;

    // Check required top-level fields
    if v.get("$schema").is_none() {
        return Err("missing $schema".to_string());
    }
    if v.get("version").and_then(|v| v.as_str()) != Some("2.1.0") {
        return Err("version must be 2.1.0".to_string());
    }
    let runs = v
        .get("runs")
        .and_then(|v| v.as_array())
        .ok_or("missing runs")?;
    if runs.is_empty() {
        return Err("runs must not be empty".to_string());
    }
    for run in runs {
        let tool = run.get("tool").ok_or("missing tool")?;
        let driver = tool.get("driver").ok_or("missing driver")?;
        if driver.get("name").is_none() {
            return Err("missing driver.name".to_string());
        }
        if driver.get("rules").is_none() {
            return Err("missing driver.rules".to_string());
        }
        let results = run
            .get("results")
            .and_then(|v| v.as_array())
            .ok_or("missing results")?;
        for res in results {
            if res.get("ruleId").is_none() {
                return Err("missing result.ruleId".to_string());
            }
            if res.get("level").is_none() {
                return Err("missing result.level".to_string());
            }
            if res.get("message").is_none() {
                return Err("missing result.message".to_string());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::{Finding, Severity};

    #[test]
    fn sarif_validates() {
        let findings = vec![Finding::new("SCAN001", Severity::High, "test")
            .with_location("tool:t1")
            .with_evidence("U+200B")];
        let sarif = sarif_from_findings(&findings, "mcpguard");
        assert!(sarif.contains("2.1.0"));
        validate_sarif(&sarif).expect("valid SARIF should pass");
    }

    #[test]
    fn sarif_empty_results_valid() {
        let sarif = sarif_from_findings(&[], "mcpguard");
        validate_sarif(&sarif).unwrap();
    }

    #[test]
    fn sarif_missing_version_fails() {
        let bad = r#"{"$schema": "...", "runs": []}"#;
        assert!(validate_sarif(bad).is_err());
    }

    #[test]
    fn sarif_rejects_missing_schema() {
        let bad = r#"{"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "x", "rules": []}}, "results": []}]}"#;
        assert!(validate_sarif(bad).is_err());
    }
}
