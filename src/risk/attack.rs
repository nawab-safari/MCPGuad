//! MITRE ATT&CK mapping for Risk v2 — offline table.
use crate::risk::{Capability, DangerousCombination};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttackTechnique {
    pub id: String,
    pub name: String,
    pub tactic: String,
}

/// Map a capability to technique IDs.
pub fn attack_for_capability(cap: Capability) -> Vec<AttackTechnique> {
    match cap {
        Capability::Filesystem => vec![
            AttackTechnique {
                id: "T1005".to_string(),
                name: "Data from Local System".to_string(),
                tactic: "Collection".to_string(),
            },
            AttackTechnique {
                id: "T1222".to_string(),
                name: "File and Directory Permissions Modification".to_string(),
                tactic: "Defense Evasion".to_string(),
            },
        ],
        Capability::Network => vec![
            AttackTechnique {
                id: "T1041".to_string(),
                name: "Exfiltration Over C2 Channel".to_string(),
                tactic: "Exfiltration".to_string(),
            },
            AttackTechnique {
                id: "T1071".to_string(),
                name: "Application Layer Protocol".to_string(),
                tactic: "Command and Control".to_string(),
            },
        ],
        Capability::Shell => vec![
            AttackTechnique {
                id: "T1059".to_string(),
                name: "Command and Scripting Interpreter".to_string(),
                tactic: "Execution".to_string(),
            },
            AttackTechnique {
                id: "T1053".to_string(),
                name: "Scheduled Task/Job".to_string(),
                tactic: "Execution".to_string(),
            },
        ],
        Capability::Secrets => vec![
            AttackTechnique {
                id: "T1003".to_string(),
                name: "OS Credential Dumping".to_string(),
                tactic: "Credential Access".to_string(),
            },
            AttackTechnique {
                id: "T1552".to_string(),
                name: "Unsecured Credentials".to_string(),
                tactic: "Credential Access".to_string(),
            },
        ],
    }
}

pub fn attack_for_combo(combo: &DangerousCombination) -> Vec<AttackTechnique> {
    let mut out = Vec::new();
    let has = |c| combo.capabilities.contains(c);
    if has(&Capability::Filesystem) && has(&Capability::Shell) {
        out.push(AttackTechnique {
            id: "T1059.007".to_string(),
            name: "Command and Scripting Interpreter: JavaScript".to_string(),
            tactic: "Execution".to_string(),
        });
        out.push(AttackTechnique {
            id: "T1222".to_string(),
            name: "File and Directory Permissions Modification".to_string(),
            tactic: "Defense Evasion".to_string(),
        });
    }
    if has(&Capability::Network) && has(&Capability::Secrets) {
        out.push(AttackTechnique {
            id: "T1041".to_string(),
            name: "Exfiltration Over C2 Channel".to_string(),
            tactic: "Exfiltration".to_string(),
        });
    }
    if has(&Capability::Shell) && has(&Capability::Network) {
        out.push(AttackTechnique {
            id: "T1059".to_string(),
            name: "Command and Scripting Interpreter".to_string(),
            tactic: "Execution".to_string(),
        });
        out.push(AttackTechnique {
            id: "T1071".to_string(),
            name: "Application Layer Protocol".to_string(),
            tactic: "Command and Control".to_string(),
        });
    }
    // Dedupe by id
    let mut seen = std::collections::BTreeSet::new();
    let mut dedup = Vec::new();
    for a in out {
        if seen.insert(a.id.clone()) {
            dedup.push(a);
        }
    }
    dedup
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn maps_filesystem() {
        assert!(attack_for_capability(Capability::Filesystem)
            .iter()
            .any(|a| a.id == "T1005"));
    }
    #[test]
    fn combo_maps() {
        let combo = DangerousCombination {
            capabilities: vec![Capability::Filesystem, Capability::Shell],
            reason: "x".to_string(),
            severity: crate::risk::RiskLevel::Critical,
        };
        assert!(attack_for_combo(&combo)
            .iter()
            .any(|a| a.id.starts_with("T1059")));
    }
}
