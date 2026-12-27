//! Fleet — multi-server orchestration (Enterprise).
//! Wraps Lockfile BTreeMap servers + fleet report.
use crate::lockfile::Lockfile;
use crate::model::Snapshot;
use std::collections::BTreeMap;

#[derive(Debug, Clone)]
pub struct FleetReport {
    pub total: usize,
    pub drifted: Vec<String>,
    pub clean: Vec<String>,
    pub by_severity: BTreeMap<String, usize>,
}

pub fn evaluate_fleet(lockfile: &Lockfile, snapshots: &BTreeMap<String, Snapshot>) -> FleetReport {
    let mut drifted = Vec::new();
    let mut clean = Vec::new();
    let mut by_severity: BTreeMap<String, usize> = BTreeMap::new();
    for (id, entry) in &lockfile.servers {
        match snapshots.get(id) {
            Some(cur) => {
                if Lockfile::diff_snapshots(&entry.snapshot, cur) {
                    drifted.push(id.clone());
                    // Severity from diff if we compute it — bucket as high for now
                    *by_severity.entry("high".to_string()).or_insert(0) += 1;
                } else {
                    clean.push(id.clone());
                }
            }
            None => {
                drifted.push(id.clone());
                *by_severity.entry("missing".to_string()).or_insert(0) += 1;
            }
        }
    }
    // Unknown snapshots not in lockfile are also drifted (fail-closed)
    for id in snapshots.keys() {
        if !lockfile.servers.contains_key(id) {
            drifted.push(format!("{} (untracked)", id));
            *by_severity.entry("untracked".to_string()).or_insert(0) += 1;
        }
    }
    FleetReport {
        total: lockfile.servers.len() + snapshots.len(),
        drifted,
        clean,
        by_severity,
    }
}

pub fn format_fleet_report(report: &FleetReport, format: &str) -> String {
    if format == "json" {
        return serde_json::to_string_pretty(&serde_json::json!({
            "total": report.total,
            "drifted": report.drifted,
            "clean": report.clean,
            "by_severity": report.by_severity
        }))
        .unwrap_or_else(|_| "{}".to_string());
    }
    let mut out = String::new();
    out.push_str(&format!(
        "Fleet: {} total, {} drifted, {} clean\n",
        report.total,
        report.drifted.len(),
        report.clean.len()
    ));
    if !report.drifted.is_empty() {
        out.push_str(" Drifted:\n");
        for id in &report.drifted {
            out.push_str(&format!("  - {}\n", crate::report::escape_for_display(id)));
        }
    }
    if !report.by_severity.is_empty() {
        out.push_str(" By severity:\n");
        for (k, v) in &report.by_severity {
            out.push_str(&format!("  {}: {}\n", k, v));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lockfile::Lockfile;
    use crate::model::{ServerMeta, Snapshot};
    use serde_json::json;
    fn meta(name: &str) -> ServerMeta {
        ServerMeta {
            name: name.to_string(),
            version: "1".to_string(),
            instructions: None,
            protocol_version: "2026".to_string(),
        }
    }
    #[test]
    fn fleet_clean() {
        let mut lf = Lockfile::new();
        let snap = Snapshot::new(
            meta("srv"),
            vec![json!({"name":"t1","description":"d"})],
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        lf.upsert("srv".to_string(), None, None, snap.clone())
            .unwrap();
        let mut snaps = BTreeMap::new();
        snaps.insert("srv".to_string(), snap);
        let r = evaluate_fleet(&lf, &snaps);
        assert_eq!(r.drifted.len(), 0);
        assert_eq!(r.clean.len(), 1);
    }
    #[test]
    fn fleet_drifted() {
        let mut lf = Lockfile::new();
        let snap = Snapshot::new(
            meta("srv"),
            vec![json!({"name":"t1","description":"d"})],
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        lf.upsert("srv".to_string(), None, None, snap).unwrap();
        let snap2 = Snapshot::new(
            meta("srv"),
            vec![json!({"name":"t1","description":"changed"})],
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        let mut snaps = BTreeMap::new();
        snaps.insert("srv".to_string(), snap2);
        let r = evaluate_fleet(&lf, &snaps);
        assert_eq!(r.drifted.len(), 1);
    }
}
