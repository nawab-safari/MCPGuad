//! Suite 4 — Performance benchmarks (criterion-lite, no heavy dep).
//! Measures snapshot hash + scan throughput for CI regression check.
//! Run: cargo run --bin mcpguard -- bench --input snapshot.json
use std::time::Instant;

pub struct BenchResult {
    pub name: String,
    pub iterations: usize,
    pub elapsed_ms: u128,
    pub ops_per_sec: f64,
}

pub fn bench_snapshot_hash(sample: &str, iterations: usize) -> BenchResult {
    let snap: crate::model::Snapshot = serde_json::from_str(sample).expect("valid sample");
    let start = Instant::now();
    for _ in 0..iterations {
        let _ = snap.hash_whole().expect("hash");
    }
    let elapsed_ms = start.elapsed().as_millis();
    let ops = if elapsed_ms == 0 {
        iterations as f64 * 1000.0
    } else {
        iterations as f64 * 1000.0 / elapsed_ms as f64
    };
    BenchResult {
        name: "snapshot_hash".to_string(),
        iterations,
        elapsed_ms,
        ops_per_sec: ops,
    }
}

pub fn bench_scan(sample: &str, iterations: usize) -> BenchResult {
    let snap: crate::model::Snapshot = serde_json::from_str(sample).expect("valid sample");
    let start = Instant::now();
    for _ in 0..iterations {
        let _ = crate::scan::scan_snapshot(&snap, true).expect("scan");
    }
    let elapsed_ms = start.elapsed().as_millis();
    let ops = if elapsed_ms == 0 {
        iterations as f64 * 1000.0
    } else {
        iterations as f64 * 1000.0 / elapsed_ms as f64
    };
    BenchResult {
        name: "scan".to_string(),
        iterations,
        elapsed_ms,
        ops_per_sec: ops,
    }
}

pub fn bench_collect_limits() -> BenchResult {
    use crate::canon::check_strict_json;
    let deep = "{\"a\":".to_string() + &"\"x\",".repeat(10) + "\"z\":1}";
    let start = Instant::now();
    let _ = check_strict_json(&deep);
    BenchResult {
        name: "canon_limits".to_string(),
        iterations: 1,
        elapsed_ms: start.elapsed().as_millis(),
        ops_per_sec: 1000.0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bench_smoke() {
        let sample = r#"{"format_version":"2","server":{"name":"t","version":"1","protocol_version":"2026"},"tools":[{"name":"a","description":"hi"}],"resources":[],"resource_templates":[],"prompts":[],"agents":[],"skills":[],"workflows":[],"memories":[],"knowledge_bases":[],"functions":[]}"#;
        let r = bench_snapshot_hash(sample, 10);
        assert!(r.ops_per_sec > 0.0);
        let r2 = bench_scan(sample, 10);
        assert!(r2.ops_per_sec > 0.0);
    }
}
