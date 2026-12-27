//! Tool call graph + risk propagation — Risk v2.
//! Builds edges when a tool description mentions another tool (via tool-chaining heuristic),
//! then propagates max risk via BFS.
use crate::risk::{RiskLevel, ToolRisk};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Edge: caller -> callee by name match in description.
#[allow(clippy::type_complexity)]
pub fn build_call_graph(tools: &[ToolRisk]) -> BTreeMap<String, Vec<String>> {
    let names: BTreeSet<String> = tools.iter().map(|t| t.tool_name.clone()).collect();
    let mut graph: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for t in tools {
        let lower = t.reasons.join(" ").to_ascii_lowercase();
        // Also check evidences text via reasons
        for candidate in &names {
            if candidate == &t.tool_name {
                continue;
            }
            let cand_lower = candidate.to_ascii_lowercase();
            if lower.contains(&cand_lower) || lower.contains(&format!("tool {}", cand_lower)) {
                graph
                    .entry(t.tool_name.clone())
                    .or_default()
                    .push(candidate.clone());
            }
        }
    }
    graph
}

/// Propagate risk: each node's score becomes max(self, max neighbor score - 10) iteratively.
/// Returns map tool_name -> propagated_score.
#[allow(clippy::type_complexity)]
pub fn propagate_risk(
    tools: &[ToolRisk],
    graph: &BTreeMap<String, Vec<String>>,
) -> BTreeMap<String, u8> {
    let mut scores: BTreeMap<String, u8> = tools
        .iter()
        .map(|t| (t.tool_name.clone(), t.score))
        .collect();
    // BFS from high-risk nodes
    let mut queue: VecDeque<String> = tools
        .iter()
        .filter(|t| t.level == RiskLevel::Critical)
        .map(|t| t.tool_name.clone())
        .collect();
    let mut visited = BTreeSet::new();
    while let Some(node) = queue.pop_front() {
        if !visited.insert(node.clone()) {
            continue;
        }
        let node_score = *scores.get(&node).unwrap_or(&0);
        if let Some(neighbors) = graph.get(&node) {
            for nb in neighbors {
                let nb_score = *scores.get(nb).unwrap_or(&0);
                let propagated = node_score.saturating_sub(10);
                if propagated > nb_score {
                    scores.insert(nb.clone(), propagated);
                    queue.push_back(nb.clone());
                }
            }
        }
    }
    scores
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::risk::RiskLevel;
    fn mk(tool: &str, score: u8, level: RiskLevel, reasons: Vec<&str>) -> ToolRisk {
        ToolRisk {
            tool_name: tool.to_string(),
            tags: vec![],
            score,
            level,
            dangerous_combinations: vec![],
            reasons: reasons.into_iter().map(|s| s.to_string()).collect(),
        }
    }
    #[test]
    fn graph_builds_edges() {
        let tools = vec![
            mk(
                "read_file",
                80,
                RiskLevel::Critical,
                vec!["call the tool send_email"],
            ),
            mk("send_email", 20, RiskLevel::Medium, vec!["sends email"]),
        ];
        let g = build_call_graph(&tools);
        assert_eq!(g.get("read_file"), Some(&vec!["send_email".to_string()]));
    }
    #[test]
    fn propagation_increases() {
        let tools = vec![
            mk("a", 90, RiskLevel::Critical, vec!["calls b"]),
            mk("b", 10, RiskLevel::Low, vec![]),
        ];
        let mut graph = BTreeMap::new();
        graph.insert("a".to_string(), vec!["b".to_string()]);
        let scores = propagate_risk(&tools, &graph);
        assert!(scores["b"] > 10);
        assert_eq!(scores["b"], 80);
    }
}
