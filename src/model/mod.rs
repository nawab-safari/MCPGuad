//! Snapshot model and deterministic hashing — Suite 1 Deep Engine.
//! FORMAT_VERSION 2 adds agents, skills, workflows, memories, knowledge_bases, functions
//! while staying compatible with v1 files (missing fields default to empty).

use crate::canon::{canonical_json, hash_bytes, hash_value, strip_top_level_cache, CanonError};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};

pub const FORMAT_VERSION: &str = "2";
pub const FORMAT_VERSION_V1: &str = "1";

/// Server metadata (from initialize/discover).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerMeta {
    pub name: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instructions: Option<String>,
    pub protocol_version: String,
}

/// Snapshot is the frozen set of definitions the model sees — v2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub format_version: String,
    pub server: ServerMeta,
    /// Tools as raw JSON values (unknown fields preserved).
    pub tools: Vec<Value>,
    pub resources: Vec<Value>,
    #[serde(default)]
    pub resource_templates: Vec<Value>,
    #[serde(default)]
    pub prompts: Vec<Value>,
    // — Suite 1 extensions (all default empty for v1 compat) —
    #[serde(default)]
    pub agents: Vec<Value>,
    #[serde(default)]
    pub skills: Vec<Value>,
    #[serde(default)]
    pub workflows: Vec<Value>,
    #[serde(default)]
    pub memories: Vec<Value>,
    #[serde(default)]
    pub knowledge_bases: Vec<Value>,
    #[serde(default)]
    pub functions: Vec<Value>,
    /// Hashes are stored alongside for quick verify, but also recomputed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hashes: Option<SnapshotHashes>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotHashes {
    /// Per-item hashes keyed by stable name.
    pub tools: BTreeMap<String, String>,
    pub resources: BTreeMap<String, String>,
    pub resource_templates: BTreeMap<String, String>,
    pub prompts: BTreeMap<String, String>,
    // Suite 1
    pub agents: BTreeMap<String, String>,
    pub skills: BTreeMap<String, String>,
    pub workflows: BTreeMap<String, String>,
    pub memories: BTreeMap<String, String>,
    pub knowledge_bases: BTreeMap<String, String>,
    pub functions: BTreeMap<String, String>,
    /// Whole server hash.
    pub whole: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModelError {
    DuplicateName { kind: String, name: String },
    MissingKey { kind: String, key: String },
    Canon(CanonError),
}

impl std::fmt::Display for ModelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DuplicateName { kind, name } => {
                write!(f, "duplicate {kind} name: {name}")
            }
            Self::MissingKey { kind, key } => write!(f, "missing {kind} key: {key}"),
            Self::Canon(e) => write!(f, "canonicalization error: {e}"),
        }
    }
}

impl std::error::Error for ModelError {}

impl From<CanonError> for ModelError {
    fn from(e: CanonError) -> Self {
        Self::Canon(e)
    }
}

impl Snapshot {
    /// Create a new snapshot (v1-compatible) — new Suite 1 fields default empty.
    pub fn new(
        server: ServerMeta,
        tools: Vec<Value>,
        resources: Vec<Value>,
        resource_templates: Vec<Value>,
        prompts: Vec<Value>,
    ) -> Result<Self, ModelError> {
        Self::new_extended(
            server,
            tools,
            resources,
            resource_templates,
            prompts,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
    }

    /// Create a new snapshot with all Suite 1 fields.
    pub fn new_extended(
        server: ServerMeta,
        tools: Vec<Value>,
        resources: Vec<Value>,
        resource_templates: Vec<Value>,
        prompts: Vec<Value>,
        agents: Vec<Value>,
        skills: Vec<Value>,
        workflows: Vec<Value>,
        memories: Vec<Value>,
        knowledge_bases: Vec<Value>,
        functions: Vec<Value>,
    ) -> Result<Self, ModelError> {
        // Sort and validate duplicates — each kind uses its stable key
        let tools = Self::sort_and_check(tools, "tool", "name")?;
        let resources = Self::sort_and_check(resources, "resource", "uri")?;
        let resource_templates =
            Self::sort_and_check(resource_templates, "resource_template", "uriTemplate")?;
        let prompts = Self::sort_and_check(prompts, "prompt", "name")?;
        let agents = Self::sort_and_check(agents, "agent", "name")?;
        let skills = Self::sort_and_check(skills, "skill", "name")?;
        let workflows = Self::sort_and_check(workflows, "workflow", "name")?;
        let memories = Self::sort_and_check_fallback(memories, "memory", &["name", "uri", "id"])?;
        let knowledge_bases = Self::sort_and_check_fallback(
            knowledge_bases,
            "knowledge_base",
            &["name", "uri", "id"],
        )?;
        let functions = Self::sort_and_check(functions, "function", "name")?;

        let mut snap = Self {
            format_version: FORMAT_VERSION.to_string(),
            server,
            tools,
            resources,
            resource_templates,
            prompts,
            agents,
            skills,
            workflows,
            memories,
            knowledge_bases,
            functions,
            hashes: None,
        };
        let hashes = snap.compute_hashes()?;
        snap.hashes = Some(hashes);
        Ok(snap)
    }

    /// Sort items by stable key and error on duplicate names.
    fn sort_and_check(items: Vec<Value>, kind: &str, key: &str) -> Result<Vec<Value>, ModelError> {
        Self::sort_and_check_fallback(items, kind, &[key])
    }

    fn sort_and_check_fallback(
        mut items: Vec<Value>,
        kind: &str,
        keys: &[&str],
    ) -> Result<Vec<Value>, ModelError> {
        let mut with_key: Vec<(String, Value)> = Vec::with_capacity(items.len());
        for v in items.drain(..) {
            let k = extract_key_fallback(&v, keys)
                .ok_or_else(|| ModelError::MissingKey {
                    kind: kind.to_string(),
                    key: keys.join("|"),
                })?
                .to_string();
            with_key.push((k, v));
        }
        let mut seen = HashSet::new();
        for (k, _) in &with_key {
            if !seen.insert(k) {
                return Err(ModelError::DuplicateName {
                    kind: kind.to_string(),
                    name: k.clone(),
                });
            }
        }
        with_key.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(with_key.into_iter().map(|(_, v)| v).collect())
    }

    /// Compute per-item and whole hashes.
    pub fn compute_hashes(&self) -> Result<SnapshotHashes, ModelError> {
        let tools = Self::hash_items(&self.tools, "name")?;
        let resources = Self::hash_items(&self.resources, "uri")?;
        let resource_templates = Self::hash_items(&self.resource_templates, "uriTemplate")?;
        let prompts = Self::hash_items(&self.prompts, "name")?;
        let agents = Self::hash_items_fallback(&self.agents, &["name", "uri", "id"])?;
        let skills = Self::hash_items_fallback(&self.skills, &["name", "uri", "id"])?;
        let workflows = Self::hash_items_fallback(&self.workflows, &["name", "uri", "id"])?;
        let memories = Self::hash_items_fallback(&self.memories, &["name", "uri", "id"])?;
        let knowledge_bases =
            Self::hash_items_fallback(&self.knowledge_bases, &["name", "uri", "id"])?;
        let functions = Self::hash_items_fallback(&self.functions, &["name", "uri", "id"])?;

        let whole = self.hash_whole()?;

        Ok(SnapshotHashes {
            tools,
            resources,
            resource_templates,
            prompts,
            agents,
            skills,
            workflows,
            memories,
            knowledge_bases,
            functions,
            whole,
        })
    }

    fn hash_items(
        items: &[Value],
        key_field: &str,
    ) -> Result<BTreeMap<String, String>, ModelError> {
        Self::hash_items_fallback(items, &[key_field])
    }

    fn hash_items_fallback(
        items: &[Value],
        keys: &[&str],
    ) -> Result<BTreeMap<String, String>, ModelError> {
        let mut map = BTreeMap::new();
        for v in items {
            let key = extract_key_fallback(v, keys)
                .ok_or_else(|| ModelError::MissingKey {
                    kind: "item".to_string(),
                    key: keys.join("|"),
                })?
                .to_string();
            let h = hash_value(v).map_err(ModelError::Canon)?;
            map.insert(key, h);
        }
        Ok(map)
    }

    /// Hash for the whole server: canonicalize a deterministic object containing
    /// sorted server meta + sorted arrays, excluding top-level cache fields.
    pub fn hash_whole(&self) -> Result<String, ModelError> {
        let mut whole_obj = serde_json::json!({
            "format_version": self.format_version,
            "server": {
                "name": self.server.name,
                "version": self.server.version,
                "instructions": self.server.instructions,
                "protocol_version": self.server.protocol_version,
            },
            "tools": self.tools,
            "resources": self.resources,
            "resource_templates": self.resource_templates,
            "prompts": self.prompts,
            "agents": self.agents,
            "skills": self.skills,
            "workflows": self.workflows,
            "memories": self.memories,
            "knowledge_bases": self.knowledge_bases,
            "functions": self.functions,
        });
        whole_obj = strip_top_level_cache(whole_obj);
        let h = hash_value(&whole_obj).map_err(ModelError::Canon)?;
        Ok(h)
    }

    /// Serialize snapshot to canonical JSON bytes (for storage, stable Git diffs).
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, ModelError> {
        let v = serde_json::to_value(self)
            .map_err(|e| ModelError::Canon(CanonError::Canonicalization(e.to_string())))?;
        let v = strip_top_level_cache(v);
        canonical_json(&v).map_err(ModelError::Canon)
    }

    /// Hash via canonical bytes of snapshot (alternative whole hash, should match hash_whole).
    pub fn hash_via_bytes(&self) -> Result<String, ModelError> {
        let bytes = self.to_canonical_bytes()?;
        Ok(hash_bytes(&bytes))
    }

    /// Migrate v1 snapshot to v2 (fill new fields with empty if missing) — for loading old files.
    pub fn migrate_from_v1(mut self) -> Self {
        if self.format_version == FORMAT_VERSION_V1 {
            self.format_version = FORMAT_VERSION.to_string();
        }
        self
    }

    /// Count total definitions (for reporting/limits).
    pub fn total_items(&self) -> usize {
        self.tools.len()
            + self.resources.len()
            + self.resource_templates.len()
            + self.prompts.len()
            + self.agents.len()
            + self.skills.len()
            + self.workflows.len()
            + self.memories.len()
            + self.knowledge_bases.len()
            + self.functions.len()
    }
}

#[allow(dead_code)]
fn extract_key<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    extract_key_fallback(value, &[key])
}

fn extract_key_fallback<'a>(value: &'a Value, keys: &[&str]) -> Option<&'a str> {
    if let Value::Object(map) = value {
        for k in keys {
            if let Some(v) = map.get(*k).and_then(|x| x.as_str()) {
                return Some(v);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn server_meta() -> ServerMeta {
        ServerMeta {
            name: "test-server".to_string(),
            version: "1.0.0".to_string(),
            instructions: Some("do things".to_string()),
            protocol_version: "2026-07-28".to_string(),
        }
    }

    #[test]
    fn reordered_keys_same_hash() {
        let t1 = json!({"name": "tool1", "description": "desc", "inputSchema": {"type": "object"}});
        let t2 = json!({"inputSchema": {"type": "object"}, "name": "tool1", "description": "desc"});
        let h1 = crate::canon::hash_value(&t1).unwrap();
        let h2 = crate::canon::hash_value(&t2).unwrap();
        assert_eq!(h1, h2);
    }

    #[test]
    fn reordered_tools_same_whole_hash() {
        let t_a = json!({"name": "a", "description": "first"});
        let t_b = json!({"name": "b", "description": "second"});
        let snap1 = Snapshot::new(
            server_meta(),
            vec![t_a.clone(), t_b.clone()],
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        let snap2 = Snapshot::new(server_meta(), vec![t_b, t_a], vec![], vec![], vec![]).unwrap();
        assert_eq!(snap1.hash_whole().unwrap(), snap2.hash_whole().unwrap());
    }

    #[test]
    fn one_char_change_different_hash() {
        let t1 = json!({"name": "tool1", "description": "hello world"});
        let t2 = json!({"name": "tool1", "description": "hello World"});
        let h1 = crate::canon::hash_value(&t1).unwrap();
        let h2 = crate::canon::hash_value(&t2).unwrap();
        assert_ne!(h1, h2);
    }

    #[test]
    fn duplicate_names_error() {
        let t1 = json!({"name": "dup", "description": "a"});
        let t2 = json!({"name": "dup", "description": "b"});
        let err = Snapshot::new(server_meta(), vec![t1, t2], vec![], vec![], vec![]).unwrap_err();
        assert!(matches!(err, ModelError::DuplicateName { .. }));
        assert!(err.to_string().contains("dup"));
    }

    #[test]
    fn ttl_excluded_only_top_level() {
        let server1 = ServerMeta {
            name: "s".to_string(),
            version: "v".to_string(),
            instructions: None,
            protocol_version: "2026-07-28".to_string(),
        };
        let tool_with_ttl = json!({"name": "t1", "description": "desc", "inputSchema": {"properties": {"ttlMs": {"type": "integer"}}}});
        let tool_without_ttl = json!({"name": "t1", "description": "desc"});
        let snap_with = Snapshot::new(
            server1.clone(),
            vec![tool_with_ttl.clone()],
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        let snap_without =
            Snapshot::new(server1, vec![tool_without_ttl], vec![], vec![], vec![]).unwrap();
        assert_ne!(
            snap_with.hash_whole().unwrap(),
            snap_without.hash_whole().unwrap()
        );
        let v1 = json!({"tools": [{"name": "a"}], "ttlMs": 100, "cacheScope": "user"});
        let v2 = json!({"tools": [{"name": "a"}]});
        let h1 = crate::canon::hash_value(&crate::canon::strip_top_level_cache(v1)).unwrap();
        let h2 = crate::canon::hash_value(&v2).unwrap();
        assert_eq!(h1, h2);
    }

    #[test]
    fn canonical_rfc_examples() {
        let v = json!({"b": 2, "a": 1});
        let canon = crate::canon::canonical_json(&v).unwrap();
        assert_eq!(canon, br#"{"a":1,"b":2}"#.to_vec());
        let v = json!(4.5);
        let canon = crate::canon::canonical_json(&v).unwrap();
        assert_eq!(canon, b"4.5");
        let v = json!({"s": "a\nb\tc"});
        let canon = crate::canon::canonical_json(&v).unwrap();
        assert_eq!(canon, br#"{"s":"a\nb\tc"}"#.to_vec());
    }

    #[test]
    fn do_not_normalize_or_trim() {
        let t1 = json!({"name": "tool", "description": "café"});
        let t2 = json!({"name": "tool", "description": "cafe\u{0301}"});
        assert_ne!(
            crate::canon::hash_value(&t1).unwrap(),
            crate::canon::hash_value(&t2).unwrap()
        );
        let t3 = json!({"name": "tool", "description": " hello "});
        let t4 = json!({"name": "tool", "description": "hello"});
        assert_ne!(
            crate::canon::hash_value(&t3).unwrap(),
            crate::canon::hash_value(&t4).unwrap()
        );
    }

    // — Suite 1 new tests —

    #[test]
    fn deep_snapshot_new_types_same_hash_reordered() {
        let a1 = json!({"name": "agent1", "description": "does X"});
        let a2 = json!({"name": "agent2", "description": "does Y"});
        let snap1 = Snapshot::new_extended(
            server_meta(),
            vec![],
            vec![],
            vec![],
            vec![],
            vec![a1.clone(), a2.clone()],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        let snap2 = Snapshot::new_extended(
            server_meta(),
            vec![],
            vec![],
            vec![],
            vec![],
            vec![a2, a1],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        assert_eq!(snap1.hash_whole().unwrap(), snap2.hash_whole().unwrap());
    }

    #[test]
    fn deep_snapshot_one_new_field_changes_hash() {
        let snap_empty = Snapshot::new(server_meta(), vec![], vec![], vec![], vec![]).unwrap();
        let snap_with_agent = Snapshot::new_extended(
            server_meta(),
            vec![],
            vec![],
            vec![],
            vec![],
            vec![json!({"name": "agent1", "description": "new"})],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        assert_ne!(
            snap_empty.hash_whole().unwrap(),
            snap_with_agent.hash_whole().unwrap()
        );
    }

    #[test]
    fn deep_snapshot_v1_compat_migration() {
        // Simulate v1 JSON without new fields
        let v1_json = json!({
            "format_version": "1",
            "server": {"name": "s", "version": "1.0", "protocol_version": "2026-07-28"},
            "tools": [{"name": "t1", "description": "d"}],
            "resources": [],
            "resource_templates": [],
            "prompts": []
        });
        let snap: Snapshot = serde_json::from_value(v1_json).unwrap();
        assert_eq!(snap.format_version, "1");
        assert!(snap.agents.is_empty());
        let migrated = snap.migrate_from_v1();
        assert_eq!(migrated.format_version, "2");
        assert_eq!(migrated.tools.len(), 1);
    }

    #[test]
    fn deep_snapshot_duplicate_new_type_error() {
        let a1 = json!({"name": "dup", "description": "a"});
        let a2 = json!({"name": "dup", "description": "b"});
        let err = Snapshot::new_extended(
            server_meta(),
            vec![],
            vec![],
            vec![],
            vec![],
            vec![a1, a2],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
        )
        .unwrap_err();
        assert!(matches!(err, ModelError::DuplicateName { .. }));
    }

    #[test]
    fn deep_snapshot_total_items() {
        let snap = Snapshot::new_extended(
            server_meta(),
            vec![json!({"name": "t1", "description": "d"})],
            vec![json!({"uri": "file:///a", "name": "a"})],
            vec![],
            vec![json!({"name": "p1", "description": "d"})],
            vec![json!({"name": "a1", "description": "d"})],
            vec![json!({"name": "s1", "description": "d"})],
            vec![],
            vec![],
            vec![],
            vec![json!({"name": "f1", "description": "d"})],
        )
        .unwrap();
        assert_eq!(snap.total_items(), 6);
    }
}
