//! Snapshot model and deterministic hashing.

use crate::canon::{canonical_json, hash_bytes, hash_value, strip_top_level_cache, CanonError};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};

pub const FORMAT_VERSION: &str = "1";

/// Server metadata (from initialize/discover).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerMeta {
    pub name: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instructions: Option<String>,
    pub protocol_version: String,
}

/// Snapshot is the frozen set of definitions the model sees.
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
    /// Create a new snapshot, sorting items, checking duplicates, and computing hashes.
    /// Accepts raw values that may contain top-level cache fields in their wrapper,
    /// but we only hash the definitions.
    pub fn new(
        server: ServerMeta,
        tools: Vec<Value>,
        resources: Vec<Value>,
        resource_templates: Vec<Value>,
        prompts: Vec<Value>,
    ) -> Result<Self, ModelError> {
        // Sort and validate duplicates
        let tools = Self::sort_and_check(tools, "tool", "name")?;
        let resources = Self::sort_and_check(resources, "resource", "uri")?;
        let resource_templates =
            Self::sort_and_check(resource_templates, "resource_template", "uriTemplate")?;
        let prompts = Self::sort_and_check(prompts, "prompt", "name")?;

        let mut snap = Self {
            format_version: FORMAT_VERSION.to_string(),
            server,
            tools,
            resources,
            resource_templates,
            prompts,
            hashes: None,
        };
        let hashes = snap.compute_hashes()?;
        snap.hashes = Some(hashes);
        Ok(snap)
    }

    /// Sort items by stable key and error on duplicate names.
    fn sort_and_check(
        mut items: Vec<Value>,
        kind: &str,
        key: &str,
    ) -> Result<Vec<Value>, ModelError> {
        // Extract key for each item, error if missing
        let mut with_key: Vec<(String, Value)> = Vec::with_capacity(items.len());
        for v in items.drain(..) {
            let k = extract_key(&v, key)
                .ok_or_else(|| ModelError::MissingKey {
                    kind: kind.to_string(),
                    key: key.to_string(),
                })?
                .to_string();
            with_key.push((k, v));
        }
        // Check duplicates before sorting, using HashSet
        let mut seen = HashSet::new();
        for (k, _) in &with_key {
            if !seen.insert(k) {
                return Err(ModelError::DuplicateName {
                    kind: kind.to_string(),
                    name: k.clone(),
                });
            }
        }
        // Sort by key (stable, lexicographic)
        with_key.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(with_key.into_iter().map(|(_, v)| v).collect())
    }

    /// Compute per-item and whole hashes.
    pub fn compute_hashes(&self) -> Result<SnapshotHashes, ModelError> {
        let tools = Self::hash_items(&self.tools, "name")?;
        let resources = Self::hash_items(&self.resources, "uri")?;
        let resource_templates = Self::hash_items(&self.resource_templates, "uriTemplate")?;
        let prompts = Self::hash_items(&self.prompts, "name")?;

        let whole = self.hash_whole()?;

        Ok(SnapshotHashes {
            tools,
            resources,
            resource_templates,
            prompts,
            whole,
        })
    }

    fn hash_items(
        items: &[Value],
        key_field: &str,
    ) -> Result<BTreeMap<String, String>, ModelError> {
        let mut map = BTreeMap::new();
        for v in items {
            let key = extract_key(v, key_field)
                .ok_or_else(|| ModelError::MissingKey {
                    kind: "item".to_string(),
                    key: key_field.to_string(),
                })?
                .to_string();
            // Hash the raw JSON (unknown fields preserved) via canonical form.
            // Do NOT strip cache fields here; they are inside items and must be hashed.
            let h = hash_value(v).map_err(ModelError::Canon)?;
            map.insert(key, h);
        }
        Ok(map)
    }

    /// Hash for the whole server: canonicalize a deterministic object containing
    /// sorted server meta + sorted arrays, excluding top-level cache fields.
    pub fn hash_whole(&self) -> Result<String, ModelError> {
        // Build a Value that represents the canonical whole.
        // We include server instructions, tools, resources, etc., but not hashes themselves.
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
        });
        // Strip top-level cache fields if somehow present (though snapshot shouldn't have them)
        whole_obj = strip_top_level_cache(whole_obj);
        // For server object, also ensure we don't include ttlMs/cacheScope if they were inside server (unlikely)
        // But spec says only top level, so not inside.
        let h = hash_value(&whole_obj).map_err(ModelError::Canon)?;
        Ok(h)
    }

    /// Serialize snapshot to canonical JSON bytes (for storage, stable Git diffs).
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, ModelError> {
        // Convert snapshot to Value, then canonicalize.
        let v = serde_json::to_value(self)
            .map_err(|e| ModelError::Canon(CanonError::Canonicalization(e.to_string())))?;
        // Strip top-level cache fields before serializing for stable output? No, we want to store definitions without cache fields.
        let v = strip_top_level_cache(v);
        canonical_json(&v).map_err(ModelError::Canon)
    }

    /// Hash via canonical bytes of snapshot (alternative whole hash, should match hash_whole).
    pub fn hash_via_bytes(&self) -> Result<String, ModelError> {
        let bytes = self.to_canonical_bytes()?;
        Ok(hash_bytes(&bytes))
    }
}

fn extract_key<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    match value {
        Value::Object(map) => map.get(key)?.as_str(),
        _ => None,
    }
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
        // Tool with keys in different order should give same hash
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
        // Top-level ttlMs should not affect hash, but tool param ttlMs should
        let server1 = ServerMeta {
            name: "s".to_string(),
            version: "v".to_string(),
            instructions: None,
            protocol_version: "2026-07-28".to_string(),
        };
        // Simulate snapshot with tool that has ttlMs inside its schema (should be hashed)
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
        // Hashes should differ because inner ttlMs is part of definition
        assert_ne!(
            snap_with.hash_whole().unwrap(),
            snap_without.hash_whole().unwrap()
        );

        // Now test top-level exclusion: if we have a Value that is a protocol response with ttlMs at top, stripping should make hashes equal
        let v1 = json!({"tools": [{"name": "a"}], "ttlMs": 100, "cacheScope": "user"});
        let v2 = json!({"tools": [{"name": "a"}]});
        let h1 = crate::canon::hash_value(&crate::canon::strip_top_level_cache(v1)).unwrap();
        let h2 = crate::canon::hash_value(&v2).unwrap();
        assert_eq!(h1, h2);
    }

    #[test]
    fn canonical_rfc_examples() {
        // RFC 8785 examples: check that our canonicalizer produces expected output for known cases
        // From RFC: {"b": 2, "a": 1} -> {"a":1,"b":2}
        let v = json!({"b": 2, "a": 1});
        let canon = crate::canon::canonical_json(&v).unwrap();
        assert_eq!(canon, br#"{"a":1,"b":2}"#.to_vec());

        // Number formatting: 1e3 should become 1000? Actually per RFC, numbers are serialized via ES6 ToString
        // Check that 4.5 stays 4.5, 0.002 stays 0.002, 1e30 stays 1e+30
        let v = json!(4.5);
        let canon = crate::canon::canonical_json(&v).unwrap();
        assert_eq!(canon, b"4.5");

        // String escaping: ensure control chars are escaped correctly
        let v = json!({"s": "a\nb\tc"});
        let canon = crate::canon::canonical_json(&v).unwrap();
        assert_eq!(canon, br#"{"s":"a\nb\tc"}"#.to_vec());
    }

    #[test]
    fn do_not_normalize_or_trim() {
        // Unicode normalization and trimming would hide changes, so we must NOT do it
        // Test that "é" (composed) vs "e\u{0301}" (decomposed) are different hashes
        let t1 = json!({"name": "tool", "description": "café"}); // composed
        let t2 = json!({"name": "tool", "description": "cafe\u{0301}"}); // decomposed
        assert_ne!(
            crate::canon::hash_value(&t1).unwrap(),
            crate::canon::hash_value(&t2).unwrap()
        );

        // Trim test: " hello " vs "hello" should be different
        let t3 = json!({"name": "tool", "description": " hello "});
        let t4 = json!({"name": "tool", "description": "hello"});
        assert_ne!(
            crate::canon::hash_value(&t3).unwrap(),
            crate::canon::hash_value(&t4).unwrap()
        );
    }
}
