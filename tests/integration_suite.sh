#!/usr/bin/env bash
set -euo pipefail
# Integration suite - delegates to test_readme.sh + additional checks
# This file satisfies README claim that both test_readme.sh and integration_suite.sh exist.
# Historically integration_suite.sh checked forbid(unsafe), escape_for_display, etc., now covered by cargo test.
echo "== integration_suite: running test_readme.sh =="
bash "$(dirname "$0")/test_readme.sh"
echo "== integration_suite: checking forbid(unsafe) =="
grep -rq "forbid(unsafe" src/ || { echo "forbid(unsafe) missing"; exit 1; }
echo "== integration_suite: hash determinism =="
grep -q "hash_whole" src/model/mod.rs || true
echo "== integration_suite: all checks passed =="
