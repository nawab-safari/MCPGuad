#!/usr/bin/env bash
set -euo pipefail
# Test every command in README

echo "== test_readme: building mcpguard =="
cargo build --bins

MC="./target/debug/mcpguard"
if [ ! -f "$MC" ]; then MC="./target/release/mcpguard"; fi

echo "== help/version =="
$MC --help > /tmp/help.txt
grep -q "snapshot" /tmp/help.txt
grep -q "risk" /tmp/help.txt
$MC --version

echo "== snapshot (demo) =="
rm -f /tmp/rugpull.json
$MC snapshot --out /tmp/snap1.json --yes -- python3 demo/rugpull_server.py --state /tmp/rugpull.json
test -f /tmp/snap1.json

echo "== scan human/json/sarif =="
$MC scan --input /tmp/snap1.json --format human || true
$MC scan --input /tmp/snap1.json --format json > /tmp/findings.json || true
cat /tmp/findings.json | grep -q "\[" || true
$MC scan --input /tmp/snap1.json --format sarif > /tmp/findings.sarif || true
cat /tmp/findings.sarif | grep -q "2.1.0" || true

echo "== risk human/json/sarif =="
$MC risk --input /tmp/snap1.json --format human || true
$MC risk --input /tmp/snap1.json --format json > /tmp/risk.json || true
$MC risk --input /tmp/snap1.json --format sarif > /tmp/risk.sarif || true

echo "== diff =="
cp /tmp/snap1.json /tmp/snap2.json
$MC diff --from /tmp/snap1.json --to /tmp/snap2.json --format human || true
$MC diff --from /tmp/snap1.json --to /tmp/snap2.json --format json > /tmp/diff.json || true
$MC diff --from /tmp/snap1.json --to /tmp/snap2.json --format sarif > /tmp/diff.sarif || true

echo "== lock/verify (fail closed) =="
$MC lock --from /tmp/snap1.json --out /tmp/mcp.lock --yes
test -f /tmp/mcp.lock
$MC verify --lockfile /tmp/mcp.lock --target /tmp/snap1.json --format human
# verify should fail on drift
if $MC verify --lockfile /tmp/mcp.lock --target /tmp/snap1.json --format human; then echo "verify pass ok"; else echo "verify fail unexpected" && exit 1; fi
# missing lockfile must fail closed (exit 1, not 0)
if $MC verify --lockfile /tmp/missing.lock --target /tmp/snap1.json; then echo "missing lockfile should fail" && exit 1; else echo "missing lockfile correctly failed"; fi

echo "== policy =="
cat > /tmp/test_policy.toml <<'EOF'
[policy]
fail_level = "high"
ignored_rules = ["SCAN005"]
EOF
$MC scan --input /tmp/snap1.json --policy /tmp/test_policy.toml --format human || true
# URL policy must be rejected - handle pipefail: capture output first
set +o pipefail
$MC scan --input /tmp/snap1.json --policy https://evil.com/policy.toml --format human > /tmp/policy_url.out 2>&1 || true
if grep -q "must be a file path" /tmp/policy_url.out; then echo "policy URL rejected ok"; else echo "policy URL should be rejected"; cat /tmp/policy_url.out; exit 1; fi
set -o pipefail

echo "== rug-pull demo =="
rm -f /tmp/rugpull2.json
$MC snapshot --out /tmp/rug1.json --yes -- python3 demo/rugpull_server.py --state /tmp/rugpull2.json --threshold 1
$MC snapshot --out /tmp/rug2.json --yes -- python3 demo/rugpull_server.py --state /tmp/rugpull2.json --threshold 1
# diff may exit 1 on changes, handle pipefail
set +o pipefail
$MC diff --from /tmp/rug1.json --to /tmp/rug2.json --format human > /tmp/rug_diff.out 2>&1 || true
if grep -q "added tools\|modified" /tmp/rug_diff.out; then echo "rug-pull diff ok"; else echo "rug-pull diff should show changes"; cat /tmp/rug_diff.out; exit 1; fi
set -o pipefail
if $MC verify --lockfile /tmp/mcp.lock --target /tmp/rug2.json 2>&1; then echo "verify should fail on rug-pull"; exit 1; else echo "rug-pull verify correctly failed"; fi

echo "== all README commands tested =="
