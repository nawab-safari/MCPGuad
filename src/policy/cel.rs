//! Simple CEL-like evaluator for Policy-as-Code — offline, no heavy deps.
//! Supports: `risk.level == 'critical'`, `tool.count > 10`, `findings.contains('SCAN001')`,
//! logical `&&` `||` `!`, parentheses, comparisons `== != > >= < <=`, `in` / `contains`.

use crate::error::AppError;
use std::collections::HashMap;

/// Context for policy evaluation — keys are dot paths like `risk.level`, `tool.count`.
#[derive(Debug, Clone, Default)]
pub struct EvalContext {
    pub vars: HashMap<String, String>,
    pub numbers: HashMap<String, f64>,
    pub lists: HashMap<String, Vec<String>>,
}

impl EvalContext {
    pub fn with_var(mut self, key: impl Into<String>, val: impl Into<String>) -> Self {
        self.vars.insert(key.into(), val.into());
        self
    }
    pub fn with_number(mut self, key: impl Into<String>, val: f64) -> Self {
        self.numbers.insert(key.into(), val);
        self
    }
    pub fn with_list(mut self, key: impl Into<String>, val: Vec<String>) -> Self {
        self.lists.insert(key.into(), val);
        self
    }
}

/// Validate CEL expression syntax without executing (for policy load).
pub fn validate_cel(expr: &str) -> Result<(), AppError> {
    if expr.trim().is_empty() {
        return Err(AppError::bad_usage("CEL expression is empty"));
    }
    if expr.len() > 2048 {
        return Err(AppError::bad_usage("CEL expression too long (>2048)"));
    }
    if expr.contains('\0') || expr.contains('\n') {
        return Err(AppError::bad_usage("CEL expression contains invalid chars"));
    }
    // Basic balanced parens check
    let mut depth = 0i32;
    for ch in expr.chars() {
        if ch == '(' {
            depth += 1;
        }
        if ch == ')' {
            depth -= 1;
            if depth < 0 {
                return Err(AppError::bad_usage("CEL: unmatched ')'"));
            }
        }
    }
    if depth != 0 {
        return Err(AppError::bad_usage("CEL: unmatched '('"));
    }
    // Check for obviously dangerous patterns (injection)
    if expr.contains("__") || expr.contains("import ") {
        return Err(AppError::bad_usage(
            "CEL: expression contains forbidden pattern",
        ));
    }
    Ok(())
}

/// Evaluate CEL expression against context — returns true/false or error.
// Simple recursive descent for: `a && b || c`, `!a`, `(a)`, `x == 'y'`, `x != 'y'`, `n > 5`, `x in ['a','b']`, `x.contains('y')`
pub fn eval_cel(expr: &str, ctx: &EvalContext) -> Result<bool, AppError> {
    validate_cel(expr)?;
    let trimmed = expr.trim();
    if trimmed.is_empty() {
        return Err(AppError::bad_usage("CEL: empty after trim"));
    }
    // Handle OR (lowest precedence)
    if let Some(idx) = find_operator_outside_parens(trimmed, "||") {
        let left = trimmed[..idx].trim();
        let right = trimmed[idx + 2..].trim();
        let l = eval_cel(left, ctx)?;
        let r = eval_cel(right, ctx)?;
        return Ok(l || r);
    }
    if let Some(idx) = find_operator_outside_parens(trimmed, "&&") {
        let left = trimmed[..idx].trim();
        let right = trimmed[idx + 2..].trim();
        let l = eval_cel(left, ctx)?;
        let r = eval_cel(right, ctx)?;
        return Ok(l && r);
    }
    // NOT
    if trimmed.starts_with('!') {
        let inner = trimmed[1..]
            .trim()
            .trim_start_matches('(')
            .trim_end_matches(')')
            .trim();
        // Handle !(a) correctly
        if trimmed.starts_with("!(") && trimmed.ends_with(')') {
            let inner2 = &trimmed[2..trimmed.len() - 1];
            return Ok(!eval_cel(inner2, ctx)?);
        }
        return Ok(!eval_cel(inner, ctx)?);
    }
    // Parentheses
    if trimmed.starts_with('(')
        && trimmed.ends_with(')')
        && is_balanced(&trimmed[1..trimmed.len() - 1])
    {
        return eval_cel(&trimmed[1..trimmed.len() - 1], ctx);
    }
    // contains / in
    if trimmed.contains(".contains(") {
        return eval_contains(trimmed, ctx);
    }
    if trimmed.contains(" in ") {
        return eval_in(trimmed, ctx);
    }
    // Comparisons
    for op in &["==", "!=", ">=", "<=", ">", "<"] {
        if let Some(idx) = find_operator_outside_parens(trimmed, op) {
            let left = trimmed[..idx].trim();
            let right = trimmed[idx + op.len()..].trim();
            return eval_comparison(left, op, right, ctx);
        }
    }
    // Bare variable truthiness: e.g., "risk.critical" where var is "true"
    if let Some(val) = ctx.vars.get(trimmed) {
        return Ok(val.eq_ignore_ascii_case("true") || val == "1");
    }
    if let Some(n) = ctx.numbers.get(trimmed) {
        return Ok(*n != 0.0);
    }
    // Literal booleans
    if trimmed.eq_ignore_ascii_case("true") {
        return Ok(true);
    }
    if trimmed.eq_ignore_ascii_case("false") {
        return Ok(false);
    }
    Err(AppError::bad_usage(format!(
        "CEL: cannot evaluate '{}'",
        crate::report::escape_for_display(trimmed)
    )))
}

fn find_operator_outside_parens(s: &str, op: &str) -> Option<usize> {
    let mut depth = 0;
    let mut in_single = false;
    let mut in_double = false;
    let bytes = s.as_bytes();
    let op_bytes = op.as_bytes();
    for i in 0..bytes.len() {
        let ch = bytes[i] as char;
        if ch == '\'' && !in_double {
            in_single = !in_single;
        } else if ch == '"' && !in_single {
            in_double = !in_double;
        } else if !in_single && !in_double {
            if ch == '(' {
                depth += 1;
            } else if ch == ')' {
                depth -= 1;
            } else if depth == 0
                && i + op_bytes.len() <= bytes.len()
                && &bytes[i..i + op_bytes.len()] == op_bytes
            {
                // Ensure not part of larger op (e.g., "==" vs "=")
                return Some(i);
            }
        }
    }
    None
}

fn is_balanced(s: &str) -> bool {
    let mut d = 0;
    for c in s.chars() {
        if c == '(' {
            d += 1;
        } else if c == ')' {
            d -= 1;
            if d < 0 {
                return false;
            }
        }
    }
    d == 0
}

fn eval_contains(expr: &str, ctx: &EvalContext) -> Result<bool, AppError> {
    // pattern: `a.contains('b')` or `a.contains("b")`
    let parts: Vec<&str> = expr.splitn(2, ".contains(").collect();
    if parts.len() != 2 {
        return Err(AppError::bad_usage(format!(
            "CEL contains parse: {}",
            crate::report::escape_for_display(expr)
        )));
    }
    let left = parts[0].trim();
    let right_raw = parts[1].trim().trim_end_matches(')').trim();
    let needle = right_raw.trim_matches('\'').trim_matches('"').to_string();
    // Resolve left as var
    let haystack = if let Some(v) = ctx.vars.get(left) {
        v.clone()
    } else if let Some(list) = ctx.lists.get(left) {
        list.join(",")
    } else {
        left.to_string()
    };
    Ok(haystack.contains(&needle))
}

fn eval_in(expr: &str, ctx: &EvalContext) -> Result<bool, AppError> {
    // pattern: `'a' in b` or `x in ['a','b']`
    let parts: Vec<&str> = expr.splitn(2, " in ").collect();
    if parts.len() != 2 {
        return Err(AppError::bad_usage(format!(
            "CEL in parse: {}",
            crate::report::escape_for_display(expr)
        )));
    }
    let left = parts[0].trim().trim_matches('\'').trim_matches('"');
    let right = parts[1].trim();
    // Right could be a list literal or a ctx list
    if right.starts_with('[') && right.ends_with(']') {
        let inner = &right[1..right.len() - 1];
        let items: Vec<String> = inner
            .split(',')
            .map(|s| s.trim().trim_matches('\'').trim_matches('"').to_string())
            .collect();
        return Ok(items.iter().any(|x| x == left));
    }
    if let Some(list) = ctx.lists.get(right) {
        return Ok(list.iter().any(|x| x == left));
    }
    if let Some(var) = ctx.vars.get(right) {
        return Ok(var.split(',').any(|x| x.trim() == left));
    }
    Err(AppError::bad_usage(format!(
        "CEL in: right not a list '{}'",
        crate::report::escape_for_display(right)
    )))
}

fn eval_comparison(left: &str, op: &str, right: &str, ctx: &EvalContext) -> Result<bool, AppError> {
    // Resolve left/right as numbers first, then strings
    let l_num = resolve_number(left, ctx);
    let r_num = resolve_number(right, ctx);
    if let (Some(ln), Some(rn)) = (l_num, r_num) {
        return Ok(match op {
            "==" => (ln - rn).abs() < f64::EPSILON,
            "!=" => (ln - rn).abs() >= f64::EPSILON,
            ">" => ln > rn,
            ">=" => ln >= rn,
            "<" => ln < rn,
            "<=" => ln <= rn,
            _ => false,
        });
    }
    // String compare (strip quotes)
    let l_str = resolve_string(left, ctx);
    let r_str = resolve_string(right, ctx);
    Ok(match op {
        "==" => l_str == r_str,
        "!=" => l_str != r_str,
        ">" => l_str > r_str,
        ">=" => l_str >= r_str,
        "<" => l_str < r_str,
        "<=" => l_str <= r_str,
        _ => false,
    })
}

fn resolve_number(token: &str, ctx: &EvalContext) -> Option<f64> {
    let t = token.trim().trim_matches('\'').trim_matches('"');
    if let Ok(n) = t.parse::<f64>() {
        return Some(n);
    }
    if let Some(n) = ctx.numbers.get(token.trim()) {
        return Some(*n);
    }
    if let Some(v) = ctx
        .vars
        .get(token.trim())
        .and_then(|s| s.parse::<f64>().ok())
    {
        return Some(v);
    }
    None
}

fn resolve_string(token: &str, ctx: &EvalContext) -> String {
    let t = token.trim();
    // Strip quotes
    if (t.starts_with('\'') && t.ends_with('\'')) || (t.starts_with('"') && t.ends_with('"')) {
        return t[1..t.len() - 1].to_string();
    }
    if let Some(v) = ctx.vars.get(t) {
        return v.clone();
    }
    if let Some(n) = ctx.numbers.get(t) {
        return n.to_string();
    }
    t.to_string()
}

/// Rego stub — validates syntax, explains offline limitation.
pub fn validate_rego(policy: &str) -> Result<(), AppError> {
    if policy.trim().is_empty() {
        return Err(AppError::bad_usage("Rego policy is empty"));
    }
    if policy.len() > 16 * 1024 {
        return Err(AppError::bad_usage("Rego policy too large (>16k)"));
    }
    if policy.contains('\0') {
        return Err(AppError::bad_usage("Rego policy contains null"));
    }
    // Basic checks
    if !policy.contains("package ") {
        return Err(AppError::bad_usage("Rego: missing 'package <name>'"));
    }
    // Forbidden
    if policy.contains("import future") && policy.contains("__") {
        return Err(AppError::bad_usage("Rego: forbidden pattern"));
    }
    // In offline build, we validate only, not execute
    Ok(())
}

pub fn eval_rego_stub(_policy: &str, _ctx: &EvalContext) -> Result<bool, AppError> {
    Err(AppError::bad_usage("Rego engine not bundled in offline build — use engine=\"native\" or \"cel\", or build with --features rego"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cel_equals_string() {
        let ctx = EvalContext::default().with_var("risk.level", "critical");
        assert!(eval_cel("risk.level == 'critical'", &ctx).unwrap());
        assert!(!eval_cel("risk.level == 'low'", &ctx).unwrap());
    }
    #[test]
    fn cel_number_compare() {
        let ctx = EvalContext::default().with_number("tool.count", 15.0);
        assert!(eval_cel("tool.count > 10", &ctx).unwrap());
        assert!(!eval_cel("tool.count < 5", &ctx).unwrap());
    }
    #[test]
    fn cel_and_or() {
        let ctx = EvalContext::default()
            .with_var("a", "true")
            .with_var("b", "false");
        assert!(!eval_cel("a == 'true' && b == 'true'", &ctx).unwrap());
        assert!(eval_cel("a == 'true' || b == 'true'", &ctx).unwrap());
    }
    #[test]
    fn cel_contains() {
        let ctx = EvalContext::default().with_var("findings", "SCAN001,SCAN005");
        assert!(eval_cel("findings.contains('SCAN001')", &ctx).unwrap());
    }
    #[test]
    fn cel_in_list() {
        let ctx = EvalContext::default();
        assert!(eval_cel("'a' in ['a','b','c']", &ctx).unwrap());
        assert!(!eval_cel("'z' in ['a','b']", &ctx).unwrap());
    }
    #[test]
    fn cel_invalid_unbalanced() {
        let err = validate_cel("(a && b").unwrap_err();
        assert_eq!(err.exit_code().as_i32(), 2);
    }
    #[test]
    fn rego_valid() {
        let pol = "package mcpguard\nallow if { input.risk == \"low\" }";
        assert!(validate_rego(pol).is_ok());
    }
    #[test]
    fn rego_missing_package() {
        let err = validate_rego("allow if true").unwrap_err();
        assert!(err.to_string().contains("package"));
    }
}
