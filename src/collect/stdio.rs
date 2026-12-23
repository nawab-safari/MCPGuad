//! Stdio collection with manual JSON-RPC and security controls.

use crate::collect::{
    check_json_depth, check_size_limit, confirm_spawn, filtered_env, CollectOptions,
    PaginationTracker,
};
use crate::error::AppError;
use crate::model::{ServerMeta, Snapshot};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

const MAX_LINE_BYTES: usize = 5 * 1024 * 1024;

pub async fn collect_stdio(options: &CollectOptions) -> Result<Snapshot, AppError> {
    let opts = options.clone();
    tokio::task::spawn_blocking(move || collect_stdio_blocking(&opts))
        .await
        .map_err(|e| AppError::connection(format!("spawn_blocking failed: {e}")))?
}

fn collect_stdio_blocking(options: &CollectOptions) -> Result<Snapshot, AppError> {
    let command = options.command.as_ref().ok_or_else(|| {
        AppError::bad_usage("stdio transport requires a command (snapshot -- <cmd> [args])")
    })?;
    let args = &options.args;
    confirm_spawn(command, args, options.yes)?;
    validate_command(command)?;
    let env_map = filtered_env(options.env_allowlist.as_deref());
    eprintln!(
        "Spawning stdio server with {} env vars (filtered)",
        env_map.len()
    );
    let mut child = Command::new(command)
        .args(args)
        .env_clear()
        .envs(&env_map)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            AppError::connection(format!(
                "failed to spawn '{}': {e}",
                crate::report::escape_for_display(command)
            ))
        })?;
    let result = run_protocol(&mut child, options);
    terminate_child(&mut child);
    result
}

fn validate_command(cmd: &str) -> Result<(), AppError> {
    if cmd.trim().is_empty() {
        return Err(AppError::bad_usage("command is empty"));
    }
    if cmd.contains(';') || cmd.contains("&&") || cmd.contains("||") || cmd.contains('`') {
        return Err(AppError::bad_usage(format!(
            "command contains shell metachars, refusing: {}",
            crate::report::escape_for_display(cmd)
        )));
    }
    if cmd.contains('/') || cmd.contains('\\') {
        let p = Path::new(cmd);
        if !p.exists() {
            return Err(AppError::bad_usage(format!(
                "command not found: {}",
                crate::report::escape_for_display(cmd)
            )));
        }
        if let Ok(meta) = std::fs::metadata(p) {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = meta.permissions().mode();
                if mode & 0o002 != 0 {
                    eprintln!(
                        "warning: command is world-writable: {}",
                        crate::report::escape_for_display(cmd)
                    );
                }
            }
        }
    }
    Ok(())
}

fn terminate_child(child: &mut std::process::Child) {
    let _ = child.kill();
    let _ = child.wait();
}

struct JsonRpcClient {
    stdin: std::process::ChildStdin,
    stdout: BufReader<std::process::ChildStdout>,
    stderr: Option<BufReader<std::process::ChildStderr>>,
    next_id: u64,
    timeout: Duration,
    max_bytes: usize,
}

impl JsonRpcClient {
    fn new(
        child: &mut std::process::Child,
        timeout: Duration,
        max_bytes: usize,
    ) -> Result<Self, AppError> {
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| AppError::connection("child stdin not available"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| AppError::connection("child stdout not available"))?;
        let stderr = child.stderr.take().map(BufReader::new);
        Ok(Self {
            stdin,
            stdout: BufReader::new(stdout),
            stderr,
            next_id: 1,
            timeout,
            max_bytes,
        })
    }

    fn send_request(
        &mut self,
        method: &str,
        params: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, AppError> {
        let id = self.next_id;
        self.next_id += 1;
        let mut req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
        });
        if let Some(p) = params {
            req["params"] = p;
        }
        let line = serde_json::to_string(&req)
            .map_err(|e| AppError::bad_usage(format!("cannot serialize request {method}: {e}")))?;
        check_size_limit(line.len(), self.max_bytes)?;
        self.stdin
            .write_all(line.as_bytes())
            .map_err(|e| AppError::connection(format!("failed to write to child: {e}")))?;
        self.stdin
            .write_all(b"\n")
            .map_err(|e| AppError::connection(format!("failed to write newline: {e}")))?;
        self.stdin
            .flush()
            .map_err(|e| AppError::connection(format!("failed to flush to child: {e}")))?;

        // Read response with timeout enforced at outer tokio level + size check here
        let response_line = read_line_with_limit(&mut self.stdout, self.max_bytes)?;

        check_size_limit(response_line.len(), self.max_bytes)?;
        if response_line.is_empty() {
            let stderr_msg = collect_stderr(self.stderr.as_mut());
            return Err(AppError::connection(format!(
                "empty response for {method} (child may have crashed){}",
                if stderr_msg.is_empty() {
                    String::new()
                } else {
                    format!(
                        " stderr: {}",
                        crate::report::escape_for_display(&stderr_msg)
                    )
                }
            )));
        }
        crate::canon::check_strict_json(&response_line).map_err(|e| {
            AppError::connection(format!("response for {method} failed strict check: {e}"))
        })?;
        let resp: serde_json::Value = serde_json::from_str(&response_line).map_err(|e| {
            AppError::connection(format!(
                "invalid JSON response for {method}: {e} line: {}",
                crate::report::escape_for_display(&truncate(&response_line, 500))
            ))
        })?;
        check_json_depth(&resp, 0)?;
        if let Some(err) = resp.get("error") {
            let code = err.get("code").and_then(|c| c.as_i64()).unwrap_or(0);
            let msg = err
                .get("message")
                .and_then(|m| m.as_str())
                .unwrap_or("unknown error");
            if method == "server/discover" && code == -32601 {
                return Err(AppError::connection(format!(
                    "server/discover not implemented: {msg}"
                )));
            }
            return Err(AppError::connection(format!(
                "server error for {method} code {code}: {}",
                crate::report::escape_for_display(msg)
            )));
        }
        if let Some(resp_id) = resp.get("id") {
            if resp_id.as_u64() != Some(id) {
                return Err(AppError::connection(format!(
                    "mismatched id for {method}: expected {id} got {resp_id}"
                )));
            }
        }
        Ok(resp
            .get("result")
            .cloned()
            .unwrap_or(serde_json::Value::Null))
    }
}

fn read_line_with_limit(
    reader: &mut BufReader<std::process::ChildStdout>,
    max_bytes: usize,
) -> Result<String, AppError> {
    let mut buf = String::new();
    reader
        .read_line(&mut buf)
        .map_err(|e| AppError::connection(format!("failed to read response: {e}")))?;
    if buf.len() > max_bytes {
        return Err(AppError::bad_usage(format!(
            "response line too large: {} > {}",
            buf.len(),
            max_bytes
        )));
    }
    if buf.len() > MAX_LINE_BYTES {
        return Err(AppError::bad_usage(format!(
            "response line exceeds hard limit {}",
            MAX_LINE_BYTES
        )));
    }
    Ok(buf.trim().to_string())
}

fn collect_stderr(stderr: Option<&mut BufReader<std::process::ChildStderr>>) -> String {
    let Some(r) = stderr else {
        return String::new();
    };
    let mut buf = String::new();
    let mut limited = r.take(4096);
    let _ = limited.read_to_string(&mut buf);
    truncate(&buf, 500)
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        format!("{}...[truncated {} bytes]", &s[..max], s.len() - max)
    }
}

fn run_protocol(
    child: &mut std::process::Child,
    options: &CollectOptions,
) -> Result<Snapshot, AppError> {
    let timeout = Duration::from_secs(options.timeout_secs);
    let mut client = JsonRpcClient::new(child, timeout, options.max_bytes)?;
    let mut server_meta: Option<ServerMeta> = None;
    let discover_params = serde_json::json!({
        "clientInfo": {"name": "mcpguard", "version": env!("CARGO_PKG_VERSION")},
        "protocolVersion": "2026-07-28",
        "capabilities": {}
    });
    match client.send_request("server/discover", Some(discover_params)) {
        Ok(result) => {
            server_meta = parse_server_info(&result, "2026-07-28")?;
        }
        Err(e)
            if e.to_string().contains("not implemented")
                || e.to_string().contains("Method not found") =>
        {
            eprintln!("server/discover not supported, falling back to initialize");
            let init_params = serde_json::json!({
                "protocolVersion": "2025-11-25",
                "clientInfo": {"name": "mcpguard", "version": env!("CARGO_PKG_VERSION")},
                "capabilities": {}
            });
            let result = client.send_request("initialize", Some(init_params))?;
            server_meta = parse_server_info(&result, "2025-11-25")?;
            let _ = client.send_request("notifications/initialized", Some(serde_json::json!({})));
        }
        Err(e) => {
            return Err(e);
        }
    }
    let server = server_meta.ok_or_else(|| {
        AppError::connection("failed to get server info from discover/initialize")
    })?;
    let tools = collect_paginated(&mut client, "tools/list", "tools", options)?;
    let resources = collect_paginated(&mut client, "resources/list", "resources", options)?;
    let resource_templates = collect_paginated(
        &mut client,
        "resources/templates/list",
        "resourceTemplates",
        options,
    )?;
    let prompts = collect_paginated(&mut client, "prompts/list", "prompts", options)?;
    let snapshot = Snapshot::new(server, tools, resources, resource_templates, prompts)
        .map_err(|e| AppError::bad_usage(format!("invalid snapshot: {e}")))?;
    Ok(snapshot)
}

fn parse_server_info(
    result: &serde_json::Value,
    protocol_version: &str,
) -> Result<Option<ServerMeta>, AppError> {
    let server_info = result
        .get("serverInfo")
        .ok_or_else(|| AppError::connection("missing serverInfo in initialize/discover result"))?;
    let name = server_info
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::connection("serverInfo missing name"))?
        .to_string();
    if name.is_empty() || name.len() > 256 {
        return Err(AppError::connection(format!(
            "invalid server name: {}",
            crate::report::escape_for_display(&name)
        )));
    }
    let version = server_info
        .get("version")
        .and_then(|v| v.as_str())
        .unwrap_or("0.0.0")
        .to_string();
    if version.len() > 128 {
        return Err(AppError::connection("server version too long"));
    }
    let instructions = result
        .get("instructions")
        .and_then(|v| v.as_str())
        .map(|s| {
            if s.len() > 10_000 {
                eprintln!("warning: instructions too long, truncating");
                s[..10_000].to_string()
            } else {
                s.to_string()
            }
        });
    Ok(Some(ServerMeta {
        name,
        version,
        instructions,
        protocol_version: protocol_version.to_string(),
    }))
}

fn collect_paginated(
    client: &mut JsonRpcClient,
    method: &str,
    result_key: &str,
    options: &CollectOptions,
) -> Result<Vec<serde_json::Value>, AppError> {
    let mut all = Vec::new();
    let mut tracker = PaginationTracker::new(options.max_pages);
    let mut cursor: Option<String> = None;
    let mut total_bytes = 0usize;
    loop {
        let params = cursor.as_ref().map(|c| serde_json::json!({"cursor": c}));
        let result = client.send_request(method, params)?;
        let result_str = serde_json::to_string(&result).unwrap_or_default();
        total_bytes += result_str.len();
        check_size_limit(total_bytes, options.max_bytes)?;
        let items = result
            .get(result_key)
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        for item in &items {
            check_json_depth(item, 0)?;
            let item_str = serde_json::to_string(item).unwrap_or_default();
            check_size_limit(item_str.len(), options.max_bytes)?;
        }
        if all.len() + items.len() > options.max_tools {
            return Err(AppError::bad_usage(format!(
                "{} count {} exceeds limit {}",
                result_key,
                all.len() + items.len(),
                options.max_tools
            )));
        }
        all.extend(items);
        let next_cursor = result
            .get("nextCursor")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        match tracker.next(next_cursor.clone())? {
            Some(c) => cursor = Some(c),
            None => break,
        }
        let alt_cursor = result
            .get("next_cursor")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        if alt_cursor.is_some() && next_cursor.is_none() {
            match tracker.next(alt_cursor.clone())? {
                Some(c) => cursor = Some(c),
                None => break,
            }
        }
        if next_cursor.is_none() && alt_cursor.is_none() {
            break;
        }
    }
    Ok(all)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validate_command_rejects_shell_metas() {
        let err = validate_command("echo hi; rm -rf /").unwrap_err();
        assert_eq!(err.exit_code().as_i32(), 2);
    }
    #[test]
    fn truncate_works() {
        assert_eq!(truncate("hello", 10), "hello");
        assert!(truncate("a".repeat(100).as_str(), 10).contains("truncated"));
    }
}
