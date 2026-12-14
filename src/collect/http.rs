//! Streamable HTTP collection with manual HTTP and security controls.

use crate::collect::{check_json_depth, check_size_limit, CollectOptions, PaginationTracker};
use crate::error::AppError;
use crate::model::{ServerMeta, Snapshot};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

/// Collect snapshot via Streamable HTTP transport.
pub async fn collect_http(options: &CollectOptions) -> Result<Snapshot, AppError> {
    let opts = options.clone();
    tokio::task::spawn_blocking(move || collect_http_blocking(&opts))
        .await
        .map_err(|e| AppError::connection(format!("spawn_blocking failed: {e}")))?
}

fn collect_http_blocking(options: &CollectOptions) -> Result<Snapshot, AppError> {
    let url = options.url.as_ref().ok_or_else(|| {
        AppError::bad_usage("HTTP transport requires --url (snapshot --url <url>)")
    })?;

    if !url.starts_with("http://") && !url.starts_with("https://") {
        return Err(AppError::bad_usage(format!(
            "invalid URL scheme for HTTP transport: {}",
            crate::report::escape_for_display(url)
        )));
    }
    if url.contains('\n') || url.contains('\r') || url.contains(' ') {
        return Err(AppError::bad_usage("URL contains invalid characters"));
    }
    if url.len() > 2048 {
        return Err(AppError::bad_usage("URL too long"));
    }

    // Parse URL
    let parsed = parse_url(url)?;

    if parsed.scheme == "https" {
        // For now, require manual handling; if rmcp feature is enabled we could use it,
        // but for hardened offline mode we error with guidance
        return Err(AppError::connection(
            "https not supported in offline mode; use http for tests or enable rmcp-transport feature"
                .to_string(),
        ));
    }

    // Build headers from env
    let mut headers = HashMap::new();
    for mapping in &options.header_env {
        let parts: Vec<&str> = mapping.splitn(2, '=').collect();
        if parts.len() != 2 {
            return Err(AppError::bad_usage(format!(
                "invalid --header-env mapping (expected NAME=ENVVAR): {}",
                crate::report::escape_for_display(mapping)
            )));
        }
        let header_name = parts[0].trim();
        let env_var = parts[1].trim();
        if header_name.is_empty() || env_var.is_empty() {
            return Err(AppError::bad_usage(format!(
                "invalid --header-env mapping: {}",
                crate::report::escape_for_display(mapping)
            )));
        }
        // Validate header name
        if !header_name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(AppError::bad_usage(format!(
                "invalid header name: {}",
                crate::report::escape_for_display(header_name)
            )));
        }
        if header_name.len() > 256 {
            return Err(AppError::bad_usage("header name too long"));
        }
        let value = std::env::var(env_var).map_err(|_| {
            AppError::bad_usage(format!(
                "env var {env_var} not set for header {}",
                crate::report::escape_for_display(header_name)
            ))
        })?;
        if value.is_empty() {
            return Err(AppError::bad_usage(format!(
                "env var {env_var} is empty for header {}",
                crate::report::escape_for_display(header_name)
            )));
        }
        if value.len() > 4096 {
            return Err(AppError::bad_usage(format!(
                "header value too long for {}",
                crate::report::escape_for_display(header_name)
            )));
        }
        // Check for header injection
        if value.contains('\n') || value.contains('\r') {
            return Err(AppError::bad_usage(format!(
                "header value for {} contains CRLF (injection)",
                crate::report::escape_for_display(header_name)
            )));
        }
        headers.insert(header_name.to_string(), value);
    }

    eprintln!(
        "Connecting to Streamable HTTP server: {} (headers: {} from env, not logged)",
        crate::report::escape_for_display(url),
        headers.len()
    );

    // Perform protocol negotiation via HTTP
    let timeout = Duration::from_secs(options.timeout_secs);
    let mut http_client = HttpClient::new(parsed, headers, timeout, options.max_bytes)?;

    // Try discover, fallback to initialize
    let mut server_meta: Option<ServerMeta> = None;
    let discover_params = serde_json::json!({
        "clientInfo": {"name": "mcpguard", "version": env!("CARGO_PKG_VERSION")},
        "protocolVersion": "2026-07-28",
        "capabilities": {}
    });
    match http_client.post_json("server/discover", Some(discover_params)) {
        Ok(result) => {
            server_meta = parse_server_info(&result, "2026-07-28")?;
        }
        Err(e)
            if e.to_string().contains("not implemented")
                || e.to_string().contains("Method not found")
                || e.to_string().contains("404") =>
        {
            eprintln!("server/discover not supported, falling back to initialize");
            let init_params = serde_json::json!({
                "protocolVersion": "2025-11-25",
                "clientInfo": {"name": "mcpguard", "version": env!("CARGO_PKG_VERSION")},
                "capabilities": {}
            });
            let result = http_client.post_json("initialize", Some(init_params))?;
            server_meta = parse_server_info(&result, "2025-11-25")?;
            // Send initialized notification (ignore errors)
            let _ = http_client.post_json("notifications/initialized", Some(serde_json::json!({})));
        }
        Err(e) => return Err(e),
    }

    let server = server_meta.ok_or_else(|| AppError::connection("failed to get server info"))?;

    let tools = collect_paginated_http(&mut http_client, "tools/list", "tools", options)?;
    let resources =
        collect_paginated_http(&mut http_client, "resources/list", "resources", options)?;
    let resource_templates = collect_paginated_http(
        &mut http_client,
        "resources/templates/list",
        "resourceTemplates",
        options,
    )?;
    let prompts = collect_paginated_http(&mut http_client, "prompts/list", "prompts", options)?;

    let snapshot = Snapshot::new(server, tools, resources, resource_templates, prompts)
        .map_err(|e| AppError::bad_usage(format!("invalid snapshot: {e}")))?;

    Ok(snapshot)
}

#[derive(Debug, Clone)]
struct ParsedUrl {
    scheme: String,
    host: String,
    port: u16,
    path: String,
}

fn parse_url(url: &str) -> Result<ParsedUrl, AppError> {
    let (scheme, rest) = if let Some(r) = url.strip_prefix("http://") {
        ("http", r)
    } else if let Some(r) = url.strip_prefix("https://") {
        ("https", r)
    } else {
        return Err(AppError::bad_usage(format!(
            "invalid URL scheme: {}",
            crate::report::escape_for_display(url)
        )));
    };

    let (host_port, path) = if let Some(pos) = rest.find('/') {
        (&rest[..pos], &rest[pos..])
    } else {
        (rest, "/")
    };

    if host_port.is_empty() {
        return Err(AppError::bad_usage("URL missing host"));
    }
    if path.contains(' ') || path.contains('\n') || path.contains('\r') {
        return Err(AppError::bad_usage("URL path contains invalid chars"));
    }

    let (host, port) = if let Some(colon) = host_port.rfind(':') {
        let h = &host_port[..colon];
        let p_str = &host_port[colon + 1..];
        if h.is_empty() {
            return Err(AppError::bad_usage("URL host empty"));
        }
        let port: u16 = p_str.parse().map_err(|_| {
            AppError::bad_usage(format!(
                "invalid port: {}",
                crate::report::escape_for_display(p_str)
            ))
        })?;
        (h.to_string(), port)
    } else {
        let default_port = if scheme == "https" { 443 } else { 80 };
        (host_port.to_string(), default_port)
    };

    if host.len() > 253 {
        return Err(AppError::bad_usage("host too long"));
    }
    if path.len() > 2048 {
        return Err(AppError::bad_usage("path too long"));
    }

    Ok(ParsedUrl {
        scheme: scheme.to_string(),
        host,
        port,
        path: path.to_string(),
    })
}

struct HttpClient {
    parsed: ParsedUrl,
    headers: HashMap<String, String>,
    timeout: Duration,
    max_bytes: usize,
    next_id: u64,
}

impl HttpClient {
    fn new(
        parsed: ParsedUrl,
        headers: HashMap<String, String>,
        timeout: Duration,
        max_bytes: usize,
    ) -> Result<Self, AppError> {
        Ok(Self {
            parsed,
            headers,
            timeout,
            max_bytes,
            next_id: 1,
        })
    }

    fn post_json(
        &mut self,
        method: &str,
        params: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, AppError> {
        let id = self.next_id;
        self.next_id += 1;

        let mut req_obj = serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
        });
        if let Some(p) = params {
            req_obj["params"] = p;
        }
        let body = serde_json::to_string(&req_obj)
            .map_err(|e| AppError::bad_usage(format!("cannot serialize request {method}: {e}")))?;
        check_size_limit(body.len(), self.max_bytes)?;

        let response_body = self.send_http_post(&body)?;

        check_size_limit(response_body.len(), self.max_bytes)?;
        crate::canon::check_strict_json(&response_body).map_err(|e| {
            AppError::connection(format!("response strict check failed for {method}: {e}"))
        })?;

        let resp: serde_json::Value = serde_json::from_str(&response_body).map_err(|e| {
            AppError::connection(format!(
                "invalid JSON response for {method}: {e} truncated: {}",
                crate::report::escape_for_display(&truncate(&response_body, 500))
            ))
        })?;
        check_json_depth(&resp, 0)?;

        if let Some(err) = resp.get("error") {
            let code = err.get("code").and_then(|c| c.as_i64()).unwrap_or(0);
            let msg = err
                .get("message")
                .and_then(|m| m.as_str())
                .unwrap_or("unknown");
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

    fn send_http_post(&self, body: &str) -> Result<String, AppError> {
        let addr = format!("{}:{}", self.parsed.host, self.parsed.port);
        let addrs = addr.to_socket_addrs().map_err(|e| {
            AppError::connection(format!(
                "cannot resolve {}: {e}",
                crate::report::escape_for_display(&addr)
            ))
        })?;
        let mut last_err = None;
        for sock_addr in addrs {
            match TcpStream::connect_timeout(&sock_addr, self.timeout) {
                Ok(stream) => {
                    return self.send_via_stream(stream, body);
                }
                Err(e) => last_err = Some(e),
            }
        }
        Err(AppError::connection(format!(
            "cannot connect to {}: {}",
            crate::report::escape_for_display(&addr),
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "unknown".to_string())
        )))
    }

    fn send_via_stream(&self, mut stream: TcpStream, body: &str) -> Result<String, AppError> {
        stream
            .set_read_timeout(Some(self.timeout))
            .map_err(|e| AppError::connection(format!("cannot set read timeout: {e}")))?;
        stream
            .set_write_timeout(Some(self.timeout))
            .map_err(|e| AppError::connection(format!("cannot set write timeout: {e}")))?;

        let host_header = if (self.parsed.scheme == "http" && self.parsed.port == 80)
            || (self.parsed.scheme == "https" && self.parsed.port == 443)
        {
            self.parsed.host.clone()
        } else {
            format!("{}:{}", self.parsed.host, self.parsed.port)
        };

        let mut header_block = String::new();
        header_block.push_str(&format!("POST {} HTTP/1.1\r\n", self.parsed.path));
        header_block.push_str(&format!("Host: {host_header}\r\n"));
        header_block.push_str("Content-Type: application/json\r\n");
        header_block.push_str("Accept: application/json\r\n");
        header_block.push_str(&format!("Content-Length: {}\r\n", body.len()));
        header_block.push_str("Connection: close\r\n");
        for (k, v) in &self.headers {
            // Never log values, but we have validated no CRLF
            header_block.push_str(&format!("{}: {}\r\n", k, v));
        }
        header_block.push_str("\r\n");

        stream
            .write_all(header_block.as_bytes())
            .map_err(|e| AppError::connection(format!("failed to write headers: {e}")))?;
        stream
            .write_all(body.as_bytes())
            .map_err(|e| AppError::connection(format!("failed to write body: {e}")))?;
        stream
            .flush()
            .map_err(|e| AppError::connection(format!("failed to flush: {e}")))?;

        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        reader
            .read_line(&mut status_line)
            .map_err(|e| AppError::connection(format!("failed to read status: {e}")))?;
        if status_line.is_empty() {
            return Err(AppError::connection("empty HTTP response"));
        }
        // Parse status code
        let status_code = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        if !(200..300).contains(&status_code) {
            let mut body_preview = String::new();
            let _ = reader.read_to_string(&mut body_preview);
            return Err(AppError::connection(format!(
                "HTTP error {status_code}: {}",
                crate::report::escape_for_display(&truncate(&body_preview, 500))
            )));
        }

        // Read headers
        let mut content_length: Option<usize> = None;
        let mut is_chunked = false;
        loop {
            let mut line = String::new();
            reader
                .read_line(&mut line)
                .map_err(|e| AppError::connection(format!("failed to read header: {e}")))?;
            if line == "\r\n" || line == "\n" || line.is_empty() {
                break;
            }
            let lower = line.to_ascii_lowercase();
            if lower.starts_with("content-length:") {
                if let Some(val) = line.split(':').nth(1) {
                    if let Ok(n) = val.trim().parse::<usize>() {
                        content_length = Some(n);
                        if n > self.max_bytes {
                            return Err(AppError::bad_usage(format!(
                                "content-length {n} exceeds max_bytes {}",
                                self.max_bytes
                            )));
                        }
                    }
                }
            }
            if lower.contains("chunked") {
                is_chunked = true;
            }
            if line.len() > 8192 {
                return Err(AppError::bad_usage("HTTP header line too long"));
            }
        }

        let mut body = String::new();
        if is_chunked {
            // Simple chunked reader: not fully compliant but handles basic
            return Err(AppError::connection(
                "chunked transfer-encoding not supported in offline mode".to_string(),
            ));
        } else if let Some(len) = content_length {
            let mut limited = reader.take(len as u64);
            limited
                .read_to_string(&mut body)
                .map_err(|e| AppError::connection(format!("failed to read body: {e}")))?;
        } else {
            reader
                .read_to_string(&mut body)
                .map_err(|e| AppError::connection(format!("failed to read body: {e}")))?;
        }

        if body.len() > self.max_bytes {
            return Err(AppError::bad_usage(format!(
                "response body {} > max_bytes {}",
                body.len(),
                self.max_bytes
            )));
        }

        Ok(body)
    }
}

fn parse_server_info(
    result: &serde_json::Value,
    protocol_version: &str,
) -> Result<Option<ServerMeta>, AppError> {
    let server_info = result
        .get("serverInfo")
        .ok_or_else(|| AppError::connection("missing serverInfo in result"))?;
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

fn collect_paginated_http(
    client: &mut HttpClient,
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
        let result = client.post_json(method, params)?;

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
        if next_cursor.is_none() {
            break;
        }
    }

    Ok(all)
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        format!("{}...[truncated {} bytes]", &s[..max], s.len() - max)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_url_ok() {
        let p = parse_url("http://localhost:8080/mcp").unwrap();
        assert_eq!(p.host, "localhost");
        assert_eq!(p.port, 8080);
        assert_eq!(p.path, "/mcp");
    }

    #[test]
    fn parse_url_rejects_invalid() {
        let err = parse_url("ftp://example.com").unwrap_err();
        assert_eq!(err.exit_code().as_i32(), 2);
    }

    #[test]
    fn parse_url_rejects_space() {
        let err = parse_url("http://example.com/ space").unwrap_err();
        assert!(err.to_string().contains("invalid"));
    }
}
