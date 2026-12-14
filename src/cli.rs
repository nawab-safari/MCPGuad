use clap::{CommandFactory, Parser, Subcommand};

/// mcpguard: snapshot MCP server definitions, detect drift, and block unapproved changes in CI
#[derive(Debug)]
pub struct Cli {
    pub command: Commands,
    pub verbose: u8,
    pub quiet: bool,
}

#[derive(Debug)]
pub enum Commands {
    /// Save current definitions to a file
    Snapshot(SnapshotArgs),
    /// Compare two snapshots, or a server against the lockfile
    Diff(DiffArgs),
    /// Run poisoning and risk checks
    Scan(ScanArgs),
    /// Approve definitions and write mcp.lock
    Lock(LockArgs),
    /// Fail if the server differs from mcp.lock
    Verify(VerifyArgs),
}

impl Subcommand for Commands {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotArgs {
    pub command: Option<String>,
    pub args: Vec<String>,
    pub url: Option<String>,
    pub header_env: Vec<String>,
    pub out: String,
    pub transport: String,
    pub env: Option<String>,
    pub yes: bool,
    pub timeout_secs: u64,
    pub max_bytes: usize,
    pub max_pages: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffArgs {
    pub from: Option<String>,
    pub to: Option<String>,
    pub format: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanArgs {
    pub input: Option<String>,
    pub format: String,
    pub strict: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockArgs {
    pub from: Option<String>,
    pub out: String,
    pub yes: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyArgs {
    pub lockfile: String,
    pub target: Option<String>,
    pub transport: String,
}

impl Default for SnapshotArgs {
    fn default() -> Self {
        Self {
            command: None,
            args: Vec::new(),
            url: None,
            header_env: Vec::new(),
            out: "snapshot.json".to_string(),
            transport: "auto".to_string(),
            env: None,
            yes: false,
            timeout_secs: 30,
            max_bytes: 1024 * 1024,
            max_pages: 10,
        }
    }
}

impl Default for DiffArgs {
    fn default() -> Self {
        Self {
            from: None,
            to: None,
            format: "text".to_string(),
        }
    }
}

impl Default for ScanArgs {
    fn default() -> Self {
        Self {
            input: None,
            format: "text".to_string(),
            strict: true,
        }
    }
}

impl Default for LockArgs {
    fn default() -> Self {
        Self {
            from: None,
            out: "mcp.lock".to_string(),
            yes: false,
        }
    }
}

impl Default for VerifyArgs {
    fn default() -> Self {
        Self {
            lockfile: "mcp.lock".to_string(),
            target: None,
            transport: "stdio".to_string(),
        }
    }
}

impl CommandFactory for Cli {
    fn command() -> clap::Command {
        clap::Command {
            help_text: clap::default_help(),
        }
    }
}

impl Parser for Cli {
    fn try_parse_from<I, T>(args: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = T>,
        T: Into<std::ffi::OsString> + Clone,
    {
        let os_strings: Vec<std::ffi::OsString> = args.into_iter().map(|x| x.into()).collect();
        let strings: Vec<String> = os_strings
            .iter()
            .map(|s| s.to_string_lossy().to_string())
            .collect();

        if strings.len() < 2 {
            return Err(
                "missing subcommand: expected one of snapshot, diff, scan, lock, verify"
                    .to_string(),
            );
        }

        let sub = strings[1].as_str();
        let mut verbose: u8 = 0;
        let mut quiet = false;
        for a in &strings {
            if a == "-v" || a == "--verbose" {
                verbose = verbose.saturating_add(1);
            }
            if a == "-q" || a == "--quiet" {
                quiet = true;
            }
            if a.starts_with("-vv") {
                verbose = verbose.saturating_add(2);
            }
        }

        let command = match sub {
            "snapshot" => {
                let mut a = SnapshotArgs::default();
                let mut iter = strings.iter().skip(2).peekable();
                let mut trailing: Vec<String> = Vec::new();
                let mut in_trailing = false;
                while let Some(arg) = iter.next() {
                    if in_trailing {
                        trailing.push(arg.clone());
                        continue;
                    }
                    if arg == "--" {
                        in_trailing = true;
                        continue;
                    }
                    match arg.as_str() {
                        "--url" => {
                            let v = iter
                                .next()
                                .ok_or_else(|| "missing value for --url".to_string())?;
                            if v.is_empty() {
                                return Err("--url value is empty".to_string());
                            }
                            a.url = Some(v.clone());
                        }
                        s if s.starts_with("--url=") => {
                            let val = s.trim_start_matches("--url=").to_string();
                            if val.is_empty() {
                                return Err("--url value is empty".to_string());
                            }
                            a.url = Some(val);
                        }
                        "--out" | "-o" => {
                            let v = iter
                                .next()
                                .ok_or_else(|| "missing value for --out".to_string())?;
                            if v.is_empty() {
                                return Err("--out value is empty".to_string());
                            }
                            a.out = v.clone();
                        }
                        s if s.starts_with("--out=") => {
                            let val = s.trim_start_matches("--out=").to_string();
                            if val.is_empty() {
                                return Err("--out value is empty".to_string());
                            }
                            a.out = val;
                        }
                        "--transport" => {
                            let v = iter
                                .next()
                                .ok_or_else(|| "missing value for --transport".to_string())?;
                            if !["auto", "stdio", "http"].contains(&v.as_str()) {
                                return Err(format!(
                                    "invalid --transport '{v}': expected auto, stdio, http"
                                ));
                            }
                            a.transport = v.clone();
                        }
                        s if s.starts_with("--transport=") => {
                            let val = s.trim_start_matches("--transport=").to_string();
                            if !["auto", "stdio", "http"].contains(&val.as_str()) {
                                return Err(format!(
                                    "invalid --transport '{val}': expected auto, stdio, http"
                                ));
                            }
                            a.transport = val;
                        }
                        "--env" => {
                            let v = iter
                                .next()
                                .ok_or_else(|| "missing value for --env".to_string())?;
                            a.env = Some(v.clone());
                        }
                        s if s.starts_with("--env=") => {
                            a.env = Some(s.trim_start_matches("--env=").to_string());
                        }
                        "--header-env" => {
                            let v = iter
                                .next()
                                .ok_or_else(|| "missing value for --header-env".to_string())?;
                            validate_header_env_mapping(v)?;
                            a.header_env.push(v.clone());
                        }
                        s if s.starts_with("--header-env=") => {
                            let val = s.trim_start_matches("--header-env=").to_string();
                            validate_header_env_mapping(&val)?;
                            a.header_env.push(val);
                        }
                        "--yes" => a.yes = true,
                        "--timeout" => {
                            let v = iter
                                .next()
                                .ok_or_else(|| "missing value for --timeout".to_string())?;
                            a.timeout_secs = parse_timeout(v)?;
                        }
                        s if s.starts_with("--timeout=") => {
                            let val = s.trim_start_matches("--timeout=");
                            a.timeout_secs = parse_timeout(val)?;
                        }
                        "--max-bytes" => {
                            let v = iter
                                .next()
                                .ok_or_else(|| "missing value for --max-bytes".to_string())?;
                            a.max_bytes = parse_max_bytes(v)?;
                        }
                        s if s.starts_with("--max-bytes=") => {
                            let val = s.trim_start_matches("--max-bytes=");
                            a.max_bytes = parse_max_bytes(val)?;
                        }
                        "--max-pages" => {
                            let v = iter
                                .next()
                                .ok_or_else(|| "missing value for --max-pages".to_string())?;
                            a.max_pages = parse_max_pages(v)?;
                        }
                        s if s.starts_with("--max-pages=") => {
                            let val = s.trim_start_matches("--max-pages=");
                            a.max_pages = parse_max_pages(val)?;
                        }
                        s if s.starts_with('-') => {
                            return Err(format!("unknown flag for snapshot: {s}"));
                        }
                        _ => {
                            if !arg.starts_with('-') && a.command.is_none() {
                                a.command = Some(arg.clone());
                                while let Some(rest) = iter.next() {
                                    a.args.push(rest.clone());
                                }
                                break;
                            }
                        }
                    }
                }
                if in_trailing && !trailing.is_empty() {
                    a.command = Some(trailing[0].clone());
                    a.args = trailing[1..].to_vec();
                }
                // Validate: must have either command or url
                if a.command.is_none() && a.url.is_none() {
                    // Allow missing here; collect will error with proper exit code 2
                }
                if a.out.is_empty() {
                    return Err("--out cannot be empty".to_string());
                }
                if a.out.len() > 4096 {
                    return Err("--out path too long".to_string());
                }
                Commands::Snapshot(a)
            }
            "diff" => {
                let mut a = DiffArgs::default();
                let mut iter = strings.iter().skip(2).peekable();
                while let Some(arg) = iter.next() {
                    match arg.as_str() {
                        "--from" => {
                            let v = iter
                                .next()
                                .ok_or_else(|| "missing value for --from".to_string())?;
                            if v.is_empty() {
                                return Err("--from value is empty".to_string());
                            }
                            a.from = Some(v.clone());
                        }
                        s if s.starts_with("--from=") => {
                            let val = s.trim_start_matches("--from=").to_string();
                            if val.is_empty() {
                                return Err("--from value is empty".to_string());
                            }
                            a.from = Some(val);
                        }
                        "--to" => {
                            let v = iter
                                .next()
                                .ok_or_else(|| "missing value for --to".to_string())?;
                            if v.is_empty() {
                                return Err("--to value is empty".to_string());
                            }
                            a.to = Some(v.clone());
                        }
                        s if s.starts_with("--to=") => {
                            let val = s.trim_start_matches("--to=").to_string();
                            if val.is_empty() {
                                return Err("--to value is empty".to_string());
                            }
                            a.to = Some(val);
                        }
                        "--format" => {
                            let v = iter
                                .next()
                                .ok_or_else(|| "missing value for --format".to_string())?;
                            if !["text", "json"].contains(&v.as_str()) {
                                return Err(format!(
                                    "invalid --format '{v}': expected text or json"
                                ));
                            }
                            a.format = v.clone();
                        }
                        s if s.starts_with("--format=") => {
                            let val = s.trim_start_matches("--format=").to_string();
                            if !["text", "json"].contains(&val.as_str()) {
                                return Err(format!(
                                    "invalid --format '{val}': expected text or json"
                                ));
                            }
                            a.format = val;
                        }
                        s if s.starts_with('-') => {
                            return Err(format!("unknown flag for diff: {s}"));
                        }
                        _ => {}
                    }
                }
                Commands::Diff(a)
            }
            "scan" => {
                let mut a = ScanArgs::default();
                let mut iter = strings.iter().skip(2).peekable();
                while let Some(arg) = iter.next() {
                    match arg.as_str() {
                        "--input" => {
                            let v = iter
                                .next()
                                .ok_or_else(|| "missing value for --input".to_string())?;
                            if v.is_empty() {
                                return Err("--input value is empty".to_string());
                            }
                            a.input = Some(v.clone());
                        }
                        s if s.starts_with("--input=") => {
                            let val = s.trim_start_matches("--input=").to_string();
                            if val.is_empty() {
                                return Err("--input value is empty".to_string());
                            }
                            a.input = Some(val);
                        }
                        "--format" => {
                            let v = iter
                                .next()
                                .ok_or_else(|| "missing value for --format".to_string())?;
                            if !["text", "json"].contains(&v.as_str()) {
                                return Err(format!(
                                    "invalid --format '{v}': expected text or json"
                                ));
                            }
                            a.format = v.clone();
                        }
                        s if s.starts_with("--format=") => {
                            let val = s.trim_start_matches("--format=").to_string();
                            if !["text", "json"].contains(&val.as_str()) {
                                return Err(format!(
                                    "invalid --format '{val}': expected text or json"
                                ));
                            }
                            a.format = val;
                        }
                        "--strict" => a.strict = true,
                        "--no-strict" => a.strict = false,
                        s if s.starts_with('-') => {
                            return Err(format!("unknown flag for scan: {s}"));
                        }
                        _ => {}
                    }
                }
                Commands::Scan(a)
            }
            "lock" => {
                let mut a = LockArgs::default();
                let mut iter = strings.iter().skip(2).peekable();
                while let Some(arg) = iter.next() {
                    match arg.as_str() {
                        "--from" => {
                            let v = iter
                                .next()
                                .ok_or_else(|| "missing value for --from".to_string())?;
                            if v.is_empty() {
                                return Err("--from value is empty".to_string());
                            }
                            a.from = Some(v.clone());
                        }
                        s if s.starts_with("--from=") => {
                            let val = s.trim_start_matches("--from=").to_string();
                            if val.is_empty() {
                                return Err("--from value is empty".to_string());
                            }
                            a.from = Some(val);
                        }
                        "--out" => {
                            let v = iter
                                .next()
                                .ok_or_else(|| "missing value for --out".to_string())?;
                            if v.is_empty() {
                                return Err("--out value is empty".to_string());
                            }
                            a.out = v.clone();
                        }
                        s if s.starts_with("--out=") => {
                            let val = s.trim_start_matches("--out=").to_string();
                            if val.is_empty() {
                                return Err("--out value is empty".to_string());
                            }
                            a.out = val;
                        }
                        "--yes" => a.yes = true,
                        s if s.starts_with('-') => {
                            return Err(format!("unknown flag for lock: {s}"));
                        }
                        _ => {}
                    }
                }
                if a.out.is_empty() {
                    return Err("--out cannot be empty".to_string());
                }
                Commands::Lock(a)
            }
            "verify" => {
                let mut a = VerifyArgs::default();
                let mut iter = strings.iter().skip(2).peekable();
                while let Some(arg) = iter.next() {
                    match arg.as_str() {
                        "--lockfile" => {
                            let v = iter
                                .next()
                                .ok_or_else(|| "missing value for --lockfile".to_string())?;
                            if v.is_empty() {
                                return Err("--lockfile value is empty".to_string());
                            }
                            a.lockfile = v.clone();
                        }
                        s if s.starts_with("--lockfile=") => {
                            let val = s.trim_start_matches("--lockfile=").to_string();
                            if val.is_empty() {
                                return Err("--lockfile value is empty".to_string());
                            }
                            a.lockfile = val;
                        }
                        "--target" => {
                            let v = iter
                                .next()
                                .ok_or_else(|| "missing value for --target".to_string())?;
                            if v.is_empty() {
                                return Err("--target value is empty".to_string());
                            }
                            a.target = Some(v.clone());
                        }
                        s if s.starts_with("--target=") => {
                            let val = s.trim_start_matches("--target=").to_string();
                            if val.is_empty() {
                                return Err("--target value is empty".to_string());
                            }
                            a.target = Some(val);
                        }
                        "--transport" => {
                            let v = iter
                                .next()
                                .ok_or_else(|| "missing value for --transport".to_string())?;
                            if !["auto", "stdio", "http"].contains(&v.as_str()) {
                                return Err(format!(
                                    "invalid --transport '{v}': expected auto, stdio, http"
                                ));
                            }
                            a.transport = v.clone();
                        }
                        s if s.starts_with("--transport=") => {
                            let val = s.trim_start_matches("--transport=").to_string();
                            if !["auto", "stdio", "http"].contains(&val.as_str()) {
                                return Err(format!(
                                    "invalid --transport '{val}': expected auto, stdio, http"
                                ));
                            }
                            a.transport = val;
                        }
                        s if s.starts_with('-') => {
                            return Err(format!("unknown flag for verify: {s}"));
                        }
                        _ => {}
                    }
                }
                if a.lockfile.is_empty() {
                    return Err("--lockfile cannot be empty".to_string());
                }
                Commands::Verify(a)
            }
            "--help" | "-h" | "--version" | "-V" => {
                return Err(clap::default_help());
            }
            other => {
                return Err(format!(
                    "unknown subcommand '{other}': expected snapshot, diff, scan, lock, verify"
                ));
            }
        };

        Ok(Self {
            command,
            verbose,
            quiet,
        })
    }
}

fn validate_header_env_mapping(s: &str) -> Result<(), String> {
    if s.is_empty() {
        return Err("--header-env value is empty".to_string());
    }
    if !s.contains('=') {
        return Err(format!("invalid --header-env '{s}': expected NAME=ENVVAR"));
    }
    let parts: Vec<&str> = s.splitn(2, '=').collect();
    if parts.len() != 2 || parts[0].trim().is_empty() || parts[1].trim().is_empty() {
        return Err(format!("invalid --header-env '{s}': expected NAME=ENVVAR"));
    }
    if parts[0].len() > 256 || parts[1].len() > 256 {
        return Err("--header-env mapping too long".to_string());
    }
    Ok(())
}

fn parse_timeout(s: &str) -> Result<u64, String> {
    let v: u64 = s
        .parse()
        .map_err(|_| format!("invalid --timeout '{s}': expected integer 1-300"))?;
    if v == 0 || v > 300 {
        return Err(format!("--timeout {v} out of range (1-300)"));
    }
    Ok(v)
}

fn parse_max_bytes(s: &str) -> Result<usize, String> {
    let v: usize = s
        .parse()
        .map_err(|_| format!("invalid --max-bytes '{s}': expected integer"))?;
    if v == 0 || v > 50 * 1024 * 1024 {
        return Err(format!(
            "--max-bytes {v} out of range (1-{})",
            50 * 1024 * 1024
        ));
    }
    Ok(v)
}

fn parse_max_pages(s: &str) -> Result<usize, String> {
    let v: usize = s
        .parse()
        .map_err(|_| format!("invalid --max-pages '{s}': expected integer"))?;
    if v == 0 || v > 100 {
        return Err(format!("--max-pages {v} out of range (1-100)"));
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::{CommandFactory, Parser};

    #[test]
    fn help_lists_every_command() {
        let help = Cli::command().render_help().to_string();
        for expected in ["snapshot", "diff", "scan", "lock", "verify"] {
            assert!(
                help.contains(expected),
                "help should contain '{expected}', got:\n{help}"
            );
        }
    }

    #[test]
    fn parse_snapshot_stdio() {
        let cli = Cli::try_parse_from([
            "mcpguard",
            "snapshot",
            "--out",
            "snap.json",
            "--",
            "python3",
            "server.py",
            "--port",
            "8080",
        ])
        .expect("snapshot parsing should succeed");
        if let Commands::Snapshot(a) = cli.command {
            assert_eq!(a.command, Some("python3".to_string()));
            assert_eq!(a.args, vec!["server.py", "--port", "8080"]);
            assert_eq!(a.out, "snap.json");
        } else {
            panic!("wrong command");
        }
    }

    #[test]
    fn parse_snapshot_http() {
        let cli = Cli::try_parse_from([
            "mcpguard",
            "snapshot",
            "--url",
            "http://localhost:8080/mcp",
            "--header-env",
            "Authorization=TOKEN",
            "--out",
            "snap.json",
        ])
        .expect("http snapshot should succeed");
        if let Commands::Snapshot(a) = cli.command {
            assert_eq!(a.url, Some("http://localhost:8080/mcp".to_string()));
            assert_eq!(a.header_env, vec!["Authorization=TOKEN"]);
        } else {
            panic!("wrong");
        }
    }

    #[test]
    fn parse_diff_stub() {
        let cli = Cli::try_parse_from(["mcpguard", "diff"]).expect("diff parsing should succeed");
        assert!(matches!(cli.command, Commands::Diff(_)));
    }

    #[test]
    fn parse_scan_stub() {
        let cli = Cli::try_parse_from(["mcpguard", "scan"]).expect("scan parsing should succeed");
        assert!(matches!(cli.command, Commands::Scan(_)));
    }

    #[test]
    fn parse_lock_stub() {
        let cli = Cli::try_parse_from(["mcpguard", "lock"]).expect("lock parsing should succeed");
        assert!(matches!(cli.command, Commands::Lock(_)));
    }

    #[test]
    fn parse_verify_stub() {
        let cli =
            Cli::try_parse_from(["mcpguard", "verify"]).expect("verify parsing should succeed");
        assert!(matches!(cli.command, Commands::Verify(_)));
    }

    #[test]
    fn top_level_help_fails_without_subcommand() {
        let res = Cli::try_parse_from(["mcpguard"]);
        assert!(res.is_err(), "should require subcommand");
    }

    #[test]
    fn invalid_timeout_rejected() {
        let res = Cli::try_parse_from(["mcpguard", "snapshot", "--timeout", "0"]);
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("out of range"));
    }

    #[test]
    fn invalid_transport_rejected() {
        let res = Cli::try_parse_from(["mcpguard", "snapshot", "--transport", "sse"]);
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("invalid --transport"));
    }

    #[test]
    fn invalid_header_env_rejected() {
        let res = Cli::try_parse_from(["mcpguard", "snapshot", "--header-env", "badvalue"]);
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("expected NAME=ENVVAR"));
    }

    #[test]
    fn empty_out_rejected() {
        let res = Cli::try_parse_from(["mcpguard", "snapshot", "--out", ""]);
        assert!(res.is_err());
    }
}
