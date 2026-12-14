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
    /// Stdio command to spawn (after --)
    pub command: Option<String>,
    pub args: Vec<String>,
    /// HTTP URL for Streamable HTTP transport
    pub url: Option<String>,
    /// Header env mapping: NAME=ENVVAR (value from env, not logged)
    pub header_env: Vec<String>,
    /// Output file for snapshot
    pub out: String,
    /// Transport: auto, stdio, http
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
            max_bytes: 1024 * 1024, // 1 MB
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
                            if let Some(v) = iter.next() {
                                a.url = Some(v.clone());
                            }
                        }
                        s if s.starts_with("--url=") => {
                            a.url = Some(s.trim_start_matches("--url=").to_string());
                        }
                        "--out" | "-o" => {
                            if let Some(v) = iter.next() {
                                a.out = v.clone();
                            }
                        }
                        s if s.starts_with("--out=") => {
                            a.out = s.trim_start_matches("--out=").to_string();
                        }
                        "--transport" => {
                            if let Some(v) = iter.next() {
                                a.transport = v.clone();
                            }
                        }
                        s if s.starts_with("--transport=") => {
                            a.transport = s.trim_start_matches("--transport=").to_string();
                        }
                        "--env" => {
                            if let Some(v) = iter.next() {
                                a.env = Some(v.clone());
                            }
                        }
                        s if s.starts_with("--env=") => {
                            a.env = Some(s.trim_start_matches("--env=").to_string());
                        }
                        "--header-env" => {
                            if let Some(v) = iter.next() {
                                a.header_env.push(v.clone());
                            }
                        }
                        s if s.starts_with("--header-env=") => {
                            a.header_env
                                .push(s.trim_start_matches("--header-env=").to_string());
                        }
                        "--yes" => a.yes = true,
                        "--timeout" => {
                            if let Some(v) = iter.next() {
                                a.timeout_secs = v.parse().unwrap_or(30);
                            }
                        }
                        s if s.starts_with("--timeout=") => {
                            a.timeout_secs =
                                s.trim_start_matches("--timeout=").parse().unwrap_or(30);
                        }
                        "--max-bytes" => {
                            if let Some(v) = iter.next() {
                                a.max_bytes = v.parse().unwrap_or(1024 * 1024);
                            }
                        }
                        "--max-pages" => {
                            if let Some(v) = iter.next() {
                                a.max_pages = v.parse().unwrap_or(10);
                            }
                        }
                        s if s.starts_with("--max-pages=") => {
                            a.max_pages =
                                s.trim_start_matches("--max-pages=").parse().unwrap_or(10);
                        }
                        _ => {
                            // If not recognized and not starting with -, treat as command start without --
                            // For backward compat, allow `snapshot <cmd> <args>` without --
                            if !arg.starts_with('-') && a.command.is_none() {
                                a.command = Some(arg.clone());
                                // Collect rest as args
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
                Commands::Snapshot(a)
            }
            "diff" => {
                let mut a = DiffArgs::default();
                let mut iter = strings.iter().skip(2).peekable();
                while let Some(arg) = iter.next() {
                    match arg.as_str() {
                        "--from" => {
                            if let Some(v) = iter.next() {
                                a.from = Some(v.clone());
                            }
                        }
                        s if s.starts_with("--from=") => {
                            a.from = Some(s.trim_start_matches("--from=").to_string());
                        }
                        "--to" => {
                            if let Some(v) = iter.next() {
                                a.to = Some(v.clone());
                            }
                        }
                        s if s.starts_with("--to=") => {
                            a.to = Some(s.trim_start_matches("--to=").to_string());
                        }
                        "--format" => {
                            if let Some(v) = iter.next() {
                                a.format = v.clone();
                            }
                        }
                        s if s.starts_with("--format=") => {
                            a.format = s.trim_start_matches("--format=").to_string();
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
                            if let Some(v) = iter.next() {
                                a.input = Some(v.clone());
                            }
                        }
                        s if s.starts_with("--input=") => {
                            a.input = Some(s.trim_start_matches("--input=").to_string());
                        }
                        "--format" => {
                            if let Some(v) = iter.next() {
                                a.format = v.clone();
                            }
                        }
                        s if s.starts_with("--format=") => {
                            a.format = s.trim_start_matches("--format=").to_string();
                        }
                        "--strict" => a.strict = true,
                        "--no-strict" => a.strict = false,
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
                            if let Some(v) = iter.next() {
                                a.from = Some(v.clone());
                            }
                        }
                        s if s.starts_with("--from=") => {
                            a.from = Some(s.trim_start_matches("--from=").to_string());
                        }
                        "--out" => {
                            if let Some(v) = iter.next() {
                                a.out = v.clone();
                            }
                        }
                        s if s.starts_with("--out=") => {
                            a.out = s.trim_start_matches("--out=").to_string();
                        }
                        "--yes" => a.yes = true,
                        _ => {}
                    }
                }
                Commands::Lock(a)
            }
            "verify" => {
                let mut a = VerifyArgs::default();
                let mut iter = strings.iter().skip(2).peekable();
                while let Some(arg) = iter.next() {
                    match arg.as_str() {
                        "--lockfile" => {
                            if let Some(v) = iter.next() {
                                a.lockfile = v.clone();
                            }
                        }
                        s if s.starts_with("--lockfile=") => {
                            a.lockfile = s.trim_start_matches("--lockfile=").to_string();
                        }
                        "--target" => {
                            if let Some(v) = iter.next() {
                                a.target = Some(v.clone());
                            }
                        }
                        s if s.starts_with("--target=") => {
                            a.target = Some(s.trim_start_matches("--target=").to_string());
                        }
                        "--transport" => {
                            if let Some(v) = iter.next() {
                                a.transport = v.clone();
                            }
                        }
                        s if s.starts_with("--transport=") => {
                            a.transport = s.trim_start_matches("--transport=").to_string();
                        }
                        _ => {}
                    }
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
}
