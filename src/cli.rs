use clap::{Arg, ArgAction, Command, CommandFactory, Parser, error::ErrorKind, FromArgMatches};

// Re-export for tests that use `use clap::{CommandFactory, Parser}`

/// mcpguard: snapshot MCP server definitions, detect drift, and block unapproved changes in CI
#[derive(Debug)]
pub struct Cli {
    pub command: Commands,
    pub verbose: u8,
    pub quiet: bool,
    pub policy_path: Option<String>,
    pub format: String,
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
    /// Score risk from capabilities
    Risk(RiskArgs),
}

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
    pub format: String,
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
    pub format: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyArgs {
    pub lockfile: String,
    pub target: Option<String>,
    pub transport: String,
    pub format: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RiskArgs {
    pub input: Option<String>,
    pub format: String,
    pub command: Option<String>,
    pub env_vars: Vec<String>,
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
            format: "human".to_string(),
        }
    }
}

impl Default for DiffArgs {
    fn default() -> Self {
        Self {
            from: None,
            to: None,
            format: "human".to_string(),
        }
    }
}

impl Default for ScanArgs {
    fn default() -> Self {
        Self {
            input: None,
            format: "human".to_string(),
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
            format: "human".to_string(),
        }
    }
}

impl Default for VerifyArgs {
    fn default() -> Self {
        Self {
            lockfile: "mcp.lock".to_string(),
            target: None,
            transport: "stdio".to_string(),
            format: "human".to_string(),
        }
    }
}

impl Default for RiskArgs {
    fn default() -> Self {
        Self {
            input: None,
            format: "human".to_string(),
            command: None,
            env_vars: Vec::new(),
        }
    }
}

fn build_command() -> Command {
    Command::new("mcpguard")
        .version("0.2.0")
        .about("Snapshot MCP server definitions, detect drift, and block unapproved changes in CI")
        .long_about(
            "mcpguard 0.2.0\nSnapshot MCP definitions, detect drift, block unapproved changes\n\n\
Usage: mcpguard <command> [options]\n\n\
Commands:\n  snapshot     Save current definitions to a file (--url or -- <cmd>, --transport auto|stdio|http|sse|websocket|grpc|cloud|bedrock|vertex|openai|anthropic)\n  diff         Compare two snapshots (--from --to)\n  scan         Run poisoning heuristics (--input, SCAN001-014, --strict)\n  lock         Approve definitions and write mcp.lock (--from --out --yes)\n  verify       Fail if server differs from mcp.lock (--lockfile --target)\n  risk         Score risk (--input, filesystem/network/shell/secrets, ATT&CK)\n\nGlobal: --policy <path>, --format human|json|sarif, -v/--verbose, -q/--quiet, --help, --version"
        )
        .arg_required_else_help(true)
        .subcommand_required(true)
        .arg(
            Arg::new("verbose")
                .short('v')
                .long("verbose")
                .action(ArgAction::Count)
                .global(true)
                .help("Increase verbosity"),
        )
        .arg(
            Arg::new("quiet")
                .short('q')
                .long("quiet")
                .action(ArgAction::SetTrue)
                .global(true)
                .help("Suppress non-error output"),
        )
        .arg(
            Arg::new("policy")
                .long("policy")
                .value_name("PATH")
                .global(true)
                .help("Policy file path"),
        )
        .arg(
            Arg::new("format")
                .long("format")
                .value_name("FORMAT")
                .value_parser(["human", "json", "sarif", "text"])
                .global(true)
                .help("Output format"),
        )
        .subcommand(
            Command::new("snapshot")
                .about("Save current definitions to a file")
                .arg(Arg::new("url").long("url").value_name("URL"))
                .arg(Arg::new("out").long("out").short('o').value_name("PATH"))
                .arg(Arg::new("transport").long("transport").value_name("TRANSPORT"))
                .arg(Arg::new("header-env").long("header-env").value_name("NAME=ENVVAR").action(ArgAction::Append))
                .arg(Arg::new("yes").long("yes").action(ArgAction::SetTrue))
                .arg(Arg::new("timeout").long("timeout").value_name("SECS"))
                .arg(Arg::new("max-bytes").long("max-bytes").value_name("BYTES"))
                .arg(Arg::new("max-pages").long("max-pages").value_name("N")),
        )
        .subcommand(
            Command::new("diff")
                .about("Compare two snapshots, or a server against the lockfile")
                .arg(Arg::new("from").long("from").value_name("PATH"))
                .arg(Arg::new("to").long("to").value_name("PATH")),
        )
        .subcommand(
            Command::new("scan")
                .about("Run poisoning and risk checks")
                .arg(Arg::new("input").long("input").value_name("PATH"))
                .arg(Arg::new("strict").long("strict").action(ArgAction::SetTrue))
                .arg(Arg::new("no-strict").long("no-strict").action(ArgAction::SetTrue)),
        )
        .subcommand(
            Command::new("lock")
                .about("Approve definitions and write mcp.lock")
                .arg(Arg::new("from").long("from").value_name("PATH"))
                .arg(Arg::new("out").long("out").value_name("PATH"))
                .arg(Arg::new("yes").long("yes").action(ArgAction::SetTrue)),
        )
        .subcommand(
            Command::new("verify")
                .about("Fail if the server differs from mcp.lock")
                .arg(Arg::new("lockfile").long("lockfile").value_name("PATH"))
                .arg(Arg::new("target").long("target").value_name("PATH"))
                .arg(Arg::new("transport").long("transport").value_name("TRANSPORT")),
        )
        .subcommand(
            Command::new("risk")
                .about("Score risk from capabilities")
                .arg(Arg::new("input").long("input").value_name("PATH"))
                .arg(Arg::new("command").long("command").value_name("CMD"))
                .arg(Arg::new("env").long("env").value_name("ENV").action(ArgAction::Append)),
        )
}

impl CommandFactory for Cli {
    fn command() -> Command {
        build_command()
    }
    fn command_for_update() -> Command {
        Self::command()
    }
}

impl FromArgMatches for Cli {
    fn from_arg_matches(_m: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Err(clap::Error::raw(ErrorKind::InvalidValue, "from_arg_matches not implemented, use try_parse_from"))
    }
    fn update_from_arg_matches(&mut self, _m: &clap::ArgMatches) -> Result<(), clap::Error> {
        Ok(())
    }
}

impl Parser for Cli {
    fn parse() -> Self {
        let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
        Self::try_parse_from(args).unwrap_or_else(|e| e.exit())
    }
    fn try_parse_from<I, T>(args: I) -> Result<Self, clap::Error>
    where
        I: IntoIterator<Item = T>,
        T: Into<std::ffi::OsString> + Clone,
    {
        let os_strings: Vec<std::ffi::OsString> = args.into_iter().map(Into::into).collect();
        let strings: Vec<String> = os_strings
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();

        let res = parse_inner(strings);
        match res {
            Ok(v) => Ok(v),
            Err(msg) => Err(clap::Error::raw(ErrorKind::InvalidValue, msg)),
        }
    }
}

// Keep old function name for help generation in tests via default_help()
pub fn default_help() -> String {
    build_command().render_help().to_string()
}

fn parse_inner(strings: Vec<String>) -> Result<Cli, String> {
        if strings.len() < 2 {
            return Err(
                "missing subcommand: expected one of snapshot, diff, scan, lock, verify, risk"
                    .to_string(),
            );
        }

        let mut verbose: u8 = 0;
        let mut quiet = false;
        let mut policy_path: Option<String> = None;
        let mut global_format = "human".to_string();

        // First pass: collect global flags that appear before subcommand
        let mut sub_idx = 1;
        for (idx, a) in strings.iter().enumerate().skip(1) {
            if a == "--policy" {
                if let Some(v) = strings.get(idx + 1) {
                    policy_path = Some(v.clone());
                } else {
                    return Err("missing value for --policy".to_string());
                }
            } else if a.starts_with("--policy=") {
                policy_path = Some(a.trim_start_matches("--policy=").to_string());
            } else if a == "--format" {
                if let Some(v) = strings.get(idx + 1) {
                    validate_format(v)?;
                    global_format = v.clone();
                }
            } else if a.starts_with("--format=") {
                let v = a.trim_start_matches("--format=").to_string();
                validate_format(&v)?;
                global_format = v;
            } else if !a.starts_with('-') {
                sub_idx = idx;
                break;
            }
            // verbose/quiet
            if a == "-v" || a == "--verbose" {
                verbose = verbose.saturating_add(1);
            }
            if a == "-q" || a == "--quiet" {
                quiet = true;
            }
        }

        let sub = strings[sub_idx].as_str();
        // Note: global flags inside subcommand args already handled above for
        // --policy/--format; verbose/quiet only counted once (first pass) to avoid
        // double-count

        let command = match sub {
            "snapshot" => {
                let mut a = SnapshotArgs {
                    format: global_format.clone(),
                    ..Default::default()
                };
                let mut iter = strings.iter().skip(sub_idx + 1).peekable();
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
                            if ![
                                "auto", "stdio", "http", "sse", "websocket", "ws", "wss", "grpc",
                                "cloud", "aws", "bedrock", "aws-bedrock", "gcp", "vertex",
                                "gcp-vertex", "openai", "openai-mcp", "anthropic", "claude",
                            ]
                            .contains(&v.as_str())
                            {
                                return Err(format!(
                                    "invalid --transport '{v}': expected auto, stdio, http, sse, websocket, grpc, cloud, bedrock, vertex, openai, anthropic"
                                ));
                            }
                            a.transport = v.clone();
                        }
                        s if s.starts_with("--transport=") => {
                            let val = s.trim_start_matches("--transport=").to_string();
                            if ![
                                "auto", "stdio", "http", "sse", "websocket", "ws", "wss", "grpc",
                                "cloud", "aws", "bedrock", "aws-bedrock", "gcp", "vertex",
                                "gcp-vertex", "openai", "openai-mcp", "anthropic", "claude",
                            ]
                            .contains(&val.as_str())
                            {
                                return Err(format!(
                                    "invalid --transport '{val}': expected auto, stdio, http, sse, websocket, grpc, cloud, bedrock, vertex, openai, anthropic"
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
                        "--format" => {
                            let v = iter
                                .next()
                                .ok_or_else(|| "missing value for --format".to_string())?;
                            validate_format(v)?;
                            a.format = v.clone();
                        }
                        s if s.starts_with("--format=") => {
                            let val = s.trim_start_matches("--format=").to_string();
                            validate_format(&val)?;
                            a.format = val;
                        }
                        "--policy" => {
                            let v = iter
                                .next()
                                .ok_or_else(|| "missing value for --policy".to_string())?;
                            policy_path = Some(v.clone());
                        }
                        s if s.starts_with("--policy=") => {
                            policy_path = Some(s.trim_start_matches("--policy=").to_string());
                        }
                        s if s.starts_with('-') => {
                            return Err(format!("unknown flag for snapshot: {s}"))
                        }
                        _ => {
                            if !arg.starts_with('-') && a.command.is_none() {
                                a.command = Some(arg.clone());
                                a.args.extend(iter.cloned());
                                break;
                            }
                        }
                    }
                }
                if in_trailing && !trailing.is_empty() {
                    a.command = Some(trailing[0].clone());
                    a.args = trailing[1..].to_vec();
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
                let mut a = DiffArgs {
                    format: global_format.clone(),
                    ..Default::default()
                };
                let mut iter = strings.iter().skip(sub_idx + 1).peekable();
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
                            validate_format(v)?;
                            a.format = v.clone();
                        }
                        s if s.starts_with("--format=") => {
                            let val = s.trim_start_matches("--format=").to_string();
                            validate_format(&val)?;
                            a.format = val;
                        }
                        "--policy" => {
                            let v = iter
                                .next()
                                .ok_or_else(|| "missing value for --policy".to_string())?;
                            policy_path = Some(v.clone());
                        }
                        s if s.starts_with("--policy=") => {
                            policy_path = Some(s.trim_start_matches("--policy=").to_string());
                        }
                        s if s.starts_with('-') => {
                            return Err(format!("unknown flag for diff: {s}"))
                        }
                        _ => {}
                    }
                }
                Commands::Diff(a)
            }
            "scan" => {
                let mut a = ScanArgs {
                    format: global_format.clone(),
                    ..Default::default()
                };
                let mut iter = strings.iter().skip(sub_idx + 1).peekable();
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
                            validate_format(v)?;
                            a.format = v.clone();
                        }
                        s if s.starts_with("--format=") => {
                            let val = s.trim_start_matches("--format=").to_string();
                            validate_format(&val)?;
                            a.format = val;
                        }
                        "--strict" => a.strict = true,
                        "--no-strict" => a.strict = false,
                        "--policy" => {
                            let v = iter
                                .next()
                                .ok_or_else(|| "missing value for --policy".to_string())?;
                            policy_path = Some(v.clone());
                        }
                        s if s.starts_with("--policy=") => {
                            policy_path = Some(s.trim_start_matches("--policy=").to_string());
                        }
                        s if s.starts_with('-') => {
                            return Err(format!("unknown flag for scan: {s}"))
                        }
                        _ => {}
                    }
                }
                Commands::Scan(a)
            }
            "lock" => {
                let mut a = LockArgs {
                    format: global_format.clone(),
                    ..Default::default()
                };
                let mut iter = strings.iter().skip(sub_idx + 1).peekable();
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
                        "--format" => {
                            let v = iter
                                .next()
                                .ok_or_else(|| "missing value for --format".to_string())?;
                            validate_format(v)?;
                            a.format = v.clone();
                        }
                        s if s.starts_with("--format=") => {
                            let val = s.trim_start_matches("--format=").to_string();
                            validate_format(&val)?;
                            a.format = val;
                        }
                        "--policy" => {
                            let v = iter
                                .next()
                                .ok_or_else(|| "missing value for --policy".to_string())?;
                            policy_path = Some(v.clone());
                        }
                        s if s.starts_with("--policy=") => {
                            policy_path = Some(s.trim_start_matches("--policy=").to_string());
                        }
                        s if s.starts_with('-') => {
                            return Err(format!("unknown flag for lock: {s}"))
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
                let mut a = VerifyArgs {
                    format: global_format.clone(),
                    ..Default::default()
                };
                let mut iter = strings.iter().skip(sub_idx + 1).peekable();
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
                            if ![
                                "auto", "stdio", "http", "sse", "websocket", "ws", "wss", "grpc",
                                "cloud", "aws", "bedrock", "aws-bedrock", "gcp", "vertex",
                                "gcp-vertex", "openai", "openai-mcp", "anthropic", "claude",
                            ]
                            .contains(&v.as_str())
                            {
                                return Err(format!(
                                    "invalid --transport '{v}': expected auto, stdio, http, sse, websocket, grpc, cloud, bedrock, vertex, openai, anthropic"
                                ));
                            }
                            a.transport = v.clone();
                        }
                        s if s.starts_with("--transport=") => {
                            let val = s.trim_start_matches("--transport=").to_string();
                            if ![
                                "auto", "stdio", "http", "sse", "websocket", "ws", "wss", "grpc",
                                "cloud", "aws", "bedrock", "aws-bedrock", "gcp", "vertex",
                                "gcp-vertex", "openai", "openai-mcp", "anthropic", "claude",
                            ]
                            .contains(&val.as_str())
                            {
                                return Err(format!(
                                    "invalid --transport '{val}': expected auto, stdio, http, sse, websocket, grpc, cloud, bedrock, vertex, openai, anthropic"
                                ));
                            }
                            a.transport = val;
                        }
                        "--format" => {
                            let v = iter
                                .next()
                                .ok_or_else(|| "missing value for --format".to_string())?;
                            validate_format(v)?;
                            a.format = v.clone();
                        }
                        s if s.starts_with("--format=") => {
                            let val = s.trim_start_matches("--format=").to_string();
                            validate_format(&val)?;
                            a.format = val;
                        }
                        "--policy" => {
                            let v = iter
                                .next()
                                .ok_or_else(|| "missing value for --policy".to_string())?;
                            policy_path = Some(v.clone());
                        }
                        s if s.starts_with("--policy=") => {
                            policy_path = Some(s.trim_start_matches("--policy=").to_string());
                        }
                        s if s.starts_with('-') => {
                            return Err(format!("unknown flag for verify: {s}"))
                        }
                        _ => {}
                    }
                }
                if a.lockfile.is_empty() {
                    return Err("--lockfile cannot be empty".to_string());
                }
                Commands::Verify(a)
            }
            "risk" => {
                let mut a = RiskArgs {
                    format: global_format.clone(),
                    ..Default::default()
                };
                let mut iter = strings.iter().skip(sub_idx + 1).peekable();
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
                            validate_format(v)?;
                            a.format = v.clone();
                        }
                        s if s.starts_with("--format=") => {
                            let val = s.trim_start_matches("--format=").to_string();
                            validate_format(&val)?;
                            a.format = val;
                        }
                        "--command" => {
                            let v = iter
                                .next()
                                .ok_or_else(|| "missing value for --command".to_string())?;
                            a.command = Some(v.clone());
                        }
                        s if s.starts_with("--command=") => {
                            a.command = Some(s.trim_start_matches("--command=").to_string());
                        }
                        "--env" => {
                            let v = iter
                                .next()
                                .ok_or_else(|| "missing value for --env".to_string())?;
                            a.env_vars.push(v.clone());
                        }
                        s if s.starts_with("--env=") => {
                            a.env_vars.push(s.trim_start_matches("--env=").to_string());
                        }
                        "--policy" => {
                            let v = iter
                                .next()
                                .ok_or_else(|| "missing value for --policy".to_string())?;
                            policy_path = Some(v.clone());
                        }
                        s if s.starts_with("--policy=") => {
                            policy_path = Some(s.trim_start_matches("--policy=").to_string());
                        }
                        s if s.starts_with('-') => {
                            return Err(format!("unknown flag for risk: {s}"))
                        }
                        _ => {}
                    }
                }
                Commands::Risk(a)
            }
            "--help" | "-h" | "--version" | "-V" => return Err(default_help()),
            other => {
                return Err(format!(
                "unknown subcommand '{other}': expected snapshot, diff, scan, lock, verify, risk"
            ))
            }
        };

        Ok(Cli {
            command,
            verbose,
            quiet,
            policy_path,
            format: global_format,
        })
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

fn validate_format(s: &str) -> Result<(), String> {
    if !["human", "json", "sarif", "text"].contains(&s) {
        return Err(format!("invalid --format '{s}': expected human|json|sarif"));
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
        for expected in ["snapshot", "diff", "scan", "lock", "verify", "risk"] {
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
    fn parse_risk_stub() {
        let cli = Cli::try_parse_from(["mcpguard", "risk", "--input", "snap.json"])
            .expect("risk parsing should succeed");
        assert!(matches!(cli.command, Commands::Risk(_)));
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
        assert!(res.unwrap_err().to_string().contains("out of range"));
    }
    #[test]
    fn invalid_transport_rejected() {
        let res = Cli::try_parse_from(["mcpguard", "snapshot", "--transport", "ftp"]);
        assert!(res.is_err());
        assert!(res.unwrap_err().to_string().contains("invalid --transport"));
    }

    #[test]
    fn new_transport_sse_accepted() {
        let cli =
            Cli::try_parse_from(["mcpguard", "snapshot", "--transport", "sse", "--url", "https://example.com/sse"])
                .expect("sse transport should be accepted");
        if let Commands::Snapshot(a) = cli.command {
            assert_eq!(a.transport, "sse");
        } else {
            panic!("wrong command");
        }
    }

    #[test]
    fn new_transport_cloud_accepted() {
        let cli = Cli::try_parse_from([
            "mcpguard",
            "snapshot",
            "--transport",
            "bedrock",
            "--url",
            "https://bedrock.example.com",
        ])
        .expect("bedrock transport should be accepted");
        if let Commands::Snapshot(a) = cli.command {
            assert_eq!(a.transport, "bedrock");
        } else {
            panic!("wrong command");
        }
    }
    #[test]
    fn invalid_header_env_rejected() {
        let res = Cli::try_parse_from(["mcpguard", "snapshot", "--header-env", "badvalue"]);
        assert!(res.is_err());
        assert!(res.unwrap_err().to_string().contains("expected NAME=ENVVAR"));
    }
    #[test]
    fn empty_out_rejected() {
        let res = Cli::try_parse_from(["mcpguard", "snapshot", "--out", ""]);
        assert!(res.is_err());
    }
    #[test]
    fn format_sarif_accepted() {
        let cli = Cli::try_parse_from([
            "mcpguard",
            "scan",
            "--format",
            "sarif",
            "--input",
            "snap.json",
        ])
        .unwrap();
        if let Commands::Scan(a) = cli.command {
            assert_eq!(a.format, "sarif");
        } else {
            panic!();
        }
    }
    #[test]
    fn format_invalid_rejected() {
        let res = Cli::try_parse_from(["mcpguard", "scan", "--format", "xml"]);
        assert!(res.is_err());
        assert!(res.unwrap_err().to_string().contains("expected human|json|sarif"));
    }
    #[test]
    fn policy_flag_parsed() {
        let cli = Cli::try_parse_from([
            "mcpguard",
            "--policy",
            "custom.toml",
            "scan",
            "--input",
            "snap.json",
        ])
        .unwrap();
        assert_eq!(cli.policy_path, Some("custom.toml".to_string()));
    }
}
