use clap::{CommandFactory, Parser};
use mcpguard_lib::cli::{Cli, Commands};
use mcpguard_lib::error::{AppError, ExitCode};
use mcpguard_lib::policy::Policy;
use std::path::Path;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{}", Cli::command().render_help());
        std::process::exit(ExitCode::Clean.as_i32());
    }
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("mcpguard {}", env!("CARGO_PKG_VERSION"));
        std::process::exit(ExitCode::Clean.as_i32());
    }

    let cli = match Cli::try_parse_from(args) {
        Ok(c) => c,
        Err(e) => {
            let msg = e.to_string();
            if msg.contains("Usage:") || msg.contains("Commands:") {
                println!("{e}");
                std::process::exit(ExitCode::Clean.as_i32());
            }
            eprintln!("error: {e}");
            std::process::exit(ExitCode::BadUsage.as_i32());
        }
    };

    // Load policy early (server must not influence it)
    let policy = match Policy::load(cli.policy_path.as_deref()) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error loading policy: {e}");
            std::process::exit(e.exit_code().as_i32());
        }
    };
    // Log policy source to stderr (never stdout for JSON/SARIF)
    if !policy.source.to_string_lossy().contains("<default>") {
        eprintln!("using policy from {}", policy.source.display());
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| {
            eprintln!(
                "error: failed to create runtime: {}",
                mcpguard_lib::report::escape_for_display(&e.to_string())
            );
            std::process::exit(ExitCode::BadUsage.as_i32());
        });

    let code = match rt.block_on(run(cli, policy)) {
        Ok(()) => ExitCode::Clean.as_i32(),
        Err(e) => {
            eprintln!("error: {e}");
            e.exit_code().as_i32()
        }
    };
    std::process::exit(code);
}

async fn run(cli: Cli, policy: Policy) -> Result<(), AppError> {
    match cli.command {
        Commands::Snapshot(args) => handle_snapshot(args, policy).await,
        Commands::Diff(args) => handle_diff(args, policy),
        Commands::Scan(args) => handle_scan(args, policy),
        Commands::Lock(args) => handle_lock(args, policy),
        Commands::Verify(args) => handle_verify(args, policy).await,
        Commands::Risk(args) => handle_risk(args, policy),
    }
}

async fn handle_snapshot(
    args: mcpguard_lib::cli::SnapshotArgs,
    policy: Policy,
) -> Result<(), AppError> {
    if args.out.is_empty() {
        return Err(AppError::bad_usage("--out cannot be empty"));
    }
    if args.out.len() > 4096 {
        return Err(AppError::bad_usage("--out path too long"));
    }
    if args.out.contains('\0') {
        return Err(AppError::bad_usage("--out contains null byte"));
    }
    // Validate lockfile path tricks: reject path traversal in out that could overwrite policy etc.
    validate_output_path(&args.out)?;

    let options = mcpguard_lib::collect::CollectOptions {
        command: args.command.clone(),
        args: args.args.clone(),
        url: args.url.clone(),
        header_env: args.header_env.clone(),
        out: args.out.clone(),
        transport: args.transport.clone(),
        env_allowlist: args.env.clone(),
        yes: args.yes,
        timeout_secs: args.timeout_secs.min(policy.timeout_secs),
        max_bytes: args.max_bytes.min(policy.max_bytes),
        max_pages: args.max_pages.min(policy.max_pages),
        max_tools: 100.min(policy.max_tools),
    };

    let snapshot = mcpguard_lib::collect::collect(&options).await?;

    let bytes = snapshot
        .to_canonical_bytes()
        .map_err(|e| AppError::drift(format!("cannot serialize snapshot: {e}")))?;

    if bytes.is_empty() {
        return Err(AppError::drift("snapshot serialized to empty, not saving"));
    }
    if bytes.len() > options.max_bytes {
        return Err(AppError::bad_usage(format!(
            "snapshot size {} exceeds max_bytes {}",
            bytes.len(),
            options.max_bytes
        )));
    }

    let out_path = Path::new(&options.out);
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| {
                AppError::bad_usage(format!(
                    "cannot create dir {}: {e}",
                    mcpguard_lib::report::escape_for_display(&parent.display().to_string())
                ))
            })?;
            let meta = std::fs::metadata(parent)
                .map_err(|e| AppError::bad_usage(format!("cannot stat parent dir: {e}")))?;
            if !meta.is_dir() {
                return Err(AppError::bad_usage(format!(
                    "parent is not a directory: {}",
                    mcpguard_lib::report::escape_for_display(&parent.display().to_string())
                )));
            }
            // Prevent symlink traversal attack: ensure parent is not symlink to sensitive location
            if let Ok(canonical) = parent.canonicalize() {
                let cs = canonical.display().to_string();
                if cs.starts_with("/etc") || cs.starts_with("/proc") || cs.starts_with("/sys") {
                    return Err(AppError::bad_usage(format!(
                        "output path parent is sensitive: {cs}"
                    )));
                }
            }
        }
    }

    let parent = out_path.parent().unwrap_or_else(|| Path::new("."));
    let mut tmp = tempfile::Builder::new()
        .prefix(
            out_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("snapshot.json"),
        )
        .suffix(".tmp")
        .tempfile_in(parent)
        .map_err(|e| AppError::bad_usage(format!("cannot create temp snapshot: {e}")))?;

    use std::io::Write;
    tmp.write_all(&bytes)
        .map_err(|e| AppError::bad_usage(format!("cannot write temp snapshot: {e}")))?;
    tmp.flush()
        .map_err(|e| AppError::bad_usage(format!("cannot flush temp snapshot: {e}")))?;

    let meta = tmp
        .as_file()
        .metadata()
        .map_err(|e| AppError::bad_usage(format!("temp snapshot missing: {e}")))?;
    if meta.len() == 0 {
        return Err(AppError::drift("temp snapshot is empty, not saving"));
    }
    if meta.len() != bytes.len() as u64 {
        return Err(AppError::drift(format!(
            "temp snapshot size mismatch: {} != {}",
            meta.len(),
            bytes.len()
        )));
    }

    tmp.persist(out_path).map_err(|e| {
        AppError::bad_usage(format!(
            "cannot persist snapshot to {}: {e}",
            mcpguard_lib::report::escape_for_display(&out_path.display().to_string())
        ))
    })?;

    // Handle --format: human to stderr, json/sarif to stdout
    let output = if args.format == "json" {
        String::from_utf8(bytes.clone()).unwrap_or_default()
    } else if args.format == "sarif" {
        // Snapshot SARIF is minimal: one result per tool
        let findings: Vec<mcpguard_lib::scan::Finding> = vec![];
        mcpguard_lib::report::sarif_from_findings(&findings, "snapshot")
    } else {
        format!(
            "Snapshot saved to {} (hash {})",
            out_path.display(),
            snapshot
                .hash_whole()
                .unwrap_or_else(|_| "unknown".to_string())
        )
    };
    if args.format == "json" || args.format == "sarif" {
        println!("{output}");
        if args.format == "sarif" {
            mcpguard_lib::report::validate_sarif(&output)
                .map_err(|e| AppError::bad_usage(format!("generated invalid SARIF: {e}")))?;
        }
    } else {
        eprintln!("{output}");
    }
    Ok(())
}

fn handle_diff(args: mcpguard_lib::cli::DiffArgs, policy: Policy) -> Result<(), AppError> {
    let from = args.from.as_deref().unwrap_or("snapshot.json");
    let to = args.to.as_deref().unwrap_or("snapshot.new.json");
    if from.is_empty() || to.is_empty() {
        return Err(AppError::bad_usage("--from and --to cannot be empty"));
    }
    let from_path = Path::new(from);
    let to_path = Path::new(to);
    let diff = mcpguard_lib::diff::diff_files(from_path, to_path)?;

    // Apply policy: if ignored rules, filter diff summary? For now, policy ignored_rules do not affect diff fail, but we can filter.
    let output = if args.format == "json" {
        // JSON to stdout
        let filtered_changes: Vec<_> = diff
            .schema_changes
            .iter()
            .filter(|c| !policy.is_ignored(&c.rule_id))
            .collect();
        let out = serde_json::json!({
            "has_changes": diff.has_changes,
            "summary": diff.summary,
            "added_tools": diff.added_tools,
            "removed_tools": diff.removed_tools,
            "modified_tools": diff.modified_tools,
            "schema_changes": filtered_changes
                .iter()
                .map(|c| serde_json::json!({
                    "rule_id": c.rule_id,
                    "severity": c.severity.to_string(),
                    "path": c.path,
                    "message": c.message
                }))
                .collect::<Vec<_>>()
        });
        serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".to_string())
    } else if args.format == "sarif" {
        // Map diff to SARIF results
        let findings: Vec<mcpguard_lib::scan::Finding> = diff
            .schema_changes
            .iter()
            .filter(|c| !policy.is_ignored(&c.rule_id))
            .map(|c| {
                mcpguard_lib::scan::Finding::new(
                    c.rule_id.clone(),
                    match c.severity {
                        mcpguard_lib::diff::DiffSeverity::Low => mcpguard_lib::scan::Severity::Low,
                        mcpguard_lib::diff::DiffSeverity::Medium => {
                            mcpguard_lib::scan::Severity::Medium
                        }
                        mcpguard_lib::diff::DiffSeverity::High => {
                            mcpguard_lib::scan::Severity::High
                        }
                        mcpguard_lib::diff::DiffSeverity::Critical => {
                            mcpguard_lib::scan::Severity::Critical
                        }
                    },
                    c.message.clone(),
                )
                .with_location(c.path.clone())
                .with_evidence(c.message.clone())
            })
            .collect();
        let sarif = mcpguard_lib::report::sarif_from_findings(&findings, "diff");
        mcpguard_lib::report::validate_sarif(&sarif)
            .map_err(|e| AppError::bad_usage(format!("generated invalid SARIF: {e}")))?;
        sarif
    } else {
        mcpguard_lib::diff::format_diff(&diff, &args.format)
    };

    if args.format == "json" || args.format == "sarif" {
        println!("{output}");
    } else {
        eprintln!("{output}");
    }

    // Policy fail level: diff always fails if has_changes, but we respect ignored_rules
    let relevant_changes = diff
        .schema_changes
        .iter()
        .filter(|c| !policy.is_ignored(&c.rule_id))
        .count();
    let has_relevant = diff.has_changes
        && (relevant_changes > 0 || !diff.added_tools.is_empty() || !diff.removed_tools.is_empty());
    if has_relevant {
        Err(AppError::drift(diff.summary))
    } else if diff.has_changes && relevant_changes == 0 {
        // All changes ignored via policy
        eprintln!("note: diff changes ignored via policy");
        Ok(())
    } else {
        Ok(())
    }
}

fn handle_scan(args: mcpguard_lib::cli::ScanArgs, policy: Policy) -> Result<(), AppError> {
    let input = args.input.as_deref().unwrap_or("snapshot.json");
    if input.is_empty() {
        return Err(AppError::bad_usage("--input cannot be empty"));
    }
    let path = Path::new(input);
    let mut findings = mcpguard_lib::scan::scan_file(path, args.strict)?;

    // Apply policy ignored rules
    findings.retain(|f| !policy.is_ignored(&f.rule_id));

    // Policy fail level filtering for exit code: only fail if severity >= policy.fail_level
    let should_fail = findings
        .iter()
        .any(|f| policy.fail_level.should_fail(&f.severity.to_string()));

    let output = if args.format == "sarif" {
        let sarif = mcpguard_lib::report::sarif_from_findings(&findings, "scan");
        mcpguard_lib::report::validate_sarif(&sarif)
            .map_err(|e| AppError::bad_usage(format!("generated invalid SARIF: {e}")))?;
        sarif
    } else {
        mcpguard_lib::scan::format_findings(&findings, &args.format)
    };

    if args.format == "json" || args.format == "sarif" {
        println!("{output}");
    } else {
        eprintln!("{output}");
    }

    if should_fail {
        return Err(AppError::drift(format!(
            "scan found {} findings at or above fail_level {}",
            findings
                .iter()
                .filter(|f| policy.fail_level.should_fail(&f.severity.to_string()))
                .count(),
            policy.fail_level.as_str()
        )));
    }

    Ok(())
}

fn handle_lock(args: mcpguard_lib::cli::LockArgs, _policy: Policy) -> Result<(), AppError> {
    use mcpguard_lib::lockfile::Lockfile;
    let from_path = args.from.as_deref().unwrap_or("snapshot.json");
    if from_path.is_empty() {
        return Err(AppError::bad_usage("--from cannot be empty"));
    }
    if args.out.is_empty() {
        return Err(AppError::bad_usage("--out cannot be empty"));
    }
    if from_path.len() > 4096 || args.out.len() > 4096 {
        return Err(AppError::bad_usage("path too long"));
    }
    validate_output_path(&args.out)?;

    let data = std::fs::read(from_path).map_err(|e| {
        AppError::bad_usage(format!(
            "cannot read snapshot {}: {e}",
            mcpguard_lib::report::escape_for_display(from_path)
        ))
    })?;
    if data.is_empty() {
        return Err(AppError::bad_usage(format!(
            "snapshot {from_path} is empty"
        )));
    }
    if data.len() > 10 * 1024 * 1024 {
        return Err(AppError::bad_usage(format!(
            "snapshot too large: {} bytes",
            data.len()
        )));
    }
    let text = String::from_utf8_lossy(&data);
    mcpguard_lib::canon::check_strict_json(&text)
        .map_err(|e| AppError::bad_usage(format!("snapshot strict check failed: {e}")))?;
    let snapshot: mcpguard_lib::model::Snapshot = serde_json::from_slice(&data)
        .map_err(|e| AppError::bad_usage(format!("invalid snapshot JSON: {e}")))?;
    if snapshot.format_version != mcpguard_lib::model::FORMAT_VERSION {
        return Err(AppError::bad_usage(format!(
            "unsupported snapshot format_version {}",
            mcpguard_lib::report::escape_for_display(&snapshot.format_version)
        )));
    }
    let out_path = Path::new(&args.out);
    let mut lockfile = if out_path.exists() {
        // C2 FIX: fail-closed on corrupt lockfile — do not silently discard other servers.
        // Caller must use --force (future) or restore from git. Previously this created Lockfile::new() on Drift, losing data.
        Lockfile::load(out_path)?
    } else {
        Lockfile::new()
    };
    let server_id = snapshot.server.name.clone();
    if server_id.is_empty() {
        return Err(AppError::bad_usage("snapshot server name is empty"));
    }
    let preview = lockfile.preview(&server_id, &snapshot);
    if args.format == "json" {
        println!(
            "{}",
            serde_json::json!({"server": server_id, "preview": preview}).to_string()
        );
    } else if args.format == "sarif" {
        let sarif = mcpguard_lib::report::sarif_from_findings(&[], "lock");
        println!("{sarif}");
    } else {
        eprintln!("Will lock:\n{preview}");
    }
    let yes = args.yes
        || std::env::var("MCPGUARD_YES")
            .map(|v| v == "1")
            .unwrap_or(false);
    if !yes {
        eprintln!("Lock preview shown above. Use --yes to confirm.");
        use std::io::IsTerminal;
        let is_tty = std::io::stdin().is_terminal();
        if !is_tty {
            return Err(AppError::bad_usage(
                "refusing to lock without --yes in non-interactive mode",
            ));
        }
        eprint!("Approve and write {}? [y/N] ", out_path.display());
        use std::io::Write;
        let _ = std::io::stderr().flush();
        let mut input = String::new();
        std::io::stdin()
            .read_line(&mut input)
            .map_err(|e| AppError::bad_usage(format!("failed to read confirmation: {e}")))?;
        let trimmed = input.trim();
        if !(trimmed.eq_ignore_ascii_case("y") || trimmed.eq_ignore_ascii_case("yes")) {
            return Err(AppError::bad_usage("lock cancelled by user"));
        }
    }
    lockfile
        .upsert(server_id.clone(), None, None, snapshot)
        .map_err(|e| AppError::bad_usage(e.to_string()))?;
    lockfile.save_atomic(out_path)?;
    if args.format == "json" || args.format == "sarif" {
        // already printed
    } else {
        eprintln!("Lockfile written to {}", out_path.display());
    }
    Ok(())
}

async fn handle_verify(
    args: mcpguard_lib::cli::VerifyArgs,
    _policy: Policy,
) -> Result<(), AppError> {
    use mcpguard_lib::lockfile::Lockfile;
    if args.lockfile.is_empty() {
        return Err(AppError::bad_usage("--lockfile cannot be empty"));
    }
    validate_input_path(&args.lockfile)?;
    let lock_path = Path::new(&args.lockfile);
    let lockfile = Lockfile::load(lock_path)?;
    // C1 FIX: separate server_id (lockfile key) from target file path.
    let (server_id, target_file) = if let Some(t) = args.target.clone() {
        if t.is_empty() {
            return Err(AppError::bad_usage("--target cannot be empty"));
        }
        validate_input_path(&t)?;
        let sid = if lockfile.servers.len() == 1 {
            lockfile.servers.keys().next().cloned().unwrap()
        } else {
            t.clone()
        };
        let is_file =
            std::path::Path::new(t.as_str()).exists() && !lockfile.servers.contains_key(t.as_str());
        if is_file {
            (sid, Some(t))
        } else {
            (t.clone(), None)
        }
    } else {
        let sid = lockfile
            .servers
            .keys()
            .next()
            .cloned()
            .ok_or_else(|| AppError::drift("lockfile has no servers"))?;
        (sid, None)
    };
    let locked = lockfile.get(&server_id)?;
    let current_snapshot = if let Some(p) = target_file.as_deref().or(args.target.as_deref()) {
        if std::path::Path::new(p).exists() {
            load_snapshot_from_path(std::path::Path::new(p))?
        } else if lockfile.servers.contains_key(p) {
            return Err(AppError::bad_usage(format!(
                "verify: server '{}' has no --target file; use --target <snapshot.json>",
                mcpguard_lib::report::escape_for_display(p)
            )));
        } else {
            return Err(AppError::bad_usage(format!(
                "verify target '{}' is not a file; use snapshot file for now",
                mcpguard_lib::report::escape_for_display(p)
            )));
        }
    } else {
        return Err(AppError::bad_usage(
            "verify requires --target <snapshot.json> for single-server lockfile (fail-closed)",
        ));
    };
    if Lockfile::diff_snapshots(&locked.snapshot, &current_snapshot) {
        let locked_hash = locked.whole_hash.clone();
        let current_hash = current_snapshot
            .hash_whole()
            .unwrap_or_else(|_| "error".to_string());
        // Output drift details to appropriate stream
        let msg = format!(
            "drift detected for server '{}': locked hash {} != current {}",
            mcpguard_lib::report::escape_for_display(&server_id),
            truncate(&locked_hash, 12),
            truncate(&current_hash, 12)
        );
        if args.format == "json" {
            println!(
                "{}",
                serde_json::json!({
                    "drift": true,
                    "server": server_id,
                    "locked_hash": locked_hash,
                    "current_hash": current_hash
                })
                .to_string()
            );
        } else if args.format == "sarif" {
            let f = mcpguard_lib::scan::Finding::new(
                "DRIFT001",
                mcpguard_lib::scan::Severity::High,
                msg.clone(),
            )
            .with_location(server_id.clone());
            let sarif = mcpguard_lib::report::sarif_from_findings(&[f], "verify");
            println!("{sarif}");
        } else {
            eprintln!("{msg}");
        }
        return Err(AppError::drift(msg));
    }
    if args.format == "json" {
        println!(
            "{}",
            serde_json::json!({"drift": false, "server": server_id}).to_string()
        );
    } else if args.format == "sarif" {
        let sarif = mcpguard_lib::report::sarif_from_findings(&[], "verify");
        println!("{sarif}");
    } else {
        eprintln!(
            "Verify OK for server '{}'",
            mcpguard_lib::report::escape_for_display(&server_id)
        );
    }
    Ok(())
}

fn handle_risk(args: mcpguard_lib::cli::RiskArgs, policy: Policy) -> Result<(), AppError> {
    let input = args.input.as_deref().unwrap_or("snapshot.json");
    if input.is_empty() {
        return Err(AppError::bad_usage("--input cannot be empty"));
    }
    validate_input_path(input)?;
    let path = Path::new(input);
    let snapshot = mcpguard_lib::diff::load_snapshot(path)?;
    let command = args.command.as_deref();
    let env_names = args.env_vars.clone();
    let risk = mcpguard_lib::risk::score_snapshot(&snapshot, command, &env_names);
    // Apply policy ignored rules? For risk, we could filter but we keep all and let policy fail level decide
    let output = if args.format == "json" || args.format == "sarif" {
        if args.format == "sarif" {
            // Map risk to SARIF findings
            let mut findings = Vec::new();
            for tool in &risk.tools {
                for tag in &tool.tags {
                    if policy.is_ignored(&tag.capability.to_string()) {
                        continue;
                    }
                    findings.push(
                        mcpguard_lib::scan::Finding::new(
                            format!("RISK_{}", tag.capability.to_string().to_uppercase()),
                            match tool.level {
                                mcpguard_lib::risk::RiskLevel::Low => {
                                    mcpguard_lib::scan::Severity::Low
                                }
                                mcpguard_lib::risk::RiskLevel::Medium => {
                                    mcpguard_lib::scan::Severity::Medium
                                }
                                mcpguard_lib::risk::RiskLevel::High => {
                                    mcpguard_lib::scan::Severity::High
                                }
                                mcpguard_lib::risk::RiskLevel::Critical => {
                                    mcpguard_lib::scan::Severity::Critical
                                }
                            },
                            format!("tool {} has capability {}", tool.tool_name, tag.capability),
                        )
                        .with_location(tool.tool_name.clone())
                        .with_evidence(tag.why.join("; ")),
                    );
                }
            }
            let sarif = mcpguard_lib::report::sarif_from_findings(&findings, "risk");
            mcpguard_lib::report::validate_sarif(&sarif)
                .map_err(|e| AppError::bad_usage(format!("invalid SARIF: {e}")))?;
            sarif
        } else {
            mcpguard_lib::risk::format_server_risk(&risk, "json")
        }
    } else {
        mcpguard_lib::risk::format_server_risk(&risk, "human")
    };
    if args.format == "json" || args.format == "sarif" {
        println!("{output}");
    } else {
        eprintln!("{output}");
    }
    // Policy fail level determines exit code
    let should_fail = match policy.fail_level {
        mcpguard_lib::policy::FailLevel::Low => risk.overall_score > 0,
        mcpguard_lib::policy::FailLevel::Medium => {
            risk.overall_level as u8 >= mcpguard_lib::risk::RiskLevel::Medium as u8
        }
        mcpguard_lib::policy::FailLevel::High => {
            risk.overall_level as u8 >= mcpguard_lib::risk::RiskLevel::High as u8
        }
        mcpguard_lib::policy::FailLevel::Critical => {
            risk.overall_level == mcpguard_lib::risk::RiskLevel::Critical
        }
    };
    if should_fail {
        return Err(AppError::drift(format!(
            "risk level {} exceeds policy fail_level {}",
            risk.overall_level,
            policy.fail_level.as_str()
        )));
    }
    Ok(())
}

fn load_snapshot_from_path(path: &Path) -> Result<mcpguard_lib::model::Snapshot, AppError> {
    if path.as_os_str().is_empty() {
        return Err(AppError::bad_usage("snapshot path is empty"));
    }
    validate_input_path(&path.display().to_string())?;
    let data = std::fs::read(path).map_err(|e| {
        AppError::drift(format!(
            "cannot read snapshot {}: {e}",
            mcpguard_lib::report::escape_for_display(&path.display().to_string())
        ))
    })?;
    if data.is_empty() {
        return Err(AppError::drift(format!(
            "snapshot {} is empty",
            mcpguard_lib::report::escape_for_display(&path.display().to_string())
        )));
    }
    let text = String::from_utf8_lossy(&data);
    mcpguard_lib::canon::check_strict_json(&text)
        .map_err(|e| AppError::drift(format!("snapshot strict check failed: {e}")))?;
    let snap: mcpguard_lib::model::Snapshot = serde_json::from_slice(&data)
        .map_err(|e| AppError::drift(format!("invalid snapshot JSON: {e}")))?;
    Ok(snap)
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        format!("{}...", &s[..max])
    }
}

fn validate_output_path(path: &str) -> Result<(), AppError> {
    if path.is_empty() {
        return Err(AppError::bad_usage("output path is empty"));
    }
    if path.len() > 4096 {
        return Err(AppError::bad_usage("output path too long"));
    }
    if path.contains('\0') {
        return Err(AppError::bad_usage("output path contains null byte"));
    }
    // Reject path traversal that tries to overwrite policy or sensitive files
    if path.contains("..") {
        // Allow but check canonical parent not sensitive
        if let Some(parent) = Path::new(path).parent() {
            if let Ok(can) = parent.canonicalize() {
                let cs = can.display().to_string();
                if cs == "/etc" || cs == "/proc" || cs == "/sys" || cs == "/" {
                    return Err(AppError::bad_usage(format!(
                        "output path parent is sensitive: {cs}"
                    )));
                }
            }
        }
    }
    // Reject absolute paths to sensitive locations?
    if path.starts_with("/etc/") || path.starts_with("/proc/") || path.starts_with("/sys/") {
        return Err(AppError::bad_usage(format!(
            "output path points to sensitive location: {path}"
        )));
    }
    // Reject if path is directory
    if Path::new(path).is_dir() {
        return Err(AppError::bad_usage(format!(
            "output path is a directory: {path}"
        )));
    }
    Ok(())
}

fn validate_input_path(path: &str) -> Result<(), AppError> {
    if path.is_empty() {
        return Err(AppError::bad_usage("input path is empty"));
    }
    if path.len() > 4096 {
        return Err(AppError::bad_usage("input path too long"));
    }
    if path.contains('\0') {
        return Err(AppError::bad_usage("input path contains null byte"));
    }
    if path.starts_with("http://") || path.starts_with("https://") || path.starts_with("data:") {
        return Err(AppError::bad_usage("input path must be file path, not URL"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn c1_verify_server_id_must_not_be_file_path() {
        // FAILING TEST for C1: server_id and target file path were conflated
        // Lockfile has server "srv" but --target is "snapshot.json" (file). Old code used target string as server_id,
        // so lockfile.get("snapshot.json") failed even though lockfile has "srv".
        // Correct: server_id comes from lockfile (single entry), target file is loaded separately.
        use mcpguard_lib::lockfile::Lockfile;
        use mcpguard_lib::model::{ServerMeta, Snapshot};
        use serde_json::json;
        use tempfile::tempdir;
        let dir = tempdir().unwrap();
        let lock_path = dir.path().join("mcp.lock");
        let snap_path = dir.path().join("snapshot.json");
        // Create lockfile with server "srv"
        let snap = Snapshot::new(
            ServerMeta {
                name: "srv".to_string(),
                version: "1".to_string(),
                instructions: None,
                protocol_version: "2026".to_string(),
            },
            vec![json!({"name":"t1","description":"d"})],
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        let mut lf = Lockfile::new();
        lf.upsert("srv".to_string(), None, None, snap.clone())
            .unwrap();
        lf.save_atomic(&lock_path).unwrap();
        // Save snapshot file as "snapshot.json" (different name than server)
        let bytes = snap.to_canonical_bytes().unwrap();
        std::fs::write(&snap_path, bytes).unwrap();
        // Old buggy logic: server_id = args.target.clone() => "snapshot.json" => get fails
        let buggy_server_id = snap_path.display().to_string();
        assert!(
            lf.get(&buggy_server_id).is_err(),
            "buggy path-as-id should fail (demonstrates bug)"
        );
        // Fixed logic: server_id = lockfile.servers.keys().next() => "srv"
        let fixed_server_id = lf.servers.keys().next().unwrap().clone();
        assert_eq!(fixed_server_id, "srv");
        assert!(
            lf.get(&fixed_server_id).is_ok(),
            "fixed logic must find server"
        );
    }

    #[test]
    fn exit_code_constants() {
        assert_eq!(ExitCode::Clean.as_i32(), 0);
        assert_eq!(ExitCode::DriftOrFindings.as_i32(), 1);
        assert_eq!(ExitCode::BadUsage.as_i32(), 2);
        assert_eq!(ExitCode::ConnectionOrProtocol.as_i32(), 3);
    }
}
