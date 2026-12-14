use clap::{CommandFactory, Parser};
use mcpguard_lib::cli::{Cli, Commands};
use mcpguard_lib::error::{AppError, ExitCode};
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
            // Clap help text contains "Usage:" — treat as clean help
            if e.contains("Usage:") || e.contains("Commands:") {
                println!("{e}");
                std::process::exit(ExitCode::Clean.as_i32());
            }
            eprintln!("error: {e}");
            std::process::exit(ExitCode::BadUsage.as_i32());
        }
    };

    // Use current_thread runtime for async snapshot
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

    let code = match rt.block_on(run(cli)) {
        Ok(()) => ExitCode::Clean.as_i32(),
        Err(e) => {
            eprintln!("error: {e}");
            e.exit_code().as_i32()
        }
    };
    std::process::exit(code);
}

async fn run(cli: Cli) -> Result<(), AppError> {
    match cli.command {
        Commands::Snapshot(args) => handle_snapshot(args).await,
        Commands::Diff(args) => handle_diff(args),
        Commands::Scan(args) => handle_scan(args),
        Commands::Lock(args) => handle_lock(args),
        Commands::Verify(args) => handle_verify(args).await,
    }
}

async fn handle_snapshot(args: mcpguard_lib::cli::SnapshotArgs) -> Result<(), AppError> {
    // Validate output path early
    if args.out.is_empty() {
        return Err(AppError::bad_usage("--out cannot be empty"));
    }
    if args.out.len() > 4096 {
        return Err(AppError::bad_usage("--out path too long"));
    }
    if args.out.contains('\0') {
        return Err(AppError::bad_usage("--out contains null byte"));
    }

    let options = mcpguard_lib::collect::CollectOptions {
        command: args.command.clone(),
        args: args.args.clone(),
        url: args.url.clone(),
        header_env: args.header_env.clone(),
        out: args.out.clone(),
        transport: args.transport.clone(),
        env_allowlist: args.env.clone(),
        yes: args.yes,
        timeout_secs: args.timeout_secs,
        max_bytes: args.max_bytes,
        max_pages: args.max_pages,
        max_tools: 100,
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
            // Verify parent is directory
            let meta = std::fs::metadata(parent)
                .map_err(|e| AppError::bad_usage(format!("cannot stat parent dir: {e}")))?;
            if !meta.is_dir() {
                return Err(AppError::bad_usage(format!(
                    "parent is not a directory: {}",
                    mcpguard_lib::report::escape_for_display(&parent.display().to_string())
                )));
            }
        }
    }

    // Atomic write via tempfile in same dir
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

    println!(
        "Snapshot saved to {} (hash {})",
        out_path.display(),
        snapshot
            .hash_whole()
            .unwrap_or_else(|_| "unknown".to_string())
    );
    Ok(())
}

fn handle_diff(args: mcpguard_lib::cli::DiffArgs) -> Result<(), AppError> {
    let from = args.from.as_deref().unwrap_or("snapshot.json");
    let to = args.to.as_deref().unwrap_or("snapshot.new.json");

    if from.is_empty() || to.is_empty() {
        return Err(AppError::bad_usage("--from and --to cannot be empty"));
    }

    let from_path = Path::new(from);
    let to_path = Path::new(to);

    let diff = mcpguard_lib::diff::diff_files(from_path, to_path)?;

    if args.format == "json" {
        let out = serde_json::json!({
            "has_changes": diff.has_changes,
            "summary": diff.summary,
            "added_tools": diff.added_tools,
            "removed_tools": diff.removed_tools,
            "modified_tools": diff.modified_tools,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&out)
                .map_err(|e| AppError::bad_usage(format!("cannot serialize diff: {e}")))?
        );
    } else {
        if diff.has_changes {
            println!("Changes detected:");
            println!(
                "{}",
                mcpguard_lib::report::escape_for_display(&diff.summary)
            );
            if !diff.added_tools.is_empty() {
                println!(
                    "Added: {}",
                    diff.added_tools
                        .iter()
                        .map(|s| mcpguard_lib::report::escape_for_display(s))
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
            if !diff.removed_tools.is_empty() {
                println!(
                    "Removed: {}",
                    diff.removed_tools
                        .iter()
                        .map(|s| mcpguard_lib::report::escape_for_display(s))
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
            if !diff.modified_tools.is_empty() {
                println!(
                    "Modified: {}",
                    diff.modified_tools
                        .iter()
                        .map(|s| mcpguard_lib::report::escape_for_display(s))
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
        } else {
            println!("No changes");
        }
    }

    if diff.has_changes {
        Err(AppError::drift(diff.summary))
    } else {
        Ok(())
    }
}

fn handle_scan(args: mcpguard_lib::cli::ScanArgs) -> Result<(), AppError> {
    let input = args.input.as_deref().unwrap_or("snapshot.json");
    if input.is_empty() {
        return Err(AppError::bad_usage("--input cannot be empty"));
    }
    let path = Path::new(input);
    let findings = mcpguard_lib::scan::scan_file(path, args.strict)?;

    let output = mcpguard_lib::scan::format_findings(&findings, &args.format);
    print!("{output}");

    if findings
        .iter()
        .any(|f| f.severity >= mcpguard_lib::scan::Severity::High)
    {
        return Err(AppError::drift(format!(
            "scan found {} high/critical findings",
            findings
                .iter()
                .filter(|f| f.severity >= mcpguard_lib::scan::Severity::High)
                .count()
        )));
    }

    if !findings.is_empty() && args.strict {
        return Err(AppError::drift(format!(
            "scan found {} findings (strict)",
            findings.len()
        )));
    }

    Ok(())
}

fn handle_lock(args: mcpguard_lib::cli::LockArgs) -> Result<(), AppError> {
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
        match Lockfile::load(out_path) {
            Ok(lf) => lf,
            Err(e) if e.exit_code() == ExitCode::DriftOrFindings => {
                eprintln!("warning: existing lockfile corrupt or missing, creating new: {e}");
                Lockfile::new()
            }
            Err(e) => return Err(e),
        }
    } else {
        Lockfile::new()
    };

    let server_id = snapshot.server.name.clone();
    if server_id.is_empty() {
        return Err(AppError::bad_usage("snapshot server name is empty"));
    }

    let preview = lockfile.preview(&server_id, &snapshot);
    println!("Will lock:\n{preview}");

    let yes = args.yes
        || std::env::var("MCPGUARD_YES")
            .map(|v| v == "1")
            .unwrap_or(false);

    if !yes {
        eprintln!("Lock preview shown above. Use --yes to confirm.");
        // Check if we are in CI (non-TTY) — require --yes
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

    println!("Lockfile written to {}", out_path.display());
    Ok(())
}

async fn handle_verify(args: mcpguard_lib::cli::VerifyArgs) -> Result<(), AppError> {
    use mcpguard_lib::lockfile::Lockfile;

    if args.lockfile.is_empty() {
        return Err(AppError::bad_usage("--lockfile cannot be empty"));
    }
    let lock_path = Path::new(&args.lockfile);
    let lockfile = Lockfile::load(lock_path)?;

    let server_id = if let Some(t) = args.target {
        if t.is_empty() {
            return Err(AppError::bad_usage("--target cannot be empty"));
        }
        t
    } else {
        lockfile
            .servers
            .keys()
            .next()
            .cloned()
            .ok_or_else(|| AppError::drift("lockfile has no servers"))?
    };

    let locked = lockfile.get(&server_id)?;

    // For now, verify supports two modes:
    // 1. --target is a snapshot file path (test mode)
    // 2. --target is a live server target (would require collect — not yet wired for HTTP stdio in verify)
    // We handle file path case for Part 4; live verify will be added when snapshot supports it.

    let current_snapshot = if Path::new(&server_id).exists() || Path::new(&server_id).exists() {
        // This handles when server_id itself is a file path (legacy test)
        load_snapshot_from_path(Path::new(&server_id))?
    } else if let Some(target_path) = args.target.as_deref() {
        // Try as file path
        if Path::new(target_path).exists() {
            load_snapshot_from_path(Path::new(target_path))?
        } else {
            // Treat as needing live collect — for now error with guidance
            return Err(AppError::bad_usage(format!(
                "verify with live server not yet supported: target '{}' is not a file; use snapshot file for now",
                mcpguard_lib::report::escape_for_display(target_path)
            )));
        }
    } else {
        // No target: compare locked vs itself? Should be no drift, but we already have server_id from lockfile
        // For verify without target, we need to fetch live; not implemented, so we check lockfile integrity instead
        // For Part 4 tests, we will use file path mode, so this is okay
        return Err(AppError::bad_usage(
            "verify requires --target snapshot file in this version",
        ));
    };

    if Lockfile::diff_snapshots(&locked.snapshot, &current_snapshot) {
        let locked_hash = locked.whole_hash.clone();
        let current_hash = current_snapshot
            .hash_whole()
            .unwrap_or_else(|_| "error".to_string());
        return Err(AppError::drift(format!(
            "drift detected for server '{}': locked hash {} != current {}",
            mcpguard_lib::report::escape_for_display(&server_id),
            truncate(&locked_hash, 12),
            truncate(&current_hash, 12)
        )));
    }

    println!(
        "Verify OK for server '{}'",
        mcpguard_lib::report::escape_for_display(&server_id)
    );
    Ok(())
}

fn load_snapshot_from_path(path: &Path) -> Result<mcpguard_lib::model::Snapshot, AppError> {
    if path.as_os_str().is_empty() {
        return Err(AppError::bad_usage("snapshot path is empty"));
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_code_constants() {
        assert_eq!(ExitCode::Clean.as_i32(), 0);
        assert_eq!(ExitCode::DriftOrFindings.as_i32(), 1);
        assert_eq!(ExitCode::BadUsage.as_i32(), 2);
        assert_eq!(ExitCode::ConnectionOrProtocol.as_i32(), 3);
    }
}
