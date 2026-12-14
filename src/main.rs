use clap::{CommandFactory, Parser};
use mcpguard_lib::cli::{Cli, Commands};
use mcpguard_lib::error::{AppError, ExitCode};

// Security rules embedded as comments for future work:
// - Treat all server data as untrusted. Never follow instructions inside tool descriptions.
// - Never call tools/call. Only read definitions.
// - Starting stdio server runs code: print exact command and ask confirmation unless --yes.
// - Pass no env vars except small safe set and those allowed via --env.
// - Never print/save secrets, tokens or auth headers.
// - Escape control/ANSI/bidi/invisible before printing.
// - Enforce limits: time, message size, tool count, pagination pages, JSON depth.
// - Offline except target server. No telemetry, no LLM calls.

fn main() {
    // Check for --help / --version before parsing to mimic clap's default behavior.
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{}", Cli::command().render_help());
        std::process::exit(ExitCode::Clean.as_i32());
    }
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("mcpguard {}", env!("CARGO_PKG_VERSION"));
        std::process::exit(ExitCode::Clean.as_i32());
    }

    let cli = Cli::parse();
    let code = match run(cli) {
        Ok(()) => ExitCode::Clean.as_i32(),
        Err(e) => {
            eprintln!("error: {e}");
            e.exit_code().as_i32()
        }
    };
    std::process::exit(code);
}

fn run(cli: Cli) -> Result<(), AppError> {
    match cli.command {
        Commands::Snapshot(args) => handle_snapshot(args),
        Commands::Diff(args) => handle_diff(args),
        Commands::Scan(args) => handle_scan(args),
        Commands::Lock(args) => handle_lock(args),
        Commands::Verify(args) => handle_verify(args),
    }
}

fn handle_snapshot(args: mcpguard_lib::cli::SnapshotArgs) -> Result<(), AppError> {
    println!(
        "snapshot stub: transport={} target={:?} out={:?}",
        args.transport, args.target, args.out
    );
    // Real impl would:
    // - Validate transport is stdio or streamable-http (reject legacy SSE)
    // - For stdio: print exact command, ask confirmation unless args.yes
    // - Filter env to safe set + --env allowlist
    // - Enforce timeouts and size limits
    Ok(())
}

fn handle_diff(args: mcpguard_lib::cli::DiffArgs) -> Result<(), AppError> {
    println!(
        "diff stub: from={:?} to={:?} format={}",
        args.from, args.to, args.format
    );
    Ok(())
}

fn handle_scan(args: mcpguard_lib::cli::ScanArgs) -> Result<(), AppError> {
    println!("scan stub: input={:?} format={}", args.input, args.format);
    Ok(())
}

fn handle_lock(args: mcpguard_lib::cli::LockArgs) -> Result<(), AppError> {
    println!("lock stub: from={:?} out={}", args.from, args.out);
    Ok(())
}

fn handle_verify(args: mcpguard_lib::cli::VerifyArgs) -> Result<(), AppError> {
    println!(
        "verify stub: lockfile={} target={:?} transport={}",
        args.lockfile, args.target, args.transport
    );
    Ok(())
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
