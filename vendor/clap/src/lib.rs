//! Minimal stub of clap for offline Part 1.
//! Provides just enough API to satisfy mcpguard's CLI code and tests.

/// Re-export for `use clap::{Parser, Subcommand}`.
pub use self::parser::Parser;
pub use self::subcommand::Subcommand;

/// Simple ArgAction stub (only Count is used).
#[allow(non_snake_case)]
pub mod ArgAction {
    #[derive(Debug, Clone, Copy)]
    pub struct Count;
}

/// Parser trait mimicking `clap::Parser`.
pub mod parser {
    use super::CommandFactory;

    pub trait Parser: Sized + CommandFactory {
        fn parse() -> Self
        where
            Self: Sized,
        {
            let args: Vec<String> = std::env::args().collect();
            Self::try_parse_from(args).unwrap_or_else(|e| {
                eprintln!("{e}");
                std::process::exit(2);
            })
        }

        fn try_parse_from<I, T>(args: I) -> Result<Self, String>
        where
            I: IntoIterator<Item = T>,
            T: Into<std::ffi::OsString> + Clone;
    }
}

/// Subcommand trait stub.
pub mod subcommand {
    pub trait Subcommand {}
}

/// CommandFactory trait for help rendering.
pub trait CommandFactory {
    fn command() -> Command;
}

/// Command struct with help rendering.
#[derive(Debug, Clone)]
pub struct Command {
    pub help_text: String,
}

impl Command {
    #[must_use]
    pub fn render_help(&self) -> Help {
        Help {
            text: self.help_text.clone(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Help {
    text: String,
}

impl std::fmt::Display for Help {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.text)
    }
}

impl Help {
    pub fn to_string(&self) -> String {
        self.text.clone()
    }
}

/// Helper to create default help containing all five commands.
#[must_use]
pub fn default_help() -> String {
    // This string is checked by tests: must contain snapshot, diff, scan, lock, verify
    r#"mcpguard - Snapshot MCP server definitions, detect changes after approval, flag suspicious text, and block unapproved drift in CI

Usage: mcpguard <COMMAND>

Commands:
  snapshot  Save current definitions to a file
  diff      Compare two snapshots, or a server against the lockfile
  scan      Run poisoning and risk checks
  lock      Approve definitions and write mcp.lock
  verify    Fail if the server differs from mcp.lock

Options:
  -h, --help     Print help
  -V, --version  Print version
  -v, --verbose  Increase verbosity
  -q, --quiet    Suppress non-error output
"#
    .to_string()
}

// Attribute macros stubs - we don't use proc-macros in Part 1.
// We implement Parser manually and avoid `#[derive(Parser)]`.
