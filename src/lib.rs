//! mcpguard library root
//! Each module is implemented in later parts; Part 1 provides stubs that
//! compile and respect the security rules.

pub mod canon;
pub mod cli;
pub mod collect;
pub mod diff;
pub mod error;
pub mod lockfile;
pub mod model;
pub mod policy;
pub mod bench;
pub mod fleet;
pub mod fuzz;
pub mod report;
pub mod risk;
pub mod scan;
pub mod telemetry;

pub use error::{AppError, ExitCode};
