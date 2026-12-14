//! Lockfile handling (stub for Part 1).
//! Part 2+ will define `mcp.lock` format, version, and atomic writes.

use crate::error::AppError;
use std::path::Path;

/// Stub: pretend to write a lockfile.
/// Validates the path is not empty to demonstrate error handling without unwrap.
pub fn write_lockfile(path: &Path) -> Result<(), AppError> {
    if path.as_os_str().is_empty() {
        return Err(AppError::bad_usage("lockfile path is empty"));
    }
    // Real implementation would do atomic write via temp file + rename,
    // and never store secrets.
    Ok(())
}

/// Stub: pretend to read a lockfile.
pub fn read_lockfile(path: &Path) -> Result<(), AppError> {
    if path.as_os_str().is_empty() {
        return Err(AppError::bad_usage("lockfile path is empty"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn empty_path_is_bad_usage() {
        let p = PathBuf::from("");
        let err = write_lockfile(&p).expect_err("should fail on empty");
        assert_eq!(err.exit_code().as_i32(), 2);
    }

    #[test]
    fn valid_path_ok() {
        let p = PathBuf::from("mcp.lock");
        assert!(write_lockfile(&p).is_ok());
        assert!(read_lockfile(&p).is_ok());
    }
}
