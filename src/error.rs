use std::fmt;

/// Exit codes required by the spec.
/// 0 clean, 1 drift or findings, 2 bad usage or config, 3 connection or protocol error.
/// A failed check must never exit 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum ExitCode {
    Clean = 0,
    DriftOrFindings = 1,
    BadUsage = 2,
    ConnectionOrProtocol = 3,
}

impl ExitCode {
    #[must_use]
    pub const fn as_i32(self) -> i32 {
        self as i32
    }
}

impl fmt::Display for ExitCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_i32())
    }
}

/// Categories for user-facing errors.
/// Each variant maps to a distinct [`ExitCode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppError {
    /// Bad CLI usage or configuration problem -> 2
    BadUsage(String),

    /// Connection or protocol failure -> 3
    Connection(String),

    /// Drift detected or scan findings -> 1
    Drift(String),

    /// Internal/unexpected error also maps to 2 (bad usage/config) per spec
    Internal(String),
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadUsage(s) => write!(f, "bad usage or config: {s}"),
            Self::Connection(s) => write!(f, "connection or protocol error: {s}"),
            Self::Drift(s) => write!(f, "drift or findings: {s}"),
            Self::Internal(s) => write!(f, "internal error: {s}"),
        }
    }
}

impl std::error::Error for AppError {}

impl AppError {
    #[must_use]
    pub fn exit_code(&self) -> ExitCode {
        match self {
            Self::BadUsage(_) | Self::Internal(_) => ExitCode::BadUsage,
            Self::Connection(_) => ExitCode::ConnectionOrProtocol,
            Self::Drift(_) => ExitCode::DriftOrFindings,
        }
    }

    #[must_use]
    pub fn bad_usage(msg: impl Into<String>) -> Self {
        Self::BadUsage(msg.into())
    }

    #[must_use]
    pub fn connection(msg: impl Into<String>) -> Self {
        Self::Connection(msg.into())
    }

    #[must_use]
    pub fn drift(msg: impl Into<String>) -> Self {
        Self::Drift(msg.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_match_spec() {
        assert_eq!(ExitCode::Clean.as_i32(), 0);
        assert_eq!(ExitCode::DriftOrFindings.as_i32(), 1);
        assert_eq!(ExitCode::BadUsage.as_i32(), 2);
        assert_eq!(ExitCode::ConnectionOrProtocol.as_i32(), 3);
    }

    #[test]
    fn app_error_maps_to_correct_exit_code() {
        assert_eq!(AppError::bad_usage("x").exit_code(), ExitCode::BadUsage);
        assert_eq!(
            AppError::connection("y").exit_code(),
            ExitCode::ConnectionOrProtocol
        );
        assert_eq!(AppError::drift("z").exit_code(), ExitCode::DriftOrFindings);
        assert_eq!(
            AppError::Internal("i".to_string()).exit_code(),
            ExitCode::BadUsage
        );
    }

    #[test]
    fn drift_must_not_be_zero() {
        // A failed check must never exit 0
        assert_ne!(AppError::drift("finding").exit_code().as_i32(), 0);
    }

    #[test]
    fn bad_usage_is_two() {
        assert_eq!(AppError::bad_usage("oops").exit_code().as_i32(), 2);
    }

    #[test]
    fn connection_is_three() {
        assert_eq!(AppError::connection("timeout").exit_code().as_i32(), 3);
    }
}
