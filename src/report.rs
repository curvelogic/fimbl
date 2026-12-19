//! Findings: what fimbl reports about the files it checks.

use crate::escape::escape;
use std::fmt;
use std::path::{Path, PathBuf};

/// One thing fimbl found that the user should know about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    /// The path differs from its accepted fingerprint in these respects
    Changed {
        path: PathBuf,
        what: Vec<&'static str>,
    },
    /// A tracked path no longer exists
    Missing { path: PathBuf },
    /// A tracked folder has an entry it did not have
    NewInFolder { path: PathBuf },
    /// A tracked folder has lost an entry
    GoneFromFolder { path: PathBuf },
    /// The path is not tracked
    NotTracked { path: PathBuf },
    /// The path is already tracked (and `--tolerant` was not given)
    AlreadyTracked { path: PathBuf },
    /// A socket, FIFO or device
    Unsupported { path: PathBuf },
    /// fimbl could not check the path
    Error { path: PathBuf, message: String },
}

impl Finding {
    /// Errors mean fimbl could not do its job; everything else is
    /// something it found.
    pub fn is_error(&self) -> bool {
        matches!(self, Finding::Error { .. })
    }

    pub fn path(&self) -> &Path {
        match self {
            Finding::Changed { path, .. }
            | Finding::Missing { path }
            | Finding::NewInFolder { path }
            | Finding::GoneFromFolder { path }
            | Finding::NotTracked { path }
            | Finding::AlreadyTracked { path }
            | Finding::Unsupported { path }
            | Finding::Error { path, .. } => path,
        }
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let path = escape(self.path().as_os_str());
        match self {
            Finding::Changed { what, .. } => write!(f, "changed: {path} ({})", what.join(", ")),
            Finding::Missing { .. } => write!(f, "missing: {path}"),
            Finding::NewInFolder { .. } => write!(f, "new in folder: {path}"),
            Finding::GoneFromFolder { .. } => write!(f, "gone from folder: {path}"),
            Finding::NotTracked { .. } => write!(f, "not tracked: {path}"),
            Finding::AlreadyTracked { .. } => write!(f, "already tracked: {path}"),
            Finding::Unsupported { .. } => write!(f, "unsupported file type: {path}"),
            Finding::Error { message, .. } => write!(f, "error: {path}: {message}"),
        }
    }
}

/// The process exit code for a set of findings: 0 when there are none,
/// 2 if fimbl could not check something, otherwise 1.
pub fn exit_code(findings: &[Finding]) -> i32 {
    if findings.iter().any(Finding::is_error) {
        2
    } else if findings.is_empty() {
        0
    } else {
        1
    }
}
