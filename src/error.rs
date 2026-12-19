//! Errors in the operation of fimbl itself.
//!
//! These are distinct from findings (see `report`), which describe what
//! fimbl discovered about the files it checks.

use std::{io, path::PathBuf};

use thiserror::Error;

#[derive(Error, Debug)]
pub enum FimblError {
    #[error("cannot read manifest {path}: {source}")]
    ManifestRead { path: PathBuf, source: io::Error },
    #[error("cannot write manifest {path}: {source}")]
    ManifestWrite { path: PathBuf, source: io::Error },
    #[error("manifest {path} line {line}: {message}")]
    ManifestFormat {
        path: PathBuf,
        line: usize,
        message: String,
    },
    #[error("cannot find the home directory (HOME is not set)")]
    NoHome,
    #[error("{} contains a control character or invalid UTF-8, so it cannot go in a unit file", crate::escape::escape(.0.as_os_str()))]
    UnitUnsafe(PathBuf),
    #[error("{0}")]
    Io(#[from] io::Error),
}
