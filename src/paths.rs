//! Turning command-line paths into the absolute keys the manifest uses.

use std::io;
use std::path::{Component, Path, PathBuf};

/// Make `path` absolute, resolving symlinks in its parent folders but not
/// in its final component, so a symlink is tracked as itself.
///
/// If the parent no longer exists (a tracked file in a deleted folder),
/// the path is normalised lexically instead, so it can still be found in
/// the manifest.
pub fn absolute(path: &Path) -> io::Result<PathBuf> {
    let abs = lexical(&std::path::absolute(path)?);
    match (abs.parent(), abs.file_name()) {
        (Some(parent), Some(name)) => match std::fs::canonicalize(parent) {
            Ok(parent) => Ok(parent.join(name)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(abs),
            Err(e) => Err(e),
        },
        // the root folder
        _ => Ok(abs),
    }
}

/// Remove `.` and resolve `..` without touching the file system.
fn lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

/// The file a symlink finally points to, if it exists.
pub fn final_target(path: &Path) -> Option<PathBuf> {
    std::fs::canonicalize(path).ok().filter(|t| t != path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lexical_normalisation() {
        assert_eq!(lexical(Path::new("/a/./b/../c")), PathBuf::from("/a/c"));
        assert_eq!(lexical(Path::new("/..")), PathBuf::from("/"));
    }

    #[test]
    fn missing_parent_falls_back_to_lexical() {
        let p = Path::new("/no/such/fimbl/dir/../file");
        assert_eq!(absolute(p).unwrap(), PathBuf::from("/no/such/fimbl/file"));
    }
}
