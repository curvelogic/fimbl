//! Observing a path on disk.
//!
//! A fingerprint records what matters for integrity: the kind of entry,
//! its content (a SHA3-256 hash for a file, the target for a symlink, the
//! sorted names for a folder), its permission bits and its owner.
//! Timestamps are deliberately left out: a `touch`, or an editor saving
//! identical content, is not a change worth an alarm.

use sha3::{Digest, Sha3_256};
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

pub type Hash = [u8; 32];

/// What kind of entry a path is, with its content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Content {
    /// A regular file and the hash of its bytes
    File(Hash),
    /// A symbolic link and its target, exactly as stored in the link
    Link(PathBuf),
    /// A folder and the sorted names of its immediate entries
    Folder(Vec<OsString>),
}

impl Content {
    pub fn kind(&self) -> &'static str {
        match self {
            Content::File(_) => "file",
            Content::Link(_) => "link",
            Content::Folder(_) => "folder",
        }
    }
}

/// The fingerprint of one path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fingerprint {
    pub content: Content,
    /// Permission bits (including setuid, setgid and sticky)
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
}

/// The result of looking at a path.
#[derive(Debug)]
pub enum Observation {
    Present(Fingerprint),
    Missing,
    /// A socket, FIFO or device: fimbl does not track these
    Unsupported,
}

/// Look at `path` without following a final symlink.
pub fn observe(path: &Path) -> io::Result<Observation> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Observation::Missing),
        Err(e) => return Err(e),
    };
    let file_type = meta.file_type();
    let content = if file_type.is_symlink() {
        Content::Link(fs::read_link(path)?)
    } else if file_type.is_dir() {
        let mut names = fs::read_dir(path)?
            .map(|entry| entry.map(|e| e.file_name()))
            .collect::<io::Result<Vec<_>>>()?;
        names.sort();
        Content::Folder(names)
    } else if file_type.is_file() {
        Content::File(hash_file(path, &meta)?)
    } else {
        return Ok(Observation::Unsupported);
    };
    Ok(Observation::Present(Fingerprint {
        content,
        mode: meta.mode() & 0o7777,
        uid: meta.uid(),
        gid: meta.gid(),
    }))
}

/// Hash a regular file, checking it is still the file that was examined.
fn hash_file(path: &Path, meta: &fs::Metadata) -> io::Result<Hash> {
    let mut file = File::open(path)?;
    let opened = file.metadata()?;
    if opened.dev() != meta.dev() || opened.ino() != meta.ino() {
        return Err(io::Error::other(
            "file was replaced while it was being read",
        ));
    }
    let mut hasher = Sha3_256::new();
    let mut buffer = vec![0; 64 * 1024];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]);
    }
    Ok(hasher.finalize().into())
}

pub fn hash_to_hex(hash: &Hash) -> String {
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn hash_from_hex(s: &str) -> Option<Hash> {
    if s.len() != 64 || !s.is_ascii() {
        return None;
    }
    let mut hash = [0u8; 32];
    for (i, byte) in hash.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lorem() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("resources/test/loremipsum.txt")
    }

    #[test]
    fn content_hash_is_sha3_256() {
        let expected = [
            180, 140, 108, 172, 36, 194, 255, 235, 235, 56, 177, 126, 45, 82, 184, 188, 208, 200,
            0, 45, 188, 213, 174, 119, 118, 223, 231, 174, 161, 208, 249, 145,
        ];
        match observe(&lorem()).unwrap() {
            Observation::Present(fp) => assert_eq!(fp.content, Content::File(expected)),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn missing_path_is_reported_not_an_error() {
        assert!(matches!(
            observe(Path::new("/no/such/fimbl/path")).unwrap(),
            Observation::Missing
        ));
    }

    #[test]
    fn hex_round_trip() {
        let hash: Hash = core::array::from_fn(|i| (i * 7) as u8);
        assert_eq!(hash_from_hex(&hash_to_hex(&hash)), Some(hash));
        assert_eq!(hash_from_hex("zz"), None);
        assert_eq!(hash_from_hex(&"é".repeat(32)), None);
    }
}
