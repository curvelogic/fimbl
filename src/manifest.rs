//! The manifest: fimbl's plain-text record of accepted fingerprints.
//!
//! The manifest is a UTF-8 text file. The first line is a version header;
//! every other line is one tracked path, with tab-separated fields:
//!
//! ```text
//! # fimbl manifest 1
//! <path>  file    <sha3-256 hex>      <mode octal>  <uid>  <gid>  <accepted unix time>
//! <path>  link    <escaped target>    ...
//! <path>  folder  <name>/<name>/...   ...
//! ```
//!
//! Paths, link targets and names are escaped (see `escape`). Folder names
//! are joined with `/`, which cannot appear in a name. The file is
//! rewritten atomically (a temporary file renamed into place), so a crash
//! never leaves it half written. Beside it, `history` is an append-only
//! log of every add, accept and remove.

use crate::error::FimblError;
use crate::escape::{escape, unescape};
use crate::fingerprint::{hash_from_hex, hash_to_hex, Content, Fingerprint};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const HEADER: &str = "# fimbl manifest 1";
pub const MANIFEST_FILE: &str = "manifest";
pub const HISTORY_FILE: &str = "history";

/// An accepted fingerprint and when it was accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub fingerprint: Fingerprint,
    pub accepted: u64,
}

/// The set of tracked paths, loaded from and saved to a directory.
pub struct Manifest {
    dir: PathBuf,
    records: BTreeMap<PathBuf, Record>,
    pending_history: Vec<String>,
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl Manifest {
    /// Load the manifest in `dir`. A missing manifest is an empty one.
    pub fn load(dir: &Path) -> Result<Self, FimblError> {
        let path = dir.join(MANIFEST_FILE);
        let records = match fs::read_to_string(&path) {
            Ok(text) => parse(&path, &text)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => BTreeMap::new(),
            Err(source) => return Err(FimblError::ManifestRead { path, source }),
        };
        Ok(Manifest {
            dir: dir.to_owned(),
            records,
            pending_history: vec![],
        })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn get(&self, path: &Path) -> Option<&Record> {
        self.records.get(path)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&PathBuf, &Record)> {
        self.records.iter()
    }

    pub fn paths(&self) -> Vec<PathBuf> {
        self.records.keys().cloned().collect()
    }

    /// Record `fingerprint` as accepted for `path`, logging `action`.
    pub fn put(&mut self, path: &Path, fingerprint: Fingerprint, action: &str) {
        let accepted = now();
        self.log(accepted, action, path);
        self.records.insert(
            path.to_owned(),
            Record {
                fingerprint,
                accepted,
            },
        );
    }

    /// Stop tracking `path`. Returns whether it was tracked.
    pub fn remove(&mut self, path: &Path) -> bool {
        let removed = self.records.remove(path).is_some();
        if removed {
            self.log(now(), "remove", path);
        }
        removed
    }

    fn log(&mut self, time: u64, action: &str, path: &Path) {
        self.pending_history
            .push(format!("{time}\t{action}\t{}\n", escape(path.as_os_str())));
    }

    /// Write the manifest atomically and append to the history, if
    /// anything changed.
    pub fn save(&mut self) -> Result<(), FimblError> {
        if self.pending_history.is_empty() {
            return Ok(());
        }
        let path = self.dir.join(MANIFEST_FILE);
        let wrap = |source| FimblError::ManifestWrite {
            path: path.clone(),
            source,
        };
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.dir)
            .map_err(wrap)?;

        let tmp = self
            .dir
            .join(format!(".{MANIFEST_FILE}.{}", std::process::id()));
        let result = (|| {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?;
            file.write_all(render(&self.records).as_bytes())?;
            file.sync_all()?;
            fs::rename(&tmp, &path)
        })();
        if let Err(e) = result {
            let _ = fs::remove_file(&tmp);
            return Err(wrap(e));
        }

        let history_path = self.dir.join(HISTORY_FILE);
        let mut history = OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .open(&history_path)
            .map_err(|source| FimblError::ManifestWrite {
                path: history_path.clone(),
                source,
            })?;
        history
            .write_all(self.pending_history.concat().as_bytes())
            .map_err(|source| FimblError::ManifestWrite {
                path: history_path,
                source,
            })?;
        self.pending_history.clear();
        Ok(())
    }
}

fn render(records: &BTreeMap<PathBuf, Record>) -> String {
    let mut out = format!("{HEADER}\n");
    for (path, record) in records {
        let fp = &record.fingerprint;
        let detail = match &fp.content {
            Content::File(hash) => hash_to_hex(hash),
            Content::Link(target) => escape(target.as_os_str()),
            Content::Folder(names) => names
                .iter()
                .map(|n| escape(n))
                .collect::<Vec<_>>()
                .join("/"),
        };
        out.push_str(&format!(
            "{}\t{}\t{}\t{:o}\t{}\t{}\t{}\n",
            escape(path.as_os_str()),
            fp.content.kind(),
            detail,
            fp.mode,
            fp.uid,
            fp.gid,
            record.accepted
        ));
    }
    out
}

fn parse(path: &Path, text: &str) -> Result<BTreeMap<PathBuf, Record>, FimblError> {
    let mut lines = text.lines().enumerate();
    match lines.next() {
        Some((_, HEADER)) => {}
        _ => {
            return Err(FimblError::ManifestFormat {
                path: path.to_owned(),
                line: 1,
                message: format!("expected header \"{HEADER}\""),
            })
        }
    }
    let mut records = BTreeMap::new();
    for (index, line) in lines {
        if line.is_empty() {
            continue;
        }
        let (key, record) = parse_line(line).map_err(|message| FimblError::ManifestFormat {
            path: path.to_owned(),
            line: index + 1,
            message,
        })?;
        records.insert(key, record);
    }
    Ok(records)
}

fn parse_line(line: &str) -> Result<(PathBuf, Record), String> {
    let fields: Vec<&str> = line.split('\t').collect();
    let [path, kind, detail, mode, uid, gid, accepted] = fields[..] else {
        return Err(format!("expected 7 fields, found {}", fields.len()));
    };
    let path = PathBuf::from(unescape(path).ok_or("bad escape in path")?);
    if !path.is_absolute() {
        return Err("path is not absolute".into());
    }
    let content = match kind {
        "file" => Content::File(hash_from_hex(detail).ok_or("bad hash")?),
        "link" => Content::Link(PathBuf::from(
            unescape(detail).ok_or("bad escape in link target")?,
        )),
        "folder" => Content::Folder(if detail.is_empty() {
            vec![]
        } else {
            detail
                .split('/')
                .map(|n| unescape(n).ok_or("bad escape in folder entry"))
                .collect::<Result<Vec<OsString>, _>>()?
        }),
        other => return Err(format!("unknown kind \"{other}\"")),
    };
    let number = |s: &str, what: &str| s.parse::<u64>().map_err(|_| format!("bad {what}"));
    let record = Record {
        fingerprint: Fingerprint {
            content,
            mode: u32::from_str_radix(mode, 8).map_err(|_| "bad mode")?,
            uid: number(uid, "uid")? as u32,
            gid: number(gid, "gid")? as u32,
        },
        accepted: number(accepted, "accepted time")?,
    };
    Ok((path, record))
}

/// True if `child` is directly inside `folder`.
pub fn is_child_of(child: &Path, folder: &Path) -> bool {
    child.parent() == Some(folder) && child.file_name().is_some_and(|n| !n.as_bytes().is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> BTreeMap<PathBuf, Record> {
        let mut records = BTreeMap::new();
        let fp = |content| Fingerprint {
            content,
            mode: 0o644,
            uid: 501,
            gid: 20,
        };
        records.insert(
            PathBuf::from("/home/u/.zshrc"),
            Record {
                fingerprint: fp(Content::File([7; 32])),
                accepted: 1_700_000_000,
            },
        );
        records.insert(
            PathBuf::from("/home/u/odd\tname"),
            Record {
                fingerprint: fp(Content::Link(PathBuf::from("../target 100%"))),
                accepted: 1,
            },
        );
        records.insert(
            PathBuf::from("/home/u/Library/LaunchAgents"),
            Record {
                fingerprint: fp(Content::Folder(vec!["a.plist".into(), "b\nc".into()])),
                accepted: 2,
            },
        );
        records.insert(
            PathBuf::from("/home/u/empty"),
            Record {
                fingerprint: fp(Content::Folder(vec![])),
                accepted: 3,
            },
        );
        records
    }

    #[test]
    fn render_and_parse_round_trip() {
        let records = sample();
        let text = render(&records);
        assert_eq!(text.lines().count(), records.len() + 1);
        assert_eq!(parse(Path::new("m"), &text).unwrap(), records);
    }

    #[test]
    fn bad_manifests_are_rejected() {
        assert!(parse(Path::new("m"), "not a manifest\n").is_err());
        let bad_line = format!("{HEADER}\n/x\tfile\tnothex\t644\t0\t0\t0\n");
        assert!(parse(Path::new("m"), &bad_line).is_err());
        let relative = format!("{HEADER}\nx\tfolder\t\t755\t0\t0\t0\n");
        assert!(parse(Path::new("m"), &relative).is_err());
    }
}
