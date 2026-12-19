//! The commands: add, accept, remove, verify and list.

use crate::fingerprint::{observe, Content, Fingerprint, Observation};
use crate::manifest::{is_child_of, Manifest};
use crate::paths::{absolute, final_target};
use crate::report::Finding;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

pub struct Options {
    pub tolerant: bool,
    pub follow_symlinks: bool,
}

/// Resolve command-line paths to manifest keys, adding symlink targets
/// when asked.
fn resolve(paths: &[PathBuf], options: &Options, findings: &mut Vec<Finding>) -> Vec<PathBuf> {
    let mut resolved = vec![];
    for path in paths {
        match absolute(path) {
            Ok(abs) => {
                if options.follow_symlinks && abs.is_symlink() {
                    resolved.push(abs.clone());
                    if let Some(target) = final_target(&abs) {
                        resolved.push(target);
                    }
                } else {
                    resolved.push(abs);
                }
            }
            Err(e) => findings.push(Finding::Error {
                path: path.clone(),
                message: e.to_string(),
            }),
        }
    }
    resolved
}

/// Start tracking paths.
pub fn add(manifest: &mut Manifest, paths: &[PathBuf], options: &Options) -> Vec<Finding> {
    let mut findings = vec![];
    for path in resolve(paths, options, &mut findings) {
        if manifest.get(&path).is_some() {
            if options.tolerant {
                findings.extend(verify_one(manifest, &path));
            } else {
                findings.push(Finding::AlreadyTracked { path });
            }
            continue;
        }
        if let Some(fp) = look(&path, &mut findings) {
            if let Content::Folder(names) = &fp.content {
                add_children(manifest, &path, names, &mut findings);
            }
            manifest.put(&path, fp, "add");
        }
    }
    findings
}

/// Track the files and links in a folder that are not tracked already.
/// Subfolders appear in the folder's listing but are not descended into.
fn add_children<'a>(
    manifest: &mut Manifest,
    folder: &Path,
    names: impl IntoIterator<Item = &'a std::ffi::OsString>,
    findings: &mut Vec<Finding>,
) {
    for name in names {
        let child = folder.join(name);
        if manifest.get(&child).is_some() {
            continue;
        }
        match observe(&child) {
            Ok(Observation::Present(fp)) if !matches!(fp.content, Content::Folder(_)) => {
                manifest.put(&child, fp, "add");
            }
            Ok(_) => {}
            Err(e) => findings.push(Finding::Error {
                path: child,
                message: e.to_string(),
            }),
        }
    }
}

/// Observe a path that is expected to exist, turning anything else into
/// a finding.
fn look(path: &Path, findings: &mut Vec<Finding>) -> Option<Fingerprint> {
    match observe(path) {
        Ok(Observation::Present(fp)) => Some(fp),
        Ok(Observation::Missing) => {
            findings.push(Finding::Missing {
                path: path.to_owned(),
            });
            None
        }
        Ok(Observation::Unsupported) => {
            findings.push(Finding::Unsupported {
                path: path.to_owned(),
            });
            None
        }
        Err(e) => {
            findings.push(Finding::Error {
                path: path.to_owned(),
                message: e.to_string(),
            });
            None
        }
    }
}

/// Accept the current state of tracked paths.
pub fn accept(manifest: &mut Manifest, paths: &[PathBuf], options: &Options) -> Vec<Finding> {
    let mut findings = vec![];
    for path in resolve(paths, options, &mut findings) {
        let Some(old) = manifest.get(&path).cloned() else {
            if options.tolerant {
                findings.extend(add(manifest, &[path], options));
            } else {
                findings.push(Finding::NotTracked { path });
            }
            continue;
        };
        let Some(fp) = look(&path, &mut findings) else {
            continue;
        };
        let old_names = match &old.fingerprint.content {
            Content::Folder(names) => names.clone(),
            _ => vec![],
        };
        if let Content::Folder(names) = &fp.content {
            for gone in old_names.iter().filter(|n| !names.contains(n)) {
                manifest.remove(&path.join(gone));
            }
            let new = names.iter().filter(|n| !old_names.contains(n));
            add_children(manifest, &path, new, &mut findings);
        } else {
            // no longer a folder: stop tracking what it used to contain
            for gone in &old_names {
                manifest.remove(&path.join(gone));
            }
        }
        manifest.put(&path, fp, "accept");
    }
    findings
}

/// Stop tracking paths. Removing a folder also removes its entries.
pub fn remove(manifest: &mut Manifest, paths: &[PathBuf], options: &Options) -> Vec<Finding> {
    let mut findings = vec![];
    for path in resolve(paths, options, &mut findings) {
        let children: Vec<PathBuf> = manifest
            .iter()
            .filter(|(p, _)| is_child_of(p, &path))
            .map(|(p, _)| p.clone())
            .collect();
        let was_folder = matches!(
            manifest.get(&path).map(|r| &r.fingerprint.content),
            Some(Content::Folder(_))
        );
        if manifest.remove(&path) {
            if was_folder {
                for child in children {
                    manifest.remove(&child);
                }
            }
        } else if !options.tolerant {
            findings.push(Finding::NotTracked { path });
        }
    }
    findings
}

/// Verify the given paths, and the entries of any tracked folder among
/// them.
pub fn verify(manifest: &Manifest, paths: &[PathBuf], options: &Options) -> Vec<Finding> {
    let mut findings = vec![];
    let mut targets = BTreeSet::new();
    for path in resolve(paths, options, &mut findings) {
        if let Some(record) = manifest.get(&path) {
            if let Content::Folder(_) = record.fingerprint.content {
                targets.extend(
                    manifest
                        .iter()
                        .filter(|(p, _)| is_child_of(p, &path))
                        .map(|(p, _)| p.clone()),
                );
            }
        }
        targets.insert(path);
    }
    findings.extend(verify_paths(manifest, targets));
    findings
}

/// Verify every tracked path.
pub fn verify_all(manifest: &Manifest) -> Vec<Finding> {
    verify_paths(manifest, manifest.paths())
}

fn verify_paths(manifest: &Manifest, paths: impl IntoIterator<Item = PathBuf>) -> Vec<Finding> {
    let findings: Vec<Finding> = paths
        .into_iter()
        .flat_map(|p| verify_one(manifest, &p))
        .collect();
    // An entry gone from a tracked folder is reported once, as gone.
    let gone: BTreeSet<PathBuf> = findings
        .iter()
        .filter_map(|f| match f {
            Finding::GoneFromFolder { path } => Some(path.clone()),
            _ => None,
        })
        .collect();
    findings
        .into_iter()
        .filter(|f| !matches!(f, Finding::Missing { path } if gone.contains(path)))
        .collect()
}

fn verify_one(manifest: &Manifest, path: &Path) -> Vec<Finding> {
    let Some(record) = manifest.get(path) else {
        return vec![Finding::NotTracked {
            path: path.to_owned(),
        }];
    };
    let mut findings = vec![];
    match observe(path) {
        Ok(Observation::Present(now)) => compare(path, &record.fingerprint, &now, &mut findings),
        Ok(Observation::Missing) => findings.push(Finding::Missing {
            path: path.to_owned(),
        }),
        Ok(Observation::Unsupported) => findings.push(Finding::Changed {
            path: path.to_owned(),
            what: vec!["type"],
        }),
        Err(e) => findings.push(Finding::Error {
            path: path.to_owned(),
            message: e.to_string(),
        }),
    }
    findings
}

fn compare(path: &Path, then: &Fingerprint, now: &Fingerprint, findings: &mut Vec<Finding>) {
    let mut what = vec![];
    match (&then.content, &now.content) {
        (Content::File(a), Content::File(b)) if a != b => what.push("content"),
        (Content::Link(a), Content::Link(b)) if a != b => what.push("link target"),
        (Content::Folder(a), Content::Folder(b)) => {
            for name in b.iter().filter(|n| !a.contains(n)) {
                findings.push(Finding::NewInFolder {
                    path: path.join(name),
                });
            }
            for name in a.iter().filter(|n| !b.contains(n)) {
                findings.push(Finding::GoneFromFolder {
                    path: path.join(name),
                });
            }
        }
        (a, b) if a.kind() != b.kind() => what.push("type"),
        _ => {}
    }
    if then.mode != now.mode {
        what.push("mode");
    }
    if then.uid != now.uid || then.gid != now.gid {
        what.push("owner");
    }
    if !what.is_empty() {
        findings.push(Finding::Changed {
            path: path.to_owned(),
            what,
        });
    }
}
