//! An application's manifests as the objects they make: a private copy of its
//! directory, run through `k3s kubectl kustomize`.
//!
//! The copy is what makes the render safe. It is taken without following a
//! symlink, so nothing outside the directory is read, and it cannot change
//! between the check and the run. kustomize can fetch over the network: a
//! kustomization that names something remote, or that uses a feature that
//! runs a program, is refused before kustomize starts ([`check`]), and
//! kustomize runs without a network.

use std::os::fd::{AsFd, BorrowedFd};

use rustix::fs::{FileType, OFlags};
use serde_json::Value;

use super::generated;
use crate::fsops::dir::read_entries;
use crate::fsops::edit::read_bounded;
use crate::fsops::resolve::{DIR_RDONLY, open_beneath};
use crate::fsops::scratch::{make_dir, open_dir, write_file};
use crate::ops::helper_error;
use crate::proto::error::{ErrorKind, HelperError};
use crate::proto::kube_write::SourceLine;
use crate::yaml::{self, Profile};

/// The most files, the most bytes and the deepest nesting of one application.
const FILES_MAX: usize = 2000;
const BYTES_MAX: u64 = 16 * 1024 * 1024;
const DEPTH_MAX: usize = 16;
/// The most lines [`Copy::lines`] gives.
const LINES_MAX: usize = 2000;

fn refused(reason: &'static str, message: impl Into<String>) -> HelperError {
    HelperError::new(ErrorKind::Conflict, message).with("reason", reason)
}

/// What a copy has taken so far, and the kustomizations in it.
#[derive(Default)]
pub struct Copy {
    files: usize,
    bytes: u64,
    /// Each kustomization: its directory in the copy (empty at the top) and
    /// its text.
    kustomizations: Vec<(String, String)>,
    /// Every path of the copy, relative to its top.
    paths: std::collections::BTreeSet<String>,
    /// The YAML files outside `secrets/`, each with its path.
    texts: Vec<(String, String)>,
}

/// Copy the directory `from` into `to`, regular files and directories only.
/// It is to be [`check`](Copy::check)ed before it is rendered.
///
/// # Errors
///
/// `conflict` with reason `symlink` or `not_a_file`; `limit_exceeded`; the
/// syscalls'.
pub fn copy(from: BorrowedFd<'_>, to: BorrowedFd<'_>) -> Result<Copy, HelperError> {
    let mut c = Copy::default();
    c.dir(from, to, "", 0)?;
    Ok(c)
}

/// The namespace a kustomization puts every object in, when it names one.
pub fn namespace(kustomization: &str) -> Option<String> {
    let v: Value = yaml::from_str(kustomization, Profile::Document).ok()?;
    let ns = v.get("namespace")?.as_str()?;
    (!ns.is_empty()).then(|| ns.to_string())
}

impl Copy {
    /// [`namespace`] of the application's own kustomization, which wins over
    /// those of the directories it takes in.
    pub fn namespace(&self) -> Option<String> {
        let mut own = self.kustomizations.iter().filter(|(d, _)| d.is_empty());
        match (own.next(), own.next()) {
            (Some((_, text)), None) => namespace(text),
            _ => None,
        }
    }

    /// Whether every kustomization of it stays in it ([`check`]).
    ///
    /// # Errors
    ///
    /// `conflict` with reason `no_kustomization`, `remote` or `unsupported`.
    pub fn check(&self) -> Result<(), HelperError> {
        if !self.kustomizations.iter().any(|(dir, _)| dir.is_empty()) {
            return Err(refused(
                "no_kustomization",
                "the directory holds no kustomization.yaml",
            ));
        }
        for (dir, text) in &self.kustomizations {
            check(text, dir, &self.paths)?;
        }
        Ok(())
    }

    /// The lines that name an image or its tag, or one of `caps`, at most
    /// [`LINES_MAX`].
    pub fn lines(&self, caps: &std::collections::BTreeSet<String>) -> Vec<SourceLine> {
        let named = |l: &str| {
            let l = l.trim_start().trim_start_matches("- ").trim_start();
            ["image:", "newTag:"].iter().any(|k| l.starts_with(k))
                || l.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .any(|w| caps.contains(w))
        };
        let of = |(file, text): &(String, String)| {
            let mut above: Option<&str> = None;
            let mut out = Vec::new();
            for (i, l) in text.lines().enumerate() {
                let comment = l.trim_start().starts_with('#');
                if !comment && named(l) {
                    out.push(SourceLine {
                        file: file.clone(),
                        line: u32::try_from(i + 1).unwrap_or(u32::MAX),
                        text: l.to_string(),
                        above: above.map(str::to_string),
                    });
                }
                above = comment.then_some(l);
            }
            out
        };
        self.texts.iter().flat_map(of).take(LINES_MAX).collect()
    }

    fn dir(
        &mut self,
        from: BorrowedFd<'_>,
        to: BorrowedFd<'_>,
        rel: &str,
        depth: usize,
    ) -> Result<(), HelperError> {
        if depth > DEPTH_MAX {
            return Err(HelperError::limit_exceeded(
                "directory depth",
                DEPTH_MAX as u64,
                depth as u64,
            ));
        }
        let entries = read_entries(from, FILES_MAX + 1).map_err(|e| helper_error(e, rel))?;
        for e in entries.entries {
            self.files += 1;
            if self.files > FILES_MAX {
                return Err(HelperError::limit_exceeded(
                    "files of the application",
                    FILES_MAX as u64,
                    self.files as u64,
                ));
            }
            let name = e.name.map_err(|_| {
                refused("not_a_file", format!("a file name in {rel:?} is not UTF-8"))
            })?;
            let path = if rel.is_empty() {
                name.clone()
            } else {
                format!("{rel}/{name}")
            };
            match e.file_type {
                FileType::Directory => {
                    let sub = open_beneath(from, &name, DIR_RDONLY, "manifests")
                        .map_err(|e| helper_error(e, &path))?;
                    make_dir(to, &name)?;
                    let made = open_dir(to, &name)?;
                    self.dir(sub.as_fd(), made.as_fd(), &path, depth + 1)?;
                }
                FileType::RegularFile => {
                    let fd = open_beneath(
                        from,
                        &name,
                        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
                        "manifest",
                    )
                    .map_err(|e| helper_error(e, &path))?;
                    let bytes = read_bounded(fd.as_fd(), "manifest", BYTES_MAX - self.bytes)
                        .map_err(|e| helper_error(e, &path))?;
                    self.bytes += bytes.len() as u64;
                    write_file(to, &name, &bytes)?;
                    let yaml = name.ends_with(".yaml")
                        || name.ends_with(".yml")
                        || generated::FILES.contains(&name.as_str());
                    if yaml
                        && !path.split('/').any(|p| p == "secrets")
                        && let Ok(text) = std::str::from_utf8(&bytes)
                    {
                        self.texts.push((path.clone(), text.to_string()));
                    }
                    if generated::FILES.contains(&name.as_str()) {
                        let text = String::from_utf8(bytes)
                            .map_err(|_| refused("unsupported", format!("{path} is not UTF-8")))?;
                        self.kustomizations.push((rel.to_string(), text));
                    }
                }
                FileType::Symlink => {
                    return Err(refused(
                        "symlink",
                        format!("{path} is a symlink, which a render does not follow"),
                    )
                    .with("target", path));
                }
                _ => {
                    return Err(refused("not_a_file", format!("{path} is no regular file")));
                }
            }
            self.paths.insert(path);
        }
        Ok(())
    }
}

/// The fields a kustomization may use. Not among them are those that run or
/// load a plugin, or a chart (`generators`, `transformers`, `validators`,
/// `helmCharts`), and those no one here needs.
const FIELDS: &[&str] = &[
    "apiVersion",
    "kind",
    "metadata",
    "namespace",
    "namePrefix",
    "nameSuffix",
    "labels",
    "commonLabels",
    "commonAnnotations",
    "resources",
    "components",
    "bases",
    "configMapGenerator",
    "secretGenerator",
    "generatorOptions",
    "patches",
    "patchesStrategicMerge",
    "patchesJson6902",
    "images",
    "replicas",
    "replacements",
    "sortOptions",
    "buildMetadata",
];

/// The fields whose strings are content, never a path or a URL to load.
const CONTENT: &[&str] = &[
    "literals",
    "patch",
    "labels",
    "commonLabels",
    "annotations",
    "commonAnnotations",
    "images",
];

/// Refuse a kustomization (of the directory `dir` of the copy) that would
/// make kustomize reach out of the copy: a field outside [`FIELDS`], a URL
/// anywhere a path may stand, or a resource, component or base that is not in
/// `paths` or reads as a repository ([`repository_like`]). kustomize takes a
/// resource that is no file (`github.com/o/r`, `git@host:r`) for a repository
/// to clone, even when a directory of that name is there.
///
/// # Errors
///
/// `conflict` with reason `unsupported` or `remote`.
fn check(
    text: &str,
    dir: &str,
    paths: &std::collections::BTreeSet<String>,
) -> Result<(), HelperError> {
    let at = if dir.is_empty() {
        "the kustomization".to_string()
    } else {
        format!("the kustomization of {dir}")
    };
    let v: Value = yaml::from_str(text, Profile::Document)
        .map_err(|e| refused("unsupported", format!("{at} does not parse: {e}")))?;
    let fields = v
        .as_object()
        .ok_or_else(|| refused("unsupported", format!("{at} is no mapping")))?;
    for (k, v) in fields {
        if !FIELDS.contains(&k.as_str()) {
            return Err(refused(
                "unsupported",
                format!("{at} uses {k}, which is not supported here"),
            ));
        }
        if let Some(url) = url_in(k, v) {
            return Err(refused(
                "remote",
                format!("{at} names {url:?}: only files of the application are rendered"),
            ));
        }
    }
    for k in ["resources", "components", "bases"] {
        for r in v.get(k).and_then(Value::as_array).into_iter().flatten() {
            let r = r.as_str().unwrap_or_default();
            if repository_like(r)
                || !beneath(dir, r).is_some_and(|p| p.is_empty() || paths.contains(&p))
            {
                return Err(refused(
                    "remote",
                    format!("{at} names the resource {r:?}, which is not in the application"),
                ));
            }
        }
    }
    Ok(())
}

/// Whether kustomize could take the path for a repository: a host (a first
/// component with a dot in it, and more after it), a user, a port or a scheme.
/// `./x.y/z` says it is a path.
fn repository_like(path: &str) -> bool {
    path.contains(['@', ':', '?'])
        || path
            .split_once('/')
            .is_some_and(|(first, _)| !matches!(first, "" | "." | "..") && first.contains('.'))
}

/// The first string beneath the field `key` that holds a URL.
fn url_in(key: &str, v: &Value) -> Option<String> {
    if CONTENT.contains(&key) {
        return None;
    }
    match v {
        // An inline patch is a document, not a path.
        Value::String(s) if s.contains('\n') => None,
        Value::String(s) => s.contains("://").then(|| s.clone()),
        Value::Array(a) => a.iter().find_map(|v| url_in("", v)),
        Value::Object(o) => o.iter().find_map(|(k, v)| url_in(k, v)),
        _ => None,
    }
}

/// `path`, as the kustomization of `dir` writes it, relative to the top of
/// the copy; `None` when it leaves it.
fn beneath(dir: &str, path: &str) -> Option<String> {
    if path.is_empty() || path.starts_with('/') {
        return None;
    }
    let mut out: Vec<&str> = dir.split('/').filter(|c| !c.is_empty()).collect();
    for c in path.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                out.pop()?;
            }
            c => out.push(c),
        }
    }
    Some(out.join("/"))
}

/// The objects of kustomize's output, which separates documents with a line
/// that is exactly `---`: no line of a document starts so, since a block
/// scalar is indented.
///
/// # Errors
///
/// `internal` (reason `unparsable_output`).
pub fn objects(out: &str) -> Result<Vec<Value>, HelperError> {
    let bad = |e: String| {
        HelperError::internal(format!("kustomize's output does not parse: {e}"))
            .with("reason", "unparsable_output")
            .with("program", "k3s")
    };
    let mut docs = vec![String::new()];
    for line in out.lines() {
        if line == "---" {
            docs.push(String::new());
        } else if let Some(d) = docs.last_mut() {
            d.push_str(line);
            d.push('\n');
        }
    }
    docs.iter()
        .filter(|d| !d.is_empty())
        .map(|d| {
            let v: Value = yaml::from_str(d, Profile::Document).map_err(|e| bad(e.to_string()))?;
            if v.pointer("/metadata/name").is_none_or(|n| !n.is_string()) {
                return Err(bad("an object has no name".to_string()));
            }
            Ok(v)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reason(text: &str) -> String {
        let paths = [
            "a.yaml",
            "base",
            "base/b.yaml",
            "patch.yaml",
            "github.com/o/r",
            "git::x/y",
            "git@example.org:o/r",
            "x.y/z",
        ]
        .map(str::to_string)
        .into();
        match check(text, "", &paths) {
            Ok(()) => "ok".to_string(),
            Err(e) => e.data["reason"].as_str().unwrap().to_string(),
        }
    }

    #[test]
    fn a_kustomization_reads_only_what_is_in_the_copy() {
        for ok in [
            "resources: [a.yaml, ./base, base/b.yaml, ./x.y/z]",
            "namespace: media\nconfigMapGenerator:\n- {name: c, files: [x=conf/x], \
             literals: ['URL=https://example.org/']}",
            "images: [{name: a, newName: registry.example.org/a}]",
            "resources: [a.yaml]\npatches:\n- path: patch.yaml\n- patch: |-\n    \
             - {op: add, path: /x, value: 'https://x'}",
            "commonAnnotations: {link: 'https://example.org'}",
        ] {
            assert_eq!(reason(ok), "ok", "{ok}");
        }
        for remote in [
            "resources: [https://example.org/a.yaml]",
            "resources: ['HTTPS://example.org/a.yaml']",
            "resources: [github.com/o/r]",
            "resources: ['git@example.org:o/r']",
            "components: [github.com/o/r]",
            "resources: ['git::x/y', a.yaml]",
            "components: [../other]",
            "bases: [/etc]",
            "resources: [missing.yaml]",
            "patches: [{path: 'https://example.org/p.yaml'}]",
            "patchesStrategicMerge: ['http://example.org/p.yaml']",
            "configMapGenerator: [{name: a, files: ['k=https://example.org/x']}]",
            "secretGenerator: [{name: a, envs: ['ssh://x/y']}]",
            "replacements: [{path: 'https://example.org/r.yaml'}]",
        ] {
            assert_eq!(reason(remote), "remote", "{remote}");
        }
        for other in [
            "generators: [g.yaml]",
            "transformers: [t.yaml]",
            "validators: [v.yaml]",
            "helmCharts: [{name: x}]",
            "helmGlobals: {}",
            "openapi: {path: x}",
            "crds: [x]",
            "- a list",
            "a: [",
        ] {
            assert_eq!(reason(other), "unsupported", "{other}");
        }
    }

    #[test]
    fn documents_are_split_and_block_scalars_are_not() {
        let got = objects(
            "kind: ConfigMap\nmetadata:\n  name: a\ndata:\n  x: |\n    ---\n    y\n---\n\
             kind: Service\nmetadata:\n  name: b\n",
        )
        .unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0]["data"]["x"], "---\ny\n");
        assert_eq!(got[1]["metadata"]["name"], "b");
        assert!(objects("kind: X\n").is_err());
        assert_eq!(objects("").unwrap(), Vec::<Value>::new());
    }
}
