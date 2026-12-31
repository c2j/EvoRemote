//! Session state-package portability adapter.
//!
//! This module implements the three adapter obligations that PR#4 (docs/07,
//! "对实现的影响" item 3) left to the implementation and that round 6
//! (docs/10 §5.5, §5.3) re-confirmed as open gaps on a cross-host run:
//!
//! 1. **Path reference migration.** On import, every path reference inside the
//!    transcript (message text, reasoning, tool params, tool outputs) is either
//!    rewritten according to an explicit source→target workspace mapping, or
//!    kept verbatim *and* recorded in a structured report with the reason why
//!    it was not rewritten. Nothing is dropped silently. Reference
//!    classification ports the semantics of
//!    `experiments/p0/analyze_gap1d_paths.py`, so per-class counts stay
//!    comparable with the round-4/round-6 inventories (124 occurrences in
//!    round 6, all kept verbatim: docs/10 §5.5).
//! 2. **Import safety.** A session id that already exists in the target store
//!    is rejected before import instead of relying on the opencode CLI's
//!    silent rc=0 "Session already exists" no-op. `info.subpath` values are
//!    validated lexically: any resolution that escapes the target root is
//!    rejected (the multi-level `../` traversal that PR#4 observed being
//!    accepted verbatim must not pass unflagged).
//! 3. **Tool artifact carry.** The state package gains an artifact manifest
//!    (relative path + sha256 + size, no file content), and the import side
//!    rebuilds workspace artifacts by replaying the transcript's `write`/`edit`
//!    tool state, verifying each rebuilt file against the manifest hash.
//!    Entries that cannot be rebuilt (not derivable from the transcript, e.g.
//!    files created by shell commands — shell output is excluded from packages
//!    by policy — or hash mismatches) are reported as explicit `MISSING`
//!    entries, never guessed at.
//!
//! Policy boundary (unchanged from PR#4/docs/10 §5.2): the package never
//! contains `opencode.db*`, shell output, logs, or secrets. The manifest
//! carries no content at all, and rebuilt content comes only from the
//! transcript itself, which the caller is expected to have secret-scanned.
//!
//! Safety limits ([`PackagePolicy`]) bound package size, message count,
//! manifest size and rebuild volume, because a state package is untrusted
//! input: parsing and replay must fail loudly rather than consume a host.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Component, Path, PathBuf};

/// Upper bounds applied to every adapter entry point. Defaults are generous
/// for real model sessions (round 6: 33 KiB package, 18 messages, 5 artifacts)
/// while keeping untrusted input from exhausting memory or disk.
#[derive(Clone, Debug)]
pub struct PackagePolicy {
    /// Maximum serialized state-package JSON size in bytes.
    pub max_package_bytes: usize,
    /// Maximum serialized artifact-manifest JSON size in bytes.
    pub max_manifest_bytes: usize,
    /// Maximum number of messages in a package.
    pub max_messages: usize,
    /// Maximum number of entries in an artifact manifest.
    pub max_artifact_entries: usize,
    /// Maximum size of a single artifact file.
    pub max_artifact_bytes: u64,
    /// Maximum total bytes the rebuild step may write into the target workspace.
    pub max_total_rebuild_bytes: u64,
    /// Maximum length of an `info.subpath` value.
    pub max_subpath_bytes: usize,
}

impl Default for PackagePolicy {
    fn default() -> Self {
        Self {
            max_package_bytes: 64 * 1024 * 1024,
            max_manifest_bytes: 16 * 1024 * 1024,
            max_messages: 4_096,
            max_artifact_entries: 4_096,
            max_artifact_bytes: 16 * 1024 * 1024,
            max_total_rebuild_bytes: 256 * 1024 * 1024,
            max_subpath_bytes: 4_096,
        }
    }
}

/// Errors raised by the adapter. Every variant is a loud, typed rejection —
/// the adapter never falls back to a silent best-effort behaviour.
#[derive(Debug)]
pub enum AdapterError {
    Io(std::io::Error),
    /// The state package violates a policy cap or is not shaped like an
    /// opencode export.
    Package(String),
    /// The package's session id already exists in the target store.
    SessionExists(String),
    /// A manifest or transcript path is illegal (absolute, traversal,
    /// deny-listed, or otherwise unsafe to carry out).
    IllegalPath { path: String, reason: String },
    /// `info.subpath` resolves outside the target root.
    SubpathEscapesRoot { subpath: String, root: String },
    /// `info.subpath` is not a usable relative location.
    SubpathInvalid { subpath: String, reason: String },
    /// The workspace violates the state-package policy during manifest build
    /// (deny-listed file, unreadable entry, size cap exceeded), or a parsed
    /// manifest is malformed.
    Manifest(String),
}

impl AdapterError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Io(_) => "io",
            Self::Package(_) => "package_invalid",
            Self::SessionExists(_) => "session_exists",
            Self::IllegalPath { .. } => "illegal_path",
            Self::SubpathEscapesRoot { .. } => "subpath_escapes_root",
            Self::SubpathInvalid { .. } => "subpath_invalid",
            Self::Manifest(_) => "manifest_invalid",
        }
    }
}

impl fmt::Display for AdapterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "adapter io: {error}"),
            Self::Package(reason) => write!(f, "state package invalid: {reason}"),
            Self::SessionExists(id) => {
                write!(f, "session {id} already exists in the target store; refusing silent overwrite")
            }
            Self::IllegalPath { path, reason } => {
                write!(f, "illegal path {path:?}: {reason}")
            }
            Self::SubpathEscapesRoot { subpath, root } => write!(
                f,
                "info.subpath {subpath:?} resolves outside the target root {root:?}; rejecting import"
            ),
            Self::SubpathInvalid { subpath, reason } => {
                write!(f, "info.subpath {subpath:?} invalid: {reason}")
            }
            Self::Manifest(reason) => write!(f, "artifact manifest invalid: {reason}"),
        }
    }
}

impl std::error::Error for AdapterError {}
impl From<std::io::Error> for AdapterError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

// ---------------------------------------------------------------------------
// sha256 helper
// ---------------------------------------------------------------------------

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

// ---------------------------------------------------------------------------
// Artifact manifest (source side)
// ---------------------------------------------------------------------------

/// One carried artifact: workspace-relative path plus content identity. The
/// manifest intentionally carries no content bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactEntry {
    /// Workspace-relative, normalized (`/`-separated, no `.`/`..` components).
    pub path: String,
    pub sha256: String,
    pub bytes: u64,
}

/// Entries the manifest build refused to carry, with the reason. Recorded
/// explicitly instead of being dropped silently.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkippedEntry {
    pub path: String,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ArtifactManifest {
    pub schema_version: u32,
    pub source_root: String,
    pub entries: Vec<ArtifactEntry>,
    pub skipped: Vec<SkippedEntry>,
}

/// Deserialization mirror used by [`ArtifactManifest::parse`]; unknown fields
/// are rejected so a newer schema never silently loses meaning.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestWire {
    schema_version: u32,
    source_root: String,
    entries: Vec<ArtifactEntry>,
    skipped: Vec<SkippedEntry>,
}

pub const ARTIFACT_MANIFEST_SCHEMA_VERSION: u32 = 1;

/// Files that must never enter a state package: the docs/07 policy forbids
/// every `opencode.db*` file (main database, WAL/SHM, journals, and any
/// future companion), matched by prefix rather than a fixed shortlist.
const PACKAGE_DENYLIST_PREFIX: &str = "opencode.db";

fn is_denylisted(file_name: &str) -> bool {
    file_name.starts_with(PACKAGE_DENYLIST_PREFIX)
}

fn entry_file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn normalize_relative_path(raw: &str) -> Result<PathBuf, String> {
    let path = Path::new(raw);
    if path.is_absolute() {
        return Err("absolute path".into());
    }
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => {
                let part = part.to_string_lossy();
                if part.is_empty() {
                    return Err("empty path component".into());
                }
                normalized.push(part.into_owned());
            }
            Component::CurDir => {}
            other => return Err(format!("illegal path component {other:?}")),
        }
    }
    if normalized.as_os_str().is_empty() {
        return Err("empty path".into());
    }
    Ok(normalized)
}

impl ArtifactManifest {
    /// Parses a manifest produced by [`build_artifact_manifest`] as
    /// untrusted input under `policy`: manifest size, entry count, per-entry
    /// byte cap, unknown fields (top-level, entries and skipped), schema
    /// version, path legality, hash shape and the `opencode.db*` denylist are
    /// all enforced here. A manifest that violates any rule is rejected
    /// loudly, never trimmed or silently accepted.
    pub fn parse(bytes: &[u8], policy: &PackagePolicy) -> Result<Self, AdapterError> {
        if bytes.len() > policy.max_manifest_bytes {
            return Err(AdapterError::Manifest(format!(
                "manifest is {} bytes, above the {} byte cap",
                bytes.len(),
                policy.max_manifest_bytes
            )));
        }
        let wire: ManifestWire = serde_json::from_slice(bytes)
            .map_err(|error| AdapterError::Manifest(error.to_string()))?;
        let manifest = ArtifactManifest {
            schema_version: wire.schema_version,
            source_root: wire.source_root,
            entries: wire.entries,
            skipped: wire.skipped,
        };
        if manifest.schema_version != ARTIFACT_MANIFEST_SCHEMA_VERSION {
            return Err(AdapterError::Manifest(format!(
                "unsupported manifest schema_version {}",
                manifest.schema_version
            )));
        }
        if manifest.entries.len() > policy.max_artifact_entries {
            return Err(AdapterError::Manifest(format!(
                "manifest has {} entries, above the {} entry cap",
                manifest.entries.len(),
                policy.max_artifact_entries
            )));
        }
        if manifest.skipped.len() > policy.max_artifact_entries {
            return Err(AdapterError::Manifest(format!(
                "manifest has {} skipped entries, above the {} entry cap",
                manifest.skipped.len(),
                policy.max_artifact_entries
            )));
        }
        for entry in &manifest.entries {
            if let Err(reason) = normalize_relative_path(&entry.path) {
                return Err(AdapterError::Manifest(format!(
                    "entry path {:?} is illegal: {reason}",
                    entry.path
                )));
            }
            if is_denylisted(entry_file_name(&entry.path)) {
                return Err(AdapterError::Manifest(format!(
                    "entry path {:?} matches the state-package denylist (opencode.db*)",
                    entry.path
                )));
            }
            if entry.bytes > policy.max_artifact_bytes {
                return Err(AdapterError::Manifest(format!(
                    "entry path {:?} is {} bytes, above the {} byte artifact cap",
                    entry.path, entry.bytes, policy.max_artifact_bytes
                )));
            }
            if entry.sha256.len() != 64 || !entry.sha256.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(AdapterError::Manifest(format!(
                    "entry path {:?} has a malformed sha256",
                    entry.path
                )));
            }
        }
        for skipped in &manifest.skipped {
            if let Err(reason) = normalize_relative_path(&skipped.path) {
                return Err(AdapterError::Manifest(format!(
                    "skipped path {:?} is illegal: {reason}",
                    skipped.path
                )));
            }
        }
        Ok(manifest)
    }

    pub fn to_json_pretty(&self) -> Result<String, AdapterError> {
        serde_json::to_string_pretty(self)
            .map_err(|error| AdapterError::Manifest(error.to_string()))
    }

    pub fn get(&self, path: &str) -> Option<&ArtifactEntry> {
        self.entries.iter().find(|entry| entry.path == path)
    }
}

/// Builds the artifact manifest for a source workspace: every regular file,
/// sorted by path, with sha256 and size. Symlinks are recorded as explicit
/// skips (they are not followed, so package contents stay inside the
/// workspace). Policy violations (`opencode.db*`, oversized files, unreadable
/// entries) are hard errors, not silent omissions.
pub fn build_artifact_manifest(
    workspace: &Path,
    policy: &PackagePolicy,
) -> Result<ArtifactManifest, AdapterError> {
    let mut entries = Vec::new();
    let mut skipped = Vec::new();
    let mut stack = vec![workspace.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let reader = std::fs::read_dir(&dir)
            .map_err(|error| AdapterError::Manifest(format!("{}: {error}", dir.display())))?;
        for item in reader {
            let item = item
                .map_err(|error| AdapterError::Manifest(format!("{}: {error}", dir.display())))?;
            let path = item.path();
            let file_type = item
                .file_type()
                .map_err(|error| AdapterError::Manifest(format!("{}: {error}", path.display())))?;
            let relative = path
                .strip_prefix(workspace)
                .map_err(|_| AdapterError::Manifest("entry escaped workspace".into()))?;
            let relative_display = relative.to_string_lossy().replace('\\', "/");
            if file_type.is_symlink() {
                skipped.push(SkippedEntry {
                    path: relative_display,
                    reason: "symlink not followed".into(),
                });
                continue;
            }
            if file_type.is_dir() {
                stack.push(path);
                continue;
            }
            let file_name = path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default();
            if is_denylisted(&file_name) {
                return Err(AdapterError::Manifest(format!(
                    "{} matches the state-package denylist ({file_name}); refusing to carry it",
                    path.display()
                )));
            }
            let metadata = std::fs::metadata(&path).map_err(|error| {
                AdapterError::Manifest(format!("{}: {error}", path.display()))
            })?;
            let size = metadata.len();
            if size > policy.max_artifact_bytes {
                return Err(AdapterError::Manifest(format!(
                    "{} is {} bytes, above the {} byte artifact cap",
                    path.display(),
                    size,
                    policy.max_artifact_bytes
                )));
            }
            let bytes = std::fs::read(&path).map_err(|error| {
                AdapterError::Manifest(format!("{}: {error}", path.display()))
            })?;
            entries.push(ArtifactEntry {
                path: relative_display,
                sha256: sha256_hex(&bytes),
                bytes: size,
            });
            if entries.len() > policy.max_artifact_entries {
                return Err(AdapterError::Manifest(format!(
                    "workspace has more than {} artifacts",
                    policy.max_artifact_entries
                )));
            }
        }
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    skipped.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(ArtifactManifest {
        schema_version: ARTIFACT_MANIFEST_SCHEMA_VERSION,
        source_root: workspace.to_string_lossy().into_owned(),
        entries,
        skipped,
    })
}

// ---------------------------------------------------------------------------
// State package parsing and import-safety checks
// ---------------------------------------------------------------------------

/// Parses a state package (the `opencode session export` JSON, optionally the
/// `{"data": …}` API envelope) with policy caps applied.
pub fn parse_package(bytes: &[u8], policy: &PackagePolicy) -> Result<Value, AdapterError> {
    if bytes.len() > policy.max_package_bytes {
        return Err(AdapterError::Package(format!(
            "package is {} bytes, above the {} byte cap",
            bytes.len(),
            policy.max_package_bytes
        )));
    }
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|error| AdapterError::Package(format!("not valid JSON: {error}")))?;
    let document = value.get("data").unwrap_or(&value);
    let messages = document
        .get("messages")
        .ok_or_else(|| AdapterError::Package("missing messages".into()))?;
    let messages = messages
        .as_array()
        .ok_or_else(|| AdapterError::Package("messages is not an array".into()))?;
    if messages.len() > policy.max_messages {
        return Err(AdapterError::Package(format!(
            "package has {} messages, above the {} cap",
            messages.len(),
            policy.max_messages
        )));
    }
    if package_session_id(&value).is_none() {
        return Err(AdapterError::Package("missing info.id".into()));
    }
    Ok(value)
}

/// The session id a package would import under (`info.id`, unwrapping the
/// optional `data` envelope).
pub fn package_session_id(package: &Value) -> Option<&str> {
    let document = package.get("data").unwrap_or(package);
    document
        .get("info")
        .and_then(|info| info.get("id"))
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
}

/// Import-safety check 1: the package's session id must not already exist in
/// the target store. The opencode CLI itself answers a duplicate import with
/// rc=0 and a "Session already exists" line — a silent no-op that a driver
/// can misread as success; this check turns that case into a typed rejection
/// before any import runs.
pub fn ensure_session_is_new(
    package: &Value,
    existing_session_ids: &[String],
) -> Result<(), AdapterError> {
    let id = package_session_id(package)
        .ok_or_else(|| AdapterError::Package("missing info.id".into()))?;
    if existing_session_ids.iter().any(|existing| existing == id) {
        return Err(AdapterError::SessionExists(id.to_owned()));
    }
    Ok(())
}

/// Import-safety check 2 applied to a parsed package: when `info.subpath` is
/// present it must be a legal in-bounds relative location under `root`.
/// Absent/null subpath is allowed (returns `Ok(None)`); a non-string value is
/// rejected. The CLI import-check calls this so the check is not merely
/// available in the library but actually enforced before migration/import.
pub fn validate_package_subpath(
    package: &Value,
    root: &Path,
    policy: &PackagePolicy,
) -> Result<Option<SubpathValidation>, AdapterError> {
    let document = package.get("data").unwrap_or(package);
    let info = document.get("info");
    let subpath = match info.and_then(|info| info.get("subpath")) {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::String(subpath)) => subpath.clone(),
        Some(other) => {
            return Err(AdapterError::SubpathInvalid {
                subpath: other.to_string(),
                reason: "not a string".into(),
            });
        }
    };
    validate_subpath(root, &subpath, policy).map(Some)
}

/// Import-safety check 2: validate an `info.subpath` value against the target
/// root. Returns the normalized workspace-relative location. A subpath whose
/// resolution escapes the root — including the multi-level `../` traversals
/// PR#4 observed being accepted verbatim — is rejected. In-bounds `..` hops
/// are allowed but reported through [`SubpathValidation::traversal_hops`].
#[derive(Debug)]
pub struct SubpathValidation {
    /// Normalized, root-relative location (`/`-separated).
    pub normalized: String,
    /// Number of `..` hops present (0 for a clean relative subpath).
    pub traversal_hops: usize,
}

pub fn validate_subpath(
    root: &Path,
    subpath: &str,
    policy: &PackagePolicy,
) -> Result<SubpathValidation, AdapterError> {
    let root_display = root.to_string_lossy().into_owned();
    if subpath.is_empty() {
        return Err(AdapterError::SubpathInvalid {
            subpath: subpath.to_owned(),
            reason: "empty".into(),
        });
    }
    if subpath.len() > policy.max_subpath_bytes {
        return Err(AdapterError::SubpathInvalid {
            subpath: subpath.to_owned(),
            reason: format!("longer than {} bytes", policy.max_subpath_bytes),
        });
    }
    if Path::new(subpath).is_absolute() {
        return Err(AdapterError::SubpathEscapesRoot {
            subpath: subpath.to_owned(),
            root: root_display,
        });
    }
    let mut hops = 0usize;
    let mut normalized: Vec<&str> = Vec::new();
    for component in subpath.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                hops += 1;
                if normalized.pop().is_none() {
                    return Err(AdapterError::SubpathEscapesRoot {
                        subpath: subpath.to_owned(),
                        root: root_display,
                    });
                }
            }
            other => normalized.push(other),
        }
    }
    if normalized.is_empty() {
        return Err(AdapterError::SubpathInvalid {
            subpath: subpath.to_owned(),
            reason: "resolves to the root itself".into(),
        });
    }
    Ok(SubpathValidation {
        normalized: normalized.join("/"),
        traversal_hops: hops,
    })
}

// ---------------------------------------------------------------------------
// Path reference tokenizer (port of analyze_gap1d_paths.py semantics)
// ---------------------------------------------------------------------------

/// Reference classes, mirroring the round-6 inventory (`docs/10 §5.5`):
/// abs-source / abs-target / abs-other / rel / rel-traversal / bare-file / url.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PathClass {
    AbsSource,
    AbsTarget,
    AbsOther,
    Rel,
    RelTraversal,
    BareFile,
    Url,
}

const EXTENSIONS: &[&str] = &[
    "md", "json", "txt", "log", "sh", "py", "yaml", "yml", "toml", "cfg", "csv", "ts", "js", "ini",
];

fn is_word_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte >= 0x80
}

fn is_path_char(byte: u8) -> bool {
    is_word_char(byte) || byte == b'.' || byte == b'-' || byte == b'/'
}

/// Greedy run of `[\w.\-]` characters (segment characters of the analyzer's
/// regexes).
fn take_segment_run(text: &[u8], start: usize) -> usize {
    let mut end = start;
    while end < text.len() && (is_word_char(text[end]) || text[end] == b'.' || text[end] == b'-') {
        end += 1;
    }
    end
}

/// Greedy run of `[\w./\-]` characters (the traversal tail class).
fn take_path_run(text: &[u8], start: usize) -> usize {
    let mut end = start;
    while end < text.len() && is_path_char(text[end]) {
        end += 1;
    }
    end
}

/// Tries to match a known extension whose '.' sits at `dot`, followed by a
/// word boundary. Returns the match end on success.
fn extension_at(text: &[u8], dot: usize) -> Option<usize> {
    for extension in EXTENSIONS {
        let end = dot + 1 + extension.len();
        if text.len() < end || &text[dot + 1..end] != extension.as_bytes() {
            continue;
        }
        let boundary = match text.get(end) {
            None => true,
            Some(byte) => !is_word_char(*byte),
        };
        if boundary {
            return Some(end);
        }
    }
    None
}

/// Finds indices where the analyzer's lookbehind anchors hold: the preceding
/// character is not a word character, and (optionally) not a slash, dot, or
/// hyphen.
fn anchored_starts(text: &[u8], forbidden_slash: bool, forbidden_dot: bool) -> Vec<usize> {
    let mut starts = Vec::new();
    for index in 0..text.len() {
        let preceded_ok = index == 0
            || !(is_word_char(text[index - 1])
                || (forbidden_slash && text[index - 1] == b'/')
                || (forbidden_dot && (text[index - 1] == b'.' || text[index - 1] == b'-')));
        if preceded_ok {
            starts.push(index);
        }
    }
    starts
}

fn find_urls(text: &str) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(found) = text[at..].find("://") {
        let colon = at + found;
        let mut scheme_start = colon;
        while scheme_start > 0 && is_word_char(bytes[scheme_start - 1]) {
            scheme_start -= 1;
        }
        let scheme = &text[scheme_start..colon];
        let preceded_clean = scheme_start == 0
            || !(is_word_char(bytes[scheme_start - 1]) || bytes[scheme_start - 1] == b'/');
        if preceded_clean && matches!(scheme, "http" | "https" | "file") {
            let mut end = colon + 3;
            while end < bytes.len() {
                let byte = bytes[end];
                if byte.is_ascii_whitespace() || matches!(byte, b'"' | b'\'' | b'<' | b'>' | b')') {
                    break;
                }
                end += 1;
            }
            out.push((scheme_start, end));
            at = end;
        } else {
            at = colon + 3;
        }
    }
    out
}

/// The analyzer's TRAV_RE: `(?<![\w/])(?:\.\./)+[\w./\-]*`.
fn find_traversals(text: &str) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    for start in anchored_starts(bytes, true, false) {
        if !bytes[start..].starts_with(b"../") {
            continue;
        }
        let mut end = start;
        while bytes[end..].starts_with(b"../") {
            end += 3;
        }
        end = take_path_run(bytes, end);
        out.push((start, end));
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// The analyzer's ABS_RE: `(?:/(?!\.\.?(?:/|$))[\w.\-]+){2,}` — runs of at
/// least two `/segment` parts whose segments are not `.` or `..`.
fn find_absolute(text: &str) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] != b'/' {
            at += 1;
            continue;
        }
        let start = at;
        let mut end = at;
        let mut segments = 0;
        while end < bytes.len() && bytes[end] == b'/' {
            // Negative lookahead: the segment must not be exactly `.` or `..`
            // followed by `/` or end-of-text.
            let seg_start = end + 1;
            let seg_end = take_segment_run(bytes, seg_start);
            let segment = &text[seg_start..seg_end];
            let is_dot_like =
                segment == "." || segment == "..";
            let dot_followed_by_stop = is_dot_like
                && (seg_end == bytes.len() || bytes.get(seg_end) == Some(&b'/'));
            if seg_end == seg_start || dot_followed_by_stop {
                break;
            }
            end = seg_end;
            segments += 1;
        }
        if segments >= 2 {
            out.push((start, end));
            at = end;
        } else {
            at = start + 1;
        }
    }
    out
}

/// The analyzer's REL_RE with its backtracking semantics: at an anchored
/// start, a greedy path run ending in a known extension; the rightmost
/// extension dot with a word boundary wins.
fn find_relative(text: &str) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    for start in anchored_starts(bytes, true, false) {
        let run_end = take_path_run(bytes, start);
        let token = &text[start..run_end];
        if !token.contains('/') || token.starts_with("..") {
            continue;
        }
        let mut found = None;
        for (offset, _) in token.match_indices('.') {
            let dot = start + offset;
            if offset == 0 {
                continue;
            }
            if let Some(end) = extension_at(bytes, dot) {
                found = Some(end);
            }
        }
        if let Some(end) = found {
            out.push((start, end));
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// The analyzer's BARE_RE: `(?<![\w/.\-])[\w\-]+\.(?:EXTS)\b` — the name part
/// may not contain dots, slashes, or hyphens before it.
fn find_bare(text: &str) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    for start in anchored_starts(bytes, true, true) {
        let run_end = take_path_run(bytes, start);
        let token = &text[start..run_end];
        if token.contains('/') {
            continue;
        }
        let mut found = None;
        for (offset, _) in token.match_indices('.') {
            if offset == 0 {
                continue;
            }
            let name = &token[..offset];
            let name_legal = !name.is_empty()
                && name
                    .bytes()
                    .all(|byte| is_word_char(byte) || byte == b'-');
            if !name_legal {
                continue;
            }
            if let Some(end) = extension_at(bytes, start + offset) {
                found = Some(end);
            }
        }
        if let Some(end) = found {
            out.push((start, end));
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

fn mask(spans: &[(usize, usize)], text: &mut [u8]) {
    for (start, end) in spans {
        for byte in text[*start..*end].iter_mut() {
            *byte = b' ';
        }
    }
}

fn overlapping(spans: &[(usize, usize)]) -> Vec<(usize, usize)> {
    let mut kept = Vec::new();
    let mut last_end = 0usize;
    for (start, end) in spans {
        if *start >= last_end {
            kept.push((*start, *end));
            last_end = *end;
        }
    }
    kept
}

/// All path-like tokens of a string, in the analyzer's masking order:
/// URLs first, then traversals, absolute, relative, bare — each pass sees the
/// text with the previous passes' matches blanked, exactly like
/// `tokens_of` in analyze_gap1d_paths.py.
fn tokens_spanned(text: &str) -> Vec<(usize, usize, String, PathClass)> {
    let mut buffer = text.as_bytes().to_vec();
    let mut out = Vec::new();
    let urls = overlapping(&find_urls(text));
    for (start, end) in &urls {
        out.push((*start, *end, text[*start..*end].to_owned(), PathClass::Url));
    }
    mask(&urls, &mut buffer);
    for (find, class) in [
        (
            find_traversals as fn(&str) -> Vec<(usize, usize)>,
            PathClass::RelTraversal,
        ),
        (find_absolute, PathClass::AbsOther),
        (find_relative, PathClass::Rel),
        (find_bare, PathClass::BareFile),
    ] {
        let haystack = String::from_utf8_lossy(&buffer).into_owned();
        let spans = overlapping(&find(&haystack));
        for (start, end) in &spans {
            out.push((
                *start,
                *end,
                haystack[*start..*end].to_owned(),
                class,
            ));
        }
        mask(&spans, &mut buffer);
    }
    out
}

#[cfg(test)]
fn tokens_of(text: &str) -> Vec<(String, PathClass)> {
    tokens_spanned(text)
        .into_iter()
        .map(|(_, _, token, class)| (token, class))
        .collect()
}

// ---------------------------------------------------------------------------
// Path reference migration (import side)
// ---------------------------------------------------------------------------

/// Explicit source→target workspace mapping used by the migration.
#[derive(Clone, Debug)]
pub struct PathMapping {
    pub source_root: PathBuf,
    pub target_root: PathBuf,
}

/// What the migration decided to do with one occurrence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PathAction {
    /// Rewritten from the mapped source root to the target root.
    Rewritten,
    /// Absolute path that the mapping does not cover: kept verbatim, marked.
    KeptUnmappedAbsolute,
    /// Absolute path that already points at the target root: kept, marked.
    KeptAbsoluteTarget,
    /// Relative path that resolves to a manifest artifact: kept verbatim,
    /// marked as resolvable after artifact rebuild.
    KeptRelativeResolvable,
    /// Relative path with no matching artifact: kept verbatim, marked.
    KeptRelativeNoArtifact,
    /// Bare file name: ambiguous root, kept verbatim, marked.
    KeptBareAmbiguous,
    /// Traversal reference: kept verbatim, flagged.
    KeptTraversal,
    /// A path inside file content or an edit payload: never rewritten, because
    /// those strings are the byte-identity the artifact rebuild verifies.
    KeptDerivationString,
    /// URL, not a path reference: recorded, untouched, counted in the
    /// separate `urls` summary bucket.
    Url,
}

#[derive(Clone, Debug, Serialize)]
pub struct PathOccurrence {
    /// Index into `messages[]`.
    pub message: usize,
    pub message_id: String,
    /// Message type (user/assistant/…), when present.
    pub message_type: String,
    /// Index into the message's `content[]`, for assistant messages.
    pub part: Option<usize>,
    /// Analyzer role: narrative / reasoning / tool-param / embedded-content /
    /// tool-output.
    pub role: String,
    /// JSON field path inside the message (message-relative, e.g.
    /// `.content[0].state.input.path`).
    pub field: String,
    pub class: PathClass,
    pub action: PathAction,
    pub token: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rewritten_to: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct PathMigrationReport {
    pub mapping: PathMappingReport,
    pub summary: PathMigrationSummary,
    pub occurrences: Vec<PathOccurrence>,
}

#[derive(Debug, Serialize)]
pub struct PathMappingReport {
    pub source_root: String,
    pub target_root: String,
    /// Every spelling of the source root that is rewritten (longest first).
    pub matched_roots: Vec<String>,
}

#[derive(Debug, Default, Serialize)]
pub struct PathMigrationSummary {
    /// Path references found (URLs excluded, so comparable with the round-6
    /// inventory's 124).
    pub occurrences: usize,
    pub rewritten: usize,
    pub kept_unmapped_absolute: usize,
    pub kept_absolute_target: usize,
    pub kept_relative_resolvable: usize,
    pub kept_relative_no_artifact: usize,
    pub kept_bare_ambiguous: usize,
    pub kept_traversal: usize,
    pub kept_derivation_strings: usize,
    pub urls: usize,
}

/// Rewrites the source-root references of a parsed package in place and
/// returns the structured report of every occurrence.
///
/// Rewrites apply to every string leaf under `messages[]` except the
/// derivation-critical strings (`state.input.content`, `oldString`,
/// `newString`): those are the byte-identity the artifact rebuild verifies,
/// so a path inside file content is kept verbatim and recorded as
/// [`PathAction::KeptDerivationString`] instead of being rewritten.
/// `info.*` is intentionally left to the opencode import (it rewrites
/// `info.location.directory` and replaces `projectID` itself; docs/10 §5.5).
pub fn migrate_path_references(
    package: &mut Value,
    mapping: &PathMapping,
    manifest: &ArtifactManifest,
) -> Result<PathMigrationReport, AdapterError> {
    let source_root_text = normalize_mapping_root(&mapping.source_root, "source_root")?;
    let target_root_text = normalize_mapping_root(&mapping.target_root, "target_root")?;
    let matched_roots = root_alias_set(&mapping.source_root)?;
    let mut report = PathMigrationReport {
        mapping: PathMappingReport {
            source_root: source_root_text,
            target_root: target_root_text.clone(),
            matched_roots: matched_roots.clone(),
        },
        summary: PathMigrationSummary::default(),
        occurrences: Vec::new(),
    };

    let document = match package.get_mut("data") {
        Some(data) => data,
        None => package,
    };
    let messages = document
        .get_mut("messages")
        .ok_or_else(|| AdapterError::Package("missing messages".into()))?;
    let Value::Array(messages) = messages else {
        return Err(AdapterError::Package("messages is not an array".into()));
    };
    for (message_index, message) in messages.iter_mut().enumerate() {
        let message_id = message
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let message_type = message
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        migrate_message(
            message,
            message_index,
            &message_id,
            &message_type,
            &matched_roots,
            &target_root_text,
            manifest,
            &mut report,
        )?;
    }
    let summary = &mut report.summary;
    summary.occurrences = summary.rewritten
        + summary.kept_unmapped_absolute
        + summary.kept_absolute_target
        + summary.kept_relative_resolvable
        + summary.kept_relative_no_artifact
        + summary.kept_bare_ambiguous
        + summary.kept_traversal
        + summary.kept_derivation_strings;
    Ok(report)
}

#[allow(clippy::too_many_arguments)]
fn migrate_message(
    message: &mut Value,
    message_index: usize,
    message_id: &str,
    message_type: &str,
    matched_roots: &[String],
    target_root: &str,
    manifest: &ArtifactManifest,
    report: &mut PathMigrationReport,
) -> Result<(), AdapterError> {
    let Some(object) = message.as_object_mut() else {
        return Ok(());
    };
    // The message-level `type` is the default part type for leaves that are
    // not inside a typed content part.
    let default_part_type = object
        .get("type")
        .and_then(Value::as_str)
        .map(|s| s.to_owned());
    for (key, value) in object.iter_mut() {
        let part_type = if key == "content" { None } else { default_part_type.clone() };
        migrate_value(
            value,
            format!(".{key}"),
            part_type,
            None,
            message_index,
            message_id,
            message_type,
            matched_roots,
            target_root,
            manifest,
            report,
        )?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn migrate_value(
    node: &mut Value,
    field: String,
    part_type: Option<String>,
    part: Option<usize>,
    message_index: usize,
    message_id: &str,
    message_type: &str,
    matched_roots: &[String],
    target_root: &str,
    manifest: &ArtifactManifest,
    report: &mut PathMigrationReport,
) -> Result<(), AdapterError> {
    match node {
        Value::String(text) => {
            let before = text.clone();
            let derivation = is_derivation_string(&field);
            let role = role_of(&field, part_type.as_deref());
            let mut edits: Vec<(usize, usize, String)> = Vec::new();
            // Classification and rewriting share one boundary-aware rule:
            // a token is a source-root reference only when the root is a
            // path-segment prefix (`root` alone or `root/...`), never a raw
            // substring match (`/tmp/src-a2` is not under `/tmp/src-a`).
            // URLs are a single token span and are never rewritten.
            for (start, end, token, class) in tokens_spanned(&before) {
                let matched_source = matched_roots
                    .iter()
                    .find(|root| matches_path_root(&token, root));
                let contains_target = matches_path_root(&token, target_root);
                let (class, action, rewritten_to) = if !derivation {
                    match class {
                        PathClass::Url => (class, PathAction::Url, None),
                        PathClass::RelTraversal => (class, PathAction::KeptTraversal, None),
                        PathClass::AbsOther | PathClass::AbsSource | PathClass::AbsTarget => {
                            if let Some(root) = matched_source {
                                let rewritten = format!("{target_root}{}", &token[root.len()..]);
                                (
                                    PathClass::AbsSource,
                                    PathAction::Rewritten,
                                    Some(rewritten),
                                )
                            } else if contains_target {
                                (PathClass::AbsTarget, PathAction::KeptAbsoluteTarget, None)
                            } else {
                                (PathClass::AbsOther, PathAction::KeptUnmappedAbsolute, None)
                            }
                        }
                        PathClass::Rel => {
                            let resolved = normalize_relative_path(&token)
                                .map(|path| path.to_string_lossy().replace('\\', "/"))
                                .unwrap_or_else(|_| token.clone());
                            if manifest.get(&resolved).is_some() {
                                (class, PathAction::KeptRelativeResolvable, None)
                            } else {
                                (class, PathAction::KeptRelativeNoArtifact, None)
                            }
                        }
                        PathClass::BareFile => (class, PathAction::KeptBareAmbiguous, None),
                    }
                } else {
                    let class = match class {
                        PathClass::AbsOther | PathClass::AbsSource | PathClass::AbsTarget => {
                            if matched_source.is_some() {
                                PathClass::AbsSource
                            } else if contains_target {
                                PathClass::AbsTarget
                            } else {
                                PathClass::AbsOther
                            }
                        }
                        other => other,
                    };
                    (class, PathAction::KeptDerivationString, None)
                };
                if let (PathAction::Rewritten, Some(rewritten)) = (action, rewritten_to.as_ref()) {
                    edits.push((start, end, rewritten.clone()));
                }
                match action {
                    PathAction::Url => report.summary.urls += 1,
                    PathAction::Rewritten => report.summary.rewritten += 1,
                    PathAction::KeptUnmappedAbsolute => {
                        report.summary.kept_unmapped_absolute += 1
                    }
                    PathAction::KeptAbsoluteTarget => report.summary.kept_absolute_target += 1,
                    PathAction::KeptRelativeResolvable => {
                        report.summary.kept_relative_resolvable += 1
                    }
                    PathAction::KeptRelativeNoArtifact => {
                        report.summary.kept_relative_no_artifact += 1
                    }
                    PathAction::KeptBareAmbiguous => report.summary.kept_bare_ambiguous += 1,
                    PathAction::KeptTraversal => report.summary.kept_traversal += 1,
                    PathAction::KeptDerivationString => {
                        report.summary.kept_derivation_strings += 1
                    }
                }
                report.occurrences.push(PathOccurrence {
                    message: message_index,
                    message_id: message_id.to_owned(),
                    message_type: message_type.to_owned(),
                    part,
                    role: role.clone(),
                    field: field.clone(),
                    class,
                    action,
                    token,
                    rewritten_to,
                });
            }
            if !edits.is_empty() {
                edits.sort_by_key(|(start, _, _)| *start);
                let mut after = String::with_capacity(before.len());
                let mut last = 0usize;
                for (start, end, rewritten) in edits {
                    if start < last {
                        continue;
                    }
                    after.push_str(&before[last..start]);
                    after.push_str(&rewritten);
                    last = end;
                }
                after.push_str(&before[last..]);
                if after != before {
                    *text = after;
                }
            }
            Ok(())
        }
        Value::Object(map) => {
            let inner_type = map
                .get("type")
                .and_then(Value::as_str)
                .map(|s| s.to_owned());
            let part_type = inner_type.or(part_type);
            for (key, value) in map.iter_mut() {
                let child_field = format!("{field}.{key}");
                let child_part = part.or(part_index_of(&child_field));
                migrate_value(
                    value,
                    child_field,
                    part_type.clone(),
                    child_part,
                    message_index,
                    message_id,
                    message_type,
                    matched_roots,
                    target_root,
                    manifest,
                    report,
                )?;
            }
            Ok(())
        }
        Value::Array(items) => {
            for (index, value) in items.iter_mut().enumerate() {
                migrate_value(
                    value,
                    format!("{field}[{index}]"),
                    part_type.clone(),
                    part,
                    message_index,
                    message_id,
                    message_type,
                    matched_roots,
                    target_root,
                    manifest,
                    report,
                )?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn part_index_of(field: &str) -> Option<usize> {
    let marker = ".content[";
    let at = field.find(marker)?;
    let rest = &field[at + marker.len()..];
    let end = rest.find(']')?;
    rest[..end].parse::<usize>().ok()
}

fn role_of(field: &str, part_type: Option<&str>) -> String {
    if field.contains(".state.input.") {
        let name = field
            .rsplit(".state.input.")
            .next()
            .unwrap_or_default()
            .to_owned();
        if name == "content" {
            return "embedded-content".into();
        }
        return "tool-param".into();
    }
    if field.contains(".state.") {
        return "tool-output".into();
    }
    if part_type == Some("reasoning") {
        return "reasoning".into();
    }
    "narrative".into()
}

/// The strings whose bytes are verified by the artifact rebuild: write file
/// content and edit payloads. Rewriting them would break the hash identity
/// between transcript, rebuilt files and manifest.
fn is_derivation_string(field: &str) -> bool {
    field.ends_with(".state.input.content")
        || field.ends_with(".state.input.oldString")
        || field.ends_with(".state.input.newString")
}

/// A mapping root must be a non-empty, absolute, non-`/` path. An empty or
/// relative root would turn boundary matching into nonsense (every token or a
/// substring of every token); the filesystem root would rewrite everything,
/// so both are rejected loudly before migration starts.
fn normalize_mapping_root(root: &Path, role: &str) -> Result<String, AdapterError> {
    let text = root.to_string_lossy();
    if text.is_empty() {
        return Err(AdapterError::IllegalPath {
            path: text.into_owned(),
            reason: format!("{role} must not be empty"),
        });
    }
    if !root.is_absolute() {
        return Err(AdapterError::IllegalPath {
            path: text.into_owned(),
            reason: format!("{role} must be absolute"),
        });
    }
    let trimmed = text.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(AdapterError::IllegalPath {
            path: text.into_owned(),
            reason: format!("{role} must not be the filesystem root"),
        });
    }
    Ok(trimmed.to_owned())
}

/// Boundary-aware path-root match: equal to the root, or starts with the root
/// immediately followed by a `/` path separator. This eliminates prefix
/// collisions such as `/tmp/src-a` matching `/tmp/src-a2`.
fn matches_path_root(token: &str, root: &str) -> bool {
    token.starts_with(root)
        && (token.len() == root.len() || token.as_bytes().get(root.len()) == Some(&b'/'))
}

/// Every spelling of `root` that may appear in a transcript: the literal root
/// plus the macOS `/tmp` ↔ `/private/tmp` aliases, longest first.
fn root_alias_set(root: &Path) -> Result<Vec<String>, AdapterError> {
    let literal = normalize_mapping_root(root, "source_root")?;
    let mut set = vec![literal.clone()];
    if let Some(rest) = literal.strip_prefix("/private/tmp/") {
        set.push(format!("/tmp/{rest}"));
    } else if let Some(rest) = literal.strip_prefix("/tmp/") {
        set.push(format!("/private/tmp/{rest}"));
    }
    set.sort_by_key(|item| std::cmp::Reverse(item.len()));
    set.dedup();
    Ok(set)
}

// ---------------------------------------------------------------------------
// Artifact rebuild (import side)
// ---------------------------------------------------------------------------

/// Outcome of rebuilding one manifest entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum RebuildOutcome {
    /// Rebuilt from transcript tool state and hash-verified against the
    /// manifest entry; written into the target workspace.
    Rebuilt {
        path: String,
        sha256: String,
        bytes: u64,
    },
    /// Not rebuilt. `reason` says why; nothing was written.
    Missing { path: String, reason: String },
}

#[derive(Debug, Serialize)]
pub struct RebuildReport {
    pub workspace: String,
    pub rebuilt: usize,
    pub missing: usize,
    pub total_bytes: u64,
    pub entries: Vec<RebuildOutcome>,
}

#[derive(Default)]
struct Derivation {
    contents: BTreeMap<String, String>,
    errors: BTreeMap<String, String>,
}

/// Replays the transcript's completed `write`/`edit` tool state in message
/// order to derive the final content of every workspace file the transcript
/// touched. Paths are normalized; absolute paths are only accepted under the
/// (already migrated) target root; traversal into `..` is refused and poisons
/// the path. Shell and other tools contribute nothing — files they created are
/// the canonical "not derivable" MISSING case.
fn derive_final_contents(
    package: &Value,
    target_root: &Path,
) -> Result<Derivation, AdapterError> {
    let document = package.get("data").unwrap_or(package);
    let messages = document
        .get("messages")
        .and_then(Value::as_array)
        .ok_or_else(|| AdapterError::Package("missing messages".into()))?;
    let mut derivation = Derivation::default();
    for message in messages {
        let Some(content) = message.get("content").and_then(Value::as_array) else {
            continue;
        };
        for part in content {
            let Some(state) = part.get("state") else {
                continue;
            };
            if state.get("status").and_then(Value::as_str) != Some("completed") {
                continue;
            }
            let name = part.get("name").and_then(Value::as_str).unwrap_or_default();
            let input = state.get("input");
            let raw_path = input
                .and_then(|input| input.get("path"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            if raw_path.is_empty() {
                continue;
            }
            let relative = match normalize_relative_path(raw_path) {
                Ok(path) => path,
                Err(reason) => {
                    if Path::new(raw_path).is_absolute() {
                        match Path::new(raw_path)
                            .strip_prefix(target_root)
                            .ok()
                            .filter(|rest| !rest.as_os_str().is_empty())
                        {
                            Some(rest) => rest.to_path_buf(),
                            None => {
                                derivation.errors.insert(
                                    raw_path.to_owned(),
                                    "absolute path outside the target workspace".into(),
                                );
                                continue;
                            }
                        }
                    } else {
                        derivation
                            .errors
                            .insert(raw_path.to_owned(), format!("illegal path: {reason}"));
                        continue;
                    }
                }
            };
            let key = relative.to_string_lossy().replace('\\', "/");
            match name {
                "write" => {
                    if derivation.errors.contains_key(&key) {
                        continue;
                    }
                    match input
                        .and_then(|input| input.get("content"))
                        .and_then(Value::as_str)
                    {
                        Some(content) => {
                            derivation.contents.insert(key, content.to_owned());
                        }
                        None => {
                            derivation
                                .errors
                                .entry(key)
                                .or_insert_with(|| "write without content".into());
                        }
                    }
                }
                "edit" => {
                    if derivation.errors.contains_key(&key) {
                        continue;
                    }
                    let old_string = input
                        .and_then(|input| input.get("oldString"))
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    let new_string = input
                        .and_then(|input| input.get("newString"))
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    if old_string.is_empty() {
                        derivation
                            .errors
                            .insert(key.clone(), "edit without oldString".into());
                        continue;
                    }
                    match derivation.contents.get_mut(&key) {
                        Some(current) => {
                            if let Some(at) = current.find(old_string) {
                                current.replace_range(at..at + old_string.len(), new_string);
                            } else {
                                derivation.errors.insert(
                                    key.clone(),
                                    "edit oldString not present in derived content".into(),
                                );
                            }
                        }
                        None => {
                            derivation.errors.insert(
                                key,
                                "edit before any derived content (file may be shell-created)"
                                    .into(),
                            );
                        }
                    }
                }
                _ => {}
            }
        }
    }
    Ok(derivation)
}

/// Rebuilds the manifest artifacts of a migrated package into the target
/// workspace. Content comes only from the transcript replay; every rebuilt
/// file is verified against the manifest sha256 before being written, and a
/// post-write containment check confirms the file landed inside the
/// workspace. Entries that cannot be derived, whose derived bytes do not
/// match the manifest, or whose write fails are reported as explicit MISSING
/// entries — nothing is written unverified.
pub fn rebuild_artifacts(
    package: &Value,
    manifest: &ArtifactManifest,
    target_workspace: &Path,
    policy: &PackagePolicy,
) -> Result<RebuildReport, AdapterError> {
    if manifest.entries.len() > policy.max_artifact_entries {
        return Err(AdapterError::Manifest(format!(
            "manifest has {} entries, above the {} entry cap",
            manifest.entries.len(),
            policy.max_artifact_entries
        )));
    }
    let target_root_text = target_workspace.to_string_lossy().into_owned();
    let derivation = derive_final_contents(package, target_workspace)?;
    let mut entries = Vec::new();
    let mut rebuilt = 0usize;
    let mut missing = 0usize;
    let mut total_bytes = 0u64;
    for entry in &manifest.entries {
        // Policy caps are enforced here too, not only at parse time: a
        // programmatically constructed manifest cannot bypass them.
        let policy_failure = if is_denylisted(entry_file_name(&entry.path)) {
            Some(format!(
                "manifest entry {:?} matches the state-package denylist (opencode.db*); refusing to rebuild",
                entry.path
            ))
        } else if entry.bytes > policy.max_artifact_bytes {
            Some(format!(
                "manifest entry {:?} is {} bytes, above the {} byte artifact cap; refusing to rebuild",
                entry.path, entry.bytes, policy.max_artifact_bytes
            ))
        } else {
            None
        };
        let failure = if let Some(reason) = policy_failure {
            Some(reason)
        } else if let Some(error) = derivation.errors.get(&entry.path) {
            Some(format!("not rebuildable: {error}"))
        } else {
            match derivation.contents.get(&entry.path) {
                None => Some(
                    "not derivable from transcript (created by a non-write/edit tool, or tool state incomplete)"
                        .to_owned(),
                ),
                Some(content) => {
                    let bytes = content.as_bytes();
                    let digest = sha256_hex(bytes);
                    if digest != entry.sha256 {
                        Some(format!(
                            "derived content sha256 {digest} does not match manifest {}",
                            entry.sha256
                        ))
                    } else if bytes.len() as u64 != entry.bytes {
                        Some(format!(
                            "derived content is {} bytes, manifest records {}",
                            bytes.len(),
                            entry.bytes
                        ))
                    } else {
                        None
                    }
                }
            }
        };
        let Some(reason) = failure else {
            let content = &derivation.contents[&entry.path];
            let bytes = content.as_bytes();
            if total_bytes + bytes.len() as u64 > policy.max_total_rebuild_bytes {
                entries.push(RebuildOutcome::Missing {
                    path: entry.path.clone(),
                    reason: format!(
                        "rebuild would exceed the {} byte total cap",
                        policy.max_total_rebuild_bytes
                    ),
                });
                missing += 1;
                continue;
            }
            match write_contained(target_workspace, &entry.path, bytes) {
                Ok(()) => {
                    total_bytes += bytes.len() as u64;
                    rebuilt += 1;
                    entries.push(RebuildOutcome::Rebuilt {
                        path: entry.path.clone(),
                        sha256: entry.sha256.clone(),
                        bytes: entry.bytes,
                    });
                }
                Err(error) => {
                    entries.push(RebuildOutcome::Missing {
                        path: entry.path.clone(),
                        reason: format!(
                            "write failed and the destination was left unchanged: {error}"
                        ),
                    });
                    missing += 1;
                }
            }
            continue;
        };
        entries.push(RebuildOutcome::Missing {
            path: entry.path.clone(),
            reason,
        });
        missing += 1;
    }
    Ok(RebuildReport {
        workspace: target_root_text,
        rebuilt,
        missing,
        total_bytes,
        entries,
    })
}

/// Writes `bytes` to `workspace/<relative>` without ever following a symlink
/// in the destination path. On Unix the write is anchored to directory file
/// descriptors opened with `O_NOFOLLOW|O_DIRECTORY`, the destination file is
/// checked with `fstatat(AT_SYMLINK_NOFOLLOW)`, content goes to a fresh
/// `O_CREAT|O_EXCL|O_NOFOLLOW` temp file in the same directory and is moved
/// into place with `renameat` (which replaces a directory entry and never
/// follows a symlink). A final canonical-path check confirms containment. On
/// any failure the temp file is removed and the destination is untouched —
/// no write happens through a symlinked destination or parent directory.
#[cfg(unix)]
pub(crate) fn write_contained(workspace: &Path, relative: &str, bytes: &[u8]) -> Result<(), AdapterError> {
    use std::ffi::{CString, OsStr};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    let error = |reason: String| AdapterError::Io(std::io::Error::other(reason));
    let normalized = normalize_relative_path(relative)
        .map_err(|reason| error(format!("{relative:?}: {reason}")))?;
    let canonical_workspace = std::fs::canonicalize(workspace)
        .map_err(|e| error(format!("canonicalize workspace: {e}")))?;
    let workspace_c = CString::new(canonical_workspace.as_os_str().as_bytes())
        .map_err(|_| error("workspace path contains NUL".into()))?;
    let workspace_fd = unsafe {
        libc::open(
            workspace_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if workspace_fd < 0 {
        return Err(error(format!(
            "open workspace: {}",
            std::io::Error::last_os_error()
        )));
    }
    let mut dir = unsafe { OwnedFd::from_raw_fd(workspace_fd) };

    let mut parts: Vec<&OsStr> = Vec::new();
    for component in normalized.components() {
        match component {
            Component::Normal(part) => parts.push(part),
            other => {
                return Err(error(format!(
                    "{relative:?}: illegal path component {other:?}"
                )));
            }
        }
    }
    let Some((file_name, parent_parts)) = parts.split_last() else {
        return Err(error(format!("{relative:?}: empty path")));
    };

    for part in parent_parts {
        let part_c = CString::new(part.as_bytes())
            .map_err(|_| error(format!("{relative:?}: path component contains NUL")))?;
        let open_child = |parent: &OwnedFd| unsafe {
            libc::openat(
                parent.as_raw_fd(),
                part_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        let mut child_fd = open_child(&dir);
        if child_fd < 0 {
            let open_error = std::io::Error::last_os_error();
            if open_error.raw_os_error() == Some(libc::ENOENT) {
                let rc = unsafe { libc::mkdirat(dir.as_raw_fd(), part_c.as_ptr(), 0o755) };
                if rc < 0 {
                    let mkdir_error = std::io::Error::last_os_error();
                    if mkdir_error.raw_os_error() != Some(libc::EEXIST) {
                        return Err(error(format!(
                            "create directory {part:?}: {mkdir_error}"
                        )));
                    }
                }
                child_fd = open_child(&dir);
            }
            if child_fd < 0 {
                let open_error = std::io::Error::last_os_error();
                return Err(error(format!(
                    "parent component {part:?} is not a real directory inside the workspace \
                     (symlinks are refused): {open_error}"
                )));
            }
        }
        dir = unsafe { OwnedFd::from_raw_fd(child_fd) };
    }

    let name_c = CString::new(file_name.as_bytes())
        .map_err(|_| error(format!("{relative:?}: file name contains NUL")))?;
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    let stat_rc = unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            name_c.as_ptr(),
            &mut stat,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if stat_rc == 0 {
        let kind = stat.st_mode & libc::S_IFMT;
        if kind == libc::S_IFLNK {
            return Err(error(format!(
                "{relative:?} is a symlink; refusing to write through it"
            )));
        }
        if kind != libc::S_IFREG {
            return Err(error(format!(
                "{relative:?} exists and is not a regular file; refusing to replace it"
            )));
        }
    } else {
        let stat_error = std::io::Error::last_os_error();
        if stat_error.raw_os_error() != Some(libc::ENOENT) {
            return Err(error(format!("stat {relative:?}: {stat_error}")));
        }
    }

    let mut temp: Option<CString> = None;
    let mut temp_fd = -1;
    for _ in 0..16 {
        let sequence = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.subsec_nanos())
            .unwrap_or(0);
        let candidate = format!(
            ".evoremote-tmp-{}-{sequence}-{nanos}",
            std::process::id()
        );
        let candidate_c = CString::new(candidate)
            .map_err(|_| error("temp name contains NUL".into()))?;
        let fd = unsafe {
            libc::openat(
                dir.as_raw_fd(),
                candidate_c.as_ptr(),
                libc::O_WRONLY
                    | libc::O_CREAT
                    | libc::O_EXCL
                    | libc::O_NOFOLLOW
                    | libc::O_CLOEXEC,
                0o644,
            )
        };
        if fd >= 0 {
            temp_fd = fd;
            temp = Some(candidate_c);
            break;
        }
        let create_error = std::io::Error::last_os_error();
        if create_error.raw_os_error() != Some(libc::EEXIST) {
            return Err(error(format!("create temp file: {create_error}")));
        }
    }
    let Some(temp_c) = temp else {
        return Err(error("could not allocate a unique temp file".into()));
    };
    let temp_fd = unsafe { OwnedFd::from_raw_fd(temp_fd) };

    let mut written = 0usize;
    while written < bytes.len() {
        let rc = unsafe {
            libc::write(
                temp_fd.as_raw_fd(),
                bytes[written..].as_ptr().cast(),
                bytes.len() - written,
            )
        };
        if rc < 0 {
            let write_error = std::io::Error::last_os_error();
            if write_error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            let _ = unsafe { libc::unlinkat(dir.as_raw_fd(), temp_c.as_ptr(), 0) };
            return Err(error(format!("write temp file: {write_error}")));
        }
        written += rc as usize;
    }
    drop(temp_fd);

    let rename_rc = unsafe {
        libc::renameat(
            dir.as_raw_fd(),
            temp_c.as_ptr(),
            dir.as_raw_fd(),
            name_c.as_ptr(),
        )
    };
    if rename_rc < 0 {
        let rename_error = std::io::Error::last_os_error();
        let _ = unsafe { libc::unlinkat(dir.as_raw_fd(), temp_c.as_ptr(), 0) };
        return Err(error(format!("rename into place: {rename_error}")));
    }

    let destination = canonical_workspace.join(&normalized);
    let canonical_file = match std::fs::canonicalize(&destination) {
        Ok(path) => path,
        Err(canonical_error) => {
            let _ = unsafe { libc::unlinkat(dir.as_raw_fd(), name_c.as_ptr(), 0) };
            return Err(error(format!(
                "canonicalize written file {}: {canonical_error}",
                destination.display()
            )));
        }
    };
    if !canonical_file.starts_with(&canonical_workspace) {
        let _ = unsafe { libc::unlinkat(dir.as_raw_fd(), name_c.as_ptr(), 0) };
        return Err(error(format!(
            "{relative:?} resolved outside the workspace via a symlink; write rejected"
        )));
    }
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn write_contained(workspace: &Path, relative: &str, bytes: &[u8]) -> Result<(), AdapterError> {
    let error = |reason: String| AdapterError::Io(std::io::Error::other(reason));
    let normalized = normalize_relative_path(relative)
        .map_err(|reason| error(format!("{relative:?}: {reason}")))?;
    let canonical_workspace = std::fs::canonicalize(workspace)
        .map_err(|e| error(format!("canonicalize workspace: {e}")))?;
    let destination = canonical_workspace.join(&normalized);
    if let Ok(metadata) = std::fs::symlink_metadata(&destination) {
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(error(format!(
                "{relative:?} exists and is not a regular file; refusing to replace it"
            )));
        }
    }
    let parent = destination
        .parent()
        .ok_or_else(|| error(format!("{relative:?}: no parent")))?;
    std::fs::create_dir_all(parent).map_err(|e| error(format!("create dirs: {e}")))?;
    let canonical_parent = std::fs::canonicalize(parent)
        .map_err(|e| error(format!("canonicalize parent: {e}")))?;
    if !canonical_parent.starts_with(&canonical_workspace) {
        return Err(error(format!(
            "{relative:?} parent resolved outside the workspace via a symlink; write rejected"
        )));
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let temp = canonical_parent.join(format!(
        ".evoremote-tmp-{}-{nanos}",
        std::process::id()
    ));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp)
        .map_err(|e| error(format!("create temp file: {e}")))?;
    use std::io::Write;
    if let Err(io_error) = file.write_all(bytes) {
        let _ = std::fs::remove_file(&temp);
        return Err(error(format!("write temp file: {io_error}")));
    }
    drop(file);
    if let Err(rename_error) = std::fs::rename(&temp, &destination) {
        let _ = std::fs::remove_file(&temp);
        return Err(error(format!("rename into place: {rename_error}")));
    }
    let canonical_file = match std::fs::canonicalize(&destination) {
        Ok(path) => path,
        Err(canonical_error) => {
            let _ = std::fs::remove_file(&destination);
            return Err(error(format!(
                "canonicalize written file: {canonical_error}"
            )));
        }
    };
    if !canonical_file.starts_with(&canonical_workspace) {
        let _ = std::fs::remove_file(&destination);
        return Err(error(format!(
            "{relative:?} resolved outside the workspace via a symlink; write rejected"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn policy() -> PackagePolicy {
        PackagePolicy::default()
    }

    static TEMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    /// Collision-resistant directory name (issue #16). The previous name was
    /// `<nanos><pid>` only; on macOS the wall clock advances in whole
    /// microseconds, so parallel tests that allocate within the same
    /// microsecond produced the same name and `create_dir_all` silently
    /// shared one directory between them. The process-wide counter makes two
    /// names differ even within one clock tick; the per-process random value
    /// separates runs whose pid was recycled at the same clock reading.
    fn unique_temp_name(prefix: &str) -> String {
        use std::hash::{BuildHasher, Hasher};
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let serial = TEMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
        hasher.write_u64(serial);
        hasher.write_u128(nanos);
        format!(
            "{prefix}-{}-{nanos:x}-{serial}-{:016x}",
            std::process::id(),
            hasher.finish()
        )
    }

    /// Allocates a private temporary directory under the system temp dir with
    /// `create_dir`, never `create_dir_all`: an existing directory is a
    /// collision, which is retried under a fresh name instead of being
    /// shared. `name(attempt)` yields the candidate name for each attempt so
    /// the exclusivity contract can be tested with a deliberately colliding
    /// name source.
    fn allocate_temp_dir(prefix: &str, name: impl Fn(usize) -> String) -> PathBuf {
        for attempt in 0..64usize {
            let dir = std::env::temp_dir().join(name(attempt));
            match std::fs::create_dir(&dir) {
                Ok(()) => return dir,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("create temp dir {}: {error}", dir.display()),
            }
        }
        panic!("could not allocate a unique temp dir for {prefix} after 64 attempts");
    }

    fn unique_temp_dir(prefix: &str) -> PathBuf {
        allocate_temp_dir(prefix, |attempt| {
            // The attempt is part of the name only to make the retry visible
            // in tests; the counter already keeps names distinct.
            if attempt == 0 {
                unique_temp_name(prefix)
            } else {
                format!("{}-retry{attempt}", unique_temp_name(prefix))
            }
        })
    }

    /// Owned handle for a per-test workspace. Dropping the original removes
    /// the directory unless the test is panicking, in which case the scene is
    /// kept (and its path printed) for inspection. `clone` yields a
    /// non-owning alias so helper threads can use the path without
    /// shortening the directory's lifetime or weakening the owning test's
    /// assertions.
    struct Workspace {
        path: PathBuf,
        owner: bool,
    }

    impl Workspace {
        fn new(prefix: &str, files: &[(&str, &str)]) -> Self {
            let dir = unique_temp_dir(prefix);
            for (path, content) in files {
                let full = dir.join(path);
                std::fs::create_dir_all(full.parent().unwrap()).unwrap();
                std::fs::write(full, content).unwrap();
            }
            Self {
                path: dir,
                owner: true,
            }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl std::ops::Deref for Workspace {
        type Target = Path;

        fn deref(&self) -> &Path {
            &self.path
        }
    }

    impl AsRef<Path> for Workspace {
        fn as_ref(&self) -> &Path {
            &self.path
        }
    }

    impl Clone for Workspace {
        fn clone(&self) -> Self {
            Self {
                path: self.path.clone(),
                owner: false,
            }
        }
    }

    impl std::fmt::Debug for Workspace {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("Workspace")
                .field("path", &self.path)
                .field("owner", &self.owner)
                .finish()
        }
    }

    impl Drop for Workspace {
        fn drop(&mut self) {
            if !self.owner {
                return;
            }
            if std::thread::panicking() {
                eprintln!(
                    "keeping failed-test workspace scene at {}",
                    self.path.display()
                );
                return;
            }
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn workspace_with(files: &[(&str, &str)]) -> Workspace {
        Workspace::new("evoremote-adapter", files)
    }

    // -- temp dir isolation (issue #16) ---------------------------------------

    #[test]
    fn temp_dir_allocation_is_exclusive_and_retries_on_collision() {
        let pid = std::process::id();
        // A name source that collides on the first attempt by construction.
        let colliding = |attempt: usize| format!("evoremote-adapter-probe-{pid}-{attempt}");
        let preexisting = std::env::temp_dir().join(colliding(0));
        let _ = std::fs::remove_dir_all(&preexisting);
        std::fs::create_dir_all(preexisting.join("docs")).unwrap();
        std::fs::write(preexisting.join("docs/spec.md"), "OTHER-TEST").unwrap();

        let first = allocate_temp_dir("evoremote-adapter-probe", colliding);
        // The pre-existing directory is never handed out or shared.
        assert_ne!(first, preexisting, "allocation reused an existing directory");
        assert!(!first.join("docs").exists(), "allocation shared another test's files");
        let second = allocate_temp_dir("evoremote-adapter-probe", colliding);
        assert_ne!(first, second, "two allocations returned the same directory");
        assert!(first.is_dir() && second.is_dir());

        let _ = std::fs::remove_dir_all(&preexisting);
        let _ = std::fs::remove_dir_all(&first);
        let _ = std::fs::remove_dir_all(&second);
    }

    #[test]
    fn temp_dir_concurrent_allocation_never_shares_directories() {
        let workers: Vec<_> = (0..16)
            .map(|_| {
                std::thread::spawn(|| {
                    (0..200).map(|_| unique_temp_dir("evoremote-adapter-stress")).collect::<Vec<_>>()
                })
            })
            .collect();
        let mut all = std::collections::BTreeSet::new();
        let mut total = 0usize;
        for worker in workers {
            for path in worker.join().unwrap() {
                assert!(path.is_dir(), "{} missing", path.display());
                assert!(all.insert(path.clone()), "duplicate temp dir {}", path.display());
                total += 1;
                let _ = std::fs::remove_dir_all(&path);
            }
        }
        assert_eq!(total, 16 * 200);
        assert_eq!(all.len(), total);
    }

    #[test]
    fn workspace_handle_cleans_up_on_drop_keeps_scene_on_panic_and_aliases_do_not_own() {
        let (sender, scene) = std::sync::mpsc::channel();
        let panicked = std::thread::spawn(move || {
            let ws = workspace_with(&[("leak.txt", "x")]);
            sender.send(ws.path().to_path_buf()).unwrap();
            panic!("simulated failing test");
        });
        assert!(panicked.join().is_err());
        let kept = scene.recv().unwrap();
        assert!(kept.join("leak.txt").exists(), "failed-test scene must be kept");
        let _ = std::fs::remove_dir_all(&kept);

        let ws = workspace_with(&[("a.txt", "a")]);
        let alias = ws.clone();
        let path = ws.path().to_path_buf();
        drop(alias);
        assert!(path.join("a.txt").exists(), "alias drop removed the workspace early");
        drop(ws);
        assert!(!path.exists(), "owned drop must remove the workspace");
    }

    // -- manifest ------------------------------------------------------------

    #[test]
    fn manifest_records_paths_hashes_and_explicit_skips() {
        let ws = workspace_with(&[
            ("docs/spec.md", "SPEC-KEY-4410"),
            ("README.txt", "README-KEY-7740"),
        ]);
        #[cfg(unix)]
        std::os::unix::fs::symlink("docs/spec.md", ws.join("link.md")).unwrap();
        let manifest = build_artifact_manifest(&ws, &policy()).unwrap();
        assert_eq!(manifest.entries.len(), 2);
        assert_eq!(manifest.entries[0].path, "README.txt");
        assert_eq!(
            manifest.entries[1],
            ArtifactEntry {
                path: "docs/spec.md".into(),
                sha256: sha256_hex(b"SPEC-KEY-4410"),
                bytes: 13,
            }
        );
        let skipped = if cfg!(unix) { 1 } else { 0 };
        assert_eq!(manifest.skipped.len(), skipped);
        if cfg!(unix) {
            assert_eq!(manifest.skipped[0].path, "link.md");
            assert_eq!(manifest.skipped[0].reason, "symlink not followed");
        }
        // Round trip.
        let parsed = ArtifactManifest::parse(manifest.to_json_pretty().unwrap().as_bytes(), &policy()).unwrap();
        assert_eq!(parsed, manifest);
    }

    #[test]
    fn manifest_refuses_denylisted_and_oversized_entries_loudly() {
        let ws = workspace_with(&[("README.txt", "x")]);
        std::fs::write(ws.join("opencode.db"), b"db").unwrap();
        assert!(matches!(
            build_artifact_manifest(&ws, &policy()),
            Err(AdapterError::Manifest(reason)) if reason.contains("opencode.db")
        ));

        for denied in ["opencode.db-journal", "opencode.db-any"] {
            let ws = workspace_with(&[("README.txt", "x")]);
            std::fs::write(ws.join(denied), b"db").unwrap();
            assert!(
                matches!(
                    build_artifact_manifest(&ws, &policy()),
                    Err(AdapterError::Manifest(reason)) if reason.contains("opencode.db")
                ),
                "{denied} must be refused by the prefix denylist"
            );
        }

        let ws2 = workspace_with(&[("big.bin", "x")]);
        let mut tight = policy();
        tight.max_artifact_bytes = 0;
        assert!(matches!(
            build_artifact_manifest(&ws2, &tight),
            Err(AdapterError::Manifest(reason)) if reason.contains("above the")
        ));
    }

    #[test]
    fn manifest_parse_rejects_unknown_fields_bad_paths_and_bad_hashes() {
        let bad = br#"{"schema_version":1,"source_root":"/x","entries":[],"skipped":[],"extra":1}"#;
        assert!(matches!(
            ArtifactManifest::parse(bad, &policy()),
            Err(AdapterError::Manifest(_))
        ));
        let entry_extra = br#"{"schema_version":1,"source_root":"/x","entries":[{"path":"a.txt","sha256":"0000000000000000000000000000000000000000000000000000000000000000","bytes":1,"extra":1}],"skipped":[]}"#;
        assert!(matches!(
            ArtifactManifest::parse(entry_extra, &policy()),
            Err(AdapterError::Manifest(reason)) if reason.contains("unknown field")
        ));
        let skipped_extra = br#"{"schema_version":1,"source_root":"/x","entries":[],"skipped":[{"path":"a.txt","reason":"x","extra":1}]}"#;
        assert!(matches!(
            ArtifactManifest::parse(skipped_extra, &policy()),
            Err(AdapterError::Manifest(reason)) if reason.contains("unknown field")
        ));
        let traversal =
            br#"{"schema_version":1,"source_root":"/x","entries":[{"path":"../x","sha256":"aa","bytes":1}],"skipped":[]}"#;
        assert!(matches!(
            ArtifactManifest::parse(traversal, &policy()),
            Err(AdapterError::Manifest(reason)) if reason.contains("illegal")
        ));
        let bad_hash =
            br#"{"schema_version":1,"source_root":"/x","entries":[{"path":"a.txt","sha256":"zz","bytes":1}],"skipped":[]}"#;
        assert!(matches!(
            ArtifactManifest::parse(bad_hash, &policy()),
            Err(AdapterError::Manifest(reason)) if reason.contains("sha256")
        ));
        let wrong_schema =
            br#"{"schema_version":99,"source_root":"/x","entries":[],"skipped":[]}"#;
        assert!(matches!(
            ArtifactManifest::parse(wrong_schema, &policy()),
            Err(AdapterError::Manifest(reason)) if reason.contains("schema_version")
        ));
    }

    #[test]
    fn manifest_parse_enforces_size_entry_and_artifact_caps() {
        let hash = sha256_hex(b"x");
        let too_big_manifest = format!(
            r#"{{"schema_version":1,"source_root":"/x","entries":[],"skipped":[]}}"#
        );
        let mut tiny = policy();
        tiny.max_manifest_bytes = 10;
        assert!(matches!(
            ArtifactManifest::parse(too_big_manifest.as_bytes(), &tiny),
            Err(AdapterError::Manifest(reason)) if reason.contains("byte cap")
        ));

        let entries: Vec<_> = (0..3)
            .map(|i| {
                json!({
                    "path": format!("f{i}.txt"),
                    "sha256": hash,
                    "bytes": 1
                })
            })
            .collect();
        let many = serde_json::to_vec(&json!({
            "schema_version": 1,
            "source_root": "/x",
            "entries": entries,
            "skipped": []
        }))
        .unwrap();
        let mut entry_cap = policy();
        entry_cap.max_artifact_entries = 2;
        assert!(matches!(
            ArtifactManifest::parse(&many, &entry_cap),
            Err(AdapterError::Manifest(reason)) if reason.contains("entry cap")
        ));

        let skipped: Vec<_> = (0..3)
            .map(|i| json!({"path": format!("link{i}"), "reason": "symlink not followed"}))
            .collect();
        let many_skipped = serde_json::to_vec(&json!({
            "schema_version": 1,
            "source_root": "/x",
            "entries": [],
            "skipped": skipped
        }))
        .unwrap();
        assert!(matches!(
            ArtifactManifest::parse(&many_skipped, &entry_cap),
            Err(AdapterError::Manifest(reason)) if reason.contains("skipped") && reason.contains("entry cap")
        ));

        let oversized = serde_json::to_vec(&json!({
            "schema_version": 1,
            "source_root": "/x",
            "entries": [{"path": "big.bin", "sha256": hash, "bytes": 17}],
            "skipped": []
        }))
        .unwrap();
        let mut byte_cap = policy();
        byte_cap.max_artifact_bytes = 16;
        assert!(matches!(
            ArtifactManifest::parse(&oversized, &byte_cap),
            Err(AdapterError::Manifest(reason)) if reason.contains("artifact cap")
        ));
    }

    #[test]
    fn manifest_parse_enforces_denylist_prefix_on_entries() {
        let hash = sha256_hex(b"x");
        for path in [
            "opencode.db",
            "nested/opencode.db-wal",
            "nested/opencode.db-shm",
            "opencode.db-journal",
            "opencode.db-any-future-companion",
        ] {
            let manifest = serde_json::to_vec(&json!({
                "schema_version": 1,
                "source_root": "/x",
                "entries": [{"path": path, "sha256": hash, "bytes": 1}],
                "skipped": []
            }))
            .unwrap();
            assert!(
                matches!(
                    ArtifactManifest::parse(&manifest, &policy()),
                    Err(AdapterError::Manifest(reason)) if reason.contains("opencode.db")
                ),
                "path {path:?} must be rejected by manifest parse"
            );
        }
        // A lookalike that does not start with the prefix stays legal.
        let legal = serde_json::to_vec(&json!({
            "schema_version": 1,
            "source_root": "/x",
            "entries": [{"path": "notes-opencode.db.md", "sha256": hash, "bytes": 1}],
            "skipped": []
        }))
        .unwrap();
        ArtifactManifest::parse(&legal, &policy()).unwrap();
    }

    // -- package parsing / session conflict -----------------------------------

    fn sample_package(session_id: &str) -> Value {
        json!({
            "info": {"id": session_id, "location": {"directory": "/src-a"}},
            "messages": [
                {"id": "msg_1", "type": "user", "text": "hello"},
                {"id": "msg_2", "type": "assistant", "content": [
                    {"type": "tool", "name": "write", "state": {"status": "completed",
                     "input": {"path": "docs/spec.md", "content": "SPEC"}}}
                ]}
            ]
        })
    }

    #[test]
    fn package_caps_and_shape_are_enforced() {
        let tight = PackagePolicy {
            max_package_bytes: 8,
            ..policy()
        };
        assert!(matches!(
            parse_package(b"{\"messages\":[]}", &tight),
            Err(AdapterError::Package(reason)) if reason.contains("above the")
        ));
        let policy = policy();
        assert!(matches!(
            parse_package(b"not json", &policy),
            Err(AdapterError::Package(_))
        ));
        assert!(matches!(
            parse_package(b"{}", &policy),
            Err(AdapterError::Package(reason)) if reason.contains("messages")
        ));
        let no_id = json!({"info": {}, "messages": []});
        assert!(matches!(
            parse_package(serde_json::to_vec(&no_id).unwrap().as_slice(), &policy),
            Err(AdapterError::Package(reason)) if reason.contains("info.id")
        ));
        parse_package(
            serde_json::to_vec(&sample_package("ses_1")).unwrap().as_slice(),
            &policy,
        )
        .unwrap();
        // data envelope accepted
        let enveloped = json!({"data": sample_package("ses_1")});
        parse_package(
            serde_json::to_vec(&enveloped).unwrap().as_slice(),
            &policy,
        )
        .unwrap();
    }

    #[test]
    fn duplicate_session_id_is_rejected_not_silently_overwritten() {
        let package = sample_package("ses_dup");
        assert!(ensure_session_is_new(&package, &["ses_other".into()]).is_ok());
        let error =
            ensure_session_is_new(&package, &["ses_other".into(), "ses_dup".into()]).unwrap_err();
        assert_eq!(error.code(), "session_exists");
        assert!(error.to_string().contains("refusing silent overwrite"));
    }

    // -- subpath validation ---------------------------------------------------

    #[test]
    fn subpath_multi_level_traversal_is_rejected() {
        let root = Path::new("/home/t/workspace");
        let tight = PackagePolicy {
            max_subpath_bytes: 32,
            ..policy()
        };
        // The PR#4 observed form: five levels up, escaping the target root.
        let error = validate_subpath(
            root,
            "../../../../../tmp/evoremote-p0/gap1/src-b",
            &policy(),
        )
        .unwrap_err();
        assert_eq!(error.code(), "subpath_escapes_root");
        let error = validate_subpath(root, "..", &policy()).unwrap_err();
        assert_eq!(error.code(), "subpath_escapes_root");
        let error = validate_subpath(root, "a/../../b", &policy()).unwrap_err();
        assert_eq!(error.code(), "subpath_escapes_root");
        let error = validate_subpath(root, "/abs/path", &policy()).unwrap_err();
        assert_eq!(error.code(), "subpath_escapes_root");
        assert!(matches!(
            validate_subpath(root, ".", &policy()),
            Err(AdapterError::SubpathInvalid { .. })
        ));
        assert!(matches!(
            validate_subpath(root, "", &policy()),
            Err(AdapterError::SubpathInvalid { .. })
        ));
        assert!(matches!(
            validate_subpath(root, "a/very/long/path/that/exceeds/the/cap/limit", &tight),
            Err(AdapterError::SubpathInvalid { .. })
        ));
    }

    #[test]
    fn subpath_in_bounds_is_normalized_and_traversals_are_counted() {
        let root = Path::new("/home/t/workspace");
        let clean = validate_subpath(root, ".p0-r7/session-xhost/src-b", &policy()).unwrap();
        assert_eq!(clean.normalized, ".p0-r7/session-xhost/src-b");
        assert_eq!(clean.traversal_hops, 0);
        let hopped = validate_subpath(root, "a/b/../c", &policy()).unwrap();
        assert_eq!(hopped.normalized, "a/c");
        assert_eq!(hopped.traversal_hops, 1);
    }

    #[test]
    fn package_subpath_is_validated_from_parsed_package() {
        let root = Path::new("/home/t/workspace");
        let clean = json!({
            "info": {"id": "ses_s1", "subpath": ".p0-r7/session-xhost/src-b"},
            "messages": []
        });
        let validated = validate_package_subpath(&clean, root, &policy())
            .unwrap()
            .unwrap();
        assert_eq!(validated.normalized, ".p0-r7/session-xhost/src-b");
        assert_eq!(validated.traversal_hops, 0);

        let escaping = json!({
            "info": {"id": "ses_s2", "subpath": "../../../../../tmp/evil"},
            "messages": []
        });
        let error = validate_package_subpath(&escaping, root, &policy()).unwrap_err();
        assert_eq!(error.code(), "subpath_escapes_root");

        let absent = json!({"info": {"id": "ses_s3"}, "messages": []});
        assert!(validate_package_subpath(&absent, root, &policy()).unwrap().is_none());

        let non_string = json!({"info": {"id": "ses_s4", "subpath": 7}, "messages": []});
        assert_eq!(
            validate_package_subpath(&non_string, root, &policy())
                .unwrap_err()
                .code(),
            "subpath_invalid"
        );
    }

    // -- tokenizer fidelity (pinned against the analyzer selftest) ------------

    fn classes(text: &str) -> Vec<(String, PathClass)> {
        tokens_of(text)
            .into_iter()
            .filter(|(_, class)| *class != PathClass::Url)
            .collect()
    }

    #[test]
    fn tokenizer_matches_analyzer_classification() {
        let src = "/tmp/evoremote-p0/gap1/src-a";
        let dst = "/home/t/workspace/src-b";
        // rel
        assert_eq!(
            classes("wrote docs/spec.md"),
            vec![("docs/spec.md".into(), PathClass::Rel)]
        );
        // bare
        assert_eq!(
            classes("touched handler.py"),
            vec![("handler.py".into(), PathClass::BareFile)]
        );
        // traversal before absolute (masking order): the /tmp tail of ../../..
        // must not be read as absolute.
        assert_eq!(
            classes("at ../../../../../tmp/evoremote-p0/gap1/src-a/x.md"),
            vec![(
                "../../../../../tmp/evoremote-p0/gap1/src-a/x.md".into(),
                PathClass::RelTraversal
            )]
        );
        // absolute classification (membership decided in migration)
        let text = format!("see {src}/docs/spec.md and {dst}/README.txt and /usr/local/bin/opencode");
        let got = classes(&text);
        assert!(got.contains(&(format!("{src}/docs/spec.md"), PathClass::AbsOther)));
        assert!(got.contains(&(format!("{dst}/README.txt"), PathClass::AbsOther)));
        assert!(got.contains(&("/usr/local/bin/opencode".into(), PathClass::AbsOther)));
    }

    #[test]
    fn tokenizer_does_not_misread_hidden_or_dot_segments() {
        // `.hidden/..` must not become an absolute path (analyzer selftest).
        assert_eq!(classes(".hidden/.."), Vec::new());
        // `./docs/spec.md`: the analyzer's ABS_RE (no lookbehind) matches the
        // `/docs/spec.md` run first, so the tail is classified absolute, not
        // relative — port that behavior exactly.
        let got = classes("at ./docs/spec.md");
        assert_eq!(got, vec![("/docs/spec.md".into(), PathClass::AbsOther)]);
        // `/a/../b` is not an absolute run (segment `..` breaks it).
        assert_eq!(classes("odd /a/../b"), Vec::new());
    }

    #[test]
    fn urls_are_recorded_but_not_path_references() {
        let got = tokens_of("docs at https://example.com/a/b.md and file:///tmp/x/y.txt end");
        assert_eq!(got.iter().filter(|(_, c)| *c == PathClass::Url).count(), 2);
        // The URL bodies must not reappear as rel/abs references.
        assert!(!got.iter().any(|(_, c)| *c != PathClass::Url));
    }

    #[test]
    fn tokenizer_handles_backtracking_extension_cases() {
        // "docs/spec.md.bak": REL stops at the word boundary after "md".
        let got = classes("saved docs/spec.md.bak");
        assert!(got.contains(&("docs/spec.md".into(), PathClass::Rel)));
        // "a.b.md": REL needs a directory component and BARE names may not
        // contain dots, so nothing fires.
        assert_eq!(classes("file a.b.md here"), Vec::<(String, PathClass)>::new());
        // hyphen-leading bare names are blocked by the lookbehind.
        assert_eq!(
            classes("flag -o out.txt"),
            vec![("out.txt".into(), PathClass::BareFile)]
        );
    }

    // -- path migration -------------------------------------------------------

    fn round6_like_package() -> Value {
        let src = "/private/tmp/evoremote-p0/mars-r6/src-a";
        json!({
            "info": {"id": "ses_x", "location": {"directory": src}},
            "messages": [
                {"id": "msg_u1", "type": "user", "text": format!("create files under {src} please")},
                {"id": "msg_a1", "type": "assistant", "content": [
                    {"type": "reasoning", "text": format!("user wants files in {src}")},
                    {"type": "tool", "name": "write", "state": {"status": "completed",
                        "input": {"path": "docs/spec.md", "content": "SPEC-KEY-4410"},
                        "content": [{"type": "text", "text": "Created file successfully: docs/spec.md"}]}}
                ]},
                {"id": "msg_a2", "type": "assistant", "content": [
                    {"type": "tool", "name": "grep", "state": {"status": "completed",
                        "input": {"pattern": "KEY"},
                        "metadata": {"scopes": [format!("{src}/docs/spec.md:1")]}}}
                ]}
            ]
        })
    }

    #[test]
    fn migration_rewrites_mapped_roots_and_records_everything() {
        let mut package = round6_like_package();
        let ws = workspace_with(&[("docs/spec.md", "SPEC-KEY-4410")]);
        let manifest = build_artifact_manifest(&ws, &policy()).unwrap();
        let mapping = PathMapping {
            source_root: PathBuf::from("/private/tmp/evoremote-p0/mars-r6/src-a"),
            target_root: PathBuf::from("/home/t/workspace/src-b"),
        };
        let report = migrate_path_references(&mut package, &mapping, &manifest).unwrap();
        // No longer 124/124 zero-rewrite: the mapped references are rewritten.
        assert!(report.summary.rewritten >= 3, "{:?}", report.summary);
        // User text, reasoning and tool output all point at the target now.
        let user = package["messages"][0]["text"].as_str().unwrap();
        assert!(user.contains("/home/t/workspace/src-b"));
        assert!(!user.contains("/private/tmp/evoremote-p0"));
        let reasoning = package["messages"][1]["content"][0]["text"].as_str().unwrap();
        assert!(reasoning.contains("/home/t/workspace/src-b"));
        let grep_meta = package["messages"][2]["content"][0]["state"]["metadata"]["scopes"][0]
            .as_str()
            .unwrap();
        assert!(grep_meta.starts_with("/home/t/workspace/src-b/docs/spec.md:1"));
        // Relative reference resolves against the manifest (input.path and
        // the tool output text).
        assert_eq!(report.summary.kept_relative_resolvable, 2);
        // Every occurrence is recorded with message coordinates.
        let first = &report.occurrences[0];
        assert_eq!(first.message_id, "msg_u1");
        assert_eq!(first.role, "narrative");
        assert_eq!(first.action, PathAction::Rewritten);
        assert_eq!(first.class, PathClass::AbsSource);
        assert!(first
            .rewritten_to
            .as_ref()
            .unwrap()
            .starts_with("/home/t/workspace/src-b"));
        // info.* untouched (the opencode import owns location/projectID).
        assert_eq!(
            package["info"]["location"]["directory"],
            "/private/tmp/evoremote-p0/mars-r6/src-a"
        );
        // Summary totals agree with the occurrence list.
        assert_eq!(report.summary.occurrences, report.occurrences.len() - report.summary.urls);
        assert_eq!(report.summary.rewritten, 3);
    }

    #[test]
    fn migration_marks_unmapped_and_no_artifact_references_explicitly() {
        let mut package = json!({
            "info": {"id": "ses_y"},
            "messages": [
                {"id": "msg_u1", "type": "user", "text":
                    "compare /etc/hosts with docs/spec.md and also delta.txt; see /opt/thing/README.md"},
                {"id": "msg_a1", "type": "assistant", "content": [
                    {"type": "tool", "name": "write", "state": {"status": "completed",
                     "input": {"path": "notes/about.md", "content": "mentions /src-a/elsewhere.md inside content"}}}
                ]}
            ]
        });
        let ws = workspace_with(&[("docs/spec.md", "SPEC")]);
        let manifest = build_artifact_manifest(&ws, &policy()).unwrap();
        let mapping = PathMapping {
            source_root: PathBuf::from("/tmp/evoremote-p0/other/src-a"),
            target_root: PathBuf::from("/home/t/src-b"),
        };
        let report = migrate_path_references(&mut package, &mapping, &manifest).unwrap();
        let actions: Vec<_> = report
            .occurrences
            .iter()
            .map(|o| (o.class, o.action))
            .collect();
        assert!(actions.contains(&(PathClass::AbsOther, PathAction::KeptUnmappedAbsolute)));
        assert!(actions.contains(&(PathClass::Rel, PathAction::KeptRelativeResolvable)));
        assert!(actions.contains(&(PathClass::BareFile, PathAction::KeptBareAmbiguous)));
        // delta.txt: relative, no artifact.
        assert!(actions.contains(&(PathClass::Rel, PathAction::KeptRelativeNoArtifact)));
        // Content string with a path: kept, marked as derivation string.
        let kept: Vec<_> = report
            .occurrences
            .iter()
            .filter(|o| o.action == PathAction::KeptDerivationString)
            .collect();
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].token, "/src-a/elsewhere.md");
        assert_eq!(kept[0].role, "embedded-content");
        // The content itself is byte-identical.
        assert_eq!(
            package["messages"][1]["content"][0]["state"]["input"]["content"],
            "mentions /src-a/elsewhere.md inside content"
        );
    }

    #[test]
    fn migration_handles_tmp_alias_and_edit_payloads_stay_untouched() {
        let mut package = json!({
            "info": {"id": "ses_z"},
            "messages": [
                {"id": "msg_u1", "type": "user", "text": "look at /tmp/evoremote-p0/mars-r6/src-a/docs/spec.md"},
                {"id": "msg_a1", "type": "assistant", "content": [
                    {"type": "tool", "name": "edit", "state": {"status": "completed",
                     "input": {"path": "docs/spec.md",
                               "oldString": "see /private/tmp/evoremote-p0/mars-r6/src-a/old",
                               "newString": "see /private/tmp/evoremote-p0/mars-r6/src-a/new"}}}
                ]}
            ]
        });
        let ws = workspace_with(&[("docs/spec.md", "SPEC")]);
        let manifest = build_artifact_manifest(&ws, &policy()).unwrap();
        let mapping = PathMapping {
            source_root: PathBuf::from("/private/tmp/evoremote-p0/mars-r6/src-a"),
            target_root: PathBuf::from("/home/t/src-b"),
        };
        let report = migrate_path_references(&mut package, &mapping, &manifest).unwrap();
        assert_eq!(report.summary.rewritten, 1);
        assert!(package["messages"][0]["text"]
            .as_str()
            .unwrap()
            .contains("/home/t/src-b/docs/spec.md"));
        assert_eq!(
            report.occurrences[0].rewritten_to.as_deref(),
            Some("/home/t/src-b/docs/spec.md")
        );
        // Edit payloads are derivation strings: recorded, never rewritten.
        assert_eq!(report.summary.kept_derivation_strings, 2);
        assert_eq!(
            package["messages"][1]["content"][0]["state"]["input"]["oldString"],
            "see /private/tmp/evoremote-p0/mars-r6/src-a/old"
        );
    }

    #[test]
    fn migration_rewrites_with_path_segment_boundaries_only() {
        let mut package = json!({
            "info": {"id": "ses_boundary"},
            "messages": [
                {"id": "m1", "type": "user", "text":
                    "source /tmp/src-a/docs/spec.md collision /tmp/src-a2/docs/spec.md target /home/t/src-b/x.md target-prefix /home/t/src-b2/x.md"}
            ]
        });
        let manifest = ArtifactManifest {
            schema_version: ARTIFACT_MANIFEST_SCHEMA_VERSION,
            source_root: "/tmp/src-a".into(),
            entries: vec![],
            skipped: vec![],
        };
        let mapping = PathMapping {
            source_root: PathBuf::from("/tmp/src-a"),
            target_root: PathBuf::from("/home/t/src-b"),
        };
        let report = migrate_path_references(&mut package, &mapping, &manifest).unwrap();
        let text = package["messages"][0]["text"].as_str().unwrap();
        // Exact source path rewritten; `/tmp/src-a2` is NOT a prefix match.
        assert!(text.contains("/home/t/src-b/docs/spec.md"), "{text}");
        assert!(text.contains("/tmp/src-a2/docs/spec.md"), "{text}");
        assert!(!text.contains("/home/t/src-b2/docs/spec.md"), "{text}");
        assert_eq!(report.summary.rewritten, 1, "{:?}", report.summary);
        // Target classification uses the same boundary rule: `/home/t/src-b2`
        // is not under `/home/t/src-b`.
        let collision = report
            .occurrences
            .iter()
            .find(|o| o.token == "/tmp/src-a2/docs/spec.md")
            .unwrap();
        assert_eq!(collision.class, PathClass::AbsOther);
        assert_eq!(collision.action, PathAction::KeptUnmappedAbsolute);
        assert!(collision.rewritten_to.is_none());
        let target = report
            .occurrences
            .iter()
            .find(|o| o.token == "/home/t/src-b/x.md")
            .unwrap();
        assert_eq!(target.class, PathClass::AbsTarget);
        assert_eq!(target.action, PathAction::KeptAbsoluteTarget);
        let target_prefix = report
            .occurrences
            .iter()
            .find(|o| o.token == "/home/t/src-b2/x.md")
            .unwrap();
        assert_eq!(target_prefix.class, PathClass::AbsOther);
        assert_eq!(target_prefix.action, PathAction::KeptUnmappedAbsolute);
    }

    #[test]
    fn migration_never_rewrites_urls_even_when_they_contain_the_source_root() {
        let mut package = json!({
            "info": {"id": "ses_url"},
            "messages": [
                {"id": "m1", "type": "user", "text":
                    "open file:///tmp/src-a/docs/spec.md and local /tmp/src-a/docs/spec.md"}
            ]
        });
        let manifest = ArtifactManifest {
            schema_version: ARTIFACT_MANIFEST_SCHEMA_VERSION,
            source_root: "/tmp/src-a".into(),
            entries: vec![],
            skipped: vec![],
        };
        let mapping = PathMapping {
            source_root: PathBuf::from("/tmp/src-a"),
            target_root: PathBuf::from("/home/t/src-b"),
        };
        let report = migrate_path_references(&mut package, &mapping, &manifest).unwrap();
        let text = package["messages"][0]["text"].as_str().unwrap();
        assert!(text.contains("file:///tmp/src-a/docs/spec.md"), "{text}");
        assert!(text.contains("/home/t/src-b/docs/spec.md"), "{text}");
        assert_eq!(report.summary.urls, 1, "{:?}", report.summary);
        assert_eq!(report.summary.rewritten, 1, "{:?}", report.summary);
        let url = report
            .occurrences
            .iter()
            .find(|o| o.class == PathClass::Url)
            .unwrap();
        assert_eq!(url.action, PathAction::Url);
        assert!(url.rewritten_to.is_none());
        let local = report
            .occurrences
            .iter()
            .find(|o| o.action == PathAction::Rewritten)
            .unwrap();
        assert_eq!(local.rewritten_to.as_deref(), Some("/home/t/src-b/docs/spec.md"));
    }

    #[test]
    fn migration_derivation_strings_use_one_bucket_and_never_rewrite() {
        let content = "paths: /tmp/src-a/docs/spec.md /etc/hosts docs/spec.md ../a/b.md README.txt https://example.com/x/y.md";
        let mut package = json!({
            "info": {"id": "ses_derived"},
            "messages": [
                {"id": "m1", "type": "assistant", "content": [
                    {"type": "tool", "name": "write", "state": {"status": "completed",
                     "input": {"path": "notes/out.md", "content": content}}}
                ]}
            ]
        });
        let manifest = ArtifactManifest {
            schema_version: ARTIFACT_MANIFEST_SCHEMA_VERSION,
            source_root: "/tmp/src-a".into(),
            entries: vec![],
            skipped: vec![],
        };
        let mapping = PathMapping {
            source_root: PathBuf::from("/tmp/src-a"),
            target_root: PathBuf::from("/home/t/src-b"),
        };
        let report = migrate_path_references(&mut package, &mapping, &manifest).unwrap();
        assert_eq!(
            package["messages"][0]["content"][0]["state"]["input"]["content"],
            content
        );
        let content_occurrences: Vec<_> = report
            .occurrences
            .iter()
            .filter(|o| o.field.ends_with(".state.input.content"))
            .collect();
        let classes: Vec<_> = content_occurrences.iter().map(|o| o.class).collect();
        for class in [
            PathClass::Url,
            PathClass::RelTraversal,
            PathClass::AbsSource,
            PathClass::AbsOther,
            PathClass::Rel,
            PathClass::BareFile,
        ] {
            assert!(classes.contains(&class), "missing {class:?} in {classes:?}");
        }
        for occurrence in &content_occurrences {
            assert_eq!(
                occurrence.action,
                PathAction::KeptDerivationString,
                "{occurrence:?}"
            );
            assert!(occurrence.rewritten_to.is_none());
        }
        assert_eq!(content_occurrences.len(), 6, "{content_occurrences:?}");
        assert_eq!(report.summary.kept_derivation_strings, 6);
        // One non-derivation occurrence: the write tool's input.path itself.
        assert_eq!(report.summary.kept_relative_no_artifact, 1);
        assert_eq!(report.summary.occurrences, 7);
        assert_eq!(report.occurrences.len(), 7);
        assert_eq!(report.summary.rewritten, 0);
        assert_eq!(report.summary.kept_unmapped_absolute, 0);
        assert_eq!(report.summary.kept_relative_resolvable, 0);
        assert_eq!(report.summary.kept_bare_ambiguous, 0);
        assert_eq!(report.summary.kept_traversal, 0);
        assert_eq!(report.summary.urls, 0);
    }

    #[test]
    fn migration_rejects_empty_relative_and_root_mappings() {
        let manifest = ArtifactManifest {
            schema_version: ARTIFACT_MANIFEST_SCHEMA_VERSION,
            source_root: "/tmp/src-a".into(),
            entries: vec![],
            skipped: vec![],
        };
        for (source, target) in [
            ("", "/home/t/src-b"),
            ("relative/src", "/home/t/src-b"),
            ("/", "/home/t/src-b"),
            ("/tmp/src-a", ""),
            ("/tmp/src-a", "relative/dst"),
            ("/tmp/src-a", "/"),
        ] {
            let mut package = sample_package("ses_map");
            let mapping = PathMapping {
                source_root: PathBuf::from(source),
                target_root: PathBuf::from(target),
            };
            let error = migrate_path_references(&mut package, &mapping, &manifest).unwrap_err();
            assert_eq!(error.code(), "illegal_path", "{source:?} -> {target:?}");
        }
    }

    // -- artifact rebuild -----------------------------------------------------

    fn handler_initial() -> String {
        "HANDLER-KEY-6630".to_owned()
    }

    fn handler_final() -> String {
        "HANDLER-KEY-6630\nHANDLER-APPENDED-3318".to_owned()
    }

    fn gap1d_package() -> Value {
        json!({
            "info": {"id": "ses_g"},
            "messages": [
                {"id": "m1", "type": "assistant", "content": [
                    {"type": "tool", "name": "write", "state": {"status": "completed",
                     "input": {"path": "docs/spec.md", "content": "SPEC-KEY-4410"}}},
                    {"type": "tool", "name": "write", "state": {"status": "completed",
                     "input": {"path": "src/handler.py", "content": handler_initial()}}}
                ]},
                {"id": "m2", "type": "assistant", "content": [
                    {"type": "tool", "name": "shell", "state": {"status": "completed",
                     "input": {"command": "echo hello > shell-made.txt"}}},
                    {"type": "tool", "name": "edit", "state": {"status": "completed",
                     "input": {"path": "src/handler.py",
                               "oldString": "HANDLER-KEY-6630",
                               "newString": handler_final()}}}
                ]},
                {"id": "m3", "type": "assistant", "content": [
                    {"type": "tool", "name": "write", "state": {"status": "completed",
                     "input": {"path": "summary.txt", "content": "9c2b6cd6 1"}}}
                ]}
            ]
        })
    }

    #[test]
    fn rebuild_writes_hash_verified_files_and_marks_the_rest_missing() {
        let target = workspace_with(&[]);
        let package = gap1d_package();
        // Source-side workspace state the manifest was built from.
        let source = workspace_with(&[
            ("docs/spec.md", "SPEC-KEY-4410"),
            ("src/handler.py", &handler_final()),
            ("summary.txt", "9c2b6cd6 1"),
            ("shell-made.txt", "hello\n"),
        ]);
        let manifest = build_artifact_manifest(&source, &policy()).unwrap();
        assert_eq!(manifest.entries.len(), 4);
        let report = rebuild_artifacts(&package, &manifest, &target, &policy()).unwrap();
        assert_eq!(report.rebuilt, 3, "{report:?}");
        assert_eq!(report.missing, 1);
        // Byte identity on disk.
        assert_eq!(
            std::fs::read_to_string(target.join("docs/spec.md")).unwrap(),
            "SPEC-KEY-4410"
        );
        assert_eq!(
            std::fs::read_to_string(target.join("src/handler.py")).unwrap(),
            handler_final()
        );
        assert_eq!(
            std::fs::read_to_string(target.join("summary.txt")).unwrap(),
            "9c2b6cd6 1"
        );
        // The shell-created file is explicitly MISSING with the reason.
        let missing: Vec<_> = report
            .entries
            .iter()
            .filter_map(|e| match e {
                RebuildOutcome::Missing { path, reason } => Some((path, reason)),
                _ => None,
            })
            .collect();
        assert_eq!(missing.len(), 1);
        assert_eq!(missing[0].0, "shell-made.txt");
        assert!(missing[0].1.contains("not derivable from transcript"));
        assert!(!target.join("shell-made.txt").exists());
    }

    #[test]
    fn rebuild_refuses_content_that_does_not_match_the_manifest() {
        let target = workspace_with(&[]);
        // Transcript says the file is "A", the manifest (source disk) says "B":
        // the content was changed outside write/edit after the write.
        let package = json!({
            "info": {"id": "ses_h"},
            "messages": [
                {"id": "m1", "type": "assistant", "content": [
                    {"type": "tool", "name": "write", "state": {"status": "completed",
                     "input": {"path": "f.txt", "content": "A"}}}
                ]}
            ]
        });
        let source = workspace_with(&[("f.txt", "B")]);
        let manifest = build_artifact_manifest(&source, &policy()).unwrap();
        let report = rebuild_artifacts(&package, &manifest, &target, &policy()).unwrap();
        assert_eq!(report.rebuilt, 0);
        assert_eq!(report.missing, 1);
        assert!(matches!(
            &report.entries[0],
            RebuildOutcome::Missing { reason, .. } if reason.contains("does not match manifest")
        ));
        assert!(!target.join("f.txt").exists());
    }

    #[test]
    fn rebuild_never_writes_outside_the_workspace() {
        let target = workspace_with(&[]);
        let package = json!({
            "info": {"id": "ses_i"},
            "messages": [
                {"id": "m1", "type": "assistant", "content": [
                    {"type": "tool", "name": "write", "state": {"status": "completed",
                     "input": {"path": "../../escape.txt", "content": "x"}}},
                    {"type": "tool", "name": "write", "state": {"status": "completed",
                     "input": {"path": "/etc/should-never-exist.txt", "content": "x"}}}
                ]}
            ]
        });
        let source = workspace_with(&[]);
        let manifest = build_artifact_manifest(&source, &policy()).unwrap();
        let report = rebuild_artifacts(&package, &manifest, &target, &policy()).unwrap();
        assert_eq!(report.rebuilt, 0);
        assert_eq!(report.missing, 0);
        // Neither escape target exists; derivation recorded both errors.
        let outside = target.parent().unwrap().join("escape.txt");
        assert!(!outside.exists());
        assert!(!Path::new("/etc/should-never-exist.txt").exists());
        let derivation = derive_final_contents(&package, &target).unwrap();
        assert!(derivation.errors.contains_key("../../escape.txt"));
        assert!(derivation.errors.contains_key("/etc/should-never-exist.txt"));
    }

    #[test]
    fn rebuild_containment_rejects_symlink_redirects_without_writing() {
        let target = workspace_with(&[]);
        // A symlinked directory inside the workspace pointing outside, with an
        // existing victim file outside: the rebuild must refuse before writing.
        let outside = workspace_with(&[("leak.txt", "ORIGINAL")]);
        std::fs::create_dir_all(target.join("docs")).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, target.join("docs").join("out")).unwrap();
        let package = json!({
            "info": {"id": "ses_j"},
            "messages": [
                {"id": "m1", "type": "assistant", "content": [
                    {"type": "tool", "name": "write", "state": {"status": "completed",
                     "input": {"path": "docs/out/leak.txt", "content": "secret-ish"}}}
                ]}
            ]
        });
        let source = workspace_with(&[("docs/out/leak.txt", "secret-ish")]);
        let manifest = build_artifact_manifest(&source, &policy()).unwrap();
        let report = rebuild_artifacts(&package, &manifest, &target, &policy()).unwrap();
        let (rebuilt, missing) = if cfg!(unix) { (0, 1) } else { (1, 0) };
        assert_eq!(report.rebuilt, rebuilt, "{report:?}");
        assert_eq!(report.missing, missing);
        if cfg!(unix) {
            assert!(matches!(
                &report.entries[0],
                RebuildOutcome::Missing { reason, .. }
                    if reason.contains("destination was left unchanged")
            ));
            assert_eq!(
                std::fs::read_to_string(outside.join("leak.txt")).unwrap(),
                "ORIGINAL",
                "external victim file must not be overwritten or deleted"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn rebuild_refuses_destination_file_symlink_to_existing_victim() {
        let target = workspace_with(&[]);
        let outside = workspace_with(&[("victim.txt", "ORIGINAL")]);
        std::os::unix::fs::symlink(
            outside.join("victim.txt"),
            target.join("leak.txt"),
        )
        .unwrap();
        let package = json!({
            "info": {"id": "ses_link_file"},
            "messages": [
                {"id": "m1", "type": "assistant", "content": [
                    {"type": "tool", "name": "write", "state": {"status": "completed",
                     "input": {"path": "leak.txt", "content": "OVERWRITE"}}}
                ]}
            ]
        });
        let source = workspace_with(&[("leak.txt", "OVERWRITE")]);
        let manifest = build_artifact_manifest(&source, &policy()).unwrap();
        let report = rebuild_artifacts(&package, &manifest, &target, &policy()).unwrap();
        assert_eq!(report.rebuilt, 0, "{report:?}");
        assert_eq!(report.missing, 1);
        assert!(matches!(
            &report.entries[0],
            RebuildOutcome::Missing { reason, .. } if reason.contains("symlink")
        ));
        assert_eq!(
            std::fs::read_to_string(outside.join("victim.txt")).unwrap(),
            "ORIGINAL"
        );
        assert!(std::fs::symlink_metadata(target.join("leak.txt"))
            .unwrap()
            .file_type()
            .is_symlink());
    }

    #[cfg(unix)]
    #[test]
    fn rebuild_refuses_parent_dir_symlink_and_preserves_existing_external_file() {
        let target = workspace_with(&[]);
        let outside = workspace_with(&[("victim.txt", "ORIGINAL")]);
        std::os::unix::fs::symlink(&outside, target.join("sub")).unwrap();
        let package = json!({
            "info": {"id": "ses_link_parent"},
            "messages": [
                {"id": "m1", "type": "assistant", "content": [
                    {"type": "tool", "name": "write", "state": {"status": "completed",
                     "input": {"path": "sub/victim.txt", "content": "OVERWRITE"}}}
                ]}
            ]
        });
        let source = workspace_with(&[("sub/victim.txt", "OVERWRITE")]);
        let manifest = build_artifact_manifest(&source, &policy()).unwrap();
        let report = rebuild_artifacts(&package, &manifest, &target, &policy()).unwrap();
        assert_eq!(report.rebuilt, 0, "{report:?}");
        assert_eq!(report.missing, 1);
        assert!(matches!(
            &report.entries[0],
            RebuildOutcome::Missing { reason, .. } if reason.contains("symlink")
        ));
        assert_eq!(
            std::fs::read_to_string(outside.join("victim.txt")).unwrap(),
            "ORIGINAL",
            "existing external target must survive untouched"
        );
    }

    #[cfg(unix)]
    #[test]
    fn write_contained_rejects_concurrent_symlink_swap_stress() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let target = workspace_with(&[]);
        let outside = workspace_with(&[]);
        std::fs::create_dir_all(target.join("sub")).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let swap_stop = Arc::clone(&stop);
        let swap_target = target.clone();
        let swap_outside = outside.clone();
        let swapper = std::thread::spawn(move || {
            let mut linked = false;
            while !swap_stop.load(Ordering::Relaxed) {
                let slot = swap_target.join("sub");
                let _ = std::fs::remove_file(&slot);
                let _ = std::fs::remove_dir_all(&slot);
                if linked {
                    let _ = std::fs::create_dir_all(&slot);
                } else {
                    let _ = std::os::unix::fs::symlink(&swap_outside, &slot);
                }
                linked = !linked;
                std::thread::yield_now();
            }
            let slot = swap_target.join("sub");
            let _ = std::fs::remove_file(&slot);
            let _ = std::fs::remove_dir_all(&slot);
            let _ = std::fs::create_dir_all(&slot);
        });
        let mut workers = Vec::new();
        for _ in 0..16 {
            let target = target.clone();
            let outside = outside.clone();
            workers.push(std::thread::spawn(move || {
                let mut succeeded = 0usize;
                let mut rejected = 0usize;
                for _ in 0..75 {
                    match write_contained(&target, "sub/leak.txt", b"EVIL") {
                        Ok(()) => succeeded += 1,
                        Err(_) => rejected += 1,
                    }
                    assert!(
                        !outside.join("leak.txt").exists(),
                        "write escaped through a concurrently swapped symlink"
                    );
                }
                (succeeded, rejected)
            }));
        }
        for worker in workers {
            let _ = worker.join().unwrap();
        }
        stop.store(true, Ordering::Relaxed);
        swapper.join().unwrap();
        assert!(!outside.join("leak.txt").exists());
    }

    #[test]
    fn rebuild_enforces_policy_caps_and_denylist_on_direct_manifests() {
        let target = workspace_with(&[]);
        let content = "12345";
        let hash = sha256_hex(content.as_bytes());
        let package = json!({
            "info": {"id": "ses_caps"},
            "messages": [
                {"id": "m1", "type": "assistant", "content": [
                    {"type": "tool", "name": "write", "state": {"status": "completed",
                     "input": {"path": "big.txt", "content": content}}},
                    {"type": "tool", "name": "write", "state": {"status": "completed",
                     "input": {"path": "opencode.db-journal", "content": "db"}}}
                ]}
            ]
        });
        let manifest = ArtifactManifest {
            schema_version: ARTIFACT_MANIFEST_SCHEMA_VERSION,
            source_root: "/x".into(),
            entries: vec![
                ArtifactEntry {
                    path: "big.txt".into(),
                    sha256: hash,
                    bytes: content.len() as u64,
                },
                ArtifactEntry {
                    path: "opencode.db-journal".into(),
                    sha256: sha256_hex(b"db"),
                    bytes: 2,
                },
            ],
            skipped: vec![],
        };
        let mut tight = policy();
        tight.max_artifact_bytes = 4;
        let report = rebuild_artifacts(&package, &manifest, &target, &tight).unwrap();
        assert_eq!(report.rebuilt, 0, "{report:?}");
        assert_eq!(report.missing, 2);
        assert!(!target.join("big.txt").exists());
        assert!(!target.join("opencode.db-journal").exists());
        assert!(report.entries.iter().any(|entry| matches!(
            entry,
            RebuildOutcome::Missing { path, reason }
                if path == "big.txt" && reason.contains("artifact cap")
        )));
        assert!(report.entries.iter().any(|entry| matches!(
            entry,
            RebuildOutcome::Missing { path, reason }
                if path == "opencode.db-journal" && reason.contains("denylist")
        )));

        let mut entry_cap = policy();
        entry_cap.max_artifact_entries = 1;
        assert!(matches!(
            rebuild_artifacts(&package, &manifest, &target, &entry_cap),
            Err(AdapterError::Manifest(reason)) if reason.contains("entry cap")
        ));
    }

    #[test]
    fn rebuild_caps_apply() {
        let target = workspace_with(&[]);
        let package = gap1d_package();
        let source = workspace_with(&[
            ("docs/spec.md", "SPEC-KEY-4410"),
            ("src/handler.py", &handler_final()),
            ("summary.txt", "9c2b6cd6 1"),
        ]);
        let manifest = build_artifact_manifest(&source, &policy()).unwrap();
        let mut tight = policy();
        tight.max_total_rebuild_bytes = 10;
        let report = rebuild_artifacts(&package, &manifest, &target, &tight).unwrap();
        // summary.txt is exactly 10 bytes and fits the inclusive cap; the
        // other two would exceed it and are reported MISSING instead.
        assert_eq!(report.rebuilt, 1);
        assert_eq!(report.missing, 2);
        assert_eq!(
            std::fs::read_to_string(target.join("summary.txt")).unwrap(),
            "9c2b6cd6 1"
        );
        assert!(report.entries.iter().filter(|e| matches!(
            e,
            RebuildOutcome::Missing { reason, .. } if reason.contains("total cap")
        )).count() == 2);
    }

    #[test]
    fn derivation_follows_message_order_and_absolute_target_paths() {
        let target = PathBuf::from("/home/t/src-b");
        let package = json!({
            "info": {"id": "ses_k"},
            "messages": [
                {"id": "m1", "type": "assistant", "content": [
                    {"type": "tool", "name": "write", "state": {"status": "completed",
                     "input": {"path": "a.md", "content": "one"}}},
                    {"type": "tool", "name": "write", "state": {"status": "completed",
                     "input": {"path": "a.md", "content": "two"}}},
                    {"type": "tool", "name": "write", "state": {"status": "completed",
                     "input": {"path": "/home/t/src-b/b.md", "content": "abs ok"}}},
                    {"type": "tool", "name": "edit", "state": {"status": "completed",
                     "input": {"path": "a.md", "oldString": "two", "newString": "three"}}}
                ]}
            ]
        });
        let derivation = derive_final_contents(&package, &target).unwrap();
        assert_eq!(derivation.contents.get("a.md").unwrap(), "three");
        assert_eq!(derivation.contents.get("b.md").unwrap(), "abs ok");
    }

    #[test]
    fn sha256_vectors_are_pinned() {
        use sha256_hex as hash;
        assert_eq!(
            hash(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hash(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hash(b"SPEC-KEY-4410"),
            "f9bb0384805920fdf5525dbb8bce5371104c66eb9d32c3a035b560ae8439fa80"
        );
    }
}
