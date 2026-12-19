//! Driver for the session-portability adapter (P0 round 7).
//!
//! Thin CLI over `evoremote_controller::session_portability` — all logic
//! lives in the library; this binary only parses arguments, reads/writes
//! files, and maps adapter outcomes to exit codes:
//!
//! - `0` success (an explicit MISSING report is still `0`: it is a legal,
//!   reported outcome, not an error)
//! - `2` adapter rejection (session id conflict, subpath escape, policy cap,
//!   illegal path) — the error is printed as JSON on stdout
//!
//! Subcommands:
//!
//! ```text
//! session-migrate manifest --workspace DIR --out FILE
//! session-migrate import-check --package FILE --manifest FILE
//!     --source-root DIR --target-root DIR --existing-ids FILE --out-dir DIR
//! session-migrate rebuild --package FILE --manifest FILE --workspace DIR --out FILE
//! session-migrate subpath --root DIR --subpath STRING
//! session-migrate session-id --package FILE
//! ```
//!
//! `--existing-ids` is a JSON array of session ids already present in the
//! target store (the caller collects them from `opencode session list`).

use evoremote_controller::session_portability::{
    build_artifact_manifest, ensure_session_is_new, migrate_path_references, package_session_id,
    parse_package, rebuild_artifacts, validate_package_subpath, validate_subpath, AdapterError,
    ArtifactManifest, PackagePolicy, PathMapping,
};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

fn fail(error: &AdapterError) -> ! {
    let payload = serde_json::json!({
        "error": error.code(),
        "message": error.to_string(),
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&payload).unwrap_or_else(|_| error.to_string())
    );
    std::process::exit(2);
}

fn read_file(path: &Path) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|error| {
        eprintln!("cannot read {}: {error}", path.display());
        std::process::exit(2);
    })
}

/// Reads at most `limit` bytes; a larger input is rejected before parsing
/// so an oversized package or manifest cannot exhaust memory.
fn read_file_capped(path: &Path, limit: usize, label: &str) -> Result<Vec<u8>, String> {
    let file = std::fs::File::open(path)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    if bytes.len() > limit {
        return Err(format!(
            "{label} {} is above the {limit} byte cap",
            path.display()
        ));
    }
    Ok(bytes)
}

fn write_file(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap_or_else(|error| {
            eprintln!("cannot create {}: {error}", parent.display());
            std::process::exit(2);
        });
    }
    std::fs::write(path, content).unwrap_or_else(|error| {
        eprintln!("cannot write {}: {error}", path.display());
        std::process::exit(2);
    });
}

/// Minimal argument map: `--key value` pairs only.
struct Args(BTreeMap<String, String>);

impl Args {
    fn parse(iter: impl Iterator<Item = String>) -> (String, Self) {
        let mut items = iter.peekable();
        let command = items.next().unwrap_or_else(|| {
            eprintln!("usage: session-migrate <subcommand> [--key value ...]");
            std::process::exit(2);
        });
        let mut map = BTreeMap::new();
        while let Some(key) = items.next() {
            let Some(value) = items.peek() else {
                eprintln!("missing value for {key}");
                std::process::exit(2);
            };
            if !key.starts_with("--") {
                eprintln!("unexpected argument {key:?} (expected --key value pairs)");
                std::process::exit(2);
            }
            map.insert(key.trim_start_matches("--").to_owned(), value.clone());
            items.next();
        }
        (command, Args(map))
    }

    fn require(&self, key: &str) -> String {
        self.0
            .get(key)
            .cloned()
            .unwrap_or_else(|| {
                eprintln!("missing required --{key}");
                std::process::exit(2);
            })
    }
}

fn main() {
    let (command, args) = Args::parse(std::env::args().skip(1));
    let policy = PackagePolicy::default();
    match command.as_str() {
        "manifest" => {
            let workspace = PathBuf::from(args.require("workspace"));
            let out = PathBuf::from(args.require("out"));
            let manifest = match build_artifact_manifest(&workspace, &policy) {
                Ok(manifest) => manifest,
                Err(error) => fail(&error),
            };
            let summary = serde_json::json!({
                "entries": manifest.entries.len(),
                "skipped": manifest.skipped.len(),
                "source_root": manifest.source_root,
            });
            write_file(&out, &manifest.to_json_pretty().unwrap_or_else(|error| fail(&error)));
            println!(
                "{}",
                serde_json::to_string_pretty(&summary).unwrap()
            );
        }
        "session-id" => {
            let package = read_file_capped(
                Path::new(&args.require("package")),
                policy.max_package_bytes,
                "state package",
            )
            .unwrap_or_else(|reason| fail(&AdapterError::Package(reason)));
            let package = match parse_package(&package, &policy) {
                Ok(package) => package,
                Err(error) => fail(&error),
            };
            let id = package_session_id(&package).unwrap_or_default();
            println!("{id}");
        }
        "import-check" => {
            let package_bytes = read_file_capped(
                Path::new(&args.require("package")),
                policy.max_package_bytes,
                "state package",
            )
            .unwrap_or_else(|reason| fail(&AdapterError::Package(reason)));
            let manifest_bytes = read_file_capped(
                Path::new(&args.require("manifest")),
                policy.max_manifest_bytes,
                "artifact manifest",
            )
            .unwrap_or_else(|reason| fail(&AdapterError::Manifest(reason)));
            let existing_ids_bytes = read_file(Path::new(&args.require("existing-ids")));
            let source_root = PathBuf::from(args.require("source-root"));
            let target_root = PathBuf::from(args.require("target-root"));
            let out_dir = PathBuf::from(args.require("out-dir"));

            let existing_ids: Vec<String> = serde_json::from_slice(&existing_ids_bytes)
                .unwrap_or_else(|error| {
                    eprintln!("--existing-ids must be a JSON array of strings: {error}");
                    std::process::exit(2);
                });
            let mut package = match parse_package(&package_bytes, &policy) {
                Ok(package) => package,
                Err(error) => fail(&error),
            };
            let manifest = match ArtifactManifest::parse(&manifest_bytes, &policy) {
                Ok(manifest) => manifest,
                Err(error) => fail(&error),
            };
            if let Err(error) = ensure_session_is_new(&package, &existing_ids) {
                fail(&error);
            }
            if let Err(error) = validate_package_subpath(&package, &target_root, &policy) {
                fail(&error);
            }
            let mapping = PathMapping {
                source_root,
                target_root,
            };
            let report = match migrate_path_references(&mut package, &mapping, &manifest) {
                Ok(report) => report,
                Err(error) => fail(&error),
            };
            let migrated = serde_json::to_string_pretty(&package)
                .unwrap_or_else(|error| fail(&AdapterError::Package(error.to_string())));
            let migration_report = serde_json::to_string_pretty(&report)
                .unwrap_or_else(|error| fail(&AdapterError::Package(error.to_string())));
            write_file(&out_dir.join("import.json"), &migrated);
            write_file(&out_dir.join("path-migration.json"), &migration_report);
            write_file(
                &out_dir.join("artifact-manifest.json"),
                &manifest.to_json_pretty().unwrap_or_else(|error| fail(&error)),
            );
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "session_id": package_session_id(&package),
                    "migration": report.summary,
                }))
                .unwrap()
            );
        }
        "rebuild" => {
            let package = read_file_capped(
                Path::new(&args.require("package")),
                policy.max_package_bytes,
                "state package",
            )
            .unwrap_or_else(|reason| fail(&AdapterError::Package(reason)));
            let manifest_bytes = read_file_capped(
                Path::new(&args.require("manifest")),
                policy.max_manifest_bytes,
                "artifact manifest",
            )
            .unwrap_or_else(|reason| fail(&AdapterError::Manifest(reason)));
            let workspace = PathBuf::from(args.require("workspace"));
            let out = PathBuf::from(args.require("out"));
            let package = match parse_package(&package, &policy) {
                Ok(package) => package,
                Err(error) => fail(&error),
            };
            let manifest = match ArtifactManifest::parse(&manifest_bytes, &policy) {
                Ok(manifest) => manifest,
                Err(error) => fail(&error),
            };
            let report = match rebuild_artifacts(&package, &manifest, &workspace, &policy) {
                Ok(report) => report,
                Err(error) => fail(&error),
            };
            let text = serde_json::to_string_pretty(&report)
                .unwrap_or_else(|error| fail(&AdapterError::Package(error.to_string())));
            write_file(&out, &text);
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "rebuilt": report.rebuilt,
                    "missing": report.missing,
                    "total_bytes": report.total_bytes,
                }))
                .unwrap()
            );
        }
        "subpath" => {
            let root = PathBuf::from(args.require("root"));
            let subpath = args.require("subpath");
            match validate_subpath(&root, &subpath, &policy) {
                Ok(validated) => println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "normalized": validated.normalized,
                        "traversal_hops": validated.traversal_hops,
                    }))
                    .unwrap()
                ),
                Err(error) => fail(&error),
            }
        }
        other => {
            eprintln!("unknown subcommand {other:?}");
            std::process::exit(2);
        }
    }
    let _ = std::io::stdout().flush();
}
