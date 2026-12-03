use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

const DISALLOWED_DEP_NAMES: &[&str] = &[
    "rocksdb",
    "librocksdb-sys",
    "lmdb",
    "liblmdb-sys",
    "mdbx",
    "libmdbx",
    "leveldb",
    "sled-native",
    "cc",
    "bindgen",
    "cmake",
    "cxx",
];

const DISALLOWED_SOURCE_EXTENSIONS: &[&str] = &[
    "c", "cc", "cpp", "cxx", "h", "hpp", "m", "mm", "go", "java", "kt", "swift",
];

fn workspace_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(Path::parent)
        .unwrap()
        .to_path_buf()
}

fn walk_files(root: &Path, files: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(root).unwrap_or_else(|err| {
        panic!("failed to read directory {}: {err}", root.display());
    });
    for entry in entries {
        let entry = entry.unwrap();
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name == "target" || name == ".git" || name == ".idea" || name == ".vscode" {
            continue;
        }
        if path.is_dir() {
            walk_files(&path, files);
        } else if path.is_file() {
            files.push(path);
        }
    }
}

fn collect_workspace_files() -> Vec<PathBuf> {
    let mut files = Vec::new();
    walk_files(&workspace_root(), &mut files);
    files
}

#[test]
fn workspace_keeps_pure_rust_dependency_surface() {
    let files = collect_workspace_files();
    let mut offending = Vec::new();

    for file in files
        .iter()
        .filter(|path| path.file_name().is_some_and(|name| name == "Cargo.toml"))
    {
        let content = fs::read_to_string(file).unwrap_or_else(|err| {
            panic!("failed to read {}: {err}", file.display());
        });
        let lines = content.lines().collect::<Vec<_>>();
        for (idx, raw_line) in lines.iter().enumerate() {
            let line = raw_line.trim();
            if line.starts_with('#') || line.is_empty() {
                continue;
            }
            let normalized = line.replace(' ', "");
            for dep in DISALLOWED_DEP_NAMES {
                let prefix = format!("{dep}=");
                if normalized.starts_with(&prefix) {
                    offending.push(format!("{}:{} -> {}", file.display(), idx + 1, line));
                }
            }
        }
    }

    assert!(
        offending.is_empty(),
        "found non-Rust or FFI-oriented dependency declarations:\n{}",
        offending.join("\n")
    );
}

#[test]
fn workspace_has_no_non_rust_system_source_files_in_crates() {
    let crates_dir = workspace_root().join("crates");
    let mut files = Vec::new();
    walk_files(&crates_dir, &mut files);

    let mut offending = BTreeSet::new();
    for file in files {
        let is_build_script = file.file_name().is_some_and(|name| name == "build.rs");
        let ext = file
            .extension()
            .and_then(|ext| ext.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        if DISALLOWED_SOURCE_EXTENSIONS.contains(&ext.as_str()) {
            offending.insert(file.clone());
        }
        if is_build_script {
            offending.insert(file);
        }
    }

    assert!(
        offending.is_empty(),
        "found non-Rust low-level sources or build scripts:\n{}",
        offending
            .iter()
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>()
            .join("\n")
    );
}
