use crate::{
    pclntab,
    profile::{self, Product, Profile},
    sha256, transaction,
};
use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;
use std::{
    env, fs,
    path::{Path, PathBuf},
};

const APP_BIN_NAMES: &[&str] = &[
    "language_server.exe",
    "language_server",
    "language_server_macos_arm64",
    "language_server_macos_arm",
    "language_server_macos",
    "language_server_linux_x64",
    "language_server_linux_arm64",
    "language_server_linux_arm",
];

const CLI_DIR_REL_PATHS: &[&str] = &[
    "agy.exe",
    "agy",
    "bin/agy.exe",
    "bin/agy",
    "resources/app/extensions/antigravity/bin/agy.exe",
    "resources/app/extensions/antigravity/bin/agy",
    "resources/app/extensions/agy/bin/agy.exe",
    "resources/app/extensions/agy/bin/agy",
    "Contents/Resources/app/extensions/antigravity/bin/agy",
    "Contents/Resources/app/extensions/agy/bin/agy",
];

const APP_DIR_SUBDIRS: &[&str] = &[
    "resources/bin",
    "Contents/Resources/bin",
    "bin",
    "resources/app/bin",
    "Contents/Resources/app/bin",
    "resources/app/extensions/antigravity/bin",
    "Contents/Resources/app/extensions/antigravity/bin",
    ".",
];

const CLI_ANTIGRAVITY_REL_PATHS: &[&str] = &[
    "resources/app/extensions/antigravity/bin/agy.exe",
    "resources/app/extensions/antigravity/bin/agy",
    "resources/app/extensions/agy/bin/agy.exe",
    "resources/app/extensions/agy/bin/agy",
    "Contents/Resources/app/extensions/antigravity/bin/agy.exe",
    "Contents/Resources/app/extensions/antigravity/bin/agy",
    "Contents/Resources/app/extensions/agy/bin/agy.exe",
    "Contents/Resources/app/extensions/agy/bin/agy",
];

const APP_ANTIGRAVITY_SUBDIRS: &[&str] = &[
    "resources/bin",
    "Contents/Resources/bin",
    "bin",
    "resources/app/bin",
    "Contents/Resources/app/bin",
    "resources/app/extensions/antigravity/bin",
    "Contents/Resources/app/extensions/antigravity/bin",
];

#[derive(Clone, Debug, Serialize)]
pub struct Installation {
    pub product: Product,
    pub path: PathBuf,
    pub version: Option<String>,
    pub profile: Option<&'static str>,
    pub state: String,
    pub sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context_limit: Option<u32>,
    pub original_backup: Option<PathBuf>,
    pub detail: String,
}

fn home_dir() -> Option<PathBuf> {
    env::var_os("USERPROFILE")
        .or_else(|| env::var_os("HOME"))
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn platform_antigravity_dirs(home: Option<&Path>) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if cfg!(windows) {
        for var in ["LOCALAPPDATA", "ProgramFiles", "ProgramFiles(x86)"] {
            if let Some(val) = env::var_os(var).filter(|v| !v.is_empty()) {
                let base = PathBuf::from(val);
                roots.push(if var == "LOCALAPPDATA" {
                    base.join("Programs")
                } else {
                    base
                });
            }
        }
    } else if cfg!(target_os = "macos") {
        roots.push(PathBuf::from("/Applications"));
        if let Some(h) = home {
            roots.push(h.join("Applications"));
        }
    } else {
        roots.push(PathBuf::from("/opt"));
        roots.push(PathBuf::from("/usr/share"));
        roots.push(PathBuf::from("/usr/lib"));
        if let Some(h) = home {
            roots.push(h.join(".local/share"));
        }
    }
    let mut dirs = Vec::new();
    for root in roots {
        let Ok(meta) = fs::symlink_metadata(&root) else {
            continue;
        };
        if !meta.is_dir() || meta.file_type().is_symlink() {
            continue;
        }
        let Ok(entries) = fs::read_dir(&root) else {
            continue;
        };
        let mut matched: Vec<PathBuf> = entries
            .take(256)
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_type()
                    .is_ok_and(|ft| ft.is_dir() && !ft.is_symlink())
            })
            .map(|e| e.path())
            .filter(|p| {
                p.file_name().is_some_and(|n| {
                    n.to_string_lossy()
                        .to_ascii_lowercase()
                        .contains("antigravity")
                })
            })
            .collect();
        matched.sort();
        dirs.extend(matched);
    }
    dirs
}

pub fn locate(product: Product, explicit: Option<&Path>) -> Result<Option<PathBuf>> {
    if let Some(path) = explicit {
        ensure!(
            !fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()),
            "refusing symbolic-link path: {}",
            path.display()
        );
        let path = if path.is_dir() {
            match product {
                Product::Cli => CLI_DIR_REL_PATHS
                    .iter()
                    .map(|rel| path.join(rel))
                    .find(|p| {
                        p.is_file()
                            || fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink())
                    })
                    .unwrap_or_else(|| path.join(if cfg!(windows) { "agy.exe" } else { "agy" })),
                Product::App => APP_DIR_SUBDIRS
                    .iter()
                    .flat_map(|&subdir| {
                        APP_BIN_NAMES.iter().map(move |&name| {
                            if subdir == "." {
                                path.join(name)
                            } else {
                                path.join(subdir).join(name)
                            }
                        })
                    })
                    .find(|p| {
                        p.is_file()
                            || fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink())
                    })
                    .unwrap_or_else(|| {
                        path.join(if cfg!(windows) {
                            "resources/bin/language_server.exe"
                        } else {
                            "resources/bin/language_server"
                        })
                    }),
            }
        } else if product == Product::App
            && path
                .file_name()
                .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("Antigravity.exe"))
        {
            path.parent()
                .context("App executable has no parent directory")?
                .join("resources/bin/language_server.exe")
        } else {
            path.to_owned()
        };
        ensure!(
            !fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink()),
            "refusing symbolic-link target: {}",
            path.display()
        );
        ensure!(path.is_file(), "file not found: {}", path.display());
        return Ok(Some(fs::canonicalize(path)?));
    }

    let home = home_dir();
    let ag_dirs = platform_antigravity_dirs(home.as_deref());
    let path_var = env::var_os("PATH").unwrap_or_default();
    let mut candidates = Vec::new();

    match product {
        Product::Cli => {
            if let Some(local) = env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
                candidates.push(PathBuf::from(local).join("agy/bin/agy.exe"));
            }
            if let Some(ref h) = home {
                for sub in [
                    ".gemini/bin/agy.exe",
                    ".gemini/bin/agy",
                    ".local/bin/agy.exe",
                    ".local/bin/agy",
                ] {
                    candidates.push(h.join(sub));
                }
            }
            let cli_bin = if cfg!(windows) { "agy.exe" } else { "agy" };
            for directory in env::split_paths(&path_var) {
                candidates.push(directory.join(cli_bin));
            }
            for dir in &ag_dirs {
                for rel in CLI_ANTIGRAVITY_REL_PATHS {
                    candidates.push(dir.join(rel));
                }
            }
        }
        Product::App => {
            if let Some(local) = env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
                candidates.push(
                    PathBuf::from(local)
                        .join("Programs/antigravity/resources/bin/language_server.exe"),
                );
            }
            for dir in &ag_dirs {
                for subdir in APP_ANTIGRAVITY_SUBDIRS {
                    for bin_name in APP_BIN_NAMES {
                        candidates.push(dir.join(subdir).join(bin_name));
                    }
                }
            }
            for directory in env::split_paths(&path_var) {
                for bin_name in APP_BIN_NAMES {
                    candidates.push(directory.join(bin_name));
                }
            }
        }
    }

    for candidate in candidates {
        if candidate.is_file()
            && fs::symlink_metadata(&candidate)
                .is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
        {
            return Ok(Some(fs::canonicalize(candidate)?));
        }
    }
    Ok(None)
}

fn valid_original(path: &Path, profile: &Profile) -> bool {
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return false;
    };
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.len() != profile.size as u64
    {
        return false;
    }
    fs::read(path).is_ok_and(|data| sha256(&data) == profile.original_sha256)
}

fn legacy_original(target: &Path, profile: &Profile) -> Option<PathBuf> {
    let parent = target.parent()?;
    let filename = target.file_name()?.to_str()?;
    let names = [
        profile.legacy_backup_name.to_string(),
        format!("{filename}.bak"),
    ];
    names
        .iter()
        .map(|name| parent.join(name))
        .find(|path| valid_original(path, profile))
}

fn valid_pclntab_backup(
    backup_path: &Path,
    expected_hash: Option<&str>,
) -> Option<pclntab::Analysis> {
    let metadata = fs::symlink_metadata(backup_path).ok()?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return None;
    }
    let bytes = fs::read(backup_path).ok()?;
    if !expected_hash.is_none_or(|h| sha256(&bytes) == h) {
        return None;
    }
    let analysis = pclntab::analyze(&bytes, None).ok()?;
    (analysis.status == pclntab::BinaryStatus::Unpatched && analysis.host_entry_recognised)
        .then_some(analysis)
}

fn is_valid_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn external_pclntab_backup(
    target: &Path,
    current_hash: &str,
) -> Option<(PathBuf, pclntab::Analysis)> {
    let filename = target.file_name()?.to_str()?;
    if let Some(parent) = target.parent() {
        let sibling = parent.join(format!("{filename}.bak"));
        if let Some(analysis) = valid_pclntab_backup(&sibling, None) {
            return Some((sibling, analysis));
        }
    }
    let patches_dir = home_dir()?.join(".gemini").join("agy-patches");
    let dir_meta = fs::symlink_metadata(&patches_dir).ok()?;
    if !dir_meta.is_dir() || dir_meta.file_type().is_symlink() {
        return None;
    }
    let prefix = format!("{filename}-");
    let mut entries: Vec<PathBuf> = fs::read_dir(&patches_dir)
        .ok()?
        .take(512)
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_type()
                .is_ok_and(|ft| ft.is_file() && !ft.is_symlink())
        })
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .and_then(|name| name.strip_prefix(&prefix))
                .and_then(|rest| rest.strip_suffix(".json"))
                .is_some_and(|mid| mid.contains("manifest"))
        })
        .collect();
    entries.sort();
    for manifest_path in entries {
        let Ok(raw) = fs::read(&manifest_path) else {
            continue;
        };
        let Ok(val) = serde_json::from_slice::<serde_json::Value>(&raw) else {
            continue;
        };
        let Some(patched_sha) = val.get("patched_sha256").and_then(|v| v.as_str()) else {
            continue;
        };
        if !patched_sha.eq_ignore_ascii_case(current_hash) {
            continue;
        }
        let Some(orig_sha_raw) = val.get("sha256").and_then(|v| v.as_str()) else {
            continue;
        };
        if !is_valid_sha256_hex(orig_sha_raw) {
            continue;
        }
        let orig_sha = orig_sha_raw.to_ascii_lowercase();
        let Some(backup_str) = val.get("backup_path").and_then(|v| v.as_str()) else {
            continue;
        };
        let backup_path = PathBuf::from(backup_str);
        if let Some(analysis) = valid_pclntab_backup(&backup_path, Some(&orig_sha)) {
            return Some((backup_path, analysis));
        }
    }
    None
}

struct Classification {
    state: &'static str,
    version: Option<String>,
    profile: Option<&'static str>,
    context_limit: Option<u32>,
    original_backup: Option<PathBuf>,
    detail: String,
}

impl Classification {
    fn modified() -> Self {
        Self {
            state: "modified",
            version: None,
            profile: None,
            context_limit: None,
            original_backup: None,
            detail: "Current bytes differ from both the supported original and the recorded patch; no write is allowed.".to_owned(),
        }
    }
}

pub fn inspect(product: Product, path: &Path) -> Result<Installation> {
    let static_profile = profile::get(product);
    let metadata =
        fs::symlink_metadata(path).with_context(|| format!("read metadata: {}", path.display()))?;
    ensure!(
        !metadata.file_type().is_symlink(),
        "refusing symbolic-link target: {}",
        path.display()
    );
    ensure!(
        metadata.is_file(),
        "target is not a regular file: {}",
        path.display()
    );
    let current = fs::read(path)?;
    let hash = sha256(&current);
    let pcln = pclntab::analyze(&current, None);

    let class = if hash == static_profile.original_sha256 && current.len() == static_profile.size {
        Classification {
            state: "original",
            version: Some(static_profile.version.to_owned()),
            profile: Some(static_profile.id),
            context_limit: None,
            original_backup: None,
            detail: "Verified pristine build; ready to plan a patch.".to_owned(),
        }
    } else if matches!(
        &pcln,
        Ok(a) if a.status == pclntab::BinaryStatus::Unpatched && a.host_entry_recognised
    ) {
        let a = pcln.as_ref().expect("checked Ok");
        Classification {
            state: "original",
            version: Some(format!("{}-{}", a.format, a.arch)),
            profile: Some(a.profile_id),
            context_limit: None,
            original_backup: None,
            detail: format!(
                "Verified Go pclntab layout ({}); ready to plan a patch.",
                a.host_symbol
            ),
        }
    } else if let Some(receipt) = transaction::load_receipt(path)? {
        if pclntab::is_pclntab_profile(&receipt.profile) {
            let valid_bak = valid_pclntab_backup(&receipt.backup, Some(&receipt.original_sha256));
            match valid_bak {
                Some(bak_a)
                    if receipt.status == "prepared"
                        && (hash == receipt.patched_sha256
                            || receipt.previous_sha256.as_deref() == Some(hash.as_str())) =>
                {
                    Classification {
                        state: "interrupted",
                        version: Some(format!("{}-{}", bak_a.format, bak_a.arch)),
                        profile: Some(bak_a.profile_id),
                        context_limit: receipt.context_limit,
                        original_backup: Some(receipt.backup),
                        detail: "An interrupted transaction is recoverable; run restore or build a fresh patch from the verified original.".to_owned(),
                    }
                }
                Some(bak_a) if hash == receipt.patched_sha256 => Classification {
                    state: "patched",
                    version: Some(format!("{}-{}", bak_a.format, bak_a.arch)),
                    profile: Some(bak_a.profile_id),
                    context_limit: receipt
                        .context_limit
                        .or_else(|| pcln.as_ref().ok().map(|a| a.context_limit)),
                    original_backup: Some(receipt.backup),
                    detail: "Managed patch; pristine backup verified.".to_owned(),
                },
                _ => Classification::modified(),
            }
        } else if receipt.profile == static_profile.id
            && receipt.original_sha256 == static_profile.original_sha256
        {
            if receipt.status == "prepared"
                && (hash == receipt.patched_sha256
                    || receipt.previous_sha256.as_deref() == Some(hash.as_str()))
                && valid_original(&receipt.backup, static_profile)
            {
                Classification {
                    state: "interrupted",
                    version: Some(static_profile.version.to_owned()),
                    profile: Some(static_profile.id),
                    context_limit: None,
                    original_backup: Some(receipt.backup),
                    detail: "An interrupted transaction is recoverable; run restore or build a fresh patch from the verified original.".to_owned(),
                }
            } else if hash == receipt.patched_sha256
                && valid_original(&receipt.backup, static_profile)
            {
                Classification {
                    state: "patched",
                    version: Some(static_profile.version.to_owned()),
                    profile: Some(static_profile.id),
                    context_limit: None,
                    original_backup: Some(receipt.backup),
                    detail: "Managed patch; pristine backup verified.".to_owned(),
                }
            } else if hash == static_profile.legacy_sha256 {
                Classification {
                    state: "legacy-patched",
                    version: Some(static_profile.version.to_owned()),
                    profile: Some(static_profile.id),
                    context_limit: None,
                    original_backup: legacy_original(path, static_profile),
                    detail:
                        "Known earlier patch; pristine backup is needed to reconfigure or adopt it."
                            .to_owned(),
                }
            } else {
                Classification::modified()
            }
        } else {
            bail!("receipt does not match any supported {} profile", product);
        }
    } else if matches!(
        &pcln,
        Ok(a) if a.status == pclntab::BinaryStatus::AlreadyPatched
    ) {
        let a = pcln.as_ref().expect("checked Ok");
        let backup = external_pclntab_backup(path, &hash).map(|(p, _)| p);
        Classification {
            state: "legacy-patched",
            version: Some(format!("{}-{}", a.format, a.arch)),
            profile: Some(a.profile_id),
            context_limit: Some(a.context_limit),
            original_backup: backup,
            detail: "Detected pclntab patch without a local .agy-context receipt; verified pristine backup is required to restore or reconfigure.".to_owned(),
        }
    } else if hash == static_profile.legacy_sha256 {
        Classification {
            state: "legacy-patched",
            version: Some(static_profile.version.to_owned()),
            profile: Some(static_profile.id),
            context_limit: None,
            original_backup: legacy_original(path, static_profile),
            detail:
                "Known earlier patch; can adopt or reconfigure from a verified pristine backup."
                    .to_owned(),
        }
    } else {
        let detail = match &pcln {
            Ok(a) if a.status == pclntab::BinaryStatus::UnknownOrPartial => {
                "Go pclntab symbols found, but instruction layout is modified or partially patched; no write is allowed.".to_owned()
            }
            Err(err) if pclntab::is_supported_container(&current) => {
                format!(
                    "Unknown binary hash or incompatible Go layout ({err}). Run profiles for supported targets."
                )
            }
            _ => {
                "Unknown binary hash or incompatible Go layout. Run profiles for supported targets."
                    .to_owned()
            }
        };
        Classification {
            state: "unsupported",
            version: None,
            profile: None,
            context_limit: None,
            original_backup: None,
            detail,
        }
    };

    Ok(Installation {
        product,
        path: path.to_owned(),
        version: class.version,
        profile: class.profile,
        state: class.state.into(),
        sha256: hash,
        context_limit: class.context_limit,
        original_backup: class.original_backup,
        detail: class.detail,
    })
}

pub fn original(installation: &Installation) -> Result<Vec<u8>> {
    let static_profile = profile::get(installation.product);
    let path = if installation.state == "original" {
        &installation.path
    } else if let Some(backup) = &installation.original_backup {
        backup
    } else {
        bail!(
            "{} cannot be patched safely: {}",
            installation.path.display(),
            installation.detail
        )
    };
    ensure!(
        !fs::symlink_metadata(path)
            .with_context(|| format!("read pristine source metadata: {}", path.display()))?
            .file_type()
            .is_symlink(),
        "refusing symbolic-link pristine source: {}",
        path.display()
    );
    let original =
        fs::read(path).with_context(|| format!("read pristine source: {}", path.display()))?;
    if installation.profile == Some(static_profile.id) {
        ensure!(
            original.len() == static_profile.size
                && sha256(&original) == static_profile.original_sha256,
            "pristine source changed or does not match the supported profile"
        );
    } else if installation
        .profile
        .is_some_and(pclntab::is_pclntab_profile)
    {
        let expected_receipt = if installation.state != "original" {
            transaction::load_receipt(&installation.path)?
        } else {
            None
        };
        if let Some(receipt) = expected_receipt {
            ensure!(
                sha256(&original) == receipt.original_sha256,
                "pristine source does not match receipt original hash"
            );
        }
        let a = pclntab::analyze(&original, None)
            .context("pristine source failed pclntab verification")?;
        ensure!(
            a.status == pclntab::BinaryStatus::Unpatched && a.host_entry_recognised,
            "pristine source is not an unpatched compatible Go backend"
        );
    } else {
        bail!("unsupported installation profile");
    }
    Ok(original)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_explicit_path_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        assert!(locate(Product::Cli, Some(&dir.path().join("missing.exe"))).is_err());
    }

    #[test]
    fn unknown_build_is_reported_without_writing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agy.exe");
        fs::write(&path, b"not a supported executable").unwrap();
        let result = inspect(Product::Cli, &path).unwrap();
        assert_eq!(result.state, "unsupported");
        assert!(result.version.is_none());
        assert!(result.profile.is_none());
        assert!(original(&result).is_err());
        assert_eq!(fs::read(path).unwrap(), b"not a supported executable");
    }

    #[test]
    fn accepts_app_root_and_main_executable_paths() {
        let dir = tempfile::tempdir().unwrap();
        let backend = dir.path().join("resources/bin/language_server.exe");
        fs::create_dir_all(backend.parent().unwrap()).unwrap();
        fs::write(&backend, b"fixture").unwrap();
        let main = dir.path().join("Antigravity.exe");
        fs::write(&main, b"electron fixture").unwrap();
        let expected = fs::canonicalize(backend).unwrap();
        assert_eq!(
            locate(Product::App, Some(dir.path())).unwrap(),
            Some(expected.clone())
        );
        assert_eq!(locate(Product::App, Some(&main)).unwrap(), Some(expected));
    }

    #[test]
    fn inspects_and_loads_pristine_pclntab_binary() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("synthetic_cli.exe");
        let pristine = pclntab::synthetic_pe_x86_64();
        fs::write(&path, &pristine).unwrap();

        let inst = inspect(Product::Cli, &path).unwrap();
        assert_eq!(inst.state, "original");
        assert_eq!(inst.version.as_deref(), Some("pe-x86_64"));
        assert!(inst.profile.is_some_and(pclntab::is_pclntab_profile));
        assert_eq!(inst.context_limit, None);
        assert!(inst.original_backup.is_none());
        assert_eq!(original(&inst).unwrap(), pristine);
    }

    #[test]
    fn detects_legacy_pclntab_patch_and_verifies_sibling_backup() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("synthetic_backend.exe");
        let pristine = pclntab::synthetic_pe_x86_64();
        let patched = pclntab::patch(&pristine, pclntab::HIGH_CONTEXT_LIMIT).unwrap();
        fs::write(&path, &patched.bytes).unwrap();

        let without_bak = inspect(Product::App, &path).unwrap();
        assert_eq!(without_bak.state, "legacy-patched");
        assert_eq!(without_bak.context_limit, Some(pclntab::HIGH_CONTEXT_LIMIT));
        assert!(without_bak.original_backup.is_none());
        assert!(original(&without_bak).is_err());

        let bak_path = dir.path().join("synthetic_backend.exe.bak");
        fs::write(&bak_path, &pristine).unwrap();

        let with_bak = inspect(Product::App, &path).unwrap();
        assert_eq!(with_bak.state, "legacy-patched");
        assert_eq!(
            with_bak.original_backup.as_deref(),
            Some(bak_path.as_path())
        );
        assert_eq!(original(&with_bak).unwrap(), pristine);
    }
}
