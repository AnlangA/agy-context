use crate::{
    profile::{self, Product, Profile},
    sha256, transaction,
};
use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;
use std::{
    env, fs,
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, Serialize)]
pub struct Installation {
    pub product: Product,
    pub path: PathBuf,
    pub version: Option<&'static str>,
    pub profile: Option<&'static str>,
    pub state: String,
    pub sha256: String,
    pub original_backup: Option<PathBuf>,
    pub detail: String,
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
                Product::Cli => path.join("agy.exe"),
                Product::App => [
                    path.join("resources/bin/language_server.exe"),
                    path.join("bin/language_server.exe"),
                    path.join("language_server.exe"),
                ]
                .into_iter()
                .find(|p| p.is_file())
                .unwrap_or_else(|| path.join("resources/bin/language_server.exe")),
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
        ensure!(path.is_file(), "file not found: {}", path.display());
        ensure!(
            !fs::symlink_metadata(&path)?.file_type().is_symlink(),
            "refusing symbolic-link target: {}",
            path.display()
        );
        return Ok(Some(fs::canonicalize(path)?));
    }
    let mut candidates = Vec::new();
    if let Some(local) = env::var_os("LOCALAPPDATA") {
        candidates.push(PathBuf::from(local).join(match product {
            Product::Cli => "agy/bin/agy.exe",
            Product::App => "Programs/antigravity/resources/bin/language_server.exe",
        }));
    }
    if product == Product::Cli {
        for directory in env::split_paths(&env::var_os("PATH").unwrap_or_default()) {
            candidates.push(directory.join("agy.exe"));
        }
    }
    for candidate in candidates {
        if candidate.is_file() {
            ensure!(
                !fs::symlink_metadata(&candidate)?.file_type().is_symlink(),
                "refusing symbolic-link target: {}",
                candidate.display()
            );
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

pub fn inspect(product: Product, path: &Path) -> Result<Installation> {
    let profile = profile::get(product);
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
    let (state, backup, detail) = if hash == profile.original_sha256 {
        (
            "original",
            None,
            "Verified pristine build; ready to plan a patch.".to_string(),
        )
    } else if let Some(receipt) = transaction::load_receipt(path)? {
        ensure!(
            receipt.profile == profile.id && receipt.original_sha256 == profile.original_sha256,
            "receipt does not match the supported {} profile",
            product
        );
        if receipt.status == "prepared"
            && (hash == receipt.patched_sha256
                || receipt.previous_sha256.as_deref() == Some(hash.as_str()))
            && valid_original(&receipt.backup, profile)
        {
            ("interrupted",Some(receipt.backup),"An interrupted transaction is recoverable; run restore or build a fresh patch from the verified original.".to_string())
        } else if hash == receipt.patched_sha256 && valid_original(&receipt.backup, profile) {
            (
                "patched",
                Some(receipt.backup),
                "Managed patch; pristine backup verified.".to_string(),
            )
        } else if hash == profile.legacy_sha256 {
            let backup = legacy_original(path, profile);
            (
                "legacy-patched",
                backup,
                "Known earlier patch; pristine backup is needed to reconfigure or adopt it."
                    .to_string(),
            )
        } else {
            ("modified",None,"Current bytes differ from both the supported original and the recorded patch; no write is allowed.".to_string())
        }
    } else if hash == profile.legacy_sha256 {
        (
            "legacy-patched",
            legacy_original(path, profile),
            "Known earlier patch; can adopt or reconfigure from a verified pristine backup."
                .to_string(),
        )
    } else {
        ("unsupported",None,"Unknown binary hash. This release refuses unverified builds; run profiles for supported versions.".to_string())
    };
    Ok(Installation {
        product,
        path: path.to_owned(),
        version: matches!(
            state,
            "original" | "patched" | "legacy-patched" | "interrupted"
        )
        .then_some(profile.version),
        profile: matches!(
            state,
            "original" | "patched" | "legacy-patched" | "interrupted"
        )
        .then_some(profile.id),
        state: state.into(),
        sha256: hash,
        original_backup: backup,
        detail,
    })
}

pub fn original(installation: &Installation) -> Result<Vec<u8>> {
    let profile = profile::get(installation.product);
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
    let original =
        fs::read(path).with_context(|| format!("read pristine source: {}", path.display()))?;
    ensure!(
        original.len() == profile.size && sha256(&original) == profile.original_sha256,
        "pristine source changed or does not match the supported profile"
    );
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
}
