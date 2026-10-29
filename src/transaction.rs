//! Hash-checked, recoverable file replacement. No installed program is executed.

use anyhow::{Context, Result, bail, ensure};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use tempfile::NamedTempFile;

const SCHEMA: u32 = 1;

#[cfg(test)]
thread_local! {
    static FAIL_INSTALLED_RECEIPT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Receipt {
    pub schema: u32,
    pub target: PathBuf,
    pub backup: PathBuf,
    pub profile: String,
    pub original_sha256: String,
    pub patched_sha256: String,
    pub contexts: Vec<u32>,
    /// Unix seconds, encoded as a string for JSON consumers without u64 support.
    pub installed_at: String,
    pub changes: Vec<String>,
    pub status: String,
    /// Previous target hash while a durable prepared transaction is in progress.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_sha256: Option<String>,
}

pub fn receipt_path(target: &Path) -> PathBuf {
    let mut name = target.file_name().unwrap_or_default().to_os_string();
    name.push(".json");
    target
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(".agy-context")
        .join(name)
}

fn state_dir(target: &Path) -> PathBuf {
    receipt_path(target)
        .parent()
        .expect("receipt always has a parent")
        .to_path_buf()
}

fn backup_path(target: &Path, original_hash: &str) -> PathBuf {
    let mut name = target.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".original-{original_hash}.bak"));
    state_dir(target).join(name)
}

fn lock_path(target: &Path) -> PathBuf {
    let mut path = receipt_path(target).into_os_string();
    path.push(".lock");
    PathBuf::from(path)
}

fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn valid_hash(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn assert_not_symlink(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => ensure!(
            !metadata.file_type().is_symlink(),
            "Refusing symbolic link: {}",
            path.display()
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).with_context(|| format!("Inspect {}", path.display())),
    }
    Ok(())
}

fn canonical_target(target: &Path) -> Result<PathBuf> {
    assert_not_symlink(target)?;
    ensure!(
        fs::metadata(target)?.is_file(),
        "Target is not a regular file: {}",
        target.display()
    );
    let target =
        fs::canonicalize(target).with_context(|| format!("Resolve {}", target.display()))?;
    assert_not_symlink(&state_dir(&target))?;
    Ok(target)
}

fn validate_receipt(target: &Path, receipt: &Receipt) -> Result<()> {
    ensure!(
        receipt.schema == SCHEMA,
        "Unsupported receipt schema {}",
        receipt.schema
    );
    ensure!(
        receipt.target == target,
        "Receipt target does not match the requested executable"
    );
    ensure!(
        valid_hash(&receipt.original_sha256) && valid_hash(&receipt.patched_sha256),
        "Receipt contains an invalid SHA256"
    );
    ensure!(
        receipt.previous_sha256.as_deref().is_none_or(valid_hash),
        "Receipt contains an invalid previous SHA256"
    );
    ensure!(
        receipt.backup == backup_path(target, &receipt.original_sha256),
        "Receipt backup must be the hash-named backup beside this executable"
    );
    ensure!(
        matches!(
            receipt.status.as_str(),
            "prepared" | "installed" | "restored"
        ),
        "Unknown receipt status: {}",
        receipt.status
    );
    assert_not_symlink(&receipt.backup)?;
    Ok(())
}

pub fn load_receipt(target: &Path) -> Result<Option<Receipt>> {
    let target = canonical_target(target)?;
    let path = receipt_path(&target);
    assert_not_symlink(&path)?;
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("Read receipt {}", path.display()));
        }
    };
    let receipt: Receipt = serde_json::from_slice(&bytes)
        .with_context(|| format!("Parse receipt {}", path.display()))?;
    validate_receipt(&target, &receipt)?;
    Ok(Some(receipt))
}

struct StateLock {
    file: File,
}

impl StateLock {
    fn acquire(target: &Path) -> Result<Self> {
        let directory = state_dir(target);
        assert_not_symlink(&directory)?;
        fs::create_dir_all(&directory)
            .with_context(|| format!("Create backup directory {}", directory.display()))?;
        assert_not_symlink(&directory)?;
        let path = lock_path(target);
        assert_not_symlink(&path)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)?;
        FileExt::try_lock_exclusive(&file)
            .context("Another agy-context transaction is using this executable")?;
        Ok(Self { file })
    }
}

impl Drop for StateLock {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.file);
    }
}

fn staged_file(
    directory: &Path,
    bytes: &[u8],
    permissions: Option<Permissions>,
) -> Result<NamedTempFile> {
    let mut file =
        NamedTempFile::new_in(directory).context("Create replacement on the target filesystem")?;
    file.write_all(bytes)?;
    if let Some(permissions) = permissions {
        file.as_file().set_permissions(permissions)?;
    }
    file.as_file().sync_all()?;
    ensure!(
        digest(&fs::read(file.path())?) == digest(bytes),
        "Staged file hash verification failed"
    );
    Ok(file)
}

fn replace(target: &Path, bytes: &[u8], permissions: Permissions) -> Result<()> {
    let file = staged_file(&state_dir(target), bytes, Some(permissions))?;
    file.persist(target)
        .map_err(|error| error.error)
        .with_context(|| {
            format!(
                "Replace {} (close Antigravity first if it is locked)",
                target.display()
            )
        })?;
    Ok(())
}

fn write_receipt(target: &Path, receipt: &Receipt) -> Result<()> {
    #[cfg(test)]
    if receipt.status == "installed" && FAIL_INSTALLED_RECEIPT.with(|flag| flag.replace(false)) {
        bail!("Injected receipt I/O failure");
    }
    validate_receipt(target, receipt)?;
    let path = receipt_path(target);
    assert_not_symlink(&path)?;
    let mut bytes = serde_json::to_vec_pretty(receipt)?;
    bytes.push(b'\n');
    let file = staged_file(&state_dir(target), &bytes, None)?;
    file.persist(&path)
        .map_err(|error| error.error)
        .context("Commit installation receipt")?;
    Ok(())
}

fn preserve_original(target: &Path, original: &[u8], original_hash: &str) -> Result<PathBuf> {
    let path = backup_path(target, original_hash);
    assert_not_symlink(&path)?;
    match fs::read(&path) {
        Ok(bytes) => ensure!(
            digest(&bytes) == original_hash,
            "Existing original backup is damaged; refusing to overwrite it: {}",
            path.display()
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let file = staged_file(&state_dir(target), original, None)?;
            file.persist_noclobber(&path)
                .map_err(|error| error.error)
                .context("Create original backup without overwriting another file")?;
            ensure!(
                digest(&fs::read(&path)?) == original_hash,
                "Original backup verification failed"
            );
        }
        Err(error) => return Err(error).context("Read original backup"),
    }
    Ok(path)
}

fn restore_receipt(target: &Path, previous: Option<&Receipt>) -> Result<()> {
    if let Some(previous) = previous {
        write_receipt(target, previous)
    } else {
        let path = receipt_path(target);
        assert_not_symlink(&path)?;
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error).context("Remove failed transaction receipt"),
        }
    }
}

/// Apply a planned file replacement, or adopt an identical legacy patch without
/// rewriting the target. The caller must independently trust `original` and the
/// supplied expected current SHA256 (a known build or verified prior receipt).
pub fn apply(
    target: &Path,
    original: &[u8],
    candidate: &[u8],
    expected_current_sha256: &str,
    profile: &str,
    contexts: &[u32],
    changes: &[String],
) -> Result<Receipt> {
    ensure!(
        valid_hash(expected_current_sha256),
        "Expected current SHA256 is invalid"
    );
    let target = canonical_target(target)?;
    let _lock = StateLock::acquire(&target)?;
    let current = fs::read(&target)?;
    let current_hash = digest(&current);
    ensure!(
        current_hash == expected_current_sha256,
        "Executable changed after planning; no replacement was made"
    );
    let previous_receipt = load_receipt(&target)?;
    let original_hash = digest(original);
    if let Some(previous) = &previous_receipt {
        ensure!(
            previous.original_sha256 == original_hash,
            "Existing receipt belongs to another original build"
        );
    }
    let candidate_hash = digest(candidate);
    let change_target = current_hash != candidate_hash;
    if change_target {
        ensure_not_running(&target)?;
    }
    let permissions = fs::metadata(&target)?.permissions();
    let backup = preserve_original(&target, original, &original_hash)?;
    let mut receipt = Receipt {
        schema: SCHEMA,
        target: target.clone(),
        backup,
        profile: profile.to_owned(),
        original_sha256: original_hash,
        patched_sha256: candidate_hash.clone(),
        contexts: contexts.to_vec(),
        installed_at: SystemTime::now()
            .duration_since(UNIX_EPOCH)?
            .as_secs()
            .to_string(),
        changes: changes.to_vec(),
        status: "prepared".to_owned(),
        previous_sha256: Some(current_hash.clone()),
    };
    write_receipt(&target, &receipt)?;
    let mut replaced = false;
    let outcome: Result<()> = (|| {
        ensure!(
            digest(&fs::read(&target)?) == current_hash,
            "Executable changed while preparing; refusing replacement"
        );
        if change_target {
            ensure_not_running(&target)?;
            replace(&target, candidate, permissions.clone())?;
            replaced = true;
        }
        ensure!(
            digest(&fs::read(&target)?) == candidate_hash,
            "Installed file verification failed"
        );
        receipt.status = "installed".to_owned();
        receipt.previous_sha256 = None;
        write_receipt(&target, &receipt)?;
        Ok(())
    })();
    if let Err(error) = outcome {
        if replaced {
            ensure!(
                digest(&fs::read(&target)?) == candidate_hash,
                "{error:#}; target changed externally after replacement; original backup is preserved at {}",
                receipt.backup.display()
            );
            replace(&target, &current, permissions).with_context(|| {
                format!(
                    "{error:#}; rollback failed, original backup: {}",
                    receipt.backup.display()
                )
            })?;
            ensure!(
                digest(&fs::read(&target)?) == current_hash,
                "Rollback hash verification failed"
            );
        }
        restore_receipt(&target, previous_receipt.as_ref())
            .with_context(|| format!("{error:#}; failed to restore previous receipt"))?;
        return Err(error)
            .context("Patch transaction failed; previous executable was retained or restored");
    }
    Ok(receipt)
}

/// Restore only a hash-verified original in this target's private backup folder.
pub fn restore(target: &Path, expected_original_hash: &str) -> Result<Receipt> {
    ensure!(
        valid_hash(expected_original_hash),
        "Expected original SHA256 is invalid"
    );
    let target = canonical_target(target)?;
    let _lock = StateLock::acquire(&target)?;
    let previous =
        load_receipt(&target)?.context("No managed receipt exists for this executable")?;
    ensure!(
        previous.original_sha256 == expected_original_hash,
        "Receipt original hash is not the supported build"
    );
    assert_not_symlink(&previous.backup)?;
    let original = fs::read(&previous.backup).context("Read original backup")?;
    ensure!(
        digest(&original) == expected_original_hash,
        "Original backup has changed; refusing restoration"
    );
    let current = fs::read(&target)?;
    let current_hash = digest(&current);
    let mut receipt = previous.clone();
    if current_hash == expected_original_hash {
        receipt.status = "restored".to_owned();
        receipt.previous_sha256 = None;
        write_receipt(&target, &receipt)?;
        return Ok(receipt);
    }
    ensure!(
        current_hash == previous.patched_sha256
            || (previous.status == "prepared"
                && previous.previous_sha256.as_deref() == Some(current_hash.as_str())),
        "Executable changed since installation; refusing to overwrite another build"
    );
    ensure_not_running(&target)?;
    let permissions = fs::metadata(&target)?.permissions();
    let replacement = staged_file(&state_dir(&target), &original, Some(permissions.clone()))?;
    ensure!(
        digest(&fs::read(&target)?) == current_hash,
        "Executable changed while preparing restoration"
    );
    ensure_not_running(&target)?;
    replacement
        .persist(&target)
        .map_err(|error| error.error)
        .context("Restore executable (close Antigravity first if it is locked)")?;
    let outcome: Result<()> = (|| {
        ensure!(
            digest(&fs::read(&target)?) == expected_original_hash,
            "Restored file hash verification failed"
        );
        receipt.status = "restored".to_owned();
        receipt.previous_sha256 = None;
        write_receipt(&target, &receipt)?;
        Ok(())
    })();
    if let Err(error) = outcome {
        ensure!(
            digest(&fs::read(&target)?) == expected_original_hash,
            "{error:#}; target changed externally during restoration; backup remains intact"
        );
        replace(&target, &current, permissions)
            .context("Failed restoration rollback; original backup remains intact")?;
        write_receipt(&target, &previous)?;
        return Err(error).context("Restoration failed; previous executable was restored");
    }
    Ok(receipt)
}

/// Fail without killing any process if the exact target executable is running.
pub fn ensure_not_running(target: &Path) -> Result<()> {
    let target =
        fs::canonicalize(target).context("Resolve executable for running-process check")?;
    running_guard(&target)
}

#[cfg(windows)]
fn running_guard(target: &Path) -> Result<()> {
    use std::mem::size_of;
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_NO_MORE_FILES, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    };

    struct Handle(HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: this wrapper owns exactly one successfully opened handle.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
    fn key(path: &Path) -> String {
        let value = path.to_string_lossy().replace('/', "\\");
        value
            .strip_prefix("\\\\?\\")
            .unwrap_or(&value)
            .to_lowercase()
    }
    let expected = key(target);
    // SAFETY: process enumeration APIs accept the initialized sizes and owned
    // buffers below. Every successful native handle is closed by its guard.
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        ensure!(
            snapshot != INVALID_HANDLE_VALUE,
            "Cannot enumerate running processes: {}",
            std::io::Error::last_os_error()
        );
        let snapshot = Handle(snapshot);
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut available = Process32FirstW(snapshot.0, &mut entry);
        while available != 0 {
            let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, entry.th32ProcessID);
            if !process.is_null() {
                let process = Handle(process);
                let mut image = vec![0u16; 32768];
                let mut size = image.len() as u32;
                if QueryFullProcessImageNameW(process.0, 0, image.as_mut_ptr(), &mut size) != 0 {
                    let path = PathBuf::from(String::from_utf16_lossy(&image[..size as usize]));
                    // Native process APIs may retain an 8.3 spelling such as
                    // ADMINI~1 even when the requested path used long names.
                    let path = fs::canonicalize(&path).unwrap_or(path);
                    if key(&path) == expected {
                        bail!(
                            "{} is running (PID {}). Close it normally before patching or restoring; no process was stopped",
                            target.display(),
                            entry.th32ProcessID
                        );
                    }
                }
            }
            available = Process32NextW(snapshot.0, &mut entry);
        }
        let error = GetLastError();
        ensure!(
            error == ERROR_NO_MORE_FILES,
            "Running-process enumeration failed: {}",
            std::io::Error::from_raw_os_error(error as i32)
        );
    }
    Ok(())
}

#[cfg(not(windows))]
fn running_guard(target: &Path) -> Result<()> {
    if let Ok(processes) = fs::read_dir("/proc") {
        for process in processes.flatten() {
            if process
                .file_name()
                .to_string_lossy()
                .bytes()
                .all(|byte| byte.is_ascii_digit())
            {
                if let Ok(executable) = fs::read_link(process.path().join("exe")) {
                    ensure!(
                        executable != target,
                        "{} is running; close it before changing the executable",
                        target.display()
                    );
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (tempfile::TempDir, PathBuf) {
        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("sample.exe");
        fs::write(&target, b"original fixture").unwrap();
        (directory, target)
    }

    fn install(target: &Path) -> Receipt {
        apply(
            target,
            b"original fixture",
            b"patched fixture!",
            &digest(b"original fixture"),
            "test-profile",
            &[750_000],
            &["test change".into()],
        )
        .unwrap()
    }

    #[test]
    fn apply_and_restore_round_trip() {
        let (_directory, target) = fixture();
        let receipt = install(&target);
        assert_eq!(receipt.status, "installed");
        assert_eq!(receipt.contexts, [750_000]);
        assert_eq!(fs::read(&target).unwrap(), b"patched fixture!");
        assert_eq!(fs::read(&receipt.backup).unwrap(), b"original fixture");
        let restored = restore(&target, &digest(b"original fixture")).unwrap();
        assert_eq!(restored.status, "restored");
        assert_eq!(fs::read(&target).unwrap(), b"original fixture");
        assert!(receipt.backup.exists());
        assert_eq!(
            restore(&target, &digest(b"original fixture"))
                .unwrap()
                .status,
            "restored"
        );
    }

    #[test]
    fn rejects_target_changed_after_planning() {
        let (_directory, target) = fixture();
        let error = apply(
            &target,
            b"original fixture",
            b"candidate",
            &digest(b"stale"),
            "test",
            &[],
            &[],
        )
        .unwrap_err();
        assert!(error.to_string().contains("changed after planning"));
        assert_eq!(fs::read(&target).unwrap(), b"original fixture");
        assert!(load_receipt(&target).unwrap().is_none());
    }

    #[test]
    fn restore_refuses_changed_target() {
        let (_directory, target) = fixture();
        install(&target);
        fs::write(&target, b"upgraded application").unwrap();
        assert!(restore(&target, &digest(b"original fixture")).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"upgraded application");
    }

    #[test]
    fn restore_refuses_damaged_backup() {
        let (_directory, target) = fixture();
        let receipt = install(&target);
        fs::write(&receipt.backup, b"damaged backup").unwrap();
        assert!(restore(&target, &digest(b"original fixture")).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"patched fixture!");
    }

    #[test]
    fn rejects_backup_path_injection() {
        let (directory, target) = fixture();
        let mut receipt = install(&target);
        let outside = directory.path().join("unrelated.txt");
        fs::write(&outside, b"original fixture").unwrap();
        receipt.backup = outside.clone();
        fs::write(receipt_path(&target), serde_json::to_vec(&receipt).unwrap()).unwrap();
        assert!(restore(&target, &digest(b"original fixture")).is_err());
        assert_eq!(fs::read(outside).unwrap(), b"original fixture");
        assert_eq!(fs::read(target).unwrap(), b"patched fixture!");
    }

    #[test]
    fn rejects_receipt_for_another_build() {
        let (_directory, target) = fixture();
        install(&target);
        assert!(restore(&target, &digest(b"other build")).is_err());
        assert_eq!(fs::read(target).unwrap(), b"patched fixture!");
    }

    #[test]
    fn reconfigure_preserves_the_original_backup() {
        let (_directory, target) = fixture();
        let first = install(&target);
        let second = apply(
            &target,
            b"original fixture",
            b"new patched data",
            &digest(b"patched fixture!"),
            "test-profile",
            &[900_000],
            &[],
        )
        .unwrap();
        assert_eq!(first.backup, second.backup);
        assert_eq!(fs::read(&second.backup).unwrap(), b"original fixture");
        restore(&target, &digest(b"original fixture")).unwrap();
        assert_eq!(fs::read(target).unwrap(), b"original fixture");
    }

    #[test]
    fn adopts_an_identical_legacy_patch() {
        let (_directory, target) = fixture();
        fs::write(&target, b"patched fixture!").unwrap();
        let receipt = apply(
            &target,
            b"original fixture",
            b"patched fixture!",
            &digest(b"patched fixture!"),
            "test-profile",
            &[],
            &[],
        )
        .unwrap();
        assert_eq!(receipt.status, "installed");
        assert_eq!(fs::read(&receipt.backup).unwrap(), b"original fixture");
        assert_eq!(fs::read(target).unwrap(), b"patched fixture!");
    }

    #[test]
    fn damaged_existing_backup_is_never_overwritten() {
        let (_directory, target) = fixture();
        let canonical = fs::canonicalize(&target).unwrap();
        fs::create_dir(state_dir(&canonical)).unwrap();
        let backup = backup_path(&canonical, &digest(b"original fixture"));
        fs::write(&backup, b"do not overwrite").unwrap();
        assert!(
            apply(
                &target,
                b"original fixture",
                b"candidate",
                &digest(b"original fixture"),
                "test",
                &[],
                &[]
            )
            .is_err()
        );
        assert_eq!(fs::read(backup).unwrap(), b"do not overwrite");
        assert_eq!(fs::read(target).unwrap(), b"original fixture");
    }

    #[test]
    fn concurrent_transaction_lock_fails_without_writing() {
        let (_directory, target) = fixture();
        let canonical = fs::canonicalize(&target).unwrap();
        let _held = StateLock::acquire(&canonical).unwrap();
        assert!(
            apply(
                &target,
                b"original fixture",
                b"candidate",
                &digest(b"original fixture"),
                "test",
                &[],
                &[]
            )
            .is_err()
        );
        assert_eq!(fs::read(target).unwrap(), b"original fixture");
    }

    #[test]
    fn prepared_transaction_can_restore_previous_patch() {
        let (_directory, target) = fixture();
        let mut receipt = install(&target);
        receipt.status = "prepared".into();
        receipt.previous_sha256 = Some(receipt.patched_sha256.clone());
        receipt.patched_sha256 = digest(b"not yet installed candidate");
        fs::write(receipt_path(&target), serde_json::to_vec(&receipt).unwrap()).unwrap();
        restore(&target, &digest(b"original fixture")).unwrap();
        assert_eq!(fs::read(target).unwrap(), b"original fixture");
    }

    #[test]
    fn malformed_receipt_is_an_error_not_an_unmanaged_file() {
        let (_directory, target) = fixture();
        let canonical = fs::canonicalize(&target).unwrap();
        fs::create_dir(state_dir(&canonical)).unwrap();
        fs::write(receipt_path(&canonical), b"{invalid json").unwrap();
        assert!(load_receipt(&target).is_err());
    }

    #[test]
    fn failed_receipt_commit_rolls_back_to_pre_apply_patch() {
        let (_directory, target) = fixture();
        let first = install(&target);
        FAIL_INSTALLED_RECEIPT.with(|flag| flag.set(true));
        let result = apply(
            &target,
            b"original fixture",
            b"reconfigured data",
            &digest(b"patched fixture!"),
            "test-profile",
            &[1_000_000],
            &[],
        );
        assert!(result.is_err());
        assert_eq!(fs::read(&target).unwrap(), b"patched fixture!");
        let receipt = load_receipt(&target).unwrap().unwrap();
        assert_eq!(receipt.status, "installed");
        assert_eq!(receipt.patched_sha256, first.patched_sha256);
        assert_eq!(receipt.contexts, first.contexts);
        assert_eq!(fs::read(first.backup).unwrap(), b"original fixture");
    }

    #[test]
    fn failed_first_commit_preserves_original_and_removes_prepared_receipt() {
        let (_directory, target) = fixture();
        FAIL_INSTALLED_RECEIPT.with(|flag| flag.set(true));
        assert!(
            apply(
                &target,
                b"original fixture",
                b"candidate",
                &digest(b"original fixture"),
                "test",
                &[],
                &[]
            )
            .is_err()
        );
        assert_eq!(fs::read(&target).unwrap(), b"original fixture");
        assert!(load_receipt(&target).unwrap().is_none());
        let canonical = fs::canonicalize(&target).unwrap();
        assert_eq!(
            fs::read(backup_path(&canonical, &digest(b"original fixture"))).unwrap(),
            b"original fixture"
        );
    }

    #[cfg(windows)]
    #[test]
    fn process_guard_child_helper() {
        if std::env::var_os("AGY_CONTEXT_PROCESS_GUARD_TEST").is_some() {
            std::thread::sleep(std::time::Duration::from_secs(30));
        }
    }

    #[cfg(windows)]
    #[test]
    fn running_guard_detects_the_exact_executable_without_stopping_it() {
        use std::process::{Command, Stdio};
        let directory = tempfile::tempdir().unwrap();
        let helper = directory.path().join("running-helper.exe");
        fs::copy(std::env::current_exe().unwrap(), &helper).unwrap();
        struct ChildGuard(std::process::Child);
        impl Drop for ChildGuard {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let child = Command::new(&helper)
            .args(["--exact", "transaction::tests::process_guard_child_helper"])
            .env("AGY_CONTEXT_PROCESS_GUARD_TEST", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut child = ChildGuard(child);
        let error = ensure_not_running(&helper).unwrap_err();
        assert!(error.to_string().contains("is running"));
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "The guard must never terminate the target"
        );
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symbolic_link_target() {
        let (directory, target) = fixture();
        let link = directory.path().join("linked.exe");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(
            apply(
                &link,
                b"original fixture",
                b"candidate",
                &digest(b"original fixture"),
                "test",
                &[],
                &[]
            )
            .is_err()
        );
        assert_eq!(fs::read(target).unwrap(), b"original fixture");
    }
}
