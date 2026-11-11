use std::{fs, path::PathBuf, process::Command};

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_agy-context"))
}

#[test]
fn clap_help_and_completions_are_usable() {
    let help = cli().arg("--help").output().unwrap();
    assert!(help.status.success());
    let text = String::from_utf8(help.stdout).unwrap();
    for command in [
        "doctor",
        "plan",
        "patch",
        "restore",
        "profiles",
        "completions",
    ] {
        assert!(text.contains(command));
    }
    let completions = cli().args(["completions", "powershell"]).output().unwrap();
    assert!(completions.status.success());
    assert!(
        String::from_utf8(completions.stdout)
            .unwrap()
            .contains("agy-context")
    );
}

#[test]
fn unsupported_binary_is_never_written_even_with_patch() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("agy.exe");
    fs::write(&path, b"unknown build fixture").unwrap();
    let result = cli()
        .args(["--json", "patch", "--target", "cli", "--cli-path"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(!result.status.success());
    let error: serde_json::Value = serde_json::from_slice(&result.stderr).unwrap();
    assert!(
        error["error"]
            .as_str()
            .unwrap()
            .contains("cannot be patched safely")
    );
    assert_eq!(fs::read(&path).unwrap(), b"unknown build fixture");
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn doctor_json_reports_unknown_build_without_creating_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("agy.exe");
    fs::write(&path, b"fixture").unwrap();
    let result = cli()
        .args(["doctor", "--json", "--target", "cli", "--cli-path"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(result.status.success());
    let value: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(value["installations"][0]["state"], "unsupported");
    assert!(value["installations"][0]["version"].is_null());
    assert!(value["installations"][0]["profile"].is_null());
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn invalid_custom_context_is_a_json_usage_error() {
    let result = cli()
        .args(["plan", "--json", "--context", "0"])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(2));
    let value: serde_json::Value = serde_json::from_slice(&result.stderr).unwrap();
    assert_eq!(value["kind"], "usage_error");
}

#[test]
fn custom_cli_requests_are_explicitly_rejected() {
    let result = cli()
        .args(["plan", "--json", "--target", "cli", "--context", "750K"])
        .output()
        .unwrap();
    assert!(!result.status.success());
    let value: serde_json::Value = serde_json::from_slice(&result.stderr).unwrap();
    assert!(
        value["error"]
            .as_str()
            .unwrap()
            .contains("custom contexts currently require")
    );
}

#[test]
fn pclntab_end_to_end_patch_reconfigure_sidecar_and_restore() {
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("agy.exe");
    let sidecar = dir.path().join("agy.version.json");
    let original = agy_context::pclntab::synthetic_pe_x86_64();
    fs::write(&exe, &original).unwrap();
    let initial_sidecar = br#"{"version":"1.5.3","size":1,"mtimeMs":1.0,"ino":42}"#;
    fs::write(&sidecar, initial_sidecar).unwrap();

    let doctor = cli()
        .args(["doctor", "--json", "--target", "cli", "--cli-path"])
        .arg(&exe)
        .output()
        .unwrap();
    assert!(doctor.status.success());
    let doctor_val: serde_json::Value = serde_json::from_slice(&doctor.stdout).unwrap();
    assert_eq!(doctor_val["installations"][0]["state"], "original");
    assert_eq!(
        doctor_val["installations"][0]["profile"],
        "pclntab-pe-x86_64"
    );
    let sidecar_val: serde_json::Value =
        serde_json::from_slice(&fs::read(&sidecar).unwrap()).unwrap();
    assert_eq!(sidecar_val["ino"], 42);
    assert_eq!(fs::read(&sidecar).unwrap(), initial_sidecar);
    assert!(!dir.path().join(".agy-context").exists());

    let plan = cli()
        .args(["plan", "--json", "--target", "cli", "--cli-path"])
        .arg(&exe)
        .output()
        .unwrap();
    assert!(plan.status.success());
    let plan_val: serde_json::Value = serde_json::from_slice(&plan.stdout).unwrap();
    assert_eq!(
        plan_val[0]["current_sha256"],
        agy_context::sha256(&original)
    );
    assert_ne!(plan_val[0]["planned_sha256"], plan_val[0]["current_sha256"]);
    assert_eq!(plan_val[0]["context_limit"], 512_000);
    assert!(!dir.path().join(".agy-context").exists());

    let patch_512 = cli()
        .args(["patch", "--json", "--target", "cli", "--cli-path"])
        .arg(&exe)
        .output()
        .unwrap();
    assert!(patch_512.status.success());
    let receipt_512: serde_json::Value = serde_json::from_slice(&patch_512.stdout).unwrap();
    assert_eq!(receipt_512[0]["status"], "installed");
    assert_eq!(receipt_512[0]["context_limit"], 512_000);
    let disk_512 = fs::read(&exe).unwrap();
    let analysis_512 = agy_context::pclntab::analyze(&disk_512, None).unwrap();
    assert_eq!(
        analysis_512.status,
        agy_context::pclntab::BinaryStatus::AlreadyPatched
    );
    assert_eq!(analysis_512.context_limit, 512_000);
    let sidecar_after: serde_json::Value =
        serde_json::from_slice(&fs::read(&sidecar).unwrap()).unwrap();
    assert_eq!(sidecar_after["ino"], 0);
    assert_eq!(sidecar_after["size"], original.len());

    let patch_734 = cli()
        .args([
            "patch",
            "--json",
            "--target",
            "cli",
            "--context-limit",
            "734K",
            "--cli-path",
        ])
        .arg(&exe)
        .output()
        .unwrap();
    assert!(patch_734.status.success());
    let receipt_734: serde_json::Value = serde_json::from_slice(&patch_734.stdout).unwrap();
    assert_eq!(receipt_734[0]["status"], "installed");
    assert_eq!(receipt_734[0]["context_limit"], 734_000);
    let disk_734 = fs::read(&exe).unwrap();
    let analysis_734 = agy_context::pclntab::analyze(&disk_734, None).unwrap();
    assert_eq!(
        analysis_734.status,
        agy_context::pclntab::BinaryStatus::AlreadyPatched
    );
    assert_eq!(analysis_734.context_limit, 734_000);
    let backup_path = PathBuf::from(receipt_734[0]["backup"].as_str().unwrap());
    assert_eq!(
        backup_path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str()),
        Some(".agy-context")
    );
    assert_eq!(fs::read(&backup_path).unwrap(), original);

    let restore = cli()
        .args(["restore", "--json", "--target", "cli", "--cli-path"])
        .arg(&exe)
        .output()
        .unwrap();
    assert!(restore.status.success());
    let restore_val: serde_json::Value = serde_json::from_slice(&restore.stdout).unwrap();
    assert_eq!(restore_val[0]["status"], "restored");
    assert_eq!(fs::read(&exe).unwrap(), original);

    let status = cli()
        .args(["status", "--json", "--target", "cli", "--cli-path"])
        .arg(&exe)
        .output()
        .unwrap();
    assert!(status.status.success());
    let status_val: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(status_val["installations"][0]["state"], "original");
}

#[test]
fn pclntab_out_of_range_context_limit_is_rejected_without_writing() {
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("agy.exe");
    let original = agy_context::pclntab::synthetic_pe_x86_64();
    fs::write(&exe, &original).unwrap();

    for out_of_range in ["256K", "2M"] {
        let result = cli()
            .args([
                "patch",
                "--json",
                "--target",
                "cli",
                "--context-limit",
                out_of_range,
                "--cli-path",
            ])
            .arg(&exe)
            .output()
            .unwrap();
        assert!(!result.status.success());
        let error: serde_json::Value = serde_json::from_slice(&result.stderr).unwrap();
        let message = error["error"].as_str().unwrap();
        assert!(
            message.contains("outside supported range"),
            "unexpected error for {out_of_range}: {message}"
        );
        assert_eq!(fs::read(&exe).unwrap(), original);
        assert!(!dir.path().join(".agy-context").exists());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}

#[test]
fn profiles_json_lists_both_pclntab_and_static_profiles() {
    let result = cli().args(["profiles", "--json"]).output().unwrap();
    assert!(result.status.success());
    let entries: Vec<serde_json::Value> = serde_json::from_slice(&result.stdout).unwrap();
    let ids: Vec<&str> = entries
        .iter()
        .map(|entry| entry["id"].as_str().unwrap())
        .collect();
    for expected in [
        "pclntab-pe-x86_64",
        "pclntab-macho-arm64",
        "windows-x64-cli-1.4.10",
        "windows-x64-app-2.28.0",
    ] {
        assert!(
            ids.contains(&expected),
            "missing profile {expected} in {ids:?}"
        );
    }
}
