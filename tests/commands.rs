use std::{fs, process::Command};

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
