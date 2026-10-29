//! Optional read-only checks against originals supplied by the developer.
//! These files are never included in the repository or modified by the tests.
use agy_context::{ContextSize, app, cli_patch, profile, sha256};
use std::{env, fs};

fn original(variable: &str, profile: &profile::Profile) -> Vec<u8> {
    let path = env::var_os(variable)
        .unwrap_or_else(|| panic!("set {variable} to a legally obtained pristine original"));
    let bytes = fs::read(path).expect("read original fixture");
    assert_eq!(bytes.len(), profile.size);
    assert_eq!(sha256(&bytes), profile.original_sha256);
    bytes
}

#[test]
#[ignore = "requires AGY_CONTEXT_CLI_ORIGINAL; reads only, never writes"]
fn cli_matches_the_independently_verified_patch() {
    let original = original("AGY_CONTEXT_CLI_ORIGINAL", &profile::CLI);
    let result = cli_patch::patch(&original, &[]).unwrap();
    assert_eq!(sha256(&result.bytes), profile::CLI.legacy_sha256);
    assert_eq!(
        original
            .iter()
            .zip(&result.bytes)
            .filter(|(a, b)| a != b)
            .count(),
        16
    );
}

#[test]
#[ignore = "requires AGY_CONTEXT_APP_ORIGINAL; reads only, never writes"]
fn app_default_resources_fit_and_validate() {
    let original = original("AGY_CONTEXT_APP_ORIGINAL", &profile::APP);
    let result = app::patch(&original, &[]).unwrap();
    assert_eq!(result.bytes.len(), original.len());
    assert_ne!(sha256(&result.bytes), profile::APP.original_sha256);
}

#[test]
#[ignore = "requires AGY_CONTEXT_APP_ORIGINAL; reads only, never writes"]
fn app_custom_resources_fit_and_validate() {
    let original = original("AGY_CONTEXT_APP_ORIGINAL", &profile::APP);
    let contexts: Vec<ContextSize> = ["750K", "1.5M"]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();
    let result = app::patch(&original, &contexts).unwrap();
    assert_eq!(result.bytes.len(), original.len());
    assert!(result.changes.iter().any(|s| s.contains("750K")));
}
