//! Optional read-only checks against originals supplied by the developer.
//! These files are never included in the repository or modified by the tests.
use agy_context::{ContextSize, app, cli_patch, pclntab, profile, sha256};
use std::{env, fs};

fn original(variable: &str, profile: &profile::Profile) -> Vec<u8> {
    let path = env::var_os(variable)
        .unwrap_or_else(|| panic!("set {variable} to a legally obtained pristine original"));
    let bytes = fs::read(path).expect("read original fixture");
    assert_eq!(bytes.len(), profile.size);
    assert_eq!(sha256(&bytes), profile.original_sha256);
    bytes
}

fn verify_live_pclntab_binary(variable: &str) {
    let path = env::var_os(variable)
        .unwrap_or_else(|| panic!("set {variable} to a legally obtained pristine original"));
    let bytes = fs::read(path).expect("read original pclntab fixture");

    let initial = pclntab::analyze(&bytes, None).unwrap();
    assert_eq!(initial.status, pclntab::BinaryStatus::Unpatched);
    assert!(initial.host_entry_recognised);

    if initial.arch == pclntab::Arch::X86_64 {
        for site in &initial.sites {
            if site.name == "customizations_budget" && site.after.len() == 9 {
                assert_eq!(
                    &site.after,
                    &[0x66, 0x0f, 0x1f, 0x00, 0xba, 0x00, 0x00, 0x02, 0x00]
                );
            }
        }
    }

    for expected_limit in [pclntab::DEFAULT_CONTEXT_LIMIT, pclntab::HIGH_CONTEXT_LIMIT] {
        let result = pclntab::patch(&bytes, expected_limit).unwrap();
        assert_eq!(result.bytes.len(), bytes.len());

        let reanalyzed = pclntab::analyze(&result.bytes, None).unwrap();
        assert_eq!(reanalyzed.status, pclntab::BinaryStatus::AlreadyPatched);
        assert_eq!(reanalyzed.context_limit, expected_limit);

        if reanalyzed.arch == pclntab::Arch::X86_64 {
            for site in &reanalyzed.sites {
                if site.name == "customizations_budget" && site.after.len() == 9 {
                    assert_eq!(
                        &site.after,
                        &[0x66, 0x0f, 0x1f, 0x00, 0xba, 0x00, 0x00, 0x02, 0x00]
                    );
                    assert_eq!(
                        &result.bytes[site.offset..site.offset + 9],
                        &[0x66, 0x0f, 0x1f, 0x00, 0xba, 0x00, 0x00, 0x02, 0x00]
                    );
                }
            }
        }
    }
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

#[test]
#[ignore = "requires AGY_CONTEXT_PCLNTAB_CLI; reads only, never writes"]
fn pclntab_cli_live_binary_validates_and_preserves_branch_alignment() {
    verify_live_pclntab_binary("AGY_CONTEXT_PCLNTAB_CLI");
}

#[test]
#[ignore = "requires AGY_CONTEXT_PCLNTAB_APP; reads only, never writes"]
fn pclntab_app_live_binary_validates_and_preserves_branch_alignment() {
    verify_live_pclntab_binary("AGY_CONTEXT_PCLNTAB_APP");
}
