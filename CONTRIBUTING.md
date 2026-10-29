# Contributing

Contributions should preserve the tool's central contract: identify a supported build, explain the proposed local changes, and make those changes reversible.

## Set up

Use Rust 1.85 or later and a checkout of this repository:

```powershell
cargo build --locked
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --locked
```

The initial supported targets are Windows AMD64 executables. Keep parsing and planning code testable with synthetic inputs on other platforms, but do not claim an operating system is supported solely because the tool compiles there.

This repository intentionally has no CI/CD workflows. Run the relevant checks locally and include their results in your pull request.

## Report a problem

Include the tool version, operating system and architecture, selected command, target product/version, and the error or relevant JSON output. A SHA-256 hash is useful; a version label alone does not identify an executable.

Review logs before sharing them. Do not upload Google executables, extracted frontend bundles, user conversations, account tokens, credentials, or private configuration files. Include file paths only when they are needed to understand the issue, and redact personal directory names where practical.

## Add a build profile

A profile must refer to an inspected original executable, not to a broad version range or a pattern match that merely happens to exist.

1. Record the product, platform, architecture, version, full original-file SHA-256, and file size.
2. Establish how each virtual address maps to its file offset, or how the embedded resource is located. Document the evidence needed to review that mapping.
3. Verify the exact original instructions or resource fragments. Check relevant call signatures, instruction boundaries, lengths, jump destinations, and following flag use for machine-code patches.
4. Build the candidate from the pristine original. Reject ambiguous or missing matches and partially applicable plans.
5. Verify that changes are limited to the intended code or resources. Exercise startup and the affected controls where possible; distinguish these checks from actual service acceptance of larger contexts.
6. Test backup, managed-state recognition, reconfiguration, and restoration using a temporary copy. A failed or interrupted operation must not silently leave an unrecognized state.
7. Add synthetic regression tests and update the supported-build table and limitations in the README.

Do not add unbounded scanning or a force flag as a substitute for a verified profile. New builds should be rejected until their differences are understood. A known patched hash is useful for migration only when the matching pristine backup is also verified.

No proprietary fixtures should be committed. Optional tests against locally installed binaries must stay ignored by default, operate on copies, and never modify the live installation.

## Change context-size handling

Context sizes are exact decimal token counts: `K = 1,000`, `M = 1,000,000`. Keep parser errors explicit and reject fractional token counts, zero, overflow, and malformed input.

Custom desktop menu entries must preserve the existing choices. CLI custom lengths need their own verified native implementation; accepting a label without proving that the native parser and execution path use the intended value is insufficient.

Keep the distinction between client controls and model capacity clear. A menu entry or successful startup does not demonstrate that a service accepts that many tokens. Document which checks were performed rather than inferring capacity from the selected number.

## Keep writes reviewable

- Read-only commands must not patch the installation.
- Validate the entire plan before replacing any target bytes.
- Keep full-file hash checks, pristine backups, receipts, and process guards intact.
- Avoid overwriting unknown current files or unverified backups.
- Do not terminate Antigravity processes or change account/user settings as a side effect of patching.
- Keep status, plan, patch, and restore output useful in both human-readable and JSON modes.

Prefer focused changes. In the pull request, explain the behavior before and after, supported scope, evidence for new offsets or resource matches, tests run, and any remaining verification limits.

## Licensing

Contributions are made under this repository's MIT License. Use independently written code and appropriately licensed dependencies. Link to external research or patch scripts as references; do not copy unlicensed implementations or redistribute Google application code.
