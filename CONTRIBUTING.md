# Contributing

Contributions should preserve the tool's central contract: verify strict binary invariants before writing, explain the proposed local changes, and keep every modification reversible from a SHA-256-verified pristine backup.

## Set up

Use Rust 1.85 or later and a checkout of this repository:

```sh
cargo build --locked
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --locked
```

Supported targets span `pclntab-pe-x86_64` (Windows `x86_64` PE32+), `pclntab-elf-x86_64` and `pclntab-elf-arm64` (Linux `x86_64` and `aarch64` ELF64), `pclntab-macho-arm64` (macOS Apple Silicon thin `ARM64` Mach-O), and the legacy Windows `x86_64` static SHA-256 profiles (`windows-x64-cli-1.4.10` and `windows-x64-app-2.28.0`). Keep container parsing, `pclntab` analysis, and patch planning testable with synthetic fixtures on any host OS, and do not claim a platform or binary format is supported solely because the crate compiles there.

This repository intentionally has no CI/CD workflows. Run the full formatting, lint, and test suite locally and include the results in your pull request.

## Report a problem

Include the `agy-context` version, operating system and architecture, command and `--method`, target binary (`agy` / `agy.exe` or `language_server*`), version or build label, SHA-256 digest, and the error text or `--json` output. Version strings alone do not uniquely identify an executable.

Review logs before sharing them. Do not upload Google executables, extracted frontend bundles, user conversations, account tokens, credentials, or private configuration files. Include file paths only when needed to diagnose discovery or backup issues, and redact personal directory names where practical.

## Maintain `pclntab` symbol and instruction invariants

Dynamic `pclntab` patching (`--method pclntab`) replaces full-file hash pinning with structural and machine-code proofs inside Go 1.20+ binaries. Changes to `pclntab` analysis or code generation must uphold all of the following invariants:

1. **Function-scoped resolution, never blind file scanning**: Locate functions (`GetPlannerConfig`, `GetPlanModel`, `GetMaxTokenLimit`, `applyFeatureProviderCheckpointOverrideConfig`, `hooks.checkpointNeeded` under `oneharness/internal/hooks` or legacy `oneharness/internal/core/hooks`, `readGlobalRules`, `parseRuleFile`, `convertSkillPath` / `workflowSpecFromParsed`, `computeTruncatedCustomizations`, and candidate `(*CheckpointConfig)` setters) through parsed container sections and the Go 1.20+ `pclntab` symbol table. Reject missing, duplicate, or out-of-bounds symbol ranges. See [docs/binary-invariants.md](docs/binary-invariants.md) for verified snapshots.
2. **Decoded struct offsets & unique site matches**: Decode `CascadeConfig`, `CascadePlannerConfig`, and `CheckpointConfig` field offsets directly from the compiled getter functions rather than hardcoding per-release struct layouts. Within each target function, require a single unambiguous instruction match; reject zero matches, multiple matches, or partially applicable plans.
3. **Whole-binary call-graph & stored-pointer verification for trampoline hosts**: Before placing the 46-byte (`x86_64`) or 48-byte (`arm64`) `MaxTokenLimit` override trampoline at `host + 0x20` inside an unreferenced `(*CheckpointConfig)` setter (`SetSessionSummaryPromptOverride`, `SetContextWindow`, etc.), scan the entire binary to verify:
   - zero external direct branch or call instructions target the host function,
   - zero stored 8-byte function pointers reference the host's entry address across data, read-only, and method/interface tables, and
   - the host begins with a recognized Go stack-check entry prologue and is large enough to contain `host + 0x20` plus the full trampoline payload without crossing function boundaries.
4. **Multi-entry branch alignment in variable-length architectures**: On variable-length instruction sets (`x86_64`), internal short or conditional jumps may land inside a matched instruction window rather than only at its start. For example, `computeTruncatedCustomizations` in `1.5.0+` (`disp8` immediate layout, as opposed to `<=1.4.12` `disp32` stack-slot layouts) has incoming branch targets at both `+0` and `+4`. Replacement bytes must preserve valid instruction boundaries and intended register/stack semantics at every reachable interior branch target.
5. **Untouched compaction and model-clamping paths**: Never patch out `hooks.checkpointNeeded` (native `<CONTEXT_SUMMARY>` auto-compaction) or `ClampCheckpointConfigForModelInfo` (per-model ceiling clamping). Explicitly verify that `hooks.checkpointNeeded` resolves and its entry prologue remains intact, and ensure the `applyFeatureProviderCheckpointOverrideConfig` trampoline updates `CheckpointConfig.MaxTokenLimit` only when `checkpoint != nil`, `config.planner != nil`, and `MaxTokenLimit == 256000`.
6. **Container & loader safeguards**: Keep virtual-address-to-file-offset mappings exact across PE32+, ELF64, and thin `ARM64` Mach-O containers. On macOS (`pclntab-macho-arm64`), staged binaries must pass ad-hoc `/usr/bin/codesign` signing and verification prior to atomic replacement. When a sibling `agy.version.json` exists next to `agy` / `agy.exe`, keep its metadata (`size`, `mtimeMs`, `ino: 0`) synchronized so Antigravity IDE does not overwrite a managed patch on launch.

Do not add a `--force` flag or relax call-graph, pointer, or branch-alignment checks to make an unrecognized Go compiler output pass. When a new Go toolchain or Antigravity build changes an instruction shape, analyze the exact control flow and add synthetic regression tests covering both old and new shapes.

## Add or maintain a static build profile

Static profiles (`--method profile`) refer to a single inspected original executable identified by full-file SHA-256 (currently `windows-x64-cli-1.4.10` and `windows-x64-app-2.28.0`), not to a version label or heuristic pattern:

1. Record the product, platform, architecture, version, full original-file SHA-256, and exact byte length.
2. Establish how each virtual address maps to its file offset, or how the embedded resource (`main.js` in `2.28.0`) is bounded. Document the evidence needed to review that mapping.
3. Verify the exact original instruction bytes or resource fragments, including call signatures, instruction boundaries, jump destinations, and flag liveness.
4. Always build the candidate from the verified pristine original. Reject ambiguous, missing, or partially applicable matches.
5. Verify that changes are confined to the intended code or embedded resource, and test backup, managed-state recognition, reconfiguration, and restoration on temporary copies.
6. Add synthetic regression tests and update `README.md` if supported profiles or limitations change.

No proprietary binaries or extracted application bundles may be committed to git. Optional verification tests against local binaries (`AGY_CONTEXT_PCLNTAB_CLI`, `AGY_CONTEXT_PCLNTAB_APP`, `AGY_CONTEXT_CLI_ORIGINAL`, and `AGY_CONTEXT_APP_ORIGINAL`) must remain `#[ignore]`d by default, read-only, and safe to run against separate copies.

## Change context-size handling

Context sizes are exact decimal token counts: `K = 1,000`, `M = 1,000,000`. Keep parser errors explicit and reject fractional token counts, zero, overflow, and malformed input.

Preserve the distinction between the two CLI options:

- `--context-limit <TOKENS>` sets the `pclntab` backend `CheckpointConfig.MaxTokenLimit` override across `agy` and `language_server*`, bounded to `256,001..=1,048,576` tokens (default `512K` = `512,000`). Values `<= 256,000` would fail to raise the default `256,000` ceiling, and values above `1,048,576` (`1 Mi` tokens) exceed the supported override range.
- `--context <TOKENS>` adds custom frontend dropdown entries to the legacy `windows-x64-app-2.28.0` Desktop App profile only, preserving existing menu choices and rejecting incompatible targets or methods.

Keep the boundary between local client thresholds and server/model capacity explicit in code comments, CLI help, and documentation. Raising a local compaction limit or adding a UI menu option does not establish that a model or backend service accepts that token count.

## Keep writes reviewable

- Read-only commands (`doctor`, `status`, `plan`, `profiles`, `completions`, and `patch --dry-run`) must never write backups, receipts, metadata, or target binaries.
- Validate the complete candidate in memory before modifying any file on disk.
- Keep SHA-256 pristine backups, two-phase receipts in `.agy-context/`, and running-process guards intact; always rebuild reconfigured patches from the verified pristine backup.
- Never overwrite unrecognized current binaries or import unverified backups.
- Do not terminate Antigravity or `agy` processes, and do not read or modify user conversations, credentials, or user settings (sibling `agy.version.json` stat synchronization is strictly limited to `size`, `mtimeMs`, and `ino: 0` next to managed `agy` binaries).
- Keep `doctor`, `status`, `plan`, `patch`, `restore`, and `profiles` output clear and consistent in both human-readable and `--json` modes.

Prefer focused pull requests that explain behavior before and after, verified binary versions/architectures, evidence for symbol/instruction invariants or profile offsets, tests executed, and any remaining verification limits.

## Licensing

Contributions are made under this repository's MIT License. Submit independently written Rust code and permissively licensed dependencies only. Link to external reverse-engineering writeups or patch scripts as references; do not copy unlicensed code or redistribute Google executables or application assets.
