# agy-context

A Rust command-line tool for inspecting, patching, and restoring local context and customization limits in **Antigravity IDE**, **Antigravity Desktop**, and the **`agy` CLI** across Windows, Linux, and macOS (Apple Silicon).

`agy-context` supports two verified offline patching methods selectable via `--method <auto|pclntab|profile>` (default: `auto`):

- **Dynamic Go `pclntab` patch (`--method pclntab`, default in `auto`)**: Resolves Go 1.20+ functions via `pclntab` symbol tables rather than full-file hashes, raising the backend `256,000`-token `CheckpointConfig.MaxTokenLimit` compaction ceiling to `--context-limit <TOKENS>` (default `512K`) while leaving native `<CONTEXT_SUMMARY>` auto-compaction (`hooks.checkpointNeeded`) and per-model ceiling enforcement (`ClampCheckpointConfigForModelInfo`) intact, and expanding `AGENTS.md`, rule, and skill limits (`1 MiB` per file, `128K`-token aggregate budget).
- **Legacy static SHA-256 profiles (`--method profile`, fallback in `auto`)**: Retains exact full-file hash support for earlier inspected Windows AMD64 builds (`windows-x64-cli-1.4.10` and `windows-x64-app-2.28.0`), including custom frontend dropdown options (`--context <TOKENS>`) for the `2.28.0` Desktop App.

Every write is tied to verified binary invariants, a SHA-256-verified pristine backup, and a two-phase receipt in `.agy-context/`. Inspection and patching operate strictly offline on local files.

**This changes local client behavior. It cannot increase a model's actual capacity or make a server accept an unsupported context size.** Under `pclntab`, `ClampCheckpointConfigForModelInfo` continues to clamp `MaxTokenLimit` to each model's advertised ceiling, and server-side limits still apply.

![Live Context Usage showing 277.7k / 1.0M tokens beyond the default 256k compaction ceiling](assets/context-usage-1m.jpg)

*Live session verification (`--context-limit 1048576`): active context reaches `277.7k / 1.0M` tokens (`26.5%` used, `770.9k` free), cleanly surpassing the stock `256,000`-token (`256k`) compaction ceiling without premature compaction.*

## Quick start

Prebuilt Windows x64 binaries (`agy-context.exe` and `SHA256SUMS`) are published on [GitHub Releases](https://github.com/AnlangA/agy-context/releases/latest). Put the binary in a directory on `PATH`, or run `.\agy-context.exe` from its download directory. Releases are built and published manually; there is no CI/CD pipeline.

On Windows, Linux, or macOS, install [Rust](https://www.rust-lang.org/tools/install) 1.85 or later to build from source:

```sh
git clone https://github.com/AnlangA/agy-context.git
cd agy-context
cargo build --release --locked
```

The executable is written to `target/release/agy-context` (`target\release\agy-context.exe` on Windows). To install it into your Cargo binary directory instead:

```sh
cargo install --path . --locked
```

Inspect detected installations and preview the exact proposed changes in memory:

```sh
agy-context doctor
agy-context status
agy-context plan --target all
```

Close Antigravity IDE, Antigravity Desktop, and any running `agy` sessions before modifying binaries, then apply the patch:

```sh
# Apply with the default 512K (512,000-token) backend compaction threshold:
agy-context patch --target all

# Or specify a higher backend compaction threshold (such as the common 734K preset):
agy-context patch --target all --context-limit 734K
```

Restart the relevant clients after patching. `agy` / `agy.exe` (`--target cli`) serves both **Antigravity IDE** and the **`agy` CLI**; `language_server*` (`--target app`) serves **Antigravity Desktop**.

## Supported targets and patching methods

Select a patching strategy with `--method <auto|pclntab|profile>` (default: `auto`). In `auto` mode, `agy-context` attempts dynamic `pclntab` resolution first and falls back to static full-file SHA-256 profiles when applicable.

### Dynamic Go `pclntab` targets (`--method pclntab`)

`pclntab` mode resolves required Go 1.20+ symbols and verifies machine-code, call-graph, and pointer invariants directly inside each binary, supporting updates across versions without waiting for per-release file hashes:

| Format ID | Platform & Architecture | Container | Target Binaries | Notes |
| --- | --- | --- | --- | --- |
| `pclntab-pe-x86_64` | Windows `x86_64` | PE32+ | `agy.exe`, `language_server.exe` | Verified on `agy.exe` `1.5.3` / `1.5.21` and `language_server.exe` (`CL1017595969`, 2026-12-01) |
| `pclntab-elf-x86_64` | Linux `x86_64` | ELF64 | `agy`, `language_server*` | Go 1.20+ `pclntab` |
| `pclntab-elf-arm64` | Linux `aarch64` | ELF64 | `agy`, `language_server*` | Go 1.20+ `pclntab` |
| `pclntab-macho-arm64` | macOS Apple Silicon (`arm64`) | Thin `ARM64` Mach-O | `agy`, `language_server*` | Automatic ad-hoc `/usr/bin/codesign` verification before atomic replacement |

Binaries with missing or ambiguous `pclntab` symbols, unrecognized instruction layouts, external references to candidate trampoline hosts, or unsupported containers (such as Windows `ARM64` or Intel `x86_64` Mach-O) are refused without writing.

### Legacy static SHA-256 profiles (`--method profile`)

Static profile mode supports these exact inspected **Windows AMD64** originals:

| Profile ID | Product | Version | Target executable | Original SHA-256 |
| --- | --- | --- | --- | --- |
| `windows-x64-cli-1.4.10` | Antigravity CLI | 1.4.10 | `agy.exe` | `fade3d94282b8c1b12a24e54ffa930183bd6f6ff7a73a90421fb0aab4d9402ba` |
| `windows-x64-app-2.28.0` | Antigravity App | 2.28.0 | `language_server.exe` | `ac06e3d52d5333ca4be6b5c9c0a1ee248706fabd8b5767489535091748ad8b72` |

```sh
agy-context profiles
```

In `--method profile` mode, a matching version label alone is insufficient: unrecognized hashes are refused, and reconfiguring or restoring a recognized patch requires its verified pristine backup.

## Commands

| Command | Purpose |
| --- | --- |
| `doctor` | Check discovery, method/profile compatibility, and backup readiness. |
| `status` | Report installed hashes, recognized patch state, and available backup information. |
| `plan` | Build and verify a proposed patch in memory without modifying disk state. |
| `patch` | Verify, back up, and atomically replace the selected targets. |
| `restore` | Restore verified original binaries from recorded backups. |
| `profiles` | List the static SHA-256 build profiles. |
| `completions <shell>` | Generate shell completion scripts. |

Use `--target all`, `--target cli`, or `--target app` to select a product. The default is `all`; missing products are reported and skipped. For `plan`, `patch`, and `restore`, an explicitly selected missing product is an error. Run `agy-context <command> --help` for full option details.

`plan` and `patch --dry-run` construct and validate the complete candidate binaries in memory without creating backups, receipts, or modified files. `patch` and `restore` are explicit write commands and do not prompt for interactive confirmation.

### Backend compaction threshold (`--context-limit`, `pclntab` mode)

`--context-limit <TOKENS>` sets the universal backend `CheckpointConfig.MaxTokenLimit` threshold applied by the `pclntab` trampoline across `agy` (Antigravity IDE and `agy` CLI) and `language_server*` (Antigravity Desktop):

- **Default**: `512K` (`512,000` tokens)
- **Common high preset**: `734K` (`734,000` tokens)
- **Valid range**: `256,001`–`1,048,576` tokens (`256001..=1048576`)

```sh
# Preview a 734,000-token backend compaction threshold across detected targets:
agy-context plan --context-limit 734K

# Apply the 734K threshold (rebuilds from the verified pristine backup if already patched):
agy-context patch --context-limit 734K

# Set the maximum 1,048,576-token (1 Mi-token) threshold explicitly:
agy-context patch --context-limit 1048576
```

Token counts use decimal suffixes (`K` = `1,000`, `M` = `1,000,000`) or exact integer token counts (`512000`, `734000`, `1048576`). For example, `1M` equals `1,000,000` tokens, whereas `1048576` specifies the `1,048,576`-token upper bound. Fractional token results are rejected.

Re-running `patch` with a new `--context-limit` always rebuilds the candidate from the SHA-256-verified pristine backup stored in `.agy-context/`.

### Legacy Desktop menu options (`--context`, `2.28.0` static profile only)

`--context <TOKENS>` is distinct from `--context-limit <TOKENS>`:

- `--context-limit <TOKENS>` configures the universal Go backend compaction threshold in `pclntab` mode (`256,001`–`1,048,576`, default `512K`).
- `--context <TOKENS>` adds custom frontend context dropdown labels to the embedded `main.js` bundle in the legacy **`windows-x64-app-2.28.0`** Desktop App static profile only.

```powershell
# Preview or apply custom dropdown options on the legacy 2.28.0 Windows Desktop App:
agy-context plan --method profile --target app --context 750K
agy-context patch --method profile --target app --context 750K,1M --context 1.5M
agy-context patch --method profile --target app --context 750K --dry-run
```

At most 32 distinct `u32` token values are accepted for `--context`. Existing menu choices are preserved, and running `agy-context patch --method profile --target app` without `--context` removes previously added custom menu entries from the `2.28.0` bundle while retaining the standard `2.28.0` profile patch. `--target cli --context ...` is rejected.

### Explicit paths

Discovery checks standard installation locations on Windows, Linux, and macOS as well as `PATH` for `agy`. Use `--cli-path` or `--app-path` to target an installation in a non-standard location:

```powershell
agy-context status --target cli --cli-path 'D:\Tools\agy\agy.exe'
agy-context plan --target app --app-path 'D:\Antigravity'
```

`--cli-path` accepts the `agy` / `agy.exe` executable or its containing directory. `--app-path` accepts the Antigravity Desktop installation root (or `.app` bundle), its launcher executable, or the backend `language_server*` binary directly.

### JSON output

Pass `--json` for machine-readable output (including structured errors):

```sh
agy-context status --target all --json
agy-context plan --target all --context-limit 734K --json
```

### Shell completion

```powershell
agy-context completions powershell > agy-context-completions.ps1
. .\agy-context-completions.ps1
```

Completion generation supports PowerShell, Bash, Zsh, Fish, and Elvish. See `agy-context completions --help` for exact shell identifiers.

## Backups, metadata sync, and restoration

Patch state is stored in a sibling `.agy-context` directory next to each target binary. Preserve this directory: it holds the SHA-256-verified pristine backup and the two-phase receipt used to recognize, reconfigure, or restore a managed binary.

```sh
# Close Antigravity IDE, Antigravity Desktop, and running agy sessions first:
agy-context restore --target all

# Or restore a single target:
agy-context restore --target cli
```

Operational safeguards during `patch` and `restore`:

- **Pristine backup & receipt verification**: Before reconfiguring or restoring, `agy-context` verifies both the active target binary and the pristine backup against recorded SHA-256 digests. If an application update or external tool has replaced the binary with unrecognized bytes, `restore` refuses to overwrite it; re-run `patch` to inspect and back up the newly installed build cleanly.
- **`agy.version.json` synchronization**: When a sibling `agy.version.json` file is present next to `agy` / `agy.exe`, `agy-context` updates its file metadata fields (`size`, `mtimeMs`, `ino: 0`) so Antigravity IDE does not treat the patched `agy` binary as stale and overwrite it on startup.
- **macOS ad-hoc code signing**: On macOS (`pclntab-macho-arm64`), `agy-context` runs `/usr/bin/codesign` ad-hoc signing and verification on the staged Mach-O binary prior to atomic replacement so macOS kernel code-signing enforcement permits execution.
- **Per-binary atomicity**: Preflight checks run across all selected targets before any write begins, and each file replacement is atomic within its directory, not transactional across multiple products. If a later binary becomes locked after preflight, inspect `agy-context status` and use `restore` if needed.
- **Legacy `.bak` adoption**: For the static `1.4.10` / `2.28.0` profiles, recognized earlier PowerShell patches can be adopted when both their patched SHA-256 and matching pristine legacy backup are verified. Arbitrary third-party modifications and unverified `.bak` files are never imported.

Modifying signed Windows executables invalidates their original Google Authenticode signature; restoring the byte-for-byte original restores that signature.

## How changes are made

### Dynamic Go `pclntab` backend & rules patch (`--method pclntab`)

1. **Symbol & field-offset decoding**: Parses the Go 1.20+ `pclntab` table in PE32+, ELF64, or thin `ARM64` Mach-O binaries to resolve target functions by exact symbol name, and decodes `CascadeConfig`, `CascadePlannerConfig`, and `CheckpointConfig` struct field offsets directly from compiled getters (`GetPlannerConfig`, `GetPlanModel`, `GetMaxTokenLimit`).
2. **Whole-binary trampoline host verification**: Selects an unreferenced `(*CheckpointConfig)` setter (`SetSessionSummaryPromptOverride`, `SetContextWindow`, etc.) only after scanning the entire binary to confirm zero external direct branch callers, zero stored 8-byte function pointers, and a recognized Go stack-check entry prologue.
3. **Conditional `MaxTokenLimit` trampoline**: Redirects the exit merge point of `applyFeatureProviderCheckpointOverrideConfig` to a 46-byte (`x86_64`) or 48-byte (`arm64`) trampoline at `host + 0x20`. When `checkpoint != nil`, `config.planner != nil`, and `CheckpointConfig.MaxTokenLimit == 256000`, the trampoline upgrades `MaxTokenLimit` to `--context-limit <TOKENS>` (default `512,000`; range `256,001`–`1,048,576`).
4. **Intact auto-compaction & model clamping**: Leaves `hooks.checkpointNeeded` (native `<CONTEXT_SUMMARY>` auto-compaction) and `ClampCheckpointConfigForModelInfo` (per-model true ceiling enforcement) completely untouched, and verifies that `hooks.checkpointNeeded`'s entry prologue remains intact.
5. **Per-file customization byte limits**: Expands per-file `AGENTS.md`, rule, and skill read ceilings from `24,000` bytes to `1,048,576` bytes (`1 MiB`) in `readGlobalRules`, `parseRuleFile`, and `convertSkillPath` (or its extracted `workflowSpecFromParsed` helper).
6. **Aggregate customization token budget**: Expands aggregate rules and customizations token budgets from `20,000` tokens to `131,072` tokens (`128K`) in `computeTruncatedCustomizations`, supporting both `<=1.4.12` `disp32` stack-slot layouts and `1.5.0+` `disp8` immediate layouts while preserving exact instruction boundaries at both `+0` and `+4` incoming branch targets on `x86_64`.

### Legacy static SHA-256 profiles (`--method profile`)

- Identifies exact supported Windows AMD64 originals (`windows-x64-cli-1.4.10` and `windows-x64-app-2.28.0`) by full-file SHA-256 and verifies expected instruction bytes and embedded resource structures before patching.
- Enables the `1.4.10` CLI's native selector and updates the `2.28.0` Desktop App's embedded context controls (including optional `--context <TOKENS>` menu entries in `main.js`) and local limit.

### Operational boundaries

- Running target processes are detected and must be closed by the user; `agy-context` never terminates processes.
- User conversations, account credentials, authentication tokens, and user configuration files are never read or modified.
- This project does not redistribute Google executables, frontend bundles, or extracted application code.

## Development

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --locked
```

Standard unit and integration tests run entirely against synthetic PE32+, ELF64, Mach-O, and profile fixtures. Optional local-binary checks are `#[ignore]`d by default, read-only, and must point to copies of legally obtained binaries; no Google binary fixtures belong in the repository. See [CONTRIBUTING.md](CONTRIBUTING.md) for architectural invariants and [docs/binary-invariants.md](docs/binary-invariants.md) for verified `pclntab` symbol and offset snapshots.

To run read-only `pclntab` verification against local `agy` and `language_server` binaries:

```powershell
$env:AGY_CONTEXT_PCLNTAB_CLI = 'D:\Fixtures\agy.exe'
$env:AGY_CONTEXT_PCLNTAB_APP = 'D:\Fixtures\language_server.exe'
cargo test --locked -- --ignored
```

To run the read-only legacy static profile checks (`1.4.10` CLI and `2.28.0` App originals):

```powershell
$env:AGY_CONTEXT_CLI_ORIGINAL = 'D:\Fixtures\agy-original.exe'
$env:AGY_CONTEXT_APP_ORIGINAL = 'D:\Fixtures\language-server-original.exe'
cargo test --locked --test local_profiles -- --ignored
```

The repository intentionally contains no CI/CD workflows.

## Credits and license

Inspired by [LiraNuna's Antigravity CLI context patch](https://gist.github.com/LiraNuna/4c058aed3f636f5193f920f64284ff26) and the Go `pclntab` trampoline research by [@lmxxf](https://github.com/lmxxf/antigravity-context-fix) and [TheAutomatic/antigravity-context-autofix](https://github.com/TheAutomatic/antigravity-context-autofix). `agy-context` is an independent MIT-licensed Rust implementation (incorporating the `1.5.0+` `x86_64` `computeTruncatedCustomizations` branch-alignment fix); external scripts and repositories are not included or relicensed.

Released under the [MIT License](LICENSE). Antigravity and its bundled software remain the property of their respective owners. This project is not affiliated with Google.
