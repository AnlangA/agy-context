# agy-context

A Rust command-line tool for inspecting, patching, and restoring context controls in supported Windows builds of **Antigravity CLI** and the **Antigravity desktop App**.

It exposes existing context-window choices, removes the inspected client's early compaction ceiling, and can add custom context sizes to the desktop App's menu. Every write is tied to a verified build, an original-file backup, and a receipt. Inspection and patching work offline with local files.

**This changes local client behavior. It cannot increase a model's actual capacity or make a server accept an unsupported context size.** Standard desktop patch behavior has been checked locally; large-context requests and arbitrary custom sizes have not been validated against the service.

## Quick start

Download `agy-context.exe` and `SHA256SUMS` from [GitHub Releases](https://github.com/AnlangA/agy-context/releases/latest) for a ready-to-run Windows x64 binary. Put it in a directory on `PATH`, or run it as `.\agy-context.exe` from its download directory. Releases are built and published manually; there is no CI/CD pipeline.

Install [Rust](https://www.rust-lang.org/tools/install) 1.85 or later, then build from source:

```powershell
git clone https://github.com/AnlangA/agy-context.git
cd agy-context
cargo build --release --locked
```

The executable is `target\release\agy-context.exe`. To install it into your Cargo binary directory instead:

```powershell
cargo install --path . --locked
```

Inspect the installation and preview the exact changes:

```powershell
agy-context doctor
agy-context status
agy-context plan --target all
```

Close Antigravity and any running `agy` sessions before changing their files, then apply the standard patch:

```powershell
agy-context patch --target all
```

Restart the relevant client and select a context size in its model controls. Applying the patch makes the controls available; it does not establish that the selected size is accepted by the model service.

## Supported builds

The first release supports these exact **Windows AMD64** originals:

| Product | Version | Target executable | Original SHA-256 |
| --- | --- | --- | --- |
| Antigravity CLI | 1.4.10 | `agy.exe` | `fade3d94282b8c1b12a24e54ffa930183bd6f6ff7a73a90421fb0aab4d9402ba` |
| Antigravity App | 2.28.0 | `language_server.exe` | `ac06e3d52d5333ca4be6b5c9c0a1ee248706fabd8b5767489535091748ad8b72` |

A matching version label alone is insufficient. Unrecognized hashes are refused; recognized managed or legacy patches require a verified pristine backup. macOS, Linux, Windows ARM64, and other Antigravity versions are not currently supported.

```powershell
agy-context profiles
```

## Commands

| Command | Purpose |
| --- | --- |
| `doctor` | Check discovery, build compatibility, and backup readiness. |
| `status` | Report installed hashes, recognized patch state, and available backup information. |
| `plan` | Build and inspect a proposed patch without changing the installation. |
| `patch` | Verify, back up, and replace the selected targets. |
| `restore` | Restore verified original files from the recorded backups. |
| `profiles` | List the verified build profiles. |
| `completions <shell>` | Generate shell completion scripts. |

Use `--target all`, `--target cli`, or `--target app` to select a product. The default is `all`; missing products are reported and skipped. For `plan`, `patch`, and `restore`, an explicitly selected missing product is an error. Run `agy-context <command> --help` for the complete options.

`plan` and `patch --dry-run` build the complete proposed changes in memory. They do not create backups, receipts, or other files. `patch` and `restore` are explicit write commands and do not present a second confirmation prompt.

### Custom desktop context sizes

Custom sizes are supported for the **desktop App only**. The CLI uses a compiled native preset parser, so its patch retains the existing `256K`, `512K`, and `900K` choices.

```powershell
# Inspect an additional 750,000-token option.
agy-context plan --target app --context 750K

# Add several sizes; repeated flags and comma-separated values are accepted.
agy-context patch --target app --context 750K,1M --context 1.5M

# Preview the same patch through the patch command.
agy-context patch --target app --context 750K --dry-run
```

`K` means 1,000 tokens and `M` means 1,000,000 tokens. Raw whole-token counts such as `750000` are also accepted. Decimal units must resolve to a whole number of tokens; for example, `1.5M` is valid, while `1.5` is not. Values must fit in an unsigned 32-bit token count. At most 32 distinct custom choices are accepted per patch.

You can combine `--target all` with custom sizes: they apply to the App, while the CLI keeps its native presets. `--target cli --context ...` is rejected.

The App's existing menu choices are preserved. Requested custom sizes are additional choices, not a change to the model's advertised or server-side capabilities. To change a previously managed patch, run `patch` again with the desired options; the candidate is rebuilt from the verified pristine backup.

To remove custom entries added by this tool while keeping the standard desktop patch:

```powershell
agy-context patch --target app
```

### Explicit paths

Discovery checks the usual Windows installation locations and, for the CLI, `PATH`. Override discovery when using another installation:

```powershell
agy-context status --target cli --cli-path 'D:\Tools\agy\agy.exe'
agy-context plan --target app --app-path 'D:\Antigravity'
```

`--cli-path` accepts the CLI executable or the directory containing `agy.exe`. `--app-path` accepts the App installation directory, its `Antigravity.exe` launcher, or the backend `language_server.exe` directly. The App patch targets the backend; the launcher is used only to find it.

### JSON output

Use `--json` for structured command output:

```powershell
agy-context status --target all --json
agy-context plan --target app --context 750K --json
```

### Shell completion

```powershell
agy-context completions powershell > agy-context-completions.ps1
. .\agy-context-completions.ps1
```

Completion generation also supports Bash, Zsh, Fish, and Elvish. Choose the shell name shown by `agy-context completions --help`.

## Backups and restoration

Patch state is stored in a sibling `.agy-context` directory next to each target executable. Keep this directory: it contains the verified original and the receipt needed to recognize, reconfigure, or restore a managed patch.

```powershell
# Close the relevant clients first.
agy-context restore --target all

# Or restore only one product.
agy-context restore --target app
```

The tool verifies the current target and pristine backup before restoring. If an updater or another tool has replaced the executable, it refuses to overwrite an unrecognized file. An Antigravity update may replace the patch; a new build needs a new verified profile.

Both patch and restore preflight the selected targets, but replacement is atomic per executable, not across products. If a later file becomes locked or changes after preflight, an earlier product may already be complete. Inspect `status` and use the recorded backups to recover.

Known earlier PowerShell patches can be adopted when both their patched hash and the matching pristine legacy backup are recognized. Arbitrary third-party patches and unverified `.bak` files are not imported.

## How changes are made

- Full-file SHA-256 profiles identify supported originals. Instruction bytes and resource structure are checked again when building the candidate.
- The CLI patch enables its native selector, uses the selected context value, and removes the inspected local 256,000-token compaction ceiling.
- The App patch updates its embedded context controls and corresponding local limit for the verified backend build.
- Changes are prepared before replacement. Original backups and receipts are verified, and each target is replaced as a complete file.
- Running clients are detected and must be closed by the user. The tool does not terminate them.
- User conversations, account credentials, tokens, and configuration files are not read or distributed as patch assets.

Changing signed executable bytes invalidates the original Google Authenticode signature. Restoring the byte-for-byte original restores its original signature. This project does not redistribute Google executables, frontend bundles, or extracted application code.

## Development

```powershell
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --locked
```

Tests use synthetic inputs. Optional local-binary checks are ignored by default and must use copies of legally obtained supported originals; no Google binary fixtures belong in the repository. See [CONTRIBUTING.md](CONTRIBUTING.md) before adding profiles.

To run the three optional, read-only profile checks against your own pristine originals:

```powershell
$env:AGY_CONTEXT_CLI_ORIGINAL = 'D:\Fixtures\agy-original.exe'
$env:AGY_CONTEXT_APP_ORIGINAL = 'D:\Fixtures\language-server-original.exe'
cargo test --locked --test local_profiles -- --ignored
```

The repository intentionally contains no CI/CD workflows.

## Credits and license

Inspired by [LiraNuna's Antigravity CLI context patch](https://gist.github.com/LiraNuna/4c058aed3f636f5193f920f64284ff26). This is an independent Rust implementation; the referenced script is not included or relicensed.

Released under the [MIT License](LICENSE). Antigravity and its bundled software remain the property of their respective owners. This project is not affiliated with Google.
