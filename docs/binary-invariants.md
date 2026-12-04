# Go `pclntab` Binary Invariants Reference

This document records verified structural invariants, symbol resolutions, decoded struct field offsets, and limit-constant audits extracted strictly read-only from local Antigravity Go binaries. Per [CONTRIBUTING.md](../CONTRIBUTING.md), this repository never stores proprietary binaries, frontend bundles, or extracted/decompiled application source code.

## Verified Windows `x86_64` (`pclntab-pe-x86_64`) Snapshots

| Target | Version / Date | File Size | Pristine SHA-256 | `pclntab` Offset | `nfunc` | `text_start` |
| --- | --- | --- | --- | --- | --- | --- |
| `agy.exe` | `1.5.21` (2026-12-01) | `248,598,808` | `937cb9ae141b4ff2e0488bbdfe348e534728f5a16fff3241b162b6d23a4c74e4` | `0x5b85a60` | `229,135` | `0x140001000` |
| `agy.exe` | 2026-12-04 | `250,377,928` | `8e631bf61272f62311feae6e02bb4981e086b1186a460d05c9e11959090a5fe3` | `0x5c48dc0` | `230,905` | `0x0` (`firstmoduledata` -> `0x140001000`) |
| `language_server.exe` | 2026-12-01 | `215,160,320` | `777e6d1cce5c93a9802d6dd47d708e330bbe1526cbc0b6a57db2b3cc0bf3023c` | `0x50fdf80` | `238,144` | `0x140001000` |
| `language_server.exe` | 2026-12-04 | `219,926,168` | `4faa9277c25164c81036012c6aa1c8ebfa49e1aa482f51a0ba64cd5ef0bf9fd4` | `0x53346a0` | `243,021` | `0x0` (`firstmoduledata` -> `0x140001000`) |

## Decoded Struct Field Offsets & Instruction Layouts

Both `agy.exe` (`1.5.21`) and `language_server.exe` (2026-12-01) decode to identical struct layouts and x86_64 instruction patterns:

| Invariant | Decoded Value | Source Symbol |
| --- | --- | --- |
| `CascadeConfig.planner` | `0x08` | `(*CascadeConfig).GetPlannerConfig` |
| `CascadePlannerConfig.plan_model` | `0x40` | `(*CascadePlannerConfig).GetPlanModel` |
| `CheckpointConfig.max_token_limit` | `0x0c` | `(*CheckpointConfig).GetMaxTokenLimit` |
| `CascadePlannerConfig.checkpoint` | `0x10` | `config.applyFeatureProviderCheckpointOverrideConfig` |
| `applyOverride` exit layout | Layout B (`RdxRax`: `mov [rdx+0x10], rax; mov rax, rdx; xor ebx, ebx`) | `config.applyFeatureProviderCheckpointOverrideConfig` |
| `computeTruncatedCustomizations` layout | `1.5.0+` `EDX` `disp8` layout (`+0` `je` / `+4` `jle` dual branch targets) | `(*Manager).computeTruncatedCustomizations` |
| Selected trampoline host | `(*CheckpointConfig).SetSessionSummaryPromptOverride` (`192` bytes, 0 external direct callers, 0 stored pointers) | `cortex_pb/cortex_go_proto` |

## Required Symbols & `1.5.21` Package Migration

| Role | Symbol Name | `agy.exe` `1.5.21` VA (Len) | Notes |
| --- | --- | --- | --- |
| Getter: `planner` | `google3/third_party/jetski/cortex_pb/cortex_go_proto.(*CascadeConfig).GetPlannerConfig` | `0x14081e7c0` (`0x20`) | Decodes `planner` offset |
| Getter: `plan_model` | `google3/third_party/jetski/cortex_pb/cortex_go_proto.(*CascadePlannerConfig).GetPlanModel` | `0x1408539e0` (`0x20`) | Decodes `plan_model` offset |
| Getter: `max_token_limit` | `google3/third_party/jetski/cortex_pb/cortex_go_proto.(*CheckpointConfig).GetMaxTokenLimit` | `0x1408692e0` (`0x20`) | Decodes `max_token_limit` offset |
| Override hook site | `google3/third_party/jetski/cortex/config/config.applyFeatureProviderCheckpointOverrideConfig` | `0x1418ef5c0` (`0x1c0`) | Exit redirected to trampoline at `0x1418ef6f4` |
| Compaction guard (read-only) | `google3/third_party/oneharness/internal/hooks/hooks.checkpointNeeded` *(legacy: `.../internal/core/hooks/hooks.checkpointNeeded`)* | `0x141c47f60` (`0x440`) | **Package moved in `1.5.21`**; entry prologue verified intact, never patched |
| Model clamp (read-only) | `google3/third_party/jetski/cortex/utils/utils.ClampCheckpointConfigForModelInfo` | Present | Untouched; per-model ceilings remain enforced |
| Per-file rule limit | `google3/third_party/jetski/cortex/customizations/customizations.(*Manager).readGlobalRules` | `0x141cc68e0` (`0x1020`) | `24,000` -> `1,048,576` bytes at `0x141cc73ce` |
| Per-file rule limit | `google3/third_party/jetski/cortex/customizations/customizations.(*Manager).parseRuleFile` | `0x141cc81e0` (`0xc00`) | `24,000` -> `1,048,576` bytes at `0x141cc8351` |
| Per-file skill limit | `google3/third_party/jetski/cortex/customizations/customizations.convertSkillPath` *(or extracted helper `customizations.workflowSpecFromParsed`)* | `0x141ccda60` (`0xe60`) | `24,000` -> `1,048,576` bytes at `0x141cce086` (`agy.exe` `1.5.21`); extracted to `workflowSpecFromParsed` (`0x141f78280`, `+0xa8`) in `language_server.exe` `2026-12-04` |
| Aggregate token budget | `google3/third_party/jetski/cortex/customizations/customizations.(*Manager).computeTruncatedCustomizations` | `0x141cd14c0` (`0x7a0`) | `20,000` -> `131,072` tokens at `0x141cd1547`, `0x141cd1552`, `0x141cd15a9` |
| Trampoline host | `google3/third_party/jetski/cortex_pb/cortex_go_proto.(*CheckpointConfig).SetSessionSummaryPromptOverride` | `0x140869920` (`0xc0`) | Entry stub at `+0x00`; 46-byte trampoline at `+0x20` (`0x140869940`) |

### `oneharness/internal/hooks` Package Migration

Between the previous `1.5.x` build (`eaec8e3f...`) and `1.5.21` (`937cb9ae...`), the `oneharness` compaction hook functions moved from `google3/third_party/oneharness/internal/core/hooks/hooks.*` to `google3/third_party/oneharness/internal/hooks/hooks.*`, including:

- `hooks.checkpointNeeded`
- `hooks.manualCompactionRequested` (consolidated from `cortex/core/prehooks/prehooks.manualCompactionRequested`)
- `hooks.NewContextSummaryHook` / `hooks.generateContextSummary` / `hooks.resolveContextSummaryModel`
- `hooks.LastCheckpointStepIndex` / `hooks.NextCheckpointIndex` / `hooks.PopulateAuxiliaryCheckpointData`

`agy-context` resolves `checkpointNeeded` against both package paths and requires a single unambiguous match (rejecting both 0 matches and dual-symbol ambiguity).

## `1.5.21` Limit-Constant Audit

Scanning all functions in `cortex/customizations`, `cortex/config`, and `oneharness/internal/hooks` in `agy.exe` `1.5.21` for embedded limit constants confirms no new patch sites are required:

- **`24,000` (`0x5dc0`, per-file byte limit)**: Found exclusively in `readGlobalRules` (1), `parseRuleFile` (1), and `convertSkillPath` (1).
- **`20,000` (`0x4e20`, aggregate customization token budget)**: Found exclusively in `computeTruncatedCustomizations` (2).
- **`256,000` (`0x3e800`, default checkpoint max token limit)**: Found in `config.defaultConversationalCascadeConfig` (2), uniformly overridden at runtime by the `applyFeatureProviderCheckpointOverrideConfig` trampoline whenever `CheckpointConfig.MaxTokenLimit == 256000`.
- **New `customizations` symbols in `1.5.21`**: Primarily cover versioned skill resolution/channels (`CompareSkillVersions`, `ResolveSkillDirChannels`, `LookupRawSkillVersionPin`) and remote skill management RPCs (`UploadRemoteSkillRequest`, `DeleteRemoteSkillRequest`), introducing no additional local context or rule-size truncation ceilings.

### `workflowSpecFromParsed` Skill Truncation Extraction (`language_server.exe` 2026-12-04)

In the `2026-12-04` `language_server.exe` snapshot (`4faa9277...`), `customizations.convertSkillPath` (`0x141f77940`, `0x940` bytes) delegates spec conversion and `go_utils.Truncate(..., 24000, ...)` to `customizations.workflowSpecFromParsed` (`0x141f78280`, `0x540` bytes, also called by `skillsFromResolved`). `agy-context` scans `[convertSkillPath, workflowSpecFromParsed]` and requires a single unambiguous `24,000` / `1,048,576` byte-limit instruction across them.
