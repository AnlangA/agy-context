//! Go 1.20+ `pclntab` locator, `firstmoduledata` resolver, and trampoline host verifier.

use std::collections::{HashMap, HashSet};

use anyhow::{Context, Result, bail, ensure};

use super::Arch;
use super::image::{BinaryImage, find_all_subslices, find_subslice, u32_le, u64_le};

const X86_64_PC_HEADER_MAGIC: [u8; 8] = [0xf1, 0xff, 0xff, 0xff, 0x00, 0x00, 0x01, 0x08];
const ARM64_PC_HEADER_MAGIC: [u8; 8] = [0xf1, 0xff, 0xff, 0xff, 0x00, 0x00, 0x04, 0x08];

pub(crate) const X86_64_HOST_NOOP_ENTRY: [u8; 7] = [0x31, 0xc0, 0x31, 0xdb, 0x31, 0xc9, 0xc3];
pub(crate) const ARM64_HOST_NOOP_ENTRY: [u8; 16] = [
    0x00, 0x00, 0x80, 0xd2, 0x01, 0x00, 0x80, 0xd2, 0x02, 0x00, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6,
];

pub(crate) const SYM_GET_PLANNER_CONFIG: &str =
    "google3/third_party/jetski/cortex_pb/cortex_go_proto.(*CascadeConfig).GetPlannerConfig";
pub(crate) const SYM_GET_PLAN_MODEL: &str =
    "google3/third_party/jetski/cortex_pb/cortex_go_proto.(*CascadePlannerConfig).GetPlanModel";
pub(crate) const SYM_GET_MAX_TOKEN_LIMIT: &str =
    "google3/third_party/jetski/cortex_pb/cortex_go_proto.(*CheckpointConfig).GetMaxTokenLimit";
pub(crate) const SYM_APPLY_OVERRIDE: &str =
    "google3/third_party/jetski/cortex/config/config.applyFeatureProviderCheckpointOverrideConfig";
pub(crate) const SYM_CHECKPOINT_NEEDED: &str =
    "google3/third_party/oneharness/internal/core/hooks/hooks.checkpointNeeded";
pub(crate) const SYM_CHECKPOINT_NEEDED_NEW: &str =
    "google3/third_party/oneharness/internal/hooks/hooks.checkpointNeeded";
const CHECKPOINT_NEEDED_SYMBOLS: &[&str] = &[SYM_CHECKPOINT_NEEDED_NEW, SYM_CHECKPOINT_NEEDED];
pub(crate) const SYM_READ_GLOBAL_RULES: &str =
    "google3/third_party/jetski/cortex/customizations/customizations.(*Manager).readGlobalRules";
pub(crate) const SYM_PARSE_RULE_FILE: &str =
    "google3/third_party/jetski/cortex/customizations/customizations.(*Manager).parseRuleFile";
pub(crate) const SYM_CONVERT_SKILL_PATH: &str =
    "google3/third_party/jetski/cortex/customizations/customizations.convertSkillPath";
pub(crate) const SYM_WORKFLOW_SPEC_FROM_PARSED: &str =
    "google3/third_party/jetski/cortex/customizations/customizations.workflowSpecFromParsed";
pub(crate) const SYM_COMPUTE_TRUNCATED: &str = "google3/third_party/jetski/cortex/customizations/customizations.(*Manager).computeTruncatedCustomizations";

const TARGET_FUNCS: &[&str] = &[
    SYM_GET_PLANNER_CONFIG,
    SYM_GET_PLAN_MODEL,
    SYM_GET_MAX_TOKEN_LIMIT,
    SYM_APPLY_OVERRIDE,
    SYM_CHECKPOINT_NEEDED,
    SYM_CHECKPOINT_NEEDED_NEW,
    SYM_READ_GLOBAL_RULES,
    SYM_PARSE_RULE_FILE,
    SYM_CONVERT_SKILL_PATH,
    SYM_WORKFLOW_SPEC_FROM_PARSED,
    SYM_COMPUTE_TRUNCATED,
];

const CHECKPOINT_METHOD_MARKER: &[u8] = b"cortex_pb/cortex_go_proto.(*CheckpointConfig).";

const PREFERRED_HOST_SUFFIXES: &[&str] = &[
    "(*CheckpointConfig).SetSessionSummaryPromptOverride",
    "(*CheckpointConfig).SetContextWindow",
    "(*CheckpointConfig).SetCheckpointPromptOverride",
    "(*CheckpointConfig).SetContinuationPromptOverride",
];

const FALLBACK_HOST_SYMBOLS: &[&str] = &[
    "google3/third_party/jetski/language_server/jetbox_state_store/jetbox_state_store.forwardChanges",
    "google3/third_party/jetski/language_server/auth_client/authclient.closeListeners",
    "google3/third_party/jetski/cortex/implicit/implicit.recordCortexTrajectory",
    "google3/third_party/jetski/language_server/streaming/streaming.(*CompletionStreamer).Close",
];

const IGNORED_PTR_SEGMENT_PREFIXES: &[&str] = &[
    "__DWARF",
    "__LINKEDIT",
    "__eh_frame",
    ".debug",
    ".zdebug",
    ".reloc",
    ".rela",
    ".rsrc",
    ".symtab",
    ".strtab",
    ".comment",
    ".note",
];

#[derive(Clone, Debug)]
pub(crate) struct FuncSpan {
    pub name: String,
    pub va_start: u64,
    pub va_end: u64,
}

#[derive(Clone, Debug)]
pub(crate) struct ResolvedSymbols {
    pub pclntab_offset: usize,
    pub go_text_va: u64,
    pub get_planner_config: FuncSpan,
    pub get_plan_model: FuncSpan,
    pub get_max_token_limit: FuncSpan,
    pub apply_override: FuncSpan,
    pub checkpoint_needed: FuncSpan,
    pub read_global_rules: FuncSpan,
    pub parse_rule_file: FuncSpan,
    pub convert_skill_path: Option<FuncSpan>,
    pub workflow_spec_from_parsed: Option<FuncSpan>,
    pub compute_truncated: FuncSpan,
    pub host: FuncSpan,
    pub host_entry_recognised: bool,
}

struct PclnLayout {
    offset: usize,
    nfunc: usize,
    text_start: u64,
    names_base: usize,
    names_end: usize,
    ftab_base: usize,
    funcrec_start: usize,
    funcrec_end: usize,
}

pub(crate) fn host_span(arch: Arch) -> usize {
    match arch {
        Arch::X86_64 => 0x20 + 46,
        Arch::Arm64 => 0x20 + 48,
    }
}

pub(crate) fn host_noop_entry(arch: Arch) -> &'static [u8] {
    match arch {
        Arch::X86_64 => &X86_64_HOST_NOOP_ENTRY,
        Arch::Arm64 => &ARM64_HOST_NOOP_ENTRY,
    }
}

pub(crate) fn func_slice<'a>(
    image: &BinaryImage<'a>,
    func: &FuncSpan,
) -> Result<(usize, &'a [u8])> {
    let len_u64 = func
        .va_end
        .checked_sub(func.va_start)
        .with_context(|| format!("invalid Go function range for {}", func.name))?;
    ensure!(len_u64 > 0, "empty Go function {}", func.name);
    let len = usize::try_from(len_u64).context("Go function size overflow")?;
    let foff = image.va_to_file(func.va_start)?;
    let last_foff = image.va_to_file(func.va_end - 1)?;
    let expected_end = foff
        .checked_add(len)
        .context("Go function offset overflow")?;
    ensure!(
        last_foff.checked_add(1) == Some(expected_end),
        "Go function {} crosses segment boundary",
        func.name
    );
    let slice = image.file_slice(foff, expected_end)?;
    Ok((foff, slice))
}

pub(crate) fn locate_and_resolve(image: &BinaryImage<'_>) -> Result<ResolvedSymbols> {
    let magic = match image.arch {
        Arch::X86_64 => &X86_64_PC_HEADER_MAGIC,
        Arch::Arm64 => &ARM64_PC_HEADER_MAGIC,
    };
    let data = image.data;
    let mut cursor = 0usize;
    let mut last_err: Option<anyhow::Error> = None;

    while cursor + 72 <= data.len() {
        let Some(rel) = find_subslice(&data[cursor..], magic) else {
            break;
        };
        let idx = cursor + rel;
        cursor = idx + 1;

        let Some(layout) = parse_pcln_header(data, idx) else {
            continue;
        };

        match try_resolve_from_pcln(image, &layout) {
            Ok(resolved) => return Ok(resolved),
            Err(err) => last_err = Some(err),
        }
    }

    if let Some(err) = last_err {
        return Err(err);
    }
    bail!("Go 1.20+ pclntab was not found in executable")
}

fn parse_pcln_header(data: &[u8], idx: usize) -> Option<PclnLayout> {
    if idx.checked_add(72)? > data.len() {
        return None;
    }
    let nfunc_u64 = u64_le(data, idx + 8).ok()?;
    if !(1_000..5_000_000).contains(&nfunc_u64) {
        return None;
    }
    let nfunc = usize::try_from(nfunc_u64).ok()?;
    let text_start = u64_le(data, idx + 24).ok()?;
    let funcname_off = usize::try_from(u64_le(data, idx + 32).ok()?).ok()?;
    let cu_off_u64 = u64_le(data, idx + 40).ok()?;
    let pcln_off = usize::try_from(u64_le(data, idx + 64).ok()?).ok()?;

    let ftab_base = idx.checked_add(pcln_off)?;
    let names_base = idx.checked_add(funcname_off)?;
    let ftab_bytes = nfunc.checked_add(1)?.checked_mul(8)?;
    let ftab_end = ftab_base.checked_add(ftab_bytes)?;
    if ftab_end > data.len() || names_base >= data.len() {
        return None;
    }

    let first_entry = u32_le(data, ftab_base).ok()?;
    let end_entry = u32_le(data, ftab_base + nfunc * 8).ok()?;
    if end_entry <= first_entry {
        return None;
    }

    let names_end = if cu_off_u64 > funcname_off as u64 {
        usize::try_from(cu_off_u64)
            .ok()
            .and_then(|o| idx.checked_add(o))
            .map_or(data.len(), |end| end.min(data.len()))
    } else {
        data.len()
    };
    if names_end <= names_base {
        return None;
    }

    let funcrec_start = ftab_base.checked_add(nfunc.checked_mul(8)?.checked_add(4)?)?;
    if funcrec_start >= data.len() {
        return None;
    }
    let last_func_off = u32_le(data, ftab_base + (nfunc - 1) * 8 + 4).ok()? as usize;
    let funcrec_end = ftab_base
        .saturating_add(last_func_off)
        .saturating_add(256)
        .max(funcrec_start.saturating_add(nfunc.saturating_mul(64)))
        .min(data.len());
    if funcrec_end <= funcrec_start {
        return None;
    }

    Some(PclnLayout {
        offset: idx,
        nfunc,
        text_start,
        names_base,
        names_end,
        ftab_base,
        funcrec_start,
        funcrec_end,
    })
}

fn try_resolve_from_pcln(image: &BinaryImage<'_>, pcln: &PclnLayout) -> Result<ResolvedSymbols> {
    let go_text_va = resolve_go_text_va(image, pcln)?;

    let resolve_required = |sym: &str| -> Result<FuncSpan> {
        let (pc_start, pc_end) = resolve_symbol_pcs(image.data, pcln, sym)
            .with_context(|| format!("missing required Go symbol {sym}"))?;
        let va_start = go_text_va
            .checked_add(u64::from(pc_start))
            .context("Go function start VA overflow")?;
        let va_end = go_text_va
            .checked_add(u64::from(pc_end))
            .context("Go function end VA overflow")?;
        Ok(FuncSpan {
            name: sym.to_owned(),
            va_start,
            va_end,
        })
    };

    let resolve_unique_any = |label: &str, syms: &[&str]| -> Result<FuncSpan> {
        let mut found = Vec::new();
        for &sym in syms {
            if let Some((pc_start, pc_end)) = resolve_symbol_pcs(image.data, pcln, sym) {
                let va_start = go_text_va
                    .checked_add(u64::from(pc_start))
                    .context("Go function start VA overflow")?;
                let va_end = go_text_va
                    .checked_add(u64::from(pc_end))
                    .context("Go function end VA overflow")?;
                found.push(FuncSpan {
                    name: sym.to_owned(),
                    va_start,
                    va_end,
                });
            }
        }
        match found.len() {
            1 => Ok(found.remove(0)),
            0 => bail!(
                "missing required Go symbol {label} (tried {})",
                syms.join(", ")
            ),
            n => bail!("ambiguous Go symbol for {label}: matched {n} candidates"),
        }
    };

    let resolve_optional = |sym: &str| -> Result<Option<FuncSpan>> {
        let Some((pc_start, pc_end)) = resolve_symbol_pcs(image.data, pcln, sym) else {
            return Ok(None);
        };
        let va_start = go_text_va
            .checked_add(u64::from(pc_start))
            .context("Go function start VA overflow")?;
        let va_end = go_text_va
            .checked_add(u64::from(pc_end))
            .context("Go function end VA overflow")?;
        Ok(Some(FuncSpan {
            name: sym.to_owned(),
            va_start,
            va_end,
        }))
    };

    let get_planner_config = resolve_required(SYM_GET_PLANNER_CONFIG)?;
    let get_plan_model = resolve_required(SYM_GET_PLAN_MODEL)?;
    let get_max_token_limit = resolve_required(SYM_GET_MAX_TOKEN_LIMIT)?;
    let apply_override = resolve_required(SYM_APPLY_OVERRIDE)?;
    let checkpoint_needed = resolve_unique_any("checkpointNeeded", CHECKPOINT_NEEDED_SYMBOLS)?;
    let read_global_rules = resolve_required(SYM_READ_GLOBAL_RULES)?;
    let parse_rule_file = resolve_required(SYM_PARSE_RULE_FILE)?;
    let convert_skill_path = resolve_optional(SYM_CONVERT_SKILL_PATH)?;
    let workflow_spec_from_parsed = resolve_optional(SYM_WORKFLOW_SPEC_FROM_PARSED)?;
    ensure!(
        convert_skill_path.is_some() || workflow_spec_from_parsed.is_some(),
        "missing required Go symbol skillLimit (tried {SYM_CONVERT_SKILL_PATH}, {SYM_WORKFLOW_SPEC_FROM_PARSED})"
    );
    let compute_truncated = resolve_required(SYM_COMPUTE_TRUNCATED)?;

    let candidates = collect_host_candidates(image.data, pcln, go_text_va)?;
    let (host, host_entry_recognised) = select_host_candidate(image, go_text_va, candidates)?;

    Ok(ResolvedSymbols {
        pclntab_offset: pcln.offset,
        go_text_va,
        get_planner_config,
        get_plan_model,
        get_max_token_limit,
        apply_override,
        checkpoint_needed,
        read_global_rules,
        parse_rule_file,
        convert_skill_path,
        workflow_spec_from_parsed,
        compute_truncated,
        host,
        host_entry_recognised,
    })
}

fn resolve_go_text_va(image: &BinaryImage<'_>, pcln: &PclnLayout) -> Result<u64> {
    if pcln.text_start != 0 {
        ensure!(
            image.exec_segment_containing(pcln.text_start).is_some()
                && image.va_to_file(pcln.text_start).is_ok(),
            "Go pcHeader text_start {:#x} does not map into an executable segment",
            pcln.text_start
        );
        return Ok(pcln.text_start);
    }

    let total_len = u64::from(u32_le(image.data, pcln.ftab_base + pcln.nfunc * 8)?);
    ensure!(total_len > 0, "Go pclntab total text length is zero");

    let is_valid_minpc = |minpc: u64, maxpc: u64| -> bool {
        minpc != 0
            && maxpc.wrapping_sub(minpc) == total_len
            && image.exec_segment_containing(minpc).is_some()
            && image.va_to_file(minpc).is_ok()
    };

    if let Some(pcln_va) = image.file_to_va(pcln.offset) {
        let needle = pcln_va.to_le_bytes();
        for seg in &image.segments {
            if seg.is_exec || seg.raw_size < 256 {
                continue;
            }
            let seg_bytes = image.file_slice(seg.raw_ptr, seg.raw_ptr + seg.raw_size)?;
            for at in find_all_subslices(seg_bytes, &needle) {
                let mut step = 8usize;
                while step <= 240 {
                    if at + step + 16 > seg_bytes.len() {
                        break;
                    }
                    let minpc = u64_le(seg_bytes, at + step)?;
                    let maxpc = u64_le(seg_bytes, at + step + 8)?;
                    if is_valid_minpc(minpc, maxpc) {
                        return Ok(minpc);
                    }
                    step += 8;
                }
            }
        }
    }

    for seg in &image.segments {
        if seg.is_exec || seg.raw_size < 16 {
            continue;
        }
        let seg_bytes = image.file_slice(seg.raw_ptr, seg.raw_ptr + seg.raw_size)?;
        let mut off = 0usize;
        while off + 16 <= seg_bytes.len() {
            let minpc = u64_le(seg_bytes, off)?;
            let maxpc = u64_le(seg_bytes, off + 8)?;
            if maxpc >= minpc && is_valid_minpc(minpc, maxpc) {
                return Ok(minpc);
            }
            off += 8;
        }
    }

    bail!("unable to resolve Go text_start from firstmoduledata")
}

fn ftab_entry_off(data: &[u8], ftab_base: usize, index: usize) -> Option<u32> {
    let off = ftab_base.checked_add(index.checked_mul(8)?)?;
    u32_le(data, off).ok()
}

fn ftab_func_off(data: &[u8], ftab_base: usize, index: usize) -> Option<u32> {
    let off = ftab_base
        .checked_add(index.checked_mul(8)?)?
        .checked_add(4)?;
    u32_le(data, off).ok()
}

fn resolve_by_name_off(data: &[u8], pcln: &PclnLayout, name_off: i32) -> Option<(u32, u32)> {
    let needle = name_off.to_le_bytes();
    let funcrec_slice = data.get(pcln.funcrec_start..pcln.funcrec_end)?;
    let mut cursor = 0usize;

    while cursor + 4 <= funcrec_slice.len() {
        let rel = find_subslice(&funcrec_slice[cursor..], &needle)?;
        let match_pos = cursor + rel;
        cursor = match_pos + 1;

        let at = pcln.funcrec_start + match_pos;
        if at < 4 || at < pcln.ftab_base + 4 {
            continue;
        }
        let func_rec = at - 4;
        let cand_func_off = func_rec - pcln.ftab_base;
        let Ok(cand_func_off_u32) = u32::try_from(cand_func_off) else {
            continue;
        };
        let Some(rec_entry_off) = u32_le(data, func_rec).ok() else {
            continue;
        };

        let mut lo = 0usize;
        let mut hi = pcln.nfunc;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let mid_entry = ftab_entry_off(data, pcln.ftab_base, mid)?;
            if mid_entry < rec_entry_off {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }

        let mut idx = lo;
        while idx < pcln.nfunc {
            let e_off = ftab_entry_off(data, pcln.ftab_base, idx)?;
            if e_off != rec_entry_off {
                break;
            }
            let f_off = ftab_func_off(data, pcln.ftab_base, idx)?;
            if f_off == cand_func_off_u32 {
                let next_e = ftab_entry_off(data, pcln.ftab_base, idx + 1)?;
                if next_e >= e_off {
                    return Some((e_off, next_e));
                }
            }
            idx += 1;
        }
    }

    None
}

fn resolve_symbol_pcs(data: &[u8], pcln: &PclnLayout, symbol: &str) -> Option<(u32, u32)> {
    let names_slice = data.get(pcln.names_base..pcln.names_end)?;
    let sym_bytes = symbol.as_bytes();

    let zero_span = if names_slice.len() > sym_bytes.len()
        && &names_slice[..sym_bytes.len()] == sym_bytes
        && names_slice[sym_bytes.len()] == 0
    {
        resolve_by_name_off(data, pcln, 0)
    } else {
        None
    };
    if zero_span.is_some() {
        return zero_span;
    }

    let mut framed = Vec::with_capacity(sym_bytes.len() + 2);
    framed.push(0);
    framed.extend_from_slice(sym_bytes);
    framed.push(0);

    let mut cursor = 0usize;
    while cursor + framed.len() <= names_slice.len() {
        let rel = find_subslice(&names_slice[cursor..], &framed)?;
        let pos = cursor + rel;
        cursor = pos + 1;

        let name_off_usize = pos + 1;
        let Ok(name_off) = i32::try_from(name_off_usize) else {
            continue;
        };
        if let Some(span) = resolve_by_name_off(data, pcln, name_off) {
            return Some(span);
        }
    }

    None
}

fn candidate_priority_rank(symbol: &str) -> usize {
    for (idx, suffix) in PREFERRED_HOST_SUFFIXES.iter().enumerate() {
        if symbol.ends_with(suffix) {
            return idx;
        }
    }
    for (idx, &fallback) in FALLBACK_HOST_SYMBOLS.iter().enumerate() {
        if symbol == fallback {
            return PREFERRED_HOST_SUFFIXES.len() + idx;
        }
    }
    PREFERRED_HOST_SUFFIXES.len() + FALLBACK_HOST_SYMBOLS.len()
}

fn collect_host_candidates(
    data: &[u8],
    pcln: &PclnLayout,
    go_text_va: u64,
) -> Result<Vec<FuncSpan>> {
    let names_slice = data
        .get(pcln.names_base..pcln.names_end)
        .context("invalid Go funcnametab slice")?;
    let mut seen_names = HashSet::new();
    let mut raw_candidates: Vec<FuncSpan> = Vec::new();

    for hit in find_all_subslices(names_slice, CHECKPOINT_METHOD_MARKER) {
        let str_start = names_slice[..hit]
            .iter()
            .rposition(|&b| b == 0)
            .map_or(0, |p| p + 1);
        let Some(nul_rel) = names_slice[hit..].iter().position(|&b| b == 0) else {
            continue;
        };
        let str_end = hit + nul_rel;
        let Ok(sym_str) = std::str::from_utf8(&names_slice[str_start..str_end]) else {
            continue;
        };
        if TARGET_FUNCS.contains(&sym_str) || !seen_names.insert(sym_str.to_owned()) {
            continue;
        }
        let Ok(name_off) = i32::try_from(str_start) else {
            continue;
        };
        if let Some((pc_start, pc_end)) = resolve_by_name_off(data, pcln, name_off) {
            let va_start = go_text_va
                .checked_add(u64::from(pc_start))
                .context("candidate VA start overflow")?;
            let va_end = go_text_va
                .checked_add(u64::from(pc_end))
                .context("candidate VA end overflow")?;
            raw_candidates.push(FuncSpan {
                name: sym_str.to_owned(),
                va_start,
                va_end,
            });
        }
    }

    for &fallback in FALLBACK_HOST_SYMBOLS {
        if TARGET_FUNCS.contains(&fallback) || !seen_names.insert(fallback.to_owned()) {
            continue;
        }
        if let Some((pc_start, pc_end)) = resolve_symbol_pcs(data, pcln, fallback) {
            let va_start = go_text_va
                .checked_add(u64::from(pc_start))
                .context("fallback candidate VA start overflow")?;
            let va_end = go_text_va
                .checked_add(u64::from(pc_end))
                .context("fallback candidate VA end overflow")?;
            raw_candidates.push(FuncSpan {
                name: fallback.to_owned(),
                va_start,
                va_end,
            });
        }
    }

    ensure!(
        !raw_candidates.is_empty(),
        "no CheckpointConfig or fallback trampoline host candidates found"
    );

    raw_candidates.sort_by(|a, b| {
        let rank_a = candidate_priority_rank(&a.name);
        let rank_b = candidate_priority_rank(&b.name);
        let size_a = a.va_end.saturating_sub(a.va_start);
        let size_b = b.va_end.saturating_sub(b.va_start);
        (rank_a, size_a, a.name.as_str()).cmp(&(rank_b, size_b, b.name.as_str()))
    });

    Ok(raw_candidates)
}

fn select_host_candidate(
    image: &BinaryImage<'_>,
    go_text_va: u64,
    candidates: Vec<FuncSpan>,
) -> Result<(FuncSpan, bool)> {
    let min_span = host_span(image.arch);
    let noop = host_noop_entry(image.arch);

    let mut sized_candidates = Vec::new();
    for cand in candidates {
        let size = cand.va_end.saturating_sub(cand.va_start);
        if size < min_span as u64 {
            continue;
        }
        let Ok((_, code)) = func_slice(image, &cand) else {
            continue;
        };
        if code.starts_with(noop) {
            return Ok((cand, true));
        }
        sized_candidates.push(cand);
    }

    ensure!(
        !sized_candidates.is_empty(),
        "no trampoline host candidate meets required span of {min_span} bytes"
    );

    let externally_referenced =
        collect_external_branch_targets(image, go_text_va, &sized_candidates)?;

    let mut first_unclean: Option<FuncSpan> = None;
    for cand in sized_candidates {
        if externally_referenced.contains(&cand.va_start) {
            continue;
        }
        if has_stored_pointer_reference(image, cand.va_start)? {
            continue;
        }
        let (_, code) = func_slice(image, &cand)?;
        let entry_span = &code[..code.len().min(0x20)];
        if valid_checkpoint_entry(image.arch, code) && !entry_has_nop_fill(image.arch, entry_span) {
            return Ok((cand, first_unclean.is_none()));
        }
        if first_unclean.is_none() {
            first_unclean = Some(cand);
        }
    }

    if let Some(unclean) = first_unclean {
        return Ok((unclean, false));
    }

    bail!("all trampoline host candidates are externally referenced or have stored pointers")
}

fn collect_external_branch_targets(
    image: &BinaryImage<'_>,
    go_text_va: u64,
    candidates: &[FuncSpan],
) -> Result<HashSet<u64>> {
    let mut referenced = HashSet::new();
    let Some(exec_seg) = image.exec_segment_containing(go_text_va) else {
        bail!("executable segment containing Go text_start {go_text_va:#x} was not found");
    };
    let seg_bytes = image.file_slice(exec_seg.raw_ptr, exec_seg.raw_ptr + exec_seg.raw_size)?;
    let seg_va = exec_seg.va;

    let mut cand_map: HashMap<u64, (u64, u64)> = HashMap::with_capacity(candidates.len());
    let mut min_cand_va = u64::MAX;
    let mut max_cand_va = 0u64;
    for cand in candidates {
        cand_map.insert(cand.va_start, (cand.va_start, cand.va_end));
        min_cand_va = min_cand_va.min(cand.va_start);
        max_cand_va = max_cand_va.max(cand.va_start);
    }

    match image.arch {
        Arch::X86_64 => {
            if seg_bytes.len() >= 5 {
                let last = seg_bytes.len() - 5;
                for opcode in [0xe8u8, 0xe9u8] {
                    let mut pos = 0usize;
                    while pos <= last {
                        let Some(rel_idx) = seg_bytes[pos..=last].iter().position(|&b| b == opcode)
                        else {
                            break;
                        };
                        let idx = pos + rel_idx;
                        let rel = i32::from_le_bytes([
                            seg_bytes[idx + 1],
                            seg_bytes[idx + 2],
                            seg_bytes[idx + 3],
                            seg_bytes[idx + 4],
                        ]);
                        let site_va = seg_va.wrapping_add(idx as u64);
                        let target_va = site_va.wrapping_add(5).wrapping_add(i64::from(rel) as u64);
                        if (min_cand_va..=max_cand_va).contains(&target_va)
                            && cand_map.get(&target_va).is_some_and(|&(va_start, va_end)| {
                                !(va_start..va_end).contains(&site_va)
                            })
                        {
                            referenced.insert(target_va);
                        }
                        pos = idx + 1;
                    }
                }
            }

            if seg_bytes.len() >= 2 {
                for &(va_start, va_end) in cand_map.values() {
                    if va_start < seg_va {
                        continue;
                    }
                    let Ok(cand_idx) = usize::try_from(va_start - seg_va) else {
                        continue;
                    };
                    let win_start = cand_idx.saturating_sub(130);
                    let win_end = cand_idx.saturating_add(130).min(seg_bytes.len() - 1);
                    if win_start >= win_end {
                        continue;
                    }
                    let mut pos = win_start;
                    while pos < win_end {
                        let Some(rel_idx) = seg_bytes[pos..win_end].iter().position(|&b| b == 0xeb)
                        else {
                            break;
                        };
                        let idx = pos + rel_idx;
                        let rel = seg_bytes[idx + 1] as i8;
                        let site_va = seg_va.wrapping_add(idx as u64);
                        let target_va = site_va.wrapping_add(2).wrapping_add(i64::from(rel) as u64);
                        if target_va == va_start && !(va_start..va_end).contains(&site_va) {
                            referenced.insert(va_start);
                            break;
                        }
                        pos = idx + 1;
                    }
                }
            }
        }
        Arch::Arm64 => {
            for (word_idx, chunk) in seg_bytes.chunks_exact(4).enumerate() {
                let msb = chunk[3];
                if !matches!(
                    msb,
                    0x14..=0x17 | 0x34..=0x37 | 0x54 | 0x94..=0x97 | 0xb4..=0xb7
                ) {
                    continue;
                }
                let word = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                let byte_disp = if (word & 0x7c00_0000) == 0x1400_0000 {
                    let imm26 = (((word & 0x03ff_ffff) as i32) << 6) >> 6;
                    Some(i64::from(imm26) * 4)
                } else if (word & 0xff00_0010) == 0x5400_0000 || (word & 0x7e00_0000) == 0x3400_0000
                {
                    let imm19 = ((((word >> 5) & 0x0007_ffff) as i32) << 13) >> 13;
                    Some(i64::from(imm19) * 4)
                } else if (word & 0x7e00_0000) == 0x3600_0000 {
                    let imm14 = ((((word >> 5) & 0x3fff) as i32) << 18) >> 18;
                    Some(i64::from(imm14) * 4)
                } else {
                    None
                };

                if let Some(disp) = byte_disp {
                    let site_va = seg_va.wrapping_add((word_idx * 4) as u64);
                    let target_va = site_va.wrapping_add(disp as u64);
                    if (min_cand_va..=max_cand_va).contains(&target_va)
                        && cand_map.get(&target_va).is_some_and(|&(va_start, va_end)| {
                            !(va_start..va_end).contains(&site_va)
                        })
                    {
                        referenced.insert(target_va);
                    }
                }
            }
        }
    }

    Ok(referenced)
}

fn has_stored_pointer_reference(image: &BinaryImage<'_>, va_start: u64) -> Result<bool> {
    let needle = va_start.to_le_bytes();
    for seg in &image.segments {
        if seg.raw_size == 0 {
            continue;
        }
        if IGNORED_PTR_SEGMENT_PREFIXES
            .iter()
            .any(|prefix| seg.name.starts_with(prefix))
        {
            continue;
        }
        let seg_bytes = image.file_slice(seg.raw_ptr, seg.raw_ptr + seg.raw_size)?;
        if find_subslice(seg_bytes, &needle).is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) fn valid_checkpoint_entry(arch: Arch, code: &[u8]) -> bool {
    match arch {
        Arch::X86_64 => valid_x86_64_entry(code),
        Arch::Arm64 => valid_arm64_entry(code),
    }
}

fn valid_x86_64_entry(code: &[u8]) -> bool {
    let branch_at = if code.len() >= 4 && code[..4] == [0x49, 0x3b, 0x66, 0x10] {
        4usize
    } else if code.len() >= 12
        && code[..4] == [0x4c, 0x8d, 0xa4, 0x24]
        && code[8..12] == [0x4d, 0x3b, 0x66, 0x10]
    {
        12usize
    } else if code.len() >= 9
        && code[..4] == [0x4c, 0x8d, 0x64, 0x24]
        && code[5..9] == [0x4d, 0x3b, 0x66, 0x10]
    {
        9usize
    } else {
        return false;
    };

    if code.get(branch_at) == Some(&0x76) {
        let next_ip = branch_at + 2;
        if code.len() < next_ip {
            return false;
        }
        let rel8 = code[branch_at + 1] as i8 as isize;
        let Some(dest) = next_ip.checked_add_signed(rel8) else {
            return false;
        };
        return (next_ip..code.len()).contains(&dest);
    }

    if code.get(branch_at..branch_at + 2) == Some(&[0x0f, 0x86]) {
        let next_ip = branch_at + 6;
        if code.len() < next_ip {
            return false;
        }
        let rel32 = i32::from_le_bytes([
            code[branch_at + 2],
            code[branch_at + 3],
            code[branch_at + 4],
            code[branch_at + 5],
        ]) as isize;
        let Some(dest) = next_ip.checked_add_signed(rel32) else {
            return false;
        };
        return (next_ip..code.len()).contains(&dest);
    }

    false
}

fn subs_zero_form(w: u32) -> bool {
    let rm = (w >> 16) & 0x1f;
    let rn = (w >> 5) & 0x1f;
    let is_pair = |a: u32, b: u32| (rn == a && rm == b) || (rn == b && rm == a);

    if (w & 0xffe0_001f) == 0xeb00_001f && ((w >> 10) & 0x3f) == 0 {
        return is_pair(16, 17);
    }
    if (w & 0xffe0_001f) == 0xeb20_001f && ((w >> 10) & 0x3f) == 0x18 {
        return is_pair(16, 31) || is_pair(16, 17);
    }
    false
}

fn valid_arm64_entry(code: &[u8]) -> bool {
    if code.len() < 12 {
        return false;
    }
    let word_at = |idx: usize| -> u32 {
        let off = idx * 4;
        u32::from_le_bytes([code[off], code[off + 1], code[off + 2], code[off + 3]])
    };
    let words_len = code.len() / 4;
    if word_at(0) != 0xf940_0b90 {
        return false;
    }

    let w1 = word_at(1);
    let branch_at = if words_len >= 4 && (w1 & 0xffc0_03ff) == 0xd100_03f1 {
        if !subs_zero_form(word_at(2)) {
            return false;
        }
        3usize
    } else if words_len >= 3 && subs_zero_form(w1) {
        2usize
    } else {
        return false;
    };

    let branch = word_at(branch_at);
    if (branch & 0xff00_001f) != 0x5400_0009 {
        return false;
    }
    let disp = ((((branch >> 5) & 0x0007_ffff) as i32) << 13) >> 13;
    let branch_byte = (branch_at * 4) as i64;
    let dest = branch_byte + i64::from(disp) * 4;
    let max_dest = (code.len() as i64) - 4;
    dest > branch_byte && dest <= max_dest
}

pub(crate) fn entry_has_nop_fill(arch: Arch, span: &[u8]) -> bool {
    match arch {
        Arch::X86_64 => span.iter().filter(|&&b| b == 0x90).count() >= 2,
        Arch::Arm64 => span
            .chunks_exact(4)
            .any(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]) == 0xd503_201f),
    }
}
