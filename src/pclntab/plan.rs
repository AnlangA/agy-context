//! Architecture-specific instruction verification and patch plans (`x86_64` and `arm64`).

use anyhow::{Context, Result, bail, ensure};

use super::image::{BinaryImage, find_all_subslices, u32_le};
use super::symbols::{
    ARM64_HOST_NOOP_ENTRY, FuncSpan, ResolvedSymbols, X86_64_HOST_NOOP_ENTRY, func_slice,
};
use super::{DEFAULT_256K_TOKEN_LIMIT, FieldOffsets, SitePatch};

pub(crate) struct PatchPlan {
    pub field_offsets: FieldOffsets,
    pub sites: Vec<SitePatch>,
}

const X86_RULE_LIMIT_BEFORE: [u8; 5] = [0xb9, 0xc0, 0x5d, 0x00, 0x00];
const X86_RULE_LIMIT_AFTER: [u8; 5] = [0xb9, 0x00, 0x00, 0x10, 0x00];

const X86_R9_ZERO_BEFORE: [u8; 6] = [0x41, 0xb9, 0x00, 0x00, 0x00, 0x00];
const X86_R9_DEF_BEFORE: [u8; 6] = [0x41, 0xb9, 0x20, 0x4e, 0x00, 0x00];
const X86_R9_AFTER: [u8; 6] = [0x41, 0xb9, 0x00, 0x00, 0x02, 0x00];
const X86_R9_MID: [u8; 5] = [0xeb, 0x09, 0x48, 0x85, 0xd2];

const X86_EDX_ZERO_BEFORE: [u8; 9] = [0x31, 0xd2, 0xeb, 0x05, 0xba, 0x20, 0x4e, 0x00, 0x00];
/// Preserves the 4-byte instruction boundary at `+4` (`jle` default branch target):
/// `66 0f 1f 00` (`nop word ptr [rax]`) at `+0` (`je` zero-override target) falls
/// through into `ba 00 00 02 00` (`mov edx, 0x20000`) at `+4`.
const X86_EDX_AFTER: [u8; 9] = [0x66, 0x0f, 0x1f, 0x00, 0xba, 0x00, 0x00, 0x02, 0x00];

const ARM64_RULE_LIMIT_BEFORE: u32 = 0xd28b_b802;
const ARM64_RULE_LIMIT_AFTER: u32 = 0xd2a0_0202;

#[derive(Clone, Copy)]
enum X86OverrideLayout {
    RaxRcx,
    RdxRax,
}

pub(crate) fn build_x86_64_plan(
    image: &BinaryImage<'_>,
    symbols: &ResolvedSymbols,
    context_limit: u32,
) -> Result<PatchPlan> {
    let planner_off = extract_x86_planner_offset(image, &symbols.get_planner_config)?;
    let plan_model_off = extract_x86_plan_model_offset(image, &symbols.get_plan_model)?;
    let max_limit_off = extract_x86_max_limit_offset(image, &symbols.get_max_token_limit)?;

    let mut sites = Vec::with_capacity(9);
    let checkpoint_off = build_x86_override_sites(
        image,
        symbols,
        planner_off,
        max_limit_off,
        context_limit,
        &mut sites,
    )?;

    for (site_name, purpose, func) in [
        (
            "readGlobalRules",
            "Raise global rule file byte limit from 24,000 to 1,048,576",
            &symbols.read_global_rules,
        ),
        (
            "parseRuleFile",
            "Raise workspace rule file byte limit from 24,000 to 1,048,576",
            &symbols.parse_rule_file,
        ),
    ] {
        sites.push(build_x86_rule_limit_site(image, func, site_name, purpose)?);
    }
    sites.push(build_x86_skill_limit_site(image, symbols)?);

    build_x86_compute_truncated_sites(image, &symbols.compute_truncated, &mut sites)?;

    Ok(PatchPlan {
        field_offsets: FieldOffsets {
            planner: u32::from(planner_off),
            plan_model: u32::from(plan_model_off),
            max_token_limit: u32::from(max_limit_off),
            checkpoint: u32::from(checkpoint_off),
        },
        sites,
    })
}

fn extract_x86_planner_offset(image: &BinaryImage<'_>, func: &FuncSpan) -> Result<u8> {
    let (_, code) = func_slice(image, func)?;
    let prefix = [0x48, 0x85, 0xc0, 0x74, 0x05, 0x48, 0x8b, 0x40];
    let mut offsets = Vec::new();
    for pos in find_all_subslices(code, &prefix) {
        if pos + 10 <= code.len() && code[pos + 9] == 0xc3 {
            offsets.push(code[pos + 8]);
        }
    }
    ensure!(
        offsets.len() == 1,
        "expected unique GetPlannerConfig getter sequence, found {}",
        offsets.len()
    );
    Ok(offsets[0])
}

fn extract_x86_plan_model_offset(image: &BinaryImage<'_>, func: &FuncSpan) -> Result<u8> {
    let (_, code) = func_slice(image, func)?;
    let mut offsets = Vec::new();
    let p1 = [0x48, 0x85, 0xc0, 0x74, 0x04, 0x8b, 0x40];
    for pos in find_all_subslices(code, &p1) {
        if pos + 9 <= code.len() && code[pos + 8] == 0xc3 {
            offsets.push(code[pos + 7]);
        }
    }
    let p2 = [0x48, 0x85, 0xc0, 0x74, 0x05, 0x48, 0x63, 0x40];
    for pos in find_all_subslices(code, &p2) {
        if pos + 10 <= code.len() && code[pos + 9] == 0xc3 {
            offsets.push(code[pos + 8]);
        }
    }
    ensure!(
        offsets.len() == 1,
        "expected unique GetPlanModel getter sequence, found {}",
        offsets.len()
    );
    Ok(offsets[0])
}

fn extract_x86_max_limit_offset(image: &BinaryImage<'_>, func: &FuncSpan) -> Result<u8> {
    let (_, code) = func_slice(image, func)?;
    let prefix = [0x48, 0x85, 0xc0, 0x74, 0x04, 0x8b, 0x40];
    let mut offsets = Vec::new();
    for pos in find_all_subslices(code, &prefix) {
        if pos + 9 <= code.len() && code[pos + 8] == 0xc3 {
            offsets.push(code[pos + 7]);
        }
    }
    ensure!(
        offsets.len() == 1,
        "expected unique GetMaxTokenLimit getter sequence, found {}",
        offsets.len()
    );
    Ok(offsets[0])
}

fn build_x86_override_sites(
    image: &BinaryImage<'_>,
    symbols: &ResolvedSymbols,
    planner_off: u8,
    max_limit_off: u8,
    context_limit: u32,
    sites: &mut Vec<SitePatch>,
) -> Result<u8> {
    let (ao_foff, ao_code) = func_slice(image, &symbols.apply_override)?;
    let (chk_foff, chk_code) = func_slice(image, &symbols.host)?;
    ensure!(
        chk_code.len() >= 0x20 + 46,
        "x86_64 trampoline host {} is smaller than 78 bytes",
        symbols.host.name
    );

    let tails = find_all_subslices(ao_code, &[0x31, 0xc9, 0xc9, 0xc3]);
    ensure!(
        tails.len() == 1,
        "expected unique epilogue in applyFeatureProviderCheckpointOverrideConfig, found {}",
        tails.len()
    );
    let tail_idx = tails[0];
    ensure!(
        tail_idx >= 9,
        "applyFeatureProviderCheckpointOverrideConfig epilogue offset {tail_idx} is too short"
    );

    let tramp_foff = chk_foff
        .checked_add(0x20)
        .context("trampoline file offset overflow")?;
    let tramp_va = symbols
        .host
        .va_start
        .checked_add(0x20)
        .context("trampoline VA overflow")?;
    let tramp_cur = &chk_code[0x20..0x20 + 46];
    let tramp_done = &tramp_cur[35..41];

    let rel_a = tail_idx - 6;
    let cur_a = &ao_code[rel_a..tail_idx];
    let exit_va_a = symbols
        .apply_override
        .va_start
        .checked_add(rel_a as u64)
        .context("applyOverride Layout A VA overflow")?;
    let jmp_rel_a = i32::try_from(i128::from(tramp_va) - (i128::from(exit_va_a) + 5));
    let match_a = if cur_a[..3] == [0x48, 0x89, 0x48] && cur_a[4..6] == [0x31, 0xdb] {
        Some(cur_a[3])
    } else if cur_a[0] == 0xe9 && cur_a[5] == 0x90 {
        if tramp_done[..3] == [0x48, 0x89, 0x48] && tramp_done[4..6] == [0x31, 0xdb] {
            Some(tramp_done[3])
        } else if jmp_rel_a.is_ok_and(|rel| cur_a[1..5] == rel.to_le_bytes()) {
            Some(0x10)
        } else {
            None
        }
    } else {
        None
    };

    let rel_b = tail_idx - 9;
    let cur_b = &ao_code[rel_b..tail_idx];
    let exit_va_b = symbols
        .apply_override
        .va_start
        .checked_add(rel_b as u64)
        .context("applyOverride Layout B VA overflow")?;
    let jmp_rel_b = i32::try_from(i128::from(tramp_va) - (i128::from(exit_va_b) + 5));
    let match_b =
        if cur_b[..3] == [0x48, 0x89, 0x42] && cur_b[4..9] == [0x48, 0x89, 0xd0, 0x31, 0xdb] {
            Some(cur_b[3])
        } else if cur_b[0] == 0xe9 && cur_b[5..9] == [0x90, 0x48, 0x89, 0xd0] {
            if tramp_done[..3] == [0x48, 0x89, 0x42] && tramp_done[4..6] == [0x31, 0xdb] {
                Some(tramp_done[3])
            } else if jmp_rel_b.is_ok_and(|rel| cur_b[1..5] == rel.to_le_bytes()) {
                Some(0x10)
            } else {
                None
            }
        } else {
            None
        };

    let (layout, exit_rel, exit_va, checkpoint_off) = match (match_a, match_b) {
        (Some(off), None) => (X86OverrideLayout::RaxRcx, rel_a, exit_va_a, off),
        (None, Some(off)) => (X86OverrideLayout::RdxRax, rel_b, exit_va_b, off),
        (Some(_), Some(_)) => bail!("ambiguous register layout in applyOverride"),
        (None, None) => bail!("unrecognised exit sequence in applyOverride"),
    };

    let jmp_to_tramp_rel = i32::try_from(i128::from(tramp_va) - (i128::from(exit_va) + 5))
        .context("x86_64 jump to trampoline exceeds rel32 range")?;
    let jmp_back_rel = i32::try_from((i128::from(exit_va) + 6) - (i128::from(tramp_va) + 46))
        .context("x86_64 jump back from trampoline exceeds rel32 range")?;

    let (ao_before, ao_after, tramp_after) = match layout {
        X86OverrideLayout::RaxRcx => {
            let before = vec![0x48, 0x89, 0x48, checkpoint_off, 0x31, 0xdb];
            let mut after = Vec::with_capacity(6);
            after.push(0xe9);
            after.extend_from_slice(&jmp_to_tramp_rel.to_le_bytes());
            after.push(0x90);

            let mut tramp = Vec::with_capacity(46);
            tramp.extend_from_slice(&[0x48, 0x85, 0xc9]);
            tramp.extend_from_slice(&[0x74, 0x1e]);
            tramp.extend_from_slice(&[0x48, 0x8b, 0x50, planner_off]);
            tramp.extend_from_slice(&[0x48, 0x85, 0xd2]);
            tramp.extend_from_slice(&[0x74, 0x15]);
            tramp.extend_from_slice(&[0x8b, 0x51, max_limit_off]);
            tramp.extend_from_slice(&[0x81, 0xfa]);
            tramp.extend_from_slice(&DEFAULT_256K_TOKEN_LIMIT.to_le_bytes());
            tramp.extend_from_slice(&[0x75, 0x0a]);
            tramp.extend_from_slice(&[0x0f, 0x1f, 0x00]);
            tramp.extend_from_slice(&[0xc7, 0x41, max_limit_off]);
            tramp.extend_from_slice(&context_limit.to_le_bytes());
            tramp.extend_from_slice(&[0x48, 0x89, 0x48, checkpoint_off]);
            tramp.extend_from_slice(&[0x31, 0xdb]);
            tramp.push(0xe9);
            tramp.extend_from_slice(&jmp_back_rel.to_le_bytes());

            (before, after, tramp)
        }
        X86OverrideLayout::RdxRax => {
            let before = vec![
                0x48,
                0x89,
                0x42,
                checkpoint_off,
                0x48,
                0x89,
                0xd0,
                0x31,
                0xdb,
            ];
            let mut after = Vec::with_capacity(9);
            after.push(0xe9);
            after.extend_from_slice(&jmp_to_tramp_rel.to_le_bytes());
            after.extend_from_slice(&[0x90, 0x48, 0x89, 0xd0]);

            let mut tramp = Vec::with_capacity(46);
            tramp.extend_from_slice(&[0x48, 0x85, 0xc0]);
            tramp.extend_from_slice(&[0x74, 0x1e]);
            tramp.extend_from_slice(&[0x48, 0x8b, 0x4a, planner_off]);
            tramp.extend_from_slice(&[0x48, 0x85, 0xc9]);
            tramp.extend_from_slice(&[0x74, 0x15]);
            tramp.extend_from_slice(&[0x8b, 0x48, max_limit_off]);
            tramp.extend_from_slice(&[0x81, 0xf9]);
            tramp.extend_from_slice(&DEFAULT_256K_TOKEN_LIMIT.to_le_bytes());
            tramp.extend_from_slice(&[0x75, 0x0a]);
            tramp.extend_from_slice(&[0x0f, 0x1f, 0x00]);
            tramp.extend_from_slice(&[0xc7, 0x40, max_limit_off]);
            tramp.extend_from_slice(&context_limit.to_le_bytes());
            tramp.extend_from_slice(&[0x48, 0x89, 0x42, checkpoint_off]);
            tramp.extend_from_slice(&[0x31, 0xdb]);
            tramp.push(0xe9);
            tramp.extend_from_slice(&jmp_back_rel.to_le_bytes());

            (before, after, tramp)
        }
    };

    let ao_offset = ao_foff
        .checked_add(exit_rel)
        .context("applyOverride file offset overflow")?;
    sites.push(SitePatch {
        name: "applyOverride".to_owned(),
        purpose: "Redirect checkpoint config override exit through context-limit trampoline"
            .to_owned(),
        va: exit_va,
        offset: ao_offset,
        before: ao_before,
        after: ao_after,
        fixed_before: true,
    });

    sites.push(SitePatch {
        name: "trampolineHost_entry".to_owned(),
        purpose: "Replace unreferenced host entry with safe zero-return stub".to_owned(),
        va: symbols.host.va_start,
        offset: chk_foff,
        before: chk_code[..X86_64_HOST_NOOP_ENTRY.len()].to_vec(),
        after: X86_64_HOST_NOOP_ENTRY.to_vec(),
        fixed_before: false,
    });

    sites.push(SitePatch {
        name: "trampolineHost_trampoline".to_owned(),
        purpose: format!("Upgrade 256,000 checkpoint max token limit to {context_limit}"),
        va: tramp_va,
        offset: tramp_foff,
        before: tramp_cur.to_vec(),
        after: tramp_after,
        fixed_before: false,
    });

    Ok(checkpoint_off)
}

fn find_x86_rule_limit_hits(code: &[u8]) -> Vec<usize> {
    let mut hits = find_all_subslices(code, &X86_RULE_LIMIT_BEFORE);
    hits.extend(find_all_subslices(code, &X86_RULE_LIMIT_AFTER));
    hits
}

fn make_x86_rule_limit_site(
    func: &FuncSpan,
    foff: usize,
    rel: usize,
    name: &str,
    purpose: &str,
) -> Result<SitePatch> {
    Ok(SitePatch {
        name: name.to_owned(),
        purpose: purpose.to_owned(),
        va: func
            .va_start
            .checked_add(rel as u64)
            .context("rule limit VA overflow")?,
        offset: foff
            .checked_add(rel)
            .context("rule limit file offset overflow")?,
        before: X86_RULE_LIMIT_BEFORE.to_vec(),
        after: X86_RULE_LIMIT_AFTER.to_vec(),
        fixed_before: true,
    })
}

fn build_x86_rule_limit_site(
    image: &BinaryImage<'_>,
    func: &FuncSpan,
    name: &str,
    purpose: &str,
) -> Result<SitePatch> {
    let (foff, code) = func_slice(image, func)?;
    let hits = find_x86_rule_limit_hits(code);
    ensure!(
        hits.len() == 1,
        "expected unique 24KB/1MB byte limit immediate in {name}, found {}",
        hits.len()
    );
    make_x86_rule_limit_site(func, foff, hits[0], name, purpose)
}

fn build_x86_skill_limit_site(
    image: &BinaryImage<'_>,
    symbols: &ResolvedSymbols,
) -> Result<SitePatch> {
    const PURPOSE: &str = "Raise skill file byte limit from 24,000 to 1,048,576";
    let mut matches = Vec::new();
    for (site_name, maybe_func) in [
        ("convertSkillPath", symbols.convert_skill_path.as_ref()),
        (
            "workflowSpecFromParsed",
            symbols.workflow_spec_from_parsed.as_ref(),
        ),
    ] {
        let Some(func) = maybe_func else {
            continue;
        };
        let (foff, code) = func_slice(image, func)?;
        let hits = find_x86_rule_limit_hits(code);
        ensure!(
            hits.len() <= 1,
            "expected at most 1 24KB/1MB byte limit immediate in {site_name}, found {}",
            hits.len()
        );
        if let Some(&rel) = hits.first() {
            matches.push((site_name, func, foff, rel));
        }
    }
    match matches.len() {
        1 => {
            let (site_name, func, foff, rel) = matches[0];
            make_x86_rule_limit_site(func, foff, rel, site_name, PURPOSE)
        }
        0 => bail!(
            "expected unique 24KB/1MB byte limit immediate in convertSkillPath or workflowSpecFromParsed, found 0"
        ),
        n => bail!(
            "ambiguous 24KB/1MB byte limit immediate across skill truncation functions: matched {n} sites"
        ),
    }
}

fn build_x86_compute_truncated_sites(
    image: &BinaryImage<'_>,
    func: &FuncSpan,
    sites: &mut Vec<SitePatch>,
) -> Result<()> {
    let (foff, ct_code) = func_slice(image, func)?;

    let mut r9_hits = Vec::new();
    for mid_pos in find_all_subslices(ct_code, &X86_R9_MID) {
        if mid_pos < 6 || mid_pos + 11 > ct_code.len() {
            continue;
        }
        let start = mid_pos - 6;
        let first = &ct_code[start..start + 6];
        let second = &ct_code[start + 11..start + 17];
        if (first == X86_R9_ZERO_BEFORE || first == X86_R9_AFTER)
            && (second == X86_R9_DEF_BEFORE || second == X86_R9_AFTER)
        {
            r9_hits.push(start);
        }
    }
    ensure!(
        r9_hits.len() == 1,
        "expected unique r9d rules budget window in computeTruncatedCustomizations, found {}",
        r9_hits.len()
    );
    let r9_rel = r9_hits[0];
    let idx_r9 = r9_rel + 11;

    let mut edx_hits = find_all_subslices(ct_code, &X86_EDX_ZERO_BEFORE);
    edx_hits.extend(find_all_subslices(ct_code, &X86_EDX_AFTER));
    ensure!(
        edx_hits.len() == 1,
        "expected unique edx customizations budget window in computeTruncatedCustomizations, found {}",
        edx_hits.len()
    );
    let edx_rel = edx_hits[0];
    let idx_edx = edx_rel + 4;

    let r9_win = &ct_code[idx_r9..ct_code.len().min(idx_r9 + 128)];
    let edx_win = &ct_code[idx_edx..ct_code.len().min(idx_edx + 64)];

    let disp32_a: Vec<usize> = find_all_subslices(r9_win, &[0x44, 0x89, 0x8c, 0x24])
        .into_iter()
        .filter(|&p| p + 8 <= r9_win.len())
        .collect();
    let disp32_b: Vec<usize> = find_all_subslices(edx_win, &[0x89, 0x94, 0x24])
        .into_iter()
        .filter(|&p| p + 7 <= edx_win.len())
        .collect();

    if !disp32_a.is_empty() && !disp32_b.is_empty() {
        ensure!(
            disp32_a.len() == 1 && disp32_b.len() == 1,
            "ambiguous disp32 budget stack stores in computeTruncatedCustomizations"
        );
        let pa = disp32_a[0];
        let pb = disp32_b[0];
        let disp_a = [
            r9_win[pa + 4],
            r9_win[pa + 5],
            r9_win[pa + 6],
            r9_win[pa + 7],
        ];
        let disp_b = [
            edx_win[pb + 3],
            edx_win[pb + 4],
            edx_win[pb + 5],
            edx_win[pb + 6],
        ];

        let cust_before = [0x8b, 0x9c, 0x24, disp_b[0], disp_b[1], disp_b[2], disp_b[3]];
        let cust_after = [0xbb, 0x00, 0x00, 0x02, 0x00, 0x66, 0x90];
        let rules_before = [0x8b, 0x84, 0x24, disp_a[0], disp_a[1], disp_a[2], disp_a[3]];
        let rules_after = [0xb8, 0x00, 0x00, 0x02, 0x00, 0x66, 0x90];

        let mut call_hits = Vec::new();
        for mov_pos in find_all_subslices(ct_code, &[0x48, 0x89, 0xc1]) {
            if mov_pos < 7 || mov_pos + 11 > ct_code.len() {
                continue;
            }
            let c_rel = mov_pos - 7;
            let w = &ct_code[c_rel..c_rel + 18];
            if (w[..7] == cust_before || w[..7] == cust_after)
                && (w[10..17] == rules_before || w[10..17] == rules_after)
                && w[17] == 0xe8
            {
                call_hits.push(c_rel);
            }
        }
        ensure!(
            call_hits.len() == 1,
            "expected unique disp32 budget call site in computeTruncatedCustomizations, found {}",
            call_hits.len()
        );
        let c_rel = call_hits[0];
        let r_rel = c_rel + 10;

        sites.push(SitePatch {
            name: "customizations_budget".to_owned(),
            purpose: "Raise aggregate customizations token budget to 131,072".to_owned(),
            va: func
                .va_start
                .checked_add(c_rel as u64)
                .context("customizations_budget VA overflow")?,
            offset: foff
                .checked_add(c_rel)
                .context("customizations_budget offset overflow")?,
            before: cust_before.to_vec(),
            after: cust_after.to_vec(),
            fixed_before: true,
        });

        sites.push(SitePatch {
            name: "rules_budget".to_owned(),
            purpose: "Raise aggregate rules token budget to 131,072".to_owned(),
            va: func
                .va_start
                .checked_add(r_rel as u64)
                .context("rules_budget VA overflow")?,
            offset: foff
                .checked_add(r_rel)
                .context("rules_budget offset overflow")?,
            before: rules_before.to_vec(),
            after: rules_after.to_vec(),
            fixed_before: true,
        });

        return Ok(());
    }

    let disp8_a_found = find_all_subslices(r9_win, &[0x44, 0x89, 0x4c, 0x24])
        .into_iter()
        .any(|p| p + 5 <= r9_win.len());
    let disp8_b_found = find_all_subslices(edx_win, &[0x89, 0x54, 0x24])
        .into_iter()
        .any(|p| p + 4 <= edx_win.len());

    ensure!(
        disp8_a_found && disp8_b_found,
        "unrecognised stack slot layout in computeTruncatedCustomizations"
    );

    sites.push(SitePatch {
        name: "rules_budget_zero".to_owned(),
        purpose: "Raise zero-override rules token budget to 131,072".to_owned(),
        va: func
            .va_start
            .checked_add(r9_rel as u64)
            .context("rules_budget_zero VA overflow")?,
        offset: foff
            .checked_add(r9_rel)
            .context("rules_budget_zero offset overflow")?,
        before: X86_R9_ZERO_BEFORE.to_vec(),
        after: X86_R9_AFTER.to_vec(),
        fixed_before: true,
    });

    sites.push(SitePatch {
        name: "rules_budget_default".to_owned(),
        purpose: "Raise default rules token budget from 20,000 to 131,072".to_owned(),
        va: func
            .va_start
            .checked_add(idx_r9 as u64)
            .context("rules_budget_default VA overflow")?,
        offset: foff
            .checked_add(idx_r9)
            .context("rules_budget_default offset overflow")?,
        before: X86_R9_DEF_BEFORE.to_vec(),
        after: X86_R9_AFTER.to_vec(),
        fixed_before: true,
    });

    sites.push(SitePatch {
        name: "customizations_budget".to_owned(),
        purpose: "Raise aggregate customizations token budget from 20,000 to 131,072".to_owned(),
        va: func
            .va_start
            .checked_add(edx_rel as u64)
            .context("customizations_budget VA overflow")?,
        offset: foff
            .checked_add(edx_rel)
            .context("customizations_budget offset overflow")?,
        before: X86_EDX_ZERO_BEFORE.to_vec(),
        after: X86_EDX_AFTER.to_vec(),
        fixed_before: true,
    });

    Ok(())
}

pub(crate) fn build_arm64_plan(
    image: &BinaryImage<'_>,
    symbols: &ResolvedSymbols,
    context_limit: u32,
) -> Result<PatchPlan> {
    let planner_off = extract_arm64_getter_offset(
        image,
        &symbols.get_planner_config,
        |insn| (insn & 0xffc0_03ff) == 0xf940_0000,
        8,
        "GetPlannerConfig",
    )?;
    let plan_model_off = extract_arm64_getter_offset(
        image,
        &symbols.get_plan_model,
        |insn| {
            let masked = insn & 0xffc0_03ff;
            masked == 0xb940_0000 || masked == 0xb980_0000
        },
        4,
        "GetPlanModel",
    )?;
    let max_limit_off = extract_arm64_getter_offset(
        image,
        &symbols.get_max_token_limit,
        |insn| (insn & 0xffc0_03ff) == 0xb940_0000,
        4,
        "GetMaxTokenLimit",
    )?;
    let checkpoint_off = 16u32;

    let mut sites = Vec::with_capacity(10);
    build_arm64_override_sites(
        image,
        symbols,
        planner_off,
        max_limit_off,
        context_limit,
        &mut sites,
    )?;

    for (site_name, purpose, func) in [
        (
            "readGlobalRules",
            "Raise global rule file byte limit from 24,000 to 1,048,576",
            &symbols.read_global_rules,
        ),
        (
            "parseRuleFile",
            "Raise workspace rule file byte limit from 24,000 to 1,048,576",
            &symbols.parse_rule_file,
        ),
    ] {
        sites.push(build_arm64_rule_limit_site(
            image, func, site_name, purpose,
        )?);
    }
    sites.push(build_arm64_skill_limit_site(image, symbols)?);

    build_arm64_compute_truncated_sites(image, &symbols.compute_truncated, &mut sites)?;

    Ok(PatchPlan {
        field_offsets: FieldOffsets {
            planner: planner_off,
            plan_model: plan_model_off,
            max_token_limit: max_limit_off,
            checkpoint: checkpoint_off,
        },
        sites,
    })
}

fn extract_arm64_getter_offset(
    image: &BinaryImage<'_>,
    func: &FuncSpan,
    predicate: impl Fn(u32) -> bool,
    scale: u32,
    label: &str,
) -> Result<u32> {
    let (_, code) = func_slice(image, func)?;
    ensure!(
        code.len() >= 4 && code.len() % 4 == 0,
        "unaligned ARM64 function {label}"
    );
    let mut offsets = Vec::new();
    for chunk in code.chunks_exact(4) {
        let insn = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        if predicate(insn) {
            offsets.push(((insn >> 10) & 0xfff) * scale);
        }
    }
    ensure!(
        offsets.len() == 1,
        "expected unique ARM64 getter load in {label}, found {}",
        offsets.len()
    );
    Ok(offsets[0])
}

struct Arm64ExitMatch {
    off: usize,
    config: u32,
    checkpoint: u32,
    scratch: u32,
    store: u32,
    b_to_tramp: u32,
}

fn build_arm64_override_sites(
    image: &BinaryImage<'_>,
    symbols: &ResolvedSymbols,
    planner_off: u32,
    max_limit_off: u32,
    context_limit: u32,
    sites: &mut Vec<SitePatch>,
) -> Result<()> {
    ensure!(
        planner_off % 8 == 0 && (planner_off / 8) <= 0xfff,
        "invalid ARM64 planner field offset {planner_off}"
    );
    ensure!(
        max_limit_off % 4 == 0 && (max_limit_off / 4) <= 0xfff,
        "invalid ARM64 max_token_limit field offset {max_limit_off}"
    );

    let (ao_foff, ao_code) = func_slice(image, &symbols.apply_override)?;
    let (chk_foff, chk_code) = func_slice(image, &symbols.host)?;
    ensure!(
        ao_code.len() >= 12 && ao_code.len() % 4 == 0,
        "invalid ARM64 applyOverride function size"
    );
    ensure!(
        chk_code.len() >= 0x20 + 48 && chk_code.len() % 4 == 0,
        "ARM64 trampoline host {} is smaller than 80 bytes",
        symbols.host.name
    );

    let tramp_foff = chk_foff
        .checked_add(0x20)
        .context("ARM64 trampoline file offset overflow")?;
    let tramp_va = symbols
        .host
        .va_start
        .checked_add(0x20)
        .context("ARM64 trampoline VA overflow")?;
    ensure!(
        tramp_va % 4 == 0 && symbols.apply_override.va_start % 4 == 0,
        "unaligned ARM64 function virtual address"
    );

    let mut matches = Vec::new();
    for (config, checkpoint, scratch) in [(0u32, 1u32, 3u32), (3u32, 0u32, 4u32)] {
        let store = 0xf900_0000 | ((16 / 8) << 10) | (config << 5) | checkpoint;
        let tail_expected: &[u32] = if config == 3 {
            &[0xaa03_03e0, 0xaa1f_03e1, 0xaa1f_03e2]
        } else {
            &[0xaa1f_03e1, 0xaa1f_03e2]
        };
        let needed_bytes = (1 + tail_expected.len()) * 4;
        if ao_code.len() < needed_bytes {
            continue;
        }

        let mut off = 0usize;
        while off + needed_bytes <= ao_code.len() {
            let mut tail_ok = true;
            for (i, &exp) in tail_expected.iter().enumerate() {
                if u32_le(ao_code, off + (i + 1) * 4)? != exp {
                    tail_ok = false;
                    break;
                }
            }
            if !tail_ok {
                off += 4;
                continue;
            }

            let exit_va = symbols
                .apply_override
                .va_start
                .checked_add(off as u64)
                .context("ARM64 exit VA overflow")?;
            let fwd_byte_diff = i128::from(tramp_va) - i128::from(exit_va);
            ensure!(
                fwd_byte_diff % 4 == 0,
                "unaligned ARM64 branch displacement"
            );
            let fwd_word_diff = fwd_byte_diff / 4;
            let insn = u32_le(ao_code, off)?;

            if (-0x200_0000..=0x1ff_ffff).contains(&fwd_word_diff) {
                let b_to_tramp = 0x1400_0000 | ((fwd_word_diff as i32 as u32) & 0x03ff_ffff);
                if insn == store || insn == b_to_tramp {
                    matches.push(Arm64ExitMatch {
                        off,
                        config,
                        checkpoint,
                        scratch,
                        store,
                        b_to_tramp,
                    });
                }
            } else if insn == store {
                bail!("ARM64 branch to trampoline exceeds 26-bit +/-128MB range");
            }

            off += 4;
        }
    }

    ensure!(
        matches.len() == 1,
        "expected unique ARM64 exit candidate in applyOverride, found {}",
        matches.len()
    );
    let m = &matches[0];
    let exit_va = symbols
        .apply_override
        .va_start
        .checked_add(m.off as u64)
        .context("ARM64 exit VA overflow")?;

    let back_byte_diff = (i128::from(exit_va) + 4) - (i128::from(tramp_va) + 44);
    ensure!(
        back_byte_diff % 4 == 0,
        "unaligned ARM64 return displacement"
    );
    let back_word_diff = back_byte_diff / 4;
    ensure!(
        (-0x200_0000..=0x1ff_ffff).contains(&back_word_diff),
        "ARM64 return branch from trampoline exceeds 26-bit +/-128MB range"
    );
    let b_back = 0x1400_0000 | ((back_word_diff as i32 as u32) & 0x03ff_ffff);

    let tramp_words: [u32; 12] = [
        0xb400_0000 | (10 << 5) | m.checkpoint,
        0xf940_0000 | (((planner_off / 8) & 0xfff) << 10) | (m.config << 5) | m.scratch,
        0xb400_0000 | (8 << 5) | m.scratch,
        0xb940_0000 | (((max_limit_off / 4) & 0xfff) << 10) | (m.checkpoint << 5) | m.scratch,
        0x5140_f800 | (m.scratch << 5) | m.scratch,
        0x7120_001f | (m.scratch << 5),
        0x5400_0081,
        0x5280_0000 | ((context_limit & 0xffff) << 5) | m.scratch,
        0x72a0_0000 | (((context_limit >> 16) & 0xffff) << 5) | m.scratch,
        0xb900_0000 | (((max_limit_off / 4) & 0xfff) << 10) | (m.checkpoint << 5) | m.scratch,
        m.store,
        b_back,
    ];

    let mut tramp_after = Vec::with_capacity(48);
    for w in tramp_words {
        tramp_after.extend_from_slice(&w.to_le_bytes());
    }

    sites.push(SitePatch {
        name: "applyOverride".to_owned(),
        purpose: "Redirect checkpoint config override exit through context-limit trampoline"
            .to_owned(),
        va: exit_va,
        offset: ao_foff
            .checked_add(m.off)
            .context("ARM64 applyOverride offset overflow")?,
        before: m.store.to_le_bytes().to_vec(),
        after: m.b_to_tramp.to_le_bytes().to_vec(),
        fixed_before: true,
    });

    sites.push(SitePatch {
        name: "trampolineHost_entry".to_owned(),
        purpose: "Replace unreferenced host entry with safe zero-return stub".to_owned(),
        va: symbols.host.va_start,
        offset: chk_foff,
        before: chk_code[..ARM64_HOST_NOOP_ENTRY.len()].to_vec(),
        after: ARM64_HOST_NOOP_ENTRY.to_vec(),
        fixed_before: false,
    });

    sites.push(SitePatch {
        name: "trampolineHost_trampoline".to_owned(),
        purpose: format!("Upgrade 256,000 checkpoint max token limit to {context_limit}"),
        va: tramp_va,
        offset: tramp_foff,
        before: chk_code[0x20..0x20 + 48].to_vec(),
        after: tramp_after,
        fixed_before: false,
    });

    Ok(())
}

fn find_arm64_rule_limit_hits(code: &[u8]) -> Vec<usize> {
    let mut hits = Vec::new();
    for (word_idx, chunk) in code.chunks_exact(4).enumerate() {
        let w = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        if w == ARM64_RULE_LIMIT_BEFORE || w == ARM64_RULE_LIMIT_AFTER {
            hits.push(word_idx * 4);
        }
    }
    hits
}

fn make_arm64_rule_limit_site(
    func: &FuncSpan,
    foff: usize,
    rel: usize,
    name: &str,
    purpose: &str,
) -> Result<SitePatch> {
    Ok(SitePatch {
        name: name.to_owned(),
        purpose: purpose.to_owned(),
        va: func
            .va_start
            .checked_add(rel as u64)
            .context("ARM64 rule limit VA overflow")?,
        offset: foff
            .checked_add(rel)
            .context("ARM64 rule limit offset overflow")?,
        before: ARM64_RULE_LIMIT_BEFORE.to_le_bytes().to_vec(),
        after: ARM64_RULE_LIMIT_AFTER.to_le_bytes().to_vec(),
        fixed_before: true,
    })
}

fn build_arm64_rule_limit_site(
    image: &BinaryImage<'_>,
    func: &FuncSpan,
    name: &str,
    purpose: &str,
) -> Result<SitePatch> {
    let (foff, code) = func_slice(image, func)?;
    ensure!(
        code.len() >= 4 && code.len() % 4 == 0,
        "unaligned ARM64 function {name}"
    );
    let hits = find_arm64_rule_limit_hits(code);
    ensure!(
        hits.len() == 1,
        "expected unique ARM64 24KB/1MB byte limit immediate in {name}, found {}",
        hits.len()
    );
    make_arm64_rule_limit_site(func, foff, hits[0], name, purpose)
}

fn build_arm64_skill_limit_site(
    image: &BinaryImage<'_>,
    symbols: &ResolvedSymbols,
) -> Result<SitePatch> {
    const PURPOSE: &str = "Raise skill file byte limit from 24,000 to 1,048,576";
    let mut matches = Vec::new();
    for (site_name, maybe_func) in [
        ("convertSkillPath", symbols.convert_skill_path.as_ref()),
        (
            "workflowSpecFromParsed",
            symbols.workflow_spec_from_parsed.as_ref(),
        ),
    ] {
        let Some(func) = maybe_func else {
            continue;
        };
        let (foff, code) = func_slice(image, func)?;
        ensure!(
            code.len() >= 4 && code.len() % 4 == 0,
            "unaligned ARM64 function {site_name}"
        );
        let hits = find_arm64_rule_limit_hits(code);
        ensure!(
            hits.len() <= 1,
            "expected at most 1 ARM64 24KB/1MB byte limit immediate in {site_name}, found {}",
            hits.len()
        );
        if let Some(&rel) = hits.first() {
            matches.push((site_name, func, foff, rel));
        }
    }
    match matches.len() {
        1 => {
            let (site_name, func, foff, rel) = matches[0];
            make_arm64_rule_limit_site(func, foff, rel, site_name, PURPOSE)
        }
        0 => bail!(
            "expected unique ARM64 24KB/1MB byte limit immediate in convertSkillPath or workflowSpecFromParsed, found 0"
        ),
        n => bail!(
            "ambiguous ARM64 24KB/1MB byte limit immediate across skill truncation functions: matched {n} sites"
        ),
    }
}

fn build_arm64_compute_truncated_sites(
    image: &BinaryImage<'_>,
    func: &FuncSpan,
    sites: &mut Vec<SitePatch>,
) -> Result<()> {
    let (foff, code) = func_slice(image, func)?;
    ensure!(
        code.len() >= 0x14 && code.len() % 4 == 0,
        "invalid ARM64 computeTruncatedCustomizations size"
    );

    let mut pairs: Vec<(usize, u32)> = Vec::new();
    let mut off = 0x10usize;
    while off + 4 <= code.len() {
        let insn = u32_le(code, off)?;
        let prev_insn = u32_le(code, off - 0x10)?;
        let rd = insn & 0x1f;
        if rd < 31 {
            let zero_before = 0xb980_0000 | (rd << 5) | rd;
            let def_before = 0xd289_c400 | rd;
            let after_insn = 0xd2a0_0040 | rd;
            if (insn == def_before || insn == after_insn)
                && (prev_insn == zero_before || prev_insn == after_insn)
            {
                pairs.push((off, rd));
            }
        }
        off += 4;
    }

    ensure!(
        pairs.len() == 2,
        "expected 2 ARM64 budget pairs in computeTruncatedCustomizations, found {}",
        pairs.len()
    );
    ensure!(
        pairs[0].0 != pairs[1].0 - 0x10,
        "overlapping ARM64 budget pairs in computeTruncatedCustomizations"
    );

    let labels = [
        (
            "rules_budget_zero",
            "Raise zero-override rules token budget to 131,072",
            "rules_budget_default",
            "Raise default rules token budget from 20,000 to 131,072",
        ),
        (
            "customizations_budget_zero",
            "Raise zero-override customizations token budget to 131,072",
            "customizations_budget_default",
            "Raise default customizations token budget from 20,000 to 131,072",
        ),
    ];

    for ((pair_off, rd), (zero_name, zero_purpose, def_name, def_purpose)) in
        pairs.into_iter().zip(labels)
    {
        let zero_rel = pair_off - 0x10;
        let zero_before = 0xb980_0000 | (rd << 5) | rd;
        let def_before = 0xd289_c400 | rd;
        let after_insn = 0xd2a0_0040 | rd;

        sites.push(SitePatch {
            name: zero_name.to_owned(),
            purpose: zero_purpose.to_owned(),
            va: func
                .va_start
                .checked_add(zero_rel as u64)
                .context("ARM64 budget zero VA overflow")?,
            offset: foff
                .checked_add(zero_rel)
                .context("ARM64 budget zero offset overflow")?,
            before: zero_before.to_le_bytes().to_vec(),
            after: after_insn.to_le_bytes().to_vec(),
            fixed_before: true,
        });

        sites.push(SitePatch {
            name: def_name.to_owned(),
            purpose: def_purpose.to_owned(),
            va: func
                .va_start
                .checked_add(pair_off as u64)
                .context("ARM64 budget default VA overflow")?,
            offset: foff
                .checked_add(pair_off)
                .context("ARM64 budget default offset overflow")?,
            before: def_before.to_le_bytes().to_vec(),
            after: after_insn.to_le_bytes().to_vec(),
            fixed_before: true,
        });
    }

    Ok(())
}
