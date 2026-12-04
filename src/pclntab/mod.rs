//! Go `pclntab` symbol resolution, verification, and binary patching engine.

pub(crate) mod image;
pub(crate) mod plan;
pub(crate) mod symbols;

use std::fmt;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

use crate::PatchResult;

use self::image::{BinaryImage, u32_le};
use self::symbols::{
    SYM_APPLY_OVERRIDE, SYM_CHECKPOINT_NEEDED, SYM_COMPUTE_TRUNCATED, SYM_CONVERT_SKILL_PATH,
    SYM_GET_MAX_TOKEN_LIMIT, SYM_GET_PLAN_MODEL, SYM_GET_PLANNER_CONFIG, SYM_PARSE_RULE_FILE,
    SYM_READ_GLOBAL_RULES, entry_has_nop_fill, func_slice, host_noop_entry, locate_and_resolve,
    valid_checkpoint_entry,
};

pub const DEFAULT_256K_TOKEN_LIMIT: u32 = 256_000;
pub const MIN_CONTEXT_LIMIT: u32 = 256_001;
pub const DEFAULT_CONTEXT_LIMIT: u32 = 512_000;
pub const HIGH_CONTEXT_LIMIT: u32 = 734_000;
pub const MAX_CONTEXT_LIMIT: u32 = 1_048_576;

pub const RULE_FILE_BYTE_LIMIT: u32 = 1_048_576;
pub const CUSTOMIZATIONS_TOKEN_BUDGET: u32 = 131_072;

const PROFILE_PE_X86_64: &str = "pclntab-pe-x86_64";
const PROFILE_PE_ARM64: &str = "pclntab-pe-arm64";
const PROFILE_ELF_X86_64: &str = "pclntab-elf-x86_64";
const PROFILE_ELF_ARM64: &str = "pclntab-elf-arm64";
const PROFILE_MACHO_ARM64: &str = "pclntab-macho-arm64";

const SUPPORTED_PROFILES: &[(&str, &str, &str)] = &[
    (
        PROFILE_PE_X86_64,
        "windows-x64",
        "Go pclntab backend + rules/skills patch (Windows AMD64 PE)",
    ),
    (
        PROFILE_ELF_X86_64,
        "linux-x64",
        "Go pclntab backend + rules/skills patch (Linux AMD64 ELF)",
    ),
    (
        PROFILE_ELF_ARM64,
        "linux-arm64",
        "Go pclntab backend + rules/skills patch (Linux ARM64 ELF)",
    ),
    (
        PROFILE_MACHO_ARM64,
        "macos-arm64",
        "Go pclntab backend + rules/skills patch (macOS ARM64 Mach-O)",
    ),
];

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BinaryFormat {
    Pe,
    Elf,
    #[serde(rename = "mach-o")]
    MachO,
}

impl fmt::Display for BinaryFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Pe => "pe",
            Self::Elf => "elf",
            Self::MachO => "mach-o",
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Arch {
    X86_64,
    Arm64,
}

impl fmt::Display for Arch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::X86_64 => "x86_64",
            Self::Arm64 => "arm64",
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BinaryStatus {
    Unpatched,
    AlreadyPatched,
    UnknownOrPartial,
}

impl fmt::Display for BinaryStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unpatched => "unpatched",
            Self::AlreadyPatched => "already-patched",
            Self::UnknownOrPartial => "unknown-or-partial",
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FieldOffsets {
    pub planner: u32,
    pub plan_model: u32,
    pub max_token_limit: u32,
    pub checkpoint: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SitePatch {
    pub name: String,
    pub purpose: String,
    pub va: u64,
    pub offset: usize,
    pub before: Vec<u8>,
    pub after: Vec<u8>,
    pub fixed_before: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct Analysis {
    pub format: BinaryFormat,
    pub arch: Arch,
    pub profile_id: &'static str,
    pub pclntab_offset: usize,
    pub go_text_va: u64,
    pub status: BinaryStatus,
    pub context_limit: u32,
    pub host_symbol: String,
    pub host_entry_recognised: bool,
    pub field_offsets: FieldOffsets,
    pub sites: Vec<SitePatch>,
}

impl<'de> Deserialize<'de> for Analysis {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = AnalysisWire::deserialize(deserializer)?;
        Analysis::try_from(wire).map_err(serde::de::Error::custom)
    }
}

#[derive(Deserialize)]
struct AnalysisWire {
    format: BinaryFormat,
    arch: Arch,
    profile_id: String,
    pclntab_offset: usize,
    go_text_va: u64,
    status: BinaryStatus,
    context_limit: u32,
    host_symbol: String,
    host_entry_recognised: bool,
    field_offsets: FieldOffsets,
    sites: Vec<SitePatch>,
}

impl TryFrom<AnalysisWire> for Analysis {
    type Error = String;

    fn try_from(wire: AnalysisWire) -> std::result::Result<Self, Self::Error> {
        let profile_id = match wire.profile_id.as_str() {
            PROFILE_PE_X86_64 => PROFILE_PE_X86_64,
            PROFILE_PE_ARM64 => PROFILE_PE_ARM64,
            PROFILE_ELF_X86_64 => PROFILE_ELF_X86_64,
            PROFILE_ELF_ARM64 => PROFILE_ELF_ARM64,
            PROFILE_MACHO_ARM64 => PROFILE_MACHO_ARM64,
            other => return Err(format!("unknown pclntab profile_id: {other}")),
        };
        Ok(Self {
            format: wire.format,
            arch: wire.arch,
            profile_id,
            pclntab_offset: wire.pclntab_offset,
            go_text_va: wire.go_text_va,
            status: wire.status,
            context_limit: wire.context_limit,
            host_symbol: wire.host_symbol,
            host_entry_recognised: wire.host_entry_recognised,
            field_offsets: wire.field_offsets,
            sites: wire.sites,
        })
    }
}

fn profile_id_for(format: BinaryFormat, arch: Arch) -> Result<&'static str> {
    match (format, arch) {
        (BinaryFormat::Pe, Arch::X86_64) => Ok(PROFILE_PE_X86_64),
        (BinaryFormat::Pe, Arch::Arm64) => Ok(PROFILE_PE_ARM64),
        (BinaryFormat::Elf, Arch::X86_64) => Ok(PROFILE_ELF_X86_64),
        (BinaryFormat::Elf, Arch::Arm64) => Ok(PROFILE_ELF_ARM64),
        (BinaryFormat::MachO, Arch::Arm64) => Ok(PROFILE_MACHO_ARM64),
        (BinaryFormat::MachO, Arch::X86_64) => {
            bail!("unsupported binary target: mach-o x86_64")
        }
    }
}

pub fn validate_context_limit(limit: u32) -> Result<u32> {
    ensure!(
        (MIN_CONTEXT_LIMIT..=MAX_CONTEXT_LIMIT).contains(&limit),
        "context limit {limit} is outside supported range {MIN_CONTEXT_LIMIT}..={MAX_CONTEXT_LIMIT}"
    );
    Ok(limit)
}

pub fn is_pclntab_profile(profile_id: &str) -> bool {
    matches!(
        profile_id,
        PROFILE_PE_X86_64
            | PROFILE_PE_ARM64
            | PROFILE_ELF_X86_64
            | PROFILE_ELF_ARM64
            | PROFILE_MACHO_ARM64
    )
}

pub fn is_supported_container(data: &[u8]) -> bool {
    BinaryImage::parse(data).is_ok()
}

pub fn supported_profiles() -> &'static [(&'static str, &'static str, &'static str)] {
    SUPPORTED_PROFILES
}

pub fn analyze(data: &[u8], requested_limit: Option<u32>) -> Result<Analysis> {
    if let Some(limit) = requested_limit {
        validate_context_limit(limit)?;
    }

    let image = BinaryImage::parse(data)?;
    let profile_id = profile_id_for(image.format, image.arch)?;
    let resolved = locate_and_resolve(&image)?;

    let (host_foff, host_code) = func_slice(&image, &resolved.host)?;
    let noop_entry = host_noop_entry(image.arch);

    let context_limit = if let Some(limit) = requested_limit {
        limit
    } else if host_code.starts_with(noop_entry) {
        detect_installed_context_limit(data, image.arch, host_foff)?
    } else {
        DEFAULT_CONTEXT_LIMIT
    };

    let patch_plan = match image.arch {
        Arch::X86_64 => plan::build_x86_64_plan(&image, &resolved, context_limit)?,
        Arch::Arm64 => plan::build_arm64_plan(&image, &resolved, context_limit)?,
    };

    let (_, cn_code) = func_slice(&image, &resolved.checkpoint_needed)?;
    let cn_span = &cn_code[..cn_code.len().min(0x20)];
    let checkpoint_needed_intact =
        valid_checkpoint_entry(image.arch, cn_code) && !entry_has_nop_fill(image.arch, cn_span);

    let entry_site = patch_plan
        .sites
        .iter()
        .find(|s| s.name == "trampolineHost_entry")
        .context("missing trampolineHost_entry in patch plan")?;
    let tramp_site = patch_plan
        .sites
        .iter()
        .find(|s| s.name == "trampolineHost_trampoline")
        .context("missing trampolineHost_trampoline in patch plan")?;

    let cur_entry = image.file_slice(
        entry_site.offset,
        entry_site
            .offset
            .checked_add(entry_site.after.len())
            .context("entry slice overflow")?,
    )?;
    let cur_tramp = image.file_slice(
        tramp_site.offset,
        tramp_site
            .offset
            .checked_add(tramp_site.after.len())
            .context("trampoline slice overflow")?,
    )?;

    let original_entry = cur_entry != entry_site.after.as_slice() && resolved.host_entry_recognised;

    let mut all_after = true;
    let mut all_fixed_before = true;
    let mut any_after = false;

    for site in &patch_plan.sites {
        let end = site
            .offset
            .checked_add(site.after.len())
            .context("site slice overflow")?;
        let cur = image.file_slice(site.offset, end)?;
        if cur == site.after.as_slice() {
            any_after = true;
        } else {
            all_after = false;
        }
        if site.fixed_before && cur != site.before.as_slice() {
            all_fixed_before = false;
        }
    }

    let tramp_prefix_partial = cur_tramp != tramp_site.after.as_slice()
        && cur_tramp.len() >= 8
        && tramp_site.after.len() >= 8
        && cur_tramp[..8] == tramp_site.after[..8];
    let partial = (!all_after && any_after) || tramp_prefix_partial;

    let status = if all_after && checkpoint_needed_intact {
        BinaryStatus::AlreadyPatched
    } else if all_fixed_before && checkpoint_needed_intact && original_entry && !partial {
        BinaryStatus::Unpatched
    } else {
        BinaryStatus::UnknownOrPartial
    };

    Ok(Analysis {
        format: image.format,
        arch: image.arch,
        profile_id,
        pclntab_offset: resolved.pclntab_offset,
        go_text_va: resolved.go_text_va,
        status,
        context_limit,
        host_symbol: resolved.host.name,
        host_entry_recognised: resolved.host_entry_recognised,
        field_offsets: patch_plan.field_offsets,
        sites: patch_plan.sites,
    })
}

fn detect_installed_context_limit(data: &[u8], arch: Arch, host_foff: usize) -> Result<u32> {
    let tramp_foff = host_foff
        .checked_add(0x20)
        .context("trampoline offset overflow")?;
    let raw_limit = match arch {
        Arch::X86_64 => {
            let imm_off = tramp_foff
                .checked_add(31)
                .context("x86_64 trampoline immediate overflow")?;
            u32_le(data, imm_off)?
        }
        Arch::Arm64 => {
            let low_off = tramp_foff
                .checked_add(28)
                .context("ARM64 trampoline low immediate overflow")?;
            let high_off = tramp_foff
                .checked_add(32)
                .context("ARM64 trampoline high immediate overflow")?;
            let low = u32_le(data, low_off)?;
            let high = u32_le(data, high_off)?;
            ((low >> 5) & 0xffff) | (((high >> 5) & 0xffff) << 16)
        }
    };
    if (MIN_CONTEXT_LIMIT..=MAX_CONTEXT_LIMIT).contains(&raw_limit) {
        Ok(raw_limit)
    } else {
        Ok(DEFAULT_CONTEXT_LIMIT)
    }
}

pub fn patch(original: &[u8], context_limit: u32) -> Result<PatchResult> {
    let context_limit = validate_context_limit(context_limit)?;
    let analysis = analyze(original, Some(context_limit))?;

    if analysis.status != BinaryStatus::Unpatched {
        let state = if analysis.status == BinaryStatus::AlreadyPatched
            || analyze(original, None).is_ok_and(|auto| auto.status == BinaryStatus::AlreadyPatched)
        {
            "already patched (restore backup before applying a new patch)"
        } else {
            "in an unknown or partially modified state"
        };
        bail!("refusing to patch executable: binary is {state}");
    }
    ensure!(
        analysis.host_entry_recognised,
        "refusing to patch executable: trampoline host prologue was not recognised"
    );

    let image = BinaryImage::parse(original)?;
    for (index, site) in analysis.sites.iter().enumerate() {
        ensure!(
            !site.before.is_empty() && site.before.len() == site.after.len(),
            "invalid patch replacement length for site {}",
            site.name
        );
        ensure!(
            image.va_to_file(site.va)? == site.offset,
            "virtual address mapping mismatch for site {}",
            site.name
        );
        let site_end = site
            .offset
            .checked_add(site.before.len())
            .context("patch site range overflow")?;
        let actual = image.file_slice(site.offset, site_end)?;
        ensure!(
            actual == site.before.as_slice(),
            "source bytes do not match expected original instructions at site {}",
            site.name
        );
        for prev in &analysis.sites[..index] {
            let prev_end = prev
                .offset
                .checked_add(prev.before.len())
                .context("patch site range overflow")?;
            ensure!(
                site_end <= prev.offset || prev_end <= site.offset,
                "overlapping patch sites {} and {}",
                prev.name,
                site.name
            );
        }
    }

    let mut output = original.to_vec();
    let mut changes = Vec::with_capacity(analysis.sites.len());
    for site in &analysis.sites {
        let end = site.offset + site.after.len();
        output[site.offset..end].copy_from_slice(&site.after);
        changes.push(format!("{} ({:#x}): {}", site.name, site.va, site.purpose));
    }

    let verified = analyze(&output, None).context("post-patch self-verification failed")?;
    ensure!(
        verified.status == BinaryStatus::AlreadyPatched,
        "post-patch verification expected AlreadyPatched, got {}",
        verified.status
    );
    ensure!(
        verified.context_limit == context_limit,
        "post-patch verification context limit mismatch: expected {context_limit}, got {}",
        verified.context_limit
    );

    Ok(PatchResult {
        bytes: output,
        changes,
    })
}

struct SyntheticFunc {
    name: String,
    code: Vec<u8>,
}

fn build_synthetic_pclntab(arch: Arch, text_start: u64, funcs: &[SyntheticFunc]) -> Vec<u8> {
    let magic: [u8; 8] = match arch {
        Arch::X86_64 => [0xf1, 0xff, 0xff, 0xff, 0x00, 0x00, 0x01, 0x08],
        Arch::Arm64 => [0xf1, 0xff, 0xff, 0xff, 0x00, 0x00, 0x04, 0x08],
    };

    let mut names = Vec::new();
    let mut name_offsets = Vec::with_capacity(funcs.len());
    for f in funcs {
        let off = i32::try_from(names.len()).expect("synthetic funcnametab fits in i32");
        name_offsets.push(off);
        names.extend_from_slice(f.name.as_bytes());
        names.push(0);
    }
    while names.len() % 8 != 0 {
        names.push(0);
    }

    let header_len = 72usize;
    let funcname_off = header_len;
    let cu_off = funcname_off + names.len();
    let filetab_off = cu_off + 8;
    let pctab_off = filetab_off + 8;
    let pcln_off = pctab_off + 8;

    let nfunc = funcs.len();
    let ftab_bytes = (nfunc + 1) * 8;
    let funcrec_stride = 40usize;
    let total_pcln_bytes = ftab_bytes + nfunc * funcrec_stride;

    let mut buf = vec![0u8; pcln_off + total_pcln_bytes];
    buf[..8].copy_from_slice(&magic);
    buf[8..16].copy_from_slice(&(nfunc as u64).to_le_bytes());
    buf[16..24].copy_from_slice(&1u64.to_le_bytes());
    buf[24..32].copy_from_slice(&text_start.to_le_bytes());
    buf[32..40].copy_from_slice(&(funcname_off as u64).to_le_bytes());
    buf[40..48].copy_from_slice(&(cu_off as u64).to_le_bytes());
    buf[48..56].copy_from_slice(&(filetab_off as u64).to_le_bytes());
    buf[56..64].copy_from_slice(&(pctab_off as u64).to_le_bytes());
    buf[64..72].copy_from_slice(&(pcln_off as u64).to_le_bytes());

    buf[funcname_off..funcname_off + names.len()].copy_from_slice(&names);

    let mut pc_cursor = 0u32;
    for (idx, f) in funcs.iter().enumerate() {
        let func_off = u32::try_from(ftab_bytes + idx * funcrec_stride)
            .expect("synthetic funcrec offset fits in u32");
        let ftab_entry = pcln_off + idx * 8;
        buf[ftab_entry..ftab_entry + 4].copy_from_slice(&pc_cursor.to_le_bytes());
        buf[ftab_entry + 4..ftab_entry + 8].copy_from_slice(&func_off.to_le_bytes());

        let rec = pcln_off + func_off as usize;
        buf[rec..rec + 4].copy_from_slice(&pc_cursor.to_le_bytes());
        buf[rec + 4..rec + 8].copy_from_slice(&name_offsets[idx].to_le_bytes());

        let code_len = u32::try_from(f.code.len()).expect("synthetic function size fits in u32");
        pc_cursor = pc_cursor
            .checked_add(code_len)
            .expect("synthetic text size fits in u32");
    }

    let sentinel = pcln_off + nfunc * 8;
    buf[sentinel..sentinel + 4].copy_from_slice(&pc_cursor.to_le_bytes());

    buf
}

fn synthetic_x86_host_body() -> Vec<u8> {
    let mut code = vec![0xccu8; 0x60];
    code[..6].copy_from_slice(&[0x49, 0x3b, 0x66, 0x10, 0x76, 0x48]);
    code[6..18].copy_from_slice(&[
        0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x18, 0x48, 0x85, 0xc0, 0x74,
    ]);
    code[18..26].copy_from_slice(&[0x08, 0x48, 0x89, 0x58, 0x28, 0x48, 0x83, 0xc4]);
    code[26..29].copy_from_slice(&[0x18, 0x5d, 0xc3]);
    code[0x4e..0x50].copy_from_slice(&[0xeb, 0xb0]);
    code
}

fn build_synthetic_x86_funcs_v1_5_3() -> Vec<SyntheticFunc> {
    let mut funcs = Vec::with_capacity(1_024);

    let mut planner = vec![0xccu8; 0x20];
    planner[..13].copy_from_slice(&[
        0x48, 0x85, 0xc0, 0x74, 0x05, 0x48, 0x8b, 0x40, 0x28, 0xc3, 0x31, 0xc0, 0xc3,
    ]);
    funcs.push(SyntheticFunc {
        name: SYM_GET_PLANNER_CONFIG.to_owned(),
        code: planner,
    });

    let mut plan_model = vec![0xccu8; 0x20];
    plan_model[..12].copy_from_slice(&[
        0x48, 0x85, 0xc0, 0x74, 0x04, 0x8b, 0x40, 0x18, 0xc3, 0x31, 0xc0, 0xc3,
    ]);
    funcs.push(SyntheticFunc {
        name: SYM_GET_PLAN_MODEL.to_owned(),
        code: plan_model,
    });

    let mut max_limit = vec![0xccu8; 0x20];
    max_limit[..12].copy_from_slice(&[
        0x48, 0x85, 0xc0, 0x74, 0x04, 0x8b, 0x40, 0x24, 0xc3, 0x31, 0xc0, 0xc3,
    ]);
    funcs.push(SyntheticFunc {
        name: SYM_GET_MAX_TOKEN_LIMIT.to_owned(),
        code: max_limit,
    });

    let mut apply_override = vec![0xccu8; 0x40];
    apply_override[..27].copy_from_slice(&[
        0x49, 0x3b, 0x66, 0x10, 0x76, 0x28, 0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x10, 0x48,
        0x89, 0x42, 0x10, 0x48, 0x89, 0xd0, 0x31, 0xdb, 0x31, 0xc9, 0xc9, 0xc3,
    ]);
    apply_override[0x2e..0x33].copy_from_slice(&[0x0f, 0x1f, 0x00, 0xeb, 0xcd]);
    funcs.push(SyntheticFunc {
        name: SYM_APPLY_OVERRIDE.to_owned(),
        code: apply_override,
    });

    let mut checkpoint_needed = vec![0xccu8; 0x40];
    checkpoint_needed[..14].copy_from_slice(&[
        0x49, 0x3b, 0x66, 0x10, 0x76, 0x18, 0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3,
    ]);
    checkpoint_needed[0x1e..0x23].copy_from_slice(&[0x0f, 0x1f, 0x00, 0xeb, 0xdd]);
    funcs.push(SyntheticFunc {
        name: SYM_CHECKPOINT_NEEDED.to_owned(),
        code: checkpoint_needed,
    });

    for sym in [
        SYM_READ_GLOBAL_RULES,
        SYM_PARSE_RULE_FILE,
        SYM_CONVERT_SKILL_PATH,
    ] {
        let mut rule_fn = vec![0xccu8; 0x30];
        rule_fn[..12].copy_from_slice(&[
            0x49, 0x3b, 0x66, 0x10, 0x76, 0x18, 0xb9, 0xc0, 0x5d, 0x00, 0x00, 0xc3,
        ]);
        rule_fn[0x1e..0x20].copy_from_slice(&[0xeb, 0xe0]);
        funcs.push(SyntheticFunc {
            name: sym.to_owned(),
            code: rule_fn,
        });
    }

    let mut compute_truncated = vec![0xccu8; 0x80];
    compute_truncated[..55].copy_from_slice(&[
        0x49, 0x3b, 0x66, 0x10, 0x76, 0x58, 0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x38, 0x41,
        0xb9, 0x00, 0x00, 0x00, 0x00, 0xeb, 0x09, 0x48, 0x85, 0xd2, 0x41, 0xb9, 0x20, 0x4e, 0x00,
        0x00, 0x44, 0x89, 0x4c, 0x24, 0x20, 0x31, 0xd2, 0xeb, 0x05, 0xba, 0x20, 0x4e, 0x00, 0x00,
        0x89, 0x54, 0x24, 0x24, 0x48, 0x83, 0xc4, 0x38, 0x5d, 0xc3,
    ]);
    compute_truncated[0x5e..0x60].copy_from_slice(&[0xeb, 0xa0]);
    funcs.push(SyntheticFunc {
        name: SYM_COMPUTE_TRUNCATED.to_owned(),
        code: compute_truncated,
    });

    funcs.push(SyntheticFunc {
        name: "google3/third_party/jetski/cortex_pb/cortex_go_proto.(*CheckpointConfig).SetSessionSummaryPromptOverride".to_owned(),
        code: synthetic_x86_host_body(),
    });

    funcs.push(SyntheticFunc {
        name: "google3/third_party/jetski/cortex_pb/cortex_go_proto.(*CheckpointConfig).SetContextWindow".to_owned(),
        code: synthetic_x86_host_body(),
    });

    while funcs.len() < 1_024 {
        let idx = funcs.len();
        let mut stub = vec![0xccu8; 0x10];
        stub[..3].copy_from_slice(&[0x31, 0xc0, 0xc3]);
        funcs.push(SyntheticFunc {
            name: format!("runtime.syntheticStub{idx:04}"),
            code: stub,
        });
    }

    funcs
}

#[doc(hidden)]
pub fn synthetic_pe_x86_64() -> Vec<u8> {
    let image_base = 0x1_4000_0000u64;
    let text_rva = 0x1000u32;
    let text_va = image_base + u64::from(text_rva);
    let funcs = build_synthetic_x86_funcs_v1_5_3();

    let mut text_raw = Vec::new();
    for f in &funcs {
        text_raw.extend_from_slice(&f.code);
    }
    let text_aligned_len = text_raw.len().div_ceil(0x1000) * 0x1000;
    text_raw.resize(text_aligned_len, 0xcc);

    let pclntab = build_synthetic_pclntab(Arch::X86_64, text_va, &funcs);
    let mut rdata_raw = vec![0u8; 0x100];
    rdata_raw.extend_from_slice(&pclntab);
    let rdata_aligned_len = rdata_raw.len().div_ceil(0x1000) * 0x1000;
    rdata_raw.resize(rdata_aligned_len, 0);

    let header_size = 0x400usize;
    let text_raw_ptr = header_size;
    let rdata_raw_ptr = text_raw_ptr + text_raw.len();
    let rdata_rva = text_rva + u32::try_from(text_raw.len()).expect("synthetic text fits in u32");

    let mut pe = vec![0u8; rdata_raw_ptr + rdata_raw.len()];
    pe[..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    pe[0x86..0x88].copy_from_slice(&2u16.to_le_bytes());
    pe[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
    pe[0x98..0x9a].copy_from_slice(&0x20bu16.to_le_bytes());
    pe[0xb0..0xb8].copy_from_slice(&image_base.to_le_bytes());

    let sec0 = 0x80 + 24 + 0xf0;
    pe[sec0..sec0 + 8].copy_from_slice(b".text\0\0\0");
    pe[sec0 + 8..sec0 + 12].copy_from_slice(&(text_raw.len() as u32).to_le_bytes());
    pe[sec0 + 12..sec0 + 16].copy_from_slice(&text_rva.to_le_bytes());
    pe[sec0 + 16..sec0 + 20].copy_from_slice(&(text_raw.len() as u32).to_le_bytes());
    pe[sec0 + 20..sec0 + 24].copy_from_slice(&(text_raw_ptr as u32).to_le_bytes());
    pe[sec0 + 36..sec0 + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());

    let sec1 = sec0 + 40;
    pe[sec1..sec1 + 8].copy_from_slice(b".rdata\0\0");
    pe[sec1 + 8..sec1 + 12].copy_from_slice(&(rdata_raw.len() as u32).to_le_bytes());
    pe[sec1 + 12..sec1 + 16].copy_from_slice(&rdata_rva.to_le_bytes());
    pe[sec1 + 16..sec1 + 20].copy_from_slice(&(rdata_raw.len() as u32).to_le_bytes());
    pe[sec1 + 20..sec1 + 24].copy_from_slice(&(rdata_raw_ptr as u32).to_le_bytes());
    pe[sec1 + 36..sec1 + 40].copy_from_slice(&0x4000_0040u32.to_le_bytes());

    pe[text_raw_ptr..text_raw_ptr + text_raw.len()].copy_from_slice(&text_raw);
    pe[rdata_raw_ptr..rdata_raw_ptr + rdata_raw.len()].copy_from_slice(&rdata_raw);
    pe
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_arm64_words(words: &[u32]) -> Vec<u8> {
        let mut out = Vec::with_capacity(words.len() * 4);
        for &w in words {
            out.extend_from_slice(&w.to_le_bytes());
        }
        out
    }

    fn build_synthetic_x86_funcs_v1_4_12() -> Vec<SyntheticFunc> {
        let mut funcs = build_synthetic_x86_funcs_v1_5_3();

        let mut apply_override = vec![0xccu8; 0x40];
        apply_override[..24].copy_from_slice(&[
            0x49, 0x3b, 0x66, 0x10, 0x76, 0x28, 0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x10,
            0x48, 0x89, 0x48, 0x18, 0x31, 0xdb, 0x31, 0xc9, 0xc9, 0xc3,
        ]);
        apply_override[0x2e..0x33].copy_from_slice(&[0x0f, 0x1f, 0x00, 0xeb, 0xcd]);
        funcs[3].code = apply_override;

        let mut ct = vec![0xccu8; 0xa0];
        let mut cursor = 0usize;
        let push_bytes = |buf: &mut [u8], cur: &mut usize, bytes: &[u8]| {
            buf[*cur..*cur + bytes.len()].copy_from_slice(bytes);
            *cur += bytes.len();
        };
        push_bytes(
            &mut ct,
            &mut cursor,
            &[
                0x49, 0x3b, 0x66, 0x10, 0x76, 0x78, 0x55, 0x48, 0x89, 0xe5, 0x48, 0x81, 0xec, 0x90,
                0x00, 0x00, 0x00,
            ],
        );
        push_bytes(
            &mut ct,
            &mut cursor,
            &[
                0x41, 0xb9, 0x00, 0x00, 0x00, 0x00, 0xeb, 0x09, 0x48, 0x85, 0xd2, 0x41, 0xb9, 0x20,
                0x4e, 0x00, 0x00,
            ],
        );
        push_bytes(
            &mut ct,
            &mut cursor,
            &[0x44, 0x89, 0x8c, 0x24, 0x80, 0x00, 0x00, 0x00],
        );
        push_bytes(
            &mut ct,
            &mut cursor,
            &[0x31, 0xd2, 0xeb, 0x05, 0xba, 0x20, 0x4e, 0x00, 0x00],
        );
        push_bytes(
            &mut ct,
            &mut cursor,
            &[0x89, 0x94, 0x24, 0x84, 0x00, 0x00, 0x00],
        );
        push_bytes(
            &mut ct,
            &mut cursor,
            &[
                0x8b, 0x9c, 0x24, 0x84, 0x00, 0x00, 0x00, 0x48, 0x89, 0xc1, 0x8b, 0x84, 0x24, 0x80,
                0x00, 0x00, 0x00, 0xe8, 0x00, 0x00, 0x00, 0x00, 0xc9, 0xc3,
            ],
        );
        ct[0x7e..0x80].copy_from_slice(&[0xeb, 0x80]);
        funcs[8].code = ct;

        funcs
    }

    fn build_synthetic_arm64_funcs(use_layout_3_0_4: bool) -> Vec<SyntheticFunc> {
        let mut funcs = Vec::with_capacity(1_024);

        funcs.push(SyntheticFunc {
            name: SYM_GET_PLANNER_CONFIG.to_owned(),
            code: encode_arm64_words(&[0xb400_0040, 0xf940_1400, 0xd65f_03c0, 0xd65f_03c0]),
        });
        funcs.push(SyntheticFunc {
            name: SYM_GET_PLAN_MODEL.to_owned(),
            code: encode_arm64_words(&[0xb400_0040, 0xb940_1800, 0xd65f_03c0, 0xd65f_03c0]),
        });
        funcs.push(SyntheticFunc {
            name: SYM_GET_MAX_TOKEN_LIMIT.to_owned(),
            code: encode_arm64_words(&[0xb400_0040, 0xb940_2400, 0xd65f_03c0, 0xd65f_03c0]),
        });

        let ao_words = if use_layout_3_0_4 {
            vec![
                0xf940_0b90,
                0xeb30_63ff,
                0x5400_00c9,
                0xf900_0860,
                0xaa03_03e0,
                0xaa1f_03e1,
                0xaa1f_03e2,
                0xd65f_03c0,
                0x17ff_fff8,
                0xd420_0000,
            ]
        } else {
            vec![
                0xf940_0b90,
                0xeb30_63ff,
                0x5400_00a9,
                0xf900_0801,
                0xaa1f_03e1,
                0xaa1f_03e2,
                0xd65f_03c0,
                0x17ff_fff9,
            ]
        };
        funcs.push(SyntheticFunc {
            name: SYM_APPLY_OVERRIDE.to_owned(),
            code: encode_arm64_words(&ao_words),
        });

        funcs.push(SyntheticFunc {
            name: SYM_CHECKPOINT_NEEDED.to_owned(),
            code: encode_arm64_words(&[
                0xf940_0b90,
                0xd101_03f1,
                0xeb10_023f,
                0x5400_0069,
                0xd280_0000,
                0xd65f_03c0,
                0x17ff_fffa,
                0xd420_0000,
            ]),
        });

        for sym in [
            SYM_READ_GLOBAL_RULES,
            SYM_PARSE_RULE_FILE,
            SYM_CONVERT_SKILL_PATH,
        ] {
            funcs.push(SyntheticFunc {
                name: sym.to_owned(),
                code: encode_arm64_words(&[0xd28b_b802, 0xd65f_03c0, 0xd420_0000, 0xd420_0000]),
            });
        }

        let mut ct_words = vec![0xaa00_03e0u32; 16];
        ct_words[1] = 0xb980_0108;
        ct_words[5] = 0xd289_c408;
        ct_words[8] = 0xb980_0129;
        ct_words[12] = 0xd289_c409;
        ct_words[15] = 0xd65f_03c0;
        funcs.push(SyntheticFunc {
            name: SYM_COMPUTE_TRUNCATED.to_owned(),
            code: encode_arm64_words(&ct_words),
        });

        let mut host_words = vec![0xaa00_03e0u32; 24];
        host_words[0] = 0xf940_0b90;
        host_words[1] = 0xeb30_63ff;
        host_words[2] = 0x5400_0289;
        host_words[21] = 0xd65f_03c0;
        host_words[22] = 0x17ff_ffea;
        host_words[23] = 0xd420_0000;
        let host_code = encode_arm64_words(&host_words);

        funcs.push(SyntheticFunc {
            name: "google3/third_party/jetski/cortex_pb/cortex_go_proto.(*CheckpointConfig).SetSessionSummaryPromptOverride".to_owned(),
            code: host_code.clone(),
        });
        funcs.push(SyntheticFunc {
            name: "google3/third_party/jetski/cortex_pb/cortex_go_proto.(*CheckpointConfig).SetContextWindow".to_owned(),
            code: host_code,
        });

        while funcs.len() < 1_024 {
            let idx = funcs.len();
            funcs.push(SyntheticFunc {
                name: format!("runtime.arm64Stub{idx:04}"),
                code: encode_arm64_words(&[0xd280_0000, 0xd65f_03c0]),
            });
        }

        funcs
    }

    fn build_synthetic_elf64(
        arch: Arch,
        funcs: &[SyntheticFunc],
        zero_text_start: bool,
        include_pcln_va_in_moduledata: bool,
    ) -> Vec<u8> {
        let text_va = 0x0040_1000u64;
        let mut text_raw = Vec::new();
        for f in funcs {
            text_raw.extend_from_slice(&f.code);
        }
        let total_text_len = text_raw.len() as u64;
        let text_aligned = text_raw.len().div_ceil(0x1000) * 0x1000;
        text_raw.resize(text_aligned, 0);

        let ro_va = text_va + text_raw.len() as u64 + 0x1000;
        let pcln_in_ro_off = 0x200usize;
        let pcln_va = ro_va + pcln_in_ro_off as u64;
        let header_text_start = if zero_text_start { 0 } else { text_va };
        let pclntab = build_synthetic_pclntab(arch, header_text_start, funcs);

        let mut ro_raw = vec![0u8; pcln_in_ro_off];
        if zero_text_start {
            if include_pcln_va_in_moduledata {
                ro_raw[0x40..0x48].copy_from_slice(&pcln_va.to_le_bytes());
                ro_raw[0x80..0x88].copy_from_slice(&text_va.to_le_bytes());
                ro_raw[0x88..0x90].copy_from_slice(&(text_va + total_text_len).to_le_bytes());
            } else {
                ro_raw[0x60..0x68].copy_from_slice(&text_va.to_le_bytes());
                ro_raw[0x68..0x70].copy_from_slice(&(text_va + total_text_len).to_le_bytes());
            }
        }
        ro_raw.extend_from_slice(&pclntab);
        let ro_aligned = ro_raw.len().div_ceil(0x1000) * 0x1000;
        ro_raw.resize(ro_aligned, 0);

        let hdr_len = 0x1000usize;
        let text_off = hdr_len;
        let ro_off = text_off + text_raw.len();

        let mut elf = vec![0u8; ro_off + ro_raw.len()];
        elf[..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2;
        elf[5] = 1;
        elf[6] = 1;
        let e_machine: u16 = match arch {
            Arch::X86_64 => 0x3e,
            Arch::Arm64 => 0xb7,
        };
        elf[16..18].copy_from_slice(&2u16.to_le_bytes());
        elf[18..20].copy_from_slice(&e_machine.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[24..32].copy_from_slice(&text_va.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        elf[52..54].copy_from_slice(&64u16.to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[56..58].copy_from_slice(&2u16.to_le_bytes());

        let write_phdr = |buf: &mut [u8], ph: usize, flags: u32, off: usize, va: u64, sz: usize| {
            buf[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes());
            buf[ph + 4..ph + 8].copy_from_slice(&flags.to_le_bytes());
            buf[ph + 8..ph + 16].copy_from_slice(&(off as u64).to_le_bytes());
            buf[ph + 16..ph + 24].copy_from_slice(&va.to_le_bytes());
            buf[ph + 24..ph + 32].copy_from_slice(&va.to_le_bytes());
            buf[ph + 32..ph + 40].copy_from_slice(&(sz as u64).to_le_bytes());
            buf[ph + 40..ph + 48].copy_from_slice(&(sz as u64).to_le_bytes());
            buf[ph + 48..ph + 56].copy_from_slice(&0x1000u64.to_le_bytes());
        };
        write_phdr(&mut elf, 64, 5, text_off, text_va, text_raw.len());
        write_phdr(&mut elf, 64 + 56, 4, ro_off, ro_va, ro_raw.len());

        elf[text_off..text_off + text_raw.len()].copy_from_slice(&text_raw);
        elf[ro_off..ro_off + ro_raw.len()].copy_from_slice(&ro_raw);
        elf
    }

    fn build_synthetic_macho_arm64(funcs: &[SyntheticFunc]) -> Vec<u8> {
        let text_va = 0x1_0000_4000u64;
        let mut text_raw = Vec::new();
        for f in funcs {
            text_raw.extend_from_slice(&f.code);
        }
        let text_aligned = text_raw.len().div_ceil(0x4000) * 0x4000;
        text_raw.resize(text_aligned, 0);

        let ro_va = text_va + text_raw.len() as u64;
        let pclntab = build_synthetic_pclntab(Arch::Arm64, text_va, funcs);
        let mut ro_raw = vec![0u8; 0x100];
        ro_raw.extend_from_slice(&pclntab);
        let ro_aligned = ro_raw.len().div_ceil(0x4000) * 0x4000;
        ro_raw.resize(ro_aligned, 0);

        let hdr_page = 0x4000usize;
        let text_off = hdr_page;
        let ro_off = text_off + text_raw.len();

        let mut macho = vec![0u8; ro_off + ro_raw.len()];
        macho[..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
        macho[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
        macho[12..16].copy_from_slice(&2u32.to_le_bytes());
        macho[16..20].copy_from_slice(&2u32.to_le_bytes());
        macho[20..24].copy_from_slice(&(72u32 * 2).to_le_bytes());

        let write_seg =
            |buf: &mut [u8], lc: usize, name: &[u8], va: u64, off: usize, sz: usize, prot: u32| {
                buf[lc..lc + 4].copy_from_slice(&0x19u32.to_le_bytes());
                buf[lc + 4..lc + 8].copy_from_slice(&72u32.to_le_bytes());
                buf[lc + 8..lc + 8 + name.len()].copy_from_slice(name);
                buf[lc + 24..lc + 32].copy_from_slice(&va.to_le_bytes());
                buf[lc + 32..lc + 40].copy_from_slice(&(sz as u64).to_le_bytes());
                buf[lc + 40..lc + 48].copy_from_slice(&(off as u64).to_le_bytes());
                buf[lc + 48..lc + 56].copy_from_slice(&(sz as u64).to_le_bytes());
                buf[lc + 56..lc + 60].copy_from_slice(&prot.to_le_bytes());
                buf[lc + 60..lc + 64].copy_from_slice(&prot.to_le_bytes());
            };
        write_seg(
            &mut macho,
            32,
            b"__TEXT",
            text_va,
            text_off,
            text_raw.len(),
            5,
        );
        write_seg(
            &mut macho,
            32 + 72,
            b"__RODATA",
            ro_va,
            ro_off,
            ro_raw.len(),
            1,
        );

        macho[text_off..text_off + text_raw.len()].copy_from_slice(&text_raw);
        macho[ro_off..ro_off + ro_raw.len()].copy_from_slice(&ro_raw);
        macho
    }

    fn assert_only_sites_changed(original: &[u8], patched: &[u8], sites: &[SitePatch]) {
        assert_eq!(original.len(), patched.len());
        let ranges: Vec<std::ops::Range<usize>> = sites
            .iter()
            .map(|s| s.offset..s.offset + s.after.len())
            .collect();
        for (idx, (&b_orig, &b_new)) in original.iter().zip(patched.iter()).enumerate() {
            if !ranges.iter().any(|r| r.contains(&idx)) {
                assert_eq!(
                    b_orig, b_new,
                    "unexpected byte modification outside planned sites at offset {idx:#x}"
                );
            }
        }
    }

    #[test]
    fn pe_x86_64_v1_5_3_analyze_patch_and_serde_roundtrip() {
        let original = synthetic_pe_x86_64();
        let analysis = analyze(&original, None).unwrap();
        assert_eq!(analysis.format, BinaryFormat::Pe);
        assert_eq!(analysis.arch, Arch::X86_64);
        assert_eq!(analysis.profile_id, "pclntab-pe-x86_64");
        assert!(is_pclntab_profile(analysis.profile_id));
        assert_eq!(analysis.status, BinaryStatus::Unpatched);
        assert_eq!(analysis.context_limit, DEFAULT_CONTEXT_LIMIT);
        assert!(analysis.host_entry_recognised);
        assert!(
            analysis
                .host_symbol
                .ends_with("(*CheckpointConfig).SetSessionSummaryPromptOverride")
        );
        assert_eq!(
            analysis.field_offsets,
            FieldOffsets {
                planner: 0x28,
                plan_model: 0x18,
                max_token_limit: 0x24,
                checkpoint: 0x10,
            }
        );

        let json = serde_json::to_string(&analysis).unwrap();
        let decoded: Analysis = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.profile_id, analysis.profile_id);
        assert_eq!(decoded.status, BinaryStatus::Unpatched);
        assert_eq!(decoded.sites, analysis.sites);

        let patched_512 = patch(&original, DEFAULT_CONTEXT_LIMIT).unwrap();
        assert_only_sites_changed(&original, &patched_512.bytes, &analysis.sites);
        let verified_512 = analyze(&patched_512.bytes, None).unwrap();
        assert_eq!(verified_512.status, BinaryStatus::AlreadyPatched);
        assert_eq!(verified_512.context_limit, DEFAULT_CONTEXT_LIMIT);

        let patched_734 = patch(&original, HIGH_CONTEXT_LIMIT).unwrap();
        let verified_734 = analyze(&patched_734.bytes, None).unwrap();
        assert_eq!(verified_734.status, BinaryStatus::AlreadyPatched);
        assert_eq!(verified_734.context_limit, HIGH_CONTEXT_LIMIT);

        assert!(patch(&patched_512.bytes, HIGH_CONTEXT_LIMIT).is_err());
    }

    #[test]
    fn customizations_budget_disp8_preserves_jle_branch_boundary_at_plus_4() {
        let original = synthetic_pe_x86_64();
        let analysis = analyze(&original, Some(DEFAULT_CONTEXT_LIMIT)).unwrap();
        let cust = analysis
            .sites
            .iter()
            .find(|s| s.name == "customizations_budget")
            .expect("customizations_budget site present");
        assert_eq!(cust.after.len(), 9);
        assert_eq!(&cust.after[..4], &[0x66, 0x0f, 0x1f, 0x00]);
        assert_eq!(&cust.after[4..9], &[0xba, 0x00, 0x00, 0x02, 0x00]);
        assert_ne!(cust.after[0], 0x00);
        assert_ne!(cust.after[7], 0x1f);

        let patched = patch(&original, DEFAULT_CONTEXT_LIMIT).unwrap();
        let slice = &patched.bytes[cust.offset..cust.offset + 9];
        assert_eq!(&slice[..4], &[0x66, 0x0f, 0x1f, 0x00]);
        assert_eq!(&slice[4..9], &[0xba, 0x00, 0x00, 0x02, 0x00]);
        assert_eq!(
            u32::from_le_bytes(slice[5..9].try_into().unwrap()),
            CUSTOMIZATIONS_TOKEN_BUDGET
        );
    }

    #[test]
    fn elf_x86_64_v1_4_12_rax_rcx_disp32_and_zero_text_start_resolution() {
        let funcs = build_synthetic_x86_funcs_v1_4_12();
        for include_pcln_va in [true, false] {
            let elf = build_synthetic_elf64(Arch::X86_64, &funcs, true, include_pcln_va);
            let analysis = analyze(&elf, None).unwrap();
            assert_eq!(analysis.format, BinaryFormat::Elf);
            assert_eq!(analysis.arch, Arch::X86_64);
            assert_eq!(analysis.profile_id, "pclntab-elf-x86_64");
            assert_eq!(analysis.go_text_va, 0x0040_1000);
            assert_eq!(analysis.status, BinaryStatus::Unpatched);
            assert_eq!(analysis.field_offsets.checkpoint, 0x18);
            assert!(analysis.sites.iter().any(|s| s.name == "rules_budget"));
            assert!(
                analysis
                    .sites
                    .iter()
                    .any(|s| s.name == "customizations_budget")
            );

            let patched = patch(&elf, MAX_CONTEXT_LIMIT).unwrap();
            assert_only_sites_changed(&elf, &patched.bytes, &analysis.sites);
            let verified = analyze(&patched.bytes, None).unwrap();
            assert_eq!(verified.status, BinaryStatus::AlreadyPatched);
            assert_eq!(verified.context_limit, MAX_CONTEXT_LIMIT);
        }
    }

    #[test]
    fn macho_and_elf_arm64_roundtrip() {
        let macho_funcs = build_synthetic_arm64_funcs(true);
        let macho = build_synthetic_macho_arm64(&macho_funcs);
        let macho_analysis = analyze(&macho, None).unwrap();
        assert_eq!(macho_analysis.format, BinaryFormat::MachO);
        assert_eq!(macho_analysis.arch, Arch::Arm64);
        assert_eq!(macho_analysis.profile_id, "pclntab-macho-arm64");
        assert_eq!(macho_analysis.status, BinaryStatus::Unpatched);
        assert_eq!(
            macho_analysis.field_offsets,
            FieldOffsets {
                planner: 40,
                plan_model: 24,
                max_token_limit: 36,
                checkpoint: 16,
            }
        );

        let macho_patched = patch(&macho, HIGH_CONTEXT_LIMIT).unwrap();
        assert_only_sites_changed(&macho, &macho_patched.bytes, &macho_analysis.sites);
        let macho_verified = analyze(&macho_patched.bytes, None).unwrap();
        assert_eq!(macho_verified.status, BinaryStatus::AlreadyPatched);
        assert_eq!(macho_verified.context_limit, HIGH_CONTEXT_LIMIT);

        let elf_funcs = build_synthetic_arm64_funcs(false);
        let elf = build_synthetic_elf64(Arch::Arm64, &elf_funcs, true, false);
        let elf_analysis = analyze(&elf, None).unwrap();
        assert_eq!(elf_analysis.format, BinaryFormat::Elf);
        assert_eq!(elf_analysis.arch, Arch::Arm64);
        assert_eq!(elf_analysis.profile_id, "pclntab-elf-arm64");
        assert_eq!(elf_analysis.status, BinaryStatus::Unpatched);

        let elf_patched = patch(&elf, DEFAULT_CONTEXT_LIMIT).unwrap();
        assert_only_sites_changed(&elf, &elf_patched.bytes, &elf_analysis.sites);
        let elf_verified = analyze(&elf_patched.bytes, None).unwrap();
        assert_eq!(elf_verified.status, BinaryStatus::AlreadyPatched);
        assert_eq!(elf_verified.context_limit, DEFAULT_CONTEXT_LIMIT);
    }

    #[test]
    fn external_caller_switches_host_or_rejects_when_all_referenced() {
        let mut pe = synthetic_pe_x86_64();
        let initial = analyze(&pe, None).unwrap();
        let image = BinaryImage::parse(&pe).unwrap();
        let resolved = locate_and_resolve(&image).unwrap();
        let first_host_va = resolved.host.va_start;

        let stub_foff = resolved.host.va_end;
        let caller_file_off = image.va_to_file(stub_foff + 0x60).unwrap();
        let caller_va = stub_foff + 0x60;
        let rel = i32::try_from(i128::from(first_host_va) - (i128::from(caller_va) + 5)).unwrap();
        pe[caller_file_off] = 0xe8;
        pe[caller_file_off + 1..caller_file_off + 5].copy_from_slice(&rel.to_le_bytes());

        let switched = analyze(&pe, None).unwrap();
        assert_ne!(switched.host_symbol, initial.host_symbol);
        assert!(
            switched
                .host_symbol
                .ends_with("(*CheckpointConfig).SetContextWindow")
        );

        let resolved2 = locate_and_resolve(&BinaryImage::parse(&pe).unwrap()).unwrap();
        let second_host_va = resolved2.host.va_start;
        let caller2_va = caller_va + 0x10;
        let caller2_foff = BinaryImage::parse(&pe)
            .unwrap()
            .va_to_file(caller2_va)
            .unwrap();
        let rel2 =
            i32::try_from(i128::from(second_host_va) - (i128::from(caller2_va) + 5)).unwrap();
        pe[caller2_foff] = 0xe8;
        pe[caller2_foff + 1..caller2_foff + 5].copy_from_slice(&rel2.to_le_bytes());

        assert!(analyze(&pe, None).is_err());
    }

    #[test]
    fn stored_function_pointer_in_rdata_rejects_host() {
        let mut pe = synthetic_pe_x86_64();
        let image = BinaryImage::parse(&pe).unwrap();
        let resolved = locate_and_resolve(&image).unwrap();
        let first_va = resolved.host.va_start;
        let rdata_seg = image.segments.iter().find(|s| s.name == ".rdata").unwrap();
        let ptr_slot = rdata_seg.raw_ptr + 0x20;
        pe[ptr_slot..ptr_slot + 8].copy_from_slice(&first_va.to_le_bytes());

        let switched = analyze(&pe, None).unwrap();
        assert!(
            switched
                .host_symbol
                .ends_with("(*CheckpointConfig).SetContextWindow")
        );

        let second_va = locate_and_resolve(&BinaryImage::parse(&pe).unwrap())
            .unwrap()
            .host
            .va_start;
        pe[ptr_slot + 8..ptr_slot + 16].copy_from_slice(&second_va.to_le_bytes());
        assert!(analyze(&pe, None).is_err());
    }

    #[test]
    fn modified_checkpoint_needed_and_partial_trampoline_are_rejected() {
        let mut pe = synthetic_pe_x86_64();
        let image = BinaryImage::parse(&pe).unwrap();
        let resolved = locate_and_resolve(&image).unwrap();
        let (cn_off, _) = func_slice(&image, &resolved.checkpoint_needed).unwrap();
        pe[cn_off] = 0xc3;

        let cn_analysis = analyze(&pe, None).unwrap();
        assert_eq!(cn_analysis.status, BinaryStatus::UnknownOrPartial);
        assert!(patch(&pe, DEFAULT_CONTEXT_LIMIT).is_err());

        let clean = synthetic_pe_x86_64();
        let patched = patch(&clean, DEFAULT_CONTEXT_LIMIT).unwrap();
        let tramp_site = analyze(&clean, None)
            .unwrap()
            .sites
            .into_iter()
            .find(|s| s.name == "trampolineHost_trampoline")
            .unwrap();

        let mut corrupted_patched = patched.bytes.clone();
        corrupted_patched[tramp_site.offset + 10] ^= 0xff;
        let corr_analysis = analyze(&corrupted_patched, None).unwrap();
        assert_eq!(corr_analysis.status, BinaryStatus::UnknownOrPartial);
        assert!(patch(&corrupted_patched, DEFAULT_CONTEXT_LIMIT).is_err());

        let mut partial_unpatched = clean;
        partial_unpatched[tramp_site.offset..tramp_site.offset + 12]
            .copy_from_slice(&tramp_site.after[..12]);
        let part_analysis = analyze(&partial_unpatched, None).unwrap();
        assert_eq!(part_analysis.status, BinaryStatus::UnknownOrPartial);
        assert!(patch(&partial_unpatched, DEFAULT_CONTEXT_LIMIT).is_err());
    }

    #[test]
    fn context_limit_bounds_and_malformed_containers_never_panic() {
        for invalid in [
            0,
            1,
            DEFAULT_256K_TOKEN_LIMIT,
            MAX_CONTEXT_LIMIT + 1,
            u32::MAX,
        ] {
            assert!(validate_context_limit(invalid).is_err());
            let pe = synthetic_pe_x86_64();
            assert!(analyze(&pe, Some(invalid)).is_err());
            assert!(patch(&pe, invalid).is_err());
        }
        assert_eq!(
            validate_context_limit(MIN_CONTEXT_LIMIT).unwrap(),
            MIN_CONTEXT_LIMIT
        );
        assert_eq!(
            validate_context_limit(MAX_CONTEXT_LIMIT).unwrap(),
            MAX_CONTEXT_LIMIT
        );

        let pe = synthetic_pe_x86_64();
        let elf = build_synthetic_elf64(
            Arch::X86_64,
            &build_synthetic_x86_funcs_v1_4_12(),
            true,
            true,
        );
        let macho = build_synthetic_macho_arm64(&build_synthetic_arm64_funcs(true));

        for sample in [&pe, &elf, &macho] {
            for cut in [0, 1, 2, 3, 4, 15, 31, 32, 63, 64, 128, 255, 512, 1024, 4097] {
                if cut < sample.len() {
                    assert!(analyze(&sample[..cut], None).is_err());
                }
            }
        }

        let fat_header = [0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 2];
        assert!(analyze(&fat_header, None).is_err());
        assert_eq!(supported_profiles().len(), 4);
        assert!(!is_pclntab_profile("windows-x64-cli-1.4.10"));
    }

    #[test]
    fn arm64_external_branch_and_nop_fill_safety_checks() {
        let funcs = build_synthetic_arm64_funcs(true);
        let mut macho = build_synthetic_macho_arm64(&funcs);
        let image = BinaryImage::parse(&macho).unwrap();
        let resolved = locate_and_resolve(&image).unwrap();
        let first_va = resolved.host.va_start;

        let caller_va = resolved.host.va_end + 0x60;
        let caller_foff = image.va_to_file(caller_va).unwrap();
        let word_disp = ((i128::from(first_va) - i128::from(caller_va)) / 4) as i32;
        let bl_insn = 0x9400_0000u32 | ((word_disp as u32) & 0x03ff_ffff);
        macho[caller_foff..caller_foff + 4].copy_from_slice(&bl_insn.to_le_bytes());

        let switched = analyze(&macho, None).unwrap();
        assert!(
            switched
                .host_symbol
                .ends_with("(*CheckpointConfig).SetContextWindow")
        );

        let image2 = BinaryImage::parse(&macho).unwrap();
        let resolved2 = locate_and_resolve(&image2).unwrap();
        let (host2_foff, _) = func_slice(&image2, &resolved2.host).unwrap();
        macho[host2_foff + 12..host2_foff + 16].copy_from_slice(&0xd503_201fu32.to_le_bytes());

        let nop_analysis = analyze(&macho, None).unwrap();
        assert!(!nop_analysis.host_entry_recognised);
        assert_eq!(nop_analysis.status, BinaryStatus::UnknownOrPartial);
        assert!(patch(&macho, DEFAULT_CONTEXT_LIMIT).is_err());
    }

    #[test]
    fn checkpoint_needed_supports_moved_package_and_rejects_ambiguity() {
        use super::symbols::SYM_CHECKPOINT_NEEDED_NEW;

        let mut moved_funcs = build_synthetic_x86_funcs_v1_5_3();
        let cn = moved_funcs
            .iter_mut()
            .find(|f| f.name == SYM_CHECKPOINT_NEEDED)
            .expect("synthetic fixture includes checkpointNeeded");
        cn.name = SYM_CHECKPOINT_NEEDED_NEW.to_owned();
        let moved_bin = build_synthetic_elf64(Arch::X86_64, &moved_funcs, false, true);

        let before = analyze(&moved_bin, None).unwrap();
        assert_eq!(before.status, BinaryStatus::Unpatched);
        let patched = patch(&moved_bin, DEFAULT_CONTEXT_LIMIT).unwrap();
        let after = analyze(&patched.bytes, Some(DEFAULT_CONTEXT_LIMIT)).unwrap();
        assert_eq!(after.status, BinaryStatus::AlreadyPatched);

        let mut dup_funcs = build_synthetic_x86_funcs_v1_5_3();
        let cn_code = dup_funcs
            .iter()
            .find(|f| f.name == SYM_CHECKPOINT_NEEDED)
            .expect("synthetic fixture includes checkpointNeeded")
            .code
            .clone();
        dup_funcs.push(SyntheticFunc {
            name: SYM_CHECKPOINT_NEEDED_NEW.to_owned(),
            code: cn_code,
        });
        let dup_bin = build_synthetic_elf64(Arch::X86_64, &dup_funcs, false, true);
        let err = analyze(&dup_bin, None).unwrap_err();
        assert!(
            err.to_string().contains("ambiguous"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn skill_limit_supports_workflow_spec_from_parsed_and_rejects_ambiguity() {
        use super::symbols::SYM_WORKFLOW_SPEC_FROM_PARSED;

        // 1. x86_64: convertSkillPath exists without 24KB immediate, workflowSpecFromParsed holds it
        let mut delegated_funcs = build_synthetic_x86_funcs_v1_5_3();
        let cs = delegated_funcs
            .iter_mut()
            .find(|f| f.name == SYM_CONVERT_SKILL_PATH)
            .expect("synthetic fixture includes convertSkillPath");
        let skill_code = cs.code.clone();
        let mut wrapper_code = vec![0xccu8; 0x30];
        wrapper_code[..8].copy_from_slice(&[0x49, 0x3b, 0x66, 0x10, 0x76, 0x10, 0x31, 0xc0]);
        wrapper_code[8] = 0xc3;
        cs.code = wrapper_code;
        delegated_funcs.insert(
            9,
            SyntheticFunc {
                name: SYM_WORKFLOW_SPEC_FROM_PARSED.to_owned(),
                code: skill_code.clone(),
            },
        );

        let delegated_bin = build_synthetic_elf64(Arch::X86_64, &delegated_funcs, false, true);
        let before = analyze(&delegated_bin, None).unwrap();
        assert_eq!(before.status, BinaryStatus::Unpatched);
        assert!(
            before
                .sites
                .iter()
                .any(|s| s.name == "workflowSpecFromParsed")
        );
        assert!(!before.sites.iter().any(|s| s.name == "convertSkillPath"));
        let patched = patch(&delegated_bin, DEFAULT_CONTEXT_LIMIT).unwrap();
        assert_only_sites_changed(&delegated_bin, &patched.bytes, &before.sites);
        let after = analyze(&patched.bytes, None).unwrap();
        assert_eq!(after.status, BinaryStatus::AlreadyPatched);
        assert_eq!(after.context_limit, DEFAULT_CONTEXT_LIMIT);

        // 2. x86_64: both convertSkillPath and workflowSpecFromParsed contain 24KB immediate -> reject
        let mut dup_funcs = build_synthetic_x86_funcs_v1_5_3();
        dup_funcs.insert(
            9,
            SyntheticFunc {
                name: SYM_WORKFLOW_SPEC_FROM_PARSED.to_owned(),
                code: skill_code,
            },
        );
        let dup_bin = build_synthetic_elf64(Arch::X86_64, &dup_funcs, false, true);
        let err = analyze(&dup_bin, None).unwrap_err();
        assert!(
            err.to_string().contains("ambiguous"),
            "unexpected error: {err:#}"
        );

        // 3. x86_64: neither contains 24KB immediate -> reject
        let mut missing_funcs = build_synthetic_x86_funcs_v1_5_3();
        let cs_empty = missing_funcs
            .iter_mut()
            .find(|f| f.name == SYM_CONVERT_SKILL_PATH)
            .unwrap();
        cs_empty.code = vec![0xc3; 0x30];
        let missing_bin = build_synthetic_elf64(Arch::X86_64, &missing_funcs, false, true);
        let err_missing = analyze(&missing_bin, None).unwrap_err();
        assert!(
            err_missing.to_string().contains("found 0"),
            "unexpected error: {err_missing:#}"
        );

        // 4. arm64: convertSkillPath delegates to workflowSpecFromParsed
        let mut arm_funcs = build_synthetic_arm64_funcs(true);
        let arm_cs = arm_funcs
            .iter_mut()
            .find(|f| f.name == SYM_CONVERT_SKILL_PATH)
            .expect("arm64 fixture includes convertSkillPath");
        let arm_skill_code = arm_cs.code.clone();
        arm_cs.code = encode_arm64_words(&[0xd65f_03c0; 8]);
        arm_funcs.insert(
            9,
            SyntheticFunc {
                name: SYM_WORKFLOW_SPEC_FROM_PARSED.to_owned(),
                code: arm_skill_code,
            },
        );
        let arm_bin = build_synthetic_macho_arm64(&arm_funcs);
        let arm_before = analyze(&arm_bin, None).unwrap();
        assert_eq!(arm_before.status, BinaryStatus::Unpatched);
        assert!(
            arm_before
                .sites
                .iter()
                .any(|s| s.name == "workflowSpecFromParsed")
        );
        let arm_patched = patch(&arm_bin, HIGH_CONTEXT_LIMIT).unwrap();
        assert_only_sites_changed(&arm_bin, &arm_patched.bytes, &arm_before.sites);
        let arm_after = analyze(&arm_patched.bytes, None).unwrap();
        assert_eq!(arm_after.status, BinaryStatus::AlreadyPatched);
        assert_eq!(arm_after.context_limit, HIGH_CONTEXT_LIMIT);
    }
}
