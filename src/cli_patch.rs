//! Patches for the inspected PE/AMD64 Antigravity CLI build.
//!
//! The caller must select the exact SHA-256 profile before calling this module.
//! Every address and instruction is checked again here before any output is built.

use anyhow::{Context, Result, ensure};

use crate::{ContextSize, PatchResult};

const IMAGE_BASE: u64 = 0x1_4000_0000;
const CHOICE_OFFSET: usize = 0x0327_84e0;
const CHOICE_ADDRESS: u64 = 0x1_4327_8ee0;
const CHOICE_PROLOGUE: &[u8] = &[0x49, 0x3b, 0x66, 0x10, 0x76, 0x27, 0x55, 0x48, 0x89, 0xe5];

#[derive(Clone, Copy)]
struct InstructionPatch {
    name: &'static str,
    offset: usize,
    address: u64,
    before: &'static [u8],
    after: &'static [u8],
}

const PATCHES: &[InstructionPatch] = &[
    InstructionPatch {
        name: "Enable the CLI context-window selector",
        offset: 0x034b_1b80,
        address: 0x1_434b_2580,
        before: &[0x49, 0x89, 0xe4],
        after: &[0xb0, 0x01, 0xc3],
    },
    InstructionPatch {
        name: "Use the selected context window for every model",
        offset: 0x0327_8520,
        address: 0x1_4327_8f20,
        before: &[0x4c, 0x8d, 0x64, 0x24, 0x80],
        after: &[0xe9, 0xbb, 0xff, 0xff, 0xff],
    },
    InstructionPatch {
        name: "Remove the local 256,000-token compaction ceiling",
        offset: 0x0165_2008,
        address: 0x1_4165_2a08,
        before: &[0xbe, 0x00, 0xe8, 0x03, 0x00, 0x0f, 0x42, 0xf2],
        after: &[0x89, 0xd6, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90],
    },
];

/// Build an entirely checked copy of the supported CLI executable.
///
/// Custom menu entries are currently implemented for the desktop App only. The
/// CLI has a native, compiled preset parser, so accepting arbitrary labels here
/// without a separate validated implementation would give misleading results.
pub fn patch(original: &[u8], contexts: &[ContextSize]) -> Result<PatchResult> {
    ensure!(
        contexts.is_empty(),
        "custom context lengths are currently supported for the desktop App only; \
         the CLI patch retains its native 256K/512K/900K presets"
    );
    let text = TextSection::parse(original)?;
    ensure!(text.image_base == IMAGE_BASE, "unexpected CLI image base");
    ensure!(
        text.raw_offset == 0x600 && text.rva == 0x1000,
        "unexpected CLI executable-section mapping"
    );
    ensure!(
        bytes(original, CHOICE_OFFSET, CHOICE_PROLOGUE.len())? == CHOICE_PROLOGUE,
        "ContextWindowChoice entry does not match the inspected CLI build"
    );
    ensure!(
        text.address(CHOICE_OFFSET, CHOICE_PROLOGUE.len())? == CHOICE_ADDRESS,
        "ContextWindowChoice PE address mismatch"
    );
    let jump = PATCHES[1];
    let displacement = i32::from_le_bytes(jump.after[1..5].try_into().unwrap());
    let destination = jump.address as i128 + jump.after.len() as i128 + displacement as i128;
    ensure!(
        jump.after[0] == 0xe9 && destination == CHOICE_ADDRESS as i128,
        "CLI tail-jump destination mismatch"
    );
    apply_checked(original, &text, PATCHES)
}

fn apply_checked(
    original: &[u8],
    text: &TextSection,
    patches: &[InstructionPatch],
) -> Result<PatchResult> {
    // Validate all patches before cloning or changing even a single byte.
    for (index, patch) in patches.iter().enumerate() {
        ensure!(
            !patch.before.is_empty() && patch.before.len() == patch.after.len(),
            "invalid instruction replacement length"
        );
        ensure!(
            text.address(patch.offset, patch.before.len())? == patch.address,
            "PE address mismatch for {}",
            patch.name
        );
        ensure!(
            bytes(original, patch.offset, patch.before.len())? == patch.before,
            "original instructions do not match: {}",
            patch.name
        );
        let end = patch
            .offset
            .checked_add(patch.before.len())
            .context("patch range overflow")?;
        for previous in &patches[..index] {
            let previous_end = previous
                .offset
                .checked_add(previous.before.len())
                .context("patch range overflow")?;
            ensure!(
                end <= previous.offset || previous_end <= patch.offset,
                "overlapping instruction replacements"
            );
        }
    }
    let mut output = original.to_vec();
    for patch in patches {
        output[patch.offset..patch.offset + patch.after.len()].copy_from_slice(patch.after);
    }
    Ok(PatchResult {
        bytes: output,
        changes: patches.iter().map(|patch| patch.name.to_owned()).collect(),
    })
}

#[derive(Debug)]
struct TextSection {
    image_base: u64,
    rva: u32,
    raw_offset: usize,
    raw_size: usize,
}

impl TextSection {
    fn parse(data: &[u8]) -> Result<Self> {
        ensure!(
            bytes(data, 0, 2)? == b"MZ",
            "expected a Windows PE executable"
        );
        let pe = u32_at(data, 0x3c)? as usize;
        ensure!(bytes(data, pe, 4)? == b"PE\0\0", "invalid PE signature");
        ensure!(
            u16_at(data, pe + 4)? == 0x8664,
            "expected an AMD64 executable"
        );
        let sections = usize::from(u16_at(data, pe + 6)?);
        ensure!((1..=96).contains(&sections), "invalid PE section count");
        let optional_size = usize::from(u16_at(data, pe + 20)?);
        ensure!(optional_size >= 0x70, "truncated PE optional header");
        let optional = pe.checked_add(24).context("PE header overflow")?;
        bytes(data, optional, optional_size)?;
        ensure!(
            u16_at(data, optional)? == 0x20b,
            "expected a PE32+ executable"
        );
        let image_base = u64::from_le_bytes(bytes(data, optional + 24, 8)?.try_into().unwrap());
        let table = optional
            .checked_add(optional_size)
            .context("PE section table overflow")?;
        bytes(
            data,
            table,
            sections
                .checked_mul(40)
                .context("PE section count overflow")?,
        )?;
        let mut found = None;
        for index in 0..sections {
            let section = table + index * 40;
            if bytes(data, section, 8)? != b".text\0\0\0" {
                continue;
            }
            ensure!(found.is_none(), "ambiguous PE executable sections");
            let rva = u32_at(data, section + 12)?;
            let raw_size = u32_at(data, section + 16)? as usize;
            let raw_offset = u32_at(data, section + 20)? as usize;
            let flags = u32_at(data, section + 36)?;
            ensure!(flags & 0x2000_0000 != 0, ".text is not executable");
            ensure!(raw_size > 0, "empty PE executable section");
            bytes(data, raw_offset, raw_size)?;
            found = Some(Self {
                image_base,
                rva,
                raw_offset,
                raw_size,
            });
        }
        found.context("PE executable section was not found")
    }

    fn address(&self, offset: usize, length: usize) -> Result<u64> {
        let end = offset
            .checked_add(length)
            .context("instruction range overflow")?;
        let text_end = self
            .raw_offset
            .checked_add(self.raw_size)
            .context("PE section overflow")?;
        ensure!(
            offset >= self.raw_offset && end <= text_end,
            "instruction replacement lies outside executable .text"
        );
        self.image_base
            .checked_add(u64::from(self.rva))
            .and_then(|base| base.checked_add((offset - self.raw_offset) as u64))
            .context("PE virtual address overflow")
    }
}

fn bytes(data: &[u8], offset: usize, length: usize) -> Result<&[u8]> {
    let end = offset
        .checked_add(length)
        .context("binary range overflow")?;
    data.get(offset..end).context("truncated executable")
}

fn u16_at(data: &[u8], offset: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(
        bytes(data, offset, 2)?.try_into().unwrap(),
    ))
}

fn u32_at(data: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        bytes(data, offset, 4)?.try_into().unwrap(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_pe() -> Vec<u8> {
        let mut data = vec![0; 0x400];
        data[..2].copy_from_slice(b"MZ");
        data[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        data[0x80..0x84].copy_from_slice(b"PE\0\0");
        data[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        data[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        data[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
        data[0x98..0x9a].copy_from_slice(&0x20bu16.to_le_bytes());
        data[0xb0..0xb8].copy_from_slice(&IMAGE_BASE.to_le_bytes());
        let section = 0x188;
        data[section..section + 8].copy_from_slice(b".text\0\0\0");
        data[section + 12..section + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        data[section + 16..section + 20].copy_from_slice(&0x200u32.to_le_bytes());
        data[section + 20..section + 24].copy_from_slice(&0x200u32.to_le_bytes());
        data[section + 36..section + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
        data[0x220..0x223].copy_from_slice(&[0x49, 0x89, 0xe4]);
        data[0x230..0x233].copy_from_slice(&[0x49, 0x89, 0xe4]);
        data
    }

    const SMALL_PATCHES: &[InstructionPatch] = &[
        InstructionPatch {
            name: "first",
            offset: 0x220,
            address: IMAGE_BASE + 0x1020,
            before: &[0x49, 0x89, 0xe4],
            after: &[0xb0, 1, 0xc3],
        },
        InstructionPatch {
            name: "second",
            offset: 0x230,
            address: IMAGE_BASE + 0x1030,
            before: &[0x49, 0x89, 0xe4],
            after: &[0xb0, 1, 0xc3],
        },
    ];

    #[test]
    fn instruction_plan_changes_only_validated_ranges() {
        let original = synthetic_pe();
        let section = TextSection::parse(&original).unwrap();
        let output = apply_checked(&original, &section, SMALL_PATCHES).unwrap();
        assert_eq!(output.bytes.len(), original.len());
        for (offset, (before, after)) in original.iter().zip(output.bytes.iter()).enumerate() {
            if ![0x220..0x223, 0x230..0x233]
                .iter()
                .any(|range| range.contains(&offset))
            {
                assert_eq!(before, after, "unexpected change at {offset:#x}");
            }
        }
        assert_eq!(&output.bytes[0x220..0x223], &[0xb0, 1, 0xc3]);
        assert_eq!(output.changes, ["first", "second"]);
    }

    #[test]
    fn one_mismatched_instruction_rejects_the_entire_plan() {
        let mut original = synthetic_pe();
        original[0x232] = 0;
        let saved = original.clone();
        let section = TextSection::parse(&original).unwrap();
        assert!(apply_checked(&original, &section, SMALL_PATCHES).is_err());
        assert_eq!(original, saved);
    }

    #[test]
    fn file_offsets_are_not_virtual_addresses() {
        let original = synthetic_pe();
        let section = TextSection::parse(&original).unwrap();
        let wrong = [InstructionPatch {
            address: 0x220,
            ..SMALL_PATCHES[0]
        }];
        assert!(apply_checked(&original, &section, &wrong).is_err());
    }

    #[test]
    fn invalid_or_truncated_executables_are_rejected_without_panicking() {
        let original = synthetic_pe();
        for end in [0, 1, 2, 0x3f, 0x80, 0x98, 0x100, 0x1af, 0x3ff] {
            assert!(TextSection::parse(&original[..end]).is_err());
        }
        let mut wrong_arch = original.clone();
        wrong_arch[0x84..0x86].copy_from_slice(&0xaa64u16.to_le_bytes());
        assert!(TextSection::parse(&wrong_arch).is_err());
        let mut non_executable = original;
        non_executable[0x188 + 36..0x188 + 40].copy_from_slice(&0x4000_0040u32.to_le_bytes());
        assert!(TextSection::parse(&non_executable).is_err());
    }

    #[test]
    fn invalid_ranges_and_overlapping_patches_are_rejected() {
        let original = synthetic_pe();
        let section = TextSection::parse(&original).unwrap();
        let outside = [InstructionPatch {
            offset: 0x100,
            ..SMALL_PATCHES[0]
        }];
        assert!(apply_checked(&original, &section, &outside).is_err());
        let duplicate = [SMALL_PATCHES[0], SMALL_PATCHES[0]];
        assert!(apply_checked(&original, &section, &duplicate).is_err());
        assert!(section.address(usize::MAX, 4).is_err());
    }

    #[test]
    fn known_tail_jump_resolves_to_context_window_choice() {
        let jump = PATCHES[1];
        let displacement = i32::from_le_bytes(jump.after[1..5].try_into().unwrap());
        assert_eq!(
            jump.address as i128 + 5 + displacement as i128,
            CHOICE_ADDRESS as i128
        );
    }

    #[test]
    fn custom_cli_windows_are_rejected_instead_of_silently_ignored() {
        let error = patch(&[], &[ContextSize { tokens: 750_000 }]).unwrap_err();
        assert!(error.to_string().contains("desktop App only"));
    }
}
