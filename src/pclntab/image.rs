//! Executable container and segment parsers for PE32+, ELF64, and thin ARM64 Mach-O.

use anyhow::{Context, Result, bail, ensure};

use super::{Arch, BinaryFormat};

#[derive(Clone, Debug)]
pub(crate) struct Segment {
    pub name: String,
    pub va: u64,
    pub vsize: u64,
    pub raw_ptr: usize,
    pub raw_size: usize,
    pub is_exec: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct BinaryImage<'a> {
    pub data: &'a [u8],
    pub format: BinaryFormat,
    pub arch: Arch,
    pub segments: Vec<Segment>,
}

pub(crate) fn slice_at(data: &[u8], offset: usize, len: usize) -> Result<&[u8]> {
    let end = offset.checked_add(len).context("binary offset overflow")?;
    data.get(offset..end)
        .context("unexpected end of binary image")
}

pub(crate) fn u16_le(data: &[u8], offset: usize) -> Result<u16> {
    let bytes: [u8; 2] = slice_at(data, offset, 2)?.try_into()?;
    Ok(u16::from_le_bytes(bytes))
}

pub(crate) fn u32_le(data: &[u8], offset: usize) -> Result<u32> {
    let bytes: [u8; 4] = slice_at(data, offset, 4)?.try_into()?;
    Ok(u32::from_le_bytes(bytes))
}

pub(crate) fn u64_le(data: &[u8], offset: usize) -> Result<u64> {
    let bytes: [u8; 8] = slice_at(data, offset, 8)?.try_into()?;
    Ok(u64::from_le_bytes(bytes))
}

/// Fast subslice search using a lead-byte scan via `Iterator::position`.
pub(crate) fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    let (&first, rest) = needle.split_first()?;
    if haystack.len() < needle.len() {
        return None;
    }
    let last_start = haystack.len() - needle.len();
    let mut offset = 0;
    while offset <= last_start {
        let rel = haystack[offset..=last_start]
            .iter()
            .position(|&b| b == first)?;
        let idx = offset + rel;
        if haystack[idx + 1..idx + needle.len()] == *rest {
            return Some(idx);
        }
        offset = idx + 1;
    }
    None
}

pub(crate) fn find_all_subslices(haystack: &[u8], needle: &[u8]) -> Vec<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return Vec::new();
    }
    let mut hits = Vec::new();
    let mut cursor = 0;
    while cursor + needle.len() <= haystack.len() {
        let Some(rel) = find_subslice(&haystack[cursor..], needle) else {
            break;
        };
        let idx = cursor + rel;
        hits.push(idx);
        cursor = idx + 1;
    }
    hits
}

impl<'a> BinaryImage<'a> {
    pub(crate) fn parse(data: &'a [u8]) -> Result<Self> {
        ensure!(data.len() >= 2, "truncated or empty executable");
        if &data[..2] == b"MZ" {
            return Self::parse_pe(data);
        }
        if data.len() >= 4 {
            if &data[..4] == b"\x7fELF" {
                return Self::parse_elf(data);
            }
            if data[..4] == [0xcf, 0xfa, 0xed, 0xfe] {
                return Self::parse_macho(data);
            }
            if data[..4] == [0xca, 0xfe, 0xba, 0xbe] || data[..4] == [0xbe, 0xba, 0xfe, 0xca] {
                bail!(
                    "Mach-O universal binaries are not supported directly; pass a thin ARM64 binary"
                );
            }
        }
        bail!("unrecognised binary format (expected PE32+, ELF64, or ARM64 Mach-O)")
    }

    fn parse_pe(data: &'a [u8]) -> Result<Self> {
        let e_lfanew = usize::try_from(u32_le(data, 0x3c)?).context("PE e_lfanew overflow")?;
        ensure!(
            slice_at(data, e_lfanew, 4)? == b"PE\0\0",
            "invalid PE signature"
        );
        let machine_off = e_lfanew.checked_add(4).context("PE header overflow")?;
        let arch = match u16_le(data, machine_off)? {
            0x8664 => Arch::X86_64,
            0xaa64 => Arch::Arm64,
            other => bail!("unsupported PE machine type: {other:#06x}"),
        };
        let num_sections = usize::from(u16_le(
            data,
            e_lfanew.checked_add(6).context("PE header overflow")?,
        )?);
        ensure!(
            (1..=128).contains(&num_sections),
            "invalid PE section count: {num_sections}"
        );
        let opt_hdr_size = usize::from(u16_le(
            data,
            e_lfanew.checked_add(20).context("PE header overflow")?,
        )?);
        ensure!(
            opt_hdr_size >= 0x70,
            "truncated PE optional header: {opt_hdr_size:#x}"
        );
        let opt_off = e_lfanew.checked_add(24).context("PE header overflow")?;
        slice_at(data, opt_off, opt_hdr_size)?;
        ensure!(
            u16_le(data, opt_off)? == 0x20b,
            "expected a PE32+ executable"
        );
        let image_base = u64_le(data, opt_off + 24)?;

        let sec_table = opt_off
            .checked_add(opt_hdr_size)
            .context("PE section table overflow")?;
        let sec_table_bytes = num_sections
            .checked_mul(40)
            .context("PE section table size overflow")?;
        slice_at(data, sec_table, sec_table_bytes)?;

        let mut segments = Vec::with_capacity(num_sections);
        for index in 0..num_sections {
            let s = sec_table + index * 40;
            let raw_name = slice_at(data, s, 8)?;
            let name_len = raw_name
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(raw_name.len());
            let name = String::from_utf8_lossy(&raw_name[..name_len]).into_owned();
            let vsize_raw = u64::from(u32_le(data, s + 8)?);
            let rva = u64::from(u32_le(data, s + 12)?);
            let raw_size =
                usize::try_from(u32_le(data, s + 16)?).context("PE raw_size overflow")?;
            let raw_ptr = usize::try_from(u32_le(data, s + 20)?).context("PE raw_ptr overflow")?;
            let chars = u32_le(data, s + 36)?;

            let raw_end = raw_ptr
                .checked_add(raw_size)
                .context("PE section raw range overflow")?;
            ensure!(
                raw_end <= data.len(),
                "PE section {name:?} exceeds executable size"
            );

            let va = image_base
                .checked_add(rva)
                .context("PE section virtual address overflow")?;
            let vsize = vsize_raw.max(raw_size as u64);
            let is_exec = (chars & 0x2000_0000 != 0) || name == ".text";

            segments.push(Segment {
                name,
                va,
                vsize,
                raw_ptr,
                raw_size,
                is_exec,
            });
        }

        ensure!(
            segments.iter().any(|seg| seg.is_exec && seg.raw_size > 0),
            "PE executable contains no non-empty executable section"
        );

        Ok(Self {
            data,
            format: BinaryFormat::Pe,
            arch,
            segments,
        })
    }

    fn parse_elf(data: &'a [u8]) -> Result<Self> {
        ensure!(data.len() >= 64, "truncated ELF64 header");
        ensure!(data[4] == 2, "expected a 64-bit ELF executable");
        ensure!(data[5] == 1, "expected a little-endian ELF executable");

        let arch = match u16_le(data, 18)? {
            0x3e => Arch::X86_64,
            0xb7 => Arch::Arm64,
            other => bail!("unsupported ELF e_machine: {other:#06x}"),
        };

        let e_phoff = usize::try_from(u64_le(data, 32)?).context("ELF e_phoff overflow")?;
        let e_phentsize = usize::from(u16_le(data, 54)?);
        ensure!(
            e_phentsize >= 56,
            "truncated ELF64 program header entry size: {e_phentsize}"
        );
        let e_phnum = usize::from(u16_le(data, 56)?);
        ensure!(
            (1..=256).contains(&e_phnum),
            "invalid ELF program header count: {e_phnum}"
        );

        let ph_table_bytes = e_phnum
            .checked_mul(e_phentsize)
            .context("ELF program header table overflow")?;
        slice_at(data, e_phoff, ph_table_bytes)?;

        let mut segments = Vec::new();
        for index in 0..e_phnum {
            let ph = e_phoff + index * e_phentsize;
            let p_type = u32_le(data, ph)?;
            if p_type != 1 {
                continue;
            }
            let p_flags = u32_le(data, ph + 4)?;
            let raw_ptr =
                usize::try_from(u64_le(data, ph + 8)?).context("ELF p_offset overflow")?;
            let va = u64_le(data, ph + 16)?;
            let p_filesz = u64_le(data, ph + 32)?;
            let vsize = u64_le(data, ph + 40)?;
            ensure!(p_filesz <= vsize, "ELF PT_LOAD p_filesz exceeds p_memsz");
            let raw_size = usize::try_from(p_filesz).context("ELF p_filesz overflow")?;
            let raw_end = raw_ptr
                .checked_add(raw_size)
                .context("ELF PT_LOAD range overflow")?;
            ensure!(
                raw_end <= data.len(),
                "ELF PT_LOAD segment exceeds executable size"
            );
            let is_exec = (p_flags & 1) != 0;
            segments.push(Segment {
                name: format!("PT_LOAD[{index}]"),
                va,
                vsize,
                raw_ptr,
                raw_size,
                is_exec,
            });
        }

        ensure!(
            segments.iter().any(|seg| seg.is_exec && seg.raw_size > 0),
            "ELF executable contains no non-empty executable PT_LOAD segment"
        );

        Ok(Self {
            data,
            format: BinaryFormat::Elf,
            arch,
            segments,
        })
    }

    fn parse_macho(data: &'a [u8]) -> Result<Self> {
        ensure!(data.len() >= 32, "truncated Mach-O 64-bit header");
        let cpu = u32_le(data, 4)?;
        ensure!(
            cpu == 0x0100_000c,
            "unsupported Mach-O CPU type: {cpu:#010x} (expected ARM64)"
        );
        let ncmds = usize::try_from(u32_le(data, 16)?).context("Mach-O ncmds overflow")?;
        ensure!(
            ncmds <= 4096,
            "excessive Mach-O load command count: {ncmds}"
        );
        let sizeofcmds =
            usize::try_from(u32_le(data, 20)?).context("Mach-O sizeofcmds overflow")?;
        let cmds_end = 32usize
            .checked_add(sizeofcmds)
            .context("Mach-O load command table overflow")?;
        ensure!(
            cmds_end <= data.len(),
            "Mach-O load commands exceed executable size"
        );

        let mut segments = Vec::new();
        let mut off = 32usize;
        for _ in 0..ncmds {
            let hdr_end = off
                .checked_add(8)
                .context("Mach-O command offset overflow")?;
            ensure!(hdr_end <= cmds_end, "truncated Mach-O load command header");
            let cmd = u32_le(data, off)?;
            let cmdsize =
                usize::try_from(u32_le(data, off + 4)?).context("Mach-O cmdsize overflow")?;
            ensure!(cmdsize >= 8, "invalid Mach-O load command size: {cmdsize}");
            let next_off = off
                .checked_add(cmdsize)
                .context("Mach-O command size overflow")?;
            ensure!(
                next_off <= cmds_end,
                "Mach-O load command exceeds sizeofcmds"
            );

            if cmd == 0x19 {
                ensure!(cmdsize >= 72, "truncated Mach-O LC_SEGMENT_64 command");
                let raw_name = slice_at(data, off + 8, 16)?;
                let name_len = raw_name
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(raw_name.len());
                let name = String::from_utf8_lossy(&raw_name[..name_len]).into_owned();
                let va = u64_le(data, off + 24)?;
                let vsize_raw = u64_le(data, off + 32)?;
                let raw_ptr =
                    usize::try_from(u64_le(data, off + 40)?).context("Mach-O fileoff overflow")?;
                let raw_size =
                    usize::try_from(u64_le(data, off + 48)?).context("Mach-O filesize overflow")?;
                let initprot = u32_le(data, off + 60)?;

                let raw_end = raw_ptr
                    .checked_add(raw_size)
                    .context("Mach-O segment range overflow")?;
                ensure!(
                    raw_end <= data.len(),
                    "Mach-O segment {name:?} exceeds executable size"
                );
                let is_exec = (initprot & 4) != 0;
                segments.push(Segment {
                    name,
                    va,
                    vsize: vsize_raw.max(raw_size as u64),
                    raw_ptr,
                    raw_size,
                    is_exec,
                });
            }

            off = next_off;
        }

        ensure!(
            segments.iter().any(|seg| seg.is_exec && seg.raw_size > 0),
            "Mach-O executable contains no non-empty executable segment"
        );

        Ok(Self {
            data,
            format: BinaryFormat::MachO,
            arch: Arch::Arm64,
            segments,
        })
    }

    pub(crate) fn va_to_file(&self, va: u64) -> Result<usize> {
        for seg in &self.segments {
            if va >= seg.va {
                let delta = va - seg.va;
                if delta < seg.raw_size as u64 {
                    let delta_usize =
                        usize::try_from(delta).context("virtual address delta overflow")?;
                    return seg
                        .raw_ptr
                        .checked_add(delta_usize)
                        .context("file offset overflow");
                }
            }
        }
        bail!("virtual address {va:#x} is not mapped to file bytes")
    }

    pub(crate) fn file_to_va(&self, file_off: usize) -> Option<u64> {
        for seg in &self.segments {
            if seg.raw_size > 0 && file_off >= seg.raw_ptr {
                let delta = file_off - seg.raw_ptr;
                if delta < seg.raw_size {
                    return seg.va.checked_add(delta as u64);
                }
            }
        }
        None
    }

    pub(crate) fn file_slice(&self, start: usize, end: usize) -> Result<&'a [u8]> {
        ensure!(
            start <= end,
            "invalid file slice range {start:#x}..{end:#x}"
        );
        self.data.get(start..end).with_context(|| {
            format!(
                "file slice {start:#x}..{end:#x} exceeds binary size {:#x}",
                self.data.len()
            )
        })
    }

    pub(crate) fn exec_segment_containing(&self, va: u64) -> Option<&Segment> {
        self.segments.iter().find(|seg| {
            seg.is_exec && seg.raw_size > 0 && va >= seg.va && va < seg.va.saturating_add(seg.vsize)
        })
    }
}
