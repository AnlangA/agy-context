//! Desktop App backend and embedded frontend patching.
//!
//! The caller must first authenticate the complete original binary against a
//! supported build profile. These checks are additional defenses, not a claim
//! that arbitrary Antigravity releases have compatible layouts.

use crate::{ContextSize, PatchResult};
use anyhow::{Context, Result, bail, ensure};
use flate2::{Compression, read::DeflateDecoder, write::DeflateEncoder};
use std::{
    collections::HashSet,
    io::{Read, Write},
    ops::Range,
};

const ZIP_BASE: usize = 0x949_2d48;
const ZIP_END: usize = 0x988_6996;
const CLAMP_OFFSET: usize = 0x17c_b4fe;
const CLAMP_BEFORE: &[u8] = &[0xbe, 0x00, 0xe8, 0x03, 0x00, 0x0f, 0x42, 0xf2];
const CLAMP_AFTER: &[u8] = &[0x89, 0xd6, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90];
const MAX_ENTRY_SIZE: usize = 64 * 1024 * 1024;
const MAX_TOTAL_SIZE: usize = 256 * 1024 * 1024;
const MAP_ANCHOR: &str = "contextWindowOptions:a.contextWindowOptions.length?\na.contextWindowOptions.map(({name:b,description:c,expensive:d})=>({name:b,description:c||void 0,expensive:d||void 0})):void 0";
const FLAG_BEFORE: &str = "contextWindowSelector:{feature:{enabled:!1},";
const FLAG_AFTER: &str = "contextWindowSelector:{feature:{enabled:!0},";
const DEFAULT_OPTIONS: &str = "[{name:\"256K\"},{name:\"512K\"},{name:\"900K\"}]";

/// Patch the reviewed Windows AMD64 desktop App 2.28.0 build.
pub fn patch(original: &[u8], contexts: &[ContextSize]) -> Result<PatchResult> {
    validate_pe(original)?;
    ensure!(
        slice(original, CLAMP_OFFSET, CLAMP_BEFORE.len())? == CLAMP_BEFORE,
        "desktop compaction instructions do not match the supported build"
    );

    let archive = Archive::parse(original, ZIP_BASE..ZIP_END)?;
    let main = archive.main()?;
    let source = archive.read(original, main)?;
    let source = std::str::from_utf8(&source).context("embedded main.js is not UTF-8")?;
    let modified = rewrite_frontend(source, contexts)?;
    let mut bytes = rewrite_archive(original, &archive, modified.as_bytes())?;
    bytes[CLAMP_OFFSET..CLAMP_OFFSET + CLAMP_AFTER.len()].copy_from_slice(CLAMP_AFTER);

    let mut changes = vec![
        "Enable the desktop context-window selector".to_owned(),
        "Supply 256K/512K/900K options when a model advertises no options".to_owned(),
        "Remove the local 256,000-token compaction clamp".to_owned(),
        "Preserve the executable size and every subsequent ZIP entry offset".to_owned(),
    ];
    if !contexts.is_empty() {
        let labels = custom_labels(contexts)?;
        changes.push(format!("Add custom context choices: {}", labels.join(", ")));
    }
    Ok(PatchResult { bytes, changes })
}

fn custom_labels(contexts: &[ContextSize]) -> Result<Vec<String>> {
    ensure!(
        contexts.len() <= 64,
        "at most 64 custom context choices are supported"
    );
    let mut labels = Vec::new();
    for context in contexts {
        ensure!(
            context.tokens > 0,
            "a custom context size must be greater than zero"
        );
        let label = context.label();
        if !labels.contains(&label) {
            labels.push(label);
        }
    }
    Ok(labels)
}

fn rewrite_frontend(source: &str, contexts: &[ContextSize]) -> Result<String> {
    ensure!(
        source.match_indices(MAP_ANCHOR).count() == 1,
        "unsupported desktop frontend: expected one context-options mapper"
    );
    ensure!(
        source.match_indices(FLAG_BEFORE).count() == 1,
        "unsupported desktop frontend: expected one context-selector feature gate"
    );
    let defaults = MAP_ANCHOR.strip_suffix("void 0").expect("constant suffix");
    let mapper = if contexts.is_empty() {
        format!("{defaults}{DEFAULT_OPTIONS}")
    } else {
        let custom = serde_json::to_string(&custom_labels(contexts)?)?;
        // Keep every existing option object, including descriptions and price
        // indicators. Custom choices are added only if their label is absent.
        format!(
            "contextWindowOptions:(()=>{{let b=a.contextWindowOptions.length?a.contextWindowOptions.map(({{name:b,description:c,expensive:d}})=>({{name:b,description:c||void 0,expensive:d||void 0}})):{DEFAULT_OPTIONS};for(let c of {custom}){{if(!b.some(d=>d.name===c))b.push({{name:c}})}}return b}})()"
        )
    };
    Ok(source
        .replacen(MAP_ANCHOR, &mapper, 1)
        .replacen(FLAG_BEFORE, FLAG_AFTER, 1))
}

fn validate_pe(data: &[u8]) -> Result<()> {
    ensure!(
        slice(data, 0, 2)? == b"MZ",
        "desktop backend is not a PE executable"
    );
    let pe = u32_at(data, 0x3c)? as usize;
    ensure!(slice(data, pe, 4)? == b"PE\0\0", "invalid PE signature");
    ensure!(
        u16_at(data, checked_add(pe, 4)?)? == 0x8664,
        "desktop backend is not AMD64"
    );
    let count = u16_at(data, checked_add(pe, 6)?)? as usize;
    ensure!((1..=128).contains(&count), "invalid PE section count");
    let optional_size = u16_at(data, checked_add(pe, 20)?)? as usize;
    let optional = checked_add(pe, 24)?;
    ensure!(
        u16_at(data, optional)? == 0x20b,
        "desktop backend is not PE32+"
    );
    let sections = checked_add(optional, optional_size)?;
    let mut executable_clamp = false;
    let mut archive_section = false;
    for i in 0..count {
        let section = checked_add(sections, i * 40)?;
        slice(data, section, 40)?;
        let raw_size = u32_at(data, section + 16)? as usize;
        let raw = u32_at(data, section + 20)? as usize;
        let end = checked_add(raw, raw_size)?;
        ensure!(
            end <= data.len(),
            "PE section extends beyond the executable"
        );
        let executable = u32_at(data, section + 36)? & 0x2000_0000 != 0;
        if executable && raw <= CLAMP_OFFSET && CLAMP_OFFSET + CLAMP_BEFORE.len() <= end {
            executable_clamp = true;
        }
        if !executable && raw <= ZIP_BASE && ZIP_END <= end {
            archive_section = true;
        }
    }
    ensure!(
        executable_clamp,
        "compaction instructions are outside an executable PE section"
    );
    ensure!(
        archive_section,
        "embedded ZIP is outside a non-executable PE section"
    );
    Ok(())
}

#[derive(Debug)]
struct Entry {
    name: Vec<u8>,
    central: usize,
    local: usize,
    data: Range<usize>,
    compressed_size: usize,
    uncompressed_size: usize,
    crc: u32,
    method: u16,
    flags: u16,
    extra_size: usize,
}

#[derive(Debug)]
struct Archive {
    region: Range<usize>,
    central: usize,
    entries: Vec<Entry>,
}

impl Archive {
    fn parse(data: &[u8], region: Range<usize>) -> Result<Self> {
        ensure!(
            region.start <= region.end && region.end <= data.len(),
            "invalid embedded ZIP bounds"
        );
        ensure!(region.len() >= 22, "truncated ZIP end record");
        let search_start = region.start.max(region.end.saturating_sub(65_557));
        let mut eocds = Vec::new();
        for offset in (search_start..=region.end - 22).rev() {
            if slice(data, offset, 4)? == b"PK\x05\x06" {
                let comment = u16_at(data, offset + 20)? as usize;
                if checked_add(offset + 22, comment)? == region.end {
                    eocds.push(offset);
                }
            }
        }
        ensure!(eocds.len() == 1, "expected one unambiguous ZIP end record");
        let eocd = eocds[0];
        ensure!(
            u16_at(data, eocd + 4)? == 0 && u16_at(data, eocd + 6)? == 0,
            "multi-disk ZIP archives are unsupported"
        );
        let count = u16_at(data, eocd + 10)? as usize;
        ensure!(
            count == u16_at(data, eocd + 8)? as usize && (1..=4096).contains(&count),
            "invalid ZIP entry count"
        );
        let central_size = u32_at(data, eocd + 12)? as usize;
        let central = checked_add(region.start, u32_at(data, eocd + 16)? as usize)?;
        ensure!(
            checked_add(central, central_size)? == eocd,
            "invalid ZIP central-directory bounds"
        );
        let mut cursor = central;
        let mut entries = Vec::with_capacity(count);
        let mut names = HashSet::new();
        let mut total_size = 0usize;
        for _ in 0..count {
            ensure!(
                slice(data, cursor, 4)? == b"PK\x01\x02",
                "invalid ZIP central-directory record"
            );
            slice(data, cursor, 46)?;
            let flags = u16_at(data, cursor + 8)?;
            ensure!(flags & 1 == 0, "encrypted ZIP entries are unsupported");
            let method = u16_at(data, cursor + 10)?;
            ensure!(
                method == 0 || method == 8,
                "unsupported ZIP compression method {method}"
            );
            let crc = u32_at(data, cursor + 16)?;
            let compressed_size = u32_at(data, cursor + 20)? as usize;
            let uncompressed_size = u32_at(data, cursor + 24)? as usize;
            ensure!(
                uncompressed_size <= MAX_ENTRY_SIZE,
                "ZIP entry exceeds the decompression limit"
            );
            total_size = checked_add(total_size, uncompressed_size)?;
            ensure!(
                total_size <= MAX_TOTAL_SIZE,
                "ZIP archive exceeds the decompression limit"
            );
            let name_len = u16_at(data, cursor + 28)? as usize;
            let extra_len = u16_at(data, cursor + 30)? as usize;
            let comment_len = u16_at(data, cursor + 32)? as usize;
            ensure!(
                u16_at(data, cursor + 34)? == 0,
                "ZIP entry uses another disk"
            );
            let name = slice(data, cursor + 46, name_len)?.to_vec();
            ensure!(
                names.insert(name.clone()),
                "duplicate ZIP entry names are unsupported"
            );
            let local = checked_add(region.start, u32_at(data, cursor + 42)? as usize)?;
            ensure!(
                local >= region.start && local < central,
                "invalid ZIP local-header offset"
            );
            ensure!(
                slice(data, local, 4)? == b"PK\x03\x04",
                "invalid ZIP local header"
            );
            slice(data, local, 30)?;
            ensure!(
                u16_at(data, local + 6)? == flags && u16_at(data, local + 8)? == method,
                "ZIP central/local flags or methods differ"
            );
            let local_name_len = u16_at(data, local + 26)? as usize;
            let local_extra_len = u16_at(data, local + 28)? as usize;
            ensure!(
                slice(data, local + 30, local_name_len)? == name,
                "ZIP central/local filenames differ"
            );
            if flags & 8 == 0 {
                ensure!(
                    u32_at(data, local + 14)? == crc
                        && u32_at(data, local + 18)? as usize == compressed_size
                        && u32_at(data, local + 22)? as usize == uncompressed_size,
                    "ZIP central/local lengths or checksums differ"
                );
            }
            let data_start =
                checked_add(checked_add(local + 30, local_name_len)?, local_extra_len)?;
            let data_end = checked_add(data_start, compressed_size)?;
            ensure!(
                data_end <= central,
                "ZIP payload overlaps the central directory"
            );
            entries.push(Entry {
                name,
                central: cursor,
                local,
                data: data_start..data_end,
                compressed_size,
                uncompressed_size,
                crc,
                method,
                flags,
                extra_size: local_extra_len,
            });
            cursor = checked_add(
                checked_add(checked_add(cursor + 46, name_len)?, extra_len)?,
                comment_len,
            )?;
            ensure!(cursor <= eocd, "ZIP central directory is truncated");
        }
        ensure!(
            cursor == eocd,
            "ZIP central-directory length does not match its records"
        );
        let mut ordered: Vec<_> = entries.iter().collect();
        ordered.sort_by_key(|entry| entry.local);
        for pair in ordered.windows(2) {
            ensure!(
                pair[0].data.end <= pair[1].local,
                "overlapping ZIP local entries"
            );
        }
        let archive = Self {
            region,
            central,
            entries,
        };
        for entry in &archive.entries {
            archive.read(data, entry)?;
        }
        Ok(archive)
    }

    fn main(&self) -> Result<&Entry> {
        self.entries
            .iter()
            .find(|entry| entry.name == b"main.js")
            .context("embedded ZIP does not contain main.js")
    }

    fn read(&self, data: &[u8], entry: &Entry) -> Result<Vec<u8>> {
        let compressed = slice(data, entry.data.start, entry.compressed_size)?;
        let plain = if entry.method == 0 {
            ensure!(
                entry.compressed_size == entry.uncompressed_size,
                "invalid stored ZIP length"
            );
            compressed.to_vec()
        } else {
            let mut decoder = DeflateDecoder::new(compressed);
            let mut plain = Vec::with_capacity(entry.uncompressed_size.min(1024 * 1024));
            (&mut decoder)
                .take(entry.uncompressed_size as u64 + 1)
                .read_to_end(&mut plain)
                .context("invalid ZIP deflate stream")?;
            ensure!(
                decoder.total_in() as usize == compressed.len(),
                "ZIP deflate stream has trailing bytes"
            );
            plain
        };
        ensure!(
            plain.len() == entry.uncompressed_size,
            "ZIP decompressed length mismatch"
        );
        ensure!(crc32fast::hash(&plain) == entry.crc, "ZIP CRC check failed");
        Ok(plain)
    }
}

fn compress_to_fit(plain: &[u8], budget: usize) -> Result<(Vec<u8>, usize)> {
    ensure!(
        plain.len() <= MAX_ENTRY_SIZE,
        "patched frontend exceeds the decompression limit"
    );
    for level in [9, 8, 7, 6] {
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::new(level));
        encoder.write_all(plain)?;
        let compressed = encoder.finish()?;
        if let Some(padding) = budget.checked_sub(compressed.len()) {
            if padding == 0 || (4..=u16::MAX as usize).contains(&padding) {
                return Ok((compressed, padding));
            }
        }
    }
    bail!("patched frontend cannot fit its original ZIP entry; reduce the custom context choices")
}

fn rewrite_archive(original: &[u8], archive: &Archive, plain: &[u8]) -> Result<Vec<u8>> {
    let main = archive.main()?;
    ensure!(
        main.method == 8 && main.flags & 8 == 0 && main.extra_size == 0,
        "unsupported main.js ZIP layout (deflate without a descriptor or local extra field is required)"
    );
    let (compressed, padding) = compress_to_fit(plain, main.compressed_size)?;
    let mut output = original.to_vec();
    let payload_start = main.data.start;
    if padding != 0 {
        // A legal local-header extra field absorbs the compression savings.
        // Compressed data ends at the original byte, leaving all following
        // entry offsets and the embedded archive size unchanged.
        output[payload_start..payload_start + padding].fill(0);
        put_u16(&mut output, payload_start, 0xf00d)?;
        put_u16(&mut output, payload_start + 2, (padding - 4) as u16)?;
    }
    let compressed_start = checked_add(payload_start, padding)?;
    ensure!(
        checked_add(compressed_start, compressed.len())? == main.data.end,
        "patched ZIP payload changed its physical boundary"
    );
    output[compressed_start..main.data.end].copy_from_slice(&compressed);
    let crc = crc32fast::hash(plain);
    let compressed_size =
        u32::try_from(compressed.len()).context("ZIP compressed size overflow")?;
    let plain_size = u32::try_from(plain.len()).context("ZIP uncompressed size overflow")?;
    put_u16(&mut output, main.local + 28, padding as u16)?;
    put_u32(&mut output, main.local + 14, crc)?;
    put_u32(&mut output, main.local + 18, compressed_size)?;
    put_u32(&mut output, main.local + 22, plain_size)?;
    put_u32(&mut output, main.central + 16, crc)?;
    put_u32(&mut output, main.central + 20, compressed_size)?;
    put_u32(&mut output, main.central + 24, plain_size)?;

    let verified = Archive::parse(&output, archive.region.clone())?;
    ensure!(
        verified.central == archive.central && verified.entries.len() == archive.entries.len(),
        "patched ZIP changed its central-directory layout"
    );
    for (before, after) in archive.entries.iter().zip(&verified.entries) {
        ensure!(
            before.name == after.name
                && before.local == after.local
                && before.central == after.central,
            "patched ZIP changed an entry name or offset"
        );
        if before.name == b"main.js" {
            ensure!(
                verified.read(&output, after)? == plain,
                "patched main.js round-trip verification failed"
            );
        } else {
            ensure!(
                archive.read(original, before)? == verified.read(&output, after)?,
                "patched ZIP changed a resource other than main.js"
            );
        }
    }
    Ok(output)
}

fn checked_add(left: usize, right: usize) -> Result<usize> {
    left.checked_add(right).context("binary offset overflow")
}

fn slice(data: &[u8], start: usize, len: usize) -> Result<&[u8]> {
    let end = checked_add(start, len)?;
    data.get(start..end)
        .context("truncated or out-of-bounds binary record")
}

fn u16_at(data: &[u8], start: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(slice(data, start, 2)?.try_into()?))
}

fn u32_at(data: &[u8], start: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(slice(data, start, 4)?.try_into()?))
}

fn put_u16(data: &mut [u8], start: usize, value: u16) -> Result<()> {
    let end = checked_add(start, 2)?;
    data.get_mut(start..end)
        .context("out-of-bounds ZIP write")?
        .copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn put_u32(data: &mut [u8], start: usize, value: u32) -> Result<()> {
    let end = checked_add(start, 4)?;
    data.get_mut(start..end)
        .context("out-of-bounds ZIP write")?
        .copy_from_slice(&value.to_le_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frontend() -> String {
        format!(
            "var model={{{MAP_ANCHOR}}};var flags={{{FLAG_BEFORE}}};\n{}",
            "/* synthetic resource repetition for compression */".repeat(3000)
        )
    }

    fn fixture() -> Vec<u8> {
        let main = frontend().into_bytes();
        let contents: Vec<(&[u8], Vec<u8>, u16)> = vec![
            (b"main.js", main, 8),
            (
                b"keep.txt",
                b"unrelated resource stays unchanged".to_vec(),
                0,
            ),
        ];
        let mut data = Vec::new();
        let mut records = Vec::new();
        for (name, plain, method) in contents {
            let compressed = if method == 8 {
                let mut encoder = DeflateEncoder::new(Vec::new(), Compression::fast());
                encoder.write_all(&plain).unwrap();
                encoder.finish().unwrap()
            } else {
                plain.clone()
            };
            let local = data.len();
            data.resize(local + 30, 0);
            put_u32(&mut data, local, 0x0403_4b50).unwrap();
            put_u16(&mut data, local + 4, 20).unwrap();
            put_u16(&mut data, local + 8, method).unwrap();
            put_u32(&mut data, local + 14, crc32fast::hash(&plain)).unwrap();
            put_u32(&mut data, local + 18, compressed.len() as u32).unwrap();
            put_u32(&mut data, local + 22, plain.len() as u32).unwrap();
            put_u16(&mut data, local + 26, name.len() as u16).unwrap();
            data.extend_from_slice(name);
            data.extend_from_slice(&compressed);
            records.push((name.to_vec(), plain, compressed.len(), method, local));
        }
        let central = data.len();
        for (name, plain, compressed_size, method, local) in &records {
            let at = data.len();
            data.resize(at + 46, 0);
            put_u32(&mut data, at, 0x0201_4b50).unwrap();
            put_u16(&mut data, at + 4, 20).unwrap();
            put_u16(&mut data, at + 6, 20).unwrap();
            put_u16(&mut data, at + 10, *method).unwrap();
            put_u32(&mut data, at + 16, crc32fast::hash(plain)).unwrap();
            put_u32(&mut data, at + 20, *compressed_size as u32).unwrap();
            put_u32(&mut data, at + 24, plain.len() as u32).unwrap();
            put_u16(&mut data, at + 28, name.len() as u16).unwrap();
            put_u32(&mut data, at + 42, *local as u32).unwrap();
            data.extend_from_slice(name);
        }
        let eocd = data.len();
        data.resize(eocd + 22, 0);
        put_u32(&mut data, eocd, 0x0605_4b50).unwrap();
        put_u16(&mut data, eocd + 8, records.len() as u16).unwrap();
        put_u16(&mut data, eocd + 10, records.len() as u16).unwrap();
        put_u32(&mut data, eocd + 12, (eocd - central) as u32).unwrap();
        put_u32(&mut data, eocd + 16, central as u32).unwrap();
        data
    }

    #[test]
    fn frontend_requires_unique_known_anchors() {
        assert!(rewrite_frontend("unrecognized frontend", &[]).is_err());
        let duplicated = format!("{}{}", frontend(), frontend());
        assert!(rewrite_frontend(&duplicated, &[]).is_err());
        let patched = rewrite_frontend(&frontend(), &[]).unwrap();
        assert!(patched.contains(FLAG_AFTER));
        assert!(!patched.contains(FLAG_BEFORE));
        assert!(patched.contains(DEFAULT_OPTIONS));
    }

    #[test]
    fn custom_options_are_escaped_and_deduplicated() {
        let contexts = [
            ContextSize { tokens: 750_000 },
            ContextSize { tokens: 750_000 },
            ContextSize { tokens: 1_500_000 },
        ];
        let labels = custom_labels(&contexts).unwrap();
        assert_eq!(labels.len(), 2);
        let patched = rewrite_frontend(&frontend(), &contexts).unwrap();
        assert!(patched.contains(&serde_json::to_string(&labels).unwrap()));
        assert!(patched.contains("if(!b.some(d=>d.name===c))"));
        assert!(patched.contains("description:c||void 0,expensive:d||void 0"));
    }

    #[test]
    fn zero_and_excessive_custom_options_are_rejected() {
        assert!(custom_labels(&[ContextSize { tokens: 0 }]).is_err());
        let many: Vec<_> = (1..=65).map(|tokens| ContextSize { tokens }).collect();
        assert!(custom_labels(&many).is_err());
    }

    #[test]
    fn zip_patch_preserves_file_size_resources_and_offsets() {
        let data = fixture();
        let before = Archive::parse(&data, 0..data.len()).unwrap();
        let old_main = before.main().unwrap();
        let source = String::from_utf8(before.read(&data, old_main).unwrap()).unwrap();
        let frontend = rewrite_frontend(&source, &[ContextSize { tokens: 750_000 }]).unwrap();
        let patched = rewrite_archive(&data, &before, frontend.as_bytes()).unwrap();
        let after = Archive::parse(&patched, 0..patched.len()).unwrap();
        assert_eq!(data.len(), patched.len());
        assert_eq!(before.central, after.central);
        assert_eq!(old_main.data.end, after.main().unwrap().data.end);
        assert!(after.main().unwrap().extra_size >= 4);
        assert_eq!(
            after.read(&patched, after.main().unwrap()).unwrap(),
            frontend.as_bytes()
        );
        for (old, new) in before.entries.iter().zip(&after.entries) {
            assert_eq!(old.local, new.local);
            if old.name != b"main.js" {
                assert_eq!(
                    before.read(&data, old).unwrap(),
                    after.read(&patched, new).unwrap()
                );
            }
        }
    }

    #[test]
    fn zip_crc_corruption_is_rejected() {
        let mut data = fixture();
        let archive = Archive::parse(&data, 0..data.len()).unwrap();
        let keep = archive
            .entries
            .iter()
            .find(|entry| entry.name == b"keep.txt")
            .unwrap();
        data[keep.data.start] ^= 1;
        assert!(Archive::parse(&data, 0..data.len()).is_err());
    }

    #[test]
    fn malformed_zip_and_oversized_entries_are_rejected() {
        for len in 0..22 {
            assert!(Archive::parse(&vec![0; len], 0..len).is_err());
        }
        let mut data = fixture();
        let archive = Archive::parse(&data, 0..data.len()).unwrap();
        let central = archive.main().unwrap().central;
        put_u32(&mut data, central + 24, u32::MAX).unwrap();
        assert!(Archive::parse(&data, 0..data.len()).is_err());
        assert!(Archive::parse(&data, 0..usize::MAX).is_err());
        assert!(compress_to_fit(b"cannot fit into one byte", 1).is_err());
    }

    #[test]
    fn malformed_pe_is_an_error() {
        assert!(validate_pe(&[]).is_err());
        let mut bad = vec![0; 64];
        bad[..2].copy_from_slice(b"MZ");
        bad[0x3c..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(validate_pe(&bad).is_err());
    }
}
