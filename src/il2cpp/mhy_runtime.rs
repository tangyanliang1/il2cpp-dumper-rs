//! MHY runtime tables (P2).
//!
//! The flat `methodPointers[]` array lives in `.data.rel.ro` and its on-disk
//! bytes are **all zero**: the values are supplied by the dynamic relocation
//! table (`R_AARCH64_RELATIVE` addends), which `readelf -r` hides because
//! Android stores it APS2-compressed. Decoding that table
//! ([`crate::il2cpp::mhy_relocs`]) reconstructs the whole array with no device
//! involved, so P2 has two interchangeable sources:
//!
//! * **static** (`--mhy-output-level full`, default): read the slots, fall back
//!   to the relocation addend wherever the file slot is zero;
//! * **snapshot** (`--mhy-method-pointers FILE`): a `u64` dump from a live
//!   process, still supported for builds that ship no relocations at all.
//!
//! Either way the result is validated against the real ELF (executable
//! PT_LOAD, 4-byte alignment) before anything is reported. A table that does
//! not look like link-time code addresses is rejected rather than silently
//! rewritten.

use std::path::Path;

use crate::error::{Error, Result};
use crate::utils::sha256_hex;

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PF_X: u32 = 1;

/// Minimal PT_LOAD map from raw ELF64 bytes.
///
/// Deliberately not `Elf::new`: the MHY path must not depend on the standard
/// parser succeeding, and only the three numbers per segment are needed.
pub struct ElfSegmentMap {
    /// `(vaddr, offset, filesz, memsz, flags)` for every `PT_LOAD`.
    segments: Vec<(u64, u64, u64, u64, u32)>,
    /// `(offset, filesz)` of `PT_DYNAMIC`, when present.
    dynamic: Option<(u64, u64)>,
}

impl ElfSegmentMap {
    pub fn from_elf64(data: &[u8]) -> Result<Self> {
        if data.len() < 0x40 || &data[0..4] != b"\x7fELF" {
            return Err(Error::InvalidFormat(
                "MHY runtime needs the ELF64 binary, but the file is not an ELF image".into(),
            ));
        }
        if data[4] != 2 || data[5] != 1 {
            return Err(Error::InvalidFormat(
                "MHY runtime expects ELF64 little-endian (Android arm64)".into(),
            ));
        }
        let read_u16 = |off: usize| -> u16 {
            u16::from_le_bytes([data[off], data[off + 1]])
        };
        let read_u64 = |off: usize| -> u64 {
            let mut b = [0u8; 8];
            b.copy_from_slice(&data[off..off + 8]);
            u64::from_le_bytes(b)
        };
        let e_phoff = read_u64(0x20);
        let e_phentsize = read_u16(0x36) as usize;
        let e_phnum = read_u16(0x38) as usize;
        if e_phoff == 0 || e_phentsize < 56 || e_phnum == 0 {
            return Err(Error::InvalidFormat(
                "ELF image has no program header table".into(),
            ));
        }
        let mut segments = Vec::new();
        let mut dynamic = None;
        for i in 0..e_phnum {
            let off = e_phoff as usize + i * e_phentsize;
            if off + 56 > data.len() {
                return Err(Error::InvalidFormat(
                    "ELF program header table is truncated".into(),
                ));
            }
            let p_type = u32::from_le_bytes([
                data[off],
                data[off + 1],
                data[off + 2],
                data[off + 3],
            ]);
            let p_flags = u32::from_le_bytes([
                data[off + 4],
                data[off + 5],
                data[off + 6],
                data[off + 7],
            ]);
            let p_offset = read_u64(off + 8);
            let p_vaddr = read_u64(off + 16);
            let p_filesz = read_u64(off + 32);
            let p_memsz = read_u64(off + 40);
            if p_type == PT_LOAD {
                segments.push((p_vaddr, p_offset, p_filesz, p_memsz, p_flags));
            } else if p_type == PT_DYNAMIC {
                dynamic = Some((p_offset, p_filesz));
            }
        }
        if segments.is_empty() {
            return Err(Error::InvalidFormat(
                "ELF image has no PT_LOAD segment".into(),
            ));
        }
        Ok(Self { segments, dynamic })
    }

    /// File `(offset, size)` of the `PT_DYNAMIC` table.
    pub fn dynamic_segment(&self) -> Option<(u64, u64)> {
        self.dynamic
    }

    /// Is `va` inside a loadable segment that is marked executable?
    pub fn is_executable(&self, va: u64) -> bool {
        self.segments.iter().any(|&(vaddr, _, filesz, _, flags)| {
            flags & PF_X != 0 && va >= vaddr && va < vaddr.saturating_add(filesz)
        })
    }

    /// VA → file offset via PT_LOAD (`va - p_vaddr + p_offset`).
    ///
    /// Note this is *not* the identity: on this sample the RW segment differs by
    /// `0x4000`, so `va == file_off` would read the wrong bytes.
    pub fn file_offset(&self, va: u64) -> Option<u64> {
        for &(vaddr, offset, filesz, _, _) in &self.segments {
            if va >= vaddr && va < vaddr.saturating_add(filesz) {
                return Some(va - vaddr + offset);
            }
        }
        None
    }

    /// Largest VA backed by file bytes, i.e. the end of the last `p_filesz`.
    pub fn max_file_end(&self) -> u64 {
        self.segments
            .iter()
            .map(|&(vaddr, _, filesz, _, _)| vaddr.saturating_add(filesz))
            .max()
            .unwrap_or(0)
    }

    pub fn executable_ranges(&self) -> Vec<(u64, u64)> {
        self.segments
            .iter()
            .filter(|s| s.4 & PF_X != 0)
            .map(|s| (s.0, s.0.saturating_add(s.2)))
            .collect()
    }
}

/// Find the `.so` that belongs to `MHY_METADATA`, for the live-sample tests.
///
/// The profile names the build by SHA-256, not by path, so the binary is looked
/// up next to the metadata sample (and in the usual `lib/arm64-v8a` layout).
/// Returns `None` when nothing matches — tests then skip instead of failing.
pub fn locate_binary_next_to(
    metadata_path: &str,
    profile: &crate::il2cpp::mhy_profile::MhyProfile,
) -> Option<std::path::PathBuf> {
    let expected = profile.fingerprint.binary_sha256.as_deref()?;
    let mut dir = std::path::Path::new(metadata_path).parent();
    while let Some(d) = dir {
        for candidate in [d.join("libyuanshen.so"), d.join("lib/arm64-v8a/libyuanshen.so")] {
            if !candidate.is_file() {
                continue;
            }
            let Ok(data) = std::fs::read(&candidate) else {
                continue;
            };
            if sha256_hex(&data) == expected {
                return Some(candidate);
            }
        }
        dir = d.parent();
    }
    None
}

/// Validation summary for a method-pointer snapshot.
#[derive(Debug, Clone, Default)]
pub struct MethodPointerStats {
    pub total: u64,
    pub nonzero: u64,
    pub executable: u64,
    pub aligned: u64,
    pub unique: u64,
    pub min_va: Option<u64>,
    pub max_va: Option<u64>,
    pub snapshot_sha256: Option<String>,
    /// Share of the entries that are non-zero executable addresses, 0.0–1.0.
    pub executable_ratio: f64,
    /// Link-time VA of the flat table, when read out of the binary.
    pub table_va: Option<u64>,
    /// Non-zero entries whose value came from a RELATIVE relocation addend.
    pub from_relocation: u64,
    /// Non-zero entries whose value was already present in the file bytes.
    pub from_file: u64,
    /// How the table was obtained: `static` (binary + relocations) or
    /// `snapshot` (a `u64` dump from a live process).
    pub source: Option<&'static str>,
}

impl MethodPointerStats {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "method_pointers_total": self.total,
            "method_pointers_nonzero": self.nonzero,
            "method_pointers_executable": self.executable,
            "method_pointers_aligned": self.aligned,
            "method_pointers_unique": self.unique,
            "executable_ratio": self.executable_ratio,
            "min_entry_va": self.min_va.map(|v| format!("{v:#X}")),
            "max_entry_va": self.max_va.map(|v| format!("{v:#X}")),
            "method_pointers_va": self.table_va.map(|v| format!("{v:#X}")),
            "entries_from_relocation": self.from_relocation,
            "entries_from_file": self.from_file,
            "source": self.source,
            "snapshot_sha256": self.snapshot_sha256,
        })
    }
}

/// Loaded flat `methodPointers[]`: `u64` per global method id.
pub struct MethodPointers {
    pub entries: Vec<u64>,
    pub stats: MethodPointerStats,
}

impl std::fmt::Debug for MethodPointers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print `entries`: 715k values would swamp any log line.
        f.debug_struct("MethodPointers")
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

/// Shared acceptance checks for both sources (snapshot and static read).
fn finish_stats(
    stats: &mut MethodPointerStats,
    entries: &[u64],
    unaligned_samples: Vec<String>,
) -> Result<()> {
    if stats.nonzero == 0 {
        return Err(Error::InvalidFormat(
            "Method-pointer table is entirely zero; nothing to map".into(),
        ));
    }
    if stats.executable_ratio < 0.90 {
        return Err(Error::InvalidFormat(format!(
            "Only {:.2}% of non-zero methodPointers[] entries land in an executable PT_LOAD \
             segment (sample: {}). These are not link-time code VAs — a runtime snapshot most \
             likely still carries a load bias; subtract it before feeding it here.",
            stats.executable_ratio * 100.0,
            unaligned_samples.join(", ")
        )));
    }
    if stats.aligned != stats.nonzero {
        return Err(Error::InvalidFormat(format!(
            "{} non-zero entries are not 4-byte aligned (ARM64 instruction alignment), \
             e.g. {}; the table does not hold plain code VAs",
            stats.nonzero - stats.aligned,
            unaligned_samples.join(", ")
        )));
    }
    let mut sorted: Vec<u64> = entries.iter().copied().filter(|v| *v != 0).collect();
    sorted.sort_unstable();
    sorted.dedup();
    stats.unique = sorted.len() as u64;
    Ok(())
}

impl MethodPointers {
    /// Read a snapshot and validate it against the profile and the ELF.
    ///
    /// `expected_count` comes from the profile's `method_defs.count`; a
    /// mismatch means the snapshot belongs to another build and is rejected.
    /// `expected_sha256` (optional) pins the exact snapshot bytes.
    ///
    /// `bias` is the module load address for a raw `/proc/<pid>/mem` dump: every
    /// non-zero entry is read as `module_base + link_time_va`, so it is
    /// subtracted before validation. With a bias the SHA-256 pin is skipped
    /// (the bytes are a memory image, not the canonical snapshot), and the
    /// normal executable-PT_LOAD ratio check still has to pass afterwards — a
    /// wrong bias cannot silently produce a usable table.
    pub fn load(
        path: &Path,
        expected_count: u64,
        expected_sha256: Option<&str>,
        elfs: &ElfSegmentMap,
        bias: Option<u64>,
    ) -> Result<Self> {
        let bytes = std::fs::read(path).map_err(|e| {
            Error::Other(format!(
                "Cannot read method-pointer snapshot '{}': {e}",
                path.display()
            ))
        })?;
        if bytes.len() % 8 != 0 {
            return Err(Error::InvalidFormat(format!(
                "Method-pointer snapshot '{}' is {} bytes, not a multiple of 8",
                path.display(),
                bytes.len()
            )));
        }
        let total = (bytes.len() / 8) as u64;
        if total != expected_count {
            return Err(Error::InvalidFormat(format!(
                "Method-pointer snapshot has {total} entries but the profile declares \
                 {expected_count} method definitions; refusing to map indexes across builds"
            )));
        }

        let mut entries = Vec::with_capacity(total as usize);
        let mut stats = MethodPointerStats {
            total,
            source: Some("snapshot"),
            ..Default::default()
        };
        let mut unaligned_samples = Vec::new();
        for chunk in bytes.chunks_exact(8) {
            let mut b = [0u8; 8];
            b.copy_from_slice(chunk);
            let raw = u64::from_le_bytes(b);
            let va = match bias {
                Some(b) if raw != 0 => raw.wrapping_sub(b),
                _ => raw,
            };
            if va != 0 {
                stats.nonzero += 1;
                if va % 4 == 0 {
                    stats.aligned += 1;
                } else if unaligned_samples.len() < 4 {
                    unaligned_samples.push(format!("{va:#X}"));
                }
                if elfs.is_executable(va) {
                    stats.executable += 1;
                }
                stats.min_va = Some(stats.min_va.map_or(va, |m| m.min(va)));
                stats.max_va = Some(stats.max_va.map_or(va, |m| m.max(va)));
            }
            entries.push(va);
        }
        stats.executable_ratio = if stats.nonzero == 0 {
            0.0
        } else {
            stats.executable as f64 / stats.nonzero as f64
        };
        finish_stats(&mut stats, &entries, unaligned_samples)?;

        let sha = Some(sha256_hex(&bytes));
        if bias.is_some() {
            stats.source = Some("snapshot-bias-subtracted");
        }
        if let (Some(expected), None) = (expected_sha256, bias) {
            let got = sha.as_deref().unwrap_or("");
            if got != expected {
                return Err(Error::InvalidFormat(format!(
                    "Method-pointer snapshot SHA-256 mismatch: profile says {expected}, \
                     file is {got}"
                )));
            }
        }
        stats.snapshot_sha256 = sha;

        Ok(Self { entries, stats })
    }


    /// Build the table straight from the binary: `table_va` + relocations.
    ///
    /// Every slot is `max(file u64, relocation addend)`. On this build the whole
    /// window is zero in the file, so the addend is the only source; a build
    /// that ships the array eagerly would use the file bytes instead. Slots
    /// covered by neither stay zero and are simply not mapped.
    pub fn load_static(
        data: &[u8],
        elfs: &ElfSegmentMap,
        table_va: u64,
        count: u64,
        relocs: &crate::il2cpp::mhy_relocs::RelocationMap,
    ) -> Result<Self> {
        let table_off = elfs.file_offset(table_va).ok_or_else(|| {
            Error::InvalidFormat(format!(
                "methodPointers[] VA {table_va:#X} is not covered by any PT_LOAD"
            ))
        })?;
        // The array must be fully backed by the image; a partial read would
        // silently shift every index after the hole.
        let end = table_off
            .checked_add(count.saturating_mul(8))
            .ok_or_else(|| Error::InvalidFormat("methodPointers[] size overflows".into()))?;
        let slots = data.get(table_off as usize..end as usize).ok_or_else(|| {
            Error::InvalidFormat(format!(
                "methodPointers[] {table_off:#X}..{end:#X} ({count} × u64) is not fully inside                  the {}-byte image",
                data.len()
            ))
        })?;

        let mut entries = Vec::with_capacity(count as usize);
        let mut stats = MethodPointerStats {
            total: count,
            table_va: Some(table_va),
            source: Some("static"),
            ..Default::default()
        };
        let mut unaligned_samples = Vec::new();
        for (i, chunk) in slots.chunks_exact(8).enumerate() {
            let file_value = u64::from_le_bytes(chunk.try_into().unwrap());
            let slot_va = table_va + 8 * i as u64;
            let value = match relocs.addend_at(slot_va) {
                Some(addend) if addend != 0 => {
                    stats.from_relocation += 1;
                    addend
                }
                _ => {
                    if file_value != 0 {
                        stats.from_file += 1;
                    }
                    file_value
                }
            };
            if value != 0 {
                stats.nonzero += 1;
                if value % 4 == 0 {
                    stats.aligned += 1;
                } else if unaligned_samples.len() < 4 {
                    unaligned_samples.push(format!("{value:#X}"));
                }
                if elfs.is_executable(value) {
                    stats.executable += 1;
                }
                stats.min_va = Some(stats.min_va.map_or(value, |m| m.min(value)));
                stats.max_va = Some(stats.max_va.map_or(value, |m| m.max(value)));
            }
            entries.push(value);
        }
        stats.executable_ratio = if stats.nonzero == 0 {
            0.0
        } else {
            stats.executable as f64 / stats.nonzero as f64
        };
        finish_stats(&mut stats, &entries, unaligned_samples)?;
        Ok(Self { entries, stats })
    }

    pub fn entry_file_offset(&self, elfs: &ElfSegmentMap, index: usize) -> Option<u64> {
        let va = *self.entries.get(index)?;
        if va == 0 {
            return None;
        }
        elfs.file_offset(va)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::il2cpp::mhy_relocs::RelocationMap;

    fn fake_elf(segments: &[(u64, u64, u64, u32)]) -> Vec<u8> {
        let phnum = segments.len();
        let phoff = 0x40u64;
        let mut data = vec![0u8; phoff as usize + phnum * 56];
        data[0..4].copy_from_slice(b"\x7fELF");
        data[4] = 2;
        data[5] = 1;
        data[0x20..0x28].copy_from_slice(&phoff.to_le_bytes());
        data[0x36..0x38].copy_from_slice(&(56u16).to_le_bytes());
        data[0x38..0x3a].copy_from_slice(&(phnum as u16).to_le_bytes());
        for (i, &(vaddr, offset, filesz, flags)) in segments.iter().enumerate() {
            let off = phoff as usize + i * 56;
            data[off..off + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
            data[off + 4..off + 8].copy_from_slice(&flags.to_le_bytes());
            data[off + 8..off + 16].copy_from_slice(&offset.to_le_bytes());
            data[off + 16..off + 24].copy_from_slice(&vaddr.to_le_bytes());
            data[off + 32..off + 40].copy_from_slice(&filesz.to_le_bytes());
            data[off + 40..off + 48].copy_from_slice(&filesz.to_le_bytes());
        }
        data
    }

    fn write_snapshot(tag: &str, values: &[u64]) -> std::path::PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!("mhy-mp-{tag}-{}.bin", std::process::id()));
        let bytes: Vec<u8> = values.iter().flat_map(|v| v.to_le_bytes()).collect();
        std::fs::write(&path, bytes).unwrap();
        path
    }

    #[test]
    fn maps_va_to_file_offset_not_identity() {
        let elf = fake_elf(&[(0, 0, 0x1000, PF_X), (0x2000, 0x1800, 0x800, 6)]);
        let map = ElfSegmentMap::from_elf64(&elf).unwrap();
        assert_eq!(map.file_offset(0x100), Some(0x100));
        assert_eq!(map.file_offset(0x2100), Some(0x1900));
        assert!(map.is_executable(0x800));
        assert!(!map.is_executable(0x2100));
    }

    #[test]
    fn accepts_link_time_code_vas() {
        let elf = fake_elf(&[(0, 0, 0x1000, PF_X), (0x2000, 0x1800, 0x800, 6)]);
        let map = ElfSegmentMap::from_elf64(&elf).unwrap();
        let path = write_snapshot("ok", &[0x100, 0x204, 0, 0x800]);
        let mp = MethodPointers::load(&path, 4, None, &map, None).unwrap();
        assert_eq!(mp.stats.nonzero, 3);
        assert_eq!(mp.stats.executable, 3);
        assert_eq!(mp.stats.unique, 3);
        assert_eq!(mp.entry_file_offset(&map, 1), Some(0x204));
        assert_eq!(mp.entry_file_offset(&map, 2), None);
        std::fs::remove_file(path).ok();
    }

    #[test]
    fn rejects_runtime_biased_snapshot() {
        let elf = fake_elf(&[(0, 0, 0x1000, PF_X), (0x2000, 0x1800, 0x800, 6)]);
        let map = ElfSegmentMap::from_elf64(&elf).unwrap();
        let path = write_snapshot("biased", &[0x7f00_0000_0100, 0x7f00_0000_0200]);
        let err = MethodPointers::load(&path, 2, None, &map, None).unwrap_err();
        assert!(format!("{err}").contains("executable PT_LOAD"));
        std::fs::remove_file(path).ok();
    }

    /// A `/proc/<pid>/mem` dump of the same table carries `module_base + va`;
    /// subtracting the base has to reproduce the canonical link-time table.
    #[test]
    fn accepts_module_biased_memory_dump() {
        let elf = fake_elf(&[(0, 0, 0x1000, PF_X), (0x2000, 0x1800, 0x800, 6)]);
        let map = ElfSegmentMap::from_elf64(&elf).unwrap();
        let base: u64 = 0x7f00_0000_0000;
        let path = write_snapshot("mem", &[base + 0x100, 0, base + 0x204]);
        let mp = MethodPointers::load(&path, 3, None, &map, Some(base)).unwrap();
        assert_eq!(mp.entries, vec![0x100, 0, 0x204]);
        assert_eq!(mp.stats.nonzero, 2);
        assert_eq!(mp.stats.executable, 2);
        assert_eq!(mp.stats.source.as_deref(), Some("snapshot-bias-subtracted"));
        std::fs::remove_file(path).ok();
    }

    /// A bias that is not the real base leaves the entries outside every
    /// executable PT_LOAD, and the existing check must still reject them.
    #[test]
    fn rejects_wrong_module_bias() {
        let elf = fake_elf(&[(0, 0, 0x1000, PF_X), (0x2000, 0x1800, 0x800, 6)]);
        let map = ElfSegmentMap::from_elf64(&elf).unwrap();
        let base: u64 = 0x7f00_0000_0000;
        let path = write_snapshot("mem-bad", &[base + 0x100, base + 0x204]);
        let err = MethodPointers::load(&path, 2, None, &map, Some(0x4000_0000)).unwrap_err();
        assert!(format!("{err}").contains("executable PT_LOAD"));
        std::fs::remove_file(path).ok();
    }

    /// Two PT_LOADs whose file bytes hold `slots`, plus a relocation map.
    fn static_fixture(slots: &[u64], relocs: &[(u64, u64)]) -> (Vec<u8>, ElfSegmentMap, RelocationMap) {
        // Layout: R-X at VA 0 / off 0 (0x1000), RW at VA 0x2000 / off 0x1000.
        // Executed code lives at 0x100.. in the first segment, the table at
        // VA 0x2000 (file offset 0x1000).
        let mut data = fake_elf(&[(0, 0, 0x1000, PF_X), (0x2000, 0x1000, 0x1000, 6)]);
        data.resize(0x2000, 0);
        let rel = RelocationMap::from_relative_pairs(relocs.iter().copied());
        let table_off = 0x1000;
        for (i, v) in slots.iter().enumerate() {
            let off = table_off + i * 8;
            data[off..off + 8].copy_from_slice(&v.to_le_bytes());
        }
        let map = ElfSegmentMap::from_elf64(&data).unwrap();
        (data, map, rel)
    }

    #[test]
    fn static_read_uses_relocation_addends_for_zero_slots() {
        // Slots are zero in the file; the relocations supply the code VAs.
        let (data, map, rel) = static_fixture(
            &[0, 0, 0, 0],
            &[(0x2000, 0x104), (0x2008, 0x200), (0x2018, 0x800)],
        );
        let mp = MethodPointers::load_static(&data, &map, 0x2000, 4, &rel).unwrap();
        assert_eq!(mp.entries, vec![0x104, 0x200, 0, 0x800]);
        assert_eq!(mp.stats.nonzero, 3);
        assert_eq!(mp.stats.from_relocation, 3);
        assert_eq!(mp.stats.from_file, 0);
        assert_eq!(mp.stats.table_va, Some(0x2000));
        assert_eq!(mp.stats.source, Some("static"));
        assert_eq!(mp.entry_file_offset(&map, 1), Some(0x200));
    }

    #[test]
    fn static_read_prefers_relocation_over_stale_file_bytes() {
        // A file that already carries a value must not win over the relocation:
        // the loader overwrites the slot, so the addend is the truth.
        let (data, map, rel) = static_fixture(&[0x100, 0x100], &[(0x2000, 0x104)]);
        let mp = MethodPointers::load_static(&data, &map, 0x2000, 2, &rel).unwrap();
        assert_eq!(mp.entries[0], 0x104);
        assert_eq!(mp.entries[1], 0x100);
        assert_eq!(mp.stats.from_relocation, 1);
        assert_eq!(mp.stats.from_file, 1);
    }

    #[test]
    fn static_read_rejects_table_outside_the_image() {
        let (data, map, rel) = static_fixture(&[0x100], &[]);
        let err = MethodPointers::load_static(&data, &map, 0x2000, 4096, &rel).unwrap_err();
        assert!(format!("{err}").contains("not fully inside"));
        let err = MethodPointers::load_static(&data, &map, 0x9000, 1, &rel).unwrap_err();
        assert!(format!("{err}").contains("not covered by any PT_LOAD"));
    }

    #[test]
    fn static_read_rejects_non_code_values() {
        // Non-executable targets must not be reported as code entry points.
        let (data, map, rel) = static_fixture(&[0x100, 0x3000], &[]);
        let err = MethodPointers::load_static(&data, &map, 0x2000, 2, &rel).unwrap_err();
        assert!(format!("{err}").contains("executable PT_LOAD"));
    }

    /// Real-sample integration test: decode the packed relocations of a real
    /// `.so` and rebuild `methodPointers[]` with no device involved.
    /// Enabled only when `MHY_METADATA` and `MHY_PROFILE` are set.
    #[test]
    fn live_static_table_matches_the_sample() {
        let (Ok(metadata_path), Ok(profile_path)) =
            (std::env::var("MHY_METADATA"), std::env::var("MHY_PROFILE"))
        else {
            return;
        };
        let profile = crate::il2cpp::mhy_profile::MhyProfile::load(Path::new(&profile_path))
            .expect("load MHY_PROFILE");
        let Some(so) = locate_binary_next_to(&metadata_path, &profile) else {
            return;
        };
        let data = std::fs::read(&so).expect("read .so");

        let map = ElfSegmentMap::from_elf64(&data).expect("PT_LOAD map");
        let Some(relocs) = crate::il2cpp::mhy_relocs::RelocationMap::from_elf64(&data, &map)
            .expect("decode relocations")
        else {
            panic!("sample has no dynamic relocations");
        };
        let runtime = profile.runtime.expect("profile runtime block");
        let table_va = runtime.method_pointers_va.expect("method_pointers_va");
        let count = runtime.method_pointers_count.expect("method_pointers_count");

        let mp = MethodPointers::load_static(&data, &map, table_va, count, &relocs)
            .expect("static methodPointers[]");
        assert_eq!(mp.stats.total, 715_976);
        assert_eq!(mp.stats.nonzero, 694_058);
        assert_eq!(mp.stats.executable, 694_058);
        assert_eq!(mp.stats.unique, 694_055);
        assert_eq!(mp.stats.from_relocation, 694_058);
        assert_eq!(mp.stats.from_file, 0);

        // The known first entries of this build, from the device namer.
        assert_eq!(mp.entries[0], 0x0915_4144);
        assert_eq!(mp.entries[3], 0x0A74_393C);
    }

    #[test]
    fn rejects_wrong_count() {
        let elf = fake_elf(&[(0, 0, 0x1000, PF_X)]);
        let map = ElfSegmentMap::from_elf64(&elf).unwrap();
        let path = write_snapshot("count", &[0x100]);
        let err = MethodPointers::load(&path, 2, None, &map, None).unwrap_err();
        assert!(format!("{err}").contains("declares 2 method definitions"));
        std::fs::remove_file(path).ok();
    }
}
