//! MHY runtime tables (P2).
//!
//! The on-disk `libyuanshen.so` of this build does **not** contain the flat
//! `methodPointers[]` array: the declared PE-sample address maps into a
//! zero-filled region, and a full-file scan finds no contiguous run of code
//! pointers long enough to be the table (see the design doc §2.2). What *does*
//! exist is a runtime snapshot taken from a live process: 715,976 `u64` values,
//! global method index → link-time code VA, bias already subtracted.
//!
//! So P2 works as: profile declares the expected count / SHA-256 of the
//! snapshot, the CLI supplies the snapshot file, and this module validates it
//! against the real ELF (executable PT_LOAD, 4-byte alignment) before anything
//! is reported. A snapshot that does not look like link-time code addresses is
//! rejected rather than silently rewritten.

use std::path::Path;

use crate::error::{Error, Result};
use crate::utils::sha256_hex;

const PT_LOAD: u32 = 1;
const PF_X: u32 = 1;

/// Minimal PT_LOAD map from raw ELF64 bytes.
///
/// Deliberately not `Elf::new`: the MHY path must not depend on the standard
/// parser succeeding, and only the three numbers per segment are needed.
pub struct ElfSegmentMap {
    /// `(vaddr, offset, filesz, memsz, flags)`
    segments: Vec<(u64, u64, u64, u64, u32)>,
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
            }
        }
        if segments.is_empty() {
            return Err(Error::InvalidFormat(
                "ELF image has no PT_LOAD segment".into(),
            ));
        }
        Ok(Self { segments })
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

    pub fn executable_ranges(&self) -> Vec<(u64, u64)> {
        self.segments
            .iter()
            .filter(|s| s.4 & PF_X != 0)
            .map(|s| (s.0, s.0.saturating_add(s.2)))
            .collect()
    }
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
            "snapshot_sha256": self.snapshot_sha256,
        })
    }
}

/// Loaded flat `methodPointers[]` snapshot: `u64` per global method id.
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

impl MethodPointers {
    /// Read a snapshot and validate it against the profile and the ELF.
    ///
    /// `expected_count` comes from the profile's `method_defs.count`; a
    /// mismatch means the snapshot belongs to another build and is rejected.
    /// `expected_sha256` (optional) pins the exact snapshot bytes.
    pub fn load(
        path: &Path,
        expected_count: u64,
        expected_sha256: Option<&str>,
        elfs: &ElfSegmentMap,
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
            ..Default::default()
        };
        let mut unaligned_samples = Vec::new();
        for chunk in bytes.chunks_exact(8) {
            let mut b = [0u8; 8];
            b.copy_from_slice(chunk);
            let va = u64::from_le_bytes(b);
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

        if stats.nonzero == 0 {
            return Err(Error::InvalidFormat(
                "Method-pointer snapshot is entirely zero; nothing to map".into(),
            ));
        }
        if stats.executable_ratio < 0.90 {
            return Err(Error::InvalidFormat(format!(
                "Only {:.2}% of non-zero snapshot entries land in an executable PT_LOAD \
                 segment (sample: {}). This snapshot does not hold link-time code VAs — \
                 most likely it still carries runtime addresses with a load bias applied; \
                 subtract the bias before feeding it here.",
                stats.executable_ratio * 100.0,
                unaligned_samples.join(", ")
            )));
        }
        if stats.aligned != stats.nonzero {
            return Err(Error::InvalidFormat(format!(
                "{} non-zero entries are not 4-byte aligned (ARM64 instruction alignment), \
                 e.g. {}; the snapshot is not plain code VAs",
                stats.nonzero - stats.aligned,
                unaligned_samples.join(", ")
            )));
        }

        let sha = Some(sha256_hex(&bytes));
        if let Some(expected) = expected_sha256 {
            let got = sha.as_deref().unwrap_or("");
            if got != expected {
                return Err(Error::InvalidFormat(format!(
                    "Method-pointer snapshot SHA-256 mismatch: profile says {expected}, \
                     file is {got}"
                )));
            }
        }
        stats.snapshot_sha256 = sha;

        let mut sorted: Vec<u64> = entries.iter().copied().filter(|v| *v != 0).collect();
        sorted.sort_unstable();
        sorted.dedup();
        stats.unique = sorted.len() as u64;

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
        let mp = MethodPointers::load(&path, 4, None, &map).unwrap();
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
        let err = MethodPointers::load(&path, 2, None, &map).unwrap_err();
        assert!(format!("{err}").contains("executable PT_LOAD"));
        std::fs::remove_file(path).ok();
    }

    #[test]
    fn rejects_wrong_count() {
        let elf = fake_elf(&[(0, 0, 0x1000, PF_X)]);
        let map = ElfSegmentMap::from_elf64(&elf).unwrap();
        let path = write_snapshot("count", &[0x100]);
        let err = MethodPointers::load(&path, 2, None, &map).unwrap_err();
        assert!(format!("{err}").contains("declares 2 method definitions"));
        std::fs::remove_file(path).ok();
    }
}
