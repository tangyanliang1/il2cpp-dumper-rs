//! ELF dynamic relocations for the MHY static path.
//!
//! Android ships `DT_ANDROID_RELA` sections: the `Elf64_Rela` array is
//! *compressed* with the APS2 scheme, so `readelf -r` prints nothing for it and
//! naive `size / 24` arithmetic under-counts by an order of magnitude. That is
//! exactly how this sample's `.rela.dyn` (4,478,121 B) was once read as 186,546
//! relocations when it actually holds 1,722,302.
//!
//! This matters for P2: the flat `methodPointers[]` array lives in
//! `.data.rel.ro`, and its file bytes are all zero. The values only exist as
//! `R_AARCH64_RELATIVE` addends in this relocation table. Decoding it turns a
//! runtime snapshot into a purely static read.
//!
//! Deliberately independent of [`crate::formats::elf::Elf`]: the MHY path must
//! not depend on the standard parser succeeding, and only the dynamic tags plus
//! one section body are needed.

use std::collections::HashMap;

use crate::error::{Error, Result};
use crate::il2cpp::mhy_runtime::ElfSegmentMap;

/// `DT_NULL`.
const DT_NULL: i64 = 0;
/// `DT_RELA` / `DT_RELASZ` (plain, uncompressed).
const DT_RELA: i64 = 7;
const DT_RELASZ: i64 = 8;
/// `DT_ANDROID_REL` / `DT_ANDROID_RELSZ` (compressed, no addend). Detected only
/// to explain why such an image is unsupported: the value has to be read back
/// from the target slot, which is precisely the zero-filled region being
/// reconstructed.
const DT_ANDROID_REL: i64 = 0x6000_000f;
const DT_ANDROID_RELSZ: i64 = 0x6000_0010;
/// `DT_ANDROID_RELA` / `DT_ANDROID_RELASZ` (compressed, with addend).
const DT_ANDROID_RELA: i64 = 0x6000_0011;
const DT_ANDROID_RELASZ: i64 = 0x6000_0012;

/// `R_AARCH64_RELATIVE` / `R_X86_64_RELATIVE`.
const R_AARCH64_RELATIVE: u32 = 1027;
const R_X86_64_RELATIVE: u32 = 8;

/// Relocation entries that matter here: `r_offset` → addend, RELATIVE only.
pub struct RelocationMap {
    relative: HashMap<u64, u64>,
    /// Total entries decoded, including types this module ignores.
    pub total: usize,
    /// Entries whose target lies past every `p_filesz`, i.e. in `.bss`. Those
    /// slots do not exist in the file, so their addends are recorded as counts
    /// only — nothing readable can depend on them.
    pub bss_entries: usize,
    /// True when the section was APS2-compressed.
    pub packed: bool,
}

impl std::fmt::Debug for RelocationMap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelocationMap")
            .field("relative", &self.relative.len())
            .field("total", &self.total)
            .field("packed", &self.packed)
            .finish()
    }
}

impl RelocationMap {
    /// Build a map from `(r_offset, addend)` pairs. Needed by callers that
    /// reconstruct the map from another source; not a decode path.
    pub fn from_relative_pairs(pairs: impl IntoIterator<Item = (u64, u64)>) -> Self {
        let relative: HashMap<u64, u64> = pairs.into_iter().collect();
        Self {
            total: relative.len(),
            relative,
            bss_entries: 0,
            packed: false,
        }
    }

    /// Addend for a `RELATIVE` relocation writing to `va`, if any.
    pub fn addend_at(&self, va: u64) -> Option<u64> {
        self.relative.get(&va).copied()
    }

    /// Number of RELATIVE relocations retained.
    pub fn len(&self) -> usize {
        self.relative.len()
    }

    pub fn is_empty(&self) -> bool {
        self.relative.is_empty()
    }

    /// Iterate `(r_offset, addend)` over RELATIVE relocations.
    pub fn iter(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.relative.iter().map(|(&k, &v)| (k, v))
    }

    /// Check that `code_reg` is really the `Il2CppCodeRegistration` of this
    /// build, using the two pointer slots that bracket `methodPointers[]`:
    /// `+0x18` holds the table start and `+0x60` holds `table + 8 * count`.
    ///
    /// This is what pins the table *base*: the per-slot acceptance checks
    /// (non-zero count, alignment, executable range) are all shift-invariant
    /// for a one-slot error, so without this an off-by-one VA still validates.
    pub fn verify_code_registration(
        &self,
        code_reg_va: u64,
        table_va: u64,
        count: u64,
    ) -> Result<()> {
        let expected_end = table_va + count.saturating_mul(8);
        let got_start = self.addend_at(code_reg_va + 0x18);
        let got_end = self.addend_at(code_reg_va + 0x60);
        if got_start != Some(table_va) {
            return Err(Error::InvalidFormat(format!(
                "CodeRegistration {code_reg_va:#X} +0x18 points at {}, but the profile declares \
                 methodPointers[] at {table_va:#X}; one of the two is wrong for this build",
                got_start.map(|v| format!("{v:#X}")).unwrap_or_else(|| "nothing".into())
            )));
        }
        if got_end != Some(expected_end) {
            return Err(Error::InvalidFormat(format!(
                "CodeRegistration {code_reg_va:#X} +0x60 points at {}, but the profile implies the \
                 table ends at {expected_end:#X} ({count} × 8 from {table_va:#X})",
                got_end.map(|v| format!("{v:#X}")).unwrap_or_else(|| "nothing".into())
            )));
        }
        Ok(())
    }

    /// Decode the dynamic relocation table of an ELF64 little-endian image.
    ///
    /// Returns `Ok(None)` when the image carries no dynamic relocation table —
    /// that is a property of the sample, not an error.
    pub fn from_elf64(data: &[u8], segments: &ElfSegmentMap) -> Result<Option<Self>> {
        let Some((dyn_off, dyn_size)) = segments.dynamic_segment() else {
            return Ok(None);
        };
        let (rela_va, rela_sz, packed) = match Self::pick_table(data, dyn_off, dyn_size)? {
            Some(v) => v,
            None => return Ok(None),
        };
        let file_off = segments.file_offset(rela_va).ok_or_else(|| {
            Error::InvalidFormat(format!(
                "Dynamic relocation table VA {rela_va:#X} is not covered by any PT_LOAD"
            ))
        })?;
        let end = file_off
            .checked_add(rela_sz)
            .ok_or_else(|| Error::InvalidFormat("Relocation table size overflows".into()))?;
        let body = data.get(file_off as usize..end as usize).ok_or_else(|| {
            Error::InvalidFormat(format!(
                "Dynamic relocation table {file_off:#X}..{end:#X} is past the end of the image \
                 ({} bytes)",
                data.len()
            ))
        })?;

        let file_end = segments.max_file_end();
        let mut map = Self {
            relative: HashMap::new(),
            total: 0,
            bss_entries: 0,
            packed,
        };
        if packed {
            map.decode_aps2(body, file_end)?;
        } else {
            map.decode_rela_array(body, file_end)?;
        }
        Ok(Some(map))
    }

    /// Find the relocation table from the dynamic entries.
    ///
    /// The tag order is not guaranteed, so all six possible tags are collected
    /// in one pass and the decision is made afterwards. `DT_ANDROID_RELA` wins:
    /// it is what real Android images ship, and `DT_RELA` may name a legacy
    /// empty table at the same time.
    fn pick_table(data: &[u8], dyn_off: u64, dyn_size: u64) -> Result<Option<(u64, u64, bool)>> {
        let start = dyn_off as usize;
        let end = start
            .checked_add(dyn_size as usize)
            .filter(|e| *e <= data.len())
            .ok_or_else(|| Error::InvalidFormat("PT_DYNAMIC table is truncated".into()))?;

        let (mut a_rela, mut a_rela_sz, mut a_rel, mut a_rel_sz, mut rela, mut rela_sz) =
            (None, None, None, None, None, None);
        let mut pos = start;
        while pos + 16 <= end {
            let tag = i64::from_le_bytes(data[pos..pos + 8].try_into().unwrap());
            let val = u64::from_le_bytes(data[pos + 8..pos + 16].try_into().unwrap());
            pos += 16;
            match tag {
                DT_NULL => break,
                DT_ANDROID_RELA => a_rela = Some(val),
                DT_ANDROID_RELASZ => a_rela_sz = Some(val),
                DT_ANDROID_REL => a_rel = Some(val),
                DT_ANDROID_RELSZ => a_rel_sz = Some(val),
                DT_RELA => rela = Some(val),
                DT_RELASZ => rela_sz = Some(val),
                _ => {}
            }
        }

        if let (Some(va), Some(sz)) = (a_rela, a_rela_sz) {
            return Ok(Some((va, sz, true)));
        }
        if a_rel.is_some() && a_rel_sz.is_some() {
            return Err(Error::InvalidFormat(
                "This image only carries DT_ANDROID_REL (packed, no addend): the pointer values \
                 would have to be read back from the target slots, which is exactly the \
                 zero-filled region the static path is meant to reconstruct. A memory snapshot \
                 is required for such a build."
                    .into(),
            ));
        }
        if let (Some(va), Some(sz)) = (rela, rela_sz) {
            return Ok(Some((va, sz, false)));
        }
        Ok(None)
    }

    /// Plain `Elf64_Rela[]`: 24 bytes per entry.
    fn decode_rela_array(&mut self, body: &[u8], file_end: u64) -> Result<()> {
        if body.len() % 24 != 0 {
            return Err(Error::InvalidFormat(format!(
                "DT_RELA table is {} bytes, not a multiple of 24",
                body.len()
            )));
        }
        for chunk in body.chunks_exact(24) {
            let r_offset = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
            let r_info = u64::from_le_bytes(chunk[8..16].try_into().unwrap());
            let r_addend = u64::from_le_bytes(chunk[16..24].try_into().unwrap());
            self.total += 1;
            if Self::is_relative(r_info) {
                if r_offset < file_end {
                    self.relative.insert(r_offset, r_addend);
                } else {
                    self.bss_entries += 1;
                }
            }
        }
        Ok(())
    }

    fn is_relative(r_info: u64) -> bool {
        matches!(
            (r_info & 0xffff_ffff) as u32,
            R_AARCH64_RELATIVE | R_X86_64_RELATIVE
        )
    }

    /// Decode an APS2-compressed relocation section.
    ///
    /// Layout (Android `linker` / `relocation_packer`):
    ///
    /// ```text
    /// "APS2"
    /// uleb128 relocation_count
    /// uleb128 groups_offset        (from the end of the header)
    /// group*:  sleb128 size_in_entries
    ///          u8      flags
    ///          [sleb128 group_addend]  if HAS_ADDEND && GROUPED_BY_ADDEND
    ///          [sleb128 group_delta ]  if GROUPED_BY_OFFSET_DELTA
    ///          [sleb128 group_info  ]  if GROUPED_BY_INFO
    ///          per entry, in order:
    ///            [sleb128 offset_delta] if !GROUPED_BY_OFFSET_DELTA
    ///            [sleb128 r_info      ] if !GROUPED_BY_INFO
    ///            [sleb128 addend_delta] if HAS_ADDEND && !GROUPED_BY_ADDEND
    /// ```
    ///
    /// `r_offset` and `r_addend` are running sums across the whole section.
    /// `file_end` is the largest file-backed VA; relocations are allowed to
    /// target `.bss` beyond it (counted, not stored).
    fn decode_aps2(&mut self, body: &[u8], file_end: u64) -> Result<()> {
        if body.len() < 4 || &body[0..4] != b"APS2" {
            return Err(Error::InvalidFormat(
                "DT_ANDROID_RELA section does not start with the 'APS2' magic".into(),
            ));
        }
        let mut cur = 4usize;
        let count = read_uleb(body, &mut cur)? as usize;
        let groups_off = read_uleb(body, &mut cur)? as usize;
        cur = cur
            .checked_add(groups_off)
            .filter(|p| *p <= body.len())
            .ok_or_else(|| {
                Error::InvalidFormat(format!(
                    "APS2 group stream offset {groups_off} points past the section ({} bytes)",
                    body.len()
                ))
            })?;

        const GROUPED_BY_INFO: u8 = 1;
        const GROUPED_BY_OFFSET_DELTA: u8 = 2;
        const GROUPED_BY_ADDEND: u8 = 4;
        const HAS_ADDEND: u8 = 8;

        let mut offset: i64 = 0;
        let mut addend: i64 = 0;
        let mut done = 0usize;
        while done < count {
            let group_size = read_sleb(body, &mut cur)?;
            if group_size < 0 {
                return Err(Error::InvalidFormat(format!(
                    "APS2 group at entry {done} declares a negative size ({group_size})"
                )));
            }
            let flags = *body.get(cur).ok_or_else(|| {
                Error::InvalidFormat("APS2 group flags run past the section".into())
            })?;
            cur += 1;
            if flags & !0x0f != 0 {
                return Err(Error::InvalidFormat(format!(
                    "APS2 group at entry {done} has unknown flag bits {flags:#04x}"
                )));
            }
            let group_addend = if flags & HAS_ADDEND != 0 && flags & GROUPED_BY_ADDEND != 0 {
                read_sleb(body, &mut cur)?
            } else {
                0
            };
            let group_delta = if flags & GROUPED_BY_OFFSET_DELTA != 0 {
                read_sleb(body, &mut cur)?
            } else {
                0
            };
            let group_info = if flags & GROUPED_BY_INFO != 0 {
                read_sleb(body, &mut cur)?
            } else {
                0
            };

            for _ in 0..group_size {
                if done >= count {
                    break;
                }
                offset = if flags & GROUPED_BY_OFFSET_DELTA != 0 {
                    offset.wrapping_add(group_delta)
                } else {
                    offset.wrapping_add(read_sleb(body, &mut cur)?)
                };
                let r_info = if flags & GROUPED_BY_INFO != 0 {
                    group_info
                } else {
                    read_sleb(body, &mut cur)?
                };
                if flags & HAS_ADDEND != 0 {
                    if flags & GROUPED_BY_ADDEND != 0 {
                        addend = group_addend;
                    } else {
                        addend = addend.wrapping_add(read_sleb(body, &mut cur)?);
                    }
                } else {
                    addend = 0;
                }
                self.total += 1;
                if Self::is_relative(r_info as u64) {
                    if offset < 0 {
                        return Err(Error::InvalidFormat(format!(
                            "APS2 relocation has a negative target ({offset})"
                        )));
                    }
                    let target = offset as u64;
                    if target < file_end {
                        self.relative.insert(target, addend as u64);
                    } else {
                        self.bss_entries += 1;
                    }
                }
                done += 1;
            }
        }
        Ok(())
    }
}

fn read_uleb(buf: &[u8], cur: &mut usize) -> Result<u64> {
    let mut result: u64 = 0;
    let mut shift = 0u32;
    loop {
        let byte = *buf.get(*cur).ok_or_else(|| {
            Error::InvalidFormat("APS2 uleb128 runs past the end of the section".into())
        })?;
        *cur += 1;
        if shift >= 64 {
            return Err(Error::InvalidFormat("APS2 uleb128 overflow".into()));
        }
        result |= ((byte & 0x7f) as u64) << shift;
        shift += 7;
        if byte & 0x80 == 0 {
            return Ok(result);
        }
    }
}

fn read_sleb(buf: &[u8], cur: &mut usize) -> Result<i64> {
    let mut result: i64 = 0;
    let mut shift: u32 = 0;
    loop {
        let byte = *buf.get(*cur).ok_or_else(|| {
            Error::InvalidFormat("APS2 sleb128 runs past the end of the section".into())
        })?;
        *cur += 1;
        if shift >= 64 {
            return Err(Error::InvalidFormat("APS2 sleb128 overflow".into()));
        }
        result |= ((byte & 0x7f) as i64) << shift;
        shift += 7;
        if byte & 0x80 == 0 {
            if shift < 64 && byte & 0x40 != 0 {
                result |= -(1i64 << shift);
            }
            return Ok(result);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_uleb(out: &mut Vec<u8>, mut v: u64) {
        loop {
            let byte = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                out.push(byte);
                return;
            }
            out.push(byte | 0x80);
        }
    }

    fn push_sleb(out: &mut Vec<u8>, mut v: i64) {
        loop {
            let byte = (v & 0x7f) as u8;
            v >>= 7;
            let done = (v == 0 && byte & 0x40 == 0) || (v == -1 && byte & 0x40 != 0);
            if done {
                out.push(byte);
                return;
            }
            out.push(byte | 0x80);
        }
    }

    /// Two groups, each one RELATIVE entry, grouped-by-info + grouped-by-delta.
    /// `group_delta` is the step from the previous entry, so the first group
    /// carries the absolute start.
    fn aps2_sample() -> Vec<u8> {
        let mut out = b"APS2".to_vec();
        push_uleb(&mut out, 2); // relocation_count
        push_uleb(&mut out, 0); // groups offset (relative to the header end)
        for (delta, addend_delta) in [(0x1000i64, 0x20i64), (0x8, 0x20)] {
            push_sleb(&mut out, 1); // group_size (entries)
            out.push(0x01 | 0x02 | 0x08); // INFO | OFFSET_DELTA | HAS_ADDEND
            push_sleb(&mut out, delta);
            push_sleb(&mut out, R_AARCH64_RELATIVE as i64);
            push_sleb(&mut out, addend_delta);
        }
        out
    }

    #[test]
    fn decodes_aps2_grouped_relocations() {
        let body = aps2_sample();
        let mut map = RelocationMap {
            relative: HashMap::new(),
            total: 0,
            bss_entries: 0,
            packed: true,
        };
        map.decode_aps2(&body, 0x1_0000).unwrap();
        assert_eq!(map.total, 2);
        assert_eq!(map.addend_at(0x1000), Some(0x20));
        assert_eq!(map.addend_at(0x1008), Some(0x40));
    }

    #[test]
    fn aps2_rejects_short_header_and_bad_magic() {
        let mut map = RelocationMap {
            relative: HashMap::new(),
            total: 0,
            bss_entries: 0,
            packed: true,
        };
        assert!(map.decode_aps2(b"APS", 0x1000).is_err());
        assert!(map.decode_aps2(b"NOPE\x00\x00", 0x1000).is_err());
    }

    #[test]
    fn code_registration_anchor_pins_the_table_base() {
        let count = 4u64;
        let table = 0x146C0DC8u64;
        let code_reg = 0x1413EF10u64;
        let map = RelocationMap::from_relative_pairs([
            (code_reg + 0x18, table),
            (code_reg + 0x60, table + 8 * count),
        ]);
        assert!(map.verify_code_registration(code_reg, table, count).is_ok());

        // One slot off must be rejected: the per-slot checks cannot see it.
        let shifted = table + 8;
        assert!(map.verify_code_registration(code_reg, shifted, count).is_err());
        // Wrong count must be rejected too.
        assert!(map.verify_code_registration(code_reg, table, count + 1).is_err());
        // Wrong CodeRegistration base must be rejected.
        assert!(map.verify_code_registration(code_reg + 8, table, count).is_err());
    }

    #[test]
    fn plain_rela_array_keeps_relative_only() {
        let mut body = Vec::new();
        for (offset, info, addend) in [
            (0x2000u64, R_AARCH64_RELATIVE as u64, 0x100u64),
            (0x2008, 257, 0x200), // ABS64, ignored
        ] {
            body.extend_from_slice(&offset.to_le_bytes());
            body.extend_from_slice(&info.to_le_bytes());
            body.extend_from_slice(&addend.to_le_bytes());
        }
        let mut map = RelocationMap {
            relative: HashMap::new(),
            total: 0,
            bss_entries: 0,
            packed: false,
        };
        map.decode_rela_array(&body, 0x1_0000).unwrap();
        assert_eq!(map.total, 2);
        assert_eq!(map.len(), 1);
        assert_eq!(map.addend_at(0x2000), Some(0x100));
    }
}
