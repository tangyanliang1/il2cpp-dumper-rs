//! Static `Il2CppType` table (P3 precondition).
//!
//! Field records carry a `type_index` into the runtime `Il2CppType` array, so
//! without that array a field type stays a bare number. On this build the array
//! is **file-backed**: 672,410 records of 16 bytes in `.data.rel.ro` at
//! VA `0x14C400F0`. The `bits` half carries the kind; `data` carries a typeDef
//! index for CLASS/VALUETYPE only —
//!
//! ```text
//! struct Il2CppType {   // 16 bytes, aarch64
//!     void*  data;      // kind-dependent: typeDef index for CLASS/VALUETYPE,
//!                       //   runtime pointer/index for PTR/ARRAY/GENERICINST
//!     u32    bits;      // attrs:16 | kind:8 | num_mods:6 | byref:1 | pinned:1
//! }
//! ```
//!
//! PTR/ARRAY/SZARRAY entries are all-zero `data` in this image (verified:
//! 128 PTR, 9,352 SZARRAY and 88 ARRAY records, every one `data == 0`), so this
//! module reports the *kind* and the typeDef index rather than pretending to
//! resolve pointer chains.
//!
//! Acceptance evidence (2026-12-01, `libyuanshen.so` 9d59283b):
//! 672,410 records; a 64-record stretch of illegal kind starts exactly at that
//! index; **every** CLASS (177,807) and VALUETYPE (44,746) record points at a
//! typeDef index `< 86,629` (`sections.type_defs.count`, max observed 86,626);
//! and the two independent anchors resolve — `Vector3.x` / `Vector3.kEpsilon`
//! are `float` (kind 0x0C) and `Vector3.leftVector` is VALUETYPE with
//! `data = 2323` (`UnityEngine.Vector3`).

use crate::error::{Error, Result};
use crate::il2cpp::mhy_runtime::ElfSegmentMap;

/// One decoded `Il2CppType` record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Il2CppTypeRecord {
    /// Raw `data` word as stored in the image.
    pub data: u64,
    pub attrs: u16,
    pub kind: u8,
    pub num_mods: u8,
    pub byref: bool,
    pub pinned: bool,
}

/// `Il2CppType::type` values used by the metadata (upstream `Il2CppTypeEnum`).
pub fn kind_name(kind: u8) -> &'static str {
    match kind {
        0x01 => "void",
        0x02 => "bool",
        0x03 => "char",
        0x04 => "sbyte",
        0x05 => "byte",
        0x06 => "short",
        0x07 => "ushort",
        0x08 => "int",
        0x09 => "uint",
        0x0a => "long",
        0x0b => "ulong",
        0x0c => "float",
        0x0d => "double",
        0x0e => "string",
        0x0f => "ptr",
        0x10 => "byref",
        0x11 => "valuetype",
        0x12 => "class",
        0x13 => "var",
        0x14 => "array",
        0x15 => "genericinst",
        0x16 => "typedbyref",
        0x18 => "intptr",
        0x19 => "uintptr",
        0x1a => "fnptr",
        0x1b => "object",
        0x1c => "szarray",
        0x1d => "mvar",
        0x1e => "cmod_reqd",
        0x1f => "cmod_opt",
        0x20 => "internal",
        0x21 => "modifier",
        0x22 => "sentinel",
        0x23 => "pinned",
        0x40 => "enum",
        _ => "unknown",
    }
}

impl Il2CppTypeRecord {
    fn from_bytes(chunk: &[u8]) -> Self {
        let data = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
        let bits = u32::from_le_bytes(chunk[8..12].try_into().unwrap());
        Self {
            data,
            attrs: (bits & 0xffff) as u16,
            kind: ((bits >> 16) & 0xff) as u8,
            num_mods: ((bits >> 24) & 0x3f) as u8,
            byref: (bits >> 30) & 1 != 0,
            pinned: (bits >> 31) & 1 != 0,
        }
    }

    /// Only CLASS and VALUETYPE keep a typeDef index in `data` on this build.
    pub fn type_def_index(&self) -> Option<u32> {
        match self.kind {
            0x11 | 0x12 => Some(self.data as u32),
            _ => None,
        }
    }
}

/// Read `u32` field `add` of record `index` in a strided metadata section.
fn section_u32(meta: &crate::il2cpp::mhy::MhyMetadata, name: &str, index: u64, add: u64) -> Option<u32> {
    let section = meta.section(name)?;
    if index >= section.count {
        return None;
    }
    let rel = section.offset + section.stride * index + add;
    let bytes = meta.payload_slice(rel, 4)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// Name of a generic parameter (`VAR` / `MVAR` records carry its index in `data`).
pub fn generic_parameter_name(
    decoder: &crate::il2cpp::mhy_decode::MhyDecoder<'_>,
    param_index: u32,
) -> Option<String> {
    let token = section_u32(decoder.metadata(), "generic_parameters", u64::from(param_index), 0)?;
    decoder.string_from_token(token)
}

/// Human-readable type label for a field/parameter `type_index`.
///
/// Returns `(kind, name)`. The name is empty unless the record actually carries
/// a resolvable type: CLASS/VALUETYPE keep a typeDef index, VAR/MVAR keep a
/// generic-parameter index, primitives are named by their kind. PTR/ARRAY/
/// SZARRAY/GENERICINST report the kind and an empty name — their `data` holds no
/// usable link in this image (see the design doc §0.11.2), so no name is invented.
pub fn resolve_type_label(
    table: &TypeTable,
    decoder: &crate::il2cpp::mhy_decode::MhyDecoder<'_>,
    type_defs: &[crate::il2cpp::mhy_decode::MhyTypeDef],
    type_index: u32,
) -> (String, String) {
    let Some(rec) = table.get(u64::from(type_index)) else {
        return ("out_of_range".to_string(), String::new());
    };
    let kind = kind_name(rec.kind).to_string();
    if matches!(rec.kind, 0x13 | 0x1e) {
        let name = generic_parameter_name(decoder, rec.data as u32).unwrap_or_default();
        return (kind, name);
    }
    let Some(td) = rec.type_def_index() else {
        return (kind, String::new());
    };
    let name = type_defs
        .get(td as usize)
        .map(|def| def.display_name())
        .unwrap_or_default();
    (kind, name)
}

/// The flat `Il2CppType[]` array of one image.
pub struct TypeTable {
    records: Vec<Il2CppTypeRecord>,
    /// Link-time VA the array was read from.
    pub table_va: u64,
}

impl std::fmt::Debug for TypeTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TypeTable")
            .field("table_va", &format_args!("{:#X}", self.table_va))
            .field("count", &self.records.len())
            .finish()
    }
}

impl TypeTable {
    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn get(&self, index: u64) -> Option<Il2CppTypeRecord> {
        self.records.get(index as usize).copied()
    }

    pub fn iter(&self) -> impl Iterator<Item = (u64, Il2CppTypeRecord)> + '_ {
        self.records
            .iter()
            .enumerate()
            .map(|(i, r)| (i as u64, *r))
    }

    /// Read the array from the image and validate it against the metadata.
    ///
    /// `type_def_count` is `sections.type_defs.count`: it is what makes the
    /// check meaningful — every CLASS/VALUETYPE record must point inside it.
    pub fn load(
        data: &[u8],
        elfs: &ElfSegmentMap,
        table_va: u64,
        count: u64,
        type_def_count: u64,
    ) -> Result<Self> {
        if count == 0 {
            return Err(Error::InvalidFormat(
                "type table declares 0 records".into(),
            ));
        }
        let off = elfs.file_offset(table_va).ok_or_else(|| {
            Error::InvalidFormat(format!(
                "Il2CppType[] VA {table_va:#X} is not covered by any PT_LOAD"
            ))
        })?;
        let end = off
            .checked_add(count * 16)
            .ok_or_else(|| Error::InvalidFormat("Il2CppType[] size overflows".into()))?;
        let bytes = data.get(off as usize..end as usize).ok_or_else(|| {
            Error::InvalidFormat(format!(
                "Il2CppType[] {off:#X}..{end:#X} ({count} × 16) is not fully inside the {}-byte image",
                data.len()
            ))
        })?;

        let mut records = Vec::with_capacity(count as usize);
        let mut bad_kind = 0u64;
        let mut bad_type_def = 0u64;
        let mut first_bad = None;
        for (i, chunk) in bytes.chunks_exact(16).enumerate() {
            let rec = Il2CppTypeRecord::from_bytes(chunk);
            // kind 0 is "END" in the enum and never a real field type; a sparse
            // handful is tolerated (padding), a flood means the base is wrong.
            if rec.kind == 0 {
                bad_kind += 1;
            }
            if let Some(td) = rec.type_def_index() {
                if u64::from(td) >= type_def_count {
                    bad_type_def += 1;
                    if first_bad.is_none() {
                        first_bad = Some((i, rec));
                    }
                }
            }
            records.push(rec);
        }
        if bad_kind * 100 > count {
            return Err(Error::InvalidFormat(format!(
                "Il2CppType[] at {table_va:#X} has {bad_kind} of {count} records with kind 0; \
                 this is not a type array"
            )));
        }
        if bad_type_def > 0 {
            let (i, rec) = first_bad.unwrap();
            return Err(Error::InvalidFormat(format!(
                "Il2CppType[] record {i} is kind {} (0x{:X}) with typeDef index {} but the profile \
                 declares only {type_def_count} typeDefs; the table VA or count is wrong",
                kind_name(rec.kind),
                rec.kind,
                rec.data
            )));
        }
        Ok(Self {
            records,
            table_va,
        })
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
            data[off..off + 4].copy_from_slice(&1u32.to_le_bytes());
            data[off + 4..off + 8].copy_from_slice(&flags.to_le_bytes());
            data[off + 8..off + 16].copy_from_slice(&offset.to_le_bytes());
            data[off + 16..off + 24].copy_from_slice(&vaddr.to_le_bytes());
            data[off + 32..off + 40].copy_from_slice(&filesz.to_le_bytes());
            data[off + 40..off + 48].copy_from_slice(&filesz.to_le_bytes());
        }
        data
    }

    fn record(data: u64, kind: u8) -> [u8; 16] {
        let bits = (u32::from(kind) << 16) | 2; // attrs = 2
        let mut out = [0u8; 16];
        out[0..8].copy_from_slice(&data.to_le_bytes());
        out[8..12].copy_from_slice(&bits.to_le_bytes());
        out
    }

    #[test]
    fn decodes_kind_and_typedindex() {
        let mut elf = fake_elf(&[(0, 0, 0x1000, 6)]);
        elf.resize(0x1000, 0);
        let off = 0x100;
        elf[off..off + 16].copy_from_slice(&record(2323, 0x11)); // Vector3: VALUETYPE
        elf[off + 16..off + 32].copy_from_slice(&record(0, 0x0c)); // float
        let map = ElfSegmentMap::from_elf64(&elf).unwrap();
        let table = TypeTable::load(&elf, &map, off as u64, 2, 86_629).unwrap();
        assert_eq!(table.len(), 2);
        let v = table.get(0).unwrap();
        assert_eq!(v.kind, 0x11);
        assert_eq!(kind_name(v.kind), "valuetype");
        assert_eq!(v.type_def_index(), Some(2323));
        assert_eq!(v.attrs, 2);
        let f = table.get(1).unwrap();
        assert_eq!(kind_name(f.kind), "float");
        assert_eq!(f.type_def_index(), None);
        assert!(table.get(2).is_none());
    }

    /// Real-sample test: the array must resolve the two independent anchors.
    #[test]
    fn live_type_table_resolves_known_fields() {
        let (Ok(metadata_path), Ok(profile_path)) =
            (std::env::var("MHY_METADATA"), std::env::var("MHY_PROFILE"))
        else {
            return;
        };
        let profile = crate::il2cpp::mhy_profile::MhyProfile::load(std::path::Path::new(
            &profile_path,
        ))
        .expect("load profile");
        let Some(so) = crate::il2cpp::mhy_runtime::locate_binary_next_to(&metadata_path, &profile)
        else {
            return;
        };
        let data = std::fs::read(&so).expect("read .so");
        let map = ElfSegmentMap::from_elf64(&data).expect("PT_LOAD map");
        let rt = profile.runtime.expect("runtime block");
        let table = TypeTable::load(
            &data,
            &map,
            rt.type_table_va.expect("type_table_va"),
            rt.type_table_count.expect("type_table_count"),
            86_629,
        )
        .expect("static Il2CppType[]");

        assert_eq!(table.len(), 672_410);
        // Vector3.x / y / z and kEpsilon are float; leftVector is Vector3 itself.
        for idx in [442_037u64, 435_455] {
            let rec = table.get(idx).expect("record");
            assert_eq!(kind_name(rec.kind), "float", "type index {idx}");
        }
        let left = table.get(442_462).expect("record");
        assert_eq!(kind_name(left.kind), "valuetype");
        assert_eq!(left.type_def_index(), Some(2323));
    }

    /// Real-sample test: generic parameter names resolve through the
    /// `generic_parameters` section (plain u32 name token, no position mask).
    #[test]
    fn live_generic_parameter_names() {
        let (Ok(metadata_path), Ok(profile_path)) =
            (std::env::var("MHY_METADATA"), std::env::var("MHY_PROFILE"))
        else {
            return;
        };
        let profile = crate::il2cpp::mhy_profile::MhyProfile::load(std::path::Path::new(
            &profile_path,
        ))
        .expect("load profile");
        let data = std::fs::read(&metadata_path).expect("read metadata");
        let meta = crate::il2cpp::mhy::MhyMetadata::new(data, profile).expect("parse metadata");
        let decoder = crate::il2cpp::mhy_decode::MhyDecoder::new(&meta);

        // ValueTuple`1's T1 and Dictionary`2's TValue/TKey.
        assert_eq!(generic_parameter_name(&decoder, 29).as_deref(), Some("T1"));
        assert_eq!(
            generic_parameter_name(&decoder, 419).as_deref(),
            Some("TValue")
        );
        assert_eq!(
            generic_parameter_name(&decoder, 420).as_deref(),
            Some("TKey")
        );
    }

    #[test]
    fn rejects_typed_index_past_the_metadata() {
        let mut elf = fake_elf(&[(0, 0, 0x1000, 6)]);
        elf.resize(0x1000, 0);
        elf[0x100..0x110].copy_from_slice(&record(999_999, 0x12)); // CLASS, out of range
        let map = ElfSegmentMap::from_elf64(&elf).unwrap();
        let err = TypeTable::load(&elf, &map, 0x100, 1, 86_629).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("typeDef index 999999"), "{msg}");
    }

    #[test]
    fn rejects_a_window_that_is_not_a_type_array() {
        let mut elf = fake_elf(&[(0, 0, 0x1000, 6)]);
        elf.resize(0x1000, 0); // all zero => every record has kind 0
        let map = ElfSegmentMap::from_elf64(&elf).unwrap();
        let err = TypeTable::load(&elf, &map, 0x100, 64, 86_629).unwrap_err();
        assert!(format!("{err}").contains("not a type array"));
    }

    #[test]
    fn rejects_table_outside_the_image() {
        let mut elf = fake_elf(&[(0, 0, 0x1000, 6)]);
        elf.resize(0x1000, 0);
        let map = ElfSegmentMap::from_elf64(&elf).unwrap();
        let err = TypeTable::load(&elf, &map, 0x100, 4096, 86_629).unwrap_err();
        assert!(format!("{err}").contains("not fully inside"));
        let err = TypeTable::load(&elf, &map, 0x9000, 1, 86_629).unwrap_err();
        assert!(format!("{err}").contains("not covered by any PT_LOAD"));
    }
}
