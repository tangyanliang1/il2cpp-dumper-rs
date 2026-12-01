//! MHY (miHoYo) custom IL2CPP metadata backend.
//!
//! Current HK4E `global-metadata.dat` files start with `MHY\0` and carry a
//! custom, field-obfuscated header plus proprietary section layout. They are
//! *not* standard IL2CPP metadata: patching the magic or faking a standard
//! header cannot recover the real tables.
//!
//! This backend reads the file directly and never rewrites it. All layout
//! knowledge lives in a [`MhyProfile`] bound to a specific sample, so nothing
//! here assumes numbers from another build.
//!
//! Stage status (see `docs/plans/mhy-il2cpp-dumper-rs-design.md`): P0/P1 record
//! decoding, P2 relocation-backed method pointers and Il2CppType[], plus the
//! dump.cs skeleton are implemented. Startup image names and typeDef ranges are
//! available when the authenticated companion file is attached. DummyDll,
//! generic arguments and custom attributes remain closed.

use std::path::{Path, PathBuf};

use crate::error::{Error, Result};

use super::mhy_profile::{FingerprintCheck, MhyProfile};

/// Header magic of a current MHY metadata file (`MHY\0`).
pub const MHY_MAGIC: [u8; 4] = *b"MHY\0";

/// Does this metadata begin with the MHY magic?
pub fn looks_like_mhy(data: &[u8]) -> bool {
    data.len() >= 4 && data[..4] == MHY_MAGIC
}

/// Absolute file range of one profile section.
#[derive(Debug, Clone)]
pub struct MhySectionBounds {
    pub name: String,
    /// Offset relative to the payload base.
    pub offset: u64,
    pub stride: u64,
    pub count: u64,
    /// Absolute offset inside `global-metadata.dat`.
    pub file_start: u64,
    pub file_end: u64,
}

impl MhySectionBounds {
    pub fn byte_len(&self) -> u64 {
        self.stride.saturating_mul(self.count)
    }
}

/// Absolute file range of one profile pool.
#[derive(Debug, Clone)]
pub struct MhyPoolBounds {
    pub name: String,
    pub offset: u64,
    pub size: u64,
    pub file_start: u64,
    pub file_end: u64,
}

/// A parsed (bounds-checked) MHY metadata file.
///
/// P0 only validates and describes the layout; record decoding is added by
/// the P1 decoder that borrows [`MhyMetadata::data`].
pub struct MhyMetadata {
    pub data: Vec<u8>,
    pub profile: MhyProfile,
    pub payload_base: u64,
    pub file_len: u64,
    pub sections: Vec<MhySectionBounds>,
    pub pools: Vec<MhyPoolBounds>,
    /// Optional companion startup file. Image records live here, not in the
    /// global metadata payload.
    pub startup: Option<Vec<u8>>,
    /// Non-fatal oddities found while validating the profile.
    pub warnings: Vec<String>,
}

impl MhyMetadata {
    pub fn new(data: Vec<u8>, profile: MhyProfile) -> Result<Self> {
        let file_len = data.len() as u64;

        let expected_magic = profile.magic_bytes().ok_or_else(|| {
            Error::InvalidMetadata(format!(
                "MHY profile '{}' has no usable metadata_magic",
                profile.name
            ))
        })?;
        if data.len() < 4 || data[..4] != expected_magic {
            let actual = if data.len() >= 4 {
                format!("{:02X}{:02X}{:02X}{:02X}", data[0], data[1], data[2], data[3])
            } else {
                "<short file>".to_string()
            };
            return Err(Error::InvalidMetadata(format!(
                "Metadata magic {actual} does not match MHY profile '{}' magic {:02X}{:02X}{:02X}{:02X}. \
                 Do not point an MHY profile at another build.",
                profile.name, expected_magic[0], expected_magic[1], expected_magic[2],
                expected_magic[3]
            )));
        }

        let warnings = profile.validate_extents(file_len)?;
        let payload_base = profile.payload_base;

        let sections = profile
            .sections
            .iter()
            .map(|(name, section)| MhySectionBounds {
                name: name.clone(),
                offset: section.offset,
                stride: section.stride,
                count: section.count,
                file_start: payload_base + section.offset,
                file_end: payload_base + section.end(),
            })
            .collect();

        let pools = profile
            .pools
            .iter()
            .map(|(name, pool)| MhyPoolBounds {
                name: name.clone(),
                offset: pool.offset,
                size: pool.size,
                file_start: payload_base + pool.offset,
                file_end: payload_base + pool.end(),
            })
            .collect();

        Ok(Self {
            data,
            profile,
            payload_base,
            file_len,
            sections,
            pools,
            startup: None,
            warnings,
        })
    }

    /// Attach and authenticate the companion startup metadata. The image table
    /// is an absolute file range (unlike global sections, which are payload
    /// relative), so validate that extent before the decoder reads any record.
    pub fn attach_startup(&mut self, data: Vec<u8>) -> Result<()> {
        let startup = self.profile.startup.as_ref().ok_or_else(|| {
            Error::InvalidMetadata(format!(
                "MHY profile '{}' does not declare a startup image table",
                self.profile.name
            ))
        })?;
        if let Some(expected) = startup.size {
            if data.len() as u64 != expected {
                return Err(Error::InvalidMetadata(format!(
                    "startup-metadata.dat size {} does not match profile size {expected}",
                    data.len()
                )));
            }
        }
        if let Some(expected) = startup.sha256.as_deref() {
            let actual = crate::utils::sha256_hex(&data);
            if !actual.eq_ignore_ascii_case(expected) {
                return Err(Error::InvalidMetadata(format!(
                    "startup-metadata.dat SHA-256 {actual} does not match profile {expected}"
                )));
            }
        }
        let end = startup.images.offset.checked_add(startup.images.byte_len())
            .ok_or_else(|| Error::InvalidMetadata("startup image extent overflow".into()))?;
        if end > data.len() as u64 {
            return Err(Error::InvalidMetadata(format!(
                "startup image table ends at {end}, past file size {}", data.len()
            )));
        }
        if let Some(classes) = startup.generic_classes.as_ref() {
            let class_end = classes.offset.checked_add(classes.byte_len()).ok_or_else(|| {
                Error::InvalidMetadata("startup generic-class extent overflow".into())
            })?;
            if class_end > data.len() as u64 {
                return Err(Error::InvalidMetadata(format!(
                    "startup generic-class table ends at {class_end}, past file size {}", data.len()
                )));
            }
        }
        self.startup = Some(data);
        Ok(())
    }

    pub fn section(&self, name: &str) -> Option<&MhySectionBounds> {
        self.sections.iter().find(|s| s.name == name)
    }

    pub fn count(&self, name: &str) -> Option<u64> {
        self.section(name).map(|s| s.count)
    }

    /// Payload-relative slice, bounds-checked against the real file.
    pub fn payload_slice(&self, rel_offset: u64, len: u64) -> Option<&[u8]> {
        let start = self.payload_base.checked_add(rel_offset)? as usize;
        let end = start.checked_add(len as usize)?;
        self.data.get(start..end)
    }

    /// Build the `metadata-report.json` payload.
    ///
    /// `level` gates the honest capability flags: `report` is the P0 layout
    /// report, `methods` is P1 (names + field layout), `full` additionally
    /// needs the P2 runtime tables.
    pub fn report(
        &self,
        check: &FingerprintCheck,
        level: &str,
        runtime: Option<&crate::il2cpp::mhy_runtime::MethodPointerStats>,
        type_table: Option<(u64, u64)>,
    ) -> serde_json::Value {
        let named = level == "methods" || level == "full";
        let typed = type_table.is_some();
        let has_runtime = level == "full";
        let sections: Vec<serde_json::Value> = self
            .sections
            .iter()
            .map(|s| {
                serde_json::json!({
                    "name": s.name,
                    "offset": s.offset,
                    "stride": s.stride,
                    "count": s.count,
                    "file_start": s.file_start,
                    "file_end": s.file_end,
                })
            })
            .collect();

        let pools: Vec<serde_json::Value> = self
            .pools
            .iter()
            .map(|p| {
                serde_json::json!({
                    "name": p.name,
                    "offset": p.offset,
                    "size": p.size,
                    "file_start": p.file_start,
                    "file_end": p.file_end,
                })
            })
            .collect();

        serde_json::json!({
            "format": "mhy",
            "level": level,
            "profile": self.profile.name,
            "schema": self.profile.schema,
            "metadata_sha256": check.metadata_sha256,
            "metadata_size": self.file_len,
            "binary_sha256": check.binary_sha256,
            "elf_build_id": check.elf_build_id,
            "arch": check.arch,
            "payload_base": self.payload_base,
            "type_defs": self.count("type_defs"),
            "method_defs": self.count("method_defs"),
            "field_defs": self.count("field_defs"),
            "parameter_defs": self.count("parameter_defs"),
            "property_defs": self.count("property_defs"),
            "generic_parameters": self.count("generic_parameters"),
            "sections": sections,
            "pools": pools,
            "fingerprint_checks": check.checked,
            "warnings": self.warnings,
            "runtime": match runtime {
                Some(stats) => {
                    let mut value = stats.to_json();
                    if let Some(obj) = value.as_object_mut() {
                        let status = match stats.source {
                            Some("static") => "implemented_p2_static",
                            _ => "implemented_p2_snapshot",
                        };
                        obj.insert("status".into(), serde_json::json!(status));
                    }
                    value
                }
                None => serde_json::json!({
                    "status": if has_runtime { "snapshot_missing" } else { "not_implemented_p2" },
                    "method_pointers_total": serde_json::Value::Null,
                    "method_pointers_nonzero": serde_json::Value::Null,
                }),
            },
            "il2cpp_type_table": match type_table {
                Some((va, count)) => serde_json::json!({
                    "va": format!("{va:#X}"),
                    "count": count,
                    "stride": 16,
                    "status": "read_from_static_data_rel_ro",
                }),
                None => serde_json::json!({ "status": "not_loaded" }),
            },
            "capabilities": {
                "format_identification": true,
                "section_table": true,
                "type_names": named,
                "method_names": named,
                "field_layout": named,
                "field_type_names": typed,
                "property_names": named,
                "interface_slots": named,
                "interface_type_names": typed,
                // Owner comes from the typeDef span the runtime itself slices
                // with (`sub_4340D9C`); spans are shared across a hierarchy.
                "interface_slot_owners": true,
                // Accessor slots are pure metadata arithmetic; the property
                // *type* additionally needs the `Il2CppType[]` table.
                "property_accessors": true,
                "property_types": typed,
                "parameter_names": named,
                "method_return_types": typed,
                "method_signatures": typed,
                // Nested ownership comes from the typeDef +0x20 lane (settled
                // against the `nested_types` section, design §0.18/§0.20).
                "nested_types": true,
                // `MethodAttributes` / `MethodImplAttributes` / vtable slot are
                // plain `methodDef` lanes, no runtime table needed (design §0.19).
                "method_visibility": true,
                "method_flags": true,
                "method_vtable_slots": true,
                // methodDef+0x14 -> generic_containers -> generic_parameters is
                // pure metadata arithmetic (design §0.2).
                "method_generic_parameters": true,
                "image_assembly_names": self.startup.is_some(),
                "image_typedef_ranges": self.startup.is_some(),
                "generic_arguments": type_table.is_some() && self.startup.is_some()
                    && self.profile.runtime.as_ref().map_or(false, |r|
                        r.metadata_registration_va.is_some()
                        && r.generic_inst_table_va.is_some()
                        && r.generic_inst_count.is_some()),
                "parent_chain": typed,
                "events": false,
                // Resolved from startup generic-class records + the
                // relocation-backed generic-inst table; needs both tables.
                "generic_arguments": typed && self.startup.is_some(),
                "safe_invocation": false,
            },
            "provenance": self.profile.provenance,
            "notes": self.profile.notes,
        })
    }

    /// Write `metadata-report.json` into `dir`, returning its path.
    pub fn write_report(
        &self,
        dir: &Path,
        check: &FingerprintCheck,
        level: &str,
        runtime: Option<&crate::il2cpp::mhy_runtime::MethodPointerStats>,
        type_table: Option<(u64, u64)>,
    ) -> Result<PathBuf> {
        let value = self.report(check, level, runtime, type_table);
        let text = serde_json::to_string_pretty(&value)
            .map_err(|e| Error::Other(format!("Cannot serialise MHY report: {e}")))?;
        let path = dir.join("metadata-report.json");
        std::fs::write(&path, text).map_err(|e| {
            Error::Other(format!(
                "Cannot write MHY report '{}': {e}",
                path.display()
            ))
        })?;
        Ok(path)
    }
}

/// One-line human summary lines for the console.
pub fn summary_lines(meta: &MhyMetadata) -> Vec<String> {
    let mut lines = Vec::new();
    for name in [
        "type_defs",
        "method_defs",
        "field_defs",
        "parameter_defs",
        "property_defs",
        "generic_parameters",
    ] {
        if let Some(section) = meta.section(name) {
            lines.push(format!(
                "{}: {} records (stride {}, file 0x{:X}..0x{:X})",
                section.name, section.count, section.stride, section.file_start, section.file_end
            ));
        }
    }
    for pool in &meta.pools {
        lines.push(format!(
            "{}: {} bytes (file 0x{:X}..0x{:X})",
            pool.name, pool.size, pool.file_start, pool.file_end
        ));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::il2cpp::mhy_profile::MhyProfile;

    const PROFILE: &str = r#"{
        "name": "fixture",
        "metadata_magic": "4D485900",
        "payload_base": 16,
        "sections": {
            "type_defs": {"offset": 0, "stride": 70, "count": 2},
            "method_defs": {"offset": 140, "stride": 26, "count": 1}
        },
        "pools": {"string_pool": {"offset": 166, "size": 4}}
    }"#;

    fn profile() -> MhyProfile {
        serde_json::from_str(PROFILE).unwrap()
    }

    fn fixture() -> Vec<u8> {
        // 16-byte header + 140 bytes of typeDefs + 26 bytes of methodDefs + 4 byte pool
        let mut data = vec![0u8; 186];
        data[..4].copy_from_slice(b"MHY\0");
        data
    }

    #[test]
    fn detects_magic() {
        assert!(looks_like_mhy(b"MHY\0rest"));
        assert!(!looks_like_mhy(&[0xAF, 0x1B, 0xB1, 0xFA]));
        assert!(!looks_like_mhy(b"MHY"));
    }

    #[test]
    fn rejects_standard_metadata() {
        let err = MhyMetadata::new(vec![0xAF, 0x1B, 0xB1, 0xFA, 0, 0, 0, 0], profile())
            .err()
            .expect("standard magic must be rejected");
        assert!(err.to_string().contains("does not match"), "{err}");
    }

    #[test]
    fn builds_absolute_bounds() {
        let meta = MhyMetadata::new(fixture(), profile()).unwrap();
        let type_defs = meta.section("type_defs").unwrap();
        assert_eq!(type_defs.file_start, 16);
        assert_eq!(type_defs.file_end, 156);
        assert_eq!(type_defs.byte_len(), 140);
        let method_defs = meta.section("method_defs").unwrap();
        assert_eq!(method_defs.file_start, 16 + 140);
        assert_eq!(meta.count("field_defs"), None);
    }

    #[test]
    fn rejects_truncated_fixture() {
        let mut data = fixture();
        data.truncate(170);
        let err = match MhyMetadata::new(data, profile()) {
            Ok(_) => panic!("truncated fixture must be rejected"),
            Err(err) => err,
        };
        assert!(err.to_string().contains("runs past the payload"), "{err}");
    }

    #[test]
    fn report_carries_counts_and_capabilities() {
        let meta = MhyMetadata::new(fixture(), profile()).unwrap();
        let check = meta.profile.check_fingerprint(&meta.data, None);
        let report = meta.report(&check, "report", None, None);
        assert_eq!(report["format"], "mhy");
        assert_eq!(report["capabilities"]["field_type_names"], false);
        // Parent resolution goes through the same `Il2CppType[]` array: without
        // it the chain stays unclaimed.
        assert_eq!(report["capabilities"]["parent_chain"], false);
        // Signatures resolve their labels through the same array.
        assert_eq!(report["capabilities"]["method_signatures"], false);
        assert_eq!(report["capabilities"]["method_return_types"], false);
        // Accessor slots decode without the runtime table; the property type does not.
        assert_eq!(report["capabilities"]["property_accessors"], true);
        assert_eq!(report["capabilities"]["property_types"], false);
        assert_eq!(report["il2cpp_type_table"]["status"], "not_loaded");
        assert_eq!(report["payload_base"], 16);
        assert_eq!(report["type_defs"], 2);
        assert_eq!(report["method_defs"], 1);
        assert_eq!(report["capabilities"]["safe_invocation"], false);
        assert_eq!(report["runtime"]["method_pointers_total"], serde_json::Value::Null);
        assert_eq!(report["sections"].as_array().unwrap().len(), 2);
    }

    /// Real-sample integration test. Enabled only when the environment points
    /// at a sample plus its profile; otherwise it is a no-op.
    #[test]
    fn live_sample_matches_profile() {
        let (Ok(metadata_path), Ok(profile_path)) =
            (std::env::var("MHY_METADATA"), std::env::var("MHY_PROFILE"))
        else {
            return;
        };
        let data = std::fs::read(&metadata_path).expect("read MHY_METADATA");
        let profile = MhyProfile::load(Path::new(&profile_path)).expect("load MHY_PROFILE");
        let check = profile.check_fingerprint(&data, None);
        assert!(check.is_match(), "fingerprint mismatch: {:?}", check.mismatches);

        let meta = MhyMetadata::new(data, profile).expect("parse mhy metadata");
        assert_eq!(meta.count("type_defs"), Some(86_629));
        assert_eq!(meta.count("method_defs"), Some(715_976));
        assert_eq!(meta.count("field_defs"), Some(429_772));
        assert_eq!(meta.count("parameter_defs"), Some(530_105));
        assert_eq!(meta.count("property_defs"), Some(113_585));
    }
}
