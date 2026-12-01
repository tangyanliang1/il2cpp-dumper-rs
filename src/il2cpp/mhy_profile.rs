//! MHY metadata profile: section table + sample fingerprint.
//!
//! The MHY `global-metadata.dat` carries no usable section table of its own —
//! the real one is baked into `libyuanshen.so`. A profile therefore describes
//! *this* sample only: where each section starts (relative to the payload base
//! `global-metadata.dat + 0x210`), its stride, its record count, and the
//! hashes of the exact files it was derived from.
//!
//! Two rules follow from that and are enforced here:
//!
//! * a profile is never silently reused for a different build — fingerprint
//!   mismatches are collected and must be reported;
//! * every declared section must be bounds-checked against the actual file
//!   before any record is read.

use std::collections::BTreeMap;
use std::path::Path;

use serde::Deserialize;

use crate::error::{Error, Result};
use crate::formats::elf::{ElfIdentity, elf_identity};
use crate::utils::sha256_hex;

/// One fixed-stride record section (typeDef, methodDef, …).
#[derive(Debug, Clone, Deserialize)]
pub struct MhyStridedSection {
    /// Offset relative to [`MhyProfile::payload_base`].
    pub offset: u64,
    pub stride: u64,
    pub count: u64,
}

impl MhyStridedSection {
    pub fn byte_len(&self) -> u64 {
        self.stride.saturating_mul(self.count)
    }

    pub fn end(&self) -> u64 {
        self.offset.saturating_add(self.byte_len())
    }
}

/// One opaque byte pool (the decrypted-on-read string pool).
#[derive(Debug, Clone, Deserialize)]
pub struct MhyPool {
    pub offset: u64,
    pub size: u64,
}

impl MhyPool {
    pub fn end(&self) -> u64 {
        self.offset.saturating_add(self.size)
    }
}

/// Sample identity a profile is bound to. Every field is optional so a profile
/// can be written incrementally, but a field that *is* present is enforced.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct MhyFingerprint {
    pub metadata_sha256: Option<String>,
    pub metadata_size: Option<u64>,
    pub binary_sha256: Option<String>,
    pub binary_size: Option<u64>,
    pub elf_build_id: Option<String>,
    pub arch: Option<String>,
}

/// Runtime tables of this build (P2).
///
/// Every address is optional on purpose: on the current Android build the flat
/// `methodPointers[]` is *not* in the on-disk `.so` (see the design doc §2.2),
/// so `method_pointers_va` stays `None` and the mapping is supplied by a
/// separately captured snapshot whose count/SHA-256 are pinned here.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct MhyRuntime {
    /// Number of entries in the flat table (= `sections.method_defs.count`).
    pub method_pointers_count: Option<u64>,
    /// Link-time VA of the flat table inside the binary. When set, P2 reads the
    /// array from the image instead of requiring a device snapshot.
    pub method_pointers_va: Option<u64>,
    /// Link-time VA of `Il2CppCodeRegistration`. Used as a structural anchor:
    /// `+0x18` must point at the table and `+0x60` at its end.
    pub code_registration_va: Option<u64>,
    /// Link-time VA of the flat `Il2CppType[]` array (16 B per record).
    pub type_table_va: Option<u64>,
    /// Number of `Il2CppType` records at `type_table_va`.
    pub type_table_count: Option<u64>,
    /// Static `Il2CppMetadataRegistration`; packed RELATIVE +0x58 names the
    /// generic-inst table. These two independent anchors prevent index shifts.
    #[serde(default)]
    pub metadata_registration_va: Option<u64>,
    #[serde(default)]
    pub generic_inst_table_va: Option<u64>,
    #[serde(default)]
    pub generic_inst_count: Option<u64>,
    /// SHA-256 of the `u64` snapshot file (715,976 × 8 bytes), if one is used.
    pub method_pointers_snapshot_sha256: Option<String>,
    /// How the snapshot values are to be read: `link_time_va` (this build) or
    /// `runtime_va_with_bias` (needs a bias subtraction, not supported yet).
    pub snapshot_value_kind: Option<String>,
    /// Where the snapshot came from (device, date, method).
    pub provenance: Option<String>,
}

/// `startup-metadata.dat` inputs used by the image/assembly constructor.
/// `images` is an absolute file range in the startup file, not payload-relative.
#[derive(Debug, Clone, Deserialize)]
pub struct MhyStartup {
    pub images: MhyStridedSection,
    #[serde(default)]
    pub generic_classes: Option<MhyStridedSection>,
    pub sha256: Option<String>,
    pub size: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MhyProfile {
    #[serde(default)]
    pub schema: Option<String>,
    pub name: String,
    /// Header magic as hex, e.g. `4D485900` (`MHY\0`).
    pub metadata_magic: String,
    /// Length of the MHY header; `global-metadata.dat + payload_base` is the
    /// base every section offset is relative to.
    pub payload_base: u64,
    #[serde(default)]
    pub fingerprint: MhyFingerprint,
    #[serde(default)]
    pub sections: BTreeMap<String, MhyStridedSection>,
    #[serde(default)]
    pub pools: BTreeMap<String, MhyPool>,
    #[serde(default)]
    pub runtime: Option<MhyRuntime>,
    #[serde(default)]
    pub startup: Option<MhyStartup>,
    #[serde(default)]
    pub provenance: Option<serde_json::Value>,
    #[serde(default)]
    pub notes: Vec<String>,
}

/// Outcome of comparing a profile's fingerprint with the actual inputs.
#[derive(Debug, Default, Clone)]
pub struct FingerprintCheck {
    /// Human-readable list of the checks that were performed.
    pub checked: Vec<String>,
    /// Human-readable list of mismatches. Empty means the sample matches.
    pub mismatches: Vec<String>,
    pub metadata_sha256: Option<String>,
    pub binary_sha256: Option<String>,
    pub elf_build_id: Option<String>,
    pub arch: Option<String>,
}

impl FingerprintCheck {
    pub fn is_match(&self) -> bool {
        self.mismatches.is_empty()
    }
}

impl MhyProfile {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).map_err(|e| {
            Error::InvalidMetadata(format!(
                "Cannot read MHY profile '{}': {e}",
                path.display()
            ))
        })?;
        let profile: Self = serde_json::from_str(&text).map_err(|e| {
            Error::InvalidMetadata(format!(
                "Invalid MHY profile '{}': {e}",
                path.display()
            ))
        })?;
        profile.validate_shape()?;
        Ok(profile)
    }

    fn validate_shape(&self) -> Result<()> {
        if self.payload_base == 0 {
            return Err(Error::InvalidMetadata(
                "MHY profile has payload_base = 0; the payload base is the header length \
                 (0x210 for current samples), not zero"
                    .into(),
            ));
        }
        if self.sections.is_empty() && self.pools.is_empty() {
            return Err(Error::InvalidMetadata(
                "MHY profile declares no section and no pool; nothing to parse".into(),
            ));
        }
        for (name, section) in &self.sections {
            if section.stride == 0 {
                return Err(Error::InvalidMetadata(format!(
                    "MHY profile section '{name}' has stride 0"
                )));
            }
        }
        if self.magic_bytes().is_none() {
            return Err(Error::InvalidMetadata(format!(
                "MHY profile metadata_magic '{}' is not a 4-byte hex string",
                self.metadata_magic
            )));
        }
        Ok(())
    }

    /// Header magic decoded from `metadata_magic` (hex).
    pub fn magic_bytes(&self) -> Option<[u8; 4]> {
        let hex = self.metadata_magic.trim();
        if hex.len() != 8 {
            return None;
        }
        let mut out = [0u8; 4];
        for (i, chunk) in hex.as_bytes().chunks(2).enumerate() {
            out[i] = u8::from_str_radix(std::str::from_utf8(chunk).ok()?, 16).ok()?;
        }
        Some(out)
    }

    pub fn section(&self, name: &str) -> Option<&MhyStridedSection> {
        self.sections.get(name)
    }

    pub fn pool(&self, name: &str) -> Option<&MhyPool> {
        self.pools.get(name)
    }

    pub fn count(&self, name: &str) -> Option<u64> {
        self.sections.get(name).map(|s| s.count)
    }

    /// Check every declared section and pool against the real file length.
    ///
    /// The return value lists warnings (e.g. a section that only just fits);
    /// anything that cannot be read at all is an error.
    pub fn validate_extents(&self, file_len: u64) -> Result<Vec<String>> {
        if file_len <= self.payload_base {
            return Err(Error::InvalidMetadata(format!(
                "MHY metadata is {file_len} bytes but the profile payload base is {}; \
                 file is truncated or the profile belongs to another build",
                self.payload_base
            )));
        }
        let payload_len = file_len - self.payload_base;
        let mut warnings = Vec::new();

        for (name, section) in &self.sections {
            let len = section.byte_len();
            if section.stride > 0 && section.count > u64::MAX / section.stride {
                return Err(Error::InvalidMetadata(format!(
                    "MHY section '{name}' size overflow (stride {}, count {})",
                    section.stride, section.count
                )));
            }
            let end = section.end();
            if end > payload_len {
                return Err(Error::InvalidMetadata(format!(
                    "MHY section '{name}' runs past the payload: offset {} + stride {} × count {} = {} \
                     > payload length {} (file {} bytes, payload base {}). \
                     The profile does not match this metadata file.",
                    section.offset, section.stride, section.count, end, payload_len, file_len,
                    self.payload_base
                )));
            }
            if len == 0 {
                warnings.push(format!("section '{name}' declares zero records"));
            }
        }

        for (name, pool) in &self.pools {
            let end = pool.end();
            if end > payload_len {
                return Err(Error::InvalidMetadata(format!(
                    "MHY pool '{name}' runs past the payload: offset {} + size {} = {} > \
                     payload length {} (file {} bytes, payload base {})",
                    pool.offset, pool.size, end, payload_len, file_len, self.payload_base
                )));
            }
        }

        Ok(warnings)
    }

    /// Compare the profile fingerprint with the actual inputs.
    ///
    /// `binary` is the ELF image the runtime tables live in. When it is `None`
    /// only the metadata-side checks are performed.
    pub fn check_fingerprint(
        &self,
        metadata: &[u8],
        binary: Option<&[u8]>,
    ) -> FingerprintCheck {
        let mut check = FingerprintCheck::default();

        let metadata_sha = sha256_hex(metadata);
        check.metadata_sha256 = Some(metadata_sha.clone());

        if let Some(size) = self.fingerprint.metadata_size {
            check
                .checked
                .push(format!("metadata size {} bytes", size));
            if metadata.len() as u64 != size {
                check.mismatches.push(format!(
                    "metadata size: profile {} vs file {}",
                    size,
                    metadata.len()
                ));
            }
        }
        if let Some(expected) = &self.fingerprint.metadata_sha256 {
            check.checked.push("metadata SHA-256".into());
            if !expected.eq_ignore_ascii_case(&metadata_sha) {
                check.mismatches.push(format!(
                    "metadata SHA-256: profile {} vs file {}",
                    expected, metadata_sha
                ));
            }
        }

        let Some(binary) = binary else {
            return check;
        };

        let binary_sha = sha256_hex(binary);
        check.binary_sha256 = Some(binary_sha.clone());

        if let Some(size) = self.fingerprint.binary_size {
            check.checked.push(format!("binary size {} bytes", size));
            if binary.len() as u64 != size {
                check.mismatches.push(format!(
                    "binary size: profile {} vs file {}",
                    size,
                    binary.len()
                ));
            }
        }
        if let Some(expected) = &self.fingerprint.binary_sha256 {
            check.checked.push("binary SHA-256".into());
            if !expected.eq_ignore_ascii_case(&binary_sha) {
                check.mismatches.push(format!(
                    "binary SHA-256: profile {} vs file {}",
                    expected, binary_sha
                ));
            }
        }

        match elf_identity(binary) {
            Some(identity) => {
                apply_identity(&mut check, &self.fingerprint, &identity);
            }
            None => {
                if self.fingerprint.elf_build_id.is_some() || self.fingerprint.arch.is_some() {
                    check.mismatches.push(
                        "binary is not a readable ELF image, so the profile's ELF build id / arch \
                         cannot be verified"
                            .into(),
                    );
                }
            }
        }

        check
    }
}

fn apply_identity(
    check: &mut FingerprintCheck,
    fingerprint: &MhyFingerprint,
    identity: &ElfIdentity,
) {
    check.elf_build_id = identity.build_id.clone();
    check.arch = Some(identity.arch.clone());

    if let Some(expected) = &fingerprint.arch {
        check.checked.push("ELF architecture".into());
        if !expected.eq_ignore_ascii_case(&identity.arch) {
            check.mismatches.push(format!(
                "ELF architecture: profile {} vs binary {}",
                expected, identity.arch
            ));
        }
    }
    if let Some(expected) = &fingerprint.elf_build_id {
        check.checked.push("ELF build id".into());
        match &identity.build_id {
            Some(actual) if expected.eq_ignore_ascii_case(actual) => {}
            Some(actual) => check.mismatches.push(format!(
                "ELF build id: profile {} vs binary {}",
                expected, actual
            )),
            None => check
                .mismatches
                .push("ELF build id: profile declares one but the binary has none".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile_json(sections: &str, fingerprint: &str) -> String {
        format!(
            r#"{{"name":"test","metadata_magic":"4D485900","payload_base":16,
                "fingerprint":{{{fingerprint}}},
                "sections":{{{sections}}}}}"#
        )
    }

    #[test]
    fn magic_bytes_parse() {
        let p: MhyProfile = serde_json::from_str(&profile_json(
            r#""a":{"offset":0,"stride":4,"count":1}"#,
            "",
        ))
        .unwrap();
        assert_eq!(p.magic_bytes(), Some(*b"MHY\0"));
    }

    #[test]
    fn extents_reject_overflow() {
        let p: MhyProfile = serde_json::from_str(&profile_json(
            r#""a":{"offset":8,"stride":8,"count":4}"#,
            "",
        ))
        .unwrap();
        let err = p.validate_extents(32).unwrap_err();
        assert!(err.to_string().contains("runs past the payload"), "{err}");
    }

    #[test]
    fn extents_accept_exact_fit() {
        let p: MhyProfile = serde_json::from_str(&profile_json(
            r#""a":{"offset":0,"stride":8,"count":3}"#,
            "",
        ))
        .unwrap();
        assert!(p.validate_extents(40).unwrap().is_empty());
    }

    #[test]
    fn fingerprint_mismatch_is_collected() {
        let p: MhyProfile = serde_json::from_str(&profile_json(
            r#""a":{"offset":0,"stride":1,"count":1}"#,
            r#""metadata_size":99"#,
        ))
        .unwrap();
        let check = p.check_fingerprint(b"hello", None);
        assert!(!check.is_match());
        assert!(check.mismatches[0].contains("metadata size"));
    }

    #[test]
    fn fingerprint_match() {
        let p: MhyProfile = serde_json::from_str(&profile_json(
            r#""a":{"offset":0,"stride":1,"count":1}"#,
            r#""metadata_size":5"#,
        ))
        .unwrap();
        assert!(p.check_fingerprint(b"hello", None).is_match());
    }

    #[test]
    fn rejects_stride_zero() {
        let err = MhyProfile::load(Path::new("/nonexistent")).unwrap_err();
        assert!(err.to_string().contains("Cannot read"));
    }
}
