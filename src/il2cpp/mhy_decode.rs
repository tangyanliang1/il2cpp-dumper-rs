//! MHY record decoding: string tokens, typeDef / methodDef / fieldDef /
//! parameterDef / propertyDef, and the field-layout table.
//!
//! Every constant here is a *current-sample* formula taken from
//! `genshin_env/analysis/metadata/README.md` (§3) and cross-checked against
//! `decrypt.py --self-test` on 2026-12-01. They are not general IL2CPP
//! semantics: nothing is reused across builds without a new profile.
//!
//! Layout knowledge still comes from the profile (section offsets); this
//! module only knows how to interpret a record inside a section.

use std::cell::RefCell;
use std::collections::HashMap;

use crate::error::{Error, Result};

use super::mhy::{MhyMetadata, MhySectionBounds};

// --- String pool keystream -------------------------------------------------
// w[0] = (A*off + B) ^ K ; w[k] = w[0] + k*D   (mod 2^64), per 8-byte block.
const KS_A: u64 = 0x501A4B7139B5E5C7;
const KS_B: u64 = 0x37638FE90DA2135A;
const KS_K: u64 = 0x2B1F64BE4A01AD20;
const KS_D: u64 = 0x4B068C610B90C597;

/// `0xFFFFFFFF` marks "no name" everywhere in the metadata.
pub const NO_INDEX: u32 = 0xFFFF_FFFF;

// --- typeDef lanes (70-byte record) ---------------------------------------
const TD_NAME_XOR: u32 = 0x1B5B_7CA0; // u32[+0x18] ^ this
const TD_NS_ADD: u32 = 185_764_515; // u32[+0x24] - this
const TD_FIELD_START_XOR: u32 = 0x2B8B_B2E0; // u32[+0x08] ^ this
const TD_FIELD_COUNT_ADD: u32 = 18_423; // (u16[+0x3C] + this) & 0xFFFF
const TD_METHOD_START_ADD: u32 = 0x1D6C_27D1; // u32[+0x0C] - this
const TD_METHOD_COUNT_XOR: u16 = 0x496D; // u16[+0x38] ^ this
const TD_PROP_START_XOR: u32 = 0x5EE7_481D; // u32[+0x14] ^ this
const TD_PROP_COUNT_ADD: u32 = 79; // (u8[+0x44] + this) & 0xFF
const TD_IFACES_START_SUB: u16 = 7_787; // (u16[+0x30] - this) & 0xFFFF
const TD_IFACES_COUNT_ADD: u8 = 87; // (u8[+0x43] + this) & 0xFF
const TD_IFACE_OFF_START_SUB: u16 = 12_604; // (u16[+0x32] - this) & 0xFFFF
const TD_IFACE_OFF_COUNT_SUB: u8 = 116; // (u8[+0x42] - this) & 0xFF
/// `u32[+0x20]`: outer (declaring) type token; `value - 0x0428_6A11` is the
/// `Il2CppType` index of the enclosing class. Same lane the runtime writes into
/// `klass+160` (`sub_431001C`).
const TD_OUTER_SENTINEL: u32 = 0x0428_6A10;
const TD_OUTER_SUB: u32 = 0x0428_6A11;
/// `u32[+0x28]`: parent `Il2CppType` index when it is not this sentinel.
const TD_PARENT_TOKEN_SENTINEL: u32 = 0xD79B_C921;
const TD_PARENT_XOR: u32 = 0x2864_36DE; // parent_type_index = token ^ this

// --- methodDef (26-byte record) -------------------------------------------
const MD_NAME_XOR: u32 = 0x034A_8B14;
const MD_NAME_POS_MUL: u32 = 33_537;
const MD_NAME_POS_ADD: u32 = 5_825_312;
const MD_NAME_POS_XOR: u32 = 0x94_9235;
/// `u32[+0x04]`: return type as an `Il2CppType` index (`0xFFFFFFFF` = no record).
const MD_RET_TYPE_XOR: u32 = 0x3549_6468;
/// `u32[+0x08]`: first parameter index; `- 0x11CB_...` sealed as a plain add.
const MD_PARAM_START_SUB: u32 = 298_521_250;
/// `u8[+0x18]`: parameter count, byte lane on the same `pos` mask, `+ 0x2B`.
const MD_PARAM_COUNT_ADD: u32 = 0x2B;
/// `u16[+0x10]`: `MethodImplAttributes` (`^ 0xF881`, then the mask).
const MD_IMPL_XOR: u16 = 0xF881;
/// `u16[+0x12]`: `MethodAttributes` (additive `+30120`, then the mask).
const MD_ATTR_ADD: u16 = 30_120;
/// `u16[+0x14]`: generic-container slot (`^ 0xA2ED`), `0xFFFF` = not generic.
const MD_GEN_XOR: u16 = 0xA2ED;
/// `u16[+0x16]`: vtable slot (additive `+18334`), `0xFFFF` = not virtual.
const MD_SLOT_ADD: u16 = 18_334;
/// Shared "none" sentinel of the two optional `methodDef` lanes.
const MD_LANE_NONE: u16 = 0xFFFF;

// --- fieldDef (8-byte record) ---------------------------------------------
const FD_POS_MUL: u32 = -1_030_522_916i32 as u32; // -1030522916
const FD_POS_XOR: u32 = 0x23AB73;
const FD_POS_ADD: u32 = 5_900_424;
const FD_TYPE_XOR: u32 = 0x1AFE_363D;
const FD_NAME_XOR: u32 = 0x3FA2_3849;

// --- parameterDef (8-byte record) -----------------------------------------
const PD_POS_MUL: u32 = 19_912;
const PD_POS_ADD: u32 = 1_418_469;
const PD_POS_XOR: u32 = 0x45_49B2;
const PD_TYPE_XOR: u32 = 0x4D7E_2EB7;
const PD_NAME_XOR: u32 = 0x12AC_FB9C;

// --- propertyDef (10-byte record) -----------------------------------------
const PR_POS_MUL: u32 = 1_622_094_116;
const PR_POS_ADD: u32 = 4_351_616;
const PR_NAME_XOR: u32 = 0x66A7_1EBE;
const PR_ATTR_XOR: u16 = 0x6B10;
/// 16-bit lane mask: `(pos & 0xFFFF) ^ this`, applied to attrs / accessors.
const PR_LOW_XOR: u16 = 0xD659;
/// Setter lane `u16[+0x06]` is additive before the mask.
const PR_SETTER_ADD: u16 = 32_437;
/// Getter lane `u16[+0x08]` is XOR-only.
const PR_GETTER_XOR: u16 = 0xB3FC;
/// Decoded `0xFFFF` in either accessor lane means "no accessor".
const PR_ACCESSOR_NONE: u16 = 0xFFFF;

// --- startup image records (40-byte source / 80-byte runtime) --------------
// Recovered from the constructor at 0x46BDDB0..0x46BE0DC. The source record
// base is X27-0x10; the position mask is a 64-bit accumulator, not `i >> 8`.
const IMG_POSITION_STEP: u64 = 0x25F8_04F8_60;
const IMG_POSITION_MUL: u64 = 0xA45B38;
const IMG_POSITION_ADD: u64 = 0x1B75_DDE2_4FF8;
const IMG_NAME_XOR: u32 = 0x0808_A4CF;
const IMG_START_XOR: u32 = 0x4154_840A;
const IMG_COUNT_ADD: u32 = 0xFBE7_2742;
// These are the image descriptor's final semantic-word masks. The constructor
// leaves the runtime word obfuscated, so both layers are required offline.
const IMG_RUNTIME_START_XOR: u32 = 0x6492_405C;
const IMG_RUNTIME_COUNT_XOR: u32 = 0x13DE_3D69;
const IMG_ASSEMBLY_SUB: u32 = 322_135_341;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MhyImage {
    pub index: u32,
    pub name: String,
    pub type_start: u32,
    pub type_count: u32,
    /// `record + 0x14`, de-obfuscated: in this sample 0..73 for all 74 images,
    /// i.e. one assembly per image. `None` when the lane is the 0xFFFFFFFF
    /// sentinel.
    pub assembly_index: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MhyImageCheck {
    pub images: usize,
    pub assembly_index_resolved: u32,
    pub owned_types: u32,
    pub unassigned_types: u32,
    pub contiguous: bool,
}

/// One decoded typeDef record. Fields that cannot be recovered are `None`
/// rather than fabricated values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MhyTypeDef {
    pub index: u32,
    pub name: Option<String>,
    pub namespace: Option<String>,
    /// First global field id, or `None` when the type has no fields.
    pub field_start: Option<u32>,
    pub field_count: u32,
    pub method_start: u32,
    pub method_count: u32,
    pub property_start: Option<u32>,
    pub property_count: u32,
    pub interfaces_start: u32,
    pub interfaces_count: u32,
    pub interface_offsets_start: u32,
    pub interface_offsets_count: u32,
    /// Parent `Il2CppType` index, unmasked; `None` when the record holds the
    /// no-parent sentinel (interface, `<Module>`, `System.Object`). Turning that
    /// index into a typeDef needs the `Il2CppType[]` array — see
    /// `mhy_types::resolve_parent`.
    pub parent_type_index: Option<u32>,
}

impl MhyTypeDef {
    /// `Namespace.Name` when a namespace exists, `Name` otherwise.
    pub fn display_name(&self) -> String {
        match (&self.namespace, &self.name) {
            (Some(ns), Some(name)) if !ns.is_empty() => format!("{ns}.{name}"),
            (_, Some(name)) => name.clone(),
            (Some(ns), None) if !ns.is_empty() => ns.clone(),
            _ => String::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MhyFieldDef {
    pub type_index: u32,
    pub name_index: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MhyParameterDef {
    pub type_index: u32,
    pub name_index: u32,
}

/// Signature-shaped fields of one `methodDef` record.
///
/// All three lanes come from `sub_46B2C2C` (`MethodInfo::Get`) and
/// `sub_43608D8` (`MethodInfo::GetParameters`), not from a guessed layout:
/// `+0x04` return type, `+0x08` first parameter, `+0x18` parameter count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MhyMethodSignature {
    /// `Il2CppType` index of the return type; `None` for the `0xFFFFFFFF`
    /// sentinel. This build gives every method a real record — including a
    /// `void` one, so `None` is rare rather than a stand-in for `void`.
    pub return_type_index: Option<u32>,
    /// First parameter index; `None` exactly when `parameter_count == 0`.
    pub parameter_start: Option<u32>,
    pub parameter_count: u8,
}

/// Decoded method attribute lanes.
///
/// `MethodInfo::Get` (`sub_46B2C2C`) writes all four through the same
/// per-record `pos` mask the name lane uses:
///
/// ```text
/// MethodInfo+0x2A (iflags)   = (u16[+0x10] ^ 0xF881) - pos
/// MethodInfo+0x28 (attrs)    =  u16[+0x12]           - pos + 30120
/// MethodInfo+0x20 (gen slot) = (u16[+0x14] ^ 0xA2ED) - pos
/// MethodInfo+0x2C (vtable)   =  u16[+0x16]           - pos + 18334
/// ```
///
/// `0xFFFF` in either optional lane is the runtime's "none" sentinel. The
/// attribute lane is a real `MethodAttributes` word: its access nibble splits
/// 459,181 public / 159,322 private / 63,704 family / 33,712 assembly /
/// 57 famorassem, `0x1000` (RTSpecialName) lands on `.ctor`/`.cctor`, and the
/// virtual bit is set on exactly the 239,920 methods whose `+0x16` lane is not
/// Generic container (`generic_containers`, 16 B). `argc` parameters start at
/// `parameter_start` in `generic_parameters`; `kind` is 1 for method containers
/// and 0 for type containers in this sample (both are used by methods, so the
/// decoder does not rely on it). `owner` is **not** the owning methodDef index
/// for this build — it stays uninterpreted rather than being guessed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MhyGenericContainer {
    pub argc: u32,
    pub parameter_start: u32,
    pub kind: u32,
    pub owner: u32,
}

/// Whole-table check of the generic-container lane.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GenericContainerCheck {
    pub containers: u64,
    pub arguments: u64,
    pub generic_parameters: u64,
    pub methods: u64,
    pub methods_with_container: u64,
    pub parameter_names: u64,
    pub unresolved_names: u64,
    pub index_out_of_range: u64,
    pub range_out_of_range: u64,
}

impl GenericContainerCheck {
    /// `Σ argc` must cover `generic_parameters` exactly.
    pub fn consistent(&self) -> bool {
        self.arguments == self.generic_parameters
            && self.index_out_of_range == 0
            && self.range_out_of_range == 0
    }
}

/// the sentinel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MhyMethodFlags {
    pub attributes: u16,
    pub impl_attributes: u16,
    pub generic_container: Option<u16>,
    pub vtable_slot: Option<u16>,
}

impl MhyMethodFlags {
    /// `MethodAttributes` access nibble (1 private … 6 public, 0 = unset).
    pub fn access(&self) -> u16 {
        self.attributes & 0x7
    }

    pub fn is_static(&self) -> bool {
        self.attributes & 0x10 != 0
    }

    pub fn is_virtual(&self) -> bool {
        self.attributes & 0x40 != 0
    }

    pub fn is_abstract(&self) -> bool {
        self.attributes & 0x400 != 0
    }

    pub fn is_final(&self) -> bool {
        self.attributes & 0x20 != 0
    }

    /// `RTSpecialName` + `SpecialName`: the runtime's marking for `.ctor`/`.cctor`.
    pub fn is_constructor(&self) -> bool {
        self.attributes & 0x1800 == 0x1800
    }

    /// C# access modifier, or `None` for the (unseen here) `0` nibble.
    pub fn visibility(&self) -> Option<&'static str> {
        Some(match self.access() {
            1 => "private",
            2 => "private protected",
            3 => "internal",
            4 => "protected",
            5 => "protected internal",
            6 => "public",
            _ => return None,
        })
    }
}

/// Visibility histogram plus the two cross-lane invariants the attribute word
/// satisfies: the vtable slot appears exactly on virtual methods, and
/// `RTSpecialName` lands on constructors.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MethodVisibilityCheck {
    pub methods: u64,
    pub public: u64,
    pub private: u64,
    pub protected: u64,
    pub internal: u64,
    pub protected_internal: u64,
    pub private_protected: u64,
    /// Access nibble `0` or `7`; both are unused by `MethodAttributes` here.
    pub unset: u64,
    pub static_methods: u64,
    pub virtual_methods: u64,
    pub abstract_methods: u64,
    pub constructors: u64,
    /// Methods where `vtable_slot.is_some() != is_virtual()`; expect `0`.
    pub slot_virtual_mismatch: u64,
}

/// Whole-table consistency of the parameter lanes.
///
/// The two independent invariants this build satisfies: the per-method counts
/// sum to `parameter_defs.count`, and every method with zero parameters carries
/// the `0xFFFFFFFF` start sentinel instead of a stale index.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ParameterLaneCheck {
    pub methods: u64,
    pub with_parameters: u64,
    pub parameters: u64,
    pub parameter_defs: u64,
    pub sentinel_mismatches: u64,
    pub out_of_range: u64,
}

impl ParameterLaneCheck {
    /// True when the lanes partition `parameter_defs` exactly.
    pub fn consistent(&self) -> bool {
        self.parameters == self.parameter_defs
            && self.sentinel_mismatches == 0
            && self.out_of_range == 0
    }
}

/// Whole-table consistency of the property accessor lanes.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PropertyAccessorCheck {
    pub properties: u64,
    pub with_getter: usize,
    pub with_setter: usize,
    pub with_both: usize,
    /// Slots that fall outside the declaring typeDef's own method range.
    pub slot_out_of_range: usize,
}

/// Whole-table consistency of the interface spans.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct InterfaceSpanCheck {
    pub interface_offsets: u64,
    /// typeDefs whose start lane is not the `0xFFFF` sentinel.
    pub types_with_interfaces: usize,
    /// `Σ count` — larger than `interface_offsets` because spans are shared.
    pub spans_total: u64,
    pub distinct_blocks: usize,
    pub out_of_range: usize,
}

impl InterfaceSpanCheck {
    pub fn consistent(&self) -> bool {
        self.out_of_range == 0 && self.types_with_interfaces > 0
    }
}

impl PropertyAccessorCheck {
    pub fn consistent(&self) -> bool {
        self.slot_out_of_range == 0 && self.with_getter + self.with_setter > 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MhyPropertyDef {
    pub name_index: u32,
    pub attrs: u16,
    pub getter: Option<u16>,
    pub setter: Option<u16>,
}

/// One field slot from the layout table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MhyFieldPlacement {
    /// Offset inside the type's own metadata layout. It is *not* a live-object
    /// offset after inheritance expansion; report it as `mhy_type_local`.
    pub offset: u32,
    pub is_static: bool,
    pub has_default: bool,
}

/// Decoder over a bounds-checked [`MhyMetadata`].
pub struct MhyDecoder<'a> {
    meta: &'a MhyMetadata,
    string_cache: RefCell<HashMap<(u32, u32), Option<String>>>,
}

impl<'a> MhyDecoder<'a> {
    pub fn new(meta: &'a MhyMetadata) -> Self {
        Self {
            meta,
            string_cache: RefCell::new(HashMap::new()),
        }
    }

    pub fn metadata(&self) -> &'a MhyMetadata {
        self.meta
    }

    // -------------------------------------------------------------- reading
    fn section(&self, name: &str) -> Result<&MhySectionBounds> {
        self.meta.section(name).ok_or_else(|| {
            Error::InvalidMetadata(format!(
                "MHY profile '{}' does not declare section '{name}', which this decode step needs",
                self.meta.profile.name
            ))
        })
    }

    fn record_offset(
        &self,
        section: &MhySectionBounds,
        index: u64,
        add: u64,
        width: u64,
    ) -> Result<u64> {
        if index >= section.count {
            return Err(Error::InvalidMetadata(format!(
                "MHY section '{}' has {} records; record {index} is out of range",
                section.name, section.count
            )));
        }
        if add + width > section.stride {
            return Err(Error::InvalidMetadata(format!(
                "MHY section '{}' stride {} is too small for field +0x{add:X} (width {width})",
                section.name, section.stride
            )));
        }
        Ok(section.offset + index * section.stride + add)
    }

    fn rec_u8(&self, name: &str, index: u64, add: u64) -> Result<u8> {
        let section = self.section(name)?;
        let rel = self.record_offset(section, index, add, 1)?;
        let bytes = self.meta.payload_slice(rel, 1).ok_or_else(|| {
            Error::InvalidMetadata(format!("MHY section '{name}' read past end of file"))
        })?;
        Ok(bytes[0])
    }

    fn rec_u16(&self, name: &str, index: u64, add: u64) -> Result<u16> {
        let section = self.section(name)?;
        let rel = self.record_offset(section, index, add, 2)?;
        let bytes = self.meta.payload_slice(rel, 2).ok_or_else(|| {
            Error::InvalidMetadata(format!("MHY section '{name}' read past end of file"))
        })?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn rec_u32(&self, name: &str, index: u64, add: u64) -> Result<u32> {
        let section = self.section(name)?;
        let rel = self.record_offset(section, index, add, 4)?;
        let bytes = self.meta.payload_slice(rel, 4).ok_or_else(|| {
            Error::InvalidMetadata(format!("MHY section '{name}' read past end of file"))
        })?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    // --------------------------------------------------------------- strings
    /// Decode a `(length << 24) | pool_offset` token.
    ///
    /// Returns `None` for the `0xFFFFFFFF` sentinel, an empty length, or a
    /// token pointing outside the pool. Bulk dumps count those instead of
    /// aborting (the historical rate is ~99.6 % decodable).
    pub fn string_from_token(&self, token: u32) -> Option<String> {
        if token == NO_INDEX {
            return None;
        }
        let length = token >> 24;
        let offset = token & 0x00FF_FFFF;
        if length == 0 {
            return None;
        }

        if let Some(hit) = self.string_cache.borrow().get(&(offset, length)) {
            return hit.clone();
        }

        let decoded = self.decrypt_string(offset, length);
        self.string_cache
            .borrow_mut()
            .insert((offset, length), decoded.clone());
        decoded
    }

    fn decrypt_string(&self, offset: u32, length: u32) -> Option<String> {
        let pool = self.meta.profile.pool("string_pool")?;
        // The keystream is applied per 8-byte block, so the read must cover
        // the padded length even though only `length` bytes are kept.
        let blocks = length.div_ceil(8) as u64;
        let padded = blocks * 8;
        if (offset as u64).checked_add(padded)? > pool.size {
            return None;
        }
        let cipher = self.meta.payload_slice(pool.offset + offset as u64, padded)?;

        let seed = KS_A
            .wrapping_mul(offset as u64)
            .wrapping_add(KS_B);
        let mut keystream = seed ^ KS_K;

        let mut plain = Vec::with_capacity(length as usize);
        for block in 0..blocks {
            if block > 0 {
                keystream = keystream.wrapping_add(KS_D);
            }
            let start = (block * 8) as usize;
            for i in 0..8usize {
                if plain.len() == length as usize {
                    break;
                }
                let byte = cipher[start + i] ^ ((keystream >> (8 * i)) & 0xFF) as u8;
                plain.push(byte);
            }
        }

        Some(String::from_utf8_lossy(&plain).into_owned())
    }

    // --------------------------------------------------------------- typeDef
    pub fn type_def(&self, t: u32) -> Result<MhyTypeDef> {
        let rec = t as u64;

        let name_index = self.rec_u32("type_defs", rec, 0x18)? ^ TD_NAME_XOR;
        let namespace_index = self
            .rec_u32("type_defs", rec, 0x24)?
            .wrapping_sub(TD_NS_ADD);

        let field_start_raw = self.rec_u32("type_defs", rec, 0x08)? ^ TD_FIELD_START_XOR;
        let field_start = (field_start_raw != NO_INDEX).then_some(field_start_raw);
        let field_count =
            (self.rec_u16("type_defs", rec, 0x3C)? as u32).wrapping_add(TD_FIELD_COUNT_ADD) & 0xFFFF;

        let method_start = self
            .rec_u32("type_defs", rec, 0x0C)?
            .wrapping_sub(TD_METHOD_START_ADD);
        let method_count = (self.rec_u16("type_defs", rec, 0x38)? ^ TD_METHOD_COUNT_XOR) as u32;

        let property_start_raw = self.rec_u32("type_defs", rec, 0x14)? ^ TD_PROP_START_XOR;
        let property_start = (property_start_raw != NO_INDEX).then_some(property_start_raw);
        let property_count =
            (self.rec_u8("type_defs", rec, 0x44)? as u32).wrapping_add(TD_PROP_COUNT_ADD) & 0xFF;

        let interfaces_start = (self.rec_u16("type_defs", rec, 0x30)? as u32)
            .wrapping_sub(TD_IFACES_START_SUB as u32)
            & 0xFFFF;
        let interfaces_count =
            (self.rec_u8("type_defs", rec, 0x43)? as u32).wrapping_add(TD_IFACES_COUNT_ADD as u32)
                & 0xFF;

        let interface_offsets_start = (self.rec_u16("type_defs", rec, 0x32)? as u32)
            .wrapping_sub(TD_IFACE_OFF_START_SUB as u32)
            & 0xFFFF;
        let interface_offsets_count = (self.rec_u8("type_defs", rec, 0x42)? as u32)
            .wrapping_sub(TD_IFACE_OFF_COUNT_SUB as u32)
            & 0xFF;

        let parent_token = self.rec_u32("type_defs", rec, 0x28)?;
        let parent_type_index = (parent_token != TD_PARENT_TOKEN_SENTINEL)
            .then_some(parent_token ^ TD_PARENT_XOR);

        Ok(MhyTypeDef {
            index: t,
            name: self.string_from_token(name_index),
            namespace: self.string_from_token(namespace_index),
            field_start,
            field_count,
            method_start,
            method_count,
            property_start,
            property_count,
            interfaces_start,
            interfaces_count,
            interface_offsets_start,
            interface_offsets_count,
            parent_type_index,
        })
    }

    /// `Il2CppType` index of typeDef `t`'s enclosing class, or `None` for a
    /// top-level type. Set equality with the `nested_types` section holds on the
    /// live sample (24,831 entries, symmetric difference 0).
    pub fn type_outer_type_index(&self, t: u32) -> Result<Option<u32>> {
        let raw = self.rec_u32("type_defs", t as u64, 0x20)?;
        Ok((raw != TD_OUTER_SENTINEL).then(|| raw.wrapping_sub(TD_OUTER_SUB)))
    }

    /// Decode `startup-metadata.dat`'s 40-byte image records. No startup file
    /// means an empty vector, which the renderer reports as unresolved rather
    /// than silently inventing an assembly.
    pub fn images(&self) -> Result<Vec<MhyImage>> {
        let Some(startup) = self.meta.startup.as_deref() else {
            return Ok(Vec::new());
        };
        let layout = self.meta.profile.startup.as_ref().ok_or_else(|| {
            Error::InvalidMetadata("startup data attached without a profile layout".into())
        })?.images.clone();
        if layout.stride != 40 {
            return Err(Error::InvalidMetadata(format!(
                "MHY image stride {} is not the decoded 40-byte layout", layout.stride
            )));
        }
        let read_u32 = |record: usize, lane: usize| -> Result<u32> {
            let at = record + lane * 4;
            let bytes = startup.get(at..at + 4).ok_or_else(|| {
                Error::InvalidMetadata("startup image record read past end of file".into())
            })?;
            Ok(u32::from_le_bytes(bytes.try_into().unwrap()))
        };

        let mut images = Vec::with_capacity(layout.count as usize);
        let mut expected_start = 0u32;
        for i in 0..layout.count {
            let record = (layout.offset + i * layout.stride) as usize;
            let accumulator = (i as u64).wrapping_mul(IMG_POSITION_STEP);
            let position = (accumulator >> 8)
                .wrapping_mul(IMG_POSITION_MUL)
                .wrapping_add(IMG_POSITION_ADD) >> 19;
            let w29 = position as u32;
            let name_token = (read_u32(record, 7)? ^ IMG_NAME_XOR).wrapping_sub(w29);
            let name = self.string_from_token(name_token).ok_or_else(|| {
                Error::InvalidMetadata(format!("image {i} has an undecodable name token {name_token:#X}"))
            })?;
            if !name.ends_with(".dll") {
                return Err(Error::InvalidMetadata(format!(
                    "image {i} decoded name {name:?} is not a .dll image name"
                )));
            }
            // The constructor produces obfuscated runtime words; undo that
            // last descriptor mask as well as the file-record lane.
            let runtime_start = (read_u32(record, 2)? ^ IMG_START_XOR).wrapping_sub(w29)
                ^ IMG_RUNTIME_START_XOR;
            let type_start = runtime_start ^ IMG_RUNTIME_START_XOR;
            let runtime_count = read_u32(record, 3)?.wrapping_sub(w29)
                .wrapping_add(IMG_COUNT_ADD) ^ IMG_RUNTIME_COUNT_XOR;
            let type_count = runtime_count ^ IMG_RUNTIME_COUNT_XOR;
            // The image descriptor's assembly slot is an index into the 88-byte
            // assembly array (qword_15D2C078 + 88 * i, sub_46BD0CC 0x46BE074).
            let assembly_raw = read_u32(record, 5)?
                .wrapping_sub(w29)
                .wrapping_sub(IMG_ASSEMBLY_SUB);
            let assembly_index = (assembly_raw != NO_INDEX).then_some(assembly_raw);
            if let Some(a) = assembly_index {
                if u64::from(a) >= layout.count {
                    return Err(Error::InvalidMetadata(format!(
                        "image {i} ({name}) names assembly {a}, past {} images",
                        layout.count
                    )));
                }
            }
            if type_start != expected_start {
                return Err(Error::InvalidMetadata(format!(
                    "image {i} ({name}) starts at {type_start}, expected {expected_start}"
                )));
            }
            expected_start = expected_start.checked_add(type_count).ok_or_else(|| {
                Error::InvalidMetadata(format!("image {i} type range overflow"))
            })?;
            if expected_start > self.type_count() as u32 {
                return Err(Error::InvalidMetadata(format!(
                    "image {i} ({name}) ends at {expected_start}, past {} typeDefs",
                    self.type_count()
                )));
            }
            images.push(MhyImage {
                index: i as u32,
                name,
                type_start,
                type_count,
                assembly_index,
            });
        }
        Ok(images)
    }

    /// Expand the compact image ranges once. Two trailing typeDefs in this
    /// sample deliberately remain `None`; they are not folded into the last DLL.
    pub fn type_image_map(&self) -> Result<(Vec<MhyImage>, Vec<Option<u32>>, MhyImageCheck)> {
        let images = self.images()?;
        let mut owners = vec![None; self.type_count() as usize];
        for image in &images {
            for t in image.type_start..image.type_start + image.type_count {
                owners[t as usize] = Some(image.index);
            }
        }
        let unassigned = owners.iter().filter(|owner| owner.is_none()).count() as u32;
        let check = MhyImageCheck {
            images: images.len(),
            assembly_index_resolved: images.iter().filter(|i| i.assembly_index.is_some()).count() as u32,
            owned_types: self.type_count() as u32 - unassigned,
            unassigned_types: unassigned,
            contiguous: true,
        };
        Ok((images, owners, check))
    }

    pub fn type_count(&self) -> u64 {
        self.meta.count("type_defs").unwrap_or(0)
    }

    // ------------------------------------------------------------- methodDef
    pub fn method_name_index(&self, m: u32) -> Result<u32> {
        let raw = self.rec_u32("method_defs", m as u64, 0)? ^ MD_NAME_XOR;
        let pos = MD_NAME_POS_MUL
            .wrapping_mul(m)
            .wrapping_add(MD_NAME_POS_ADD)
            ^ MD_NAME_POS_XOR;
        Ok(raw.wrapping_sub(pos))
    }

    pub fn method_name(&self, m: u32) -> Result<Option<String>> {
        Ok(self.string_from_token(self.method_name_index(m)?))
    }

    /// The per-record `pos` mask every `methodDef` lane reuses.
    fn method_pos(&self, m: u32) -> u32 {
        MD_NAME_POS_MUL.wrapping_mul(m).wrapping_add(MD_NAME_POS_ADD) ^ MD_NAME_POS_XOR
    }

    /// `+0x04` / `+0x08` / `+0x18` of one `methodDef`.
    pub fn method_signature(&self, m: u32) -> Result<MhyMethodSignature> {
        let pos = self.method_pos(m);
        let ret = (self.rec_u32("method_defs", m as u64, 4)? ^ MD_RET_TYPE_XOR).wrapping_sub(pos);
        let start = self
            .rec_u32("method_defs", m as u64, 8)?
            .wrapping_sub(pos)
            .wrapping_sub(MD_PARAM_START_SUB);
        let count = self
            .rec_u8("method_defs", m as u64, 0x18)?
            .wrapping_add(MD_PARAM_COUNT_ADD as u8)
            .wrapping_sub((pos & 0xFF) as u8);
        Ok(MhyMethodSignature {
            return_type_index: (ret != u32::MAX).then_some(ret),
            parameter_start: (start != u32::MAX).then_some(start),
            parameter_count: count,
        })
    }

    /// Attributes / impl-attributes / generic slot / vtable slot of method `m`.
    pub fn method_flags(&self, m: u32) -> Result<MhyMethodFlags> {
        let pos = self.method_pos(m) as u16;
        let impl_attributes = ((self.rec_u16("method_defs", m as u64, 0x10)? ^ MD_IMPL_XOR)
            .wrapping_sub(pos))
            & MD_LANE_NONE;
        let attributes = (self
            .rec_u16("method_defs", m as u64, 0x12)?
            .wrapping_sub(pos)
            .wrapping_add(MD_ATTR_ADD))
            & MD_LANE_NONE;
        let generic = (self.rec_u16("method_defs", m as u64, 0x14)? ^ MD_GEN_XOR)
            .wrapping_sub(pos)
            & MD_LANE_NONE;
        let slot = (self
            .rec_u16("method_defs", m as u64, 0x16)?
            .wrapping_sub(pos)
            .wrapping_add(MD_SLOT_ADD))
            & MD_LANE_NONE;
        Ok(MhyMethodFlags {
            attributes,
            impl_attributes,
            generic_container: (generic != MD_LANE_NONE).then_some(generic),
            vtable_slot: (slot != MD_LANE_NONE).then_some(slot),
        })
    }

    /// One 16-byte generic-container record, or `None` when `index` is outside
    /// the section (the caller decides whether that is a decode failure).
    ///
    /// Layout verified against the file plus `generic_parameters` closure:
    /// `Σ argc` over all 4,339 containers equals **5,703**, exactly the number
    /// of `generic_parameters` records, and every sampled container resolves to
    /// sane names (`T`, `T1…T7`, `TInput`, `TOutput`).
    pub fn generic_container(&self, index: u32) -> Result<Option<MhyGenericContainer>> {
        let Some(section) = self.meta.section("generic_containers") else {
            return Ok(None);
        };
        if u64::from(index) >= section.count {
            return Ok(None);
        }
        Ok(Some(MhyGenericContainer {
            argc: self.rec_u32("generic_containers", index as u64, 0)?,
            parameter_start: self.rec_u32("generic_containers", index as u64, 4)?,
            kind: self.rec_u32("generic_containers", index as u64, 8)?,
            owner: self.rec_u32("generic_containers", index as u64, 12)?,
        }))
    }

    pub fn generic_container_count(&self) -> u64 {
        self.meta.count("generic_containers").unwrap_or(0)
    }

    pub fn generic_parameter_count(&self) -> u64 {
        self.meta.count("generic_parameters").unwrap_or(0)
    }

    /// Name of generic parameter `i` (`generic_parameters`, 14 B; token at +0).
    pub fn generic_parameter_name(&self, i: u32) -> Result<Option<String>> {
        if self.meta.section("generic_parameters").is_none() {
            return Ok(None);
        }
        Ok(self.string_from_token(self.rec_u32("generic_parameters", i as u64, 0)?))
    }

    /// Generic parameter names of method `m`, in declaration order.
    ///
    /// An empty vector means the method is not generic. A name that cannot be
    /// decoded stays `<unresolved>` instead of being dropped or faked.
    pub fn method_generic_parameters(&self, m: u32) -> Result<Vec<String>> {
        let Some(index) = self.method_flags(m)?.generic_container else {
            return Ok(Vec::new());
        };
        let Some(container) = self.generic_container(u32::from(index))? else {
            return Ok(vec!["<unresolved>".to_string()]);
        };
        let mut names = Vec::with_capacity(container.argc as usize);
        for j in 0..container.argc {
            let param = container.parameter_start.wrapping_add(j);
            if param >= self.generic_parameter_count() as u32 {
                names.push("<unresolved>".to_string());
                continue;
            }
            names.push(
                self.generic_parameter_name(param)?
                    .unwrap_or_else(|| "<unresolved>".to_string()),
            );
        }
        Ok(names)
    }

    /// Whole-table check: `Σ argc == generic_parameters.count`, every generic
    /// method's container index and parameter range are in bounds, and every
    /// parameter name decodes.
    pub fn generic_container_check(&self) -> Result<GenericContainerCheck> {
        let mut check = GenericContainerCheck {
            containers: self.generic_container_count(),
            generic_parameters: self.generic_parameter_count(),
            ..GenericContainerCheck::default()
        };
        for i in 0..check.containers as u32 {
            let Some(container) = self.generic_container(i)? else {
                check.index_out_of_range += 1;
                continue;
            };
            check.arguments += u64::from(container.argc);
            if u64::from(container.parameter_start) + u64::from(container.argc)
                > check.generic_parameters
            {
                check.range_out_of_range += 1;
            }
        }
        for m in 0..self.method_count() as u32 {
            let flags = self.method_flags(m)?;
            check.methods += 1;
            if let Some(index) = flags.generic_container {
                check.methods_with_container += 1;
                match self.generic_container(u32::from(index))? {
                    None => check.index_out_of_range += 1,
                    Some(container) => {
                        for j in 0..container.argc {
                            let param = container.parameter_start.wrapping_add(j);
                            if param >= check.generic_parameters as u32 {
                                check.range_out_of_range += 1;
                            } else if self.generic_parameter_name(param)?.is_some() {
                                check.parameter_names += 1;
                            } else {
                                check.unresolved_names += 1;
                            }
                        }
                    }
                }
            }
        }
        Ok(check)
    }

    /// Whole-table visibility histogram, used for the dump header line.
    pub fn method_visibility_check(&self) -> Result<MethodVisibilityCheck> {
        let mut check = MethodVisibilityCheck::default();
        for m in 0..self.method_count() as u32 {
            let flags = self.method_flags(m)?;
            check.methods += 1;
            match flags.access() {
                1 => check.private += 1,
                2 => check.private_protected += 1,
                3 => check.internal += 1,
                4 => check.protected += 1,
                5 => check.protected_internal += 1,
                6 => check.public += 1,
                _ => check.unset += 1,
            }
            if flags.is_static() {
                check.static_methods += 1;
            }
            if flags.is_abstract() {
                check.abstract_methods += 1;
            } else if flags.is_virtual() {
                check.virtual_methods += 1;
            }
            if flags.vtable_slot.is_some() != flags.is_virtual() {
                check.slot_virtual_mismatch += 1;
            }
            if flags.is_constructor() {
                check.constructors += 1;
            }
        }
        Ok(check)
    }

    /// Parameter `j` of method `m`, or `None` when the method has no such slot.
    pub fn method_parameter(&self, m: u32, j: u8) -> Result<Option<MhyParameterDef>> {
        let sig = self.method_signature(m)?;
        let Some(start) = sig.parameter_start else {
            return Ok(None);
        };
        if j >= sig.parameter_count {
            return Ok(None);
        }
        Ok(Some(self.parameter_def(start + u32::from(j))?))
    }

    /// Walk the method table once and check the parameter lanes against
    /// `parameter_defs`. Cheap enough (~716k records) to run on every dump.
    pub fn parameter_lane_check(&self) -> Result<ParameterLaneCheck> {
        let parameter_defs = self.parameter_count();
        let total = self.method_count();
        let mut check = ParameterLaneCheck {
            parameter_defs,
            ..ParameterLaneCheck::default()
        };
        for m in 0..total as u32 {
            let sig = self.method_signature(m)?;
            check.methods += 1;
            check.parameters += u64::from(sig.parameter_count);
            match (sig.parameter_count, sig.parameter_start) {
                (0, None) => {}
                (0, Some(_)) => check.sentinel_mismatches += 1,
                (n, Some(start)) => {
                    check.with_parameters += 1;
                    if u64::from(start) + u64::from(n) > parameter_defs {
                        check.out_of_range += 1;
                    }
                }
                (_, None) => check.sentinel_mismatches += 1,
            }
        }
        Ok(check)
    }

    pub fn parameter_count(&self) -> u64 {
        self.meta.count("parameter_defs").unwrap_or(0)
    }

    pub fn method_count(&self) -> u64 {
        self.meta.count("method_defs").unwrap_or(0)
    }

    /// Map every global method id to its declaring typeDef, by walking the
    /// typeDef method ranges once (prefix sums are exact for this profile).
    pub fn method_owner_map(&self) -> Result<Vec<u32>> {
        let total = self.method_count();
        let mut owners = vec![u32::MAX; total as usize];
        let mut gaps = 0usize;
        for t in 0..self.type_count() as u32 {
            let def = self.type_def(t)?;
            if def.method_count == 0 {
                continue;
            }
            let start = def.method_start as u64;
            let end = start + def.method_count as u64;
            if end > total {
                return Err(Error::InvalidMetadata(format!(
                    "typeDef {t} declares methods {start}..{end} but the method table has {total} \
                     records; profile and metadata disagree"
                )));
            }
            for slot in &mut owners[start as usize..end as usize] {
                if *slot == u32::MAX {
                    *slot = t;
                } else {
                    gaps += 1;
                }
            }
        }
        if gaps > 0 {
            // Shared ranges would mean overlapping typeDef method ranges; the
            // current sample has none, so treat it as a profile inconsistency.
            return Err(Error::InvalidMetadata(format!(
                "method ranges overlap at {gaps} slot(s); refusing to guess owners"
            )));
        }
        Ok(owners)
    }

    /// `(interface type index, vtable slot)` of interface slot `slot`.
    ///
    /// The 6-byte record is `{u32 type_index, u16 slot}`. The type index is an
    /// index into the runtime `Il2CppType` array, not into typeDefs, so it
    /// stays numeric until the array is loaded.
    pub fn interface_slot(&self, slot: u32) -> Result<(u32, u16)> {
        Ok((
            self.rec_u32("interface_offsets", slot as u64, 0)?,
            self.rec_u16("interface_offsets", slot as u64, 4)?,
        ))
    }

    pub fn interface_slot_count(&self) -> u64 {
        self.meta.count("interface_offsets").unwrap_or(0)
    }

    /// Interface slice of one typeDef, i.e. the runtime's own formula.
    ///
    /// `sub_4340D9C` builds `klass->interfaceOffsets` from exactly these two
    /// lanes (design doc §0.17):
    ///
    /// ```text
    /// entry = interface_offsets[(u16[typeDef+0x32] - 12604) + i]
    /// for i in 0 .. (u8[typeDef+0x42] - 116)
    /// ```
    ///
    /// A start of `0xFFFF` means "no interfaces", not "starts at 65535". Spans
    /// are **shared** across a hierarchy — a derived type repeats its base's
    /// lane values, so `Σ count` (104,086) deliberately exceeds the table
    /// length (48,607); that is why an ownership map cannot be built by
    /// partitioning the table.
    pub fn interface_slots(&self, t: u32) -> Result<Vec<(u32, u16)>> {
        let def = self.type_def(t)?;
        if def.interface_offsets_start == 0xFFFF {
            return Ok(Vec::new());
        }
        let mut slots = Vec::with_capacity(def.interface_offsets_count as usize);
        for i in 0..def.interface_offsets_count {
            let slot = def.interface_offsets_start + i;
            if slot >= self.interface_slot_count() as u32 {
                break;
            }
            slots.push(self.interface_slot(slot)?);
        }
        Ok(slots)
    }

    /// Whole-table check of the interface spans.
    pub fn interface_span_check(&self) -> Result<InterfaceSpanCheck> {
        let total = self.interface_slot_count();
        let mut check = InterfaceSpanCheck {
            interface_offsets: total,
            ..InterfaceSpanCheck::default()
        };
        let mut blocks: HashMap<(u32, u32), usize> = HashMap::new();
        for t in 0..self.type_count() as u32 {
            let def = self.type_def(t)?;
            if def.interface_offsets_start == 0xFFFF {
                continue;
            }
            check.types_with_interfaces += 1;
            check.spans_total += u64::from(def.interface_offsets_count);
            *blocks
                .entry((def.interface_offsets_start, def.interface_offsets_count))
                .or_insert(0) += 1;
            if def.interface_offsets_start as u64 + u64::from(def.interface_offsets_count) > total {
                check.out_of_range += 1;
            }
        }
        check.distinct_blocks = blocks.len();
        Ok(check)
    }


    /// Owner type of every propertyDef, from the typeDef property ranges.
    ///
    /// Same contract as [`Self::method_owner_map`]: overlapping ranges are an
    /// inconsistency, not something to paper over with a guessed owner.
    pub fn property_owner_map(&self) -> Result<Vec<u32>> {
        let total = self.property_count();
        let mut owners = vec![u32::MAX; total as usize];
        let mut gaps = 0usize;
        for t in 0..self.type_count() as u32 {
            let def = self.type_def(t)?;
            if def.property_count == 0 {
                continue;
            }
            let Some(start) = def.property_start else {
                return Err(Error::InvalidMetadata(format!(
                    "typeDef {t} declares {} properties but no property_start",
                    def.property_count
                )));
            };
            let end = start as u64 + def.property_count as u64;
            if end > total {
                return Err(Error::InvalidMetadata(format!(
                    "typeDef {t} declares properties {start}..{end} but the property table has                      {total} records; profile and metadata disagree"
                )));
            }
            for slot in &mut owners[start as usize..end as usize] {
                if *slot == u32::MAX {
                    *slot = t;
                } else {
                    gaps += 1;
                }
            }
        }
        if gaps > 0 {
            return Err(Error::InvalidMetadata(format!(
                "property ranges overlap at {gaps} slot(s); refusing to guess owners"
            )));
        }
        Ok(owners)
    }

    pub fn property_count(&self) -> u64 {
        self.meta.count("property_defs").unwrap_or(0)
    }

    pub fn property_name(&self, g: u32) -> Result<Option<String>> {
        Ok(self.string_from_token(self.property_def(g)?.name_index))
    }

    // -------------------------------------------------------------- fieldDef
    pub fn field_def(&self, g: u32) -> Result<MhyFieldDef> {
        let pos = FD_POS_MUL.wrapping_mul(g) ^ FD_POS_XOR;
        let pos = pos.wrapping_add(FD_POS_ADD);
        let type_index = self.rec_u32("field_defs", g as u64, 0)? ^ pos ^ FD_TYPE_XOR;
        let name_index = self.rec_u32("field_defs", g as u64, 4)? ^ FD_NAME_XOR ^ pos;
        Ok(MhyFieldDef {
            type_index,
            name_index,
        })
    }

    pub fn field_name(&self, g: u32) -> Result<Option<String>> {
        Ok(self.string_from_token(self.field_def(g)?.name_index))
    }

    pub fn field_count(&self) -> u64 {
        self.meta.count("field_defs").unwrap_or(0)
    }

    // ----------------------------------------------------------- parameterDef
    pub fn parameter_def(&self, p: u32) -> Result<MhyParameterDef> {
        let pos = PD_POS_MUL.wrapping_mul(p).wrapping_add(PD_POS_ADD) ^ PD_POS_XOR;
        let type_index = (self.rec_u32("parameter_defs", p as u64, 0)? ^ PD_TYPE_XOR)
            .wrapping_sub(pos);
        let name_index = (self.rec_u32("parameter_defs", p as u64, 4)? ^ PD_NAME_XOR)
            .wrapping_sub(pos);
        Ok(MhyParameterDef {
            type_index,
            name_index,
        })
    }

    // ------------------------------------------------------------ propertyDef
    /// Record layout, verified against `sub_46B2E60` (the `class+128` property
    /// cache builder): `name u32 @0`, `attrs u16 @4`, **`setter u16 @6`**,
    /// **`getter u16 @8`** — the accessor order is the reverse of the usual
    /// `Il2CppPropertyDefinition` and was crossed-checked by name semantics
    /// (`res/property/name` → `set_name` / `get_name`, 7,904 hits / 0 misses on
    /// the readable namespaces).
    pub fn property_def(&self, g: u32) -> Result<MhyPropertyDef> {
        let pos = self.property_pos(g);
        let low = (pos & 0xFFFF) as u16 ^ PR_LOW_XOR;
        let name_index = self.rec_u32("property_defs", g as u64, 0)? ^ pos ^ PR_NAME_XOR;
        let attrs = self.rec_u16("property_defs", g as u64, 4)? ^ low ^ PR_ATTR_XOR;
        let setter = (self.rec_u16("property_defs", g as u64, 6)?)
            .wrapping_add(PR_SETTER_ADD)
            ^ low;
        let getter = (self.rec_u16("property_defs", g as u64, 8)?) ^ low ^ PR_GETTER_XOR;
        Ok(MhyPropertyDef {
            name_index,
            attrs,
            setter: (setter != PR_ACCESSOR_NONE).then_some(setter),
            getter: (getter != PR_ACCESSOR_NONE).then_some(getter),
        })
    }

    fn property_pos(&self, g: u32) -> u32 {
        PR_POS_MUL.wrapping_mul(g).wrapping_add(PR_POS_ADD)
    }

    /// Whole-table check of the accessor lanes: every slot must land inside the
    /// declaring typeDef's own method range.
    pub fn property_accessor_check(&self) -> Result<PropertyAccessorCheck> {
        let owners = self.property_owner_map()?;
        let mut check = PropertyAccessorCheck {
            properties: self.property_count(),
            ..PropertyAccessorCheck::default()
        };
        for g in 0..self.property_count() as u32 {
            let def = self.property_def(g)?;
            check.with_getter += usize::from(def.getter.is_some());
            check.with_setter += usize::from(def.setter.is_some());
            check.with_both += usize::from(def.getter.is_some() && def.setter.is_some());
            let owner = owners.get(g as usize).copied().unwrap_or(u32::MAX);
            if owner == u32::MAX {
                continue;
            }
            let td = self.type_def(owner)?;
            let limit = td.method_count;
            for slot in [def.getter, def.setter].into_iter().flatten() {
                if u32::from(slot) >= limit {
                    check.slot_out_of_range += 1;
                }
            }
        }
        Ok(check)
    }

    // ------------------------------------------------------------- field layout
    /// Layout group of a typeDef (index into the 12-byte layout-group table).
    pub fn layout_group(&self, t: u32) -> Result<u32> {
        self.rec_u32("field_layout_index", t as u64, 0)
    }

    /// Offset of the type's first layout entry inside `field_layout_entries`.
    pub fn layout_start(&self, group: u32) -> Result<u32> {
        let pool = self.meta.profile.pool("field_layout_groups").ok_or_else(|| {
            Error::InvalidMetadata(
                "MHY profile does not declare the 'field_layout_groups' pool".into(),
            )
        })?;
        let rel = (group as u64)
            .checked_mul(12)
            .and_then(|v| v.checked_add(8))
            .ok_or_else(|| Error::InvalidMetadata("layout group index overflow".into()))?;
        let bytes = self
            .meta
            .payload_slice(pool.offset + rel, 4)
            .ok_or_else(|| {
                Error::InvalidMetadata(format!(
                    "layout group {group} points outside the 'field_layout_groups' pool"
                ))
            })?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    /// Placement of field `local` of typeDef `t`.
    pub fn field_placement(&self, t: u32, local: u32) -> Result<MhyFieldPlacement> {
        let group = self.layout_group(t)?;
        let start = self.layout_start(group)?;
        let index = start
            .checked_add(local)
            .ok_or_else(|| Error::InvalidMetadata("field layout index overflow".into()))?;
        let raw = self.rec_u32("field_layout_entries", index as u64, 0)?;
        Ok(MhyFieldPlacement {
            offset: raw & 0x00FF_FFFF,
            is_static: raw & 0x0200_0000 != 0,
            has_default: raw & 0x0100_0000 != 0,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::il2cpp::mhy_profile::MhyProfile;

    const PROFILE: &str = r#"{
        "name": "decode-fixture",
        "metadata_magic": "4D485900",
        "payload_base": 16,
        "sections": {
            "type_defs": {"offset": 0, "stride": 70, "count": 1},
            "method_defs": {"offset": 70, "stride": 26, "count": 1},
            "field_defs": {"offset": 96, "stride": 8, "count": 1},
            "field_layout_index": {"offset": 104, "stride": 4, "count": 1},
            "field_layout_entries": {"offset": 108, "stride": 4, "count": 1},
            "property_defs": {"offset": 132, "stride": 10, "count": 1},
            "interface_offsets": {"offset": 142, "stride": 6, "count": 1}
        },
        "pools": {
            "string_pool": {"offset": 112, "size": 8},
            "field_layout_groups": {"offset": 120, "size": 12}
        }
    }"#;

    fn fixture_data(mut type_def: [u8; 70]) -> Vec<u8> {
        // payload base 16; rel layout: typeDef 0..70, methodDef 70..96,
        // fieldDef 96..104, layout index 104..108, layout entries 108..112,
        // string pool 112..120, layout groups 120..132, propertyDef 132..142,
        // interfaceOffset 142..148.
        const BASE: usize = 16;
        const TOTAL: usize = BASE + 148;
        let mut data = vec![0u8; TOTAL];
        data[..4].copy_from_slice(b"MHY\0");

        // name token 0x08000000 = length 8, offset 0. The pool bytes are
        // zero, so decoding yields garbage; this fixture tests lane
        // arithmetic, not decryption (the live test covers that).
        type_def[0x18..0x1C].copy_from_slice(&(0x0800_0000u32 ^ TD_NAME_XOR).to_le_bytes());
        type_def[0x08..0x0C].copy_from_slice(&(0u32 ^ TD_FIELD_START_XOR).to_le_bytes());
        type_def[0x3C..0x3E]
            .copy_from_slice(&(1u16.wrapping_sub(TD_FIELD_COUNT_ADD as u16)).to_le_bytes());
        type_def[0x0C..0x10].copy_from_slice(&TD_METHOD_START_ADD.to_le_bytes());
        type_def[0x38..0x3A].copy_from_slice(&(1u16 ^ TD_METHOD_COUNT_XOR).to_le_bytes());
        type_def[0x32..0x34].copy_from_slice(&12_604u16.to_le_bytes());
        type_def[0x42] = 117;
        data[BASE..BASE + 70].copy_from_slice(&type_def);

        // type 0 -> group 0; group 0 layout start 0; entry 0 = 0x10 + static.
        data[BASE + 104..BASE + 108].copy_from_slice(&0u32.to_le_bytes());
        data[BASE + 120 + 8..BASE + 120 + 12].copy_from_slice(&0u32.to_le_bytes());
        data[BASE + 108..BASE + 112].copy_from_slice(&0x0200_0010u32.to_le_bytes());
        data
    }

    fn decode_fixture() -> &'static MhyDecoder<'static> {
        // Leak to keep the fixture alive for the decoder's lifetime.
        let profile: MhyProfile = serde_json::from_str(PROFILE).unwrap();
        let data = fixture_data([0u8; 70]);
        let meta = Box::leak(Box::new(MhyMetadata::new(data, profile).unwrap()));
        Box::leak(Box::new(MhyDecoder::new(meta)))
    }

    #[test]
    fn decodes_typed_lanes() {
        let dec = decode_fixture();
        let def = dec.type_def(0).unwrap();
        assert_eq!(def.field_start, Some(0));
        assert_eq!(def.field_count, 1);
        assert_eq!(def.method_start, 0);
        assert_eq!(def.method_count, 1);
    }

    #[test]
    fn field_placement_reads_layout_entry() {
        let dec = decode_fixture();
        let placement = dec.field_placement(0, 0).unwrap();
        assert_eq!(placement.offset, 0x10);
        assert!(placement.is_static);
        assert!(!placement.has_default);
    }

    #[test]
    fn token_sentinel_is_none() {
        let dec = decode_fixture();
        assert_eq!(dec.string_from_token(NO_INDEX), None);
        assert_eq!(dec.string_from_token(0), None);
    }

    #[test]
    fn token_out_of_pool_is_none() {
        let dec = decode_fixture();
        // length 8, offset 0x00FF_FFFF — far past the 8-byte fixture pool.
        assert_eq!(dec.string_from_token(0x08FF_FFFF), None);
    }

    #[test]
    fn method_name_index_arithmetic() {
        let dec = decode_fixture();
        // method record is all zeros; name index = 0 ^ xor - pos
        let pos = MD_NAME_POS_MUL.wrapping_mul(0).wrapping_add(MD_NAME_POS_ADD) ^ MD_NAME_POS_XOR;
        let expected = (0u32 ^ MD_NAME_XOR).wrapping_sub(pos);
        assert_eq!(dec.method_name_index(0).unwrap(), expected);
    }

    #[test]
    fn type_outer_lane_arithmetic() {
        let profile: MhyProfile = serde_json::from_str(PROFILE).unwrap();
        // Sentinel -> top-level type.
        let mut td = [0u8; 70];
        td[0x20..0x24].copy_from_slice(&TD_OUTER_SENTINEL.to_le_bytes());
        let data = fixture_data(td);
        let meta = MhyMetadata::new(data, profile.clone()).unwrap();
        let dec = MhyDecoder::new(&meta);
        assert_eq!(dec.type_outer_type_index(0).unwrap(), None);

        // Any other value is the `Il2CppType` index of the enclosing class.
        let mut td = [0u8; 70];
        td[0x20..0x24].copy_from_slice(&(TD_OUTER_SUB + 7).to_le_bytes());
        let data = fixture_data(td);
        let meta = MhyMetadata::new(data, profile).unwrap();
        let dec = MhyDecoder::new(&meta);
        assert_eq!(dec.type_outer_type_index(0).unwrap(), Some(7));
    }

    #[test]
    fn method_flags_lane_roundtrip() {
        // Encode a known attribute word into the four `methodDef` lanes and
        // decode it back: `.cctor` (private static, RTSpecialName|SpecialName)
        // with impl-attributes 0x1000, no generic slot and vtable slot 12.
        let profile: MhyProfile = serde_json::from_str(PROFILE).unwrap();
        let mut data = fixture_data([0u8; 70]);
        const BASE: usize = 16;
        const MD: usize = BASE + 70;
        let pos = (MD_NAME_POS_MUL.wrapping_mul(0).wrapping_add(MD_NAME_POS_ADD) ^ MD_NAME_POS_XOR)
            as u16;
        let want_attrs = 0x1891u16;
        let want_impl = 0x1000u16;
        let want_slot = 12u16;
        let raw_attrs = want_attrs.wrapping_sub(MD_ATTR_ADD).wrapping_add(pos);
        let raw_impl = want_impl.wrapping_add(pos) ^ MD_IMPL_XOR;
        let raw_slot = want_slot.wrapping_sub(MD_SLOT_ADD).wrapping_add(pos);
        data[MD + 0x10..MD + 0x12].copy_from_slice(&raw_impl.to_le_bytes());
        data[MD + 0x12..MD + 0x14].copy_from_slice(&raw_attrs.to_le_bytes());
        // The sentinel is a *decoded* value, so it has to be encoded too.
        let raw_gen = MD_LANE_NONE.wrapping_add(pos) ^ MD_GEN_XOR;
        data[MD + 0x14..MD + 0x16].copy_from_slice(&raw_gen.to_le_bytes());
        data[MD + 0x16..MD + 0x18].copy_from_slice(&raw_slot.to_le_bytes());
        let meta = MhyMetadata::new(data, profile).unwrap();
        let dec = MhyDecoder::new(&meta);
        let flags = dec.method_flags(0).unwrap();
        assert_eq!(flags.attributes, want_attrs);
        assert_eq!(flags.impl_attributes, want_impl);
        assert_eq!(flags.generic_container, None);
        assert_eq!(flags.vtable_slot, Some(want_slot));
        assert_eq!(flags.visibility(), Some("private"));
        assert!(flags.is_static());
        assert!(!flags.is_virtual() && !flags.is_abstract());
        assert!(flags.is_constructor());
        assert_eq!(dec.method_visibility_check().unwrap().private, 1);
    }

    #[test]
    fn method_signature_lane_arithmetic() {
        let dec = decode_fixture();
        // All-zero record: return index = 0 ^ xor - pos, parameter start =
        // 0 - pos - sub, count = 0 + 0x2B - (pos & 0xFF).
        let pos = MD_NAME_POS_MUL.wrapping_mul(0).wrapping_add(MD_NAME_POS_ADD) ^ MD_NAME_POS_XOR;
        let sig = dec.method_signature(0).unwrap();
        assert_eq!(
            sig.return_type_index,
            Some((0u32 ^ MD_RET_TYPE_XOR).wrapping_sub(pos))
        );
        assert_eq!(
            sig.parameter_start,
            Some(0u32.wrapping_sub(pos).wrapping_sub(MD_PARAM_START_SUB))
        );
        assert_eq!(
            sig.parameter_count,
            (0u8).wrapping_add(MD_PARAM_COUNT_ADD as u8)
                .wrapping_sub((pos & 0xFF) as u8)
        );
    }

    /// Interface spans: the runtime slice formula, plus the `0xFFFF` sentinel.
    #[test]
    fn interface_slots_follow_the_runtime_span() {
        let dec = decode_fixture();
        let def = dec.type_def(0).unwrap();
        assert_eq!(def.interface_offsets_start, 0);
        assert_eq!(def.interface_offsets_count, 1);
        let slots = dec.interface_slots(0).unwrap();
        assert_eq!(slots, vec![(0u32, 0u16)]);
        let check = dec.interface_span_check().unwrap();
        assert_eq!(check.interface_offsets, 1);
        assert_eq!(check.types_with_interfaces, 1);
        assert_eq!(check.spans_total, 1);
        assert!(check.consistent());
    }

    /// Property accessors: `+0x06` is the setter (additive), `+0x08` the getter
    /// (xor), both masked with `(pos & 0xFFFF) ^ 0xD659`.
    #[test]
    fn property_accessor_lane_arithmetic() {
        let dec = decode_fixture();
        let pos = PR_POS_MUL.wrapping_mul(0).wrapping_add(PR_POS_ADD);
        let low = (pos & 0xFFFF) as u16 ^ PR_LOW_XOR;
        // All-zero record: both lanes decode to the mask-derived values, neither
        // hits the 0xFFFF sentinel.
        let expected_setter = PR_SETTER_ADD ^ low;
        let expected_getter = low ^ PR_GETTER_XOR;
        let def = dec.property_def(0).unwrap();
        assert_eq!(def.setter, Some(expected_setter));
        assert_eq!(def.getter, Some(expected_getter));
        assert_ne!(expected_setter, PR_ACCESSOR_NONE);
        assert_ne!(expected_getter, PR_ACCESSOR_NONE);
        // attrs lands on PR_ATTR_XOR ^ low; on the real table this is always 0.
        assert_eq!(def.attrs, low ^ PR_ATTR_XOR);
    }

    /// Real-sample checks against the documented acceptance samples.
    #[test]
    fn live_sample_acceptance_samples() {
        let (Ok(metadata_path), Ok(profile_path)) =
            (std::env::var("MHY_METADATA"), std::env::var("MHY_PROFILE"))
        else {
            return;
        };
        let data = std::fs::read(&metadata_path).expect("read MHY_METADATA");
        let profile = MhyProfile::load(std::path::Path::new(&profile_path)).expect("profile");
        let meta = MhyMetadata::new(data, profile).expect("parse mhy metadata");
        let dec = MhyDecoder::new(&meta);

        // §5 acceptance samples.
        assert_eq!(dec.string_from_token(0x0800_0000).as_deref(), Some("mscorlib"));
        assert_eq!(dec.string_from_token(0x0C00_0008).as_deref(), Some("mscorlib.dll"));
        assert_eq!(dec.string_from_token(0x0800_0014).as_deref(), Some("<Module>"));

        // §7 / §3.4 acceptance samples.
        assert_eq!(dec.method_name(0).unwrap().as_deref(), Some(".ctor"));
        let def = dec.type_def(0).unwrap();
        assert_eq!(def.name.as_deref(), Some("<Module>"));
        let runtime = dec.type_def(3).unwrap();
        assert_eq!(runtime.name.as_deref(), Some("Runtime"));
        assert_eq!(runtime.namespace.as_deref(), Some("Mono"));

        // Vector3.x lives at +0x10 (field local index 11 of type 2323).
        let vector3 = dec.type_def(2323).unwrap();
        assert_eq!(vector3.display_name(), "UnityEngine.Vector3");
        assert_eq!(vector3.field_count, 14);
        let x = dec.field_placement(2323, 11).unwrap();
        assert_eq!(x.offset, 0x10);
        assert!(!x.is_static);

        // Property names decode through the same token lane; the first ten are
        // the readback-verified head of the property table.
        let expected = [
            "Constraints",
            "Attributes",
            "Length",
            "Item",
            "Length",
            "Item",
            "Value",
            "Length",
            "Names",
            "Values",
        ];
        for (g, want) in expected.iter().enumerate() {
            assert_eq!(dec.property_name(g as u32).unwrap().as_deref(), Some(*want));
        }
        let owners = dec.property_owner_map().expect("property owners");
        assert_eq!(owners.len() as u64, dec.property_count());
        // Interface slot table: every record's type index stays inside the
        // runtime Il2CppType index space, and VCHumanoidMove's first slot is
        // the cross-checked sample from decrypt.py --interfaces.
        assert_eq!(dec.interface_slot_count(), 48_607);
        for slot in 0..dec.interface_slot_count() as u32 {
            let (type_index, vtable_slot) = dec.interface_slot(slot).unwrap();
            // 751,345 is the PE-side Il2CppType count; Android has not been
            // located yet, so this only asserts "index space, not typeDef id".
            assert!(type_index < 751_346, "slot {slot} type_index {type_index}");
            assert!(vtable_slot <= 1_000, "slot {slot} vtable {vtable_slot}");
        }
        let slots: Vec<(u32, u16)> = (3_582..3_586)
            .map(|slot| dec.interface_slot(slot).unwrap())
            .collect();
        assert_eq!(
            slots,
            vec![(421_921, 65), (375_125, 4), (618_592, 8), (115_814, 18)]
        );
        // The first owner is whatever typeDef owns property slot 0, so assert
        // the range agreement rather than a type index.
        assert_eq!(dec.type_def(owners[0]).unwrap().property_start, Some(0));
        assert!(owners.iter().all(|owner| *owner != u32::MAX));

        // Method signature lanes, anchored on the hand-verified Vector3 ctors:
        // g=17852 is `.ctor(float,float,float)` (3 parameters at 22115), g=17853
        // is `.ctor(float,float)` (2 at 22118), g=17854 is `.cctor` (none).
        let ctor3 = dec.method_signature(17_852).unwrap();
        assert_eq!(ctor3.parameter_count, 3);
        assert_eq!(ctor3.parameter_start, Some(22_115));
        assert_eq!(ctor3.return_type_index, Some(420_826));
        let ctor2 = dec.method_signature(17_853).unwrap();
        assert_eq!(ctor2.parameter_count, 2);
        assert_eq!(ctor2.parameter_start, Some(22_118));
        let cctor = dec.method_signature(17_854).unwrap();
        assert_eq!(cctor.parameter_count, 0);
        assert_eq!(cctor.parameter_start, None);
        // The three ctor parameters all resolve to the same `float` record.
        let types: Vec<u32> = (0..3)
            .map(|j| dec.method_parameter(17_852, j).unwrap().unwrap().type_index)
            .collect();
        assert_eq!(types, vec![613, 613, 613]);
        // Whole-table lane invariant: counts partition parameter_defs exactly.
        let check = dec.parameter_lane_check().unwrap();
        assert!(check.consistent(), "{check:?}");
        assert_eq!(check.parameters, 530_105);
        assert_eq!(check.parameters, check.parameter_defs);
        assert_eq!(check.sentinel_mismatches, 0);
        assert_eq!(check.out_of_range, 0);
    }
}
