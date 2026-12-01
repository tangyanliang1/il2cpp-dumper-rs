//! MHY generic instantiation tables, reconstructed without a process dump.
//!
//! Three independent on-disk structures are involved:
//!
//! * `Il2CppType` kind GENERICINST (0x15) stores a generic-class index in
//!   `data`; it is deliberately *not* a typeDef index.
//! * the startup file's 8-byte generic-class records are
//!   `{generic_inst_index, generic_typeDef_index}`;
//! * the binary's 16-byte generic-inst records are `{count, args[]}`.
//!   Both the args-vector pointer and every argument pointer are supplied by
//!   Android packed RELATIVE relocations. Each argument addend names one
//!   16-byte record in the static `Il2CppType[]` array.
//!
//! The earlier `generic_instances` global section is a different structure:
//! its 12-byte records are generic-method `{classInst, methodInst, method}`.

use crate::error::{Error, Result};
use crate::il2cpp::mhy_profile::MhyProfile;
use crate::il2cpp::mhy_relocs::RelocationMap;
use crate::il2cpp::mhy_runtime::ElfSegmentMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MhyGenericInst {
    /// `Il2CppType[]` indexes, in source argument order.
    pub arguments: Vec<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MhyGenericClass {
    pub inst_index: u32,
    pub type_def_index: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MhyGenericStats {
    pub classes: usize,
    pub insts: usize,
    pub arguments: usize,
    pub max_arguments: usize,
}

#[derive(Debug, Clone)]
pub struct MhyGenericTables {
    classes: Vec<MhyGenericClass>,
    insts: Vec<MhyGenericInst>,
    pub stats: MhyGenericStats,
}

impl MhyGenericTables {
    pub fn load(
        profile: &MhyProfile,
        startup: &[u8],
        binary: &[u8],
        elfs: &ElfSegmentMap,
        relocs: &RelocationMap,
        type_def_count: u64,
    ) -> Result<Self> {
        let runtime = profile.runtime.as_ref().ok_or_else(|| {
            Error::InvalidMetadata("generic decoding requires a runtime profile".into())
        })?;
        let registration_va = runtime.metadata_registration_va.ok_or_else(|| {
            Error::InvalidMetadata("profile lacks metadata_registration_va".into())
        })?;
        let table_va = runtime.generic_inst_table_va.ok_or_else(|| {
            Error::InvalidMetadata("profile lacks generic_inst_table_va".into())
        })?;
        let inst_count = runtime.generic_inst_count.ok_or_else(|| {
            Error::InvalidMetadata("profile lacks generic_inst_count".into())
        })?;
        let type_table_va = runtime.type_table_va.ok_or_else(|| {
            Error::InvalidMetadata("profile lacks type_table_va".into())
        })?;
        let type_count = runtime.type_table_count.ok_or_else(|| {
            Error::InvalidMetadata("profile lacks type_table_count".into())
        })?;
        let class_layout = profile
            .startup
            .as_ref()
            .and_then(|s| s.generic_classes.as_ref())
            .ok_or_else(|| Error::InvalidMetadata("profile lacks startup generic_classes".into()))?;
        if class_layout.stride != 8 {
            return Err(Error::InvalidMetadata(format!(
                "generic-class stride {} is not the decoded 8-byte layout",
                class_layout.stride
            )));
        }

        let file_u64 = |va: u64| -> Result<u64> {
            let off = elfs.file_offset(va).ok_or_else(|| {
                Error::InvalidFormat(format!("generic pointer VA {va:#X} has no file mapping"))
            })? as usize;
            let bytes = binary.get(off..off + 8).ok_or_else(|| {
                Error::InvalidFormat(format!("generic pointer VA {va:#X} is truncated"))
            })?;
            Ok(u64::from_le_bytes(bytes.try_into().unwrap()))
        };
        let pointer_at = |va: u64| -> Result<Option<u64>> {
            if let Some(addend) = relocs.addend_at(va) {
                return Ok(Some(addend));
            }
            match file_u64(va)? {
                0 => Ok(None),
                value => Ok(Some(value)),
            }
        };

        // Pin the table base independently of all per-record checks. A shifted
        // array could otherwise produce plausible counts and aligned pointers.
        let actual_table = pointer_at(registration_va + 0x58)?.ok_or_else(|| {
            Error::InvalidMetadata(format!(
                "metadata registration {registration_va:#X}+0x58 has no generic-inst pointer"
            ))
        })?;
        if actual_table != table_va {
            return Err(Error::InvalidMetadata(format!(
                "generic-inst table relocation is {actual_table:#X}, profile declares {table_va:#X}"
            )));
        }

        let table_off = elfs.file_offset(table_va).ok_or_else(|| {
            Error::InvalidFormat(format!("generic-inst table VA {table_va:#X} has no file mapping"))
        })?;
        let table_size = inst_count.checked_mul(16).ok_or_else(|| {
            Error::InvalidMetadata("generic-inst table extent overflow".into())
        })?;
        let table_end = table_off.checked_add(table_size).ok_or_else(|| {
            Error::InvalidMetadata("generic-inst table extent overflow".into())
        })?;
        let table_bytes = binary.get(table_off as usize..table_end as usize).ok_or_else(|| {
            Error::InvalidFormat("generic-inst table is truncated".into())
        })?;

        let mut insts = Vec::with_capacity(inst_count as usize);
        let mut total_arguments = 0usize;
        let mut max_arguments = 0usize;
        for i in 0..inst_count {
            let record_va = table_va + 16 * i;
            let record = &table_bytes[16 * i as usize..16 * (i as usize + 1)];
            let count = u32::from_le_bytes(record[0..4].try_into().unwrap()) as usize;
            let mut arguments = Vec::with_capacity(count);
            if count != 0 {
                let args_va = pointer_at(record_va + 8)?.ok_or_else(|| {
                    Error::InvalidMetadata(format!("generic inst {i} has no args-vector pointer"))
                })?;
                for j in 0..count {
                    let arg_slot = args_va.checked_add(8 * j as u64).ok_or_else(|| {
                        Error::InvalidMetadata("generic argument vector extent overflow".into())
                    })?;
                    let type_va = pointer_at(arg_slot)?.ok_or_else(|| {
                        Error::InvalidMetadata(format!(
                            "generic inst {i} argument {j} has no relocation or file pointer"
                        ))
                    })?;
                    let relative = type_va.checked_sub(type_table_va).ok_or_else(|| {
                        Error::InvalidMetadata(format!(
                            "generic inst {i} argument {j} points below Il2CppType[]: {type_va:#X}"
                        ))
                    })?;
                    if relative >= 16 * type_count || relative % 16 != 0 {
                        return Err(Error::InvalidMetadata(format!(
                            "generic inst {i} argument {j} has invalid type VA {type_va:#X}"
                        )));
                    }
                    arguments.push((relative / 16) as u32);
                }
            }
            total_arguments += count;
            max_arguments = max_arguments.max(count);
            insts.push(MhyGenericInst { arguments });
        }

        let class_size = class_layout.byte_len();
        let class_end = class_layout.offset.checked_add(class_size).ok_or_else(|| {
            Error::InvalidMetadata("generic-class source extent overflow".into())
        })?;
        let class_bytes = startup
            .get(class_layout.offset as usize..class_end as usize)
            .ok_or_else(|| Error::InvalidMetadata("generic-class source is truncated".into()))?;
        let mut classes = Vec::with_capacity(class_layout.count as usize);
        for i in 0..class_layout.count as usize {
            let record = &class_bytes[8 * i..8 * (i + 1)];
            let inst_index = u32::from_le_bytes(record[0..4].try_into().unwrap());
            let type_def_index = u32::from_le_bytes(record[4..8].try_into().unwrap());
            if inst_index as u64 >= inst_count {
                return Err(Error::InvalidMetadata(format!(
                    "generic class {i} references inst {inst_index}, count is {inst_count}"
                )));
            }
            if type_def_index as u64 >= type_def_count {
                return Err(Error::InvalidMetadata(format!(
                    "generic class {i} references typeDef {type_def_index}, count is {type_def_count}"
                )));
            }
            classes.push(MhyGenericClass { inst_index, type_def_index });
        }

        Ok(Self {
            stats: MhyGenericStats {
                classes: classes.len(),
                insts: insts.len(),
                arguments: total_arguments,
                max_arguments,
            },
            classes,
            insts,
        })
    }

    pub fn class(&self, index: u64) -> Option<MhyGenericClass> {
        self.classes.get(index as usize).copied()
    }

    pub fn inst(&self, index: u32) -> Option<&MhyGenericInst> {
        self.insts.get(index as usize)
    }
}
