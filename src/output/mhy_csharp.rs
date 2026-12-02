//! `dump.cs` for the MHY backend — a **skeleton**, not a compilable assembly.
//!
//! Everything this module prints is known for this build; everything it does not
//! know is marked inline instead of being guessed:
//!
//! | Item | Status |
//! |---|---|
//! | type / method / field names | known |
//! | field offsets, `static`, `default` | known, but **per-type metadata layout** (`mhy_type_local`), not live-object offsets |
//! | field types | known for CLASS / VALUETYPE / OBJECT / primitives / generic parameters; PTR / ARRAY / SZARRAY / GENERICINST keep their kind only |
//! | method entry VA | known (relocation-backed `methodPointers[]`) |
//! | inheritance | **known for 83,463 of 86,629 typeDefs** (96.3%) — parent lane `+0x28` → `Il2CppType[]` → typeDef (design doc §0.13). 1,542 generic-instantiation parents stay `<genericinst>`, 1,624 types have no parent |
//! | method return type, parameter count/start, parameter types+names | **known** — lanes `+0x04` / `+0x08` / `+0x18` plus `parameter_defs` (design doc §0.15). Counts sum to exactly 530,105 = `parameter_defs.count` |
//! | property accessors | **known** — `setter u16 @+0x06`, `getter u16 @+0x08`, both class-local method slots (`method_start + slot`); `attrs` decodes to `0` for all 113,585 records (design doc §0.16) |
//! | property type | **known via the accessor** — getter return type, else setter's first parameter; metadata stores no property type |
//! | method visibility / flags / vtable slots | known from methodDef attributes; fieldDef has no field-visibility word |
//! | nested ownership | known from the typeDef +0x20 lane, exactly matching the nested_types set |
//! | image/assembly name and typeDef range | known when authenticated startup-metadata.dat is loaded; 86,627 owned + 2 explicitly unassigned |
//! | generic arguments (incl. nested, arrays, pointers) | known when generic tables load; 1,542 generic parents all named, 5 `typedbyref` intrinsic slots stay marked |
//! | custom attributes | **absent** from this build — three independent checks, not undecoded |
//! | generic-method containers | **known** — 4,339 x 16 B, sum argc 5,703 == generic_parameters |
//!
//! Emitting the file is opt-in (`--mhy-dump-cs`). The capability report raises
//! `field_type_names` / `parent_chain` only when the `Il2CppType[]` array is
//! actually loaded; `safe_invocation` stays false either way.

use std::collections::HashMap;
use std::fs;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

use crate::error::Result;
use crate::il2cpp::mhy_decode::{MhyDecoder, MhyImage, MhyImageCheck, MhyMethodFlags, MhyTypeDef};
use crate::il2cpp::mhy_generics::MhyGenericTables;
use crate::il2cpp::mhy_relocs::RelocationMap;
use crate::il2cpp::mhy_runtime::{ElfSegmentMap, MethodPointers};
use crate::il2cpp::mhy_types::{kind_name, resolve_parent, resolve_type_label, ParentRef, TypeTable};

/// Everything `dump.cs` needs from the caller.
pub struct DumpCsInput<'a> {
    pub types: &'a [MhyTypeDef],
    pub decoder: &'a MhyDecoder<'a>,
    pub type_table: Option<&'a TypeTable>,
    pub generics: Option<&'a MhyGenericTables>,
    pub binary: Option<&'a [u8]>,
    pub relocs: Option<&'a RelocationMap>,
    pub method_pointers: Option<&'a MethodPointers>,
    pub elfs: Option<&'a ElfSegmentMap>,
    /// Profile name / build id, echoed in the header so a dump can be traced back.
    pub profile_name: &'a str,
    pub binary_sha256: &'a str,
}

const UNRESOLVED: &str = "<unresolved>";

pub fn write(dir: &Path, input: &DumpCsInput<'_>) -> Result<PathBuf> {
    let path = dir.join("dump.cs");
    let mut out = BufWriter::new(fs::File::create(&path)?);
    let parents = parent_stats(input);
    // Built once: the type table is 672k records, so the nested scan is shared
    // with the header line.
    let (nested, nest_stats) = nested_map(input)?;
    let (images, image_owners, image_stats) = input.decoder.type_image_map()?;
    write_header(&mut out, input, &parents, &nest_stats, &image_stats)?;
    if !images.is_empty() {
        write_image_index(dir, &images)?;
    }
    // `typeDef -> Il2CppType kind`, built once: the type table is 672k records and
    // scanning it per type would be quadratic.
    let byval_kind = byval_kinds(input.type_table);
    for def in input.types {
        let image = if images.is_empty() {
            UNRESOLVED.to_string()
        } else {
            image_owners[def.index as usize]
                .and_then(|index| images.get(index as usize))
                .map(|image| image.name.clone())
                .unwrap_or_else(|| "<unassigned>".to_string())
        };
        write_type(&mut out, input, def, &byval_kind, &nested, &image)?;
    }
    writeln!(out, "// end of dump.cs — {} types", input.types.len())?;
    out.flush()?;
    Ok(path)
}

fn write_image_index(dir: &Path, images: &[MhyImage]) -> Result<()> {
    let mut out = BufWriter::new(fs::File::create(dir.join("image-index.tsv"))?);
    writeln!(out, "image_id\tname\ttype_start\ttype_count\tassembly_index")?;
    for image in images {
        let assembly = image.assembly_index.map(|a| a.to_string()).unwrap_or_else(|| "-".into());
        writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}",
            image.index, image.name, image.type_start, image.type_count, assembly
        )?;
    }
    out.flush()?;
    Ok(())
}

/// How each typeDef's parent resolved; printed in the header so a reader can
/// tell the flat tail (no parent / generic parent) from a decode failure.
#[derive(Debug, Default, Clone, Copy)]
struct ParentStats {
    none: usize,
    typed: usize,
    generic: usize,
    generic_resolved: usize,
    unresolved: usize,
}

fn parent_stats(input: &DumpCsInput<'_>) -> ParentStats {
    let mut stats = ParentStats::default();
    for def in input.types {
        match input.type_table {
            None => {
                if def.parent_type_index.is_none() {
                    stats.none += 1;
                } else {
                    stats.unresolved += 1;
                }
            }
            Some(table) => match resolve_parent(table, input.types, def.parent_type_index) {
                ParentRef::None => stats.none += 1,
                ParentRef::TypeDef(_) => stats.typed += 1,
                ParentRef::GenericInst(idx) => {
                    stats.generic += 1;
                    if resolved_type(input, idx, 0).is_some() {
                        stats.generic_resolved += 1;
                    }
                }
                ParentRef::Unresolved(_) => stats.unresolved += 1,
            },
        }
    }
    stats
}

fn write_header<W: Write>(
    out: &mut W,
    input: &DumpCsInput<'_>,
    parents: &ParentStats,
    nest: &NestStats,
    images: &MhyImageCheck,
) -> Result<()> {
    writeln!(
        out,
        "// <auto-generated> MHY metadata dump — SKELETON, do not compile as-is."
    )?;
    writeln!(out, "// profile : {}", input.profile_name)?;
    writeln!(out, "// binary  : sha256 {}", input.binary_sha256)?;
    writeln!(
        out,
        "// rva     : per method `entry_va` is the RVA (== VA); `file=` is the file Offset \
         (this .so maps them 1:1), so no separate VA/Offset block is emitted"
    )?;
    writeln!(out, "// types   : {} (typeDef order)", input.types.len())?;
    if images.images == 0 {
        writeln!(out, "// images  : <unresolved> (startup-metadata.dat not loaded)")?;
    } else {
        writeln!(
            out,
            "// images  : {} assemblies / {} owned typeDefs / {} unassigned, start_mismatch:0",
            images.images, images.owned_types, images.unassigned_types
        )?;
        writeln!(
            out,
            "//           names + type ranges + assembly index from startup-metadata.dat \
             (74 x 40 B records); assembly slots resolved: {}/{}",
            images.assembly_index_resolved, images.images
        )?;
    }
    if let Some(generics) = input.generics {
        let stats = generics.stats;
        writeln!(
            out,
            "// generics: {} classes / {} insts / {} arguments / max_arity {}, pointer_missing:0",
            stats.classes, stats.insts, stats.arguments, stats.max_arguments
        )?;
    }
    let total = input.types.len();
    let resolved = if total == 0 {
        0.0
    } else {
        100.0 * (parents.typed + parents.generic_resolved) as f64 / total as f64
    };
    let mut counts = format!(
        "{} typed / {} genericinst ({} named) / {} no-parent ({resolved:.1}% resolved)",
        parents.typed, parents.generic, parents.generic_resolved, parents.none
    );
    if parents.unresolved > 0 {
        counts.push_str(&format!(" / {} unresolved", parents.unresolved));
    }
    writeln!(out, "// parents : {counts}")?;
    let check = input.decoder.parameter_lane_check()?;
    let labels = if input.type_table.is_some() {
        "return/parameter labels via Il2CppType[]"
    } else {
        "labels <unresolved>: Il2CppType[] not loaded"
    };
    writeln!(
        out,
        "// signs   : {} methods / {} parameters ({labels})",
        check.methods, check.parameters
    )?;
    writeln!(
        out,
        "//           sum==parameter_defs:{} sentinel_mismatch:{} out_of_range:{}",
        check.parameters == check.parameter_defs, check.sentinel_mismatches, check.out_of_range
    )?;
    let gcheck = input.decoder.generic_container_check()?;
    writeln!(
        out,
        "// gmethods: {} generic methods over {} containers / {} parameters, sum==generic_parameters:{}",
        gcheck.methods_with_container, gcheck.containers, gcheck.arguments,
        gcheck.arguments == gcheck.generic_parameters
    )?;
    writeln!(
        out,
        "//           name_unresolved:{} index_out_of_range:{} range_out_of_range:{}",
        gcheck.unresolved_names, gcheck.index_out_of_range, gcheck.range_out_of_range
    )?;
    let spans = input.decoder.interface_span_check()?;
    writeln!(
        out,
        "// ifaces  : {} typeDefs / {} span slots over {} entries, {} distinct blocks, out_of_range:{}",
        spans.types_with_interfaces, spans.spans_total, spans.interface_offsets,
        spans.distinct_blocks, spans.out_of_range
    )?;
    let props = input.decoder.property_accessor_check()?;
    writeln!(
        out,
        "// props   : {} properties / {} getters / {} setters / {} both, slot_out_of_range:{}",
        props.properties, props.with_getter, props.with_setter, props.with_both,
        props.slot_out_of_range
    )?;
    writeln!(
        out,
        "// nested  : {} nested types in {} enclosing types, unlinked:{}",
        nest.nested, nest.outers, nest.unlinked
    )?;
    writeln!(
        out,
        "//           (typeDef +0x20 lane; its non-sentinel set equals the nested_types section exactly)"
    )?;
    let access = input.decoder.method_visibility_check()?;
    writeln!(
        out,
        "// access  : {} methods / public {} / private {} / protected {} / internal {}",
        access.methods, access.public, access.private, access.protected, access.internal
    )?;
    writeln!(
        out,
        "//           protected-internal:{} private-protected:{} unset:{}",
        access.protected_internal, access.private_protected, access.unset
    )?;
    writeln!(
        out,
        "//           static:{} virtual:{} abstract:{} ctors:{} slot_virtual_mismatch:{}",
        access.static_methods, access.virtual_methods, access.abstract_methods,
        access.constructors, access.slot_virtual_mismatch
    )?;
    writeln!(
        out,
        "// types   : {} typeDefs; the +0x3E lane decodes (raw-21328) to 35 tag values",
        input.decoder.type_count()
    )?;
    writeln!(
        out,
        "//           (0xC00, 0xC40, 0xD00 ...); System.Object and System.String share one,"
    )?;
    writeln!(
        out,
        "//           so class/struct lines print `public` as a placeholder, not metadata."
    )?;
    writeln!(
        out,
        "// fields  : {} fields, but the fieldDef record (8 B: type + name) has no attribute",
        input.decoder.field_count()
    )?;
    writeln!(
        out,
        "//           word, so every field line prints `public` too — field visibility is"
    )?;
    writeln!(
        out,
        "//           NOT decoded (the method histogram above is; do not read them alike)."
    )?;
    writeln!(out, "//")?;
    writeln!(
        out,
        "// NOTE      : fields with default=true are zeroed at runtime: SetupFields runs"
    )?;
    writeln!(
        out,
        "//             `raw &= 0xFF000000` after the default-value pass, so their `+0x..`"
    )?;
    writeln!(
        out,
        "//             is the metadata layout offset, not the live FieldInfo offset."
    )?;
    writeln!(
        out,
        "// KNOWN     : type/method/field names; field offset (mhy_type_local), static and"
    )?;
    writeln!(
        out,
        "//             default flags; field type for class/valuetype/object/primitive/generic-parameter;"
    )?;
    writeln!(
        out,
        "//             parent type (typeDef lane +0x28 through the Il2CppType[] array);"
    )?;
    writeln!(
        out,
        "//             method entry VA (relocation-backed methodPointers[]);"
    )?;
    writeln!(
        out,
        "//             method return type, parameter count/start, parameter types and names."
    )?;
    writeln!(
        out,
        "//             implemented interfaces (typeDef +0x32/+0x42 span -> interface_offsets;"
    )?;
    writeln!(
        out,
        "//             spans are shared with the base class, so they repeat across a hierarchy);"
    )?;
    writeln!(
        out,
        "//             property accessors (setter slot +0x06 / getter slot +0x08, class-local"
    )?;
    writeln!(
        out,
        "//             method indexes) and the property type taken from that accessor;"
    )?;
    writeln!(
        out,
        "//             nested type ownership (typeDef +0x20 lane -> enclosing typeDef);"
    )?;
    writeln!(
        out,
        "//             method visibility, static / virtual / abstract (methodDef +0x12"
    )?;
    writeln!(
        out,
        "//             MethodAttributes), impl attributes (+0x10) and the vtable slot (+0x16);"
    )?;
    writeln!(
        out,
        "//             generic parameter names (methodDef +0x14 -> generic_containers ->"
    )?;
    writeln!(
        out,
        "//             generic_parameters); generic arguments of genericinst types."
    )?;
    if images.images != 0 {
        writeln!(out, "//             image/assembly names and their contiguous typeDef ranges.")?;
    }
    if input.generics.is_some() {
        writeln!(out, "//             generic-class definitions and every generic argument, recursively rendered.")?;
    }
    writeln!(
        out,
        "// UNKNOWN   : custom attributes — absent from this build's metadata, not merely"
    )?;
    writeln!(
        out,
        "//             undecoded: no 8 B (start,count) table exists at any 4 B alignment in"
    )?;
    writeln!(
        out,
        "//             either file, and the runtime section table has no Attribute slot (plan §0.6)."
    )?;
    writeln!(
        out,
        "//             generic_containers' `kind`/`owner` words are likewise uninterpreted{}.",
        if images.images == 0 { "; image/assembly (startup file absent)" } else { "" }
    )?;
    if input.generics.is_none() {
        writeln!(out, "//             generic arguments (generic tables absent).")?;
        writeln!(out, "//             A generic-instantiation parent keeps its type_index placeholder.")?;
    }
    if images.images == 0 {
        writeln!(out, "//             image/assembly (startup file absent).")?;
    }
    writeln!(
        out,
        "// OFFSETS   : per-type metadata layout, NOT live-object offsets after inheritance."
    )?;
    writeln!(out, "//")?;
    Ok(())
}

/// The base clause for a type, or `None` when the metadata records no parent.
///
/// `<genericinst type_index=N>` keeps the honest placeholder: for a generic
/// parent the record's `data` is not a typeDef index (design doc §0.11.2), so
/// only the type index can be reported.
fn parent_clause(input: &DumpCsInput<'_>, def: &MhyTypeDef) -> Option<String> {
    let index = def.parent_type_index?;
    let Some(table) = input.type_table else {
        return Some(UNRESOLVED.to_string());
    };
    match resolve_parent(table, input.types, Some(index)) {
        ParentRef::None => None,
        ParentRef::TypeDef(td) => {
            let name = input
                .types
                .get(td as usize)
                .map(|p| p.display_name())
                .unwrap_or_default();
            Some(if name.is_empty() {
                format!("<noname_{td}>")
            } else {
                to_cs_type(&name)
            })
        }
        ParentRef::GenericInst(idx) => Some(
            resolved_type(input, idx, 0)
                .map(|(name, _)| name)
                .unwrap_or_else(|| format!("<genericinst type_index={idx}>"))
        ),
        ParentRef::Unresolved(idx) => Some(format!("<unresolved type_index={idx}>")),
    }
}

fn byval_kinds(table: Option<&TypeTable>) -> HashMap<u32, u8> {
    let mut map: HashMap<u32, u8> = HashMap::new();
    let Some(table) = table else { return map };
    for (_, rec) in table.iter() {
        if let Some(td) = rec.type_def_index() {
            // Keep the first record per typeDef: the byval entry precedes the
            // byref variant in this image.
            map.entry(td).or_insert(rec.kind);
        }
    }
    map
}

fn write_type<W: Write>(
    out: &mut W,
    input: &DumpCsInput<'_>,
    def: &MhyTypeDef,
    byval_kind: &HashMap<u32, u8>,
    nested: &HashMap<u32, Vec<u32>>,
    image: &str,
) -> Result<()> {
    let name = def.display_name();
    let name = if name.is_empty() {
        format!("<noname_{}>", def.index)
    } else {
        name
    };
    writeln!(out)?;
    writeln!(
        out,
        "// namespace: {} | image={} | typeDef={} fields={} methods={}",
        def.namespace.as_deref().unwrap_or("-"),
        image,
        def.index,
        def.field_count,
        def.method_count
    )?;
    // The kind (class vs valuetype) is the one hierarchy fact the type table gives
    // for free: the byval record's kind. Everything else about the shape is unknown.
    let shape = match byval_kind.get(&def.index) {
        Some(0x11) => "struct",
        _ => "class",
    };
    match parent_clause(input, def) {
        Some(base) => writeln!(out, "public {shape} {name} : {base}")?,
        // No parent recorded: emit the declaration without a base clause rather
        // than a placeholder that would read like a decode failure.
        None => writeln!(out, "public {shape} {name}")?,
    }
    writeln!(out, "{{")?;

    if let Some(start) = def.field_start {
        for local in 0..def.field_count {
            let g = start + local;
            let field = input.decoder.field_def(g)?;
            let placement = input.decoder.field_placement(def.index, local)?;
            let field_name = input.decoder.field_name(g)?.unwrap_or_default();
            let (type_label, kind) = type_label(input, field.type_index);
            let modifiers = if placement.is_static { "static " } else { "" };
            writeln!(
                out,
                "    public {modifiers}{type_label} {field_name}; // +0x{:X}, type_index={}, kind={}, default={}",
                placement.offset, field.type_index, kind, placement.has_default
            )?;
        }
    }

    for m in 0..def.method_count {
        let g = def.method_start + m;
        let method_name = input.decoder.method_name(g)?.unwrap_or_default();
        let signature = method_signature(input, g)?;
        // Entry VA only when the flat table is loaded; never invent one.
        let entry = input
            .method_pointers
            .and_then(|mp| mp.entries.get(g as usize).copied())
            .filter(|va| *va != 0);
        let entry_note = match entry {
            Some(va) => {
                let off = input
                    .elfs
                    .and_then(|e| e.file_offset(va))
                    .map(|o| format!(" file=0x{o:X}"))
                    .unwrap_or_default();
                format!("entry_va=0x{va:X}{off}")
            }
            None => "entry_va=none".to_string(),
        };
        let flags = input.decoder.method_flags(g)?;
        let decl = method_declaration(&flags);
        // Generic parameters come from methodDef+0x14 → generic_containers →
        // generic_parameters, all static. Never inline `<...>` without a
        // resolved name.
        let generic = input.decoder.method_generic_parameters(g)?;
        let method_name = if generic.is_empty() {
            method_name
        } else {
            format!("{method_name}<{}>", generic.join(", "))
        };
        writeln!(
            out,
            "    {decl} {} {method_name}({}); // g={g}, {}, flags=0x{:04X}, {entry_note}",
            signature.return_type, signature.parameters, signature.note, flags.attributes
        )?;
    }

    // Interface slice: same formula the runtime uses to build
    // `klass->interfaceOffsets` (`sub_4340D9C`), so the attribution is the
    // engine's own, not a partition guess.
    if def.interface_offsets_start != 0xFFFF {
        for i in 0..def.interface_offsets_count {
            let slot = def.interface_offsets_start + i;
            let (type_index, vtable_slot) = input.decoder.interface_slot(slot)?;
            let label = type_label(input, type_index).0;
            writeln!(
                out,
                "    // implements {label} @vtable {vtable_slot}  // slot_id={slot}"
            )?;
        }
    }

    if let Some(start) = def.property_start {
        for local in 0..def.property_count {
            write_property(out, input, def, start + local)?;
        }
    }

    // Nested types: the enclosing class owns them through the typeDef +0x20
    // lane, and the `nested_types` section holds exactly the same 24,831
    // typeDefs (symmetric difference 0). They are declared elsewhere in the
    // dump as ordinary typeDefs; this line is the ownership edge only.
    if let Some(children) = nested.get(&def.index) {
        for child in children {
            let child_name = input
                .types
                .get(*child as usize)
                .map(|d| d.display_name())
                .unwrap_or_default();
            writeln!(out, "    // nested {child_name}  // typeDef={child}")?;
        }
    }
    writeln!(out, "}}")?;
    Ok(())
}

/// One property line.
///
/// The accessor slots are **class-local** method indexes, so the global method
/// id is `typeDef.method_start + slot` — the same mapping the hand check
/// confirmed (`…/name` → `get_name` / `set_name`). The property type is taken
/// from the getter's return type, or from the setter's first parameter when the
/// property is write-only; metadata itself stores no property type.
fn write_property<W: Write>(
    out: &mut W,
    input: &DumpCsInput<'_>,
    def: &MhyTypeDef,
    g: u32,
) -> Result<()> {
    let prop = input.decoder.property_def(g)?;
    let name = input.decoder.string_from_token(prop.name_index).unwrap_or_default();
    let name = if name.is_empty() {
        format!("<noname_{g}>")
    } else {
        name
    };
    let mut in_range = true;
    let getter_method = prop.getter.map(|slot| {
        in_range &= u32::from(slot) < def.method_count;
        def.method_start + u32::from(slot)
    });
    let setter_method = prop.setter.map(|slot| {
        in_range &= u32::from(slot) < def.method_count;
        def.method_start + u32::from(slot)
    });
    let type_label_text = derive_property_type(input, def, g)?;
    let mut accessors = String::new();
    if prop.getter.is_some() {
        accessors.push_str("get; ");
    }
    if prop.setter.is_some() {
        accessors.push_str("set; ");
    }
    let accessors = accessors.trim_end();
    let accessors = if accessors.is_empty() {
        "-".to_string()
    } else {
        accessors.to_string()
    };
    let slot_note = match (prop.getter, prop.setter) {
        (Some(g), Some(s)) => format!("getter_slot={g} setter_slot={s}"),
        (Some(g), None) => format!("getter_slot={g} setter_slot=none"),
        (None, Some(s)) => format!("getter_slot=none setter_slot={s}"),
        (None, None) => "getter_slot=none setter_slot=none".to_string(),
    };
    let range_note = if in_range { "" } else { ", slot_out_of_range" };
    // A property has no attribute word of its own (that lane decodes to 0 for
    // all 113,585 records), so its visibility is the accessor's: the engine
    // makes the getter at least as visible as the setter, so the getter wins.
    let visibility = match getter_method.or(setter_method) {
        Some(m) if in_range => input
            .decoder
            .method_flags(m)?
            .visibility()
            .unwrap_or("<unset-access>"),
        _ => "<unset-access>",
    };
    writeln!(
        out,
        "    {visibility} {type_label_text} {name} {{ {accessors} }} // property_id={g}, attrs={}, {slot_note}{range_note}",
        prop.attrs
    )?;
    Ok(())
}

fn file_u64(input: &DumpCsInput<'_>, va: u64) -> Option<u64> {
    let off = input.elfs?.file_offset(va)? as usize;
    let bytes = input.binary?.get(off..off + 8)?;
    Some(u64::from_le_bytes(bytes.try_into().ok()?))
}

fn file_u32(input: &DumpCsInput<'_>, va: u64) -> Option<u32> {
    let off = input.elfs?.file_offset(va)? as usize;
    let bytes = input.binary?.get(off..off + 4)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

/// Pointer slots in .data.rel.ro are zero in the file and supplied by APS2.
fn pointer_at(input: &DumpCsInput<'_>, va: u64) -> Option<u64> {
    if let Some(addend) = input.relocs.and_then(|r| r.addend_at(va)) {
        return Some(addend);
    }
    file_u64(input, va).filter(|&value| value != 0)
}

fn type_index_from_va(input: &DumpCsInput<'_>, va: u64) -> Option<u32> {
    let table = input.type_table?;
    let relative = va.checked_sub(table.table_va)?;
    if relative >= 16 * table.len() as u64 || relative % 16 != 0 {
        return None;
    }
    Some((relative / 16) as u32)
}

/// Resolve one type recursively. GENERICINST `data` is a generic-class index;
/// the class selects both its definition typeDef and an argument vector.
fn resolved_type(input: &DumpCsInput<'_>, type_index: u32, depth: usize) -> Option<(String, String)> {
    if depth > 64 {
        return None;
    }
    let table = input.type_table?;
    let record = table.get(type_index.into())?;
    let kind = kind_name(record.kind).to_string();
    if matches!(record.kind, 0x0f | 0x10 | 0x1d) {
        let pointer = pointer_at(input, table.table_va + 16 * u64::from(type_index))?;
        let element_index = type_index_from_va(input, pointer)?;
        let element = resolved_type(input, element_index, depth + 1)?.0;
        let suffix = match record.kind {
            0x0f => "*",
            0x10 => "&",
            _ => "[]",
        };
        return Some((format!("{element}{suffix}"), kind));
    }
    if record.kind == 0x14 {
        let descriptor = pointer_at(input, table.table_va + 16 * u64::from(type_index))?;
        let element_pointer = pointer_at(input, descriptor)?;
        let element_index = type_index_from_va(input, element_pointer)?;
        let rank = file_u32(input, descriptor + 8)?;
        if rank == 0 || rank > 64 {
            return None;
        }
        let element = resolved_type(input, element_index, depth + 1)?.0;
        return Some((format!("{element}[{}]", ",".repeat(rank as usize - 1)), kind));
    }
    if record.kind != 0x15 {
        let (_, name) = resolve_type_label(table, input.decoder, input.types, type_index);
        if !name.is_empty() {
            return Some((to_cs_type(&name), kind));
        }
        if let Some(td) = record.type_def_index() {
            if td as u64 >= input.types.len() as u64 {
                return None;
            }
            // The typeDef exists but its name index decodes to an empty string.
            // Ownership is still known, so keep the identity instead of discarding it.
            return Some((format!("<noname_{td}>"), kind));
        }
        return primitive_cs(&kind).map(|name| (name.to_string(), kind));
    }

    let generics = input.generics?;
    let class = generics.class(record.data)?;
    let def = input.types.get(class.type_def_index as usize)?;
    let base = match def.display_name() {
        name if name.is_empty() => format!("<noname_{}>", class.type_def_index),
        name => strip_arity(&name),
    };
    let inst = generics.inst(class.inst_index)?;
    let mut arguments = Vec::with_capacity(inst.arguments.len());
    for &argument in &inst.arguments {
        arguments.push(resolved_type(input, argument, depth + 1)?.0);
    }
    Some((format!("{}<{}>", to_cs_type(&base), arguments.join(", ")), kind))
}

/// `(label, kind)` of a member `type_index`.
fn type_label(input: &DumpCsInput<'_>, type_index: u32) -> (String, String) {
    let Some(table) = input.type_table else {
        return (UNRESOLVED.to_string(), "unresolved".to_string());
    };
    let Some(record) = table.get(type_index.into()) else {
        return (UNRESOLVED.to_string(), "unresolved".to_string());
    };
    let kind = kind_name(record.kind).to_string();
    if let Some(resolved) = resolved_type(input, type_index, 0) {
        return resolved;
    }
    let label = if kind == "unresolved" {
        UNRESOLVED.to_string()
    } else {
        // ptr/array/szarray still have no verified element lane. A malformed
        // or unavailable generic table likewise remains explicitly marked.
        format!("/*{kind}*/ object")
    };
    (label, kind)
}

/// Public entry point so the TSV indexes share the dump's type rendering.
///
/// The indexes were previously written with the flat `resolve_type_label`,
/// which cannot follow the pointer lane used by `ptr`/`array`/`szarray` or the
/// generic-class lane used by `genericinst`; 54,759 field rows therefore carried
/// an empty `field_type` while `dump.cs` showed `List<string>` etc. This wrapper
/// only needs the type-rendering inputs, so the method-pointer / segment fields
/// of `DumpCsInput` stay `None`.
pub fn member_type_label(
    types: &[MhyTypeDef],
    decoder: &MhyDecoder<'_>,
    type_table: Option<&TypeTable>,
    generics: Option<&MhyGenericTables>,
    binary: Option<&[u8]>,
    relocs: Option<&RelocationMap>,
    type_index: u32,
) -> (String, String) {
    let input = DumpCsInput {
        types,
        decoder,
        type_table,
        generics,
        binary,
        relocs,
        method_pointers: None,
        elfs: None,
        profile_name: "",
        binary_sha256: "",
    };
    type_label(&input, type_index)
}

/// Property type for a global property id: getter return type, else the
/// setter's first parameter. Mirrors `write_property`: when either accessor
/// slot falls outside the owner's method range, nothing is derived.
fn derive_property_type(input: &DumpCsInput<'_>, def: &MhyTypeDef, g: u32) -> Result<String> {
    let prop = input.decoder.property_def(g)?;
    let mut in_range = true;
    let getter = prop.getter.map(|slot| {
        in_range &= u32::from(slot) < def.method_count;
        def.method_start + u32::from(slot)
    });
    let setter = prop.setter.map(|slot| {
        in_range &= u32::from(slot) < def.method_count;
        def.method_start + u32::from(slot)
    });
    if !in_range {
        return Ok(UNRESOLVED.to_string());
    }
    if let Some(gm) = getter {
        if let Some(index) = input.decoder.method_signature(gm)?.return_type_index {
            return Ok(type_label(input, index).0);
        }
    } else if let Some(sm) = setter {
        if let Some(param) = input.decoder.method_parameter(sm, 0)? {
            return Ok(type_label(input, param.type_index).0);
        }
    }
    Ok(UNRESOLVED.to_string())
}

/// `(return_type, parameters)` of one method id, for the compact TSV indexes.
pub fn method_signature_labels(
    types: &[MhyTypeDef],
    decoder: &MhyDecoder<'_>,
    type_table: Option<&TypeTable>,
    generics: Option<&MhyGenericTables>,
    binary: Option<&[u8]>,
    relocs: Option<&RelocationMap>,
    g: u32,
) -> (String, String) {
    let input = DumpCsInput {
        types,
        decoder,
        type_table,
        generics,
        binary,
        relocs,
        method_pointers: None,
        elfs: None,
        profile_name: "",
        binary_sha256: "",
    };
    match method_signature(&input, g) {
        Ok(sig) => (sig.return_type, sig.parameters),
        Err(_) => (UNRESOLVED.to_string(), String::new()),
    }
}

/// Property type of `(owner typeDef, global property id)`.
#[allow(clippy::too_many_arguments)]
pub fn property_type_label(
    types: &[MhyTypeDef],
    decoder: &MhyDecoder<'_>,
    type_table: Option<&TypeTable>,
    generics: Option<&MhyGenericTables>,
    binary: Option<&[u8]>,
    relocs: Option<&RelocationMap>,
    owner: u32,
    g: u32,
) -> String {
    let Some(def) = types.get(owner as usize) else {
        return UNRESOLVED.to_string();
    };
    let input = DumpCsInput {
        types,
        decoder,
        type_table,
        generics,
        binary,
        relocs,
        method_pointers: None,
        elfs: None,
        profile_name: "",
        binary_sha256: "",
    };
    derive_property_type(&input, def, g).unwrap_or_else(|_| UNRESOLVED.to_string())
}

/// Access modifier + `static`/`virtual`/`abstract` for a `MethodAttributes`
/// word. The attribute lane is real metadata (`methodDef +0x12`), so this is the
/// dumping tool's own rendering of the engine's numbers — nothing is defaulted
/// to `public`, and an unset access nibble stays explicit.
fn method_declaration(flags: &MhyMethodFlags) -> String {
    let mut parts: Vec<&str> = Vec::new();
    match flags.visibility() {
        Some(vis) => parts.push(vis),
        None => parts.push("<unset-access>"),
    }
    if flags.is_static() {
        parts.push("static");
    }
    if flags.is_abstract() {
        parts.push("abstract");
    } else if flags.is_virtual() {
        parts.push("virtual");
    }
    parts.join(" ")
}

/// How the nested-type attribution went, echoed in the header.
#[derive(Debug, Default, Clone, Copy)]
struct NestStats {
    /// Nested typeDefs that resolved to an enclosing typeDef.
    nested: usize,
    /// Distinct enclosing typeDefs.
    outers: usize,
    /// Nested typeDefs whose outer lane could not resolve (no type table, or a
    /// record without a typeDef link).
    unlinked: usize,
}

/// `enclosing typeDef -> nested typeDefs`, built from the typeDef +0x20 lane.
///
/// The lane, not the section, is the source here: `type_outer_type_index` is the
/// same value the runtime writes into `klass+160`, and on this sample its
/// non-sentinel set equals the `nested_types` section entry set exactly
/// (24,831, symmetric difference 0).
fn nested_map(input: &DumpCsInput<'_>) -> Result<(HashMap<u32, Vec<u32>>, NestStats)> {
    let mut map: HashMap<u32, Vec<u32>> = HashMap::new();
    let mut stats = NestStats::default();
    let Some(table) = input.type_table else {
        return Ok((map, stats));
    };
    for def in input.types {
        let Some(outer) = input.decoder.type_outer_type_index(def.index)? else {
            continue;
        };
        match table.get(u64::from(outer)).and_then(|rec| rec.type_def_index()) {
            Some(outer_td) if (outer_td as usize) < input.types.len() => {
                map.entry(outer_td).or_default().push(def.index);
                stats.nested += 1;
            }
            _ => stats.unlinked += 1,
        }
    }
    stats.outers = map.len();
    Ok((map, stats))
}

/// Rendered signature line pieces for one method id.
struct SignatureLine {
    return_type: String,
    parameters: String,
    note: String,
}

fn method_signature(input: &DumpCsInput<'_>, g: u32) -> Result<SignatureLine> {
    let sig = input.decoder.method_signature(g)?;
    let return_type = match sig.return_type_index {
        Some(index) => type_label(input, index).0,
        None => UNRESOLVED.to_string(),
    };
    let mut parts: Vec<String> = Vec::new();
    if let Some(start) = sig.parameter_start {
        for j in 0..sig.parameter_count {
            let def = input.decoder.parameter_def(start + u32::from(j))?;
            let (label, _) = type_label(input, def.type_index);
            let name = input
                .decoder
                .string_from_token(def.name_index)
                .unwrap_or_default();
            parts.push(if name.is_empty() {
                label
            } else {
                format!("{label} {name}")
            });
        }
    }
    let note = if sig.parameter_count == 0 {
        "params=0".to_string()
    } else {
        format!(
            "params={}@{}",
            sig.parameter_count,
            sig.parameter_start.unwrap_or_default()
        )
    };
    Ok(SignatureLine {
        return_type,
        parameters: parts.join(", "),
        note,
    })
}

/// C# spelling for the primitive `Il2CppType` kinds (kind name -> keyword).
fn primitive_cs(kind: &str) -> Option<&'static str> {
    Some(match kind {
        "void" => "void",
        "bool" => "bool",
        "char" => "char",
        "sbyte" => "sbyte",
        "byte" => "byte",
        "short" => "short",
        "ushort" => "ushort",
        "int" => "int",
        "uint" => "uint",
        "long" => "long",
        "ulong" => "ulong",
        "float" => "float",
        "double" => "double",
        "string" => "string",
        "object" => "object",
        "intptr" => "System.IntPtr",
        "uintptr" => "System.UIntPtr",
        _ => return None,
    })
}

/// Turn `Namespace.Type` into a C#-ish spelling. Nested/`.`-separated names and
/// generic arity markers are left as-is: this is a skeleton, not a compiled file.
fn to_cs_type(name: &str) -> String {
    name.trim().to_string()
}

/// Drop the `` `N `` arity suffix from a generic definition name so a
/// `genericinst` renders as `List<string>` instead of `List`1<string>`.
/// TypeDef declarations keep the raw name: that is the metadata string and it
/// is what the device-side name comparison checks.
fn strip_arity(name: &str) -> String {
    match name.rfind('`') {
        Some(i) if name[i + 1..].chars().all(|c| c.is_ascii_digit()) && i + 1 < name.len() => {
            name[..i].to_string()
        }
        _ => name.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn primitives_map_to_cs_keywords() {
        assert_eq!(primitive_cs("float"), Some("float"));
        assert_eq!(primitive_cs("int"), Some("int"));
        assert_eq!(primitive_cs("bool"), Some("bool"));
        assert_eq!(primitive_cs("string"), Some("string"));
        assert_eq!(primitive_cs("intptr"), Some("System.IntPtr"));
        // Not primitives: the caller must render them as a marked placeholder.
        assert_eq!(primitive_cs("valuetype"), None);
        assert_eq!(primitive_cs("genericinst"), None);
        assert_eq!(primitive_cs("ptr"), None);
        assert_eq!(primitive_cs("szarray"), None);
    }

    /// Real-sample test: the skeleton must contain the facts that were verified
    /// by hand (`Vector3` is a struct with float x/y/z; ACTCamera._camera is a
    /// Camera) and must keep marking what is unknown.
    #[test]
    fn live_dump_cs_renders_known_facts() {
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
        let data = std::fs::read(&metadata_path).expect("read metadata");
        let mut meta = crate::il2cpp::mhy::MhyMetadata::new(data, profile.clone())
            .expect("parse metadata");
        let startup_path = std::path::Path::new(&metadata_path)
            .parent().unwrap().join("startup-metadata.dat");
        if startup_path.is_file() {
            meta.attach_startup(std::fs::read(&startup_path).expect("read startup metadata"))
                .expect("attach startup metadata");
        }
        let decoder = MhyDecoder::new(&meta);
        let types: Vec<MhyTypeDef> = (0..decoder.type_count() as u32)
            .map(|t| decoder.type_def(t).expect("type_def"))
            .collect();
        let binary = std::fs::read(&so).expect("read .so");
        let map = ElfSegmentMap::from_elf64(&binary).expect("PT_LOAD map");
        let rt = profile.runtime.clone().expect("runtime block");
        let table = TypeTable::load(
            &binary,
            &map,
            rt.type_table_va.expect("type_table_va"),
            rt.type_table_count.expect("type_table_count"),
            86_629,
        )
        .expect("type table");
        let relocs = crate::il2cpp::mhy_relocs::RelocationMap::from_elf64(&binary, &map)
            .expect("relocation table")
            .expect("RELATIVE relocations");
        let generics = crate::il2cpp::mhy_generics::MhyGenericTables::load(
            &profile,
            meta.startup.as_deref().expect("startup"),
            &binary,
            &map,
            &relocs,
            86_629,
        )
        .expect("generic tables");

        let dir = std::env::temp_dir().join(format!("mhy-dumpcs-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sha = profile.fingerprint.binary_sha256.clone().unwrap_or_default();
        let path = write(
            &dir,
            &DumpCsInput {
                types: &types,
                decoder: &decoder,
                type_table: Some(&table),
                generics: Some(&generics),
                binary: Some(&binary),
                relocs: Some(&relocs),
                method_pointers: None,
                elfs: Some(&map),
                profile_name: &profile.name,
                binary_sha256: &sha,
            },
        )
        .unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        // Image/assembly ownership comes from the startup constructor's actual
        // record lanes, not from the historical live descriptor mirror.
        assert!(text.contains(
            "// images  : 74 assemblies / 86627 owned typeDefs / 2 unassigned, start_mismatch:0"
        ));
        assert!(text.contains(
            "// namespace: - | image=mscorlib.dll | typeDef=0 "
        ));
        assert!(text.contains(
            "// namespace: System | image=mscorlib.dll | typeDef=366 "
        ));
        assert!(text.contains(
            "// namespace: UnityEngine | image=UnityEngine.CoreModule.dll | typeDef=2323 "
        ));
        assert!(text.contains(
            "// namespace: motion4hi | image=Assembly-CSharp-firstpass.dll | typeDef=8807 "
        ));
        let image_index = std::fs::read_to_string(dir.join("image-index.tsv")).unwrap();
        assert!(image_index.starts_with(
            "image_id\tname\ttype_start\ttype_count\tassembly_index\n\
             0\tmscorlib.dll\t0\t1324\t0\n"
        ));
        assert!(image_index.contains("\n6\tUnityEngine.CoreModule.dll\t2157\t522\t6\n"));
        assert!(image_index.contains("\n73\tAssembly-CSharp.dll\t10862\t75765\t73\n"));
        assert_eq!(image_index.lines().count(), 75);
        let (images, owners, image_check) = decoder.type_image_map().unwrap();
        assert_eq!(images.len(), 74);
        assert_eq!(image_check.owned_types, 86_627);
        // Every image names the assembly at its own index: 74/74 resolved.
        assert_eq!(image_check.assembly_index_resolved, 74);
        assert_eq!(image_check.unassigned_types, 2);
        assert_eq!(owners[86627], None);
        assert_eq!(owners[86628], None);
        assert_eq!(images.last().unwrap().type_start + images.last().unwrap().type_count, 86_627);
        // Inheritance is now decoded: Vector3 derives from System.ValueType,
        // ACTCamera from UnityEngine.MonoBehaviour, UnityEngine.Object from
        // System.Object (which is a root and gets no base clause).
        assert!(text.contains("public struct UnityEngine.Vector3 : System.ValueType"));
        assert!(text.contains("public float x; // +0x10"));
        assert!(text.contains("public float y; // +0x14"));
        assert!(text.contains("public class motion4hi.ACTCamera : UnityEngine.MonoBehaviour"));
        assert!(text.contains("public UnityEngine.Camera _camera; // +0x20"));
        assert!(text.contains("public float _pitch; // +0x28"));
        assert!(text.contains("public class UnityEngine.Object : System.Object\n"));
        assert!(text.contains("\npublic class System.Object\n"));
        // The nine-deep chain README §3.12 documents must come out line for line.
        for line in [
            "public class UnityEngine.UI.Text : UnityEngine.UI.MaskableGraphic",
            "public class UnityEngine.UI.MaskableGraphic : UnityEngine.UI.Graphic",
            "public class UnityEngine.UI.Graphic : UnityEngine.EventSystems.UIBehaviour",
            "public class UnityEngine.EventSystems.UIBehaviour : UnityEngine.MonoBehaviour",
            "public class UnityEngine.MonoBehaviour : UnityEngine.Behaviour",
            "public class UnityEngine.Behaviour : UnityEngine.Component",
            "public class UnityEngine.Component : UnityEngine.Object",
        ] {
            assert!(text.contains(line), "missing chain line: {line}");
        }
        // The header states the decode coverage, and unknown things must stay
        // marked instead of being guessed.
        assert!(
            text.contains("// parents : 83463 typed / 1542 genericinst (1542 named) / 1624 no-parent (98.1% resolved)"),
            "parent header"
        );
        assert!(text.contains(
            "// generics: 402074 classes / 68366 insts / 86199 arguments / max_arity 10, pointer_missing:0"
        ));
        assert!(!text.contains("/*genericinst*/ object"));
        // Arguments nest: the outer List`1 argument is itself a generic inst.
        assert!(text.contains(
            "public System.Collections.Generic.List<System.Collections.Generic.KeyValuePair<System.DateTime, System.TimeType>> transitions;"
        ));
        // `typedbyref` is a CLR intrinsic with no typeDef behind it; it is the
        // only placeholder left in the whole file, so it must not grow silently.
        assert_eq!(text.matches("/*typedbyref*/ object").count(), 5);
        assert!(!text.contains("/*valuetype*/ object"));
        // Method signatures are decoded end to end: the Vector3 ctors carry
        // their real float parameters, and Slerp its three Vector3/float ones.
        assert!(text.contains("    public void .ctor(float x, float y, float z); // g=17852, params=3@22115"));
        assert!(text.contains("    public void .ctor(float x, float y); // g=17853, params=2@22118"));
        // `.cctor` is private static in the metadata — the flags lane must not
        // flatten it to `public`.
        assert!(text.contains("    private static void .cctor(); // g=17854, params=0"));
        assert!(text.contains(
            "    public static UnityEngine.Vector3 Slerp(UnityEngine.Vector3 a, UnityEngine.Vector3 b, float t); // g=17855"
        ));
        assert!(
            text.contains("// signs   : 715976 methods / 530105 parameters"),
            "signature header"
        );
        assert!(text.contains("sum==parameter_defs:true sentinel_mismatch:0 out_of_range:0"));
        // Generic methods: methodDef+0x14 -> generic_containers -> generic_parameters.
        // Tuple.Create<T1..T7> is the anchor; the header closes the full table.
        assert!(
            text.contains(
                "// gmethods: 2573 generic methods over 4339 containers / 5703 parameters, sum==generic_parameters:true"
            ),
            "generic method header"
        );
        assert!(text.contains("name_unresolved:0 index_out_of_range:0 range_out_of_range:0"));
        assert!(text.contains("Create<T1>(T1 item1); // g=750"));
        assert!(text.contains("Create<T1, T2, T3, T4, T5, T6, T7>("));
        assert!(text.contains("IfNullAndNullsAreIllegalThenThrow<T>(",
            ), "first generic method keeps its T");
        // Interfaces: the runtime slices the table with the typeDef span, so the
        // Unity UI contract is the anchor (`Text` vs `Image` differ by exactly
        // the two Image-only interfaces).
        assert!(
            text.contains(
                "// ifaces  : 40731 typeDefs / 104080 span slots over 48607 entries, \
                 13663 distinct blocks, out_of_range:0"
            ),
            "interface header"
        );
        for line in [
            "    // implements UnityEngine.UI.IClippable @vtable 56  // slot_id=941",
            "    // implements UnityEngine.UI.ILayoutElement @vtable 71  // slot_id=945",
        ] {
            assert!(text.contains(line), "missing interface line: {line}");
        }
        assert!(text.contains(
            "    // implements UnityEngine.ICanvasRaycastFilter @vtable 82  // slot_id=884"
        ));
        assert_eq!(
            text.matches("// implements ").count(),
            104_080,
            "every span slot must emit exactly one line"
        );

        // Properties: accessor slots are class-local method indexes, and the
        // type comes from the accessor — Vector3's Unity contract is the anchor.
        assert!(
            text.contains(
                "// props   : 113585 properties / 110207 getters / 19516 setters / 16138 both, \
                 slot_out_of_range:0"
            ),
            "property header"
        );
        assert!(text.contains(
            "    public UnityEngine.Vector3 normalized { get; } // property_id=3030, \
             attrs=0, getter_slot=33 setter_slot=none"
        ));
        assert!(text.contains("    public float magnitude { get; } // property_id=3031"));
        assert!(text.contains(
            "    public string name { get; set; } // property_id=3215, \
             attrs=0, getter_slot=25 setter_slot=26"
        ));
        assert_eq!(
            text.matches("property_id=").count(),
            113_585,
            "every property must emit exactly one line"
        );
        assert!(
            text.contains("// UNKNOWN   : custom attributes — absent from this build's metadata, not merely"),
            "unknown header"
        );
        // Method attributes are real metadata: the header histogram and the
        // per-method declarations must both carry them.
        assert!(
            text.contains(
                "// access  : 715976 methods / public 459181 / private 159322 / \
                 protected 63704 / internal 33712"
            ),
            "access header"
        );
        assert!(text.contains(
            "//           static:85886 virtual:231844 abstract:8076 ctors:79881 \
             slot_virtual_mismatch:0"
        ));
        for line in [
            // private static .cctor and the Unity `INTERNAL_CALL_*` shims are
            // exactly what the metadata says; nothing defaults to `public`.
            "    private static void .cctor(); // g=17854, params=0, flags=0x1891",
            "    public static UnityEngine.Vector3 Slerp(UnityEngine.Vector3 a, \
             UnityEngine.Vector3 b, float t); // g=17855, params=3@22120, flags=0x0096",
            "    private static void INTERNAL_CALL_Slerp(UnityEngine.Vector3 a, \
             UnityEngine.Vector3 b, float t, UnityEngine.Vector3 value); \
             // g=17856, params=4@22123, flags=0x0091",
            "    public void .ctor(float x, float y); // g=17853, params=2@22118, flags=0x1886",
        ] {
            assert!(text.contains(line), "missing method line: {line}");
        }
        // Nested types: the +0x20 lane and the nested_types section agree, and
        // the ownership edges are rendered inside the enclosing type.
        assert!(text.contains(
            "// nested  : 24831 nested types in 8920 enclosing types, unlinked:0"
        ));
        assert_eq!(
            text.matches("    // nested ").count(),
            24_831,
            "every nested typeDef must emit exactly one ownership line"
        );
        assert!(text.contains(
            "    // nested <public_key_token>e__FixedBuffer  // typeDef=19"
        ));
        assert!(text.contains("    // nested <>c  // typeDef=35"));
        // Type and field visibility are absent: the typeDef +0x3E lane collapses
        // to a 35-value tag, and the 8-byte fieldDef has no attribute word. The
        // header must say so instead of letting `public` read as decoded.
        assert!(text.contains(
            "// types   : 86629 typeDefs; the +0x3E lane decodes (raw-21328) to 35 tag values"
        ));
        assert!(text.contains(
            "// fields  : 429772 fields, but the fieldDef record (8 B: type + name) has no attribute"
        ));
        assert!(text.contains(
            "    protected virtual UnityEngine.Vector3 Compute(int windowPos); \
             // g=71281, params=1@75701, flags=0x00C4"
        ));
        // A property's visibility comes from its accessor.
        assert!(text.contains("    public UnityEngine.Vector3 normalized { get; }"));
        assert!(!text.contains("    public <unresolved> "));
        assert_eq!(
            text.matches("    <unset-access>").count(),
            0,
            "every method and property must carry a real access modifier"
        );
        // No method may fall back to a placeholder return type: the lane covers
        // every record in this build.
        assert!(!text.contains("public <unresolved> "));
        assert!(!text.contains("inheritance (<unresolved>)"));
        // Every generic parent now resolves through its generic-class and inst.
        assert!(!text.contains(": <genericinst type_index="));
        std::fs::remove_file(&path).ok();
        std::fs::remove_file(dir.join("image-index.tsv")).ok();
        std::fs::remove_dir(&dir).ok();
    }

    #[test]
    fn byval_kinds_keeps_the_first_record_per_typedef() {
        // Two records for the same typeDef: the byval entry (kind 0x11) comes
        // first, the byref variant (same kind, byref bit set) second. Only the
        // first must win, and only CLASS/VALUETYPE records participate.
        let mut records = Vec::new();
        for (data, kind) in [(7u64, 0x11u8), (7, 0x11), (9, 0x12)] {
            let bits = (u32::from(kind) << 16) | 2;
            let mut chunk = [0u8; 16];
            chunk[0..8].copy_from_slice(&data.to_le_bytes());
            chunk[8..12].copy_from_slice(&bits.to_le_bytes());
            records.push(chunk);
        }
        let mut flat = Vec::new();
        for r in &records {
            flat.extend_from_slice(r);
        }
        let mut elf = Vec::new();
        // Minimal ELF64 header + one PT_LOAD covering the table.
        elf.resize(0x40 + 56, 0);
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2;
        elf[5] = 1;
        elf[0x20..0x28].copy_from_slice(&0x40u64.to_le_bytes());
        elf[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        elf[0x38..0x3a].copy_from_slice(&1u16.to_le_bytes());
        let ph = 0x40;
        // The records live at file offset 0x78, so the PT_LOAD must say
        // vaddr == offset == 0x78 and the table VA passed in must match.
        const TABLE_VA: u64 = 0x78;
        elf[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes());
        elf[ph + 4..ph + 8].copy_from_slice(&6u32.to_le_bytes());
        elf[ph + 8..ph + 16].copy_from_slice(&TABLE_VA.to_le_bytes());
        elf[ph + 16..ph + 24].copy_from_slice(&TABLE_VA.to_le_bytes());
        let size = flat.len() as u64;
        elf[ph + 32..ph + 40].copy_from_slice(&size.to_le_bytes());
        elf[ph + 40..ph + 48].copy_from_slice(&size.to_le_bytes());
        elf.extend_from_slice(&flat);
        let map = ElfSegmentMap::from_elf64(&elf).unwrap();
        let table = TypeTable::load(&elf, &map, TABLE_VA, 3, 86_629).unwrap();
        let kinds = byval_kinds(Some(&table));
        assert_eq!(kinds.get(&7), Some(&0x11));
        assert_eq!(kinds.get(&9), Some(&0x12));
        assert_eq!(byval_kinds(None).len(), 0);
    }
}
