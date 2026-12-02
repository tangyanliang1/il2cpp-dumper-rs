//! Side outputs that make the MHY dump usable from IDA / Ghidra.
//!
//! Two files, both built from data the decoder already produced:
//!
//! * `script.json` — one entry per non-zero `entry_va`, so an importer can
//!   rename every function. Addresses are the same VAs the `method-map.csv`
//!   carries (`file == VA` for this `.so`, see `mhy_csharp`'s header note).
//! * `il2cpp.h`  — runtime structure definitions. Only members that were
//!   confirmed by disassembly or a runtime hook are emitted; unknown byte
//!   ranges are explicit padding. This build's `Il2CppClass` is *not* the
//!   standard layout, so the standard header is included only as a reference.

use std::fs;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

use crate::error::Result;
use crate::output::header_constants;
use crate::output::mhy_csharp::DumpCsInput;

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// `script.json` in the shape the IDA/Ghidra importers expect: an array of
/// `{Address, Name, Signature, TypeSignature}`. Signatures are left empty on
/// purpose — a wrong signature makes the importer apply a wrong type, and the
/// parameter types here are labels, not a calling convention.
/// IDA keeps `[A-Za-z0-9_.$@?%&()[]:]` in a name and substitutes `_` for
/// everything else. Measured on this IDB by setting `T<char>X` on a scratch
/// address and reading it back: `< > , | - { } space / ; = + * ! # ~ \ ` " ' ^`
/// become `_`, while `( ) [ ] : @ ? % &` survive. Emitting the legal spelling
/// up front saves every downstream consumer from rediscovering that rule.
fn ida_legal(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric()
                || matches!(c, '_' | '.' | '$' | '@' | '?' | '%' | '&' | '(' | ')' | '[' | ']' | ':') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

pub fn write_script_json(dir: &Path, input: &DumpCsInput<'_>) -> Result<PathBuf> {
    let path = dir.join("script.json");
    let mut out = BufWriter::new(fs::File::create(&path)?);
    writeln!(out, "{{")?;
    writeln!(out, "  \"ScriptMethod\": [")?;
    let mut first = true;
    let mut total = 0usize;
    for def in input.types {
        let display = def.display_name();
        let type_name = if display.is_empty() {
            format!("<noname_{}>", def.index)
        } else {
            display
        };
        for m in 0..def.method_count {
            let g = def.method_start + m;
            let Some(va) = input
                .method_pointers
                .and_then(|mp| mp.entries.get(g as usize))
                .copied()
                .filter(|va| *va != 0)
            else {
                continue;
            };
            let method_name = input.decoder.method_name(g)?.unwrap_or_default();
            if !first {
                writeln!(out, ",")?;
            }
            let full = format!("{type_name}$${method_name}");
            let ida = ida_legal(&full);
            if ida == full {
                write!(
                    out,
                    "    {{\"Address\":{va},\"Name\":\"{}\",\"Signature\":\"\",\"TypeSignature\":\"\"}}",
                    esc(&full)
                )?;
            } else {
                write!(
                    out,
                    "    {{\"Address\":{va},\"Name\":\"{}\",\"IdaName\":\"{}\",\"Signature\":\"\",\"TypeSignature\":\"\"}}",
                    esc(&full),
                    esc(&ida)
                )?;
            }
            first = false;
            total += 1;
        }
    }
    writeln!(out)?;
    writeln!(out, "  ],")?;
    writeln!(out, "  \"ScriptString\": [],")?;
    writeln!(out, "  \"ScriptMetadata\": [],")?;
    writeln!(out, "  \"ScriptMetadataMethod\": [],")?;
    writeln!(out, "  \"Addresses\": []")?;
    writeln!(out, "}}")?;
    eprintln!("script.json: {total} function names");
    Ok(path)
}

/// `il2cpp.h` with the members this build actually exposes.
pub fn write_il2cpp_h(dir: &Path, input: &DumpCsInput<'_>) -> Result<PathBuf> {
    let path = dir.join("il2cpp.h");
    let mut out = BufWriter::new(fs::File::create(&path)?);
    writeln!(
        out,
        "/*\n\
         * il2cpp.h — runtime structure definitions for the MHY (mirrored IL2CPP) build.\n\
         *\n\
         * profile : {}\n\
         * binary  : sha256 {}\n\
         *\n\
         * Scope: only members confirmed by static disassembly or a runtime hook.\n\
         * Unknown byte ranges are explicit padding, never guesses. `Il2CppClass`\n\
         * here is NOT the standard IL2CPP layout: this build rearranges it and\n\
         * encrypts several words, so the standard definitions below are included\n\
         * only as a reference.\n\
         *\n\
         * Evidence:\n\
         *   Class::InitFromTypeDef  0x431001C  (name at +0x40)\n\
         *   Class::SetupFields      0x432E248  (fields at +0x38, 32 B FieldInfo)\n\
         *   field count             (u16(typeDef+0x3C) + 18423) & 0xFFFF\n\
         */",
        input.profile_name, input.binary_sha256
    )?;
    writeln!(out)?;
    writeln!(out, "/* ---- standard IL2CPP reference (not this build's layout) ---- */")?;
    writeln!(out)?;
    writeln!(out, "{}", header_constants::generic_header())?;
    writeln!(out)?;
    writeln!(out, "/* ---- this build's confirmed runtime structures ---- */")?;
    writeln!(out)?;
    writeln!(
        out,
        "\
struct MhyFieldInfo
{{
    /* +0x00 */ uint64_t name_xor;    /* cipher, plain = value ^ 0x56BC2A89782F5B76 */
    /* +0x08 */ const void* type;
    /* +0x10 */ void* parent;
    /* +0x18 */ uint32_t offset_xor;  /* cipher: low 24 bit = offset, bit24 = has_default, bit25 = static; plain = value ^ 0x75C3B4CD */
    /* +0x1C */ uint32_t _reserved;
}};  /* 32 bytes, inline array at Il2CppClass + 0x38 */"
    )?;
    writeln!(out)?;
    writeln!(
        out,
        "\
struct MhyIl2CppClass
{{
    /* +0x00 */ char _pad_0x00[0x38];      /* not decoded; 0x00 is NOT Il2CppImage* */
    /* +0x38 */ struct MhyFieldInfo* fields;  /* lazily filled inline array */
    /* +0x40 */ const char* name;
    /* +0x48 */ void** methods;             /* MethodInfo* table */
    /* +0x50 */ char _pad_0x50[0x48];
    /* +0x98 */ const void* type_def_handle;
}};"
    )?;
    writeln!(out)?;
    writeln!(
        out,
        "/* Il2CppType stays 8 B {{void* data; unsigned int bits;}} in this build;\n\
         * see the standard definition above. Field offsets in dump.cs are\n\
         * metadata layouts (mhy_type_local), not live-object offsets. */"
    )?;
    Ok(path)
}
