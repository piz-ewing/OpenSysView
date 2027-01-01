use opensysview_proto::{offset_slot_kind, BindOffsetEntry};

use super::manifest::OffsetManifest;

pub(crate) fn validate_local_entry(
    manifest: &OffsetManifest,
    module_id: u32,
    entry: &BindOffsetEntry,
) -> Result<(), String> {
    let descriptor = manifest
        .descriptor_by_slot(module_id, entry.slot_id)
        .ok_or_else(|| format!("slot {} not in manifest", entry.slot_id))?;
    if entry.reserved != 0 {
        return Err("entry reserved must be 0".into());
    }
    if entry.kind != descriptor.kind || entry.width != descriptor.expected_width {
        return Err(format!("slot {} kind/width mismatch", entry.slot_id));
    }
    match descriptor.kind {
        offset_slot_kind::STRUCT_SIZE => {
            if entry.struct_size != 0 || entry.width != 0 {
                return Err("StructSize entry has width/struct_size".into());
            }
        }
        offset_slot_kind::FIELD_OFFSET => {
            if entry.struct_size == 0 || entry.width == 0 {
                return Err("FieldOffset missing size/width".into());
            }
            let end = entry
                .value
                .checked_add(entry.width)
                .ok_or_else(|| "FieldOffset overflow".to_owned())?;
            if end > entry.struct_size {
                return Err("FieldOffset out of struct bounds".into());
            }
        }
        offset_slot_kind::DATA_RVA | offset_slot_kind::CODE_RVA => {
            if entry.struct_size != 0 || entry.width == 0 {
                return Err("RVA symbol invalid size/width".into());
            }
        }
        _ => return Err("unknown slot kind".into()),
    }
    Ok(())
}


