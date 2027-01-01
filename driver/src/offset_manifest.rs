use alloc::vec::Vec;
use opensysview_proto::{
    offset_module, offset_slot_flags, offset_slot_kind, validate_offset_manifest,
    OffsetManifestHeader, OffsetSlotDescriptor, ProtoStruct, QueryOffsetManifestRequest,
    OFFSET_MANIFEST_FORMAT_VERSION, OFFSET_SCHEMA_VERSION, OFFSET_SLOT_DESCRIPTOR_SIZE,
};
use wdk_sys::NTSTATUS;

const STATUS_INVALID_PARAMETER: NTSTATUS = 0xC000_000D_u32 as i32;
const STATUS_INSUFFICIENT_RESOURCES: NTSTATUS = 0xC000_009A_u32 as i32;

const fn name64(bytes: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    let mut index = 0;
    while index < bytes.len() && index < 63 {
        out[index] = bytes[index];
        index += 1;
    }
    out
}

pub const MANIFEST_VERSION: u32 = 1;


#[allow(clippy::too_many_arguments)]
const fn descriptor(
    slot_id: u32,
    module_id: u32,
    kind: u32,
    expected_width: u32,
    parent_slot_id: u32,
    flags: u32,
    type_name: &[u8],
    symbol_name: &[u8],
) -> OffsetSlotDescriptor {
    OffsetSlotDescriptor {
        slot_id,
        module_id,
        kind,
        expected_width,
        parent_slot_id,
        flags,
        type_name: name64(type_name),
        symbol_name: name64(symbol_name),
    }
}

include!(concat!(env!("OUT_DIR"), "/offset_manifest_generated.rs"));


pub fn manifest_header() -> OffsetManifestHeader {
    OffsetManifestHeader {
        manifest_format_version: OFFSET_MANIFEST_FORMAT_VERSION,
        manifest_version: MANIFEST_VERSION,
        schema_version: OFFSET_SCHEMA_VERSION,
        descriptor_count: MANIFEST.len() as u32,
        descriptor_size: OFFSET_SLOT_DESCRIPTOR_SIZE as u32,
        reserved: 0,
    }
}

pub fn find_descriptor(module_id: u32, slot_id: u32) -> Option<&'static OffsetSlotDescriptor> {
    MANIFEST
        .iter()
        .find(|descriptor| descriptor.module_id == module_id && descriptor.slot_id == slot_id)
}

pub fn module_descriptors(module_id: u32) -> impl Iterator<Item = &'static OffsetSlotDescriptor> {
    MANIFEST
        .iter()
        .filter(move |descriptor| descriptor.module_id == module_id)
}


pub fn validate_manifest() -> bool {
    if OFFSET_SLOT_DESCRIPTOR_SIZE != core::mem::size_of::<OffsetSlotDescriptor>() {
        return false;
    }
    let header = manifest_header();
    validate_offset_manifest(&header, &MANIFEST).is_ok()
}

pub fn handle_query_manifest(payload: &[u8]) -> Result<Vec<u8>, NTSTATUS> {
    if payload.len() != QueryOffsetManifestRequest::SIZE {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let request =
        QueryOffsetManifestRequest::decode_from(payload).ok_or(STATUS_INVALID_PARAMETER)?;
    if request.flags != 0 || request.reserved != 0 || !validate_manifest() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let header = manifest_header();
    let total = OffsetManifestHeader::SIZE + MANIFEST.len() * OffsetSlotDescriptor::SIZE;
    let mut out = Vec::new();
    out.try_reserve_exact(total)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    let mut header_bytes = [0u8; OffsetManifestHeader::SIZE];
    header.encode_to(&mut header_bytes);
    out.extend_from_slice(&header_bytes);
    for descriptor in &MANIFEST {
        let mut bytes = [0u8; OffsetSlotDescriptor::SIZE];
        descriptor.encode_to(&mut bytes);
        out.extend_from_slice(&bytes);
    }
    Ok(out)
}
