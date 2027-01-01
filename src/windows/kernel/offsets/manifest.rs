use opensysview_proto::{
    offset_module, offset_slot_flags, offset_slot_kind, validate_offset_manifest,
    OffsetManifestHeader, OffsetManifestValidationError, OffsetSlotDescriptor,
    OFFSET_MANIFEST_FORMAT_VERSION, OFFSET_SCHEMA_VERSION, OFFSET_SLOT_DESCRIPTOR_SIZE,
};
use std::collections::hash_map::DefaultHasher;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};

const fn name64(bytes: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    let mut index = 0;
    while index < bytes.len() && index < 63 {
        out[index] = bytes[index];
        index += 1;
    }
    out
}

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

#[derive(Clone, Debug)]
pub(crate) struct OffsetManifest {
    pub header: OffsetManifestHeader,
    pub descriptors: Vec<OffsetSlotDescriptor>,
    signature: u64,
    by_slot: HashMap<(u32, u32), usize>,
}

#[derive(Debug, Clone)]
pub(crate) enum ManifestError {
    UnsupportedFormat(u32),
    Invalid(String),
}

impl std::fmt::Display for ManifestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedFormat(version) => {
                write!(f, "unsupported offset manifest format version {version}")
            }
            Self::Invalid(reason) => write!(f, "invalid offset manifest: {reason}"),
        }
    }
}

impl std::error::Error for ManifestError {}

impl OffsetManifest {
    pub(crate) fn static_manifest() -> Result<Self, ManifestError> {
        Self::from_parts(manifest_header(), MANIFEST_DESCRIPTORS.to_vec())
    }

    pub(crate) fn from_parts(
        header: OffsetManifestHeader,
        descriptors: Vec<OffsetSlotDescriptor>,
    ) -> Result<Self, ManifestError> {
        if let Err(error) = validate_offset_manifest(&header, &descriptors) {
            return Err(match error {
                OffsetManifestValidationError::UnsupportedFormat(version) => {
                    ManifestError::UnsupportedFormat(version)
                }
                OffsetManifestValidationError::Invalid(reason) => {
                    ManifestError::Invalid(reason.to_owned())
                }
            });
        }
        let mut by_slot = HashMap::new();
        for (descriptor_index, descriptor) in descriptors.iter().enumerate() {
            by_slot.insert(
                (descriptor.module_id, descriptor.slot_id),
                descriptor_index,
            );
        }
        let mut hasher = DefaultHasher::new();
        for descriptor in &descriptors {
            descriptor.slot_id.hash(&mut hasher);
            descriptor.module_id.hash(&mut hasher);
            descriptor.kind.hash(&mut hasher);
            descriptor.expected_width.hash(&mut hasher);
            descriptor.parent_slot_id.hash(&mut hasher);
            descriptor.flags.hash(&mut hasher);
            descriptor.type_name.hash(&mut hasher);
            descriptor.symbol_name.hash(&mut hasher);
        }
        Ok(Self {
            header,
            descriptors,
            signature: hasher.finish(),
            by_slot,
        })
    }

    pub(crate) fn signature(&self) -> u64 {
        self.signature
    }

    pub(crate) fn descriptor_by_slot(
        &self,
        module_id: u32,
        slot_id: u32,
    ) -> Option<&OffsetSlotDescriptor> {
        self.by_slot
            .get(&(module_id, slot_id))
            .map(|index| &self.descriptors[*index])
    }

    pub(crate) fn module_descriptors(
        &self,
        module_id: u32,
    ) -> impl Iterator<Item = &OffsetSlotDescriptor> {
        self.descriptors
            .iter()
            .filter(move |descriptor| descriptor.module_id == module_id)
    }
}

pub(crate) fn module_mask_for_ids(ids: &[u32]) -> u32 {
    ids.iter().fold(0u32, |mask, id| mask | (1u32 << id))
}

pub(crate) struct KernelModuleSpec {
    pub module_id: u32,
    pub label: &'static str,
    pub file_name: &'static str,
    pub relative_path: &'static str,
    pub auto_resolve: bool,
}

include!(concat!(env!("OUT_DIR"), "/kernel_offsets_manifest.rs"));

pub(crate) fn module_spec(module_id: u32) -> Option<&'static KernelModuleSpec> {
    KERNEL_MODULES
        .iter()
        .find(|spec| spec.module_id == module_id)
}

pub(crate) fn auto_resolve_module_ids() -> impl Iterator<Item = u32> {
    KERNEL_MODULES
        .iter()
        .filter(|spec| spec.auto_resolve)
        .map(|spec| spec.module_id)
}

pub(crate) fn module_name(module_id: u32) -> &'static str {
    module_spec(module_id)
        .map(|spec| spec.file_name)
        .unwrap_or("unknown")
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct RequiredSlotGroup {
    pub name: &'static str,
    pub slots: &'static [(u32, u32)],
}
