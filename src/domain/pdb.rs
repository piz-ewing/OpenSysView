//! Shared PDB identifier formatting.

use uuid::Uuid;

/// Formats the Microsoft PDB 7.0 key from the raw RSDS GUID bytes and age.
pub(crate) fn pdb_key(guid: &[u8; 16], age: u32) -> String {
    let uuid = Uuid::from_bytes_le(*guid);
    let (data1, data2, data3, tail) = uuid.as_fields();
    format!(
        "{data1:08X}{data2:04X}{data3:04X}{}{age:X}",
        hex::encode_upper(tail)
    )
}
