//! Pure decoders for kernel process/token responses.

use opensysview_proto::{
    ProcessSummaryResponse, ProcessTokenHeader, MAX_PROCESS_NAME_UNITS, MAX_PROCESS_PATH_UNITS,
};

pub(crate) fn query_process_token_header(payload: &[u8]) -> Option<ProcessTokenHeader> {
    ProcessTokenHeader::decode(payload)
}

pub(crate) fn decode_utf16_field(field: &[u16]) -> String {
    let trimmed = opensysview_proto::trim_utf16_units(field);
    String::from_utf16_lossy(trimmed)
}

pub(crate) fn process_name(response: &ProcessSummaryResponse) -> String {
    decode_utf16_field(&response.name[..MAX_PROCESS_NAME_UNITS])
}

pub(crate) fn process_path(response: &ProcessSummaryResponse) -> String {
    decode_utf16_field(&response.path[..MAX_PROCESS_PATH_UNITS])
}
