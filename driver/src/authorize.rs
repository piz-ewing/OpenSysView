use wdk_sys::NTSTATUS;

const STATUS_ACCESS_DENIED: NTSTATUS = 0xC000_0022_u32 as i32;
const STATUS_INVALID_DEVICE_STATE: NTSTATUS = 0xC000_0184_u32 as i32;

/// Transport-level caller binding for FltMgr messages.
///
/// The driver only enforces that a request comes from the process that owns
/// the active connection slot (PID + process start key) and that the driver is
/// not shutting down. Policy classification (dangerous writes, MCP opt-in,
/// UI confirmations) belongs to the user-mode application layer.
///
/// Existing communication-layer check: active slot PID/StartKey plus the
/// client process image-path fingerprint captured at connect time. The more
/// complete trusted client identity recognition (certificate/signature/session
/// token) is reserved for this same communication boundary and is deferred.
pub struct CallerContext {
    pub connection_active: bool,
    pub connection_pid: u32,
    pub connection_start_key: u64,
    pub expected_image_hash: [u8; 32],
    pub caller_pid: u32,
    pub caller_start_key: u64,
    pub current_image_hash: Option<[u8; 32]>,
}

pub fn authorize_request(context: &CallerContext) -> Result<(), NTSTATUS> {
    if !context.connection_active
        || context.connection_pid == 0
        || context.connection_pid != context.caller_pid
        || context.connection_start_key != context.caller_start_key
    {
        return Err(STATUS_ACCESS_DENIED);
    }
    if context.expected_image_hash.iter().all(|byte| *byte == 0)
        || context.current_image_hash != Some(context.expected_image_hash)
    {
        return Err(STATUS_ACCESS_DENIED);
    }
    if crate::lifecycle::is_shutting_down() {
        return Err(STATUS_INVALID_DEVICE_STATE);
    }
    Ok(())
}
