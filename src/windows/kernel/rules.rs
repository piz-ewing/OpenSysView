use crate::application::error::KernelError;
use crate::windows::kernel::driver_control::with_driver;
use rmcp::schemars;
use opensysview_proto::{
    monitor_flags, network_op, rule_action, rule_domain, rule_flags, rule_network_field,
    EventPullRequest, EventPullResponse, EventRecordHeader, MonitorResponse, MonitorStartRequest,
    MonitorStopRequest, RuleEntry, RuleSetRequest, RuleSetResponse, RuleStatusRequest,
    RuleStatusResponse, MAX_EVENT_DETAIL_UNITS, MAX_EVENT_PATH_UNITS, MAX_EVENT_PULL_EVENTS,
    MAX_PAYLOAD_SIZE, MAX_RULES, MAX_RULE_POOL_UNITS, MAX_RULE_STRING_UNITS, RULE_SCHEMA_VERSION,
};
#[cfg(test)]
use opensysview_proto::{event_decision, rule_entry_matches};

/// Host-facing rule description; compiled into the wire snapshot consumed by R0.
#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RuleSpec {
    pub rule_id: u64,
    pub priority: u32,
    pub enabled: bool,
    pub case_sensitive: bool,
    pub negate: bool,
    pub domain: u32,
    pub action: u32,
    pub subject_pid: u32,
    pub subject_start_key: u64,
    pub target_pid: u32,
    pub access_mask: u32,
    pub strip_mask: u32,
    pub subject_pattern: String,
    pub target_pattern: String,
    #[serde(default)]
    pub network_field: u32,
}

impl RuleSpec {
    pub fn new(rule_id: u64, priority: u32, domain: u32, action: u32) -> Self {
        Self {
            rule_id,
            priority,
            enabled: true,
            case_sensitive: false,
            negate: false,
            domain,
            action,
            subject_pid: 0,
            subject_start_key: 0,
            target_pid: 0,
            access_mask: 0,
            strip_mask: 0,
            subject_pattern: String::new(),
            target_pattern: String::new(),
            network_field: rule_network_field::NONE,
        }
    }

    fn flags(&self) -> u32 {
        let mut flags = 0u32;
        if self.enabled {
            flags |= rule_flags::ENABLED;
        }
        if self.case_sensitive {
            flags |= rule_flags::CASE_SENSITIVE;
        }
        if self.negate {
            flags |= rule_flags::NEGATE;
        }
        if self.domain == rule_domain::NETWORK {
            match self.network_field {
                rule_network_field::IP_ADDRESS => flags |= rule_flags::NETWORK_IP,
                rule_network_field::PORT => flags |= rule_flags::NETWORK_PORT,
                _ => {}
            }
        }
        flags
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuleHit {
    pub rule_id: u64,
    pub action: u32,
    pub decision: u32,
    pub strip_mask: u32,
}

#[cfg(test)]
impl RuleHit {
    pub fn blocks(self) -> bool {
        self.decision == event_decision::BLOCKED
    }

    pub fn strips(self) -> bool {
        self.decision == event_decision::STRIPPED && self.strip_mask != 0
    }
}

/// Immutable compiled snapshot mirroring R0 matching semantics.
#[derive(Clone, Debug)]
pub struct RuleSnapshot {
    entries: Vec<RuleEntry>,
    #[allow(dead_code)] // retained for host-side tests/diagnostics; wire payload is used by R0
    pool: Vec<u16>,
    payload: Vec<u8>,
}

fn valid_domain(domain: u32) -> bool {
    matches!(
        domain,
        rule_domain::FILE_CREATE
            | rule_domain::FILE_SET_INFO
            | rule_domain::FILE_READ
            | rule_domain::PROCESS_CREATE
            | rule_domain::IMAGE_LOAD
            | rule_domain::REGISTRY
            | rule_domain::HANDLE
            | rule_domain::NETWORK
    )
}

fn valid_action(action: u32) -> bool {
    matches!(
        action,
        rule_action::AUDIT
            | rule_action::BLOCK
            | rule_action::STRIP_ACCESS
    )
}

fn append_pattern(
    pool: &mut Vec<u16>,
    pattern: &str,
    field: &str,
) -> Result<(u32, u32), KernelError> {
    if pattern.encode_utf16().any(|unit| unit == 0) {
        return Err(KernelError::Protocol(format!(
            "rule set: {field} contains NUL"
        )));
    }
    let units: Vec<u16> = pattern.encode_utf16().collect();
    if units.len() > MAX_RULE_STRING_UNITS as usize {
        return Err(KernelError::Protocol(format!(
            "rule set: {field} exceeds {MAX_RULE_STRING_UNITS} UTF-16 units"
        )));
    }
    if units.is_empty() {
        return Ok((0, 0));
    }
    let offset = u32::try_from(pool.len())
        .map_err(|_| KernelError::Protocol("rule set: string pool overflow".into()))?;
    if pool
        .len()
        .checked_add(units.len())
        .is_none_or(|end| end > MAX_RULE_POOL_UNITS as usize)
    {
        return Err(KernelError::Protocol(
            "rule set: string pool exceeds limit".into(),
        ));
    }
    pool.extend_from_slice(&units);
    Ok((offset, units.len() as u32))
}

fn dos_drive_device_prefix(drive: u8) -> Option<String> {
    use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;
    if !drive.is_ascii_alphabetic() {
        return None;
    }
    let device = [drive as u16, b':' as u16, 0u16];
    let mut buffer = [0u16; 512];
    let len = unsafe { QueryDosDeviceW(device.as_ptr(), buffer.as_mut_ptr(), buffer.len() as u32) };
    if len == 0 {
        return None;
    }
    let end = buffer[..(len as usize).min(buffer.len())]
        .iter()
        .position(|unit| *unit == 0)?;
    if end == 0 {
        return None;
    }
    let text = String::from_utf16(&buffer[..end]).ok()?;
    text.starts_with(r"\Device\").then_some(text)
}

fn normalize_fs_pattern(pattern: &str) -> String {
    let bytes = pattern.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
    {
        if let Some(prefix) = dos_drive_device_prefix(bytes[0]) {
            let prefix = prefix.trim_end_matches('\\');
            return format!("{prefix}{}", &pattern[2..]);
        }
    }
    pattern.to_owned()
}

fn normalize_registry_pattern(pattern: &str) -> String {
    let trimmed = pattern.trim_start();
    let prefixes: [(&str, &str); 4] = [
        (r"HKEY_LOCAL_MACHINE\", r"\REGISTRY\MACHINE\"),
        (r"HKLM\", r"\REGISTRY\MACHINE\"),
        (r"HKEY_USERS\", r"\REGISTRY\USER\"),
        (r"HKU\", r"\REGISTRY\USER\"),
    ];
    for (from, to) in prefixes {
        if trimmed.len() >= from.len()
            && trimmed[..from.len()].eq_ignore_ascii_case(from)
        {
            return format!("{to}{}", &trimmed[from.len()..]);
        }
    }
    for (alias, target) in [
        ("HKEY_LOCAL_MACHINE", r"\REGISTRY\MACHINE"),
        ("HKLM", r"\REGISTRY\MACHINE"),
        ("HKEY_USERS", r"\REGISTRY\USER"),
        ("HKU", r"\REGISTRY\USER"),
    ] {
        if trimmed.eq_ignore_ascii_case(alias) {
            return target.to_owned();
        }
    }
    pattern.to_owned()
}

fn normalize_pattern_for_driver(domain: u32, pattern: &str) -> String {
    match domain {
        rule_domain::FILE_CREATE
        | rule_domain::FILE_SET_INFO
        | rule_domain::FILE_READ
        | rule_domain::IMAGE_LOAD => normalize_fs_pattern(pattern),
        rule_domain::REGISTRY => normalize_registry_pattern(pattern),
        _ => pattern.to_owned(),
    }
}

impl RuleSnapshot {
    pub fn compile(specs: &[RuleSpec]) -> Result<Self, KernelError> {
        if specs.len() > MAX_RULES as usize {
            return Err(KernelError::Protocol(format!(
                "rule set exceeds {MAX_RULES} rules"
            )));
        }
        let mut pool: Vec<u16> = Vec::new();
        let mut entries: Vec<(u32, RuleEntry)> = Vec::with_capacity(specs.len());
        let mut ids: Vec<u64> = Vec::with_capacity(specs.len());
        for (order, spec) in specs.iter().enumerate() {
            if spec.rule_id == 0 || ids.contains(&spec.rule_id) {
                return Err(KernelError::Protocol(format!(
                    "rule set: missing or duplicate rule id {}",
                    spec.rule_id
                )));
            }
            ids.push(spec.rule_id);
            if !valid_domain(spec.domain) || !valid_action(spec.action) {
                return Err(KernelError::Protocol(format!(
                    "rule set: rule {} has invalid domain/action",
                    spec.rule_id
                )));
            }
            if spec.action == rule_action::STRIP_ACCESS {
                if spec.domain != rule_domain::HANDLE || spec.strip_mask == 0 {
                    return Err(KernelError::Protocol(format!(
                        "rule set: rule {} StripAccess requires handle domain and non-zero strip_mask",
                        spec.rule_id
                    )));
                }
            } else if spec.strip_mask != 0 {
                return Err(KernelError::Protocol(format!(
                    "rule set: rule {} has strip_mask for non-StripAccess action",
                    spec.rule_id
                )));
            }
            if spec.network_field & !rule_network_field::KNOWN_MASK != 0 {
                return Err(KernelError::Protocol(format!(
                    "rule set: rule {} has invalid network field",
                    spec.rule_id
                )));
            }
            if spec.domain == rule_domain::NETWORK {
                let has_network_target = spec.network_field != rule_network_field::NONE;
                if has_network_target && spec.target_pattern.is_empty() {
                    return Err(KernelError::Protocol(format!(
                        "rule set: rule {} network field requires target pattern",
                        spec.rule_id
                    )));
                }
                if !has_network_target && !spec.target_pattern.is_empty() {
                    return Err(KernelError::Protocol(format!(
                        "rule set: rule {} network target requires ip_address or port_header field",
                        spec.rule_id
                    )));
                }
                if spec.access_mask & !network_op::ALL != 0 || spec.access_mask == network_op::ALL {
                    return Err(KernelError::Protocol(format!(
                        "rule set: rule {} has invalid network direction mask",
                        spec.rule_id
                    )));
                }
            } else if spec.network_field != rule_network_field::NONE {
                return Err(KernelError::Protocol(format!(
                    "rule set: rule {} network field requires network domain",
                    spec.rule_id
                )));
            }
            let (subject_path_offset, subject_path_len) =
                append_pattern(&mut pool, &spec.subject_pattern, "subject pattern")?;
            let (target_path_offset, target_path_len) =
                append_pattern(&mut pool, &spec.target_pattern, "target pattern")?;
            entries.push((
                order as u32,
                RuleEntry {
                    rule_id: spec.rule_id,
                    subject_start_key: spec.subject_start_key,
                    priority: spec.priority,
                    domain: spec.domain,
                    action: spec.action,
                    flags: spec.flags(),
                    subject_pid: spec.subject_pid,
                    target_pid: spec.target_pid,
                    access_mask: spec.access_mask,
                    strip_mask: spec.strip_mask,
                    subject_path_offset,
                    subject_path_len,
                    target_path_offset,
                    target_path_len,
                    reserved: 0,
                },
            ));
        }
        entries.sort_by(|left, right| {
            left.1
                .priority
                .cmp(&right.1.priority)
                .then(left.0.cmp(&right.0))
        });
        let entries: Vec<RuleEntry> = entries.into_iter().map(|(_, entry)| entry).collect();
        let total_size = RuleSetRequest::SIZE
            .checked_add(entries.len() * RuleEntry::SIZE)
            .and_then(|value| value.checked_add(pool.len() * 2))
            .ok_or_else(|| KernelError::Protocol("rule set payload overflow".into()))?;
        if total_size > MAX_PAYLOAD_SIZE as usize {
            return Err(KernelError::Protocol(
                "rule set payload exceeds protocol limit".into(),
            ));
        }
        let mut payload = vec![0u8; total_size];
        let header = RuleSetRequest {
            schema_version: RULE_SCHEMA_VERSION,
            flags: 0,
            rule_count: entries.len() as u32,
            pool_units: pool.len() as u32,
            reserved: 0,
        };
        if !header.encode(&mut payload[..RuleSetRequest::SIZE]) {
            return Err(KernelError::Protocol("rule set header encode failed".into()));
        }
        let mut offset = RuleSetRequest::SIZE;
        for entry in &entries {
            if !entry.encode(&mut payload[offset..offset + RuleEntry::SIZE]) {
                return Err(KernelError::Protocol("rule entry encode failed".into()));
            }
            offset += RuleEntry::SIZE;
        }
        for unit in &pool {
            payload[offset..offset + 2].copy_from_slice(&unit.to_le_bytes());
            offset += 2;
        }
        Ok(Self {
            entries,
            pool,
            payload,
        })
    }

    /// Compile a host-facing rule set after translating user-facing file/registry
    /// paths (for example `C:\...` and `HKLM\...`) into the native paths reported
    /// by FltMgr and Cm callbacks on this machine.
    pub fn compile_for_driver(specs: &[RuleSpec]) -> Result<Self, KernelError> {
        let mut normalized = specs.to_vec();
        for spec in &mut normalized {
            spec.subject_pattern = normalize_pattern_for_driver(spec.domain, &spec.subject_pattern);
            spec.target_pattern = normalize_pattern_for_driver(spec.domain, &spec.target_pattern);
        }
        Self::compile(&normalized)
    }

    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    pub fn requires_file_monitoring(&self) -> bool {
        self.entries.iter().any(|rule| {
            matches!(
                rule.domain,
                rule_domain::FILE_CREATE
                    | rule_domain::FILE_SET_INFO
                    | rule_domain::FILE_READ
                    | rule_domain::IMAGE_LOAD
            ) && rule.flags & rule_flags::ENABLED != 0
        })
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_network(
        &self,
        subject_pid: u32,
        subject_start_key: u64,
        subject_path: &str,
        ip_address: &str,
        port: &str,
        access: u32,
    ) -> Option<RuleHit> {
        let subject: Vec<u16> = subject_path.encode_utf16().collect();
        let ip: Vec<u16> = ip_address.encode_utf16().collect();
        let port_units: Vec<u16> = port.encode_utf16().collect();
        for rule in &self.entries {
            if rule.domain != rule_domain::NETWORK {
                continue;
            }
            if opensysview_proto::rule_entry_matches_network(
                rule,
                &self.pool,
                subject_pid,
                subject_start_key,
                &subject,
                &ip,
                &port_units,
                access,
            ) {
                let (decision, strip_mask) = match rule.action {
                    rule_action::AUDIT => (event_decision::AUDITED, 0),
                    rule_action::BLOCK => (event_decision::BLOCKED, 0),
                    _ => return None,
                };
                return Some(RuleHit {
                    rule_id: rule.rule_id,
                    action: rule.action,
                    decision,
                    strip_mask,
                });
            }
        }
        None
    }

    #[cfg(test)]
    pub fn rule_count(&self) -> usize {
        self.entries.len()
    }

    /// Evaluate the same first-match-wins, priority ordered rules as R0.
    #[cfg(test)]
    pub fn evaluate(
        &self,
        domain: u32,
        subject_pid: u32,
        subject_start_key: u64,
        subject_path: &str,
        target_pid: u32,
        target_path: &str,
        access: u32,
    ) -> Option<RuleHit> {
        let subject: Vec<u16> = subject_path.encode_utf16().collect();
        let target: Vec<u16> = target_path.encode_utf16().collect();
        for rule in &self.entries {
            if rule.domain != domain {
                continue;
            }
            if rule_entry_matches(
                rule,
                &self.pool,
                subject_pid,
                subject_start_key,
                &subject,
                target_pid,
                &target,
                access,
            ) {
                let (decision, strip_mask) = match rule.action {
                    rule_action::AUDIT => (event_decision::AUDITED, 0),
                    rule_action::BLOCK => (event_decision::BLOCKED, 0),
                    rule_action::STRIP_ACCESS => {
                        (event_decision::STRIPPED, rule.strip_mask)
                    }
                    _ => return None,
                };
                return Some(RuleHit {
                    rule_id: rule.rule_id,
                    action: rule.action,
                    decision,
                    strip_mask,
                });
            }
        }
        None
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MonitorEvent {
    pub sequence: u64,
    pub timestamp: u64,
    pub rule_id: u64,
    pub domain: u32,
    pub action: u32,
    pub decision: u32,
    pub pid: u32,
    pub tid: u32,
    pub access: u32,
    pub path: String,
    pub detail: String,
}

#[derive(Clone, Debug)]
pub struct EventBatch {
    pub dropped_count: u64,
    pub total_events: u64,
    pub next_sequence: u64,
    pub coalesced_count: u64,
    pub events: Vec<MonitorEvent>,
}

fn decode_utf16_units(bytes: &[u8]) -> Result<String, KernelError> {
    if !bytes.len().is_multiple_of(2) {
        return Err(KernelError::Protocol(
            "event text byte length is not UTF-16 aligned".into(),
        ));
    }
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|chunk| u16::from_le_bytes(*chunk))
        .collect();
    Ok(String::from_utf16_lossy(&units))
}

pub fn parse_event_batch(payload: &[u8]) -> Result<EventBatch, KernelError> {
    if payload.len() < EventPullResponse::SIZE {
        return Err(KernelError::Protocol("short event pull response".into()));
    }
    let header = EventPullResponse::decode(&payload[..EventPullResponse::SIZE])
        .ok_or_else(|| KernelError::Protocol("invalid event pull response".into()))?;
    if header.flags != 0 || header.count > MAX_EVENT_PULL_EVENTS {
        return Err(KernelError::Protocol(
            "invalid event pull response header".into(),
        ));
    }
    let mut offset = EventPullResponse::SIZE;
    let mut events = Vec::with_capacity(header.count as usize);
    for _ in 0..header.count {
        if offset + EventRecordHeader::SIZE > payload.len() {
            return Err(KernelError::Protocol("truncated event record".into()));
        }
        let record = EventRecordHeader::decode(
            &payload[offset..offset + EventRecordHeader::SIZE],
        )
        .ok_or_else(|| KernelError::Protocol("invalid event record header".into()))?;
        offset += EventRecordHeader::SIZE;
        if record.path_units as usize > MAX_EVENT_PATH_UNITS
            || record.detail_units as usize > MAX_EVENT_DETAIL_UNITS
        {
            return Err(KernelError::Protocol(
                "event record text length exceeds limit".into(),
            ));
        }
        let path_bytes = record.path_units as usize * 2;
        let detail_bytes = record.detail_units as usize * 2;
        if offset
            .checked_add(path_bytes)
            .and_then(|value| value.checked_add(detail_bytes))
            .is_none_or(|end| end > payload.len())
        {
            return Err(KernelError::Protocol("truncated event record text".into()));
        }
        let path = decode_utf16_units(&payload[offset..offset + path_bytes])?;
        offset += path_bytes;
        let detail = decode_utf16_units(&payload[offset..offset + detail_bytes])?;
        offset += detail_bytes;
        events.push(MonitorEvent {
            sequence: record.sequence,
            timestamp: record.timestamp,
            rule_id: record.rule_id,
            domain: record.domain,
            action: record.action,
            decision: record.decision,
            pid: record.pid,
            tid: record.tid,
            access: record.access,
            path,
            detail,
        });
    }
    if offset != payload.len() {
        return Err(KernelError::Protocol(
            "event pull response has trailing bytes".into(),
        ));
    }
    Ok(EventBatch {
        dropped_count: header.dropped_count,
        total_events: header.total_events,
        next_sequence: header.next_sequence,
        coalesced_count: header.coalesced_count,
        events,
    })
}

pub fn send_rule_snapshot(payload: &[u8]) -> Result<RuleSetResponse, KernelError> {
    let response = with_driver(|driver| driver.send_protocol(opensysview_proto::opcode::RULE_SET_SNAPSHOT, payload))?;
    if response.len() != RuleSetResponse::SIZE {
        return Err(KernelError::Protocol(
            "invalid rule snapshot response length".into(),
        ));
    }
    RuleSetResponse::decode(&response)
        .ok_or_else(|| KernelError::Protocol("invalid rule snapshot response".into()))
}

pub fn enforce_rule_snapshot(snapshot: &RuleSnapshot) -> Result<RuleSetResponse, KernelError> {
    if snapshot.requires_file_monitoring() {
        with_driver(|driver| driver.enable_file_monitoring())?;
    }
    send_rule_snapshot(snapshot.payload())
}

pub fn query_rule_status() -> Result<RuleStatusResponse, KernelError> {
    let request = RuleStatusRequest {
        flags: 0,
        reserved: 0,
    };
    let mut bytes = [0u8; RuleStatusRequest::SIZE];
    if !request.encode(&mut bytes) {
        return Err(KernelError::Protocol("rule status encode failed".into()));
    }
    let response = with_driver(|driver| driver.send_protocol(opensysview_proto::opcode::RULE_GET_STATUS, &bytes))?;
    if response.len() != RuleStatusResponse::SIZE {
        return Err(KernelError::Protocol("invalid rule status response length".into()));
    }
    RuleStatusResponse::decode(&response)
        .ok_or_else(|| KernelError::Protocol("invalid rule status response".into()))
}

pub fn start_monitor(flags: u32) -> Result<MonitorResponse, KernelError> {
    if flags & !monitor_flags::ALL != 0 {
        return Err(KernelError::Protocol("invalid monitor flags".into()));
    }
    // File callbacks only fire after ENABLE_FILE_MONITORING starts FltMgr filtering.
    if flags & monitor_flags::FILE != 0 {
        with_driver(|driver| driver.enable_file_monitoring())?;
    }
    let request = MonitorStartRequest { flags, reserved: 0 };
    let mut bytes = [0u8; MonitorStartRequest::SIZE];
    if !request.encode(&mut bytes) {
        return Err(KernelError::Protocol("monitor start encode failed".into()));
    }
    let response = with_driver(|driver| driver.send_protocol(opensysview_proto::opcode::MONITOR_START, &bytes))?;
    if response.len() != MonitorResponse::SIZE {
        return Err(KernelError::Protocol("invalid monitor start response".into()));
    }
    MonitorResponse::decode(&response)
        .ok_or_else(|| KernelError::Protocol("invalid monitor start response".into()))
}

pub fn stop_monitor() -> Result<MonitorResponse, KernelError> {
    let request = MonitorStopRequest { flags: 0, reserved: 0 };
    let mut bytes = [0u8; MonitorStopRequest::SIZE];
    if !request.encode(&mut bytes) {
        return Err(KernelError::Protocol("monitor stop encode failed".into()));
    }
    let response = with_driver(|driver| driver.send_protocol(opensysview_proto::opcode::MONITOR_STOP, &bytes))?;
    if response.len() != MonitorResponse::SIZE {
        return Err(KernelError::Protocol("invalid monitor stop response".into()));
    }
    MonitorResponse::decode(&response)
        .ok_or_else(|| KernelError::Protocol("invalid monitor stop response".into()))
}

pub fn pull_events(limit: u32) -> Result<EventBatch, KernelError> {
    let request = EventPullRequest {
        flags: 0,
        limit: limit.clamp(1, MAX_EVENT_PULL_EVENTS),
        reserved: 0,
    };
    let mut bytes = [0u8; EventPullRequest::SIZE];
    if !request.encode(&mut bytes) {
        return Err(KernelError::Protocol("event pull encode failed".into()));
    }
    let response = with_driver(|driver| driver.send_protocol(opensysview_proto::opcode::EVENT_PULL, &bytes))?;
    parse_event_batch(&response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use opensysview_proto::rule_action::{AUDIT, BLOCK, STRIP_ACCESS};
    use opensysview_proto::rule_domain::{FILE_CREATE, FILE_SET_INFO, HANDLE};

    fn sample_rules() -> Vec<RuleSpec> {
        let mut block_temp = RuleSpec::new(2, 10, FILE_CREATE, BLOCK);
        block_temp.subject_pattern = r"C:\Temp\*".into();
        let mut audit_priority = RuleSpec::new(3, 5, FILE_CREATE, AUDIT);
        audit_priority.subject_pattern = r"C:\Windows\*.exe".into();
        let mut disabled = RuleSpec::new(4, 1, FILE_CREATE, BLOCK);
        disabled.enabled = false;
        disabled.subject_pattern = "*".into();
        let mut strip = RuleSpec::new(5, 20, HANDLE, STRIP_ACCESS);
        strip.target_pid = 77;
        strip.access_mask = 0x1;
        strip.strip_mask = 0x8;
        vec![block_temp, audit_priority, disabled, strip]
    }

    #[test]
    fn snapshot_compiles_priority_order_and_encodes_wire_layout() {
        let snapshot = RuleSnapshot::compile(&sample_rules()).expect("compile");
        assert_eq!(snapshot.rule_count(), 4);
        let payload = snapshot.payload();
        let header = RuleSetRequest::decode(payload).expect("header");
        assert_eq!(header.schema_version, RULE_SCHEMA_VERSION);
        assert_eq!(header.rule_count, 4);
        assert_eq!(
            payload.len(),
            RuleSetRequest::SIZE + 4 * RuleEntry::SIZE + header.pool_units as usize * 2
        );
        let first = RuleEntry::decode(
            &payload[RuleSetRequest::SIZE..RuleSetRequest::SIZE + RuleEntry::SIZE],
        )
        .expect("first rule");
        // Disabled rule has priority 1, then audit priority 5 even though input order differed.
        assert_eq!(first.rule_id, 4);
        assert_eq!(first.flags & rule_flags::ENABLED, 0);
        let second = RuleEntry::decode(
            &payload[RuleSetRequest::SIZE + RuleEntry::SIZE
                ..RuleSetRequest::SIZE + 2 * RuleEntry::SIZE],
        )
        .expect("second rule");
        assert_eq!(second.rule_id, 3);
        assert_eq!(snapshot.evaluate(FILE_CREATE, 1, 0, r"c:\temp\a.txt", 0, "", 0).unwrap().rule_id, 2);
    }

    #[test]
    fn snapshot_matching_respects_domains_patterns_masks_and_first_match() {
        let snapshot = RuleSnapshot::compile(&sample_rules()).expect("compile");
        let hit = snapshot
            .evaluate(FILE_CREATE, 10, 0, r"c:\temp\evil.bin", 0, "", 0)
            .expect("block hit");
        assert!(hit.blocks());
        assert_eq!(hit.rule_id, 2);
        assert!(snapshot
            .evaluate(FILE_SET_INFO, 10, 0, r"c:\temp\evil.bin", 0, "", 0)
            .is_none());
        assert_eq!(
            snapshot
                .evaluate(FILE_CREATE, 10, 0, r"c:\windows\System32\app.exe", 0, "", 0)
                .unwrap()
                .action,
            AUDIT
        );
        let strip = snapshot
            .evaluate(HANDLE, 10, 0, "", 77, "", 0x1)
            .expect("strip hit");
        assert!(strip.strips());
        assert_eq!(strip.strip_mask, 0x8);
        assert!(snapshot.evaluate(HANDLE, 10, 0, "", 77, "", 0x2).is_none());
    }

    #[test]
    fn driver_patterns_normalize_user_facing_paths() {
        assert_eq!(normalize_registry_pattern(r"HKLM\SOFTWARE\Test"), r"\REGISTRY\MACHINE\SOFTWARE\Test");
        assert_eq!(normalize_registry_pattern(r"HKEY_LOCAL_MACHINE\System"), r"\REGISTRY\MACHINE\System");
        assert_eq!(normalize_registry_pattern(r"hku\S-1-5-21\Test"), r"\REGISTRY\USER\S-1-5-21\Test");
        assert_eq!(normalize_registry_pattern(r"\REGISTRY\MACHINE\X"), r"\REGISTRY\MACHINE\X");
        let normalized = normalize_fs_pattern(r"C:\Temp\sample.txt");
        if let Some(prefix) = dos_drive_device_prefix(b'C') {
            assert_eq!(normalized, format!("{}\\Temp\\sample.txt", prefix.trim_end_matches('\\')));
        } else {
            assert_eq!(normalized, r"C:\Temp\sample.txt");
        }
        assert_eq!(normalize_fs_pattern(r"\Device\HarddiskVolume3\Temp"), r"\Device\HarddiskVolume3\Temp");
    }

    #[test]
    fn compiled_driver_paths_match_native_callback_paths() {
        let mut registry = RuleSpec::new(1, 0, rule_domain::REGISTRY, BLOCK);
        registry.target_pattern = r"HKEY_USERS\S-1-5-21-1\Software\OSV_BlockCreate*".into();
        let snapshot = RuleSnapshot::compile_for_driver(&[registry]).expect("compile");
        let hit = snapshot
            .evaluate(
                rule_domain::REGISTRY,
                10,
                0,
                "",
                0,
                r"\REGISTRY\USER\S-1-5-21-1\Software\OSV_BlockCreate",
                0,
            )
            .expect("native registry path must match user-facing rule");
        assert!(hit.blocks());
        assert_eq!(hit.rule_id, 1);
    }

    #[test]
    fn snapshot_detects_enabled_file_rules_requiring_file_monitoring() {
        let file_rule = RuleSpec::new(1, 0, FILE_CREATE, BLOCK);
        assert!(RuleSnapshot::compile(&[file_rule]).unwrap().requires_file_monitoring());
        let mut disabled = RuleSpec::new(2, 0, FILE_SET_INFO, BLOCK);
        disabled.enabled = false;
        assert!(!RuleSnapshot::compile(&[disabled]).unwrap().requires_file_monitoring());
        let process = RuleSpec::new(3, 0, rule_domain::PROCESS_CREATE, BLOCK);
        assert!(!RuleSnapshot::compile(&[process]).unwrap().requires_file_monitoring());
        let image = RuleSpec::new(4, 0, rule_domain::IMAGE_LOAD, BLOCK);
        assert!(RuleSnapshot::compile(&[image]).unwrap().requires_file_monitoring());
        assert!(!RuleSnapshot::compile(&[]).unwrap().requires_file_monitoring());
    }

    #[test]
    fn network_snapshot_compiles_matches_and_encodes_flags() {
        let mut send = RuleSpec::new(21, 1, rule_domain::NETWORK, BLOCK);
        send.subject_pattern = "*powershell.exe".into();
        send.target_pattern = "18082".into();
        send.network_field = rule_network_field::PORT;
        send.access_mask = network_op::SEND;
        let mut recv = RuleSpec::new(22, 0, rule_domain::NETWORK, AUDIT);
        recv.target_pattern = "127.0.0.1".into();
        recv.network_field = rule_network_field::IP_ADDRESS;
        recv.access_mask = network_op::RECV;
        let mut all = RuleSpec::new(23, 2, rule_domain::NETWORK, BLOCK);
        all.target_pattern = "18083".into();
        all.network_field = rule_network_field::PORT;
        let snapshot =
            RuleSnapshot::compile_for_driver(&[send, recv, all]).expect("compile network rules");
        assert_eq!(snapshot.rule_count(), 3);
        let payload = snapshot.payload();
        let header = RuleSetRequest::decode(payload).expect("header");
        assert_eq!(header.rule_count, 3);
        let first = RuleEntry::decode(
            &payload[RuleSetRequest::SIZE..RuleSetRequest::SIZE + RuleEntry::SIZE],
        )
        .expect("first");
        assert_eq!(first.rule_id, 22);
        assert_eq!(first.flags & rule_flags::NETWORK_IP, rule_flags::NETWORK_IP);
        assert_eq!(first.flags & rule_flags::NETWORK_PORT, 0);
        let second = RuleEntry::decode(
            &payload[RuleSetRequest::SIZE + RuleEntry::SIZE
                ..RuleSetRequest::SIZE + 2 * RuleEntry::SIZE],
        )
        .expect("second");
        assert_eq!(second.rule_id, 21);
        assert_eq!(second.flags & rule_flags::NETWORK_PORT, rule_flags::NETWORK_PORT);
        assert_eq!(second.access_mask, network_op::SEND);

        let path = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
        let hit = snapshot
            .evaluate_network(42, 0, path, "10.0.0.1", "18082", network_op::SEND)
            .expect("send block");
        assert_eq!(hit.rule_id, 21);
        assert!(hit.blocks());
        assert!(snapshot
            .evaluate_network(42, 0, path, "10.0.0.1", "18082", network_op::RECV)
            .is_none());
        let audit = snapshot
            .evaluate_network(42, 0, "", "127.0.0.1", "443", network_op::RECV)
            .expect("recv audit");
        assert_eq!(audit.rule_id, 22);
        assert_eq!(audit.action, AUDIT);
        assert_eq!(audit.decision, event_decision::AUDITED);
        let all_hit = snapshot
            .evaluate_network(42, 0, "", "10.0.0.2", "18083", network_op::RECV)
            .expect("all-direction block");
        assert_eq!(all_hit.rule_id, 23);
        assert!(all_hit.blocks());
    }

    #[test]
    fn network_rules_reject_invalid_field_and_direction_combinations() {
        let mut missing_target = RuleSpec::new(1, 0, rule_domain::NETWORK, BLOCK);
        missing_target.network_field = rule_network_field::PORT;
        assert!(RuleSnapshot::compile(&[missing_target]).is_err());

        let mut missing_field = RuleSpec::new(1, 0, rule_domain::NETWORK, BLOCK);
        missing_field.target_pattern = "18082".into();
        assert!(RuleSnapshot::compile(&[missing_field]).is_err());

        let mut both_directions = RuleSpec::new(1, 0, rule_domain::NETWORK, BLOCK);
        both_directions.target_pattern = "18082".into();
        both_directions.network_field = rule_network_field::PORT;
        both_directions.access_mask = network_op::ALL;
        assert!(RuleSnapshot::compile(&[both_directions]).is_err());

        let mut bad_direction = RuleSpec::new(1, 0, rule_domain::NETWORK, BLOCK);
        bad_direction.target_pattern = "18082".into();
        bad_direction.network_field = rule_network_field::PORT;
        bad_direction.access_mask = 0x4;
        assert!(RuleSnapshot::compile(&[bad_direction]).is_err());

        let mut bad_field = RuleSpec::new(1, 0, rule_domain::NETWORK, BLOCK);
        bad_field.target_pattern = "18082".into();
        bad_field.network_field = 9;
        assert!(RuleSnapshot::compile(&[bad_field]).is_err());

        let mut non_network_field = RuleSpec::new(1, 0, FILE_CREATE, BLOCK);
        non_network_field.network_field = rule_network_field::PORT;
        non_network_field.target_pattern = "18082".into();
        assert!(RuleSnapshot::compile(&[non_network_field]).is_err());
    }

    #[test]
    fn snapshot_rejects_invalid_rules() {
        let mut duplicate = sample_rules();
        duplicate[1].rule_id = duplicate[0].rule_id;
        assert!(RuleSnapshot::compile(&duplicate).is_err());

        let mut bad_strip = RuleSpec::new(1, 0, FILE_CREATE, STRIP_ACCESS);
        bad_strip.strip_mask = 1;
        assert!(RuleSnapshot::compile(&[bad_strip]).is_err());

        let mut bad_domain = RuleSpec::new(1, 0, 99, AUDIT);
        bad_domain.subject_pattern = "*".into();
        assert!(RuleSnapshot::compile(&[bad_domain]).is_err());

        let mut long = RuleSpec::new(1, 0, FILE_CREATE, BLOCK);
        long.subject_pattern = "x".repeat(MAX_RULE_STRING_UNITS as usize + 1);
        assert!(RuleSnapshot::compile(&[long]).is_err());
    }

    #[test]
    fn event_batch_parser_roundtrips_and_rejects_malformed_payloads() {
        let mut payload = vec![0u8; EventPullResponse::SIZE];
        let header = EventPullResponse {
            flags: 0,
            count: 1,
            dropped_count: 3,
            total_events: 9,
            next_sequence: 10,
            coalesced_count: 4,
        };
        assert!(header.encode(&mut payload[..EventPullResponse::SIZE]));
        let record = EventRecordHeader {
            sequence: 9,
            timestamp: 1234,
            rule_id: 7,
            domain: FILE_CREATE,
            action: BLOCK,
            decision: event_decision::BLOCKED,
            pid: 42,
            tid: 43,
            access: 0x1,
            path_units: 5,
            detail_units: 2,
        };
        let mut record_bytes = [0u8; EventRecordHeader::SIZE];
        assert!(record.encode(&mut record_bytes));
        payload.extend_from_slice(&record_bytes);
        for unit in "a.txt".encode_utf16() {
            payload.extend_from_slice(&unit.to_le_bytes());
        }
        for unit in "ok".encode_utf16() {
            payload.extend_from_slice(&unit.to_le_bytes());
        }
        let batch = parse_event_batch(&payload).expect("parse batch");
        assert_eq!(batch.dropped_count, 3);
        assert_eq!(batch.coalesced_count, 4);
        assert_eq!(batch.events.len(), 1);
        assert_eq!(batch.events[0].path, "a.txt");
        assert_eq!(batch.events[0].detail, "ok");

        let mut trailing = payload.clone();
        trailing.push(0);
        assert!(parse_event_batch(&trailing).is_err());
        assert!(parse_event_batch(&payload[..payload.len() - 1]).is_err());
    }
}
