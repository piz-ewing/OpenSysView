//! PE 壳/结构检测：封装 `exec-pe-analysis` / `exec-pe-core`，只保留与脱壳/结构异常相关的发现项。
use crate::application::error::{AppError, BackendError, BackgroundError};
use crate::services::background::CancelToken;
use exec_pe_analysis::{PeDetection, PeDetectionKind};
use exec_pe_core::{PeFile, PeSection};
use std::collections::HashSet;
use std::io::Read;
use std::path::Path;

const INCLUDED_MITRE_IDS: &[&str] = &["T1027.002", "T1027", "T1027.009", "T1055.005"];
/// 大于该值的文件不进行内存中的 PE 结构分析，避免整文件读入造成内存峰值。
pub const MAX_PE_ANALYSIS_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeFindingKind {
    Packed,
    Structural,
    Overlay,
    TlsCallback,
    DotNet,
    Other,
}

impl PeFindingKind {
    pub fn label_key(self) -> &'static str {
        match self {
            Self::Packed => "pe_detect_packed",
            Self::Structural => "pe_detect_structural",
            Self::Overlay => "pe_detect_overlay",
            Self::TlsCallback => "pe_detect_tls",
            Self::DotNet => "pe_detect_dotnet",
            Self::Other => "pe_detect_other",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeFinding {
    pub kind: PeFindingKind,
    pub mitre_technique_id: String,
    pub description: String,
    pub evidence: Vec<String>,
}

#[derive(Debug)]
pub struct PeAnalysisReport {
    pub path: String,
    pub findings: Vec<PeFinding>,
}

fn finding_kind(kind: PeDetectionKind) -> PeFindingKind {
    match kind {
        PeDetectionKind::PackedExecutable => PeFindingKind::Packed,
        PeDetectionKind::PeStructuralAnomaly => PeFindingKind::Structural,
        PeDetectionKind::OverlayDetected => PeFindingKind::Overlay,
        PeDetectionKind::TlsCallbackPresent => PeFindingKind::TlsCallback,
        PeDetectionKind::DotNetAnomaly => PeFindingKind::DotNet,
        _ => PeFindingKind::Other,
    }
}

fn collect_findings(detections: Vec<PeDetection>) -> Vec<PeFinding> {
    let mut seen = HashSet::new();
    let mut findings = Vec::new();
    for detection in detections {
        if !INCLUDED_MITRE_IDS.contains(&detection.mitre_technique_id) {
            continue;
        }
        if !seen.insert(detection.description.clone()) {
            continue;
        }
        findings.push(PeFinding {
            kind: finding_kind(detection.kind),
            mitre_technique_id: detection.mitre_technique_id.to_owned(),
            description: detection.description,
            evidence: detection.evidence,
        });
    }
    findings.sort_by(|left, right| {
        left.mitre_technique_id
            .cmp(&right.mitre_technique_id)
            .then_with(|| left.description.cmp(&right.description))
    });
    findings
}

fn shannon_entropy(data: &[u8]) -> f32 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for byte in data {
        counts[*byte as usize] += 1;
    }
    let len = data.len() as f32;
    let mut entropy = 0.0f32;
    for count in counts {
        if count > 0 {
            let probability = count as f32 / len;
            entropy -= probability * probability.log2();
        }
    }
    entropy
}

fn parse_pe_light(bytes: &[u8]) -> Result<PeFile, String> {
    let pe = goblin::pe::PE::parse(bytes).map_err(|error| error.to_string())?;
    let machine = pe.header.coff_header.machine;
    let compile_timestamp = pe.header.coff_header.time_date_stamp;
    let characteristics = pe.header.coff_header.characteristics;
    let (entry_point_rva, image_base, checksum) =
        if let Some(optional) = pe.header.optional_header.as_ref() {
            (
                optional.standard_fields.address_of_entry_point,
                optional.windows_fields.image_base,
                optional.windows_fields.check_sum,
            )
        } else {
            (0, 0, 0)
        };
    let sections = pe
        .sections
        .iter()
        .map(|section| {
            let name = String::from_utf8_lossy(&section.name)
                .trim_end_matches('\0')
                .to_string();
            let offset = section.pointer_to_raw_data as usize;
            let raw_size = section.size_of_raw_data;
            let data = bytes
                .get(offset..offset.saturating_add(raw_size as usize))
                .unwrap_or(&[]);
            PeSection {
                name,
                virtual_size: section.virtual_size,
                raw_size,
                virtual_address: section.virtual_address,
                entropy: shannon_entropy(data),
                is_executable: section.characteristics & 0x2000_0000 != 0,
                is_writable: section.characteristics & 0x8000_0000 != 0,
                is_readable: section.characteristics & 0x4000_0000 != 0,
            }
        })
        .collect();
    let last_section_end = pe
        .sections
        .iter()
        .filter(|section| section.size_of_raw_data > 0)
        .map(|section| u64::from(section.pointer_to_raw_data) + u64::from(section.size_of_raw_data))
        .max()
        .unwrap_or(0);
    let file_size = bytes.len() as u64;
    let (overlay_offset, overlay_size) = if last_section_end > 0 && file_size > last_section_end {
        (Some(last_section_end), Some(file_size - last_section_end))
    } else {
        (None, None)
    };
    Ok(PeFile {
        machine,
        compile_timestamp,
        is_dll: characteristics & 0x2000 != 0,
        is_exe: characteristics & 0x0002 != 0,
        entry_point_rva,
        image_base,
        checksum,
        is_dotnet: pe.clr_data.is_some(),
        tls_callback_count: pe.tls_data.as_ref().map_or(0, |tls| tls.callbacks.len()),
        has_reloc: pe.relocation_data.is_some(),
        is_signed: !pe.certificates.is_empty(),
        pdb_path: None,
        overlay_offset,
        overlay_size,
        rich_header: exec_pe_core::rich_header::parse_rich_header(bytes),
        imports: Vec::new(),
        exports: Vec::new(),
        sections,
        ascii_strings: Vec::new(),
        utf16_strings: Vec::new(),
        sha256: String::new(),
        size: bytes.len(),
    })
}

fn read_pe_bytes(path: &Path, cancel: &CancelToken) -> Result<Vec<u8>, AppError> {
    let metadata = std::fs::metadata(path).map_err(|error| AppError::io("stat PE file", error))?;
    if metadata.len() > MAX_PE_ANALYSIS_BYTES {
        return Err(AppError::backend_other(format!(
            "PE file size {} exceeds analysis limit {} bytes",
            metadata.len(),
            MAX_PE_ANALYSIS_BYTES
        )));
    }
    let mut file =
        std::fs::File::open(path).map_err(|error| AppError::io("open PE file", error))?;
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    let mut buffer = [0u8; 64 * 1024];
    loop {
        if cancel.is_cancelled() {
            return Err(AppError::Background(BackgroundError::Cancelled));
        }
        let read = file
            .read(&mut buffer)
            .map_err(|error| AppError::io("read PE file", error))?;
        if read == 0 {
            break;
        }
        bytes.extend_from_slice(&buffer[..read]);
        if bytes.len() as u64 > MAX_PE_ANALYSIS_BYTES {
            return Err(AppError::backend_other(format!(
                "PE file size exceeds analysis limit {MAX_PE_ANALYSIS_BYTES} bytes"
            )));
        }
    }
    Ok(bytes)
}

/// 解析磁盘 PE 并运行壳/结构相关检测器；不执行目标文件。
pub fn analyze_file(path: &Path, cancel: &CancelToken) -> Result<PeAnalysisReport, AppError> {
    if cancel.is_cancelled() {
        return Err(AppError::Background(BackgroundError::Cancelled));
    }
    let bytes = read_pe_bytes(path, cancel)?;
    if cancel.is_cancelled() {
        return Err(AppError::Background(BackgroundError::Cancelled));
    }
    let pe =
        parse_pe_light(&bytes).map_err(|error| AppError::Backend(BackendError::Parse(error)))?;
    if cancel.is_cancelled() {
        return Err(AppError::Background(BackgroundError::Cancelled));
    }
    let mut detections = Vec::new();
    detections.extend(exec_pe_analysis::detect_packed_pe(&pe));
    detections.extend(exec_pe_analysis::detect_pe_anomalies(&pe));
    detections.extend(exec_pe_analysis::detect_overlay(&pe));
    detections.extend(exec_pe_analysis::detect_tls_callbacks(&pe));
    detections.extend(exec_pe_analysis::detect_dotnet_anomalies(&pe));
    Ok(PeAnalysisReport {
        path: path.display().to_string(),
        findings: collect_findings(detections),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn detection(kind: PeDetectionKind, mitre: &'static str, description: &str) -> PeDetection {
        PeDetection {
            kind,
            mitre_technique_id: mitre,
            tactic: "defense-evasion",
            description: description.to_owned(),
            evidence: vec!["evidence".to_owned()],
        }
    }

    #[test]
    fn filters_to_packing_and_structure_techniques() {
        let findings = collect_findings(vec![
            detection(
                PeDetectionKind::PackedExecutable,
                "T1027.002",
                "Packed/protected section 'UPX0'",
            ),
            detection(
                PeDetectionKind::SuspiciousImport,
                "T1055",
                "Suspicious import VirtualAlloc",
            ),
            detection(
                PeDetectionKind::AvExclusionStrings,
                "T1562.001",
                "AV exclusion path",
            ),
            detection(
                PeDetectionKind::OverlayDetected,
                "T1027.009",
                "Overlay detected",
            ),
            detection(
                PeDetectionKind::TlsCallbackPresent,
                "T1055.005",
                "TLS callback present",
            ),
            detection(PeDetectionKind::PeStructuralAnomaly, "T1027", "W+X section"),
        ]);
        let mitre_ids: Vec<&str> = findings
            .iter()
            .map(|finding| finding.mitre_technique_id.as_str())
            .collect();
        assert_eq!(
            mitre_ids,
            vec!["T1027", "T1027.002", "T1027.009", "T1055.005"]
        );
        assert_eq!(findings[0].kind, PeFindingKind::Structural);
        assert_eq!(findings[1].kind, PeFindingKind::Packed);
        assert_eq!(findings[2].kind, PeFindingKind::Overlay);
        assert_eq!(findings[3].kind, PeFindingKind::TlsCallback);
    }

    #[test]
    fn removes_duplicate_descriptions() {
        let findings = collect_findings(vec![
            detection(PeDetectionKind::PackedExecutable, "T1027.002", "same"),
            detection(PeDetectionKind::PackedExecutable, "T1027.002", "same"),
        ]);
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn invalid_file_returns_parse_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("not-pe.bin");
        std::fs::write(&path, b"not a pe file").expect("write");
        let cancel = CancelToken::new();
        let error = analyze_file(&path, &cancel).expect_err("non-PE must fail");
        assert!(matches!(error, AppError::Backend(BackendError::Parse(_))));
    }

    #[test]
    fn cancelled_job_fails_before_parsing() {
        let cancel = CancelToken::new();
        cancel.cancel();
        let error = analyze_file(Path::new("missing.exe"), &cancel).expect_err("cancelled");
        assert!(matches!(
            error,
            AppError::Background(BackgroundError::Cancelled)
        ));
    }
    #[test]
    fn oversized_file_is_rejected_before_reading() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("huge.bin");
        let file = std::fs::File::create(&path).expect("create");
        file.set_len(MAX_PE_ANALYSIS_BYTES + 1).expect("set_len");
        let cancel = CancelToken::new();
        let error = analyze_file(&path, &cancel).expect_err("oversized must fail");
        assert!(matches!(error, AppError::Backend(BackendError::Other(_))));
    }
}
