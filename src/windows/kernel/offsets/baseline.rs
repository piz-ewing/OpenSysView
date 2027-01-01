//! Target-machine static baseline collection.
//!
//! Native implementation (Win32/registry/PE/RSDS/SHA-256), no PowerShell or
//! external command-line tools. The UI button in Settings -> Offline is gated
//! by driver connection (same privilege gate as the old offset-clear action)
//! and writes `baseline/manifest.json` plus `baseline/binaries/*`.

use super::manifest::{KernelModuleSpec, KERNEL_MODULES};
use crate::application::error::BackendError;
use opensysview_proto::offset_module;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::ffi::c_void;
use std::fs;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::ptr;
use std::slice;
use std::time::{SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Storage::FileSystem::{
    GetFileVersionInfoSizeW, GetFileVersionInfoW, VS_FIXEDFILEINFO, VerQueryValueW,
};

const BASELINE_SCHEMA_VERSION: u32 = 1;
const CURRENT_VERSION_KEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";

// `win32k.sys` is not an offset-table module (its shared session state is
// consumed through win32kfull), but collecting it lets us verify the exact
// `_W32K_USER_SESSION_STATE` allocation in the target build.
const AUX_WIN32K_MODULE_ID: u32 = offset_module::MAX + 1;
static AUX_WIN32K_MODULE: KernelModuleSpec = KernelModuleSpec {
    module_id: AUX_WIN32K_MODULE_ID,
    label: "win32k",
    file_name: "win32k.sys",
    relative_path: r"System32\win32k.sys",
    auto_resolve: false,
};

fn baseline_modules() -> impl Iterator<Item = &'static KernelModuleSpec> {
    KERNEL_MODULES
        .iter()
        .chain(std::iter::once(&AUX_WIN32K_MODULE))
}

#[derive(Serialize)]
struct BaselineManifest {
    schema_version: u32,
    collector: &'static str,
    collected_utc: String,
    os: BaselineOs,
    binary_directory: &'static str,
    binaries: Vec<BaselineBinary>,
    missing: Vec<String>,
}

#[derive(Serialize)]
struct BaselineOs {
    product_name: String,
    edition_id: String,
    display_version: String,
    release_id: String,
    build: u32,
    ubr: u32,
    build_full: String,
    build_lab: String,
    build_branch: String,
    installation_type: String,
    architecture: String,
    os_version: String,
    system_root: String,
}

#[derive(Serialize)]
struct BaselineBinary {
    module_id: u32,
    module: String,
    file_name: &'static str,
    relative_path: String,
    file_size: u64,
    last_write_utc: String,
    sha256: String,
    version: BaselineVersionInfo,
    fingerprint: BaselineFingerprint,
}

#[derive(Default, Serialize)]
struct BaselineVersionInfo {
    file_version: String,
    product_version: String,
    file_description: String,
    company_name: String,
    original_filename: String,
    internal_name: String,
    language: String,
}

#[derive(Serialize)]
struct BaselineFingerprint {
    machine: u16,
    number_of_sections: u16,
    size_of_image: u32,
    time_date_stamp: u32,
    check_sum: u32,
    pdb_guid: String,
    pdb_age: u32,
    pdb_name: String,
}

#[derive(Deserialize)]
struct BaselineManifestSummary {
    schema_version: u32,
    os: BaselineOsSummary,
    binaries: Vec<serde_json::Value>,
}

#[derive(Deserialize)]
struct BaselineOsSummary {
    build: u32,
    #[serde(default)]
    build_full: String,
}

pub(crate) fn baseline_dir() -> PathBuf {
    let base = std::env::current_exe()
        .ok()
        .and_then(|path| path.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("baseline")
}

fn registry_string(name: &str) -> String {
    crate::windows::kernel::system::registry_string(
        windows_registry::LOCAL_MACHINE,
        CURRENT_VERSION_KEY,
        name,
    )
    .unwrap_or_default()
}

fn registry_u32_value(name: &str) -> Option<u32> {
    crate::windows::kernel::system::registry_u32(
        windows_registry::LOCAL_MACHINE,
        CURRENT_VERSION_KEY,
        name,
    )
}

fn system_root() -> PathBuf {
    std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("windir"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
}

fn collect_os_info(root: &Path) -> BaselineOs {
    let version = windows_version::OsVersion::current();
    let mut build = registry_string("CurrentBuildNumber")
        .trim()
        .parse::<u32>()
        .unwrap_or(0);
    if build == 0 {
        build = registry_string("CurrentBuild")
            .trim()
            .parse::<u32>()
            .unwrap_or(0);
    }
    if build == 0 {
        build = version.build;
    }
    let ubr = registry_u32_value("UBR").unwrap_or_else(windows_version::revision);
    let build_full = if ubr > 0 {
        format!("{build}.{ubr}")
    } else {
        build.to_string()
    };
    let architecture = std::env::var("PROCESSOR_ARCHITEW6432")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .or_else(|| {
            std::env::var("PROCESSOR_ARCHITECTURE")
                .ok()
                .filter(|value| !value.trim().is_empty())
        })
        .unwrap_or_else(|| "AMD64".into());
    BaselineOs {
        product_name: registry_string("ProductName"),
        edition_id: registry_string("EditionID"),
        display_version: registry_string("DisplayVersion"),
        release_id: registry_string("ReleaseId"),
        build,
        ubr,
        build_full,
        build_lab: registry_string("BuildLabEx"),
        build_branch: registry_string("BuildBranch"),
        installation_type: registry_string("InstallationType"),
        architecture,
        os_version: format!(
            "Microsoft Windows NT {}.{}.{}.0",
            version.major, version.minor, build
        ),
        system_root: root.to_string_lossy().into_owned(),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn format_utc(time: SystemTime) -> String {
    let duration = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    let millis = i64::try_from(duration.as_millis()).unwrap_or(i64::MAX);
    let timestamp =
        jiff::Timestamp::from_millisecond(millis).unwrap_or(jiff::Timestamp::UNIX_EPOCH);
    timestamp.strftime("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()
}

fn read_version_info(path: &Path) -> BaselineVersionInfo {
    unsafe {
        let wpath = crate::windows::wide(path.as_os_str());
        let size = GetFileVersionInfoSizeW(wpath.as_ptr(), ptr::null_mut());
        if size == 0 {
            return BaselineVersionInfo::default();
        }
        let mut data = vec![0u64; (size as usize).div_ceil(size_of::<u64>()).max(1)];
        if GetFileVersionInfoW(wpath.as_ptr(), 0, size, data.as_mut_ptr().cast()) == 0 {
            return BaselineVersionInfo::default();
        }
        let block = data.as_ptr().cast::<c_void>();
        let mut info = BaselineVersionInfo::default();
        let mut ptr_buf: *mut c_void = ptr::null_mut();
        let mut len = 0u32;
        let root = crate::windows::wide("\\");
        if VerQueryValueW(block, root.as_ptr(), &mut ptr_buf, &mut len) != 0
            && !ptr_buf.is_null()
            && (len as usize) >= size_of::<VS_FIXEDFILEINFO>()
        {
            let fixed = ptr::read_unaligned(ptr_buf as *const VS_FIXEDFILEINFO);
            info.file_version = format!(
                "{}.{}.{}.{}",
                fixed.dwFileVersionMS >> 16,
                fixed.dwFileVersionMS & 0xFFFF,
                fixed.dwFileVersionLS >> 16,
                fixed.dwFileVersionLS & 0xFFFF
            );
            info.product_version = format!(
                "{}.{}.{}.{}",
                fixed.dwProductVersionMS >> 16,
                fixed.dwProductVersionMS & 0xFFFF,
                fixed.dwProductVersionLS >> 16,
                fixed.dwProductVersionLS & 0xFFFF
            );
        }
        let trans_key = crate::windows::wide("\\VarFileInfo\\Translation");
        let mut trans_ptr: *mut c_void = ptr::null_mut();
        let mut trans_len = 0u32;
        let mut pairs: Vec<(u16, u16)> = Vec::new();
        if VerQueryValueW(
            block,
            trans_key.as_ptr(),
            &mut trans_ptr,
            &mut trans_len,
        ) != 0
            && !trans_ptr.is_null()
            && trans_len >= 4
        {
            let count = (trans_len / 4) as usize;
            let values = trans_ptr as *const u16;
            for index in 0..count {
                let lang = *values.add(index * 2);
                let codepage = *values.add(index * 2 + 1);
                pairs.push((lang, codepage));
            }
        }
        if let Some((lang, codepage)) = pairs.first().copied() {
            info.language = format!("{lang:04X}{codepage:04X}");
        }
        for pair in [
            (0x0409u16, 0x04B0u16),
            (0x0409, 0x04E4),
            (0x0000, 0x04B0),
            (0x0000, 0x04E4),
        ] {
            if !pairs.contains(&pair) {
                pairs.push(pair);
            }
        }
        let query = |lang: u16, codepage: u16, key: &str| -> String {
            let sub = crate::windows::wide(format!(
                "\\StringFileInfo\\{lang:04X}{codepage:04X}\\{key}"
            ));
            let mut value_ptr: *mut c_void = ptr::null_mut();
            let mut value_len = 0u32;
            if VerQueryValueW(block, sub.as_ptr(), &mut value_ptr, &mut value_len) == 0
                || value_ptr.is_null()
                || value_len == 0
            {
                return String::new();
            }
            let units = slice::from_raw_parts(value_ptr as *const u16, value_len as usize);
            crate::windows::decode_wide_units(units)
        };
        for (lang, codepage) in pairs {
            if info.file_description.is_empty() {
                info.file_description = query(lang, codepage, "FileDescription");
            }
            if info.company_name.is_empty() {
                info.company_name = query(lang, codepage, "CompanyName");
            }
            if info.original_filename.is_empty() {
                info.original_filename = query(lang, codepage, "OriginalFilename");
            }
            if info.internal_name.is_empty() {
                info.internal_name = query(lang, codepage, "InternalName");
            }
            if !info.file_description.is_empty()
                && !info.company_name.is_empty()
                && !info.original_filename.is_empty()
                && !info.internal_name.is_empty()
            {
                break;
            }
        }
        info
    }
}

fn read_pe_fingerprint(bytes: &[u8]) -> Result<BaselineFingerprint, String> {
    let pe = goblin::pe::PE::parse(bytes).map_err(|error| format!("解析 PE 失败：{error}"))?;
    let optional = pe
        .header
        .optional_header
        .as_ref()
        .ok_or_else(|| "缺少 PE 可选头".to_string())?;
    let mut pdb_guid = String::new();
    let mut pdb_age = 0u32;
    let mut pdb_name = String::new();
    if let Some(debug) = pe
        .debug_data
        .as_ref()
        .and_then(|data| data.codeview_pdb70_debug_info.as_ref())
    {
        pdb_guid = hex::encode_upper(debug.signature);
        pdb_age = debug.age;
        let raw_name = String::from_utf8_lossy(debug.filename);
        let trimmed = raw_name.trim_end_matches('\0').trim();
        pdb_name = trimmed
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or(trimmed)
            .to_owned();
    }
    Ok(BaselineFingerprint {
        machine: pe.header.coff_header.machine,
        number_of_sections: pe.header.coff_header.number_of_sections,
        size_of_image: optional.windows_fields.size_of_image,
        time_date_stamp: pe.header.coff_header.time_date_stamp,
        check_sum: optional.windows_fields.check_sum,
        pdb_guid,
        pdb_age,
        pdb_name,
    })
}

fn summarize_manifest(bytes: &[u8]) -> Result<String, BackendError> {
    let manifest: BaselineManifestSummary = serde_json::from_slice(bytes)
        .map_err(|error| BackendError::Parse(format!("baseline manifest.json: {error}")))?;
    if manifest.schema_version != BASELINE_SCHEMA_VERSION {
        return Err(BackendError::Parse(format!(
            "unsupported baseline manifest schema: {}",
            manifest.schema_version
        )));
    }
    if manifest.os.build == 0 {
        return Err(BackendError::Parse(
            "baseline manifest is missing OS build".into(),
        ));
    }
    let build = if manifest.os.build_full.trim().is_empty() {
        manifest.os.build.to_string()
    } else {
        manifest.os.build_full.trim().to_owned()
    };
    Ok(cpui::t!(
        "baseline_collected_summary",
        build = build,
        modules = manifest.binaries.len()
    )
    .to_string())
}

pub(crate) fn collect_baseline(output_dir: &Path) -> Result<String, BackendError> {
    let binary_dir = output_dir.join("binaries");
    fs::create_dir_all(&binary_dir)
        .map_err(|error| BackendError::io("create baseline directory", error))?;
    let root = system_root();
    let os = collect_os_info(&root);
    let mut binaries = Vec::with_capacity(KERNEL_MODULES.len() + 1);
    let mut missing = Vec::new();
    for spec in baseline_modules() {
        let source_path = root.join(spec.relative_path);
        if !source_path.is_file() {
            missing.push(spec.label.to_owned());
            continue;
        }
        let bytes = fs::read(&source_path)
            .map_err(|error| BackendError::io("read baseline module", error))?;
        let metadata = fs::metadata(&source_path)
            .map_err(|error| BackendError::io("read baseline module metadata", error))?;
        let fingerprint = read_pe_fingerprint(&bytes)
            .map_err(|error| BackendError::Parse(format!("{}: {error}", spec.file_name)))?;
        let version = read_version_info(&source_path);
        let destination = binary_dir.join(spec.file_name);
        crate::services::atomic_file::atomic_write(&destination, &bytes)
            .map_err(|error| BackendError::io("write baseline module", error))?;
        binaries.push(BaselineBinary {
            module_id: spec.module_id,
            module: spec.label.to_owned(),
            file_name: spec.file_name,
            relative_path: format!("binaries/{}", spec.file_name),
            file_size: metadata.len(),
            last_write_utc: metadata
                .modified()
                .map(format_utc)
                .unwrap_or_default(),
            sha256: sha256_hex(&bytes),
            version,
            fingerprint,
        });
    }
    let manifest = BaselineManifest {
        schema_version: BASELINE_SCHEMA_VERSION,
        collector: "OpenSysView native",
        collected_utc: format_utc(SystemTime::now()),
        os,
        binary_directory: "binaries",
        binaries,
        missing: missing.clone(),
    };
    let json = serde_json::to_vec_pretty(&manifest)
        .map_err(|error| BackendError::Parse(format!("serialize baseline manifest: {error}")))?;
    let manifest_path = output_dir.join("manifest.json");
    crate::services::atomic_file::atomic_write(&manifest_path, &json)
        .map_err(|error| BackendError::io("write baseline manifest", error))?;
    let summary = summarize_manifest(&json)?;
    if !missing.is_empty() {
        return Err(BackendError::Other(format!(
            "baseline incomplete, missing modules: {} (manifest written to {})",
            missing.join(", "),
            manifest_path.display()
        )));
    }
    let message = cpui::t!(
        "baseline_output_directory",
        summary = summary,
        path = output_dir.display().to_string()
    )
    .to_string();
    log::info!("{message}");
    Ok(message)
}

pub(crate) fn collect_default_baseline() -> Result<String, BackendError> {
    collect_baseline(&baseline_dir())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn baseline_manifest_summary_requires_supported_schema_and_build() {
        let manifest = r#"{
            "schema_version": 1,
            "os": { "build": 26300, "build_full": "26300.9974" },
            "binaries": [{ "module": "ntoskrnl" }]
        }"#;
        let summary = summarize_manifest(manifest.as_bytes()).expect("valid summary");
        assert_eq!(summary, "baseline_collected_summary");

        let bad_schema = r#"{
            "schema_version": 2,
            "os": { "build": 26300, "build_full": "26300.9974" },
            "binaries": []
        }"#;
        assert!(summarize_manifest(bad_schema.as_bytes()).is_err());

        let zero_build = r#"{
            "schema_version": 1,
            "os": { "build": 0, "build_full": "" },
            "binaries": []
        }"#;
        assert!(summarize_manifest(zero_build.as_bytes()).is_err());
    }

    #[test]
    fn baseline_helpers_format_utc_and_sha256() {
        use std::time::Duration;
        assert_eq!(format_utc(UNIX_EPOCH), "1970-01-01T00:00:00.000Z");
        assert_eq!(
            format_utc(UNIX_EPOCH + Duration::from_millis(946_684_800_123)),
            "2000-01-01T00:00:00.123Z"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn baseline_module_list_includes_ci_and_matches_shared_specs() {
        let labels: Vec<&str> = baseline_modules().map(|spec| spec.label).collect();
        assert_eq!(labels.len(), super::super::manifest::KERNEL_MODULES.len() + 1);
        assert!(labels.contains(&"ci"));
        let ci = baseline_modules()
            .find(|spec| spec.module_id == offset_module::CI)
            .expect("ci.dll baseline spec");
        assert_eq!(ci.file_name, "ci.dll");
        assert!(ci.relative_path.ends_with("ci.dll"));
        assert!(baseline_modules().any(|spec| spec.label == "win32k"));
    }

    #[test]
    fn baseline_manifest_omits_hostname_and_source_path() {
        let manifest = BaselineManifest {
            schema_version: BASELINE_SCHEMA_VERSION,
            collector: "OpenSysView native",
            collected_utc: "1970-01-01T00:00:00.000Z".into(),
            os: BaselineOs {
                product_name: String::new(),
                edition_id: String::new(),
                display_version: String::new(),
                release_id: String::new(),
                build: 26300,
                ubr: 0,
                build_full: "26300".into(),
                build_lab: String::new(),
                build_branch: String::new(),
                installation_type: String::new(),
                architecture: "AMD64".into(),
                os_version: String::new(),
                system_root: String::new(),
            },
            binary_directory: "binaries",
            binaries: vec![BaselineBinary {
                module_id: offset_module::NTOSKRNL,
                module: "ntoskrnl".into(),
                file_name: "ntoskrnl.exe",
                relative_path: "binaries/ntoskrnl.exe".into(),
                file_size: 0,
                last_write_utc: String::new(),
                sha256: String::new(),
                version: BaselineVersionInfo::default(),
                fingerprint: BaselineFingerprint {
                    machine: 0,
                    number_of_sections: 0,
                    size_of_image: 0,
                    time_date_stamp: 0,
                    check_sum: 0,
                    pdb_guid: String::new(),
                    pdb_age: 0,
                    pdb_name: String::new(),
                },
            }],
            missing: Vec::new(),
        };
        let json = serde_json::to_string(&manifest).expect("serialize manifest");
        assert!(!json.contains("hostname"));
        assert!(!json.contains("source_path"));
        assert!(!json.contains("COMPUTERNAME"));
        let _ = summarize_manifest(json.as_bytes()).expect("summary");
    }

    #[test]
    #[ignore = "reads the live Windows kernel binaries and writes a temporary baseline"]
    fn baseline_collection_smoke_writes_manifest() {
        let temp = tempfile::tempdir().expect("tempdir");
        let summary = collect_baseline(temp.path()).expect("collect baseline");
        assert!(summary.contains("baseline_output_directory"));
        let manifest = fs::read(temp.path().join("manifest.json")).expect("manifest");
        let value: serde_json::Value = serde_json::from_slice(&manifest).expect("manifest json");
        assert_eq!(value["schema_version"], 1);
        assert_eq!(value["binaries"].as_array().map(Vec::len), Some(9));
        assert_eq!(value["missing"].as_array().map(Vec::len), Some(0));
        assert!(value.get("hostname").is_none());
        assert!(value["binaries"]
            .as_array()
            .expect("binaries")
            .iter()
            .all(|binary| binary.get("source_path").is_none()));
        let ci = value["binaries"]
            .as_array()
            .expect("binaries")
            .iter()
            .find(|binary| binary["module"] == "ci")
            .expect("ci.dll collected");
        assert_eq!(ci["file_name"], "ci.dll");
        let win32k = value["binaries"]
            .as_array()
            .expect("binaries")
            .iter()
            .find(|binary| binary["module"] == "win32k")
            .expect("win32k.sys collected");
        assert_eq!(win32k["file_name"], "win32k.sys");
        assert!(!win32k["fingerprint"]["pdb_guid"]
            .as_str()
            .unwrap_or_default()
            .is_empty());
        assert!(!value["os"]["build_full"]
            .as_str()
            .unwrap_or_default()
            .is_empty());
        let ntoskrnl = &value["binaries"][0];
        assert_eq!(ntoskrnl["module"], "ntoskrnl");
        assert!(!ntoskrnl["version"]["file_version"]
            .as_str()
            .unwrap_or_default()
            .is_empty());
        let copied = fs::read(temp.path().join("binaries").join("ntoskrnl.exe"))
            .expect("copied ntoskrnl");
        assert_eq!(ntoskrnl["file_size"].as_u64(), Some(copied.len() as u64));
        assert_eq!(
            ntoskrnl["sha256"].as_str(),
            Some(sha256_hex(&copied).as_str())
        );
        assert!(!ntoskrnl["fingerprint"]["pdb_guid"]
            .as_str()
            .unwrap_or_default()
            .is_empty());
        if value["os"]["build_full"].as_str() == Some("26300.9974") {
            for binary in value["binaries"].as_array().expect("binaries") {
                let module_id = binary["module_id"].as_u64().unwrap_or(0) as u32;
                let Some(expected) =
                    super::super::builtin::baseline_fingerprint(module_id, 26300)
                else {
                    continue;
                };
                let fingerprint = &binary["fingerprint"];
                assert_eq!(
                    fingerprint["size_of_image"].as_u64().unwrap_or(0) as u32,
                    expected.size_of_image
                );
                assert_eq!(
                    fingerprint["time_date_stamp"].as_u64().unwrap_or(0) as u32,
                    expected.time_date_stamp
                );
                assert_eq!(
                    fingerprint["check_sum"].as_u64().unwrap_or(0) as u32,
                    expected.check_sum
                );
                assert_eq!(
                    fingerprint["pdb_age"].as_u64().unwrap_or(0) as u32,
                    expected.pdb_age
                );
                let mut guid = String::new();
                for byte in expected.pdb_guid {
                    use std::fmt::Write as _;
                    let _ = write!(guid, "{byte:02X}");
                }
                assert_eq!(fingerprint["pdb_guid"].as_str(), Some(guid.as_str()));
                let pdb_len = expected.pdb_name_len as usize;
                let pdb_name = std::str::from_utf8(&expected.pdb_name[..pdb_len])
                    .expect("pdb name utf8");
                assert_eq!(fingerprint["pdb_name"].as_str(), Some(pdb_name));
            }
        }
    }
}
