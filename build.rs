use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

#[allow(dead_code)]
mod kernel_offsets_manifest {
    include!("build_support/kernel_offsets_manifest.rs");
}

fn collect_assets(dir: &Path, root: &Path, out: &mut String) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            collect_assets(&path, root, out);
        } else if path.is_file() {
            let relative = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            let absolute = path.to_string_lossy().replace('\\', "\\\\");
            writeln!(out, "    ({relative:?}, include_bytes!(\"{absolute}\")),").unwrap();
        }
    }
}

fn main() {
    println!("cargo:rerun-if-changed=assets");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=build_support/kernel_offsets_manifest.rs");
    println!("cargo:rerun-if-changed=assets/data/kernel-offsets/slots.def");
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let assets = manifest_dir.join("assets");
    let mut entries = String::new();
    for relative in ["icon.ico", "icons"] {
        let path = assets.join(relative);
        if path.is_dir() {
            collect_assets(&path, &assets, &mut entries);
        } else if path.is_file() {
            let absolute = path.to_string_lossy().replace('\\', "\\\\");
            writeln!(
                entries,
                "    ({relative:?}, include_bytes!(\"{absolute}\")),"
            )
            .unwrap();
        }
    }
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    fs::write(
        out_dir.join("embedded_assets.rs"),
        format!("pub static EMBEDDED_ASSETS: &[(&str, &[u8])] = &[\n{entries}];\n"),
    )
    .unwrap();
    let offsets_def = fs::read_to_string(assets.join("data/kernel-offsets/slots.def"))
        .expect("read kernel offset manifest source");
    let offsets_manifest = kernel_offsets_manifest::render_r3_manifest(&offsets_def)
        .expect("generate R3 kernel offset manifest");
    fs::write(out_dir.join("kernel_offsets_manifest.rs"), offsets_manifest).unwrap();

    // Drop-in extensibility for new Windows builds: every
    // assets/data/kernel-offsets/*.json file is embedded automatically.
    let offsets_dir = assets.join("data/kernel-offsets");
    let mut snapshot_paths: Vec<PathBuf> = fs::read_dir(&offsets_dir)
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| {
            path.is_file()
                && path
                    .extension()
                    .is_some_and(|extension| extension.eq_ignore_ascii_case("json"))
        })
        .collect();
    snapshot_paths.sort();
    let mut snapshot_sources = String::from("const BUILTIN_SOURCES: &[BuiltinSource] = &[\n");
    for path in &snapshot_paths {
        let relative = path
            .strip_prefix(&manifest_dir)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        let absolute = path.to_string_lossy().replace('\\', "\\\\");
        writeln!(
            snapshot_sources,
            "    BuiltinSource {{ name: {relative:?}, text: include_str!(\"{absolute}\") }},"
        )
        .unwrap();
    }
    snapshot_sources.push_str("];\n");
    fs::write(out_dir.join("builtin_snapshots.rs"), snapshot_sources).unwrap();

    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let icon = assets
            .join("icon.ico")
            .to_string_lossy()
            .replace('\\', "\\\\");
        let version = env::var("CARGO_PKG_VERSION").unwrap();
        let parts: Vec<&str> = version.split('.').collect();
        let number = |index: usize| -> u32 {
            parts
                .get(index)
                .and_then(|part| part.parse().ok())
                .unwrap_or(0)
        };
        let version_tuple = format!("{},{},{},0", number(0), number(1), number(2));
        let rc = format!(
            r#"1 ICON "{icon}"
1 VERSIONINFO
FILEVERSION {version_tuple}
PRODUCTVERSION {version_tuple}
FILEFLAGSMASK 0x3fL
FILEFLAGS 0x0L
FILEOS 0x40004L
FILETYPE 0x1L
FILESUBTYPE 0x0L
BEGIN
    BLOCK "StringFileInfo"
    BEGIN
        BLOCK "040904b0"
        BEGIN
            VALUE "CompanyName", "OpenSysView"
            VALUE "FileDescription", "OpenSysView System Utility"
            VALUE "FileVersion", "{version}"
            VALUE "InternalName", "OpenSysView"
            VALUE "OriginalFilename", "OpenSysView.exe"
            VALUE "ProductName", "OpenSysView"
            VALUE "ProductVersion", "{version}"
        END
    END
    BLOCK "VarFileInfo"
    BEGIN
        VALUE "Translation", 0x409, 1200
    END
END
"#
        );
        let rc_path = out_dir.join("app.rc");
        fs::write(&rc_path, rc).unwrap();
        let _ = embed_resource::compile(&rc_path, embed_resource::NONE);
    }
}
