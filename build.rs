use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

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
