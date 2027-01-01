use std::error::Error;
use std::fs;
use std::path::PathBuf;

#[allow(dead_code)]
mod kernel_offsets_manifest {
    include!("../build_support/kernel_offsets_manifest.rs");
}

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo:rerun-if-changed=c_shim/seh_shim.c");
    println!("cargo:rerun-if-changed=../build_support/kernel_offsets_manifest.rs");
    println!("cargo:rerun-if-changed=../assets/data/kernel-offsets/slots.def");
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR")?);
    let source = fs::read_to_string(
        manifest_dir.join("../assets/data/kernel-offsets/slots.def"),
    )?;
    let generated = kernel_offsets_manifest::render_driver_manifest(&source)
        .map_err(|error| format!("kernel offset manifest generation failed: {error}"))?;
    let out_dir = PathBuf::from(std::env::var("OUT_DIR")?);
    fs::write(out_dir.join("offset_manifest_generated.rs"), generated)?;

    let config = wdk_build::Config::from_env_auto()?;
    config.configure_binary_build()?;
    println!("cargo:rustc-link-lib=static=fltMgr");
    // PsSetCreateProcessNotifyRoutineEx requires the driver image to be
    // linked with /INTEGRITYCHECK.
    println!("cargo:rustc-link-arg=/INTEGRITYCHECK");

    let mut shim = cc::Build::new();
    shim.file("c_shim/seh_shim.c")
        .flag("/GS-")
        .flag("/kernel")
        .warnings(false);
    for include in config.include_paths()? {
        shim.include(include);
    }
    for (key, value) in config.preprocessor_definitions() {
        shim.define(&key, value.as_deref());
    }
    shim.compile("osv_seh_shim");

    Ok(())
}
