use std::env;
use std::fs;
use std::path::PathBuf;

#[allow(dead_code)]
mod kernel_offsets_manifest {
    include!("../../build_support/kernel_offsets_manifest.rs");
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let slots_path = manifest_dir.join("../../assets/data/kernel-offsets/slots.def");
    println!("cargo:rerun-if-changed={}", slots_path.display());
    println!("cargo:rerun-if-changed=../../build_support/kernel_offsets_manifest.rs");
    let slots = fs::read_to_string(&slots_path).expect("read slots.def");
    let generated =
        kernel_offsets_manifest::render_r3_manifest(&slots).expect("generate kernel manifest");
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    fs::write(out_dir.join("kernel_offsets_manifest.rs"), generated).unwrap();
}
