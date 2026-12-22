use std::{env, path::PathBuf, process::Command};

fn main() {
    let src = "bpf/sockscope.bpf.c";
    println!("cargo:rerun-if-changed={src}");
    println!("cargo:rerun-if-env-changed=CLANG");

    let out = PathBuf::from(env::var("OUT_DIR").unwrap()).join("sockscope.bpf.o");
    let clang = env::var("CLANG").unwrap_or_else(|_| "clang".into());
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap();

    let status = Command::new(&clang)
        .args(["-O2", "-g", "-Wall", "-target", "bpf", "-mcpu=v3"])
        // Debian and Ubuntu keep <asm/types.h> in a per-architecture directory.
        .arg(format!("-I/usr/include/{arch}-linux-gnu"))
        .args(["-c", src, "-o"])
        .arg(&out)
        .status()
        .unwrap_or_else(|e| {
            panic!("could not run {clang}: {e}. Install clang and libbpf headers.")
        });
    assert!(status.success(), "clang failed to compile {src}");
}
