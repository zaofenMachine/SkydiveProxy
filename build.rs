use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let wd_x64 = manifest_dir
        .join("third_party")
        .join("windivert")
        .join("WinDivert-2.2.2-A")
        .join("x64");

    println!("cargo:rustc-link-search=native={}", wd_x64.display());
    println!("cargo:rustc-link-lib=dylib=WinDivert");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed={}", wd_x64.join("WinDivert.lib").display());

    // Copy WinDivert.dll and WinDivert64.sys to the target profile dir, deps dir,
    // and OUT_DIR so both `target/<profile>/skydive-proxy.exe` and `cargo test` binaries find them.
    if let Ok(out_dir) = env::var("OUT_DIR") {
        let out_path = PathBuf::from(out_dir);
        let mut dest_dirs = vec![out_path.clone()];
        if let Some(profile_dir) = out_path.ancestors().nth(3) {
            dest_dirs.push(profile_dir.to_path_buf());
            let deps_dir = profile_dir.join("deps");
            if deps_dir.exists() {
                dest_dirs.push(deps_dir);
            }
        }
        // Also check Cargo's target/<profile> directly relative to manifest_dir
        if let Ok(profile) = env::var("PROFILE") {
            let direct_profile = manifest_dir.join("target").join(&profile);
            if direct_profile.exists() {
                dest_dirs.push(direct_profile.clone());
                let deps = direct_profile.join("deps");
                if deps.exists() {
                    dest_dirs.push(deps);
                }
            }
        }
        for dst_dir in dest_dirs {
            for file in ["WinDivert.dll", "WinDivert64.sys"] {
                let src = wd_x64.join(file);
                let dst = dst_dir.join(file);
                if src.exists() {
                    let _ = fs::copy(&src, &dst);
                }
            }
        }
    }
}
