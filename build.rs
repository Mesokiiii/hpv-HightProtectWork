use std::env;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=assets/win_admin.manifest");
    println!("cargo:rerun-if-changed=build.rs");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let profile = env::var("PROFILE").unwrap_or_default();

    if target_os == "windows" && target_env == "msvc" && profile == "release" {
        let manifest_dir = env::var("CARGO_MANIFEST_DIR")
            .expect("CARGO_MANIFEST_DIR must be set by Cargo");
        let manifest_path: PathBuf = PathBuf::from(manifest_dir)
            .join("assets")
            .join("win_admin.manifest");
        let manifest_str = manifest_path.display();

        for bin in ["hpwd", "hpw-setup-stub"] {
            println!("cargo:rustc-link-arg-bin={bin}=/MANIFEST:EMBED");
            println!("cargo:rustc-link-arg-bin={bin}=/MANIFESTUAC:NO");
            println!("cargo:rustc-link-arg-bin={bin}=/MANIFESTINPUT:{manifest_str}");
        }
    }
}
