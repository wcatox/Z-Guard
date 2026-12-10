use std::path::{Path, PathBuf};

/// Copy the vendored WinDivert DLL and driver next to every built binary.
fn main() {
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    let target_dir = out_dir
        .ancestors()
        .nth(3)
        .expect("target/<profile>")
        .to_path_buf();
    let assets = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../assets/windivert");

    for file in ["WinDivert.dll", "WinDivert64.sys"] {
        let source = assets.join(file);
        println!("cargo:rerun-if-changed={}", source.display());
        if !source.exists() {
            continue;
        }
        for dir in [
            target_dir.clone(),
            target_dir.join("deps"),
            target_dir.join("examples"),
        ] {
            if let Err(error) =
                std::fs::create_dir_all(&dir).and_then(|_| std::fs::copy(&source, dir.join(file)))
            {
                println!(
                    "cargo:warning=could not copy {file} to {}: {error}",
                    dir.display()
                );
            }
        }
    }
}
