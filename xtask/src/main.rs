use std::{path::Path, process::Command};

fn main() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let status = Command::new("node")
        .arg(root.join("tools/architecture/check.mjs"))
        .args(std::env::args_os().skip(1))
        .current_dir(root)
        .env_remove("RUSTC_BOOTSTRAP")
        .status();
    match status {
        Ok(status) => std::process::exit(status.code().unwrap_or(1)),
        Err(error) => {
            eprintln!("architecture setup failure: Node.js 22+ is required: {error}");
            std::process::exit(1);
        }
    }
}
