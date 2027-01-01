//! `pqkeygen-tee`: rents a confidential machine in the operator's own Google project, carries locked files between a USB
//! stick and a bucket, and deletes everything at the end. It never sees a mnemonic, a password or an open secret.

mod cloud;
mod flow;
mod gcloud;
mod image;
mod screens;
mod state;
mod stick;
mod ui;
mod web;
mod wsl;

use std::path::PathBuf;

use pqkeygen_tee::attest::{Attestation, ConfidentialSpace, Release};

const HELP: &str = "\
pqkeygen-tee makes validator keys on a rented machine at Google.
For Ethereum devnets and testnets, not for mainnet.

Type pqkeygen-tee without anything behind it. It starts a run, or goes on with
the one that is there.

  --version        show the version
  --stick FOLDER   the folder of the PUBLIC stick, if pqkeygen-tee does not find it";

/// The check of this release, and the hash of the image that it rents a machine for. There is none until release.json has one.
fn release() -> (Box<dyn Attestation>, Option<String>) {
    // A test has a root of its own.
    #[cfg(debug_assertions)]
    if let Some(root) = std::env::var_os("PQKEYGEN_TEE_TEST_ROOT") {
        let der = std::fs::read(root).expect("the root of the test");
        let digest = format!("sha256:{}", "1".repeat(64));
        let release = Release { image_digests: vec![digest.clone()], ..Release::this() };
        let check = ConfidentialSpace::test(pqkeygen_tee::attest::Root::test(der), release);
        // The image of the test, which its machine does not run.
        let image = std::env::var("PQKEYGEN_TEE_TEST_IMAGE").unwrap_or(digest);
        return (Box::new(check), Some(image));
    }
    (Box::new(ConfidentialSpace::new()), Release::this().image_digests.pop())
}

fn run() -> Result<(), String> {
    let home = PathBuf::from(std::env::var_os("HOME").filter(|h| !h.is_empty()).ok_or("HOME is not set")?);
    let home = home.join("pqkeygen-tee");
    std::fs::create_dir_all(&home).map_err(|e| format!("{}: {e}", home.display()))?;
    let lock = std::fs::File::create(home.join("lock")).map_err(|e| format!("{}: {e}", home.display()))?;
    if lock.try_lock().is_err() {
        return Err("pqkeygen-tee is open in another window. Use that one.".into());
    }
    let run = state::read(&home)?;
    let (check, image) = release();
    let ui = ui::Ui::new();
    let g = gcloud::Gcloud::new(&ui);
    let app = flow::App { ui: &ui, g: &g, home, check, image, run: run.into(), chosen: Default::default() };
    app.go()
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [] => {}
        ["--stick", path] => {
            if let Err(e) = stick::name(path) {
                eprintln!("{e}");
                std::process::exit(2);
            }
        }
        ["--version" | "-V"] => return println!("pqkeygen-tee {}", env!("CARGO_PKG_VERSION")),
        ["--help" | "-h"] => {
            println!("{HELP}");
            if release().1.is_none() {
                println!("\n{}", screens::NO_IMAGE);
            }
            return;
        }
        _ => {
            eprintln!("{HELP}");
            std::process::exit(2);
        }
    }
    if let Err(e) = run() {
        if !e.is_empty() {
            eprintln!("{}", e.chars().map(|c| if c.is_control() { '?' } else { c }).collect::<String>());
        }
        std::process::exit(1);
    }
}
