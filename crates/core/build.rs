//! Records which leanVM the core links, for the manifest: the vendored copy in third_party/leanvm, as its upstream
//! commit plus the patches applied to it (third_party/leanvm/UPSTREAM, which ci/check-leanvm-vendor.sh checks).

use std::path::Path;

fn main() {
    let manifest = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    let upstream = Path::new(&manifest).join("../../third_party/leanvm/UPSTREAM");
    println!("cargo:rerun-if-changed={}", upstream.display());
    let text = std::fs::read_to_string(&upstream).unwrap_or_else(|e| panic!("{}: {e}", upstream.display()));
    let field = |k: &str| text.lines().find_map(|l| l.strip_prefix(k)?.strip_prefix('=')).unwrap_or_default().trim();
    let (url, rev) = (field("url"), field("rev"));
    assert!(rev.len() == 40, "{}: rev must be a full commit hash", upstream.display());
    // patches/leanvm-expose-subtrees.patch is named "expose-subtrees".
    let patches: Vec<&str> = field("patches")
        .split_whitespace()
        .map(|p| p.rsplit('/').next().unwrap().trim_start_matches("leanvm-").trim_end_matches(".patch"))
        .collect();
    let mut describe = format!("{}@{}", url.trim_start_matches("https://").trim_end_matches(".git"), &rev[..12]);
    if !patches.is_empty() {
        describe += &format!(" patched ({})", patches.join(", "));
    }
    println!("cargo:rustc-env=PQKEYGEN_LEANVM_DESCRIBE={describe}");
    println!("cargo:rustc-env=PQKEYGEN_LEANVM_COMMIT={rev}");
}
