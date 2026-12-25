//! One Metal kernel variant, in its own process: compile it with the options in the environment
//! (`PQKEYGEN_METAL_ROTATE`, `_UNROLL`, `_RC`, `_TG`), then check it against leanVM: every node of a whole b=12 key, 8
//! nodes spread over a b=32 key and every VRF node of b=16. TEST SEED ONLY. macOS with feature metal.
//!
//!   PQKEYGEN_METAL_ROTATE=halves PQKEYGEN_METAL_UNROLL=full \
//!     cargo run --release -p pqkeygen-backend --features metal --example metal_check
//!
//! Prints `COMPILE OK` (with the compile time of the library and of each pipeline) or `COMPILE FAIL` (with the
//! error), then `CHECK PASS` or `CHECK FAIL` per check. Exit status: 0 pass, 3 compile failed, 1 wrong nodes.

#[cfg(all(feature = "metal", target_os = "macos"))]
fn main() {
    use pqkeygen_backend::SubtreeBackend;
    use pqkeygen_backend::conformance::{self, Outcome};
    use pqkeygen_backend::metal::{KernelOptions, Metal};

    let opts = KernelOptions::from_env().unwrap_or_else(|e| {
        println!("COMPILE FAIL bad options: {e}");
        std::process::exit(3)
    });
    let t = std::time::Instant::now();
    let mut gpu = Metal::open_with(None, opts).unwrap_or_else(|e| {
        println!("COMPILE FAIL after {:.1} s: {}: {e}", t.elapsed().as_secs_f64(), opts.describe());
        std::process::exit(3)
    });
    println!("COMPILE OK {:.1} s: {}", t.elapsed().as_secs_f64(), gpu.info().device);
    let checks = [
        ("xmss b=12 vs whole key", conformance::xmss_all_nodes(&mut gpu, 12, true)),
        ("xmss b=32 spread", conformance::xmss_spread_b32(&mut gpu)),
        ("vrf b=16", conformance::vrf_all_nodes(&mut gpu, 16)),
    ];
    let mut ok = true;
    for (what, r) in checks {
        match r {
            Ok(Outcome::Pass(n)) => println!("CHECK PASS {what}: {n} nodes"),
            other => {
                println!("CHECK FAIL {what}: {other:?}");
                ok = false;
            }
        }
    }
    std::process::exit(if ok { 0 } else { 1 })
}

#[cfg(not(all(feature = "metal", target_os = "macos")))]
fn main() {
    eprintln!("metal_check needs macOS and --features metal");
    std::process::exit(2)
}
