//! Builds the GPU kernels of the enabled backends:
//! - `cuda`: cuda/xmss.cu with nvcc into a static library, a fat binary for the archs in CUDA_ARCH.
//! - `hip`: the same file with hipcc and -DPQ_HIP, for AMD gfx targets or (PQKEYGEN_HIP_PLATFORM=nvidia) NVIDIA.
//! - `sycl`: sycl/xmss.cpp with DPC++ into libpqkeygen_sycl.so; binaries find it, and DPC++'s runtime, by rpath.
//! - `vulkan`: shaders/xmss.comp into six SPIR-V modules per Keccak variant, all embedded by src/vulkan.rs.
//! - `metal`: nothing by default (the backend compiles metal/xmss.metal at run time). On macOS with
//!   PQKEYGEN_METAL_PRECOMPILE=1, a .metallib from xcrun that src/metal.rs embeds.
//!
//! Every feature is off by default, so a plain build needs none of these toolchains.

use std::{
    env,
    path::{Path, PathBuf},
    process::Command,
};

fn main() {
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    if env::var_os("CARGO_FEATURE_CUDA").is_some() {
        cuda(&out);
    }
    if env::var_os("CARGO_FEATURE_HIP").is_some() {
        hip(&out);
    }
    if env::var_os("CARGO_FEATURE_SYCL").is_some() {
        sycl(&out);
    }
    if env::var_os("CARGO_FEATURE_VULKAN").is_some() {
        vulkan(&out);
    }
    println!("cargo:rustc-check-cfg=cfg(pq_metallib)");
    if env::var_os("CARGO_FEATURE_METAL").is_some() {
        metal(&out);
    }
}

fn run(cmd: &mut Command, what: &str) {
    eprintln!("running {cmd:?}");
    let status = cmd.status().unwrap_or_else(|e| panic!("{what}: cannot run {:?}: {e}", cmd.get_program()));
    assert!(status.success(), "{what} failed");
}

fn archive(out: &Path, name: &str, obj: &Path) {
    let lib = out.join(format!("lib{name}.a"));
    let _ = std::fs::remove_file(&lib);
    run(Command::new("ar").arg("crs").arg(&lib).arg(obj), "ar");
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static={name}");
}

fn cuda_home() -> PathBuf {
    PathBuf::from(env::var("CUDA_HOME").unwrap_or_else(|_| "/usr/local/cuda".into()))
}

/// The static CUDA runtime and what it needs.
fn link_cudart(home: &Path) {
    println!("cargo:rustc-link-search=native={}", home.join("lib64").display());
    println!("cargo:rustc-link-lib=static=cudart_static");
    for l in ["stdc++", "dl", "rt", "pthread"] {
        println!("cargo:rustc-link-lib={l}");
    }
    println!("cargo:rerun-if-env-changed=CUDA_HOME");
}

/// hipcc from ROCm (ROCM_PATH, default /opt/rocm). PQKEYGEN_HIP_PLATFORM=amd (default) builds for the gfx targets in
/// PQKEYGEN_HIP_ARCH (comma separated, default AMD_ARCH) and links libamdhip64; =nvidia builds through
/// HIP's CUDA layer for PQKEYGEN_HIP_ARCH (default sm_120) with nvcc from CUDA_HOME and links the CUDA runtime.
/// Specific code for RDNA3, RDNA4 and MI200; the generic ISAs for the rest of each family (code object v6); and
/// AMD SPIR-V, compiled for the card when it is first loaded, for any GPU the ROCm runtime supports.
const AMD_ARCH: &str = "gfx1100,gfx1201,gfx90a,gfx9-generic,gfx10-3-generic,gfx11-generic,gfx12-generic,amdgcnspirv";

fn hip(out: &Path) {
    let rocm = PathBuf::from(env::var("ROCM_PATH").unwrap_or_else(|_| "/opt/rocm".into()));
    let platform = env::var("PQKEYGEN_HIP_PLATFORM").unwrap_or_else(|_| "amd".into());
    // The Keccak rotate: funnel (shifts on the 32-bit halves, the default, as the CUDA build) or plain (64-bit
    // shifts). Funnel on AMD also raises the unroll threshold, which keeps the 24 rounds unrolled (README, "The HIP
    // build for AMD rotates the 32-bit halves").
    let rotate = env::var("PQKEYGEN_HIP_ROTATE").unwrap_or_else(|_| "funnel".into());
    // The Keccak rounds: unroll (default, the compiler decides) or loop (#pragma unroll 1, no unroll flag).
    let rounds = env::var("PQKEYGEN_HIP_ROUNDS").unwrap_or_else(|_| "unroll".into());
    let loop_rounds = match rounds.as_str() {
        "unroll" => false,
        "loop" => true,
        other => panic!("PQKEYGEN_HIP_ROUNDS={other}: unroll or loop"),
    };
    let obj = out.join("xmss_hip.o");
    let mut cmd = Command::new(rocm.join("bin/hipcc"));
    cmd.env("ROCM_PATH", &rocm).env("HIP_PATH", &rocm);
    cmd.args(["-O3", "-std=c++17", "-DPQ_HIP", "-c", "cuda/xmss.cu", "-o"]).arg(&obj);
    match rotate.as_str() {
        "plain" => cmd.arg("-DPQ_ROTATE_PLAIN"),
        "funnel" if platform == "amd" && !loop_rounds => {
            cmd.args(["-DPQ_ROTATE_FUNNEL", "-mllvm", "-pragma-unroll-threshold=1000000"])
        }
        "funnel" => cmd.arg("-DPQ_ROTATE_FUNNEL"),
        other => panic!("PQKEYGEN_HIP_ROTATE={other}: plain or funnel"),
    };
    if loop_rounds {
        cmd.arg("-DPQ_ROUNDS_LOOP");
    }
    match platform.as_str() {
        "amd" => {
            let arch = env::var("PQKEYGEN_HIP_ARCH").unwrap_or_else(|_| AMD_ARCH.into());
            cmd.env("HIP_PLATFORM", "amd").args(["-x", "hip", "-fPIC"]);
            for a in arch.split(',') {
                cmd.arg(format!("--offload-arch={a}"));
            }
            run(&mut cmd, "hipcc (amd)");
            archive(out, "pqkeygen_hip", &obj);
            println!("cargo:rustc-link-search=native={}", rocm.join("lib").display());
            println!("cargo:rustc-link-lib=dylib=amdhip64");
            println!("cargo:rustc-link-lib=stdc++");
            // libamdhip64 lives in ROCm's lib dir: rpath to it, for this package's tests and (through
            // DEP_PQKEYGEN_BACKEND_HIP_RPATH) the CLI. PQKEYGEN_HIP_RPATH replaces it, e.g. /opt/rocm/lib for a
            // binary that runs on another machine than the one that built it.
            let rpath = env::var("PQKEYGEN_HIP_RPATH").unwrap_or_else(|_| rocm.join("lib").display().to_string());
            println!("cargo:rustc-link-arg=-Wl,-rpath,{rpath}");
            println!("cargo:hip_rpath={rpath}");
        }
        "nvidia" => {
            let arch = env::var("PQKEYGEN_HIP_ARCH").unwrap_or_else(|_| "sm_120".into());
            let home = cuda_home();
            cmd.env("HIP_PLATFORM", "nvidia")
                .env("CUDA_PATH", &home)
                .arg("-Xcompiler=-fPIC")
                .arg(format!("-I{}", rocm.join("include").display()))
                .arg(format!("-arch={arch}"));
            run(&mut cmd, "hipcc (nvidia)");
            archive(out, "pqkeygen_hip", &obj);
            link_cudart(&home);
        }
        other => panic!("PQKEYGEN_HIP_PLATFORM={other}: amd or nvidia"),
    }
    println!("cargo:rerun-if-changed=cuda/xmss.cu");
    for v in [
        "ROCM_PATH",
        "PQKEYGEN_HIP_PLATFORM",
        "PQKEYGEN_HIP_ARCH",
        "PQKEYGEN_HIP_RPATH",
        "PQKEYGEN_HIP_ROTATE",
        "PQKEYGEN_HIP_ROUNDS",
    ] {
        println!("cargo:rerun-if-env-changed={v}");
    }
}

/// DPC++ (DPCPP_HOME, its bin/clang++ and lib/libsycl.so) builds sycl/xmss.cpp into a shared library for the
/// targets in PQKEYGEN_SYCL_TARGETS (default spir64, which covers Intel GPUs and OpenCL CPUs; add
/// nvptx64-nvidia-cuda for NVIDIA, with PQKEYGEN_SYCL_CUDA_ARCH, default sm_120, and CUDA_HOME).
fn sycl(out: &Path) {
    let home = PathBuf::from(env::var("DPCPP_HOME").unwrap_or_else(|_| "/opt/dpcpp".into()));
    let targets = env::var("PQKEYGEN_SYCL_TARGETS").unwrap_or_else(|_| "spir64".into());
    let so = out.join("libpqkeygen_sycl.so");
    // oneAPI's compiler is bin/icpx, the open-source DPC++ release's bin/clang++.
    let cxx = env::var("PQKEYGEN_SYCL_CXX").map_or_else(|_| home.join("bin/clang++"), PathBuf::from);
    let mut cmd = Command::new(cxx);
    cmd.args(["-fsycl", "-O3", "-std=c++17", "-fPIC", "-shared", "-Wno-unknown-cuda-version"])
        .arg(format!("-fsycl-targets={targets}"));
    if targets.contains("nvptx64") {
        let arch = env::var("PQKEYGEN_SYCL_CUDA_ARCH").unwrap_or_else(|_| "sm_120".into());
        cmd.arg(format!("--cuda-path={}", cuda_home().display()))
            .arg("-Xsycl-target-backend=nvptx64-nvidia-cuda")
            .arg(format!("--offload-arch={arch}"));
    }
    // The library finds libsycl.so (and the runtime its adapters) in DPC++'s lib dir by its own rpath, or where
    // PQKEYGEN_SYCL_RUNTIME_RPATH says (`$ORIGIN` when the runtime ships next to it).
    let runtime = env::var("PQKEYGEN_SYCL_RUNTIME_RPATH").unwrap_or_else(|_| home.join("lib").display().to_string());
    cmd.arg(format!("-Wl,-rpath,{runtime}"));
    cmd.arg("sycl/xmss.cpp").arg("-o").arg(&so);
    run(&mut cmd, "DPC++");
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=dylib=pqkeygen_sycl");
    // Binaries find libpqkeygen_sycl.so in OUT_DIR by rpath, or where PQKEYGEN_SYCL_RPATH says (`$ORIGIN/../lib` in
    // the container build). rustc-link-arg reaches this package's tests only; the CLI's build script reads the same
    // path from DEP_PQKEYGEN_BACKEND_SYCL_RPATH.
    let rpath = env::var("PQKEYGEN_SYCL_RPATH").unwrap_or_else(|_| out.display().to_string());
    println!("cargo:rustc-link-arg=-Wl,-rpath,{rpath}");
    println!("cargo:sycl_rpath={rpath}");
    println!("cargo:rerun-if-changed=sycl/xmss.cpp");
    for v in [
        "DPCPP_HOME",
        "PQKEYGEN_SYCL_CXX",
        "PQKEYGEN_SYCL_TARGETS",
        "PQKEYGEN_SYCL_CUDA_ARCH",
        "PQKEYGEN_SYCL_RPATH",
        "PQKEYGEN_SYCL_RUNTIME_RPATH",
        "CUDA_HOME",
    ] {
        println!("cargo:rerun-if-env-changed={v}");
    }
}

/// The NVIDIA targets of the `cuda` feature: SASS for each, and PTX for the newest, which the driver compiles for a
/// GPU newer than all of them. sm_75 (Turing) is the oldest that CUDA 13 builds for. PQKEYGEN_CUDA_ARCH replaces
/// the list (comma separated; `sm_120` alone for a faster dev build), with the PTX for its highest entry.
const CUDA_ARCH: &str = "sm_75,sm_80,sm_86,sm_89,sm_90,sm_100,sm_120";

fn cuda(out: &Path) {
    let home = cuda_home();
    let list = env::var("PQKEYGEN_CUDA_ARCH").unwrap_or_else(|_| CUDA_ARCH.into());
    let mut sms: Vec<u32> = list
        .split(',')
        .map(|a| {
            a.trim()
                .strip_prefix("sm_")
                .and_then(|n| n.parse().ok())
                .unwrap_or_else(|| panic!("PQKEYGEN_CUDA_ARCH={list}: expected sm_NN entries, comma separated"))
        })
        .collect();
    sms.sort_unstable();
    sms.dedup();
    let newest = *sms.last().expect("PQKEYGEN_CUDA_ARCH is empty");
    let obj = out.join("xmss.o");
    let mut cmd = Command::new(home.join("bin/nvcc"));
    cmd.args(["-O3", "-std=c++17", "-Xcompiler", "-fPIC", "-c", "cuda/xmss.cu", "-o"]).arg(&obj);
    // One ptxas per target in parallel: 14 s instead of 51 s for the default list on 8 threads of an i7-13700.
    cmd.args(["--threads", "0"]);
    for &sm in &sms {
        let code = if sm == newest { format!("[sm_{sm},compute_{sm}]") } else { format!("sm_{sm}") };
        cmd.arg(format!("-gencode=arch=compute_{sm},code={code}"));
    }
    // The same list for the device line (xmss.cu, device_info), which names the image the GPU runs. In a header,
    // because nvcc splits -D values at commas.
    let csv = sms.iter().map(u32::to_string).collect::<Vec<_>>().join(", ");
    let header = format!("#define PQ_CUDA_SASS {csv}\n#define PQ_CUDA_PTX {newest}\n");
    std::fs::write(out.join("pq_cuda_arch.h"), header).expect("write pq_cuda_arch.h");
    cmd.arg("-DPQ_CUDA_ARCH_H").arg(format!("-I{}", out.display()));
    run(&mut cmd, "nvcc (set CUDA_HOME)");
    archive(out, "pqkeygen_cuda", &obj);
    link_cudart(&home);
    println!("cargo:rerun-if-changed=cuda/xmss.cu");
    println!("cargo:rerun-if-env-changed=PQKEYGEN_CUDA_ARCH");
}

/// shaders/xmss.comp once per kernel and Keccak variant, as OUT_DIR/<kernel>_<rotate>_<rounds>.spv: rotate plain,
/// halves or interleaved (PQ_ROT 0, 1, 3), rounds unroll or loop (PQ_ROUNDS_UNROLL 0, 1). src/vulkan.rs embeds all.
fn vulkan(out: &Path) {
    let glslang = env::var("GLSLANG_VALIDATOR").unwrap_or_else(|_| "glslangValidator".into());
    for (rot, rot_def) in [("plain", 0), ("halves", 1), ("interleaved", 3)] {
        for (rounds, rounds_def) in [("unroll", 0), ("loop", 1)] {
            for k in ["SECRETS", "CHAINS", "LEAVES", "NODES", "VRF_UNITS", "VRF_NODES"] {
                let spv = out.join(format!("{}_{rot}_{rounds}.spv", k.to_lowercase()));
                let status = Command::new(&glslang)
                    .args(["-V", "--target-env", "vulkan1.2", "-S", "comp", &format!("-DK_{k}")])
                    .arg(format!("-DPQ_ROT={rot_def}"))
                    .arg(format!("-DPQ_ROUNDS_UNROLL={rounds_def}"))
                    .args(["shaders/xmss.comp", "-o"])
                    .arg(&spv)
                    .stdout(std::process::Stdio::null())
                    .status()
                    .expect("run glslangValidator (set GLSLANG_VALIDATOR)");
                assert!(status.success(), "glslangValidator failed for {k}, {rot}, {rounds}");
            }
        }
    }
    println!("cargo:rerun-if-changed=shaders/xmss.comp");
    println!("cargo:rerun-if-env-changed=GLSLANG_VALIDATOR");
}

/// With PQKEYGEN_METAL_PRECOMPILE=1 on macOS: metal/xmss.metal (no defines, so its default variant) through
/// `xcrun -sdk macosx metal` and `metallib` into OUT_DIR/xmss.metallib, which src/metal.rs embeds (cfg pq_metallib).
/// If xcrun or its Metal compiler is missing, a warning, and the backend compiles the source at run time as without
/// the variable.
fn metal(out: &Path) {
    println!("cargo:rerun-if-env-changed=PQKEYGEN_METAL_PRECOMPILE");
    println!("cargo:rerun-if-changed=metal/xmss.metal");
    let mac = env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos");
    if !mac || env::var("PQKEYGEN_METAL_PRECOMPILE").as_deref() != Ok("1") {
        return;
    }
    let (air, lib) = (out.join("xmss.air"), out.join("xmss.metallib"));
    let xcrun = |args: &[&str], from: &Path, to: &Path| {
        Command::new("xcrun").args(args).arg(from).arg("-o").arg(to).status().is_ok_and(|s| s.success())
    };
    let src = Path::new("metal/xmss.metal");
    if xcrun(&["-sdk", "macosx", "metal", "-O3", "-c"], src, &air) && xcrun(&["-sdk", "macosx", "metallib"], &air, &lib)
    {
        println!("cargo:rustc-cfg=pq_metallib");
        println!("cargo:rustc-env=PQKEYGEN_METALLIB_EMBEDDED={}", lib.display());
    } else {
        println!(
            "cargo:warning=PQKEYGEN_METAL_PRECOMPILE=1 but xcrun metal failed or is missing: the Metal kernels \
             compile at run time"
        );
    }
}
