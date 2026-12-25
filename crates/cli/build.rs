//! The sycl and hip backends load shared libraries (libpqkeygen_sycl.so and DPC++'s libsycl.so; ROCm's
//! libamdhip64.so) from where they were built. The backend's build script says where; this puts it in the binary's
//! rpath.

fn main() {
    for var in ["DEP_PQKEYGEN_BACKEND_SYCL_RPATH", "DEP_PQKEYGEN_BACKEND_HIP_RPATH"] {
        if let Ok(rpath) = std::env::var(var) {
            println!("cargo:rustc-link-arg=-Wl,-rpath,{rpath}");
        }
    }
}
