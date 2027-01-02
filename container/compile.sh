#!/bin/bash
# Runs inside the build container (see Dockerfile), offline: compiles pqkeygen for one GPU variant and puts the
# binary, the libraries it ships with and toolchain.env in OUT.
#
# usage: compile.sh GPU VULKAN TESTS OUT
#   GPU     cpu | cuda | rocm | sycl | vulkan
#   VULKAN  1 adds the Vulkan backend to cuda, rocm and sycl
#   TESTS   1 also builds the backend's conformance test binaries into OUT/tests
# Environment: TEE_MACHINE=1 also builds the program of the rented machine; SOURCE_DATE_EPOCH, CUDA_ARCH and HIP_ARCH (default: build.rs's lists).
set -euo pipefail

gpu=$1 vulkan=$2 tests=$3 out=$4

case $gpu in
cpu) features='' vulkan=0 ;;
cuda) features=cuda ;;
rocm) features=hip ;;
sycl) features=sycl ;;
vulkan) features=vulkan vulkan=0 ;;
*) echo "GPU=$gpu: cpu, cuda, rocm, sycl or vulkan" >&2; exit 2 ;;
esac
if [ "$vulkan" = 1 ]; then features=${features:+$features,}vulkan; fi
if [ -n "${CUDA_ARCH:-}" ]; then export PQKEYGEN_CUDA_ARCH=$CUDA_ARCH; fi
if [ -n "${HIP_ARCH:-}" ]; then export PQKEYGEN_HIP_ARCH=$HIP_ARCH; fi
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-0}

# Paths that end up in the binary (panic locations, debug strings) are the same on every build; the prefixes are
# remapped so they do not name this container's layout.
export RUSTFLAGS="--remap-path-prefix=/src=pqkeygen --remap-path-prefix=/vendor=vendor --remap-path-prefix=$CARGO_HOME=cargo"
export CARGO_INCREMENTAL=0
# No symbol table: nvcc names its intermediate file after its PID (tmpxft_<pid>_...cudafe1.cpp), and that name
# reaches the binary only as a file symbol, which changed the bytes (and the build id) from build to build.
export CARGO_PROFILE_RELEASE_STRIP=symbols

if [ "${TEE_MACHINE:-0}" = 1 ]; then
    # The list has the hash of this very image. The machine checks no other machine, so it gets an empty list, and the hash
    # does not depend on itself.
    perl -0pi -e 's/("image_digests"\s*:\s*)\[[^\]]*\]/$1\[\]/ or die' crates/tee/src/release.json
fi
cargo build --release --frozen -p pqkeygen ${features:+--features "$features"}

mkdir -p "$out/bin"
cp target/release/pqkeygen "$out/bin/"
if [ "${TEE_MACHINE:-0}" = 1 ]; then
    cargo build --release --frozen -p pqkeygen-tee-machine
    cp target/release/pqkeygen-tee-machine "$out/bin/"
fi

# CUDA: SASS for every target and PTX for the newest, or the build fails.
if [ "$gpu" = cuda ]; then
    cuda_images=$(ci/check-cuda-archs.sh "$out/bin/pqkeygen" | tail -1)
fi

# SYCL: libpqkeygen_sycl.so and the DPC++ runtime go to lib/, which the binary finds by $ORIGIN/../lib. The Level
# Zero loader and the GPU driver come from the machine that runs it.
if [ "$gpu" = sycl ]; then
    mkdir -p "$out/lib"
    # Cargo's build directory: build/pqkeygen-backend/<hash>/out (cargo 1.100) or build/pqkeygen-backend-<hash>/out.
    shopt -s nullglob
    so=(target/release/build/pqkeygen-backend/*/out/libpqkeygen_sycl.so target/release/build/pqkeygen-backend-*/out/libpqkeygen_sycl.so)
    [ ${#so[@]} -eq 1 ] || { echo "expected one libpqkeygen_sycl.so, found: ${so[*]}" >&2; exit 1; }
    cp "${so[0]}" "$out/lib/"
    # Other projects are built into the runtime's libraries, and DPC++'s release does not say which. notices.sh names
    # them for the libraries with these hashes. Others fail here until someone has looked into them.
    libs=$PWD/container/licenses/dpcpp-7.2.1/libs.sha256
    while read -r _ l; do cp -L "$DPCPP_HOME/lib/$l" "$out/lib/$l"; done <"$libs"
    (cd "$out/lib" && sha256sum --quiet --strict -c "$libs")
fi

if [ "$tests" = 1 ]; then
    mkdir -p "$out/tests"
    cargo test --release --frozen -p pqkeygen-backend ${features:+--features "$features"} --no-run \
        --message-format=json >/tmp/tests.json
    grep -o '"executable":"[^"]*"' /tmp/tests.json | cut -d'"' -f4 | while read -r exe; do
        name=$(basename "$exe")
        cp "$exe" "$out/tests/${name%-*}"
    done
fi

{
    echo "features=${features:-none}"
    echo "rustc=$(rustc --version)"
    echo "cargo=$(cargo --version)"
    echo "cc=$(cc --version | head -1)"
    case $gpu in
    cuda) echo "nvcc=$("$CUDA_HOME/bin/nvcc" --version | tail -2 | head -1)"
          echo "cuda_arch=${cuda_images#check-cuda-archs: OK }" ;;
    rocm) echo "hipcc=$("$ROCM_PATH/bin/hipcc" --version 2>/dev/null | grep 'HIP version')"
          echo "rocm_clang=$("$ROCM_PATH/lib/llvm/bin/clang" --version | head -1)"
          echo "hip_arch=${PQKEYGEN_HIP_ARCH:-default}" ;;
    sycl) echo "dpcpp=$("$DPCPP_HOME/bin/clang++" --version | head -1)"
          echo "sycl_targets=$PQKEYGEN_SYCL_TARGETS" ;;
    esac
    if [[ $features == *vulkan* ]]; then echo "glslang=$(glslangValidator --version | head -1)"; fi
} >"$out/toolchain.env"
