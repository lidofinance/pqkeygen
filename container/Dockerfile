# Builds pqkeygen in throwaway containers. Run it through container/build.sh, which picks the build args, writes the
# binaries to a local directory and records what went in (build-info.json, SHA256SUMS).
#
# GPU selects one toolchain stage; BuildKit fetches only the stages the target needs, so GPU=rocm pulls the Rust image
# and the ROCm packages and nothing from NVIDIA or Intel. VULKAN=1 adds the Vulkan backend (glslang, 6 MB) to a cuda,
# rocm or sycl build. The CPU backend is always in.
#
#   GPU=cpu     Rust only
#   GPU=cuda    + nvcc, headers and the static runtime from NVIDIA's CUDA 13.2.2 component archives (78 MB)
#   GPU=rocm    + hipcc, ROCm LLVM, HIP headers and runtime, device libraries (ROCm 7.1.1 packages, pinned by SHA-256)
#   GPU=sycl    + open-source DPC++ 7.2.1 (intel/llvm release, pinned by SHA-256), spir64 for Intel GPUs
#   GPU=vulkan  + glslang
#
# Every toolchain stage starts from the official Rust image (Debian 13), because cargo runs the GPU compilers from the
# build scripts. No image or download needs a login.
#
# Target amd-bench (container/build.sh rocm-bench) is an image, not binaries: the AMD rotate benchmark, see
# container/amd-bench/README.md.
#
# Every download is pinned by SHA-256: base images by digest, packages and archives by ADD --checksum, crates by
# Cargo.lock (cargo vendor checks them). leanVM is in the source tree (third_party/leanvm). The compile step has no
# network.

ARG RUST_IMAGE=rust:1.100.1-slim-trixie@sha256:ad7ede69a91f2774ba938f9beeb7971568f056854f269b7be7b27cfb4d72062e
ARG RUNTIME_IMAGE=debian:13.8-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
ARG GPU=cpu
ARG VULKAN=1

# Debian packages come from snapshot.debian.org. The slim image has gcc 14.2.0-19 and no g++; these are of the same version.
FROM ${RUST_IMAGE} AS base
ARG DEB=snapshot.debian.org/archive/debian/20251208T000000Z/pool/main
ADD --checksum=sha256:f86661c021ab2acb39ceb87315e7c2d4d420fdadc19945d5d589f3953410445c https://$DEB/g/gcc-defaults/g++_14.2.0-1_amd64.deb /debs/
ADD --checksum=sha256:15e10fc3948ec76be8d51b23e75ad9df9c39588c94f1f47059cee02c117c7583 https://$DEB/g/gcc-defaults/g++-x86-64-linux-gnu_14.2.0-1_amd64.deb /debs/
ADD --checksum=sha256:4706ab29eab3d81e93582b45b229fdedc71f1eec3071996a448cf2c8beb83f3a https://$DEB/g/gcc-14/g++-14_14.2.0-19_amd64.deb /debs/
ADD --checksum=sha256:c66b009fedd340520279d1af2f91d0668e9f64f0c08fe62179ca1c75e556be58 https://$DEB/g/gcc-14/g++-14-x86-64-linux-gnu_14.2.0-19_amd64.deb /debs/
ADD --checksum=sha256:4b962fac5f1af0bd8b1b3f97e0f47b9d8e9a79e88802143f00ebfbd78ad87a7b https://$DEB/g/gcc-14/libstdc++-14-dev_14.2.0-19_amd64.deb /debs/
RUN dpkg -i /debs/*.deb && rm -r /debs
ENV CARGO_HOME=/cargo CARGO_TERM_COLOR=never
WORKDIR /src

# Crates, fetched once and checked against Cargo.lock. Only the manifests are copied (with empty targets), so a
# source change does not fetch again. The vendored leanVM crates are path dependencies; cargo vendor reads them.
FROM base AS vendor
COPY Cargo.toml Cargo.lock ./
COPY crates/backend/Cargo.toml crates/backend/
COPY crates/core/Cargo.toml crates/core/
COPY crates/cli/Cargo.toml crates/cli/
COPY crates/tee/Cargo.toml crates/tee/
COPY crates/tee-online/Cargo.toml crates/tee-online/
COPY crates/tee-machine/Cargo.toml crates/tee-machine/
COPY third_party/ third_party/
RUN for c in crates/*; do mkdir -p "$c/src" "$c/tests" && touch "$c/src/lib.rs" "$c/src/main.rs"; done \
 && touch crates/backend/tests/vulkan_main.rs \
 && cargo vendor --locked --versioned-dirs /vendor > /vendor.toml

FROM base AS glslang-full
ARG DEB=snapshot.debian.org/archive/debian/20251208T000000Z/pool/main
ADD --checksum=sha256:c3025c4af63244296bc9d466746763c809d3f3f126408fc2c7b07070886a7759 https://$DEB/g/glslang/glslang-tools_15.1.0+1.4.309.0-1_amd64.deb /debs/
ADD --checksum=sha256:2cc272ef1340cf0b47de6c5fcccaf91574d7a8f4061abb718d6c639463e85aab https://$DEB/s/spirv-tools/spirv-tools_2025.1~rc1-1_amd64.deb /debs/
RUN for d in /debs/*.deb; do dpkg-deb -x "$d" /sdk; done \
 && rm -rf /sdk/usr/share

FROM base AS glslang-none
RUN mkdir /sdk

# glslang-<GPU>-<VULKAN>: the vulkan variant always needs glslang, cpu never; the others when VULKAN=1.
FROM glslang-none AS glslang-cpu-0
FROM glslang-none AS glslang-cpu-1
FROM glslang-full AS glslang-vulkan-0
FROM glslang-full AS glslang-vulkan-1
FROM glslang-none AS glslang-cuda-0
FROM glslang-full AS glslang-cuda-1
FROM glslang-none AS glslang-rocm-0
FROM glslang-full AS glslang-rocm-1
FROM glslang-none AS glslang-sycl-0
FROM glslang-full AS glslang-sycl-1
FROM glslang-${GPU}-${VULKAN} AS glslang

FROM base AS tc-cpu

FROM base AS tc-vulkan

# nvcc and what it runs (cudafe++, cicc, ptxas, fatbinary), the headers and the static CUDA runtime; cuobjdump for
# ci/check-cuda-archs.sh. The hashes are those of NVIDIA's redistrib_13.2.2.json.
FROM base AS cuda-sdk
ARG N=developer.download.nvidia.com/compute/cuda/redist
ADD --unpack=true --checksum=sha256:b04e5ca5b41f8b5629ce5f16930920e6af437f32c9777fcb67e0361f732b6f43 https://$N/cuda_nvcc/linux-x86_64/cuda_nvcc-linux-x86_64-13.2.86-archive.tar.xz /nv/
ADD --unpack=true --checksum=sha256:174ad29ab90c9301bd25f32f935345e65f19fbb0f39c15788daae25b0e924892 https://$N/cuda_crt/linux-x86_64/cuda_crt-linux-x86_64-13.2.86-archive.tar.xz /nv/
ADD --unpack=true --checksum=sha256:d6be2b3546fa93e5dec9e3d118d31f9540d0b7af5319ee3c6726f202dfc5b5d4 https://$N/cuda_cudart/linux-x86_64/cuda_cudart-linux-x86_64-13.2.86-archive.tar.xz /nv/
ADD --unpack=true --checksum=sha256:029fc2a43904a2208a83dfd5834c4c343394d1117279f849863ae94208a88b8a https://$N/libnvvm/linux-x86_64/libnvvm-linux-x86_64-13.2.86-archive.tar.xz /nv/
ADD --unpack=true --checksum=sha256:0731c5f0d119c1361ce6bccb246b22beab4c08b0efc1423cb41f5f9682f8828e https://$N/cuda_cuobjdump/linux-x86_64/cuda_cuobjdump-linux-x86_64-13.2.86-archive.tar.xz /nv/
# The layout of an installed toolkit, which nvcc.profile expects.
RUN t=/sdk/targets/x86_64-linux && mkdir -p "$t/lib" /licenses \
 && for d in /nv/*; do \
        for p in bin nvvm; do [ ! -d "$d/$p" ] || cp -a "$d/$p" /sdk/; done; \
        [ ! -d "$d/include" ] || cp -a "$d/include" "$t/"; \
    done \
 && cp /nv/cuda_cudart-*/lib/libcudart_static.a "$t/lib/" \
 && cp /nv/cuda_cudart-*/LICENSE /licenses/NVIDIA-CUDA-EULA.txt \
 && ln -s targets/x86_64-linux/include /sdk/include && ln -s targets/x86_64-linux/lib /sdk/lib64

FROM base AS tc-cuda
COPY --from=cuda-sdk /sdk/ /usr/local/cuda-13.2/
ENV CUDA_HOME=/usr/local/cuda-13.2

# ROCm 7.1.1 from AMD's apt pool, unpacked (no dpkg database, no install scripts): hipcc, ROCm LLVM, HIP headers and
# libamdhip64, the device libraries, and what libamdhip64 links (HSA runtime, rocprofiler-register, libnuma, libelf,
# libdrm), so the link is checked against the real runtime.
FROM base AS rocm-sdk
ARG R=repo.radeon.com/rocm/apt/7.1.1/pool/main
ARG DEB=snapshot.debian.org/archive/debian/20251208T000000Z/pool/main
ADD --checksum=sha256:6c4e9272f82efa31977ea06fc6aec53ea1ccf038d848a1912e5df19c7b606f10 https://$R/r/rocm-llvm-rpath7.1.1/rocm-llvm-rpath7.1.1_20.0.0.25444.70101-38~24.04_amd64.deb /debs/
ADD --checksum=sha256:5e45d66b429f60dd0b57bb692404365e82d8a17277f86c89b1bcc2c7612017b8 https://$R/h/hipcc-rpath7.1.1/hipcc-rpath7.1.1_1.1.1.70101-38~24.04_amd64.deb /debs/
ADD --checksum=sha256:b1bb7e465bfa2bb75257edd604d5855c6e32ac00310369211152e13724c382a5 https://$R/h/hip-dev-rpath7.1.1/hip-dev-rpath7.1.1_7.1.52802.70101-38~24.04_amd64.deb /debs/
ADD --checksum=sha256:429a4447660c4ff330291c14d8f080f84d5d54d1933ce206c7b2c04523bc11b0 https://$R/h/hip-runtime-amd-rpath7.1.1/hip-runtime-amd-rpath7.1.1_7.1.52802.70101-38~24.04_amd64.deb /debs/
ADD --checksum=sha256:bf831e0042f525792c953da4540139b813e6867b6be293741aecfe3f5f06fb8c https://$R/r/rocm-device-libs-rpath7.1.1/rocm-device-libs-rpath7.1.1_1.0.0.70101-38~24.04_amd64.deb /debs/
ADD --checksum=sha256:dbe0d3deb055cb787e03e2e3131d2291d2bed6939433a90f0ed99c37d412e942 https://$R/r/rocm-core-rpath7.1.1/rocm-core-rpath7.1.1_7.1.1.70101-38~24.04_amd64.deb /debs/
ADD --checksum=sha256:35aff7d994359c6d18f852839067d708291deb2aa021cc3f7895a24dc4892bc5 https://$R/h/hsa-rocr-dev-rpath7.1.1/hsa-rocr-dev-rpath7.1.1_1.18.0.70101-38~24.04_amd64.deb /debs/
ADD --checksum=sha256:9cb736f88c56b719fd0bd11ca89bf7d14be21cc44fcf4fc2abd19261dcf533fa https://$R/h/hsa-rocr-rpath7.1.1/hsa-rocr-rpath7.1.1_1.18.0.70101-38~24.04_amd64.deb /debs/
ADD --checksum=sha256:99b388e01c06a28d011ec083ab0381148f98f12f7885f65408522885e50efd23 https://$R/r/rocprofiler-register-rpath7.1.1/rocprofiler-register-rpath7.1.1_0.6.0.70101-38~24.04_amd64.deb /debs/
ADD --checksum=sha256:e578583f73f8208564e5035b18aa729c441fc7ecb389c666923552e123f4d655 https://$DEB/n/numactl/libnuma1_2.0.19-1_amd64.deb /debs/
ADD --checksum=sha256:94497b7e17b6f574a0605b380d454e20d3f01a9c63b70c2a2263f679d30053e1 https://$DEB/e/elfutils/libelf1t64_0.192-4_amd64.deb /debs/
ADD --checksum=sha256:fe2276901c7cd7b8079de63072d37fe1cbeb4eb001a3bc1f1d662ad89aa0890e https://$DEB/libd/libdrm/libdrm2_2.4.124-2_amd64.deb /debs/
ADD --checksum=sha256:c1d97a5e32e2bc68e833b8abeae026b6306198e87ee4396a7ffecd4779caefbf https://$DEB/libd/libdrm/libdrm-amdgpu1_2.4.124-2_amd64.deb /debs/
# ROCm's lld links libxml2.
ADD --checksum=sha256:b4743a0fd8e86379ec2bdfb6b97b99fb1c92a925e538920052316814470e99f8 https://snapshot.debian.org/archive/debian-security/20251208T000000Z/pool/updates/main/libx/libxml2/libxml2_2.12.7+dfsg+really2.9.14-2.1+deb13u1_amd64.deb /debs/
RUN for d in /debs/*.deb; do dpkg-deb -x "$d" /sdk; done \
 && mkdir /licenses \
 && cp /sdk/opt/rocm-7.1.1/share/doc/hip/LICENSE.md /licenses/HIP-LICENSE.md \
 && cp /sdk/opt/rocm-7.1.1/share/doc/ROCm-Device-Libs/LICENSE.TXT /licenses/ROCm-Device-Libs-LICENSE.TXT \
 && rm -rf /sdk/usr/share /sdk/opt/rocm-7.1.1/share/doc

FROM base AS tc-rocm
COPY --from=rocm-sdk /sdk/ /
RUN ldconfig
ENV ROCM_PATH=/opt/rocm-7.1.1 PQKEYGEN_HIP_RPATH=/opt/rocm/lib

# The open-source DPC++ release (clang++ with -fsycl, libsycl and the Level Zero adapters).
FROM base AS tc-sycl
ADD --unpack=true --checksum=sha256:f4c577f54e07211237a9b271c7ab0fa9dcd1f355cfe201dbd1fea340d7932a43 https://github.com/intel/llvm/releases/download/v7.2.1/sycl_linux.tar.gz /opt/dpcpp/
ENV DPCPP_HOME=/opt/dpcpp PQKEYGEN_SYCL_TARGETS=spir64 PQKEYGEN_SYCL_RPATH=\$ORIGIN/../lib PQKEYGEN_SYCL_RUNTIME_RPATH=\$ORIGIN

FROM tc-${GPU} AS tc
COPY --from=glslang /sdk/ /
RUN ldconfig

FROM tc AS build
ARG GPU
ARG VULKAN
ARG TESTS=0
ARG SOURCE_DATE_EPOCH=0
ARG CUDA_ARCH
ARG HIP_ARCH
COPY --from=vendor /vendor /vendor
COPY --from=vendor /vendor.toml /cargo/config.toml
COPY . /src
RUN --network=none container/compile.sh "$GPU" "$VULKAN" "$TESTS" /out

# The AMD rotate benchmark (container/amd-bench/README.md): the HIP bench example and conformance tests, built in four
# Keccak forms (plain and funnel rotate, each with the compiler's unrolling and as a round loop), in a runtime image
# with the ROCm user-space libraries and rocminfo.
FROM tc-rocm AS bench-build
ARG SOURCE_DATE_EPOCH=0
ARG PQKEYGEN_COMMIT
ARG BENCH_HIP_ARCH=gfx1100,gfx1201,gfx11-generic,gfx12-generic
COPY --from=vendor /vendor /vendor
COPY --from=vendor /vendor.toml /cargo/config.toml
COPY . /src
RUN --network=none container/amd-bench/compile.sh /out

# What the HIP runtime loads: libamdhip64 and the HSA runtime (from the rocm-sdk stage's packages), comgr (dlopened
# by libamdhip64), rocminfo, and libdrm's amdgpu.ids for the marketing name. Licence files stay.
FROM base AS rocm-runtime
ARG R=repo.radeon.com/rocm/apt/7.1.1/pool/main
ARG DEB=snapshot.debian.org/archive/debian/20251208T000000Z/pool/main
COPY --from=rocm-sdk /debs/hip-runtime-amd-rpath7.1.1_* /debs/hsa-rocr-rpath7.1.1_* /debs/rocprofiler-register-rpath7.1.1_* \
     /debs/rocm-core-rpath7.1.1_* /debs/libnuma1_* /debs/libelf1t64_* /debs/libdrm2_* /debs/libdrm-amdgpu1_* /rtdebs/
ADD --checksum=sha256:10f7548ce410f526e652840e6b40a6da6b39be2b2e66b971c668c5dd3cdb7b33 https://$R/c/comgr-rpath7.1.1/comgr-rpath7.1.1_3.0.0.70101-38~24.04_amd64.deb /rtdebs/
ADD --checksum=sha256:44ae88c590798e5d1f8eb91a50dd488631d88b8a400828cc51df5e0051562469 https://$R/r/rocminfo-rpath7.1.1/rocminfo-rpath7.1.1_1.0.0.70101-38~24.04_amd64.deb /rtdebs/
ADD --checksum=sha256:9a8a6c65c165e9964f106fb4ac710959b5d33e0790227e3ab6b27c4742d1254a https://$DEB/libd/libdrm/libdrm-common_2.4.124-2_all.deb /rtdebs/
# The cd covers this one RUN; WORKDIR would create the directory before dpkg-deb unpacks it.
# hadolint ignore=DL3003
RUN for d in /rtdebs/*.deb; do dpkg-deb -x "$d" /rt; done \
 && cd /rt/opt/rocm-7.1.1 \
 && rm -rf include lib/cmake lib/pkgconfig lib/*.a share/hip share/rocprofiler-register libexec \
 && for f in bin/*; do [ "$f" = bin/rocminfo ] || rm -rf "$f"; done \
 && ln -s rocm-7.1.1 /rt/opt/rocm \
 && for d in bin lib lib64 sbin; do [ ! -e "/rt/$d" ] || { echo "/rt/$d would replace the base image's /$d" >&2; exit 1; }; done

FROM ${RUNTIME_IMAGE} AS amd-bench-base
COPY --from=rocm-runtime /rt/ /
COPY --from=bench-build /out/ /bench/
ENV PATH=/opt/rocm-7.1.1/bin:/usr/local/bin:/usr/bin:/bin
# /dev/kfd and /dev/dri/renderD* belong to the host's render and video groups, whose ids differ from host to host.
# Root reaches them with only --device; the binaries use test seeds and touch no key.
# hadolint ignore=DL3002
USER 0:0
WORKDIR /bench
ENTRYPOINT ["/bench/run.sh"]

# Checks the image without a GPU: every binary finds its libraries, and the HIP runtime loads and reports no
# device (hip_errors_name_hip_calls). The output goes into the image as /bench/check.txt.
FROM amd-bench-base AS amd-bench-check
SHELL ["/bin/bash", "-c"]
RUN set -e; \
    for f in /bench/*/bench /bench/*/conformance /opt/rocm-7.1.1/bin/rocminfo /opt/rocm-7.1.1/lib/libamd_comgr.so.3 \
             /opt/rocm-7.1.1/lib/libamdhip64.so.7 /opt/rocm-7.1.1/lib/libhsa-runtime64.so.1; do \
        out=$(/lib64/ld-linux-x86-64.so.2 --list "$f"); \
        if [[ $out == *"not found"* ]]; then echo "$f: $out" >&2; exit 1; fi; \
        echo "libraries found: $f"; \
    done >/check.txt; \
    for form in plain funnel plain-loop funnel-loop; do \
        /bench/$form/conformance --exact hip_errors_name_hip_calls --nocapture >>/check.txt 2>&1; \
    done; \
    cat /check.txt

FROM amd-bench-base AS amd-bench
COPY --from=amd-bench-check /check.txt /bench/check.txt

# The image of the rented machine (container/build.sh tee, docs/tee-protocol.md): pqkeygen with CUDA, the program that talks to
# Google, and curl with the certificates of the web. The driver comes from the machine. The hash of this image is in
# crates/tee/src/release.json, so two builds of a commit must be equal.
FROM tc AS tee-build
ARG GPU
ARG SOURCE_DATE_EPOCH=0
ARG CUDA_ARCH
COPY --from=vendor /vendor /vendor
COPY --from=vendor /vendor.toml /cargo/config.toml
COPY . /src
RUN --network=none TEE_MACHINE=1 container/compile.sh "$GPU" 0 0 /out

# curl and what it needs beyond the runtime image, from the snapshot that this image is made of. They are unpacked and not
# installed: no script of a package runs, and no log has a time.
FROM base AS tee-files
ARG DEB=snapshot.debian.org/archive/debian/20261218T000000Z/pool/main
ARG SEC=snapshot.debian.org/archive/debian-security/20261218T000000Z/pool/updates/main
ADD --checksum=sha256:c10585ac22c7f617a73d394eea29ba71d0356f350ae973b19043d1b017f80f54 https://$DEB/c/ca-certificates/ca-certificates_20250419+deb13u1_all.deb /debs/
ADD --checksum=sha256:db46824c60fee46aff3cc0be3e5f736bc606cae669b1fb17516a41e8073251a9 https://$DEB/b/brotli/libbrotli1_1.1.0-2+deb13u1_amd64.deb /debs/
ADD --checksum=sha256:b4e2515f3d5ebda994498cee895d7ba3942ac9182570087acbd1638df2b8acf4 https://$SEC/k/krb5/libkrb5support0_1.21.3-5+deb13u2_amd64.deb /debs/
ADD --checksum=sha256:bd43e020b8fed399db3eebf098111f10fba4c436fff99ccad72cc7e27c9764ec https://$DEB/e/e2fsprogs/libcom-err2_1.47.2-3+b12_amd64.deb /debs/
ADD --checksum=sha256:782e113c8186a413b422ff2bf989874f9a5496002fd6f0ca05bd136eaca4b8b3 https://$SEC/k/krb5/libk5crypto3_1.21.3-5+deb13u2_amd64.deb /debs/
ADD --checksum=sha256:0b11ad17be0300b63ad4eeb4c6450fed24d34b7b740f23e5363dcb29ee6d5eba https://$DEB/k/keyutils/libkeyutils1_1.6.3-6_amd64.deb /debs/
ADD --checksum=sha256:cf58784dc2160fbab7968edbfa8a789c7149b5c81ae2e8300286f98763c4d92d https://$SEC/k/krb5/libkrb5-3_1.21.3-5+deb13u2_amd64.deb /debs/
ADD --checksum=sha256:92e4d11b61d702ae5bcb4293c9af69625ea1cd62aac0d87db9b0344217d749be https://$SEC/k/krb5/libgssapi-krb5-2_1.21.3-5+deb13u2_amd64.deb /debs/
ADD --checksum=sha256:6dd3490bef06ea1096f32d10766b7e016cf579bfae8451d1b7df15ce05b8aa46 https://$DEB/libu/libunistring/libunistring5_1.3-2_amd64.deb /debs/
ADD --checksum=sha256:90b039bcdc4578f8e1c4935adf8dbb525e36a164deefdbbb8c45bac347d48278 https://$DEB/libi/libidn2/libidn2-0_2.3.8-2_amd64.deb /debs/
ADD --checksum=sha256:a5c38659fbd62c33c6d9bfa2be43e75a572d1818531aad32dd74d0a58cc4bd19 https://$DEB/c/cyrus-sasl2/libsasl2-modules-db_2.1.28+dfsg1-9_amd64.deb /debs/
ADD --checksum=sha256:66e49d7ae026811b49a0050f18b0325960a2625ffd1ff60d91b7844a815fa9d2 https://$DEB/c/cyrus-sasl2/libsasl2-2_2.1.28+dfsg1-9_amd64.deb /debs/
ADD --checksum=sha256:60069e4a550ca890113fa89d3001417781b18e146ec5d637d31e368dec9909bd https://$DEB/o/openldap/libldap2_2.6.10+dfsg-1_amd64.deb /debs/
ADD --checksum=sha256:a5c10b427f9dc625754a9f323b07f2a76932a10161888e6e040c8f9448c13f05 https://$DEB/n/nghttp2/libnghttp2-14_1.64.0-1.1+deb13u2_amd64.deb /debs/
ADD --checksum=sha256:388e4c33b72829cbf0d098afdc8539fa5ba7458eddb077f5538fdb4d5538716b https://$DEB/n/nghttp3/libnghttp3-9_1.8.0-1_amd64.deb /debs/
ADD --checksum=sha256:59d42bb1f9ebc0d1776fe616efb08a7a8568b05982e00f70b03c63863db768ab https://$DEB/libp/libpsl/libpsl5t64_0.21.2-1.1+b1_amd64.deb /debs/
ADD --checksum=sha256:0ebdc340de33333639c3c63874cd4b15ac2e83dfa1ef3053b7eefaf4919f4f68 https://$DEB/libf/libffi/libffi8_3.4.8-2_amd64.deb /debs/
ADD --checksum=sha256:784bf2063e166c8bc851a32623b74ebd85c499043a9d57c5bbd64fa63447f45a https://$DEB/p/p11-kit/libp11-kit0_0.25.5-3_amd64.deb /debs/
ADD --checksum=sha256:23fec6e06583ce2bad9b2c04c9b485e90440e259b1abf8677cd80d3ce60831ad https://$DEB/libt/libtasn1-6/libtasn1-6_4.20.0-2+deb13u1_amd64.deb /debs/
ADD --checksum=sha256:18a8bdfd91c7e3bcb01719d55a2b56849c7160b34f1f52b1c4fdfdd41bf1352b https://$DEB/g/gnutls28/libgnutls30t64_3.8.9-3+deb13u4_amd64.deb /debs/
ADD --checksum=sha256:93baa2004cbe6c8721b9e81beed078612540aef120970b4751305c51c6697368 https://$DEB/r/rtmpdump/librtmp1_2.4+20151223.gitfa8646d.1-2+b5_amd64.deb /debs/
ADD --checksum=sha256:dbb1024c192d4d292b7cfa902b96076cfe81b56a5eed4fb28da36e8bf543e49a https://$DEB/libs/libssh2/libssh2-1t64_1.11.1-1+deb13u2_amd64.deb /debs/
ADD --checksum=sha256:4f89bd3e7a33bbd8f7422817a8a8e2233c9e194fda9c331e33bf98705f525bfc https://$DEB/c/curl/libcurl4t64_8.14.1-2+deb13u7_amd64.deb /debs/
ADD --checksum=sha256:135636bd8b713c582d33e50ec4e36ea55cc3c5da3f12bbeb6b87d2bcbd3a0649 https://$DEB/c/curl/curl_8.14.1-2+deb13u7_amd64.deb /debs/
RUN for d in /debs/*.deb; do dpkg-deb -x "$d" /rt; done \
 && mkdir -p /rt/etc/ssl/certs && cat /rt/usr/share/ca-certificates/mozilla/*.crt > /rt/etc/ssl/certs/ca-certificates.crt \
 && find /rt/usr/share -mindepth 1 -maxdepth 1 ! -name doc -exec rm -r {} + \
 && find /rt/usr/share/doc -type f ! -name copyright -delete

# One tree with one time, 1970. BuildKit lowers later times to SOURCE_DATE_EPOCH, but a cached step has earlier ones, and that
# argument is not part of the cache's key.
FROM base AS tee-root
COPY --from=tee-files /rt/ /image/
COPY --from=tee-build /out/bin/ /image/opt/pqkeygen/
RUN find /image -exec touch -h -d @0 {} +

FROM ${RUNTIME_IMAGE} AS tee-base
COPY --from=tee-root /image/ /
# Google's launcher refuses a start with other arguments, another environment or a redirected output.
LABEL "tee.launch_policy.allow_cmd_override"="false" "tee.launch_policy.log_redirect"="never" \
      "tee.launch_policy.hardened_monitoring"="none" "tee.launch_policy.debug_monitoring"="none"
# The token socket and the graphics card belong to root. Nobody can log in to this machine.
# hadolint ignore=DL3002
USER 0:0
WORKDIR /
ENTRYPOINT ["/opt/pqkeygen/pqkeygen-tee-machine"]

# Every program finds its libraries, and the program refuses an argument.
FROM tee-base AS tee-check
RUN --network=none set -e; \
    /usr/bin/curl --version; /opt/pqkeygen/pqkeygen list-backends; \
    if /opt/pqkeygen/pqkeygen-tee-machine x >/dev/null 2>&1; then exit 1; fi; \
    grep -c "BEGIN CERTIFICATE" /etc/ssl/certs/ca-certificates.crt; touch -d @0 /checked

FROM tee-base AS tee-machine
# So that the check runs. The file is empty. In the top folder, so that no other folder gets a new time.
COPY --from=tee-check /checked /

# The third-party notices of one variant (container/build.sh --notices). The licence texts of the parts that are not
# crates come from the same packages as the parts, or from the source of the same version.
FROM base AS licenses-cpu
RUN mkdir /licenses

FROM licenses-cpu AS licenses-vulkan

FROM licenses-cpu AS licenses-cuda
COPY --from=cuda-sdk /licenses/ /licenses/

FROM licenses-cpu AS licenses-rocm
COPY --from=rocm-sdk /licenses/ /licenses/

# The DPC++ release has no licence files, so the texts are in this repo, copied from the sources of the same version:
# The licences of DPC++ 7.2.1 and of the projects that are built into its libraries; ORIGIN.txt there says where each
# text is from. A new DPC++ version needs a new directory.
FROM licenses-cpu AS licenses-sycl
COPY container/licenses/dpcpp-7.2.1/ /licenses/

# The Rust project's notices for the standard library, from the rustc package of the version the base image has (the
# image leaves them out). Its path names the version, so notices.sh fails if the two differ.
FROM base AS rust-doc
ADD --unpack=true --checksum=sha256:11c38d8d8e935a7ad871227d51053eb7f8d0a9e3c998b6f500d7ad35eb4120d9 https://static.rust-lang.org/dist/2026-11-27/rustc-1.100.1-x86_64-unknown-linux-gnu.tar.gz /dist/
RUN for d in /dist/*; do v=${d#/dist/rustc-}; mkdir -p "/licenses/rust-${v%-x86_64*}" \
 && cp "$d/rustc/share/doc/rust/COPYRIGHT-library.html" "/licenses/rust-${v%-x86_64*}/"; done

FROM licenses-${GPU} AS notices-build
ARG GPU
ARG VULKAN
COPY --from=vendor /vendor /vendor
COPY --from=vendor /vendor.toml /cargo/config.toml
COPY --from=rust-doc /licenses/ /licenses/
COPY . /src
RUN --network=none container/notices.sh "$GPU" "$VULKAN" /vendor /licenses /out

# The same for the image of the rented machine, and the list of its Debian packages with their source packages.
FROM licenses-${GPU} AS tee-notices-build
ARG GPU
COPY --from=vendor /vendor /vendor
COPY --from=vendor /vendor.toml /cargo/config.toml
COPY --from=rust-doc /licenses/ /licenses/
COPY --from=tee-base /var/lib/dpkg/ /image-dpkg/
COPY --from=tee-files /debs/ /image-debs/
COPY . /src
RUN --network=none TITLE="the image of the rented machine of pqkeygen-tee ($GPU)" \
  PROGRAMS="pqkeygen pqkeygen-tee-machine" container/notices.sh "$GPU" 0 /vendor /licenses /out \
 && container/deb-sources.sh /image-dpkg /image-debs /out/sources.txt

FROM scratch AS tee-notices
COPY --from=tee-notices-build /out/ /

# pqkeygen-tee, the tool for the online computer (container/build.sh tee-online), for x86_64 and ARM. The programs are static,
# so they run on every Linux and in WSL. Rust's own linker and C library do for both: nothing else is needed for ARM.
FROM base AS tee-online-build
ADD --unpack=true --checksum=sha256:5cd530036c54266a16d25ced0bc4ee3e7ceb8fafddff22086b353f9542339673 https://static.rust-lang.org/dist/2026-11-27/rust-std-1.100.1-x86_64-unknown-linux-musl.tar.gz /std/
ADD --unpack=true --checksum=sha256:0ad9f0797298bf3d6fbaab5b09fcfd84416dc183465291b87ebfc9a9a69cfb09 https://static.rust-lang.org/dist/2026-11-27/rust-std-1.100.1-aarch64-unknown-linux-musl.tar.gz /std/
COPY --from=vendor /vendor /vendor
COPY --from=vendor /vendor.toml /cargo/config.toml
COPY --from=rust-doc /licenses/ /licenses/
COPY . /src
ENV CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
    CARGO_PROFILE_RELEASE_STRIP=symbols CARGO_INCREMENTAL=0
RUN --network=none set -e; \
    cp -R /std/rust-std-*/rust-std-*/lib/rustlib/*-musl "$(rustc --print sysroot)/lib/rustlib/"; \
    for t in x86_64 aarch64; do cargo build --release --frozen -p pqkeygen-tee-online --target "$t-unknown-linux-musl"; done; \
    mkdir -p /out/bin; \
    cp target/x86_64-unknown-linux-musl/release/pqkeygen-tee /out/bin/pqkeygen-tee-linux-x86_64; \
    cp target/aarch64-unknown-linux-musl/release/pqkeygen-tee /out/bin/pqkeygen-tee-linux-arm64; \
    /out/bin/pqkeygen-tee-linux-x86_64 --version; \
    TITLE=pqkeygen-tee MUSL=1 PROGRAMS=pqkeygen-tee-online container/notices.sh cpu 0 /vendor /licenses /out

FROM scratch AS tee-online
COPY --from=tee-online-build /out/ /

FROM scratch AS out-notices
COPY --from=build /out/ /
COPY --from=notices-build /out/ /

# The binaries of one variant (container/build.sh); the default target, so it stays last.
FROM scratch AS out
COPY --from=build /out/ /
