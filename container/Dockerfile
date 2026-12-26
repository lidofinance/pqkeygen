# Builds pqkeygen in throwaway containers. Run it through container/build.sh, which picks the build args, writes the
# binaries to a local directory and records what went in (build-info.json, SHA256SUMS).
#
# GPU selects one toolchain stage; BuildKit fetches only the stages the target needs, so GPU=rocm pulls the Rust image
# and the ROCm packages and nothing from NVIDIA or Intel. VULKAN=1 adds the Vulkan backend (glslang, 6 MB) to a cuda,
# rocm or sycl build. The CPU backend is always in.
#
#   GPU=cpu     Rust only
#   GPU=cuda    + nvcc from the DHI CUDA 13.2 image (compiler, headers and the static runtime; no math libraries)
#   GPU=rocm    + hipcc, ROCm LLVM, HIP headers and runtime, device libraries (ROCm 7.1.1 packages, pinned by SHA-256)
#   GPU=sycl    + open-source DPC++ 7.2.1 (intel/llvm release, pinned by SHA-256), spir64 for Intel GPUs
#   GPU=vulkan  + glslang
#
# Every toolchain stage starts from the DHI Rust image (Debian 13), because cargo runs the GPU compilers from the
# build scripts. The DHI images share no layers, so a separate debian-base stage for ROCm would add a download.
#
# Target amd-bench (container/build.sh rocm-bench) is an image, not binaries: the AMD rotate benchmark, see
# container/amd-bench/README.md.
#
# Every download is pinned by SHA-256: base images by digest, packages and archives by ADD --checksum, crates by
# Cargo.lock (cargo vendor checks them). leanVM is in the source tree (third_party/leanvm). The compile step has no
# network.

ARG RUST_IMAGE=dhi.io/rust:1.100.1-debian13-dev@sha256:21fd8e4911d4f7b2c8d76290dfe7e364038d30c750196a3c2d60b903878d2a31
ARG CUDA_IMAGE=dhi.io/nvidia-cuda:13.2.1-debian13-dev@sha256:60650052016bfdfb10c9d74aa698352852ae399959303302348903fa9eb1a47a
ARG RUNTIME_IMAGE=dhi.io/debian-base:trixie@sha256:f25b24692a733466451dfb1a39af9bba2c665b5763d3f055d46530ca8f324ccf
ARG GPU=cpu
ARG VULKAN=1

FROM ${CUDA_IMAGE} AS cuda-image

FROM ${RUST_IMAGE} AS base
ENV CARGO_HOME=/cargo CARGO_TERM_COLOR=never
WORKDIR /src

# Crates, fetched once and checked against Cargo.lock. Only the manifests are copied (with empty targets), so a
# source change does not fetch again. The vendored leanVM crates are path dependencies; cargo vendor reads them.
FROM base AS vendor
COPY Cargo.toml Cargo.lock ./
COPY crates/backend/Cargo.toml crates/backend/
COPY crates/core/Cargo.toml crates/core/
COPY crates/cli/Cargo.toml crates/cli/
COPY third_party/ third_party/
RUN for c in crates/*; do mkdir -p "$c/src" "$c/tests" && touch "$c/src/lib.rs" "$c/src/main.rs"; done \
 && touch crates/backend/tests/vulkan_main.rs \
 && cargo vendor --locked --versioned-dirs /vendor > /vendor.toml

# Debian packages come from snapshot.debian.org at the date of the DHI images' apt snapshot.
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
# ci/check-cuda-archs.sh.
FROM base AS tc-cuda
ARG C=/usr/local/cuda-13.2
COPY --from=cuda-image $C/bin/nvcc $C/bin/nvcc.profile $C/bin/cudafe++ $C/bin/ptxas $C/bin/fatbinary $C/bin/nvlink $C/bin/bin2c \
     $C/bin/cuobjdump $C/bin/
COPY --from=cuda-image $C/bin/crt/ $C/bin/crt/
COPY --from=cuda-image $C/nvvm/ $C/nvvm/
COPY --from=cuda-image $C/targets/x86_64-linux/include/ $C/targets/x86_64-linux/include/
COPY --from=cuda-image $C/targets/x86_64-linux/lib/libcudart_static.a $C/targets/x86_64-linux/lib/
RUN ln -s targets/x86_64-linux/include $C/include && ln -s targets/x86_64-linux/lib $C/lib64
ENV CUDA_HOME=$C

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
# by libamdhip64), rocminfo, libdrm's amdgpu.ids for the marketing name, and libstdc++. Licence files stay.
FROM base AS rocm-runtime
ARG R=repo.radeon.com/rocm/apt/7.1.1/pool/main
ARG DEB=snapshot.debian.org/archive/debian/20251208T000000Z/pool/main
COPY --from=rocm-sdk /debs/hip-runtime-amd-rpath7.1.1_* /debs/hsa-rocr-rpath7.1.1_* /debs/rocprofiler-register-rpath7.1.1_* \
     /debs/rocm-core-rpath7.1.1_* /debs/libnuma1_* /debs/libelf1t64_* /debs/libdrm2_* /debs/libdrm-amdgpu1_* /rtdebs/
ADD --checksum=sha256:10f7548ce410f526e652840e6b40a6da6b39be2b2e66b971c668c5dd3cdb7b33 https://$R/c/comgr-rpath7.1.1/comgr-rpath7.1.1_3.0.0.70101-38~24.04_amd64.deb /rtdebs/
ADD --checksum=sha256:44ae88c590798e5d1f8eb91a50dd488631d88b8a400828cc51df5e0051562469 https://$R/r/rocminfo-rpath7.1.1/rocminfo-rpath7.1.1_1.0.0.70101-38~24.04_amd64.deb /rtdebs/
ADD --checksum=sha256:9a8a6c65c165e9964f106fb4ac710959b5d33e0790227e3ab6b27c4742d1254a https://$DEB/libd/libdrm/libdrm-common_2.4.124-2_all.deb /rtdebs/
# The one library the base image lacks; the same gcc-14 version as its gcc-14-base and libgcc-s1.
ADD --checksum=sha256:ab1fa05837aa7a92aae748fd07a18a35f7d18bb4a71c4724fe2bbf0e32089de0 https://$DEB/g/gcc-14/libstdc++6_14.2.0-19_amd64.deb /rtdebs/
# The cd covers this one RUN; WORKDIR would create the directory before dpkg-deb unpacks it.
# hadolint ignore=DL3003
RUN for d in /rtdebs/*.deb; do dpkg-deb -x "$d" /rt; done \
 && cd /rt/opt/rocm-7.1.1 \
 && rm -rf include lib/cmake lib/pkgconfig lib/*.a share/hip share/rocprofiler-register libexec \
 && for f in bin/*; do [ "$f" = bin/rocminfo ] || rm -rf "$f"; done \
 && rm -rf /rt/usr/share/locale /rt/usr/share/gcc /rt/usr/share/gdb \
 && ln -s rocm-7.1.1 /rt/opt/rocm \
 && for d in bin lib lib64 sbin; do [ ! -e "/rt/$d" ] || { echo "/rt/$d would replace the base image's /$d" >&2; exit 1; }; done

FROM ${RUNTIME_IMAGE} AS amd-bench-base
COPY --from=rocm-runtime /rt/ /
COPY --from=bench-build /out/ /bench/
ENV PATH=/opt/rocm-7.1.1/bin:/usr/local/bin:/usr/bin:/bin
# /dev/kfd and /dev/dri/renderD* belong to the host's render and video groups, whose ids differ from host to host.
# Root reaches them with only --device; the binaries use test seeds and touch no key. Numeric, because the base
# image has no passwd entry for root.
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

# The third-party notices of one variant (container/build.sh --notices). The licence texts of the parts that are not
# crates come from the same packages as the parts, or from the source of the same version.
FROM base AS licenses-cpu
RUN mkdir /licenses

FROM licenses-cpu AS licenses-vulkan

FROM licenses-cpu AS licenses-cuda
COPY --from=cuda-image /usr/share/doc/cuda-cudart-dev-13-2/copyright /licenses/NVIDIA-CUDA-EULA.txt

FROM licenses-cpu AS licenses-rocm
COPY --from=rocm-sdk /licenses/ /licenses/

# The DPC++ release has no licence files. UMF v1.2.0 is the version that unified-runtime/source/common/CMakeLists.txt
# names at intel/llvm v7.2.1.
FROM licenses-cpu AS licenses-sycl
ARG L=raw.githubusercontent.com/intel/llvm/v7.2.1
ARG U=raw.githubusercontent.com/oneapi-src/unified-memory-framework/v1.2.0
ADD --checksum=sha256:410f3a23b4bbacbd246310d8c014a20af18cfc8c0d740ddf0f673ea20894da9c https://$L/sycl/LICENSE.TXT /licenses/libsycl-LICENSE.TXT
ADD --checksum=sha256:2241695d3d8deda2fb15d6ed6f7fede38c027f9e1bde1e9490c229be4f13bc51 https://$L/unified-runtime/LICENSE.TXT /licenses/unified-runtime-LICENSE.TXT
ADD --checksum=sha256:8e10a337d86f516fb49730c26995cf0215ebb39340b82c65e0246441a82da64b https://$U/LICENSE.TXT /licenses/umf-LICENSE.TXT
ADD --checksum=sha256:06666bca406e03627c81c1287678880801f717aa867ecb71cc39afd787a06e64 https://$U/licensing/third-party-programs.txt /licenses/umf-third-party-programs.txt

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

FROM scratch AS out-notices
COPY --from=build /out/ /
COPY --from=notices-build /out/ /

# The binaries of one variant (container/build.sh); the default target, so it stays last.
FROM scratch AS out
COPY --from=build /out/ /
