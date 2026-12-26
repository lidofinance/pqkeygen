#!/usr/bin/env bash
# Tests the release scripts and the notices scripts without a build, GitHub or Docker: a stub gh answers from files.
#
# usage: release/test.sh    needs cargo, git and python3; cargo fetches the crates once
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "${tmp:?}"' EXIT
fail=0 n=0
# expect ok|fail NAME [TEXT] -- COMMAND...: checks the exit status and, if given, that the output has TEXT.
expect() {
    local want=$1 name=$2 text='' rc=0
    shift 2
    if [ "$1" != -- ]; then text=$1; shift; fi
    shift
    "$@" >"$tmp/log" 2>&1 || rc=$?
    n=$((n + 1))
    if { [ "$want" = ok ] && [ $rc -ne 0 ]; } || { [ "$want" = fail ] && [ $rc -eq 0 ]; } ||
        { [ -n "$text" ] && ! grep -qF -- "$text" "$tmp/log"; }; then
        echo "FAIL $name (exit $rc)"
        sed 's/^/     /' "$tmp/log" | tail -15
        fail=1
    else
        echo "ok   $name"
    fi
}
# without FILE COMMAND...: runs the command while FILE is away.
# shellcheck disable=SC2329
without() {
    local rc=0 away
    away=$(mktemp -u "$tmp/away.XXXXXX")
    mv "$1" "$away"
    "${@:2}" || rc=$?
    mv "$away" "$1"
    return "$rc"
}

# gh: $GH_DIR/repo, ref and tagobj hold the answers; a missing file is an API error. It gives what the --jq queries of
# the scripts would, and records "release create" and "release delete". A file upload-fails makes the create fail.
mkdir "$tmp/bin" "$tmp/gh"
cat >"$tmp/bin/gh" <<'GH'
#!/usr/bin/env python3
import json, os, sys
d = os.environ["GH_DIR"]
if sys.argv[1] == "release":
    name = "deleted" if sys.argv[2] == "delete" else "created"
    open(f"{d}/{name}", "w").write("\n".join(sys.argv[1:]))
    sys.exit("gh: HTTP 500" if name == "created" and os.path.exists(d + "/upload-fails") else 0)
if sys.argv[2] == "--paginate":
    try:
        sys.stdout.write(open(d + "/releases").read())
    except OSError:
        sys.exit("gh: HTTP 502")
    sys.exit(0)
path = sys.argv[2]
key = "tagobj" if "/git/tags/" in path else "ref" if "/git/ref/" in path else "repo"
try:
    a = json.load(open(f"{d}/{key}"))
except OSError:
    sys.exit("gh: HTTP 502")
if key == "repo":
    print(a["visibility"] if a.get("visibility") is not None else "null")
elif key == "ref":
    print(a["object"]["type"], a["object"]["sha"])
else:
    v = a["verification"]
    print(a["tag"], a["object"]["type"], a["object"]["sha"], str(v["verified"]).lower(), v["reason"], a["tagger"]["email"])
GH
chmod +x "$tmp/bin/gh"
export PATH=$tmp/bin:$PATH GH_DIR=$tmp/gh GITHUB_REPOSITORY=example/repo
visibility() { printf '{"visibility": %s}\n' "$1" >"$GH_DIR/repo"; }

echo "== the NVIDIA ISO only in a private repo"
guard=$repo/release/require-private.sh isos=$repo/ci/iso-variants.sh
visibility '"private"'
expect ok private -- "$guard"
expect ok "private: both ISOs" '["cpu","nvidia"]' -- "$isos"
visibility '"public"'
expect fail public "is public" -- "$guard"
expect ok "public: cpu only" 'isos=["cpu"]' -- "$isos"
visibility '"internal"'
expect fail internal "is internal" -- "$guard"
expect ok "internal: cpu only" 'isos=["cpu"]' -- "$isos"
visibility null
expect fail "no visibility in the answer" "gave no visibility" -- "$guard"
expect fail "no visibility in the answer: no list" -- "$isos"
visibility '"Private "'
expect fail "unknown visibility" "gave no visibility" -- "$guard"
expect fail "API error" "cannot read" -- without "$GH_DIR/repo" "$guard"
expect fail "API error: no list" "cannot read" -- without "$GH_DIR/repo" "$isos"
expect fail "no repository name" -- env -u GITHUB_REPOSITORY "$guard"

echo "== the hash comparison"
compare=$repo/release/compare.sh sums=$tmp/SHA256SUMS
a=$tmp/a
mkdir "$a" "$tmp/empty"
head -c 100000 /dev/urandom >"$a/one.tar.gz"
echo two >"$a/two.iso"
cp -R "$a" "$tmp/same"
expect ok "identical builds" -- "$compare" "$a" "$tmp/same" "$sums"
expect ok "SHA256SUMS checks the files" -- env -C "$a" sha256sum --strict -c "$sums"
cp -R "$a" "$tmp/flipped"
# One bit of one byte.
python3 -I -c 'import sys
f = open(sys.argv[1], "r+b"); f.seek(50000); c = f.read(1)[0]; f.seek(50000); f.write(bytes([c ^ 1]))' "$tmp/flipped/one.tar.gz"
expect fail "one byte differs" "one.tar.gz" -- "$compare" "$a" "$tmp/flipped" "$sums"
expect fail "one byte differs: no SHA256SUMS" -- test -e "$sums"
mkdir "$tmp/fewer"
cp "$a/one.tar.gz" "$tmp/fewer/"
expect fail "a file is missing in one build" "two.iso" -- "$compare" "$a" "$tmp/fewer" "$sums"
expect fail "no files" "no files" -- "$compare" "$tmp/empty" "$tmp/empty" "$sums"

echo "== the tag and the draft"
work=$tmp/work
git clone -q --no-hardlinks "$repo" "$work"
cp -R "$repo/release" "$repo/container" "$work/"
head=$(git -C "$work" rev-parse HEAD)
main_is() { git -C "$work" update-ref refs/remotes/origin/main "$1"; }
main_is "$head"
tag=v$("$repo/release/version.sh")
tag_is() { # tag_is OBJECT_TYPE COMMIT VERIFIED
    printf '{"object": {"type": "%s", "sha": "1111"}}\n' "$1" >"$GH_DIR/ref"
    printf '{"tag": "%s", "object": {"type": "commit", "sha": "%s"}, "verification": {"verified": %s, "reason": "test"}, "tagger": {"email": "a@example.org"}}\n' \
        "$tag" "$2" "$3" >"$GH_DIR/tagobj"
}
check=$work/release/check-tag.sh
tag_is tag "$head" true
expect ok "signed tag" "is signed by" -- "$check" "$tag"
expect fail "tag and Cargo version differ" "Cargo.toml says" -- "$check" v9.9.9
expect fail "no such tag" "cannot read" -- without "$GH_DIR/ref" "$check" "$tag"
tag_is commit "$head" true
expect fail "lightweight tag" "not an annotated tag" -- "$check" "$tag"
tag_is tag "$head" false
expect fail "signature not verified" "not verified" -- "$check" "$tag"
tag_is tag 2222 true
expect fail "tag on another commit" "checked out is" -- "$check" "$tag"
tag_is tag "$head" true
main_is "$(git -C "$work" -c user.name=t -c user.email=t@example.org commit-tree "HEAD^{tree}" -m other)"
expect fail "commit not on main" "not on main" -- "$check" "$tag"
main_is "$head"

draft=$work/release/draft.sh
"$compare" "$a" "$tmp/same" "$sums" >/dev/null
sed '1s/^./x/' "$sums" >"$tmp/bad"
expect fail "draft: wrong hash" "does not match" -- "$draft" "$tag" "$a" "$tmp/bad" yes
cp -R "$a" "$tmp/more"
echo extra >"$tmp/more/extra"
expect fail "draft: a file too many" "other files" -- "$draft" "$tag" "$tmp/more" "$sums" yes
nv=$tmp/nv
cp -R "$a" "$nv"
echo iso >"$nv/pqkeygen-nvidia.iso"
"$compare" "$nv" "$nv" "$tmp/nvsums" >/dev/null
visibility '"public"'
expect fail "draft: NVIDIA ISO, public repo" "is public" -- "$draft" "$tag" "$nv" "$tmp/nvsums" yes
expect fail "draft: NVIDIA ISO, no answer" "cannot read" -- without "$GH_DIR/repo" "$draft" "$tag" "$nv" "$tmp/nvsums" yes
echo v0.0.1 >"$GH_DIR/releases"
expect fail "draft: releases not readable" "cannot read the releases" -- without "$GH_DIR/releases" "$draft" "$tag" "$a" "$sums" yes
echo "$tag" >>"$GH_DIR/releases"
expect fail "draft: one exists already" "already" -- "$draft" "$tag" "$a" "$sums" yes
echo v0.0.1 >"$GH_DIR/releases"
expect fail "none of these made a release" -- test -e "$GH_DIR/created"
touch "$GH_DIR/upload-fails"
expect fail "draft: the upload fails" "could not make the draft" -- "$draft" "$tag" "$a" "$sums" yes
expect ok "its partial draft is deleted" -- grep -qx -e "$tag" "$GH_DIR/deleted"
rm "$GH_DIR/upload-fails"
expect ok "draft: no NVIDIA file, public repo" -- "$draft" "$tag" "$a" "$sums" yes
expect ok "it is a draft" -- grep -qx -e --draft "$GH_DIR/created"
visibility '"private"'
expect ok "draft: NVIDIA ISO, private repo" -- "$draft" "$tag" "$nv" "$tmp/nvsums" yes
expect ok "it has the ISO" -- grep -q 'pqkeygen-nvidia.iso$' "$GH_DIR/created"
expect ok "the notes have the status line" "**For Ethereum devnets and testnets, not for mainnet. It has no audit, and none is planned.**" -- "$repo/release/notes.sh" "$a" yes
expect ok "the notes say there is no attestation" "no build attestation" -- "$repo/release/notes.sh" "$a" no

echo "== the notices of a binary"
vendor=$tmp/vendor lic=$tmp/licenses
(cd "$repo" && cargo vendor --locked --versioned-dirs "$vendor" >/dev/null 2>&1)
rust=$(rustc --version | cut -d' ' -f2)
mkdir -p "$lic/rust-$rust"
echo "<p>std notices</p>" >"$lic/rust-$rust/COPYRIGHT-library.html"
for f in NVIDIA-CUDA-EULA.txt HIP-LICENSE.md ROCm-Device-Libs-LICENSE.TXT libsycl-LICENSE.TXT unified-runtime-LICENSE.TXT \
    umf-LICENSE.TXT umf-third-party-programs.txt; do echo "text of $f" >"$lic/$f"; done
# Called through expect.
# shellcheck disable=SC2329
notices() { (cd "$work" && bash container/notices.sh "$1" 1 "$vendor" "$lic" "$tmp/notices"); }
for v in cpu cuda rocm sycl vulkan; do expect ok "$v" "notices: " -- notices "$v"; done
subtle=("$vendor"/subtle-*/LICENSE)
expect fail "a crate without a licence file" "subtle" -- without "${subtle[0]}" notices cpu
expect fail "and no notices are left" -- test -e "$tmp/notices/THIRD-PARTY-NOTICES.txt"
hashes=("$work"/container/licenses/bitcoin_hashes-*)
expect fail "no text for a crate that ships none" "bitcoin_hashes" -- without "${hashes[0]}" notices cpu
expect fail "leanVM's licence" "lean_xmss" -- without "$work/third_party/leanvm/LICENSE-MIT" \
    without "$work/third_party/leanvm/LICENSE-APACHE" notices cpu
expect fail "the standard library" "Rust standard library" -- without "$lic/rust-$rust/COPYRIGHT-library.html" notices cpu
expect fail "the CUDA EULA" "libcudart_static" -- without "$lic/NVIDIA-CUDA-EULA.txt" notices cuda
expect fail "a DPC++ runtime part" "unified-memory-framework" -- without "$lic/umf-third-party-programs.txt" notices sycl
expect fail "a ROCm part" "HIP" -- without "$lic/HIP-LICENSE.md" notices rocm

echo "== the notices of an ISO"
root=$tmp/root boot=$tmp/boot bin=$tmp/binary
doc() { # doc TREE PACKAGE TEXT
    mkdir -p "$1/usr/share/doc/$2"
    printf '%s\n' "$3" >"$1/usr/share/doc/$2/copyright"
}
nvidia="NVIDIA Corporation
License: NVIDIA-graphics-drivers"
nvpackages=(libnvidia-compute-1 nvidia-firmware-1 nvidia-kernel-common-1 linux-modules-nvidia-1-open)
bootpackages=(shim-signed grub-efi-amd64-signed grub-pc-bin)
doc "$root" bash GPL
for p in "${nvpackages[@]}"; do doc "$root" "$p" "$nvidia"; done
for p in "${bootpackages[@]}"; do doc "$boot" "$p" text; done
for p in bash "${nvpackages[@]}" "${bootpackages[@]}"; do echo "$p 1 src 1"; done >"$tmp/sources"
mkdir -p "$root/usr/share/common-licenses" "$bin"
echo gpl >"$root/usr/share/common-licenses/GPL-2"
echo "Third-party notices for pqkeygen (cuda): NVIDIA CUDA Toolkit EULA" >"$bin/THIRD-PARTY-NOTICES.txt"
manifest() {
    python3 -I -c 'import json, sys
json.dump({"packages": [{"name": n, "version": "1"} for n in sys.argv[1:]]}, sys.stdout)' "$@" >"$tmp/manifest"
}
# shellcheck disable=SC2329
iso_notices() { python3 -I "$repo/iso/notices.py" "$1" "$tmp/manifest" "$root" "$boot" "$bin" "$tmp/sources" "$tmp/iso"; }
manifest bash
expect ok cpu "4 packages" -- iso_notices cpu
expect fail "nvidia without NVIDIA's packages" "no libnvidia-compute-" -- iso_notices nvidia
manifest bash "${nvpackages[@]}"
expect ok nvidia "8 packages" -- iso_notices nvidia
expect fail "no copyright file" "bash 1: no copyright" -- without "$root/usr/share/doc/bash/copyright" iso_notices cpu
expect fail "no NVIDIA licence" "nvidia-firmware-1: NVIDIA" -- without "$root/usr/share/doc/nvidia-firmware-1/copyright" iso_notices nvidia
expect fail "no CUDA EULA" "CUDA EULA" -- without "$bin/THIRD-PARTY-NOTICES.txt" iso_notices nvidia
expect fail "no source package" "no source package" -- without "$tmp/sources" iso_notices cpu
cp -R "$root" "$tmp/image"
expect ok "NVIDIA files unmodified" "files as packaged" -- "$repo/iso/check-unmodified.sh" "$root" "$tmp/image"
echo x >>"$tmp/image/usr/share/doc/nvidia-firmware-1/copyright"
expect fail "an NVIDIA file changed" "differs" -- "$repo/iso/check-unmodified.sh" "$root" "$tmp/image"
doc "$root" libnvidia-compute-1 "some other text"
expect fail "another text instead of NVIDIA's" "libnvidia-compute-1: NVIDIA" -- iso_notices nvidia

if [ "$fail" = 0 ]; then echo "release/test.sh: $n checks passed"; fi
exit "$fail"
