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
expect ok "draft" -- "$draft" "$tag" "$a" "$sums" yes
expect ok "it is a draft" -- grep -qx -e --draft "$GH_DIR/created"
expect ok "draft: NVIDIA ISO" -- "$draft" "$tag" "$nv" "$tmp/nvsums" yes
expect ok "it has the ISO" -- grep -q 'pqkeygen-nvidia.iso$' "$GH_DIR/created"
expect ok "the notes have the status line" "**For Ethereum devnets and testnets, not for mainnet.**" -- "$repo/release/notes.sh" "$a" yes
expect ok "the notes say there is no attestation" "no build attestation" -- "$repo/release/notes.sh" "$a" no
expect ok "the notes say where the source is" "apt source --snapshot 2" -- "$repo/release/notes.sh" "$a" yes
echo iso >"$tmp/more/pqkeygen-rocm.iso"
expect ok "the notes say what the rocm ISO is" "The \`rocm\` ISO is for AMD GPUs" -- "$repo/release/notes.sh" "$tmp/more" yes
echo iso >"$tmp/more/pqkeygen-sycl.iso"
expect ok "the notes say what the sycl ISO is" "The \`sycl\` ISO is for Intel Arc cards" -- "$repo/release/notes.sh" "$tmp/more" yes
expect ok "the notes name NVIDIA's licence" "NVIDIA's driver licence" -- "$repo/release/notes.sh" "$nv" yes

echo "== the image of the rented machine"
# A build as container/build.sh --notices tee leaves it. The packer looks at the hashes, not into the archive.
image=$tmp/image-build idist=$tmp/image-dist names=$work/crates/tee/src/release.json
hash=sha256:$(printf '3%.0s' {1..64})
mkdir "$image"
echo archive >"$image/image.oci.tar"
printf '{"variant": "tee", "gpu": "cuda", "pqkeygen_dirty": false, "pqkeygen_commit": "%s", "image_manifest_digest": "%s"}\n' \
    "$head" "$hash" >"$image/build-info.json"
(cd "$image" && sha256sum image.oci.tar build-info.json >SHA256SUMS)
echo notices >"$image/THIRD-PARTY-NOTICES.txt"
printf 'x\t1\tMIT\thttps://example.org\t-\n' >"$image/packages.tsv"
echo "curl 8.14.1-2 curl 8.14.1-2" >"$image/sources.txt"
pack=("$work/release/package.sh" tee-image cuda "$image" "$idist")
name_image() { sed -i "s/\"image_digests\": \[.*\]/\"image_digests\": [$1]/" "$names"; }
name_image ""
expect ok "no image as long as release.json names none" "this release has none" -- "${pack[@]}"
expect fail "and no file" -- test -n "$(ls "$idist")"
name_image "\"${hash/3/4}\""
expect fail "release.json names another image" "release.json names" -- "${pack[@]}"
name_image "\"$hash\", \"${hash/3/4}\""
expect fail "release.json names two images" "release.json names" -- "${pack[@]}"
name_image "\"$hash\""
for f in THIRD-PARTY-NOTICES.txt packages.tsv sources.txt; do
    expect fail "the image without $f" "$f: build with --notices" -- without "$image/$f" "${pack[@]}"
done
expect ok "the image" "tee-image.oci.tar" -- "${pack[@]}"
version=$("$repo/release/version.sh")
for f in "" .notices.txt .sources.txt .spdx.json; do
    expect ok "the release has the image's file$f" -- test -s "$idist/pqkeygen-$version-tee-image.oci.tar$f"
done
expect ok "its packages are Debian's" "pkg:deb/debian/curl@8.14.1-2?distro=debian-13" -- cat "$idist/pqkeygen-$version-tee-image.oci.tar.spdx.json"
expect ok "the tool looks for the file under this name" "-tee-image.oci.tar" -- grep -F 'format!("pqkeygen-{}-tee-image.oci.tar"' "$repo/crates/tee-online/src/image.rs"
expect ok "the notes say what the image is" "pqkeygen-tee\` does, and checks its hash" -- "$repo/release/notes.sh" "$idist" yes
echo changed >"$image/image.oci.tar"
expect fail "the image changed after the build" "does not match its SHA256SUMS" -- "${pack[@]}"
git -C "$work" checkout -q -- crates/tee/src/release.json

echo "== pqkeygen-tee and its installer"
# A program that says its version, in a release on a web server of this test. The installer that is shipped knows no other
# address, so the test changes the address in a copy.
online=$tmp/online-build odist=$tmp/online-dist www=$tmp/www
mkdir -p "$online/bin" "$www"
printf '#!/bin/sh\necho "pqkeygen-tee %s"\n' "$version" >"$online/bin/pqkeygen-tee-linux-x86_64"
cp "$online/bin/pqkeygen-tee-linux-x86_64" "$online/bin/pqkeygen-tee-linux-arm64"
echo "# for ARM" >>"$online/bin/pqkeygen-tee-linux-arm64"
printf '{"variant": "tee-online", "pqkeygen_dirty": false, "pqkeygen_commit": "%s"}\n' "$head" >"$online/build-info.json"
(cd "$online" && sha256sum bin/* build-info.json >SHA256SUMS)
echo notices >"$online/THIRD-PARTY-NOTICES.txt"
cp "$image/packages.tsv" "$online/"
tool=("$work/release/package.sh" tee-online all "$online" "$odist")
expect fail "pqkeygen-tee without notices" "no notices" -- without "$online/THIRD-PARTY-NOTICES.txt" "${tool[@]}"
expect ok "pqkeygen-tee" "install.sh" -- "${tool[@]}"
cp "$odist/install.sh" "$tmp/first.sh"
"${tool[@]}" >/dev/null
expect ok "a second time the same bytes" -- cmp "$tmp/first.sh" "$odist/install.sh"
"$compare" "$odist" "$odist" "$sums" >/dev/null
expect ok "install.sh is in SHA256SUMS" "install.sh" -- cat "$sums"
for a in x86_64 arm64; do
    f=pqkeygen-tee-$version-linux-$a.tar.gz
    expect ok "install.sh has the hash of $f" -- grep -qF "$(sha256sum "$odist/$f" | cut -d' ' -f1)" "$odist/install.sh"
done
# shellcheck disable=SC2016
expect ok "install.sh has the address of its own release" -- grep -qF 'releases/download/v$version"' "$odist/install.sh"
expect ok "the notes say that there is no image" "You cannot use it yet." -- "$repo/release/notes.sh" "$odist" yes
mkdir "$tmp/both"
touch "$tmp/both/install.sh" "$tmp/both/pqkeygen-$version-tee-image.oci.tar"
# shellcheck disable=SC2329
with_image() { ! "$repo/release/notes.sh" "$tmp/both" yes | grep "You cannot use it yet."; }
expect ok "but not if the release has one" -- with_image
expect ok "the notes have the line for it" "download/v$version/install.sh | sh" -- "$repo/release/notes.sh" "$odist" yes
if command -v shellcheck >/dev/null; then expect ok "shellcheck" -- shellcheck -s sh "$odist/install.sh"; fi

cp "$odist"/*.tar.gz "$www/"
python3 -I -u -c 'import functools, http.server, sys
h = functools.partial(http.server.SimpleHTTPRequestHandler, directory=sys.argv[1])
s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), h)
print(s.server_port, flush=True)
s.serve_forever()' "$www" >"$tmp/port" 2>/dev/null &
server=$!
trap 'kill "$server" 2>/dev/null; rm -rf "${tmp:?}"' EXIT
until [ -s "$tmp/port" ]; do sleep 0.1; done
test_copy() { sed "s|https://github.com/[^\"]*|http://127.0.0.1:$(cat "$tmp/port")|; s/'=https'/'=http'/g" "$1"; }
test_copy "$odist/install.sh" >"$tmp/install.sh"
# A computer with few programs: path NAME... makes a folder with them.
tools=(sh uname id mktemp rm cut sha256sum tar gzip mkdir cp chmod mv printf cat)
path() {
    local d=$tmp/path-$1 p
    shift
    rm -rf "$d"
    mkdir "$d"
    for p in "${tools[@]}" "$@"; do ln -s "$(type -P "$p")" "$d/$p"; done
    echo "$d"
}
home=$tmp/home
# install SHELL PATH SCRIPT [arguments]: as curl | sh does it.
# shellcheck disable=SC2329
install() { env -i HOME="$home" PATH="$2" "$(type -P "$1")" -s -- "${@:4}" <"$3"; }
curl_only=$(path curl curl) wget_only=$(path wget wget)
neither=$(path neither)
here=$home/.local/bin/pqkeygen-tee
for s in dash bash; do
    s=$(command -v "$s")
    for p in "$curl_only" "$wget_only"; do
        rm -rf "$home"
        expect ok "${s##*/} with ${p##*-}" "Installed: $here" -- install "$s" "$p" "$tmp/install.sh"
        expect ok "it is the program" "pqkeygen-tee $version" -- "$here"
        expect ok "a second run" "Installed: $here" -- install "$s" "$p" "$tmp/install.sh"
    done
    expect fail "${s##*/} without curl and wget" "no curl and no wget" -- install "$s" "$neither" "$tmp/install.sh"
done
echo "an older version" >"$here"
expect ok "an update" -- install dash "$curl_only" "$tmp/install.sh"
expect ok "it replaced the old one" "pqkeygen-tee $version" -- "$here"
expect ok "it says how to remove it" "To remove it: rm '$here'" -- install dash "$curl_only" "$tmp/install.sh"
expect ok "it says what is missing" "gcloud is missing." -- install dash "$curl_only" "$tmp/install.sh"
expect ok "it names the PATH" "is not in your PATH" -- install dash "$curl_only" "$tmp/install.sh"
# shellcheck disable=SC2329
quiet() { ! install dash "$curl_only:$home/.local/bin" "$tmp/install.sh" | grep "not in your PATH"; }
expect ok "but not if the folder is there" -- quiet
expect ok "another folder" "Installed: $tmp/a folder/pqkeygen-tee" -- install dash "$curl_only" "$tmp/install.sh" --dir "$tmp/a folder"
expect fail "a folder in the place of the program" "is a folder" -- \
    install dash "$curl_only" "$tmp/install.sh" --dir "$(mkdir -p "$tmp/taken/pqkeygen-tee" && echo "$tmp/taken")"
expect ok "nothing is in it" -- test -z "$(ls -A "$tmp/taken/pqkeygen-tee")"
# Somebody else who can write to the folder puts a link at the name that the script used to take.
mkdir "$tmp/shared"
echo mine >"$tmp/my-file"
ln -s "$tmp/my-file" "$tmp/shared/.pqkeygen-tee.new"
expect ok "a link in a shared folder" "Installed: " -- install dash "$curl_only" "$tmp/install.sh" --dir "$tmp/shared"
expect ok "the script does not write through it" -- grep -qx mine "$tmp/my-file"
expect ok "the program is no link" -- test ! -L "$tmp/shared/pqkeygen-tee"
# shellcheck disable=SC2329
as_root() {
    mkdir -p "$tmp/root"
    printf '#!/bin/sh\necho 0\n' >"$tmp/root/id"
    chmod +x "$tmp/root/id"
    install dash "$tmp/root:$curl_only" "$tmp/install.sh" "$@"
}
expect ok "root is told" "You are root, so this installs for root only" -- as_root
# shellcheck disable=SC2329
root_with_folder() { ! as_root --dir "$tmp/shared" | grep "You are root"; }
expect ok "but not with a folder of his own" -- root_with_folder
expect fail "a wrong argument" "usage: " -- install dash "$curl_only" "$tmp/install.sh" --no
# Everything that is wrong leaves the old program as it is, and no other file.
echo "the old one" >"$here"
# shellcheck disable=SC2329
untouched() { [ "$(cat "$here")" = "the old one" ] && [ "$(ls -A "$home/.local/bin")" = pqkeygen-tee ]; }
archive=$www/pqkeygen-tee-$version-linux-x86_64.tar.gz
if [ "$(uname -m)" != x86_64 ]; then archive=$www/pqkeygen-tee-$version-linux-arm64.tar.gz; fi
cp "$archive" "$tmp/good.tar.gz"
printf x >>"$archive"
expect fail "another file" "another hash" -- install dash "$curl_only" "$tmp/install.sh"
head -c 200 "$tmp/good.tar.gz" >"$archive"
expect fail "a file that is cut" "another hash" -- install dash "$wget_only" "$tmp/install.sh"
rm "$archive"
for p in "$curl_only" "$wget_only"; do expect fail "no file, ${p##*-}" "the download failed" -- install dash "$p" "$tmp/install.sh"; done
cp "$tmp/good.tar.gz" "$archive"
# The script itself is cut, at every line and in the last one.
# shellcheck disable=SC2329
cut_scripts() {
    local n s all last
    all=$(wc -l <"$tmp/install.sh")
    for s in dash bash; do
        for n in $(seq 1 $((all - 1))); do
            head -n "$n" "$tmp/install.sh" >"$tmp/cut.sh"
            install "$s" "$curl_only" "$tmp/cut.sh" >"$tmp/cut.log" 2>&1 || true
            if ! untouched || grep -q Downloading "$tmp/cut.log"; then echo "$s ran $n lines"; return 1; fi
        done
        # Every place in the last line, but for the newline at its end.
        last=$(tail -n 1 "$tmp/install.sh")
        for n in $(seq 1 $((${#last} - 1))); do
            { head -n $((all - 1)) "$tmp/install.sh" && printf %s "${last:0:n}"; } >"$tmp/cut.sh"
            install "$s" "$curl_only" "$tmp/cut.sh" >"$tmp/cut.log" 2>&1 || true
            if ! untouched || grep -q Downloading "$tmp/cut.log"; then echo "$s ran ${last:0:n}"; return 1; fi
        done
    done
}
expect ok "a cut script runs nothing" -- cut_scripts
# uname says another system.
mkdir "$tmp/mac" "$tmp/with-gh"
# shellcheck disable=SC2016
printf '#!/bin/sh\n[ "$1" = -s ] && echo Darwin || echo arm64\n' >"$tmp/mac/uname"
chmod +x "$tmp/mac/uname"
expect fail "a Mac" "has no pqkeygen-tee for Darwin-arm64" -- install dash "$tmp/mac:$curl_only" "$tmp/install.sh"
# A gh that is signed in, or not, and what it says about the file.
fake_gh() {
    printf '#!/bin/sh\ncase "$*" in\n"auth status") exit %s ;;\n"attestation verify "*) exit %s ;;\nesac\n' "$1" "$2" >"$tmp/with-gh/gh"
    chmod +x "$tmp/with-gh/gh"
}
fake_gh 0 1
expect fail "GitHub did not build the file" "GitHub does not confirm" -- install dash "$tmp/with-gh:$curl_only" "$tmp/install.sh"
expect ok "after all of this the old program is there" -- untouched
fake_gh 1 1
expect ok "gh without a sign-in" "To check who built it: gh auth login" -- install dash "$tmp/with-gh:$curl_only" "$tmp/install.sh"
fake_gh 0 0
expect ok "GitHub built the file" "GitHub confirms" -- install dash "$tmp/with-gh:$curl_only" "$tmp/install.sh"
ATTESTED=no "${tool[@]}" >/dev/null
test_copy "$odist/install.sh" >"$tmp/install.sh"
fake_gh 0 1
expect ok "a release without attestations" "Installed: " -- install dash "$tmp/with-gh:$curl_only" "$tmp/install.sh"
# Linux sees the gcloud of Windows in WSL. Here only the script's rule is tested.
expect ok "the gcloud of Windows is none" "/mnt/?/*) say \"gcloud is missing" -- cat "$odist/install.sh"

echo "== the notices of a binary"
vendor=$tmp/vendor lic=$tmp/licenses
(cd "$repo" && cargo vendor --locked --versioned-dirs "$vendor" >/dev/null 2>&1)
rust=$(rustc --version | cut -d' ' -f2)
mkdir -p "$lic/rust-$rust"
echo "<p>std notices</p>" >"$lic/rust-$rust/COPYRIGHT-library.html"
for f in NVIDIA-CUDA-EULA.txt HIP-LICENSE.md ROCm-Device-Libs-LICENSE.TXT libsycl-LICENSE.TXT unified-runtime-LICENSE.TXT \
    umf-LICENSE.TXT umf-third-party-programs.txt; do echo "text of $f" >"$lic/$f"; done
dpcpp=$work/container/licenses/dpcpp-7.2.1
cp "$dpcpp"/{zstd,emhash,level-zero,hwloc}-* "$lic/"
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
for p in zstd emhash level-zero hwloc; do
    for f in "$lic/$p"-*; do expect fail "a part inside the DPC++ libraries: ${f##*/}" "$p" -- without "$f" notices sycl; done
done
expect ok "the DPC++ licence texts are as in ORIGIN.txt" -- \
    bash -c 'cd "$1" && grep -v "^#" ORIGIN.txt | cut -d" " -f1-3 | sha256sum --quiet --strict -c' _ "$dpcpp"
# shellcheck disable=SC2329
tee_notices() { (cd "$work" && TITLE="the image" PROGRAMS="pqkeygen pqkeygen-tee-machine" bash container/notices.sh cuda 0 "$vendor" "$lic" "$tmp/notices"); }
expect ok "the image of the rented machine" "notices: " -- tee_notices
expect ok "under its own name" -- grep -qx "Third-party notices for the image" "$tmp/notices/THIRD-PARTY-NOTICES.txt"
expect ok "with the crates of its own program" "hpke" -- cut -f1 "$tmp/notices/packages.tsv"
# shellcheck disable=SC2329
online_notices() { (cd "$work" && TITLE=pqkeygen-tee MUSL=1 PROGRAMS=pqkeygen-tee-online bash container/notices.sh cpu 0 "$vendor" "$lic" "$tmp/notices"); }
expect ok "pqkeygen-tee" "notices: " -- online_notices
expect ok "under its own name too" -- grep -qx "Third-party notices for pqkeygen-tee" "$tmp/notices/THIRD-PARTY-NOTICES.txt"
expect ok "with musl" "musl 1.2.5 (MIT)" -- grep -F "musl 1.2.5" "$tmp/notices/THIRD-PARTY-NOTICES.txt"
expect fail "without the text of musl" "musl" -- without "$work/container/licenses/musl-1.2.5.txt" online_notices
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
manifest bash
expect fail "sycl without Intel's driver" "libigc2 or its licence is missing" -- iso_notices sycl
for p in libze1 libze-intel-gpu1 libigc2; do doc "$root" "$p" "License: MIT"; done
expect ok sycl "4 packages" -- iso_notices sycl

if [ "$fail" = 0 ]; then echo "release/test.sh: $n checks passed"; fi
exit "$fail"
