#!/usr/bin/env python3
"""Writes the third-party notices of an ISO and the list of its source packages. Runs in the ISO's build container.

usage: notices.py VARIANT MANIFEST ROOT BOOT BINDIR SOURCES OUT

  VARIANT   cpu, nvidia, vulkan, rocm or sycl
  MANIFEST  mkosi's package list of ROOT
  ROOT      the system the ISO boots
  BOOT      the packages of the boot loaders, which are on the ISO outside ROOT: a directory with usr/share/doc
  BINDIR    output of container/build.sh, with THIRD-PARTY-NOTICES.txt if it was built with --notices
  SOURCES   lines "package version source-package source-version", from apt
  OUT       prefix of the output: OUT.notices.txt, and OUT.sources.txt with the SOURCES lines of the ISO's packages

Fails if a package has no copyright file or no source entry. For nvidia it also fails if NVIDIA's packages or their
licence text are not in ROOT, or if the binary's notices lack the CUDA EULA. For rocm it fails without the HIP runtime
and its licence, for sycl without Intel's Level Zero driver and compiler and theirs. A BINDIR without notices is allowed for the others, for local builds; release/package.sh refuses such an ISO.
"""

import json
import os
import sys

BOOT_PACKAGES = ["shim-signed", "grub-efi-amd64-signed", "grub-pc-bin"]
# Prefix of each NVIDIA package, and a line its copyright file must have.
NVIDIA = {
    "libnvidia-compute-": "License: NVIDIA-graphics-drivers",
    "nvidia-firmware-": "License: NVIDIA-graphics-drivers",
    "nvidia-kernel-common-": "License: NVIDIA-graphics-drivers",
    "linux-modules-nvidia-": "",
}
RULE = "=" * 100

variant, manifest, root, boot, bindir, sources, out = sys.argv[1:]
errors = []


def read(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def copyright_of(tree, name):
    """The package's copyright file. /usr/share/doc/NAME may be a link to another package's directory; an absolute
    link would leave the tree, so it is resolved inside it."""
    path = os.path.join(tree, "usr/share/doc", name)
    if os.path.islink(path):
        target = os.readlink(path)
        path = tree + target if target.startswith("/") else os.path.join(os.path.dirname(path), target)
    return read(os.path.join(path, "copyright"))


with open(manifest, encoding="utf-8") as f:
    packages = [(p["name"], p["version"], root) for p in json.load(f)["packages"]]
if not packages:
    sys.exit("iso notices: the manifest lists no packages")
source_of = {}
for line in read(sources).splitlines():
    name, version, source, source_version = line.split()
    source_of[name, version] = (source, source_version)
for name in BOOT_PACKAGES:
    versions = [v for n, v in source_of if n == name]
    if len(versions) == 1:
        packages.append((name, versions[0], boot))
    else:
        errors.append(f"{name}: {len(versions)} versions in the source list, want 1")

if variant == "nvidia":
    for prefix, line in NVIDIA.items():
        found = [n for n, _, _ in packages if n.startswith(prefix)]
        if not found:
            errors.append(f"no {prefix}* package in the ISO")
        for name in found:
            text = copyright_of(root, name)
            if "NVIDIA" not in text or line not in text:
                errors.append(f"{name}: NVIDIA's licence text is missing")

if variant == "rocm" and "License: Expat" not in copyright_of(root, "libamdhip64-7"):
    errors.append("the HIP runtime or its licence is missing")
if variant == "sycl":
    for name in ["libze1", "libze-intel-gpu1", "libigc2"]:
        if "License: MIT" not in copyright_of(root, name):
            errors.append(f"{name} or its licence is missing")

binary = read(os.path.join(bindir, "THIRD-PARTY-NOTICES.txt"))
if variant == "nvidia" and "NVIDIA CUDA Toolkit" not in binary:
    errors.append("the pqkeygen binary has no notices with the CUDA EULA (container/build.sh --notices cuda)")
if not binary:
    print("iso notices: the pqkeygen binary came without notices; this ISO cannot be released", file=sys.stderr)

notices = [f"Third-party notices for the pqkeygen offline ISO ({variant})\n\n"
           "The ISO contains the Ubuntu packages below and pqkeygen. The package licences come first, as in\n"
           "/usr/share/doc/<package>/copyright on the ISO, then the common licences they refer to, then the notices of\n"
           "the pqkeygen binary.\n"]
listing = []
for name, version, tree in sorted(packages):
    text = copyright_of(tree, name)
    if not text.strip():
        errors.append(f"{name} {version}: no copyright file")
    notices.append(f"\n{RULE}\n{name} {version}\n\n{text.rstrip()}\n")
    if (name, version) in source_of:
        listing.append(f"{name} {version} %s %s" % source_of[name, version])
    else:
        errors.append(f"{name} {version}: no source package known")

common = os.path.join(root, "usr/share/common-licenses")
for name in sorted(os.listdir(common) if os.path.isdir(common) else []):
    if not os.path.islink(os.path.join(common, name)):
        notices.append(f"\n{RULE}\n/usr/share/common-licenses/{name}\n\n{read(os.path.join(common, name)).rstrip()}\n")
if len(notices) == 1 + len(packages):
    errors.append("no /usr/share/common-licenses in the ISO")
notices.append(f"\n{RULE}\n{binary}")

if errors:
    sys.exit("iso notices: " + "\niso notices: ".join(errors))
with open(out + ".notices.txt", "w", encoding="utf-8") as f:
    f.write("".join(notices))
with open(out + ".sources.txt", "w", encoding="utf-8") as f:
    f.write("\n".join(listing) + "\n")
print(f"iso notices: {len(packages)} packages")
