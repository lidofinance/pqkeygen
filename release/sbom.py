#!/usr/bin/env python3
"""Writes an SPDX 2.3 JSON SBOM for one release file, from what its build recorded.

usage: SOURCE_DATE_EPOCH=N sbom.py --version V --packages TSV [--debs LIST [--distro NAME]] FILE > FILE.spdx.json

  TSV       packages.tsv of container/notices.sh: the crates and runtime parts in the pqkeygen binary
  LIST      for an ISO, its .sources.txt (iso/notices.py): the Ubuntu packages on it and their source packages;
            for the image of the rented machine the same for Debian
  NAME      ubuntu-26.04 (default) or debian-13
Only the standard library, no network. The same input gives the same bytes.
"""

import argparse
import hashlib
import json
import os
import re
import sys
import time


def package(name, version, licence="NOASSERTION", source="NOASSERTION", purl=None, sha256=None):
    p = {
        "SPDXID": "SPDXRef-" + re.sub(r"[^A-Za-z0-9.-]", "-", f"{name}-{version}"),
        "name": name,
        "versionInfo": version,
        "downloadLocation": source,
        "filesAnalyzed": False,
        "licenseConcluded": "NOASSERTION",
        "licenseDeclared": licence,
        "copyrightText": "NOASSERTION",
    }
    if purl:
        p["externalRefs"] = [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": purl}]
    if sha256:
        p["checksums"] = [{"algorithm": "SHA256", "checksumValue": sha256}]
    return p


ap = argparse.ArgumentParser()
ap.add_argument("--version", required=True)
ap.add_argument("--packages", required=True)
ap.add_argument("--debs")
ap.add_argument("--distro", default="ubuntu-26.04")
ap.add_argument("file")
a = ap.parse_args()

with open(a.file, "rb") as f:
    digest = hashlib.file_digest(f, "sha256").hexdigest()
top = package(os.path.basename(a.file), a.version, sha256=digest)
top["SPDXID"] = "SPDXRef-release-file"

parts, licence_refs = [], set()
with open(a.packages, encoding="utf-8") as f:
    for line in f:
        name, version, licence, source, crate_hash = line.rstrip("\n").split("\t")
        is_crate = crate_hash != "-"
        # SPDX wants a URL here; the patch and commit of leanVM go into a comment.
        p = package(name, version, licence, source.split("@")[0].split(" ")[0],
                    f"pkg:cargo/{name}@{version}" if is_crate else None, crate_hash if is_crate else None)
        if "@" in source:
            p["comment"] = source
        licence_refs.update(re.findall(r"LicenseRef-[A-Za-z0-9.-]+", licence))
        parts.append(p)
if a.debs:
    with open(a.debs, encoding="utf-8") as f:
        for line in f:
            name, version, source, source_version = line.split()
            p = package(name, version, purl=f"pkg:deb/{a.distro.split('-')[0]}/{name}@{version.replace(':', '%3A')}?distro={a.distro}")
            p["SPDXID"] = p["SPDXID"].replace("SPDXRef-", "SPDXRef-deb-")
            p["sourceInfo"] = f"built from the source package {source} {source_version}"
            parts.append(p)
if not parts:
    sys.exit("sbom: no packages")
ids = [p["SPDXID"] for p in parts]
if len(set(ids)) != len(ids):
    sys.exit("sbom: two packages have the same name and version")

doc = {
    "spdxVersion": "SPDX-2.3",
    "dataLicense": "CC0-1.0",
    "SPDXID": "SPDXRef-DOCUMENT",
    "name": top["name"],
    "documentNamespace": "https://github.com/lidofinance/pqkeygen/sbom/" + digest,
    # The commit time, so two builds of one commit write the same file.
    "creationInfo": {
        "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(os.environ["SOURCE_DATE_EPOCH"]))),
        "creators": ["Tool: pqkeygen-release-sbom.py"],
    },
    "packages": [top] + parts,
    "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": top["SPDXID"]}]
    + [{"spdxElementId": top["SPDXID"], "relationshipType": "CONTAINS", "relatedSpdxElement": i} for i in ids],
}
if licence_refs:
    doc["hasExtractedLicensingInfos"] = [
        {"licenseId": r, "name": r[len("LicenseRef-"):], "extractedText": "See the notices file next to the release file."}
        for r in sorted(licence_refs)]
json.dump(doc, sys.stdout, indent=1, sort_keys=True)
print()
