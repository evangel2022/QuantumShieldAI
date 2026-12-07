#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build a container-aware CycloneDX SBOM for the QuantumShield AI daemon image.

WHY THIS EXISTS
---------------
The 12 existing SBOMs in `release/` are Cargo-level only: every component has
`type: library` and none represents an OS package. All 15 Critical/High CVE
findings are Debian OS packages, so those SBOMs cannot support the vulnerability
correlation an SBOM exists to enable.

The task forbids installing syft/trivy, and trivy's vulnerability DB download
already failed on this network. So rather than claim coverage we cannot produce,
this script builds the SBOM from data read directly out of the image's own dpkg
database -- no external scanner, no network.

WHAT IT PRODUCES
----------------
A CycloneDX 1.5 JSON document whose components are the image's installed Debian
packages, each with:
  * purl              pkg:deb/debian/<name>@<version>?arch=<arch>
  * bom-ref           a stable per-package reference
  * properties        dpkg status + source package (when recorded)
plus a metadata block naming the exact image digest and generation tool.

WHAT IT DOES NOT PRODUCE
------------------------
It does NOT include the Rust/cargo dependency graph. Merging the crate graph with
the OS inventory would require a tool that can resolve both and claim a single
document is complete. Instead this is published as the OS-package companion to
the existing crate-level SBOMs, and the two are named explicitly so no consumer
mistakes either for the whole picture.

USAGE
-----
    python docs/release/build_image_sbom.py <pkgs.txt> <out.json> <image_ref> <image_id>
"""

import datetime
import hashlib
import json
import sys


def main():
    if len(sys.argv) < 5:
        print("usage: build_image_sbom.py <pkgs.txt> <out.json> <image_ref> <image_id>")
        return 1

    pkgs_file, out_file, image_ref, image_id = sys.argv[1:5]

    packages = []
    with open(pkgs_file, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or "|" not in line:
                continue
            parts = line.split("|")
            if len(parts) < 5:
                continue
            name, version, arch, source, status = parts[0], parts[1], parts[2], parts[3], parts[4]
            if "installed" not in status:
                continue
            packages.append(
                {"name": name, "version": version, "arch": arch, "source": source, "status": status}
            )

    packages.sort(key=lambda p: p["name"])

    components = []
    for p in packages:
        purl = f"pkg:deb/debian/{p['name']}@{p['version']}?arch={p['arch']}"
        comp = {
            "type": "library",
            "bom-ref": purl,
            "name": p["name"],
            "version": p["version"],
            "purl": purl,
            "properties": [
                {"name": "qshield:dpkg:status", "value": p["status"]},
                {"name": "qshield:component-class", "value": "os-package"},
            ],
        }
        if p["source"]:
            comp["properties"].append({"name": "qshield:dpkg:source", "value": p["source"]})
        components.append(comp)

    body = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": "urn:uuid:" + hashlib.sha256(
            (image_id + "|os-packages").encode()
        ).hexdigest()[:32],
        "version": 1,
        "metadata": {
            "timestamp": datetime.datetime.now(datetime.timezone.utc)
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z"),
            "tools": [
                {
                    "vendor": "QuantumShield AI",
                    "name": "build_image_sbom.py",
                    "version": "1.0.0",
                }
            ],
            "component": {
                "type": "container",
                "bom-ref": image_ref + "@" + image_id,
                "name": "qshield/daemon",
                "version": image_ref,
                "description": (
                    "QuantumShield AI daemon container image. This document covers "
                    "OPERATING SYSTEM PACKAGES ONLY; see the separate crate-level "
                    "CycloneDX files for the Rust dependency graph."
                ),
                "properties": [
                    {"name": "qshield:image:digest", "value": image_id},
                    {"name": "qshield:sbom:scope", "value": "os-packages-only"},
                    {"name": "qshield:sbom:generator", "value": "dpkg-query (in-image)"},
                    {
                        "name": "qshield:sbom:limitation",
                        "value": "Excludes the Rust dependency graph; see release/*.cdx.json",
                    },
                ],
            },
        },
        "components": components,
    }

    with open(out_file, "w", encoding="utf-8") as fh:
        json.dump(body, fh, indent=2)
        fh.write("\n")

    print(f"wrote {out_file}")
    print(f"  os packages : {len(components)}")
    print(f"  image       : {image_ref}")
    print(f"  digest      : {image_id}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
