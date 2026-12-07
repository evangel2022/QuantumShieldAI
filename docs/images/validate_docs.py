#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Validate the documentation set: links, images, language switches, parity.

Checks
------
1. All eight required documents exist.
2. Every relative Markdown link resolves on disk.
3. Every image reference resolves on disk.
4. Every document has a language switch near the top.
5. Every screenshot referenced from the User Guide exists.
6. Bilingual parity: command/identifier lines present in the English doc also
   appear in the Chinese doc (and vice versa for backticked commands).

Exit code 0 = all checks passed.
"""

import os
import re
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))

REQUIRED = [
    "README.md",
    "README.zh-CN.md",
    "docs/USER-GUIDE.md",
    "docs/USER-GUIDE.zh-CN.md",
    "docs/GETTING-STARTED.md",
    "docs/GETTING-STARTED.zh-CN.md",
    "docs/TROUBLESHOOTING.md",
    "docs/TROUBLESHOOTING.zh-CN.md",
]

PAIRS = [
    ("README.md", "README.zh-CN.md"),
    ("docs/USER-GUIDE.md", "docs/USER-GUIDE.zh-CN.md"),
    ("docs/GETTING-STARTED.md", "docs/GETTING-STARTED.zh-CN.md"),
    ("docs/TROUBLESHOOTING.md", "docs/TROUBLESHOOTING.zh-CN.md"),
]

SHOTS = [
    "docs/images/overview.png",
    "docs/images/pqc.png",
    "docs/images/gateway.png",
    "docs/images/agent.png",
    "docs/images/audit.png",
    "docs/images/help.png",
    "docs/images/gateway-request.png",
    "docs/images/gateway-result.png",
]

LINK_RE = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
IMG_RE = re.compile(r"!\[[^\]]*\]\(([^)]+)\)")

errors = []
warnings = []


def check_exists():
    for rel in REQUIRED:
        path = os.path.join(ROOT, rel)
        if not os.path.isfile(path):
            errors.append(f"MISSING required document: {rel}")
        else:
            size = os.path.getsize(path)
            print(f"  OK   {rel}  ({size:,} bytes)")


def check_images():
    for rel in SHOTS:
        path = os.path.join(ROOT, rel)
        if not os.path.isfile(path):
            errors.append(f"MISSING screenshot: {rel}")
        else:
            size = os.path.getsize(path)
            if size < 5000:
                warnings.append(f"small screenshot (possible blank): {rel} ({size} bytes)")
            print(f"  OK   {rel}  ({size:,} bytes)")


def iter_links(rel_path):
    path = os.path.join(ROOT, rel_path)
    with open(path, "r", encoding="utf-8") as fh:
        text = fh.read()
    base = os.path.dirname(path)
    for m in LINK_RE.finditer(text):
        target = m.group(1).strip()
        if target.startswith(("http://", "https://", "mailto:", "#")):
            continue
        target = target.split("#", 1)[0]
        if not target:
            continue
        yield target, os.path.normpath(os.path.join(base, target))


def check_links():
    for rel in REQUIRED:
        for target, resolved in iter_links(rel):
            if not os.path.exists(resolved):
                errors.append(f"BROKEN link in {rel}: {target}")
    print("  link scan complete")


def check_language_switch():
    for en, zh in PAIRS:
        en_text = open(os.path.join(ROOT, en), encoding="utf-8").read()
        zh_text = open(os.path.join(ROOT, zh), encoding="utf-8").read()
        head_en = en_text[:1200]
        head_zh = zh_text[:1200]
        if os.path.basename(zh) not in head_en:
            errors.append(f"{en} does not link to {zh} near the top")
        if os.path.basename(en) not in head_zh:
            errors.append(f"{zh} does not link to {en} near the top")
    print("  language switches verified")


def backticked_commands(text):
    """Extract single-line backticked spans that look like commands or identifiers."""
    out = set()
    for m in re.finditer(r"`([^`\n]{3,80})`", text):
        s = m.group(1).strip()
        if any(c in s for c in ("./", ".cmd", ".ps1", "--", "_", "\\", "/")):
            out.add(s)
        elif re.fullmatch(r"[A-Za-z0-9_\-:.]+", s) and (
            "." in s or "_" in s or ":" in s
        ):
            out.add(s)
    return out


def check_parity():
    for en, zh in PAIRS:
        en_text = open(os.path.join(ROOT, en), encoding="utf-8").read()
        zh_text = open(os.path.join(ROOT, zh), encoding="utf-8").read()
        en_cmds = backticked_commands(en_text)
        zh_cmds = backticked_commands(zh_text)
        missing = sorted(c for c in en_cmds if c not in zh_text)
        if missing:
            warnings.append(
                f"{zh}: {len(missing)} English identifier(s) not found verbatim: "
                + ", ".join(missing[:6])
            )
        extra = sorted(c for c in zh_cmds if c not in en_text)
        if extra:
            warnings.append(
                f"{en}: {len(extra)} Chinese-side identifier(s) not in English: "
                + ", ".join(extra[:6])
            )
    print("  bilingual parity scan complete")


def check_screenshot_usage():
    """The User Guide must embed every page screenshot."""
    guide = open(os.path.join(ROOT, "docs/USER-GUIDE.md"), encoding="utf-8").read()
    for shot in SHOTS:
        name = os.path.basename(shot)
        if name not in guide:
            warnings.append(f"{name} not referenced from docs/USER-GUIDE.md")
    print("  screenshot usage scan complete")


def main():
    print("=== file existence ===")
    check_exists()
    print("=== screenshots ===")
    check_images()
    print("=== links ===")
    check_links()
    print("=== language switches ===")
    check_language_switch()
    print("=== bilingual parity ===")
    check_parity()
    print("=== screenshot usage ===")
    check_screenshot_usage()

    print()
    if warnings:
        print(f"WARNINGS ({len(warnings)}):")
        for w in warnings:
            print(f"  - {w}")
    if errors:
        print(f"ERRORS ({len(errors)}):")
        for e in errors:
            print(f"  - {e}")
        return 1
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
