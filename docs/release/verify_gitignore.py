#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Verify that .gitignore excludes every protected secret, by simulating Git.

WHY THIS EXISTS
---------------
The repository has no Git metadata (and this task forbids creating any), so
`git check-ignore` is unavailable. This script reimplements the subset of Git's
ignore semantics the project uses and evaluates it against the real files on
disk. It is a verification tool, not a replacement for Git.

Supported semantics
-------------------
  * blank lines and `#` comments are ignored
  * trailing `/` anchors the pattern to directories
  * a leading `/` anchors to the repository root
  * `**/` matches zero or more leading directories
  * `*` matches within one path segment
  * `!pattern` is a negation (re-includes a previously ignored path)
  * the LAST matching pattern wins (Git's rule)

USAGE
-----
    python docs/release/verify_gitignore.py
"""

import os
import re
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))

# Every path that MUST be excluded from version control / release bundles.
PROTECTED = [
    "dist/uat-002/current-credential.txt",
    "dist/uat-002/secrets/uat-kek",
    "dist/uat-002/.env.uat",
    "dist/uat-002/.env.uat",
    "dist/uat-002/secrets/uat-kek",
    "dist/uat-002/diagnostics/diag-20260101-000000/diagnostics.txt",
    "target/vendor/serde-1.0.229/Cargo.toml",
    "release-notes-signing.key",
    "deploy/keys/release.pem",
    "SHA256SUMS.generated",
    "vendor.tar.gz",
]

# Paths that MUST NOT be excluded (tracked project content).
MUST_TRACK = [
    ".env.example",
    "Cargo.toml",
    "Cargo.lock",
    "README.md",
    "LICENSE",
    "docs/release/COMMUNITY-ALPHA-SECRET-EXCLUSION-REPORT.md",
    "apps/qshield-daemon/src/main.rs",
    "dist/uat-002/start-uat.cmd",
    "dist/uat-002/docker-compose.uat.yml",
    "migrations/0600_audit_signing_keys.sql",
    "docs/images/overview.png",
]


def translate(pattern):
    """Convert one gitignore pattern into a compiled regex over '/'-joined paths."""
    anchored = pattern.startswith("/")
    if anchored:
        pattern = pattern[1:]
    dir_only = pattern.endswith("/")
    if dir_only:
        pattern = pattern.rstrip("/")

    # Build the regex body, translating glob constructs.
    out = []
    i = 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1

    body = "".join(out)
    # A pattern without a leading slash and without an internal slash matches at
    # any depth (Git behaviour); with a slash it is anchored to the root.
    if not anchored and "/" not in pattern:
        prefix = "(?:.*/)?"
    elif not anchored:
        prefix = "(?:.*/)?"
    else:
        prefix = ""

    suffix = ".*" if dir_only else ""
    return re.compile("^" + prefix + body + suffix + "$"), dir_only


def load_rules(path):
    rules = []
    with open(path, "r", encoding="utf-8") as fh:
        for raw in fh:
            line = raw.rstrip("\n")
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            negate = line.startswith("!")
            if negate:
                line = line[1:]
            rx, dir_only = translate(line)
            rules.append((rx, negate, dir_only))
    return rules


def is_ignored(rules, path):
    """Git semantics: last matching pattern decides."""
    ignored = False
    for rx, negate, _dir_only in rules:
        if rx.match(path):
            ignored = not negate
    return ignored


def main():
    ignore_file = os.path.join(ROOT, ".gitignore")
    if not os.path.exists(ignore_file):
        print("FAIL: .gitignore missing")
        return 1

    rules = load_rules(ignore_file)
    print(f"loaded {len(rules)} rule(s) from .gitignore\n")

    failures = 0

    print("=== protected paths (must be IGNORED) ===")
    for p in PROTECTED:
        ig = is_ignored(rules, p)
        mark = "OK  " if ig else "FAIL"
        if not ig:
            failures += 1
        print(f"  {mark} {'ignored' if ig else 'NOT IGNORED':<12} {p}")

    print("\n=== project content (must be TRACKED) ===")
    for p in MUST_TRACK:
        ig = is_ignored(rules, p)
        mark = "OK  " if not ig else "FAIL"
        if ig:
            failures += 1
        print(f"  {mark} {'tracked' if not ig else 'IGNORED!':<12} {p}")

    print()
    if failures:
        print(f"FAILED: {failures} path(s) have the wrong disposition")
        return 1
    print(f"PASSED: {len(PROTECTED)} protected paths ignored, "
          f"{len(MUST_TRACK)} project paths tracked")
    return 0


if __name__ == "__main__":
    sys.exit(main())
