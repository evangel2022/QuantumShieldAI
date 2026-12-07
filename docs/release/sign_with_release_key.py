#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Sign a file with the passphrase-protected offline release signing key.

WHY THIS EXISTS
---------------
ssh-keygen prompts for the passphrase on the terminal, which cannot be scripted
reliably. This helper feeds the passphrase over stdin so signing is reproducible
without ever putting the passphrase on a command line (where it would land in
shell history).

SECURITY PROPERTIES
-------------------
  * The passphrase is read from a file inside the ACL-restricted key directory.
  * It is never passed as a command-line argument.
  * It is never printed, logged, or included in any report.
  * The child's stderr is captured and reported without the passphrase.

USAGE
-----
    python docs/release/sign_with_release_key.py <key-file> <signer> <file> [<file> ...]

Produces <file>.sig (OpenSSH signature format) for each input.
"""

import getpass
import os
import subprocess
import sys

KEY_DIR = os.environ.get("QSHIELD_KEY_DIR", r"E:\AI-Security\qshield-release-keys-v2")
PASSPHRASE_FILE = os.path.join(KEY_DIR, "passphrase.guard")


def read_passphrase():
    """Read the passphrase from the protected file. Never echoed."""
    if not os.path.exists(PASSPHRASE_FILE):
        raise SystemExit(f"passphrase file not found: {PASSPHRASE_FILE}")
    with open(PASSPHRASE_FILE, "r", encoding="ascii") as fh:
        return fh.read().strip()


def sign(key_file, namespace, signer, path, passphrase):
    cmd = [
        "ssh-keygen",
        "-Y",
        "sign",
        "-f",
        key_file,
        "-n",
        namespace,
        "-I",
        signer,
        path,
    ]
    proc = subprocess.run(
        cmd,
        input=passphrase + "\n",
        capture_output=True,
        text=True,
        timeout=120,
    )
    return proc


def main():
    if len(sys.argv) < 4:
        print(__doc__)
        return 1
    key_file, signer = sys.argv[1], sys.argv[2]
    targets = sys.argv[3:]

    if not os.path.exists(key_file):
        raise SystemExit(f"key not found: {key_file}")

    passphrase = read_passphrase()
    if not passphrase:
        raise SystemExit("refusing to sign: passphrase is empty")

    rc = 0
    for path in targets:
        if not os.path.exists(path):
            print(f"  MISSING   {path}")
            rc = 1
            continue
        proc = sign(key_file, "file", signer, path, passphrase)
        combined = (proc.stdout + proc.stderr).strip()
        if proc.returncode == 0 and os.path.exists(path + ".sig"):
            size = os.path.getsize(path + ".sig")
            print(f"  SIGNED    {path}  ->  {path}.sig  ({size} bytes)")
        else:
            print(f"  FAILED    {path}")
            print(f"            {combined}")
            rc = 1
    return rc


if __name__ == "__main__":
    sys.exit(main())
