#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Sign and verify release artifacts with the passphrase-protected offline key.

WHY THIS EXISTS
---------------
`ssh-keygen -Y sign` reads the passphrase from the *console*, not stdin, so it
cannot be scripted directly. On Windows OpenSSH 9.5p2 the `SSH_ASKPASS` mechanism
works when the process has no controlling terminal and `SSH_ASKPASS_REQUIRE=force`
is set.

This helper wires that up so signing is reproducible, and separately performs
verification so the two operations are never coupled.

SECURITY
--------
  * The passphrase is read from an ACL-restricted file, never a CLI argument.
  * It is written to a short-lived askpass shim that is deleted in a `finally`
    block -- even if signing raises.
  * The passphrase is never printed, logged, or included in any report.
  * Verification needs only the public key and `allowed_signers`.

USAGE
-----
    python docs/release/release_sign.py sign   <signer> <file> [<file> ...]
    python docs/release/release_sign.py verify <signer> <file> [<file> ...]
    python docs/release/release_sign.py status
"""

import base64
import os
import subprocess
import sys
import tempfile

KEY_DIR = os.environ.get("QSHIELD_KEY_DIR", r"E:\AI-Security\qshield-release-keys-v2")
PRIVATE_KEY = os.path.join(KEY_DIR, "qshield-release-ed25519")
PUBLIC_KEY = os.path.join(KEY_DIR, "qshield-release-ed25519.pub")
PASSPHRASE_FILE = os.path.join(KEY_DIR, "passphrase.guard")
ALLOWED_SIGNERS = os.path.join(KEY_DIR, "allowed_signers")
NAMESPACE = "file"


def read_passphrase():
    if not os.path.exists(PASSPHRASE_FILE):
        raise SystemExit(f"passphrase file not found: {PASSPHRASE_FILE}")
    with open(PASSPHRASE_FILE, "r", encoding="ascii") as fh:
        value = fh.read().strip()
    if not value:
        raise SystemExit("refusing to operate: passphrase is empty")
    return value


def run_with_askpass(args, passphrase, timeout=120):
    """Run ssh-keygen with SSH_ASKPASS supplying the passphrase.

    A .bat shim is used because Windows OpenSSH invokes SSH_ASKPASS as a program.
    Batch expands $, %, ! and ^, so the passphrase is base64-encoded and decoded
    by PowerShell with -EncodedCommand -- no shell metacharacter is ever parsed.
    """
    fd, shim = tempfile.mkstemp(suffix=".bat", prefix="askpass-")
    os.close(fd)
    try:
        # Encode the passphrase so no batch metacharacter can be interpreted.
        payload = base64.b64encode(passphrase.encode("ascii")).decode("ascii")
        ps = (
            "$b=[Convert]::FromBase64String('%s');"
            "[Console]::Out.Write([Text.Encoding]::ASCII.GetString($b))" % payload
        )
        ps_b64 = base64.b64encode(ps.encode("utf-16-le")).decode("ascii")
        with open(shim, "w", encoding="ascii", newline="\r\n") as fh:
            fh.write("@echo off\n")
            fh.write('powershell -NoProfile -EncodedCommand %s\n' % ps_b64)
        env = dict(os.environ)
        env["SSH_ASKPASS"] = shim
        env["SSH_ASKPASS_REQUIRE"] = "force"
        env["DISPLAY"] = "localhost:0"
        return subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
            stdin=subprocess.DEVNULL,
        )
    finally:
        try:
            os.remove(shim)
        except OSError:
            pass

def sign(signer, paths, passphrase):
    rc = 0
    for path in paths:
        if not os.path.exists(path):
            print(f"  MISSING   {path}")
            rc = 1
            continue
        proc = run_with_askpass(
            [
                "ssh-keygen", "-Y", "sign",
                "-f", PRIVATE_KEY,
                "-n", NAMESPACE,
                "-I", signer,
                path,
            ],
            passphrase,
        )
        if proc.returncode == 0 and os.path.exists(path + ".sig"):
            print(f"  SIGNED    {path}  ({os.path.getsize(path + '.sig')} byte sig)")
        else:
            print(f"  FAILED    {path}: {(proc.stdout + proc.stderr).strip()}")
            rc = 1
    return rc


def verify(signer, paths):
    """Verify using ONLY the public key / allowed_signers."""
    rc = 0
    for path in paths:
        sig = path + ".sig"
        if not os.path.exists(path):
            print(f"  MISSING   {path}")
            rc = 1
            continue
        if not os.path.exists(sig):
            print(f"  NO-SIG    {path}")
            rc = 1
            continue
        with open(path, "rb") as fh:
            proc = subprocess.run(
                [
                    "ssh-keygen", "-Y", "verify",
                    "-f", ALLOWED_SIGNERS,
                    "-I", signer,
                    "-n", NAMESPACE,
                    "-s", sig,
                ],
                stdin=fh,
                capture_output=True,
                timeout=120,
            )
        out = (proc.stdout + proc.stderr).decode(errors="replace").strip()
        if proc.returncode == 0:
            print(f"  OK        {path}")
        else:
            print(f"  BAD       {path}: {out}")
            rc = 1
    return rc


def status():
    for label, path in (
        ("private key", PRIVATE_KEY),
        ("public key", PUBLIC_KEY),
        ("passphrase", PASSPHRASE_FILE),
        ("allowed_signers", ALLOWED_SIGNERS),
    ):
        print(f"  {label:<16} {'present' if os.path.exists(path) else 'MISSING':<8} {path}")
    proc = subprocess.run(
        ["ssh-keygen", "-l", "-f", PUBLIC_KEY], capture_output=True, text=True
    )
    print(f"  fingerprint      {proc.stdout.strip() or proc.stderr.strip()}")
    return 0


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 1
    action = sys.argv[1]
    if action == "status":
        return status()
    if len(sys.argv) < 4:
        print(__doc__)
        return 1
    signer, paths = sys.argv[2], sys.argv[3:]
    if action == "sign":
        return sign(signer, paths, read_passphrase())
    if action == "verify":
        return verify(signer, paths)
    print(__doc__)
    return 1


if __name__ == "__main__":
    sys.exit(main())
