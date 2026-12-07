#!/bin/sh
# Verify the UAT KEK is usable by the daemon's runtime uid and has mode 0600.
# Prints only mode/owner facts - never key content.
KEK=/run/secrets/qshield-kek
if [ ! -f "$KEK" ]; then echo "readable=no missing=$KEK"; exit 1; fi
mode=$(stat -c '%a' "$KEK")
owner=$(stat -c '%u:%g' "$KEK")
if [ -r "$KEK" ]; then echo "readable=yes"; else echo "readable=no"; fi
echo "mode=$mode"
echo "owner=$owner"
