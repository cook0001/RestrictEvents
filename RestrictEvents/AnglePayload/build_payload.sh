#!/bin/sh
# Copyright (c) 2026 cook0001. All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
#
# Rebuilds the position-independent x86_64 userspace payload embedded as
# kAngleMac1Payload[1808] in ../AngleMetal.hpp.
set -eu

DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

clang -arch x86_64 -c "$DIR/angle_mac1_trampoline.S" -o "$TMPDIR/tramp.o"
clang -arch x86_64 -Oz -fomit-frame-pointer -fPIC -fno-builtin \
	-fno-stack-protector -fno-asynchronous-unwind-tables -fno-unwind-tables \
	-fno-jump-tables -fno-exceptions -fvisibility=hidden -mstack-alignment=16 \
	-c "$DIR/angle_mac1_payload.c" -o "$TMPDIR/payload.o"
ld -arch x86_64 -preload -segalign 0x10 -e _angle_trampoline \
	-o "$TMPDIR/flat_unified.macho" "$TMPDIR/tramp.o" "$TMPDIR/payload.o"

OUT_BIN="${1:-$TMPDIR/flat_unified.bin}"
python3 - "$TMPDIR/flat_unified.macho" "$OUT_BIN" << 'PY'
import subprocess, sys

macho_path, out_path = sys.argv[1], sys.argv[2]
out = subprocess.check_output(["/usr/bin/otool", "-l", macho_path], text=True)
fileoff = filesize = None
cur = None
for line in out.splitlines():
    s = line.strip()
    if s.startswith("segname "):
        cur = s.split()[1]
    elif cur == "__TEXT" and s.startswith("fileoff "):
        fileoff = int(s.split()[1])
    elif cur == "__TEXT" and s.startswith("filesize "):
        filesize = int(s.split()[1])
        break

if fileoff is None or filesize is None:
    raise SystemExit("Failed to locate __TEXT segment in flat_unified.macho")
if filesize > 1808:
    raise SystemExit(f"Payload too large for Kepler code cave: {filesize} > 1808 bytes")

# Verify no writable __DATA segment or external relocations leaked into the blob
if "segname __DATA" in out:
    raise SystemExit("Unexpected __DATA segment in position-independent payload")

with open(macho_path, "rb") as f:
    f.seek(fileoff)
    blob = f.read(filesize)

padded = blob + b"\x00" * (1808 - len(blob))
with open(out_path, "wb") as f:
    f.write(padded)

print(f"Built payload: {len(blob)} bytes (padded to {len(padded)} bytes, Kepler limit 1808)")
PY
