#!/bin/sh
# Copyright (c) 2026 cook0001. All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
#
# Rebuilds the position-independent x86_64 userspace payloads embedded as
# kAngleIntelPayload, kAngleKeplerPayload, and kAngleKeplerLegacyPayload in ../AngleMetal.hpp.
set -eu

DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

OUT_DIR="${1:-$TMPDIR}"

clang -arch x86_64 -c "$DIR/angle_mac1_trampoline.S" -o "$TMPDIR/tramp.o"

build_variant() {
	name="$1"
	kepler_flag="$2"
	math_shim_flag="$3"
	limit="$4"
	pad_to="$5"
	out_bin="$6"

	clang -arch x86_64 -Oz -DANGLE_KEPLER="$kepler_flag" -DANGLE_MATH_SHIM="$math_shim_flag" \
		-fomit-frame-pointer -fPIC -fno-builtin \
		-fno-stack-protector -fno-asynchronous-unwind-tables -fno-unwind-tables \
		-fno-jump-tables -fno-exceptions -fvisibility=hidden -mstack-alignment=16 \
		-c "$DIR/angle_mac1_payload.c" -o "$TMPDIR/payload_${name}.o"
	ld -arch x86_64 -preload -segalign 0x10 -e _angle_trampoline \
		-o "$TMPDIR/flat_${name}.macho" "$TMPDIR/tramp.o" "$TMPDIR/payload_${name}.o"

	python3 - "$TMPDIR/flat_${name}.macho" "$out_bin" "$name" "$limit" "$pad_to" << 'PY'
import subprocess, sys

macho_path, out_path, name, limit, pad_to = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), int(sys.argv[5])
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
    raise SystemExit(f"Failed to locate __TEXT segment in flat_{name}.macho")
if filesize > limit:
    raise SystemExit(f"{name} payload too large for cave: {filesize} > {limit} bytes")
if "segname __DATA" in out:
    raise SystemExit(f"Unexpected __DATA segment in position-independent {name} payload")

with open(macho_path, "rb") as f:
    f.seek(fileoff)
    blob = f.read(filesize)

if pad_to > len(blob):
    blob = blob + b"\x00" * (pad_to - len(blob))

with open(out_path, "wb") as f:
    f.write(blob)

print(f"Built {name} payload: {filesize} bytes (output {len(blob)} bytes, limit {limit})")
PY
}

build_variant intel         0 1 2048 0    "$OUT_DIR/flat_intel.bin"
build_variant kepler        1 0 1808 1808 "$OUT_DIR/flat_kepler.bin"
build_variant kepler_legacy 1 1 2304 2304 "$OUT_DIR/flat_kepler_legacy.bin"
