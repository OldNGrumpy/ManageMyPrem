#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Repository: https://github.com/OldNGrumpy/ManageMyPrem
#
# Builds the server-side binaries with the one product version (N300): mmp-server and mmp-admin (Linux),
# mmp-approve.exe and mmp-sign.exe (Windows), mmp-approve-fido2 (Linux, libfido2, cgo) and the lab-only
# mmp-approve-labbot (mmptest tag). The client packages come from packaging/build.sh with the same VERSION.
#
#   VERSION=0.11.0 OUT=dist-server packaging/build-server.sh
set -eu
V=${VERSION:?VERSION}
OUT=${OUT:?OUT}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
case "$V" in *[!0-9A-Za-z.-]* | -* | *-) echo "VERSION must be x.y.z or x.y.z-PRE" >&2; exit 2 ;; esac
LD="-buildid= -X mmp/common/version.Product=$V"
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
cd "$ROOT/mmp-server"
CGO_ENABLED=0 go build -trimpath -ldflags "$LD" -o "$OUT/" ./cmd/mmp-server ./cmd/mmp-admin
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "$LD" -o "$OUT/" ./cmd/mmp-approve ./cmd/mmp-sign
CGO_ENABLED=1 go build -trimpath -ldflags "$LD" -tags fido2 -o "$OUT/mmp-approve-fido2" ./cmd/mmp-approve
go build -trimpath -ldflags "$LD" -tags mmptest -o "$OUT/mmp-approve-labbot" ./cmd/mmp-approve
# The licence and the brand exception go with the binaries: mmp-server embeds the brand assets (TRADEMARKS.md).
cp "$ROOT/LICENSE" "$ROOT/TRADEMARKS.md" "$OUT/"
(cd "$OUT" && sha256sum mmp-server mmp-admin mmp-approve.exe mmp-sign.exe mmp-approve-fido2 mmp-approve-labbot > SUMS)
echo "server binaries $V in $OUT"
