#!/bin/sh
# Embed Windows VERSIONINFO, and the package icon/manifest when present, into one .syso.
# Numeric FileVersion/ProductVersion are 4-part (2612.11.0.0). String ProductVersion is YYMM.N (2612.11).
# A second .syso in the same package produces "too many .rsrc sections" at link time.
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
pkg=${1:-}
original=${2:-}
description=${3:-}
arch=${GOARCH:-amd64}
if [ -z "$pkg" ] || [ -z "$original" ] || [ -z "$description" ]; then
  echo "usage: embed-windows-version.sh <package-dir> <original-filename> <file-description>" >&2
  exit 2
fi
case "$pkg" in
  /*) pkgdir=$pkg ;;
  *) pkgdir=$root/$pkg ;;
esac
workdir=$(mktemp -d)
trap 'rm -rf "$workdir"' EXIT
(cd "$root" && GOOS="$(go env GOHOSTOS)" GOARCH="$(go env GOHOSTARCH)" go run ./scripts/windows-versioninfo -o "$workdir/versioninfo.json" -original-name "$original" -description "$description")
icon=
manifest=
out=$pkgdir/version_windows_${arch}.syso
if [ -f "$pkgdir/portcrest.ico" ]; then
  icon=$pkgdir/portcrest.ico
  out=$pkgdir/rsrc_windows_${arch}.syso
fi
if [ -f "$pkgdir/portcrest.manifest" ]; then
  manifest=$pkgdir/portcrest.manifest
  out=$pkgdir/rsrc_windows_${arch}.syso
fi
(
  cd "$workdir"
  set -- go run github.com/josephspurrier/goversioninfo/cmd/goversioninfo@v1.7.0 -o "$out"
  if [ -n "$icon" ]; then
    set -- "$@" -icon "$icon"
  fi
  if [ -n "$manifest" ]; then
    set -- "$@" -manifest "$manifest"
  fi
  GOOS="$(go env GOHOSTOS)" GOARCH="$(go env GOHOSTARCH)" "$@"
)
