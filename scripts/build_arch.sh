#!/usr/bin/env bash
# Build an Arch Linux / CachyOS / Manjaro .pkg.tar.zst package in dist/
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VER="$(tr -d '[:space:]' < "$ROOT/VERSION")"
OUT_DIR="$ROOT/dist"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

mkdir -p "$OUT_DIR"

# Create clean source tarball expected by PKGBUILD
STAGE="$WORK_DIR/lanscan-$VER"
mkdir -p "$STAGE"
cp -r "$ROOT/netscan" "$ROOT/assets" "$ROOT/packaging" "$ROOT/docs" \
      "$ROOT/main.py" "$ROOT/LICENSE" "$ROOT/THIRD_PARTY_LICENSES.md" "$ROOT/PRIVACY.md" \
      "$ROOT/README.md" "$ROOT/CHANGELOG.md" "$ROOT/SECURITY.md" "$ROOT/VERSION" \
      "$STAGE/"
find "$STAGE" -name "__pycache__" -type d -exec rm -rf {} + 2>/dev/null || true

tar -czf "$WORK_DIR/lanscan-$VER.tar.gz" -C "$WORK_DIR" "lanscan-$VER"
cp "$ROOT/packaging/arch/PKGBUILD" "$WORK_DIR/PKGBUILD"

(
    cd "$WORK_DIR"
    makepkg -f --noconfirm --nodeps
)

cp "$WORK_DIR"/lanscan-"$VER"-*.pkg.tar.* "$OUT_DIR/"
echo "Built Arch package(s) in $OUT_DIR:"
ls -lh "$OUT_DIR"/lanscan-"$VER"-*.pkg.tar.*
