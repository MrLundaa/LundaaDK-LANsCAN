#!/usr/bin/env bash
# Build a Fedora / RHEL / openSUSE .noarch.rpm package in dist/
set -euo pipefail

if ! command -v rpmbuild >/dev/null 2>&1; then
    echo "Error: rpmbuild not found. Install rpm-build (Fedora/RHEL) or run via GitHub Actions release workflow." >&2
    exit 1
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VER="$(tr -d '[:space:]' < "$ROOT/VERSION")"
OUT_DIR="$ROOT/dist"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

mkdir -p "$OUT_DIR" "$WORK_DIR"/{BUILD,RPMS,SOURCES,SPECS,SRPMS}

STAGE="$WORK_DIR/lanscan-$VER"
mkdir -p "$STAGE"
cp -r "$ROOT/netscan" "$ROOT/assets" "$ROOT/packaging" "$ROOT/docs" \
      "$ROOT/main.py" "$ROOT/LICENSE" "$ROOT/THIRD_PARTY_LICENSES.md" "$ROOT/PRIVACY.md" \
      "$ROOT/README.md" "$ROOT/CHANGELOG.md" "$ROOT/SECURITY.md" "$ROOT/VERSION" \
      "$STAGE/"
find "$STAGE" -name "__pycache__" -type d -exec rm -rf {} + 2>/dev/null || true

tar -czf "$WORK_DIR/SOURCES/lanscan-$VER.tar.gz" -C "$WORK_DIR" "lanscan-$VER"
cp "$ROOT/packaging/rpm/lanscan.spec" "$WORK_DIR/SPECS/lanscan.spec"

rpmbuild --define "_topdir $WORK_DIR" -bb "$WORK_DIR/SPECS/lanscan.spec"
cp "$WORK_DIR"/RPMS/noarch/lanscan-"$VER"-*.noarch.rpm "$OUT_DIR/"
echo "Built RPM package(s):"
ls -lh "$OUT_DIR"/lanscan-"$VER"-*.noarch.rpm
