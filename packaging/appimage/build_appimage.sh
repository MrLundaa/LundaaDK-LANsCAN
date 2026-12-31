#!/usr/bin/env bash
# Build a portable x86_64 AppImage (requires appimagetool on PATH)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VER="$(tr -d '[:space:]' < "$ROOT/VERSION")"
OUT_DIR="$ROOT/dist"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

mkdir -p "$OUT_DIR"
APPDIR="$WORK_DIR/LANsCAN.AppDir"
mkdir -p "$APPDIR/usr/lib/lanscan/docs" "$APPDIR/usr/bin" "$APPDIR/usr/share/licenses/lanscan"

cp -r "$ROOT/netscan" "$ROOT/main.py" "$APPDIR/usr/lib/lanscan/"
cp "$ROOT/docs/USER_MANUAL.md" "$APPDIR/usr/lib/lanscan/docs/"
find "$APPDIR" -name "__pycache__" -type d -exec rm -rf {} + 2>/dev/null || true
chmod 755 "$APPDIR/usr/lib/lanscan/main.py" "$APPDIR/usr/lib/lanscan/netscan/priv_helper.py"

cp "$ROOT/packaging/lanscan.desktop" "$APPDIR/lanscan.desktop"
cp "$ROOT/assets/netscan.svg" "$APPDIR/lanscan.svg"
ln -sf lanscan.svg "$APPDIR/.DirIcon"
cp "$ROOT/LICENSE" "$ROOT/PRIVACY.md" "$ROOT/THIRD_PARTY_LICENSES.md" "$APPDIR/usr/share/licenses/lanscan/"

cat > "$APPDIR/AppRun" <<'EOF'
#!/usr/bin/env bash
HERE="$(dirname "$(readlink -f "${0}")")"
exec /usr/bin/env python3 "$HERE/usr/lib/lanscan/main.py" "$@"
EOF
chmod 755 "$APPDIR/AppRun"

if ! command -v appimagetool >/dev/null 2>&1; then
    echo "AppDir prepared at $APPDIR — install appimagetool to package into .AppImage." >&2
    exit 1
fi

ARCH=x86_64 appimagetool "$APPDIR" "$OUT_DIR/LANsCAN-${VER}-x86_64.AppImage"
ls -lh "$OUT_DIR/LANsCAN-${VER}-x86_64.AppImage"
