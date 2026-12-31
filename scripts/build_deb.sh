#!/usr/bin/env bash
# Build a Debian / Ubuntu / Mint .deb package in dist/
# Works with dpkg-deb OR natively via standard GNU ar + tar on any Linux distro!
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VER="$(tr -d '[:space:]' < "$ROOT/VERSION")"
OUT_DIR="$ROOT/dist"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

mkdir -p "$OUT_DIR"
PKG_ROOT="$WORK_DIR/pkg"

# Populate filesystem layout
install -d "$PKG_ROOT/usr/lib/lanscan" "$PKG_ROOT/usr/bin" \
           "$PKG_ROOT/usr/share/applications" \
           "$PKG_ROOT/usr/share/icons/hicolor/scalable/apps" \
           "$PKG_ROOT/usr/share/polkit-1/actions" \
           "$PKG_ROOT/usr/share/doc/lanscan" \
           "$PKG_ROOT/DEBIAN"

cp -r "$ROOT/netscan" "$PKG_ROOT/usr/lib/lanscan/"
find "$PKG_ROOT/usr/lib/lanscan" -name "__pycache__" -type d -exec rm -rf {} + 2>/dev/null || true
install -m755 "$ROOT/main.py" "$PKG_ROOT/usr/lib/lanscan/main.py"
chmod 755 "$PKG_ROOT/usr/lib/lanscan/netscan/priv_helper.py"

cat > "$PKG_ROOT/usr/bin/lanscan" <<'EOF'
#!/usr/bin/env bash
exec /usr/bin/python3 /usr/lib/lanscan/main.py "$@"
EOF
chmod 755 "$PKG_ROOT/usr/bin/lanscan"

install -m644 "$ROOT/packaging/lanscan.desktop" "$PKG_ROOT/usr/share/applications/lanscan.desktop"
install -m644 "$ROOT/assets/netscan.svg" "$PKG_ROOT/usr/share/icons/hicolor/scalable/apps/lanscan.svg"
install -m644 "$ROOT/packaging/polkit/org.lanscan.priv-helper.policy" "$PKG_ROOT/usr/share/polkit-1/actions/org.lanscan.priv-helper.policy"
install -m644 "$ROOT/LICENSE" "$PKG_ROOT/usr/share/doc/lanscan/copyright"
install -m644 "$ROOT/THIRD_PARTY_LICENSES.md" "$PKG_ROOT/usr/share/doc/lanscan/THIRD_PARTY_LICENSES.md"
install -m644 "$ROOT/PRIVACY.md" "$PKG_ROOT/usr/share/doc/lanscan/PRIVACY.md"
install -m644 "$ROOT/README.md" "$PKG_ROOT/usr/share/doc/lanscan/README.md"
install -m644 "$ROOT/CHANGELOG.md" "$PKG_ROOT/usr/share/doc/lanscan/CHANGELOG.md"
install -Dm644 "$ROOT/docs/USER_MANUAL.md" "$PKG_ROOT/usr/lib/lanscan/docs/USER_MANUAL.md"
install -m644 "$ROOT/docs/USER_MANUAL.md" "$PKG_ROOT/usr/share/doc/lanscan/USER_MANUAL.md"

INSTALLED_KB="$(du -sk "$PKG_ROOT/usr" | awk '{print $1}')"
sed "s/^Version:.*/Version: $VER/" "$ROOT/packaging/deb/control.in" > "$PKG_ROOT/DEBIAN/control"
echo "Installed-Size: $INSTALLED_KB" >> "$PKG_ROOT/DEBIAN/control"

DEB_PATH="$OUT_DIR/lanscan_${VER}_all.deb"

if command -v dpkg-deb >/dev/null 2>&1; then
    dpkg-deb --root-owner-group --build "$PKG_ROOT" "$DEB_PATH"
else
    # Pure POSIX/GNU ar fallback (valid .deb archive on Arch/Fedora/etc.)
    AR_DIR="$WORK_DIR/ar"
    mkdir -p "$AR_DIR"
    printf '2.0\n' > "$AR_DIR/debian-binary"
    (cd "$PKG_ROOT/DEBIAN" && tar --owner=0 --group=0 -czf "$AR_DIR/control.tar.gz" .)
    (cd "$PKG_ROOT" && tar --owner=0 --group=0 -czf "$AR_DIR/data.tar.gz" ./usr)
    rm -f "$DEB_PATH"
    (cd "$AR_DIR" && ar rcs "$DEB_PATH" debian-binary control.tar.gz data.tar.gz)
fi

echo "Built Debian/Ubuntu package:"
ls -lh "$DEB_PATH"
