#!/usr/bin/env bash
# Universal Linux installer for LANsCAN (user install by default; pass --system for /usr/local)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VER="$(tr -d '[:space:]' < "$ROOT/VERSION")"
SYSTEM=0
if [[ "${1:-}" == "--system" ]]; then
    SYSTEM=1
fi

if [[ "$SYSTEM" -eq 1 ]]; then
    if [[ "$EUID" -ne 0 ]]; then
        echo "Run with sudo for --system install: sudo ./install.sh --system" >&2
        exit 1
    fi
    APP_DIR="/usr/local/share/lanscan"
    BIN_DIR="/usr/local/bin"
    DESKTOP_DIR="/usr/local/share/applications"
    ICON_DIR="/usr/local/share/icons/hicolor/scalable/apps"
else
    APP_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/lanscan"
    BIN_DIR="$HOME/.local/bin"
    DESKTOP_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
    ICON_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor/scalable/apps"
fi

echo "Installing LANsCAN v${VER} to ${APP_DIR}..."

# Verify Python 3 + PySide6
if ! command -v python3 >/dev/null 2>&1; then
    echo "Error: python3 (>= 3.10) is required." >&2
    exit 1
fi
if ! python3 -c "import PySide6" 2>/dev/null; then
    echo "Warning: PySide6 is not currently installed in system python3."
    echo "Install it via your distro package manager:"
    echo "  Arch/CachyOS/Manjaro : sudo pacman -S pyside6"
    echo "  Debian/Ubuntu/Mint   : sudo apt install python3-pyside6.qtwidgets"
    echo "  Fedora               : sudo dnf install python3-pyside6"
    echo "  openSUSE             : sudo zypper install python3-pyside6"
    echo "  Or via pip           : pip install --user PySide6"
fi

mkdir -p "$APP_DIR" "$BIN_DIR" "$DESKTOP_DIR" "$ICON_DIR"
rm -rf "$APP_DIR/netscan"
cp -r "$ROOT/netscan" "$ROOT/assets" "$ROOT/main.py" "$ROOT/LICENSE" "$ROOT/THIRD_PARTY_LICENSES.md" "$ROOT/VERSION" "$APP_DIR/"
find "$APP_DIR" -name "__pycache__" -type d -exec rm -rf {} + 2>/dev/null || true
chmod 755 "$APP_DIR/main.py" "$APP_DIR/netscan/priv_helper.py"

cat > "$BIN_DIR/lanscan" <<EOF
#!/usr/bin/env bash
exec /usr/bin/python3 "$APP_DIR/main.py" "\$@"
EOF
chmod 755 "$BIN_DIR/lanscan"

sed "s|^Exec=.*|Exec=$BIN_DIR/lanscan|" "$ROOT/packaging/lanscan.desktop" > "$DESKTOP_DIR/lanscan.desktop"
cp "$ROOT/assets/netscan.svg" "$ICON_DIR/lanscan.svg"

if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "$DESKTOP_DIR" 2>/dev/null || true
fi

echo "Done! Launch 'LANsCAN' from your application menu or run: $BIN_DIR/lanscan"
