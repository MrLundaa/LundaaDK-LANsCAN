#!/usr/bin/env bash
# Universal Linux uninstaller for LANsCAN
set -euo pipefail

if [[ "${1:-}" == "--system" ]]; then
    if [[ "$EUID" -ne 0 ]]; then
        echo "Run with sudo for --system uninstall: sudo ./uninstall.sh --system" >&2
        exit 1
    fi
    rm -rf /usr/local/share/lanscan /usr/local/bin/lanscan \
           /usr/local/share/applications/lanscan.desktop \
           /usr/local/share/icons/hicolor/scalable/apps/lanscan.svg
else
    DATA="${XDG_DATA_HOME:-$HOME/.local/share}"
    rm -rf "$DATA/lanscan" "$HOME/.local/bin/lanscan" \
           "$DATA/applications/lanscan.desktop" \
           "$DATA/icons/hicolor/scalable/apps/lanscan.svg"
fi
echo "LANsCAN removed. (User config/history in ~/.config/netscan was preserved.)"
