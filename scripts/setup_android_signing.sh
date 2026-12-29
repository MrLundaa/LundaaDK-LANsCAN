#!/usr/bin/env bash
# Interactive helper to create a permanent Android Upload Keystore for LANsCAN
# and optionally upload the 4 signing secrets to GitHub Actions via `gh`.
#
# The keystore is stored OUTSIDE the git repository (~/.config/lanscan-signing/)
# so private keys are never accidentally committed.

set -euo pipefail

KEY_DIR="${HOME}/.config/lanscan-signing"
KEYSTORE_FILE="${KEY_DIR}/lanscan-upload.jks"
KEY_ALIAS="lanscan"

echo "============================================================"
echo "  LANsCAN — Android Release / Upload Keystore Setup"
echo "============================================================"
echo

if ! command -v keytool >/dev/null 2>&1; then
    echo "ERROR: 'keytool' not found. Install a JDK (e.g., jdk-openjdk) first."
    exit 1
fi

mkdir -p "$KEY_DIR"
chmod 700 "$KEY_DIR"

if [ -f "$KEYSTORE_FILE" ]; then
    echo "Existing keystore found at: $KEYSTORE_FILE"
    read -r -p "Reuse existing keystore? [Y/n]: " reuse
    if [[ "${reuse:-Y}" =~ ^[Nn]$ ]]; then
        echo "Aborted to protect your existing keystore. Back it up before replacing it!"
        exit 1
    fi
    read -r -s -p "Enter existing keystore password: " KS_PASS
    echo
    read -r -s -p "Enter existing key password (press Enter if same): " KEY_PASS
    echo
    KEY_PASS="${KEY_PASS:-$KS_PASS}"
else
    echo "Generating new 2048-bit RSA upload keystore (valid 10,000 days / ~27 years)..."
    echo "Location: $KEYSTORE_FILE"
    echo
    read -r -s -p "Choose a STRONG keystore password (min 6 chars): " KS_PASS
    echo
    read -r -s -p "Confirm keystore password: " KS_PASS_CONFIRM
    echo
    if [ "$KS_PASS" != "$KS_PASS_CONFIRM" ] || [ "${#KS_PASS}" -lt 6 ]; then
        echo "ERROR: Passwords do not match or are shorter than 6 characters."
        exit 1
    fi
    KEY_PASS="$KS_PASS"

    read -r -p "Your Name / Handle [MrLundaa]: " CN
    CN="${CN:-MrLundaa}"
    read -r -p "Organization [LundaaDK]: " ORG
    ORG="${ORG:-LundaaDK}"
    read -r -p "Country Code (2-letter, e.g. DK) [DK]: " COUNTRY
    COUNTRY="${COUNTRY:-DK}"

    keytool -genkeypair -v \
        -keystore "$KEYSTORE_FILE" \
        -storetype PKCS12 \
        -keyalg RSA \
        -keysize 2048 \
        -validity 10000 \
        -alias "$KEY_ALIAS" \
        -storepass "$KS_PASS" \
        -keypass "$KEY_PASS" \
        -dname "CN=${CN}, O=${ORG}, C=${COUNTRY}"

    chmod 600 "$KEYSTORE_FILE"
    echo
    echo "Keystore created at: $KEYSTORE_FILE"
fi

echo
echo "Verifying keystore fingerprint (SHA-256):"
keytool -list -v -keystore "$KEYSTORE_FILE" -alias "$KEY_ALIAS" -storepass "$KS_PASS" \
    | grep -E "Alias name:|Valid from:|SHA256:"

KS_B64="$(base64 -w 0 "$KEYSTORE_FILE")"

echo
echo "============================================================"
echo "  IMPORTANT BACKUP REMINDER"
echo "============================================================"
echo "Back up BOTH of these right now in a password manager / offline drive:"
echo "  1. File:     $KEYSTORE_FILE"
echo "  2. Password: (the password you just entered)"
echo "  3. Alias:    $KEY_ALIAS"
echo

if command -v gh >/dev/null 2>&1 && gh auth status >/dev/null 2>&1; then
    read -r -p "Upload the 4 Android signing secrets to GitHub Actions now via 'gh'? [Y/n]: " upload_gh
    if [[ ! "${upload_gh:-Y}" =~ ^[Nn]$ ]]; then
        printf '%s' "$KS_B64"   | gh secret set ANDROID_KEYSTORE_BASE64
        printf '%s' "$KS_PASS"  | gh secret set ANDROID_KEYSTORE_PASSWORD
        printf '%s' "$KEY_ALIAS" | gh secret set ANDROID_KEY_ALIAS
        printf '%s' "$KEY_PASS" | gh secret set ANDROID_KEY_PASSWORD
        echo
        echo "Done! All 4 GitHub Actions secrets are configured:"
        echo "  - ANDROID_KEYSTORE_BASE64"
        echo "  - ANDROID_KEYSTORE_PASSWORD"
        echo "  - ANDROID_KEY_ALIAS"
        echo "  - ANDROID_KEY_PASSWORD"
        echo
        echo "Your next tagged release (e.g. v0.3.1) will automatically build a"
        echo "release-signed Play Bundle (.aab) and FOSS APK (.apk)!"
        exit 0
    fi
fi

echo "Manual setup — add these 4 secrets in GitHub Repo -> Settings -> Secrets -> Actions:"
echo "  ANDROID_KEYSTORE_BASE64   = (run: base64 -w 0 '$KEYSTORE_FILE')"
echo "  ANDROID_KEYSTORE_PASSWORD = <your keystore password>"
echo "  ANDROID_KEY_ALIAS         = $KEY_ALIAS"
echo "  ANDROID_KEY_PASSWORD      = <your key password>"
