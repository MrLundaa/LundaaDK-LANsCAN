#!/usr/bin/env python3
"""Verify Android release APK and Play AAB signing certificates match and are non-debug."""

from __future__ import annotations

import argparse
import glob
import os
import re
import shutil
import subprocess
import sys
import zipfile


def find_apksigner() -> str:
    direct = shutil.which("apksigner")
    if direct:
        return direct
    sdk_roots = [
        os.environ.get("ANDROID_HOME", ""),
        os.environ.get("ANDROID_SDK_ROOT", ""),
        os.path.expanduser("~/Android/Sdk"),
        "/usr/local/lib/android/sdk",
    ]
    candidates: list[str] = []
    for root in sdk_roots:
        if root and os.path.isdir(root):
            candidates.extend(glob.glob(os.path.join(root, "build-tools", "*", "apksigner")))
    candidates = [c for c in candidates if os.path.isfile(c)]
    if not candidates:
        raise FileNotFoundError("apksigner not found on PATH or in Android SDK build-tools")
    # Pick highest build-tools version
    candidates.sort(key=lambda p: [int(x) if x.isdigit() else x for x in re.split(r"([0-9]+)", p)])
    return candidates[-1]


def verify_apk(apk_path: str, apksigner_bin: str) -> tuple[str, str]:
    proc = subprocess.run(
        [apksigner_bin, "verify", "--verbose", "--print-certs", apk_path],
        capture_output=True,
        text=True,
        check=False,
    )
    output = (proc.stdout or "") + "\n" + (proc.stderr or "")
    if proc.returncode != 0:
        raise RuntimeError(f"apksigner verify failed for {apk_path}:\n{output}")

    dn_match = re.search(
        r"(?:Signer #1|V\d+(?:\.\d+)? Signer:)\s+certificate DN:\s*(.+)",
        output,
    )
    sha_match = re.search(
        r"(?:Signer #1|V\d+(?:\.\d+)? Signer:)\s+certificate SHA-256 digest:\s*([0-9a-fA-F:]+)",
        output,
    )
    if not dn_match or not sha_match:
        raise RuntimeError(f"Could not parse APK signer certificate from apksigner output:\n{output}")
    dn = dn_match.group(1).strip()
    sha256 = re.sub(r"[^0-9a-fA-F]", "", sha_match.group(1)).lower()
    if len(sha256) != 64:
        raise RuntimeError(f"Invalid APK SHA-256 digest length: {sha256!r}")
    return dn, sha256


def verify_aab(aab_path: str) -> tuple[str, str]:
    jarsigner = shutil.which("jarsigner")
    keytool = shutil.which("keytool")
    if not jarsigner or not keytool:
        raise FileNotFoundError("jarsigner and keytool must be available on PATH")

    proc = subprocess.run(
        [jarsigner, "-verify", aab_path],
        capture_output=True,
        text=True,
        check=False,
    )
    output = (proc.stdout or "") + "\n" + (proc.stderr or "")
    if proc.returncode != 0:
        raise RuntimeError(f"jarsigner -verify failed for {aab_path}:\n{output}")
    if re.search(r"(?mi)^\s*jar is unsigned\b", output) or "signatures missing or not parsable" in output.lower():
        raise RuntimeError(f"AAB is unsigned ({aab_path}):\n{output}")
    if not re.search(r"(?m)^\s*jar verified\.\s*$", output):
        raise RuntimeError(f"jarsigner output did not report 'jar verified.' for {aab_path}:\n{output}")

    with zipfile.ZipFile(aab_path, "r") as zf:
        sig_files = [
            name
            for name in zf.namelist()
            if name.startswith("META-INF/")
            and "/" not in name[len("META-INF/"):]
            and name.upper().endswith((".RSA", ".EC", ".DSA"))
        ]
        if not sig_files:
            raise RuntimeError(f"No META-INF signature certificate block found in {aab_path}")
        sig_bytes = zf.read(sig_files[0])

    kt = subprocess.run(
        [keytool, "-printcert"],
        input=sig_bytes,
        capture_output=True,
        check=False,
    )
    kt_out = (kt.stdout or b"").decode("utf-8", errors="replace") + "\n" + (kt.stderr or b"").decode("utf-8", errors="replace")
    if kt.returncode != 0:
        raise RuntimeError(f"keytool -printcert failed for {aab_path} ({sig_files[0]}):\n{kt_out}")

    owner_match = re.search(r"Owner:\s*(.+)", kt_out)
    sha_match = re.search(r"SHA256:\s*([0-9a-fA-F:]+)", kt_out)
    if not owner_match or not sha_match:
        raise RuntimeError(f"Could not parse AAB certificate from keytool output:\n{kt_out}")
    dn = owner_match.group(1).strip()
    sha256 = re.sub(r"[^0-9a-fA-F]", "", sha_match.group(1)).lower()
    if len(sha256) != 64:
        raise RuntimeError(f"Invalid AAB SHA-256 digest length: {sha256!r}")
    return dn, sha256


def verify_pair(apk_path: str, aab_path: str, expected_sha256: str = "") -> tuple[str, str]:
    apksigner_bin = find_apksigner()
    apk_dn, apk_sha = verify_apk(apk_path, apksigner_bin)
    aab_dn, aab_sha = verify_aab(aab_path)

    for label, dn in (("APK", apk_dn), ("AAB", aab_dn)):
        if "android debug" in dn.lower():
            raise RuntimeError(f"{label} is signed with a debug certificate: {dn}")

    if apk_sha != aab_sha:
        raise RuntimeError(
            f"APK and AAB certificate SHA-256 mismatch: APK={apk_sha} vs AAB={aab_sha}"
        )

    if expected_sha256:
        norm_expected = re.sub(r"[^0-9a-fA-F]", "", expected_sha256).lower()
        if apk_sha != norm_expected:
            raise RuntimeError(
                f"Certificate SHA-256 {apk_sha} does not match expected {norm_expected}"
            )

    print(f"Android signing verification PASSED:")
    print(f"  APK: {apk_path}")
    print(f"  AAB: {aab_path}")
    print(f"  DN:  {apk_dn}")
    print(f"  SHA-256: {apk_sha}")
    return apk_dn, apk_sha


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify Android APK and Play AAB release signatures.")
    parser.add_argument("apk", help="Path to signed release APK")
    parser.add_argument("aab", help="Path to signed Play release AAB")
    parser.add_argument("--expected-sha256", default="", help="Optional expected signer SHA-256 fingerprint")
    args = parser.parse_args(argv)

    verify_pair(args.apk, args.aab, expected_sha256=args.expected_sha256)
    return 0


if __name__ == "__main__":
    sys.exit(main())
