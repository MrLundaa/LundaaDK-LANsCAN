"""Unit tests for LANsCAN packaging, version-consistency, and release-helper scripts."""

from __future__ import annotations

import importlib.util
import os
import plistlib
import shutil
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _load_module(name: str, rel_path: str):
    full_path = os.path.join(ROOT, rel_path)
    spec = importlib.util.spec_from_file_location(name, full_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestPackagingScripts(unittest.TestCase):
    def test_version_consistency_passes_on_repo(self) -> None:
        mod = _load_module("check_version_consistency", "scripts/check_version_consistency.py")
        ver, errors = mod.check_consistency(root=ROOT)
        self.assertEqual(errors, [], f"Unexpected consistency errors for {ver}: {errors}")

        _, tag_errors = mod.check_consistency(root=ROOT, expected_tag=f"v{ver}")
        # Screenshots may legitimately lag VERSION between a bump commit and emulator capture;
        # tag-gate enforcement on screenshots is tested explicitly below.
        non_ss_tag_errors = [e for e in tag_errors if "screenshots" not in e]
        self.assertEqual(non_ss_tag_errors, [], f"Unexpected tag errors for {ver}: {non_ss_tag_errors}")

        _, bad_tag_errors = mod.check_consistency(root=ROOT, expected_tag="v9.9.9")
        self.assertTrue(any("does not match VERSION" in e for e in bad_tag_errors))

    def test_version_consistency_catches_stale_readme_and_version_code(self) -> None:
        mod = _load_module("check_version_consistency", "scripts/check_version_consistency.py")
        with tempfile.TemporaryDirectory(prefix="lanscan_ver_test_") as tmp:
            needed = [
                "VERSION",
                "netscan/__init__.py",
                "pyproject.toml",
                "packaging/arch/PKGBUILD",
                "packaging/deb/control.in",
                "packaging/rpm/lanscan.spec",
                "packaging/windows/installer.iss",
                "android/app/build.gradle.kts",
                "packaging/flatpak/io.github.mrlundaa.LANsCAN.metainfo.xml",
                "README.md",
                "CHANGELOG.md",
            ]
            for rel in needed:
                dst = os.path.join(tmp, rel)
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                shutil.copy2(os.path.join(ROOT, rel), dst)

            # Corrupt README.md wheel filename and Android versionCode
            readme_p = os.path.join(tmp, "README.md")
            with open(readme_p, "r", encoding="utf-8") as f:
                txt = f.read()
            with open(readme_p, "w", encoding="utf-8") as f:
                f.write(txt.replace("py3-none-any.whl", "py3-none-any.whl").replace("lanscan-", "lanscan-0.0.1-stale-", 1))

            gradle_p = os.path.join(tmp, "android/app/build.gradle.kts")
            with open(gradle_p, "r", encoding="utf-8") as f:
                gtxt = f.read()
            with open(gradle_p, "w", encoding="utf-8") as f:
                f.write(gtxt.replace("versionCode = ", "versionCode = 99999 // "))

            _, errors = mod.check_consistency(root=tmp)
            self.assertTrue(any("versionCode" in e for e in errors), errors)
            self.assertTrue(any("README.md" in e for e in errors), errors)

    def test_version_consistency_screenshot_warning_vs_tag_failure(self) -> None:
        import io
        from contextlib import redirect_stderr, redirect_stdout

        mod = _load_module("check_version_consistency", "scripts/check_version_consistency.py")
        with tempfile.TemporaryDirectory(prefix="lanscan_ss_ver_") as tmp:
            needed = [
                "VERSION",
                "netscan/__init__.py",
                "pyproject.toml",
                "packaging/arch/PKGBUILD",
                "packaging/deb/control.in",
                "packaging/rpm/lanscan.spec",
                "packaging/windows/installer.iss",
                "android/app/build.gradle.kts",
                "packaging/flatpak/io.github.mrlundaa.LANsCAN.metainfo.xml",
                "README.md",
                "CHANGELOG.md",
            ]
            for rel in needed:
                dst = os.path.join(tmp, rel)
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                shutil.copy2(os.path.join(ROOT, rel), dst)

            ss_dir = os.path.join(tmp, "packaging/android/play-store/screenshots")
            os.makedirs(ss_dir, exist_ok=True)
            with open(os.path.join(ss_dir, "README.md"), "w", encoding="utf-8") as f:
                f.write("# Google Play screenshots\n\n**App version:** `0.0.1`\n")
            for prof in ("phone", "tablet-7in", "tablet-10in"):
                pdir = os.path.join(ss_dir, prof)
                os.makedirs(pdir, exist_ok=True)
                for i in range(1, 9):
                    with open(os.path.join(pdir, f"0{i}-shot.png"), "wb") as f:
                        f.write(b"fake")

            with open(os.path.join(tmp, "VERSION"), encoding="utf-8") as f:
                ver = f.read().strip()

            # Without --tag (local env): warns on stderr, does NOT fail
            from unittest import mock

            out, err = io.StringIO(), io.StringIO()
            with mock.patch.dict(os.environ, {"GITHUB_ACTIONS": ""}):
                with redirect_stdout(out), redirect_stderr(err):
                    rc = mod.main(["--root", tmp])
            self.assertEqual(rc, 0, f"Expected warning-only exit 0 without --tag; stderr={err.getvalue()}")
            self.assertIn("WARNING:", err.getvalue())
            self.assertIn("screenshots/README.md", err.getvalue())

            # Without --tag (GitHub Actions env): emits ::warning:: on stdout, does NOT fail
            out_ga, err_ga = io.StringIO(), io.StringIO()
            with mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}):
                with redirect_stdout(out_ga), redirect_stderr(err_ga):
                    rc_ga = mod.main(["--root", tmp])
            self.assertEqual(rc_ga, 0, f"Expected warning-only exit 0 on Actions; stdout={out_ga.getvalue()}")
            self.assertIn("::warning::", out_ga.getvalue())
            self.assertIn("screenshots/README.md", out_ga.getvalue())

            # With --tag: hard fails when screenshots are stale
            out2, err2 = io.StringIO(), io.StringIO()
            with mock.patch.dict(os.environ, {"GITHUB_ACTIONS": ""}):
                with redirect_stdout(out2), redirect_stderr(err2):
                    rc_tag = mod.main(["--root", tmp, "--tag", f"v{ver}"])
            self.assertEqual(rc_tag, 1, "Expected hard failure with --tag when screenshots are stale")
            self.assertIn("screenshots/README.md", err2.getvalue())

            # With --tag: passes once screenshots/README.md matches VERSION
            with open(os.path.join(ss_dir, "README.md"), "w", encoding="utf-8") as f:
                f.write(f"# Google Play screenshots\n\n**App version:** `{ver}`\n")
            out3, err3 = io.StringIO(), io.StringIO()
            with mock.patch.dict(os.environ, {"GITHUB_ACTIONS": ""}):
                with redirect_stdout(out3), redirect_stderr(err3):
                    rc_ok = mod.main(["--root", tmp, "--tag", f"v{ver}"])
            self.assertEqual(rc_ok, 0, f"Expected pass with --tag when screenshots match: {err3.getvalue()}")

    def test_extract_release_notes_from_changelog(self) -> None:
        mod = _load_module("extract_release_notes", "scripts/extract_release_notes.py")
        with open(os.path.join(ROOT, "CHANGELOG.md"), "r", encoding="utf-8") as f:
            changelog = f.read()

        notes = mod.extract_notes(changelog, "2.0.12")
        self.assertIn("Accessibility & Contrast Overhaul", notes)
        self.assertIn("compare/v2.0.11...v2.0.12", notes)
        self.assertNotIn("## [2.0.11]", notes)

        with self.assertRaises(ValueError):
            mod.extract_notes(changelog, "99.99.99")

    def test_windows_version_file_generation(self) -> None:
        mod = _load_module("build_windows", "packaging/windows/build_windows.py")
        ver, tup = mod.read_version()
        self.assertEqual(len(tup), 4)
        self.assertEqual(tup[3], 0)
        with tempfile.TemporaryDirectory(prefix="lanscan_win_ver_") as tmp:
            out_file = os.path.join(tmp, "version_info.txt")
            generated = mod.generate_version_file(output_path=out_file)
            self.assertEqual(generated, out_file)
            with open(out_file, "r", encoding="utf-8") as f:
                txt = f.read()
            self.assertIn(f"filevers={tup}", txt)
            self.assertIn(f"StringStruct('ProductVersion', '{ver}')", txt)
            self.assertIn(f"StringStruct('FileVersion', '{ver}.0')", txt)
            self.assertIn("StringStruct('OriginalFilename', 'LANsCAN.exe')", txt)

    def test_macos_patch_info_plist(self) -> None:
        mod = _load_module("build_macos_assets", "scripts/build_macos_assets.py")
        with tempfile.TemporaryDirectory(prefix="lanscan_plist_") as tmp:
            plist_path = os.path.join(tmp, "Info.plist")
            with open(plist_path, "wb") as f:
                plistlib.dump(
                    {
                        "CFBundleExecutable": "LANsCAN",
                        "CFBundleShortVersionString": "0.0.0",
                        "CFBundleVersion": "0.0.0",
                    },
                    f,
                )
            updated = mod.patch_info_plist(plist_path, "2.0.13")
            self.assertEqual(updated["CFBundleShortVersionString"], "2.0.13")
            self.assertEqual(updated["CFBundleVersion"], "2.0.13")
            self.assertEqual(updated["CFBundleIdentifier"], "io.github.mrlundaa.lanscan")
            self.assertEqual(updated["CFBundleDisplayName"], "LANsCAN")

            with self.assertRaises(ValueError):
                mod.patch_info_plist(plist_path, "bad-version")

    def test_verify_android_signing_logic(self) -> None:
        from unittest import mock

        mod = _load_module("verify_android_signing", "scripts/verify_android_signing.py")
        good_sha = "5c33427858fb5c95b15f9925b29fb2ec7b5514232afc3a3a3d500eb3b7716f39"
        other_sha = "0" * 64

        with mock.patch.object(mod, "find_apksigner", return_value="/fake/apksigner"):
            with (
                mock.patch.object(mod, "verify_apk", return_value=("CN=LANsCAN Release", good_sha)),
                mock.patch.object(mod, "verify_aab", return_value=("CN=LANsCAN Release", good_sha)),
            ):
                dn, sha = mod.verify_pair("app.apk", "app.aab", expected_sha256=good_sha)
                self.assertEqual(dn, "CN=LANsCAN Release")
                self.assertEqual(sha, good_sha)

            with (
                mock.patch.object(mod, "verify_apk", return_value=("CN=LANsCAN Release", good_sha)),
                mock.patch.object(mod, "verify_aab", return_value=("CN=LANsCAN Release", other_sha)),
            ):
                with self.assertRaisesRegex(RuntimeError, "mismatch"):
                    mod.verify_pair("app.apk", "app.aab")

            with (
                mock.patch.object(mod, "verify_apk", return_value=("CN=Android Debug, O=Android", good_sha)),
                mock.patch.object(mod, "verify_aab", return_value=("CN=Android Debug, O=Android", good_sha)),
            ):
                with self.assertRaisesRegex(RuntimeError, "debug certificate"):
                    mod.verify_pair("app.apk", "app.aab")

    def test_verify_aab_accepts_self_signed_jarsigner_and_rejects_unsigned(self) -> None:
        import subprocess
        import zipfile
        from unittest import mock

        mod = _load_module("verify_android_signing", "scripts/verify_android_signing.py")
        good_sha_colon = (
            "5C:33:42:78:58:FB:5C:95:B1:5F:99:25:B2:9F:B2:EC:"
            "7B:55:14:23:2A:FC:3A:3A:3D:50:0E:B3:B7:71:6F:39"
        )
        good_sha = "5c33427858fb5c95b15f9925b29fb2ec7b5514232afc3a3a3d500eb3b7716f39"
        self_signed_stdout = (
            "jar verified.\n\n"
            "Warning:\n"
            "This jar contains entries whose certificate chain is invalid. Reason: PKIX path building failed\n"
            "This jar contains entries whose signer certificate is self-signed.\n"
            "This jar contains signatures that do not include a timestamp.\n"
            "This JAR file contains internal inconsistencies that may result in different contents when reading via JarFile and JarInputStream:\n"
            "- Entry base/dex/classes.dex is signed in JarFile but is not signed in JarInputStream\n"
        )
        keytool_stdout = (
            f"Owner: CN=LANsCAN Release, O=LundaaDK\n"
            f"Certificate fingerprints:\n"
            f"\t SHA256: {good_sha_colon}\n"
        ).encode("utf-8")

        with tempfile.TemporaryDirectory(prefix="lanscan_aab_test_") as tmp:
            aab_path = os.path.join(tmp, "sample.aab")
            with zipfile.ZipFile(aab_path, "w") as zf:
                zf.writestr("META-INF/UPLOAD.RSA", b"fake-pkcs7-cert-bytes")

            def fake_run(cmd, **kwargs):
                if "jarsigner" in cmd[0]:
                    self.assertNotIn("-strict", cmd)
                    return subprocess.CompletedProcess(cmd, 0, stdout=self_signed_stdout, stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout=keytool_stdout, stderr=b"")

            with (
                mock.patch.object(mod.shutil, "which", side_effect=lambda name: f"/usr/bin/{name}"),
                mock.patch.object(mod.subprocess, "run", side_effect=fake_run),
            ):
                dn, sha = mod.verify_aab(aab_path)
                self.assertEqual(dn, "CN=LANsCAN Release, O=LundaaDK")
                self.assertEqual(sha, good_sha)

            def fake_unsigned_run(cmd, **kwargs):
                return subprocess.CompletedProcess(cmd, 0, stdout="jar is unsigned.\n", stderr="")

            with (
                mock.patch.object(mod.shutil, "which", side_effect=lambda name: f"/usr/bin/{name}"),
                mock.patch.object(mod.subprocess, "run", side_effect=fake_unsigned_run),
            ):
                with self.assertRaisesRegex(RuntimeError, "unsigned"):
                    mod.verify_aab(aab_path)

    def test_verify_apk_parses_both_legacy_and_v2_signer_formats(self) -> None:
        import subprocess
        from unittest import mock

        mod = _load_module("verify_android_signing", "scripts/verify_android_signing.py")
        good_sha = "5c33427858fb5c95b15f9925b29fb2ec7b5514232afc3a3a3d500eb3b7716f39"
        bt35_out = (
            "Verifies\n"
            "Signer #1 certificate DN: CN=MrLundaa, O=LundaaDK, C=DK\n"
            f"Signer #1 certificate SHA-256 digest: {good_sha}\n"
            "Signer #1 public key SHA-256 digest: 0000000000000000000000000000000000000000000000000000000000000000\n"
        )
        bt36_out = (
            "Verifies\n"
            "Verified using v2 scheme (APK Signature Scheme v2): true\n"
            "Number of signers: 1\n"
            "V2 Signer: certificate DN: CN=MrLundaa, O=LundaaDK, C=DK\n"
            f"V2 Signer: certificate SHA-256 digest: {good_sha}\n"
            "V2 Signer: public key SHA-256 digest: c771f97bee9b66e106f3d8a0df1962c0b2d907404f7768f54f26965c628aa19e\n"
        )
        for sample in (bt35_out, bt36_out):
            with mock.patch.object(
                mod.subprocess,
                "run",
                return_value=subprocess.CompletedProcess(["apksigner"], 0, stdout=sample, stderr=""),
            ):
                dn, sha = mod.verify_apk("sample.apk", "/fake/apksigner")
                self.assertEqual(dn, "CN=MrLundaa, O=LundaaDK, C=DK")
                self.assertEqual(sha, good_sha)


if __name__ == "__main__":
    unittest.main()
