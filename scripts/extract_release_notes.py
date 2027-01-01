#!/usr/bin/env python3
"""Extract a version's release notes section from CHANGELOG.md for GitHub Releases."""

from __future__ import annotations

import argparse
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_URL = "https://github.com/MrLundaa/LundaaDK-LANsCAN"


def extract_notes(changelog_text: str, version: str, repo_url: str = REPO_URL) -> str:
    """Return the Markdown body for `## [<version>]` plus a Full Changelog compare link."""
    version = version.strip().lstrip("v")
    heading_re = re.compile(r"^## \[([^\]]+)\].*$", flags=re.MULTILINE)
    matches = list(heading_re.finditer(changelog_text))
    target_idx = None
    for idx, match in enumerate(matches):
        if match.group(1).strip() == version:
            target_idx = idx
            break
    if target_idx is None:
        raise ValueError(f"Version [{version}] not found in CHANGELOG.md")

    start = matches[target_idx].end()
    end = matches[target_idx + 1].start() if target_idx + 1 < len(matches) else len(changelog_text)
    body = changelog_text[start:end].strip()
    if not body:
        raise ValueError(f"Changelog section for [{version}] is empty")

    prev_ver = None
    if target_idx + 1 < len(matches):
        candidate = matches[target_idx + 1].group(1).strip()
        if re.fullmatch(r"\d+\.\d+\.\d+", candidate):
            prev_ver = candidate

    if prev_ver:
        body += f"\n\n**Full Changelog**: {repo_url}/compare/v{prev_ver}...v{version}"
    return body + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Extract CHANGELOG.md section for a LANsCAN release.")
    parser.add_argument("--version", default="", help="SemVer to extract (defaults to VERSION file)")
    parser.add_argument("--changelog", default=os.path.join(ROOT, "CHANGELOG.md"), help="Path to CHANGELOG.md")
    parser.add_argument("--output", default="", help="Optional output file path (defaults to stdout)")
    args = parser.parse_args(argv)

    version = args.version.strip()
    if not version:
        with open(os.path.join(ROOT, "VERSION"), "r", encoding="utf-8") as f:
            version = f.read().strip()

    with open(args.changelog, "r", encoding="utf-8") as f:
        changelog_text = f.read()

    notes = extract_notes(changelog_text, version)
    if args.output:
        out_dir = os.path.dirname(os.path.abspath(args.output))
        if out_dir:
            os.makedirs(out_dir, exist_ok=True)
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(notes)
    else:
        sys.stdout.write(notes)
    return 0


if __name__ == "__main__":
    sys.exit(main())
