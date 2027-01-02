#!/usr/bin/env python3
"""
Add a new <release> entry to org.electroncash.ElectronCash.appdata.xml.

With no arguments, defaults to PACKAGE_VERSION from electroncash/version.py
and today's date (YYYY-MM-DD), inserting a single line into <releases> without
reformatting the rest of the file.
"""

from __future__ import annotations

import argparse
import re
import sys
import xml.etree.ElementTree as ET
from datetime import date, datetime
from pathlib import Path
from typing import Optional, Sequence

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_APPDATA_FILE = REPO_ROOT / "org.electroncash.ElectronCash.appdata.xml"
VERSION_FILE = REPO_ROOT / "electroncash" / "version.py"

_PACKAGE_VERSION_RE = re.compile(
    r"^\s*PACKAGE_VERSION\s*=\s*['\"]([^'\"]+)['\"]",
    re.MULTILINE,
)
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_INVALID_VERSION_CHARS_RE = re.compile(r"[\s\"'<>&]")
_RELEASES_OPEN_RE = re.compile(r"^([ \t]*)<releases>(\r?\n)", re.MULTILINE)
_RELEASE_INDENT_RE = re.compile(r"^([ \t]*)<release\b")


def get_package_version(version_file: Path = VERSION_FILE) -> str:
    """Read PACKAGE_VERSION from electroncash/version.py."""
    content = version_file.read_text(encoding="utf-8")
    match = _PACKAGE_VERSION_RE.search(content)
    if not match:
        raise RuntimeError(f"Could not find PACKAGE_VERSION in {version_file}")
    return match.group(1)


def validate_version(version: str) -> str:
    """Validate that a release version is non-empty and XML-attribute safe."""
    if not version or _INVALID_VERSION_CHARS_RE.search(version):
        raise ValueError(f"Invalid version: {version!r}")
    return version


def validate_date(date_str: str) -> str:
    """Validate that a release date is a real calendar date in YYYY-MM-DD format."""
    if not _DATE_RE.fullmatch(date_str):
        raise ValueError(f"Invalid date format '{date_str}'. Use YYYY-MM-DD format.")
    try:
        datetime.strptime(date_str, "%Y-%m-%d")
    except ValueError as exc:
        raise ValueError(f"Invalid calendar date '{date_str}'.") from exc
    return date_str


def update_appstream(
    version: str,
    date_str: str,
    appdata_file: Path = DEFAULT_APPDATA_FILE,
) -> bool:
    """
    Insert a new <release> entry at the top of <releases> in appdata_file.

    Returns True if the release was added, False if it already existed.
    """
    validate_version(version)
    validate_date(date_str)

    if not appdata_file.exists():
        raise FileNotFoundError(f"File not found: {appdata_file}")

    with appdata_file.open("r", encoding="utf-8", newline="") as f:
        content = f.read()

    root = ET.fromstring(content)
    releases_elem = root.find("releases")
    if releases_elem is None:
        raise RuntimeError(f"No <releases> element found in {appdata_file}")

    for release in releases_elem.findall("release"):
        if release.get("version") == version:
            print(f"Release {version} already in {appdata_file.name}")
            return False

    match = _RELEASES_OPEN_RE.search(content)
    if not match:
        raise RuntimeError(f"Could not locate <releases> opening line in {appdata_file}")

    releases_indent = match.group(1)
    newline = match.group(2)
    insert_pos = match.end()

    # Match the indentation of existing <release> entries if present.
    next_line_match = _RELEASE_INDENT_RE.match(content[insert_pos:])
    if next_line_match:
        entry_indent = next_line_match.group(1)
    else:
        entry_indent = releases_indent + "\t"

    new_line = f'{entry_indent}<release version="{version}" date="{date_str}" />{newline}'
    updated = content[:insert_pos] + new_line + content[insert_pos:]

    # Sanity-check that the modified document is still valid XML.
    ET.fromstring(updated)

    with appdata_file.open("w", encoding="utf-8", newline="") as f:
        f.write(updated)

    print(f"Added release {version} ({date_str}) to {appdata_file.name}")
    return True


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Add a release entry to org.electroncash.ElectronCash.appdata.xml."
    )
    parser.add_argument(
        "version",
        nargs="?",
        default=None,
        help="Release version (default: PACKAGE_VERSION from electroncash/version.py)",
    )
    parser.add_argument(
        "date",
        nargs="?",
        default=None,
        help="Release date in YYYY-MM-DD format (default: today)",
    )
    parser.add_argument(
        "--file",
        dest="appdata_file",
        type=Path,
        default=DEFAULT_APPDATA_FILE,
        help=f"Path to appdata.xml (default: {DEFAULT_APPDATA_FILE.name})",
    )
    args = parser.parse_args(argv)

    try:
        version = args.version if args.version is not None else get_package_version()
        date_str = args.date if args.date is not None else date.today().isoformat()
        update_appstream(version, date_str, args.appdata_file)
    except (ValueError, FileNotFoundError, RuntimeError, ET.ParseError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
