import importlib.util
import re
import tempfile
import unittest
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path

from ..version import PACKAGE_VERSION

REPO_ROOT = Path(__file__).resolve().parents[2]
APPDATA_PATH = REPO_ROOT / "org.electroncash.ElectronCash.appdata.xml"
SCRIPT_PATH = REPO_ROOT / "scripts" / "update_appstream.py"

_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _load_update_script():
    spec = importlib.util.spec_from_file_location("update_appstream", SCRIPT_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestAppStreamMetadata(unittest.TestCase):

    def test_appdata_has_current_package_version(self):
        self.assertTrue(APPDATA_PATH.exists(), f"Missing {APPDATA_PATH}")
        tree = ET.parse(APPDATA_PATH)
        root = tree.getroot()

        releases_elem = root.find("releases")
        self.assertIsNotNone(releases_elem, "Missing <releases> element in appdata.xml")

        releases = releases_elem.findall("release")
        self.assertGreater(len(releases), 0, "No <release> entries in appdata.xml")

        versions = []
        for release in releases:
            version = release.get("version")
            date_str = release.get("date")
            self.assertTrue(version, "Found <release> with missing/empty version")
            self.assertIsNotNone(date_str, f"Release {version} is missing date attribute")
            self.assertRegex(
                date_str,
                _DATE_RE,
                f"Release {version} has invalid date format: {date_str!r}",
            )
            datetime.strptime(date_str, "%Y-%m-%d")
            versions.append(version)

        self.assertEqual(
            len(versions),
            len(set(versions)),
            f"Duplicate <release> versions in appdata.xml: {versions}",
        )
        self.assertIn(
            PACKAGE_VERSION,
            versions,
            f"PACKAGE_VERSION ({PACKAGE_VERSION}) is missing from {APPDATA_PATH.name}. "
            "Run `python3 scripts/update_appstream.py` to add it.",
        )

    def test_update_appstream_inserts_single_line_without_reformatting(self):
        mod = _load_update_script()
        original = APPDATA_PATH.read_text(encoding="utf-8")

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_appdata = Path(tmpdir) / APPDATA_PATH.name
            tmp_appdata.write_text(original, encoding="utf-8")

            added = mod.update_appstream("9.9.9", "2099-01-02", tmp_appdata)
            self.assertTrue(added)

            updated = tmp_appdata.read_text(encoding="utf-8")
            orig_lines = original.splitlines(keepends=True)
            new_lines = updated.splitlines(keepends=True)

            self.assertEqual(len(new_lines), len(orig_lines) + 1)
            expected_line = '\t\t<release version="9.9.9" date="2099-01-02" />\n'
            self.assertIn(expected_line, new_lines)

            # Removing the single inserted line must reproduce the original byte-for-byte.
            idx = new_lines.index(expected_line)
            self.assertEqual(new_lines[:idx] + new_lines[idx + 1:], orig_lines)

            # Running again for the same version is a no-op.
            added_again = mod.update_appstream("9.9.9", "2099-01-02", tmp_appdata)
            self.assertFalse(added_again)
            self.assertEqual(tmp_appdata.read_text(encoding="utf-8"), updated)

    def test_update_appstream_rejects_invalid_inputs(self):
        mod = _load_update_script()

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_appdata = Path(tmpdir) / APPDATA_PATH.name
            tmp_appdata.write_text(APPDATA_PATH.read_text(encoding="utf-8"), encoding="utf-8")

            for bad_version in ("", "   ", '4.4.8"', "4.4.8 <bad>"):
                with self.assertRaises(ValueError):
                    mod.update_appstream(bad_version, "2026-12-29", tmp_appdata)

            for bad_date in ("", "2026-3-5", "2026-02-30", "not-a-date"):
                with self.assertRaises(ValueError):
                    mod.update_appstream("9.9.9", bad_date, tmp_appdata)

            self.assertEqual(mod.main(["", "2026-12-29", "--file", str(tmp_appdata)]), 1)
