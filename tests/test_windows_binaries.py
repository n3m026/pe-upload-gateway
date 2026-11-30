"""Real-binary checks. Skipped on Linux CI and when no trained model is present.

Covers what synthetic fixtures cannot: resources, version info, exports, load config.
Per-file probabilities are NOT asserted: modern binaries trip known drift (see
reports/windows_sanity.md). The median check catches a grossly broken extractor.
"""

import math
import statistics
import sys
from pathlib import Path

import pytest

from pegate.extractor import extract

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="needs C:\\Windows binaries")

from pegate.sanity import WINDOWS, present_binaries  # noqa: E402


def read(rel: str) -> bytes:
    p = WINDOWS / rel
    if not p.is_file():
        pytest.skip(f"{p} not present")
    return p.read_bytes()


def test_extracts_every_present_system_binary():
    paths = present_binaries()
    assert paths, "no system binaries found"
    for p in paths:
        f = extract(p.read_bytes())
        assert all(math.isfinite(v) for v in f.values()), p
        assert f["Machine"] in (0x14C, 0x8664), p


def test_resources_and_version_info_parsed():
    f = extract(read("System32/notepad.exe"))
    assert f["ResourcesNb"] > 0 and f["ResourcesMaxEntropy"] > 0
    assert f["VersionInformationSize"] > 0
    assert f["LoadConfigurationSize"] > 0


def test_exports_and_imports_parsed():
    f = extract(read("System32/kernel32.dll"))
    assert f["ExportNb"] > 500 and f["ImportsNbDLL"] > 0 and f["ImportsNb"] > 0


@pytest.mark.skipif(not Path("models/manifest.json").exists(), reason="no trained model")
def test_median_benign_probability_below_half():
    from pegate.scanner import Scanner
    s = Scanner(isolated=False)
    probs = [s.scan(p.read_bytes())["malware_probability"] for p in present_binaries()]
    assert statistics.median(probs) < 0.5, probs
