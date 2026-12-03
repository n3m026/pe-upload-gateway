import math
import random
import struct

import pytest

import sys

from pe_builder import allocate_2gib, build_pe, crash_target, slow_target, worker_limits
from pegate import extractor
from pegate.extractor import PEParseError, extract, extract_isolated
from pegate.features import FEATURE_COLUMNS


def test_all_54_features_in_schema_order():
    f = extract(build_pe())
    assert tuple(f) == FEATURE_COLUMNS
    assert all(isinstance(v, float) and math.isfinite(v) for v in f.values())


def test_header_and_section_values():
    f = extract(build_pe())
    assert f["Machine"] == 0x14C and f["SizeOfOptionalHeader"] == 224
    assert f["ImageBase"] == 0x400000 and f["BaseOfData"] == 0x2000
    assert f["SectionsNb"] == 2
    assert f["SectionsMaxEntropy"] == pytest.approx(8.0)   # bytes 0..255 uniformly
    assert f["SectionsMinEntropy"] == pytest.approx(0.0)   # all zeros
    assert f["SectionsMeanEntropy"] == pytest.approx(4.0)
    assert (f["SectionsMinRawsize"], f["SectionMaxRawsize"]) == (1024, 2048)
    assert f["ImportsNb"] == f["ExportNb"] == f["ResourcesNb"] == f["VersionInformationSize"] == 0


def test_pe32plus_has_no_base_of_data():
    f = extract(build_pe(pe32plus=True))
    assert f["Machine"] == 0x8664 and f["SizeOfOptionalHeader"] == 240
    assert f["BaseOfData"] == 0 and f["ImageBase"] == 0x140000000


def test_imports_counted_with_ordinals():
    f = extract(build_pe(with_imports=True))
    assert (f["ImportsNbDLL"], f["ImportsNb"], f["ImportsNbOrdinal"]) == (1, 3, 1)


@pytest.mark.parametrize("data,reason", [
    (b"", "not_pe"),
    (b"%PDF-1.7\n" + b"\0" * 100, "not_pe"),
    (b"\x7fELF" + b"\0" * 100, "not_pe"),
    (b"MZ" + b"\0" * 62, "not_pe"),                        # e_lfanew -> 0, no PE\0\0
    (b"MZ" + b"\0" * 58 + struct.pack("<I", 0xFFFFFF00), "not_pe"),  # e_lfanew past EOF
])
def test_non_pe_rejected(data, reason):
    with pytest.raises(PEParseError) as e:
        extract(data)
    assert e.value.reason == reason


def test_oversize_rejected_before_parsing(monkeypatch):
    monkeypatch.setattr(extractor, "MAX_FILE_BYTES", 100)
    with pytest.raises(PEParseError, match="too_large"):
        extract(build_pe())


def test_section_count_cap():
    with pytest.raises(PEParseError) as e:
        extract(build_pe(number_of_sections=0xFFFF))
    assert e.value.reason in ("too_many_sections", "malformed")


def test_every_truncation_fails_closed():
    """Cut a valid PE at many offsets: result is features or PEParseError, nothing else."""
    pe = build_pe(with_imports=True)
    for cut in range(0, len(pe), 37):
        try:
            extract(pe[:cut])
        except PEParseError:
            pass


def test_random_mutations_fail_closed():
    rng = random.Random(1337)
    base = bytearray(build_pe(with_imports=True))
    for _ in range(300):
        buf = bytearray(base)
        for _ in range(rng.randint(1, 20)):
            buf[rng.randrange(2, len(buf))] = rng.randrange(256)  # keep MZ intact
        try:
            extract(bytes(buf))
        except PEParseError:
            pass


def test_isolated_matches_in_process():
    pe = build_pe(with_imports=True)
    assert extract_isolated(pe) == extract(pe)


def test_isolated_propagates_parse_reason():
    with pytest.raises(PEParseError) as e:
        extract_isolated(build_pe(number_of_sections=0xFFFF))
    assert e.value.reason in ("too_many_sections", "malformed")


def test_isolated_kills_on_timeout():
    extract_isolated(build_pe())  # warm the pool so the deadline measures the parse, not startup
    with pytest.raises(PEParseError) as e:
        extract_isolated(build_pe(), timeout=1.0, target=slow_target)
    assert e.value.reason == "timeout"


def test_isolated_survives_worker_crash():
    with pytest.raises(PEParseError) as e:
        extract_isolated(build_pe(), timeout=3, target=crash_target)
    assert e.value.reason == "timeout"
    assert extract_isolated(build_pe()) == extract(build_pe())  # pool rebuilt, still serving


def test_entropy_matches_pefile_definition():
    import pefile
    pe = pefile.PE(data=build_pe(with_imports=True))
    for sec in pe.sections:
        assert extractor.entropy(sec.get_data()) == pytest.approx(sec.get_entropy(), abs=1e-9)


posix_only = pytest.mark.skipif(sys.platform == "win32", reason="rlimits are POSIX-only")


@posix_only
def test_worker_runs_under_memory_and_cpu_rlimits():
    limits = extract_isolated(build_pe(), target=worker_limits)
    assert tuple(limits["as"]) == (extractor.CHILD_MEMORY_BYTES, extractor.CHILD_MEMORY_BYTES)
    assert limits["cpu"][0] == extractor.WORKER_CPU_SECONDS


@posix_only
def test_memory_bomb_contained_by_rlimit_as():
    with pytest.raises(PEParseError) as e:
        extract_isolated(build_pe(), timeout=10, target=allocate_2gib)
    assert e.value.reason == "resource_limit"
    assert extract_isolated(build_pe()) == extract(build_pe())  # gateway keeps serving


# ---- CVE-2013-3900: data smuggled in the Authenticode certificate table ----------------

from pe_builder import win_certificate  # noqa: E402


@pytest.mark.parametrize("content_len", [1500, 1501, 1503, 2047])  # DER ends on and off the 8-byte grid
def test_signed_pe_with_clean_certificate_table_parses(content_len):
    f = extract(build_pe(certificate_table=win_certificate(content_len)))
    assert tuple(f) == FEATURE_COLUMNS


@pytest.mark.parametrize("tail", [
    b"MZ-payload-appended-after-signature",   # classic CVE-2013-3900 smuggling
    b"\x00" * 8,                               # 8+ zero bytes: more than alignment
    b"\x00" * 3 + b"\x01",                     # within 7 bytes but non-zero
])
def test_cve_2013_3900_padding_rejected(tail):
    with pytest.raises(PEParseError) as e:
        extract(build_pe(certificate_table=win_certificate(unsigned_tail=tail)))
    assert e.value.reason == "cert_padding_cve_2013_3900"


def test_cve_2013_3900_non_zero_alignment_bytes_rejected():
    table = bytearray(win_certificate(1501))  # 8 + 1505 = 1513 -> 7 alignment bytes
    table[-1] = 0x41
    with pytest.raises(PEParseError) as e:
        extract(build_pe(certificate_table=bytes(table)))
    assert e.value.reason == "cert_padding_cve_2013_3900"


def test_multiple_certificates_each_checked():
    clean, smuggled = win_certificate(600), win_certificate(600, unsigned_tail=b"\xcc" * 16)
    extract(build_pe(certificate_table=clean + clean))
    with pytest.raises(PEParseError) as e:
        extract(build_pe(certificate_table=clean + smuggled))
    assert e.value.reason == "cert_padding_cve_2013_3900"


@pytest.mark.parametrize("table", [
    struct.pack("<IHH", 4, 0x0200, 2) + b"\0" * 12,           # dwLength < header size
    struct.pack("<IHH", 4096, 0x0200, 2) + b"\0" * 24,        # dwLength past the table
    struct.pack("<IHH", 24, 0x0200, 2) + b"\x31\x05" + b"\0" * 14,  # not a SEQUENCE
])
def test_malformed_certificate_entries_fail_closed(table):
    with pytest.raises(PEParseError) as e:
        extract(build_pe(certificate_table=table))
    assert e.value.reason in ("malformed", "cert_padding_cve_2013_3900")


def test_cve_padding_reason_routes_to_quarantine():
    from pegate.policy import QUARANTINE, Policy
    assert Policy().decide_parse_error("cert_padding_cve_2013_3900") == QUARANTINE


def test_workers_recycle_well_below_the_cpu_rlimit():
    """Worst-case CPU of a worker before recycling must stay <= half of RLIMIT_CPU."""
    assert extractor.WORKER_MAX_TASKS * extractor.DEFAULT_TIMEOUT_S <= extractor.WORKER_CPU_SECONDS / 2
