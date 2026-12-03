"""Authenticode verification with real cryptography on synthetic, in-test-signed PEs (any OS),
plus real signed Windows binaries (Windows only)."""

import random
import struct
import sys
from datetime import timedelta
from pathlib import Path

import pytest
from cryptography.x509.oid import ExtendedKeyUsageOID

import authenticode_builder as b
from pe_builder import build_pe
from pegate import authenticode, extractor
from pegate.scanner import Scanner


@pytest.fixture(scope="module")
def pki():
    ca_key, ca = b.make_ca()
    leaf_key, leaf = b.make_leaf(ca_key, ca)
    return ca_key, ca, leaf_key, leaf


@pytest.fixture
def trust_test_root(pki, tmp_path, monkeypatch):
    path = tmp_path / "root.pem"
    path.write_bytes(b.pem(pki[1]))
    monkeypatch.setenv("PEGATE_EXTRA_TRUSTED_ROOTS", str(path))
    return path


@pytest.fixture(scope="module")
def signed(pki):
    _, ca, leaf_key, leaf = pki
    return b.sign_pe(leaf_key, leaf, [ca])


def test_valid_signature_from_trusted_root(signed, trust_test_root):
    r = authenticode.inspect(signed)
    assert r["status"] == "valid" and r["signer"] == "PEGate Test Signer" and len(r["signer_sha256"]) == 64


def test_intact_but_untrusted_root(signed, monkeypatch):
    monkeypatch.delenv("PEGATE_EXTRA_TRUSTED_ROOTS", raising=False)
    r = authenticode.inspect(signed)
    assert r["status"] == "untrusted" and "no trusted issuer" in r["detail"]


def test_unsigned():
    assert authenticode.inspect(build_pe())["status"] == "unsigned"


@pytest.mark.parametrize("offset", [0x200 + 7, 0x400 + 100, 0x3C + 4 + 20 + 60])  # .text, .data, header field
def test_modified_content_is_tampered(signed, trust_test_root, offset):
    data = bytearray(signed)
    data[offset] ^= 0x01
    r = authenticode.inspect(bytes(data))
    assert r["status"] == "tampered" and "does not match the signed digest" in r["detail"]


def test_excluded_fields_do_not_break_the_signature(signed, trust_test_root):
    """The PE checksum is outside the Authenticode hash by design."""
    data = bytearray(signed)
    e = struct.unpack_from("<I", data, 0x3C)[0]
    struct.pack_into("<I", data, e + 24 + 64, 0xDEADBEEF)
    assert authenticode.inspect(bytes(data))["status"] == "valid"


def test_forged_signature_bytes_are_tampered(signed, trust_test_root):
    data = bytearray(signed)
    table = authenticode._locate(signed)[2]
    blob = data[table + 8:]
    i = blob.rfind(b"\x04\x20") - 40  # inside the ECDSA signature near the end of the SignerInfo
    data[table + 8 + i] ^= 0xFF
    assert authenticode.inspect(bytes(data))["status"] in ("tampered", "invalid")


def test_leaf_without_code_signing_usage_untrusted(pki, trust_test_root):
    ca_key, ca, _, _ = pki
    key, leaf = b.make_leaf(ca_key, ca, eku=(ExtendedKeyUsageOID.SERVER_AUTH,))
    r = authenticode.inspect(b.sign_pe(key, leaf, [ca]))
    assert r["status"] == "untrusted" and "lacks" in r["detail"]


def test_expired_signer_without_timestamp_untrusted(pki, trust_test_root):
    ca_key, ca, _, _ = pki
    key, leaf = b.make_leaf(ca_key, ca, not_before=b.NOW - timedelta(days=400),
                            not_after=b.NOW - timedelta(days=35))
    r = authenticode.inspect(b.sign_pe(key, leaf, [ca]))
    assert r["status"] == "untrusted" and "not valid at" in r["detail"]


def test_garbage_signature_blob_is_invalid_not_a_crash():
    junk = struct.pack("<IHH", 8 + 64, 0x0200, 0x0002) + b"\x30\x3e" + bytes(range(62))
    r = authenticode.inspect(build_pe(certificate_table=junk))
    assert r["status"] in ("invalid", "tampered")


def test_random_mutations_never_raise(signed, trust_test_root):
    rng = random.Random(7)
    for _ in range(150):
        data = bytearray(signed)
        for _ in range(rng.randint(1, 8)):
            data[rng.randrange(len(data))] = rng.randrange(256)
        assert authenticode.inspect(bytes(data))["status"] in ("unsigned", "valid", "untrusted", "invalid", "tampered")


def test_runs_isolated_in_parser_worker(signed, trust_test_root):
    """Spawned workers inherit the env var, so the isolated path sees the same trust store."""
    assert extractor.extract_isolated(signed, target=authenticode.inspect)["status"] == "valid"


def test_scanner_reports_signature(signed, trust_test_root, tiny_models_dir):
    out = Scanner(tiny_models_dir, isolated=False).scan(signed)
    assert out["signature"]["status"] == "valid" and out["signature"]["signer"] == "PEGate Test Signer"


windows = pytest.mark.skipif(sys.platform != "win32", reason="needs real signed Windows binaries")


@windows
def test_real_microsoft_signed_binary_verifies():
    path = Path("C:/Windows/System32/bcdedit.exe")
    if not path.is_file():
        pytest.skip("bcdedit.exe not present")
    r = authenticode.inspect(path.read_bytes())
    assert r["status"] == "valid" and r["signer"] == "Microsoft Corporation"


@windows
def test_real_signed_binary_patched_by_one_byte_is_tampered():
    path = Path("C:/Windows/System32/bcdedit.exe")
    if not path.is_file():
        pytest.skip("bcdedit.exe not present")
    data = bytearray(path.read_bytes())
    data[0x1000] ^= 0x01
    assert authenticode.inspect(bytes(data))["status"] == "tampered"
