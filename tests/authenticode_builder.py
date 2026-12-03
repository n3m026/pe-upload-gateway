"""Sign synthetic PEs with a throwaway test PKI, so Authenticode verification is tested on
Linux CI with real cryptography and no binaries in the repo.

Structure only mirrors Authenticode closely enough for pegate.authenticode (SpcIndirectDataContent,
signed contentType/messageDigest attributes, ECDSA P-256 signer, embedded chain); Windows would
also expect SpcSpOpusInfo and a full SpcPeImageData, which the verifier does not use.
"""

from __future__ import annotations

import hashlib
import struct
from datetime import datetime, timedelta, timezone

from asn1crypto import algos, cms, core
from asn1crypto import x509 as asn1_x509
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from pe_builder import build_pe
from pegate import authenticode

NOW = datetime.now(timezone.utc)
SPC_PE_IMAGE_DATA = "1.3.6.1.4.1.311.2.1.15"


def _name(org: str, cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, org), x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def make_ca(org: str = "PEGate Test Root") -> tuple:
    key = ec.generate_private_key(ec.SECP256R1())
    name = _name(org, org)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(NOW - timedelta(days=1)).not_valid_after(NOW + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    return key, cert


def make_leaf(ca_key, ca_cert, org: str = "PEGate Test Signer", eku=(ExtendedKeyUsageOID.CODE_SIGNING,),
              not_before: datetime | None = None, not_after: datetime | None = None) -> tuple:
    key = ec.generate_private_key(ec.SECP256R1())
    b = (x509.CertificateBuilder().subject_name(_name(org, f"{org} Code Signing")).issuer_name(ca_cert.subject)
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(not_before or NOW - timedelta(days=1))
         .not_valid_after(not_after or NOW + timedelta(days=365))
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True))
    if eku:
        b = b.add_extension(x509.ExtendedKeyUsage(list(eku)), critical=False)
    return key, b.sign(ca_key, hashes.SHA256())


def pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def _tlv(tag: int, body: bytes) -> bytes:
    n = len(body)
    length = bytes([n]) if n < 0x80 else bytes([0x80 | ((n.bit_length() + 7) // 8)]) + n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag]) + length + body


def _v15_encap(spc_der: bytes) -> cms.ContentInfo:
    """SEQUENCE { OID, [0] EXPLICIT SpcIndirectDataContent }: the PKCS#7 v1.5 form signtool emits."""
    oid = core.ObjectIdentifier(authenticode.SPC_INDIRECT_DATA).dump()
    return cms.ContentInfo.load(_tlv(0x30, oid + _tlv(0xA0, spc_der)))


def sign_pe(leaf_key, leaf_cert, chain: list, pe_kwargs: dict | None = None) -> bytes:
    """Return a PE (from pe_builder) carrying a WIN_CERTIFICATE with an Authenticode signature."""
    pe_kwargs = pe_kwargs or {}
    probe = build_pe(certificate_table=b"\0" * 8, **pe_kwargs)  # only to learn checksum/security offsets
    checksum, sec, _, _ = authenticode._locate(probe)
    base = build_pe(**pe_kwargs)
    # The table is appended at EOF and the directory entry is excluded, so hashing `base` = hashing the result.
    digest = authenticode.authenticode_digest(base, "sha256", (checksum, sec, len(base), 0))

    spc = authenticode.SpcIndirectDataContent({
        "data": {"type": SPC_PE_IMAGE_DATA, "value": core.Any.load(bytes.fromhex("3009030100a004a2028000"))},
        "message_digest": {"digest_algorithm": algos.DigestAlgorithm({"algorithm": "sha256"}), "digest": digest},
    })
    spc_contents = authenticode._strip_header(spc.dump())
    attrs = cms.CMSAttributes([
        cms.CMSAttribute({"type": "content_type", "values": [authenticode.SPC_INDIRECT_DATA]}),
        cms.CMSAttribute({"type": "message_digest", "values": [hashlib.sha256(spc_contents).digest()]}),
    ])
    signature = leaf_key.sign(attrs.dump(), ec.ECDSA(hashes.SHA256()))  # SET OF encoding is what gets signed

    leaf_asn1 = asn1_x509.Certificate.load(leaf_cert.public_bytes(serialization.Encoding.DER))
    signer = cms.SignerInfo({
        "version": "v1",
        "sid": cms.SignerIdentifier({"issuer_and_serial_number": {
            "issuer": leaf_asn1.issuer, "serial_number": leaf_asn1.serial_number}}),
        "digest_algorithm": {"algorithm": "sha256"},
        "signed_attrs": attrs,
        "signature_algorithm": {"algorithm": "sha256_ecdsa"},
        "signature": signature,
    })
    certs = [asn1_x509.Certificate.load(c.public_bytes(serialization.Encoding.DER)) for c in [leaf_cert, *chain]]
    signed = cms.ContentInfo({"content_type": "signed_data", "content": cms.SignedData({
        "version": "v1",
        "digest_algorithms": [{"algorithm": "sha256"}],
        "encap_content_info": _v15_encap(spc.dump()),
        "certificates": certs,
        "signer_infos": [signer],
    })}).dump()
    entry = struct.pack("<IHH", 8 + len(signed), 0x0200, 0x0002) + signed
    return build_pe(certificate_table=entry + b"\0" * (-len(entry) % 8), **pe_kwargs)
