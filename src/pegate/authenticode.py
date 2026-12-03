"""Authenticode verification: is this PE signed, is the signature intact, and who signed it?

Runs inside the isolated parser worker (it parses attacker-supplied ASN.1). Built on
`cryptography` (signature + chain maths) and `asn1crypto` (CMS structure parsing),
with Microsoft's trusted root program bundle from `mscerts`.

Checks, in order (first signature only, as Windows does):
  1. the PKCS#7 SignedData carries an SpcIndirectDataContent (Authenticode);
  2. its digest equals our own Authenticode hash of the file (file content intact);
  3. the signed messageDigest attribute equals the hash of that content;
  4. the signer's signature over the signed attributes verifies;
  5. the signer chains through embedded intermediates to a trusted root, every link
     verified, every certificate valid at the verification time, leaf has codeSigning EKU.
Failing 2-4 means the bytes or the signature were altered: "tampered".
Failing 5 means intact but not trusted: "untrusted".
Not checked: revocation (offline), Microsoft CTL per-root usage restrictions, and nested
signatures. Certificates are checked at the current time, or at the time from a verified
RFC 3161 / legacy countersignature when one is present.
"""

from __future__ import annotations

import functools
import hashlib
import os
import struct
from datetime import datetime, timezone

from asn1crypto import algos, cms, core
from asn1crypto import tsp  # noqa: F401  registers the TSTInfo content type used by RFC 3161 tokens
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID

SPC_INDIRECT_DATA = "1.3.6.1.4.1.311.2.1.4"
RFC3161_TIMESTAMP = "1.3.6.1.4.1.311.3.3.1"
MAX_CHAIN = 8
HASHES = {"sha1": hashes.SHA1, "sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512}


class SpcAttributeTypeAndOptionalValue(core.Sequence):
    _fields = [("type", core.ObjectIdentifier), ("value", core.Any, {"optional": True})]


class DigestInfo(core.Sequence):
    _fields = [("digest_algorithm", algos.DigestAlgorithm), ("digest", core.OctetString)]


class SpcIndirectDataContent(core.Sequence):
    _fields = [("data", SpcAttributeTypeAndOptionalValue), ("message_digest", DigestInfo)]


class SignatureError(Exception):
    """Integrity failure: content or signature altered."""


class TrustError(Exception):
    """Intact, but the signer is not trusted (chain, validity, usage)."""


@functools.lru_cache(maxsize=4)
def _trusted_roots(extra_pem_path: str | None) -> tuple[x509.Certificate, ...]:
    import mscerts
    roots = list(x509.load_pem_x509_certificates(open(mscerts.where(), "rb").read()))
    if extra_pem_path:
        roots += x509.load_pem_x509_certificates(open(extra_pem_path, "rb").read())
    return tuple(roots)


def trusted_roots() -> tuple[x509.Certificate, ...]:
    """mscerts bundle plus PEGATE_EXTRA_TRUSTED_ROOTS (a PEM file, e.g. an internal code-signing CA)."""
    return _trusted_roots(os.environ.get("PEGATE_EXTRA_TRUSTED_ROOTS") or None)


def _locate(data: bytes) -> tuple[int, int, int, int] | None:
    """(checksum_offset, security_entry_offset, table_offset, table_size), or None if unsigned."""
    e = struct.unpack_from("<I", data, 0x3C)[0]
    opt = e + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    dirs = opt + (96 if magic == 0x10B else 112)
    if struct.unpack_from("<I", data, dirs - 4)[0] <= 4:  # NumberOfRvaAndSizes
        return None
    sec = dirs + 4 * 8
    offset, size = struct.unpack_from("<II", data, sec)
    if not size:
        return None
    if offset + size > len(data) or offset < sec + 8:
        raise SignatureError("certificate table outside the file")
    return opt + 64, sec, offset, size


def authenticode_digest(data: bytes, algorithm: str, loc: tuple[int, int, int, int]) -> bytes:
    """Hash the file except the checksum, the security directory entry and the certificate table."""
    checksum, sec, table, size = loc
    h = hashlib.new(algorithm)
    for start, end in ((0, checksum), (checksum + 4, sec), (sec + 8, table), (table + size, len(data))):
        h.update(data[start:end])
    return h.digest()


def _strip_header(der: bytes) -> bytes:
    """Contents of one DER TLV (definite length only)."""
    if len(der) < 2:
        raise ValueError("truncated DER")
    if der[1] < 0x80:
        start, length = 2, der[1]
    else:
        n = der[1] & 0x7F
        if not 1 <= n <= 4:
            raise ValueError("unsupported DER length")
        start, length = 2 + n, int.from_bytes(der[2:2 + n], "big")
    if start + length > len(der):
        raise ValueError("truncated DER")
    return der[start:start + length]


def _x509_certs(signed_data) -> list[x509.Certificate]:
    """Plain X.509 certificates only; CMS also allows attribute/other certificate choices."""
    return [x509.load_der_x509_certificate(c.chosen.dump()) for c in signed_data["certificates"] or []
            if c.name == "certificate"]


def _first_signed_data(data: bytes, table: int, size: int) -> bytes:
    pos, end = table, table + size
    while pos + 8 <= end:
        length, _rev, cert_type = struct.unpack_from("<IHH", data, pos)
        if length < 8 or pos + length > end:
            raise SignatureError("WIN_CERTIFICATE outside the table")
        if cert_type == 0x0002:
            return data[pos + 8:pos + length]
        pos += (length + 7) // 8 * 8
    raise SignatureError("no PKCS#7 SignedData entry")


def _verify_signature(cert: x509.Certificate, signature: bytes, payload: bytes, digest: str) -> None:
    key, algo = cert.public_key(), HASHES[digest]()
    try:
        if isinstance(key, rsa.RSAPublicKey):
            key.verify(signature, payload, padding.PKCS1v15(), algo)
        elif isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(signature, payload, ec.ECDSA(algo))
        else:
            raise SignatureError(f"unsupported key type {type(key).__name__}")
    except InvalidSignature:
        raise SignatureError("signature does not verify") from None


def _signer_cert(signer_info, certs: list[x509.Certificate]) -> x509.Certificate:
    sid = signer_info["sid"]
    if sid.name != "issuer_and_serial_number":
        raise SignatureError("unsupported signer identifier")
    serial = sid.chosen["serial_number"].native
    issuer_der = sid.chosen["issuer"].dump()  # compare names as DER: string round-trips are lossy
    for c in certs:
        if c.serial_number == serial and c.issuer.public_bytes() == issuer_der:
            return c
    raise SignatureError("signer certificate not embedded")


def _check_signed_attrs(signer_info, content_bytes: bytes, content_type: str | None) -> bytes:
    """Verify the messageDigest attribute; return the DER of the attributes as they were signed."""
    attrs = signer_info["signed_attrs"]
    if not attrs:
        raise SignatureError("no signed attributes")
    digest = signer_info["digest_algorithm"]["algorithm"].native
    found = {a["type"].native: a["values"][0] for a in attrs}
    md = found.get("message_digest")
    if md is None or md.native != hashlib.new(digest, content_bytes).digest():
        raise SignatureError("messageDigest attribute does not match the signed content")
    if content_type and found.get("content_type") is not None and found["content_type"].dotted != content_type:
        raise SignatureError("contentType attribute mismatch")
    der = attrs.dump()
    return b"\x31" + der[1:]  # signed as a SET OF, stored as [0] IMPLICIT


def _timestamp(signer_info, certs: list[x509.Certificate]) -> datetime | None:
    """Signing time from a *verified* RFC 3161 token or legacy countersignature, else None."""
    for attr in signer_info["unsigned_attrs"] or []:
        oid = attr["type"].dotted
        try:
            if oid == RFC3161_TIMESTAMP:
                token = cms.ContentInfo.load(attr["values"][0].dump())
                sd = token["content"]
                tst = sd["encap_content_info"]["content"].parsed
                imprint = tst["message_imprint"]
                algo = imprint["hash_algorithm"]["algorithm"].native
                if imprint["hashed_message"].native != hashlib.new(algo, signer_info["signature"].native).digest():
                    continue
                ts_certs = certs + _x509_certs(sd)
                si = sd["signer_infos"][0]
                payload = _check_signed_attrs(si, sd["encap_content_info"]["content"].contents, "1.2.840.113549.1.9.16.1.4")
                tsa = _signer_cert(si, ts_certs)
                _verify_signature(tsa, si["signature"].native, payload, si["digest_algorithm"]["algorithm"].native)
                when = tst["gen_time"].native
                _chain(tsa, ts_certs, when, ExtendedKeyUsageOID.TIME_STAMPING)
                return when
            if oid == "counter_signature" or oid == "1.2.840.113549.1.9.6":
                cs = attr["values"][0]
                payload = _check_signed_attrs(cs, signer_info["signature"].native, None)
                tsa = _signer_cert(cs, certs)
                _verify_signature(tsa, cs["signature"].native, payload, cs["digest_algorithm"]["algorithm"].native)
                when = {a["type"].native: a["values"][0].native for a in cs["signed_attrs"]}.get("signing_time")
                if when:
                    _chain(tsa, certs, when, ExtendedKeyUsageOID.TIME_STAMPING)
                    return when
        except (SignatureError, TrustError, ValueError, KeyError, TypeError):
            continue  # an unverifiable timestamp is ignored, never trusted
    return None


# sha1WithRSAEncryption and the older OIW sha1WithRSASignature. cryptography >= 51 refuses SHA-1
# certificate signatures; Windows still accepts them in legacy (pre-2016, timestamped) chains, so we
# verify them explicitly. MD5-signed certificates stay unsupported (ValueError -> not trusted).
LEGACY_SHA1_RSA = {"1.2.840.113549.1.1.5", "1.3.14.3.2.29"}


def _issued_by(child: x509.Certificate, issuer: x509.Certificate) -> None:
    """child.verify_directly_issued_by, plus SHA-1/RSA certificate signatures (see LEGACY_SHA1_RSA)."""
    try:
        child.verify_directly_issued_by(issuer)
    except ValueError:
        if child.signature_algorithm_oid.dotted_string not in LEGACY_SHA1_RSA or child.issuer != issuer.subject:
            raise
        key = issuer.public_key()
        if not isinstance(key, rsa.RSAPublicKey):
            raise
        # SHA-1 here *verifies* third-party legacy certificates (as Windows does); it never protects our data.
        key.verify(child.signature, child.tbs_certificate_bytes, padding.PKCS1v15(), hashes.SHA1())  # nosec B303


def _chain(leaf: x509.Certificate, pool: list[x509.Certificate], when: datetime, usage) -> x509.Certificate:
    """Walk leaf -> root, verifying each link; returns the trusted root."""
    roots = trusted_roots()
    root_fps = {r.fingerprint(hashes.SHA256()) for r in roots}
    eku = None
    try:
        eku = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound:
        pass
    if eku is not None and usage not in eku:
        raise TrustError(f"leaf certificate lacks {usage._name} usage")
    current = leaf
    for _ in range(MAX_CHAIN):
        if not current.not_valid_before_utc <= when <= current.not_valid_after_utc:
            raise TrustError(f"certificate {current.subject.rfc4514_string()} not valid at {when.isoformat()}")
        if current.fingerprint(hashes.SHA256()) in root_fps:
            return current
        issuers = [c for c in (*roots, *pool) if c.subject == current.issuer and c is not current]
        for issuer in issuers:
            try:
                _issued_by(current, issuer)
            except (ValueError, TypeError, InvalidSignature):
                continue
            if issuer.fingerprint(hashes.SHA256()) in root_fps:
                return issuer  # roots are trust anchors; their own validity window is not enforced
            current = issuer
            break
        else:
            raise TrustError(f"no trusted issuer for {current.issuer.rfc4514_string()}")
    raise TrustError("chain too long")


def _signer_name(cert: x509.Certificate) -> str | None:
    for oid in (x509.NameOID.ORGANIZATION_NAME, x509.NameOID.COMMON_NAME):
        attrs = cert.subject.get_attributes_for_oid(oid)
        if attrs:
            return str(attrs[0].value)
    return None


def inspect(data: bytes) -> dict:
    """Return {"status", "signer", "signer_sha256", "timestamp", "detail"}; never raises on bad input."""
    import warnings
    with warnings.catch_warnings():  # cryptography warns on a few legacy-encoded root names; harmless here
        warnings.simplefilter("ignore")
        return _inspect(data)


def _inspect(data: bytes) -> dict:
    out = {"status": "unsigned", "signer": None, "signer_sha256": None, "timestamp": None, "detail": None}
    try:
        loc = _locate(data)
        if loc is None:
            return out
        try:
            info = cms.ContentInfo.load(_first_signed_data(data, loc[2], loc[3]))
            sd = info["content"]
            encap = sd["encap_content_info"]
            if info["content_type"].native != "signed_data" or encap["content_type"].dotted != SPC_INDIRECT_DATA:
                raise SignatureError("not an Authenticode SignedData")
            if isinstance(encap["content"], core.ParsableOctetString):  # CMS style: content in an OCTET STRING
                raw = encap["content"].contents
            else:  # PKCS#7 v1.5 (what signtool emits): the SEQUENCE sits directly inside explicit [0]
                raw = encap["content"].dump()
                raw = _strip_header(raw) if raw[:1] == b"\xa0" else raw
            spc = SpcIndirectDataContent.load(raw)
            certs = _x509_certs(sd)
            signer_info = sd["signer_infos"][0]
        except Exception as e:  # hostile ASN.1 can raise anything from asn1crypto or cryptography
            out.update(status="invalid", detail=f"unparseable signature: {type(e).__name__}: {str(e)[:160]}")
            return out

        algo = spc["message_digest"]["digest_algorithm"]["algorithm"].native
        if algo not in HASHES:
            raise TrustError(f"unsupported or weak file digest {algo}")  # not evidence of tampering
        if spc["message_digest"]["digest"].native != authenticode_digest(data, algo, loc):
            raise SignatureError("file content does not match the signed digest")
        payload = _check_signed_attrs(signer_info, spc.contents, SPC_INDIRECT_DATA)
        leaf = _signer_cert(signer_info, certs)
        _verify_signature(leaf, signer_info["signature"].native, payload,
                          signer_info["digest_algorithm"]["algorithm"].native)
        out.update(signer=_signer_name(leaf), signer_sha256=leaf.fingerprint(hashes.SHA256()).hex())

        when = _timestamp(signer_info, certs)
        out["timestamp"] = when.isoformat() if when else None
        _chain(leaf, certs, when or datetime.now(timezone.utc), ExtendedKeyUsageOID.CODE_SIGNING)
        out["status"] = "valid"
    except SignatureError as e:
        out.update(status="tampered", detail=str(e))
    except TrustError as e:
        out.update(status="untrusted", detail=str(e))
    except Exception as e:  # never let attacker-controlled input crash a scan
        out.update(status="invalid", detail=f"{type(e).__name__}: {e}")
    return out
