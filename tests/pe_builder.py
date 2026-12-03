"""Build minimal, inert PE files in memory for tests (no real binaries in the repo).

The generated files contain no executable code (section bytes are filler) and are
never written to disk or run.
"""

from __future__ import annotations

import os
import struct
import time

FILE_ALIGN = 0x200
SECT_ALIGN = 0x1000


def _align(n: int, a: int) -> int:
    return (n + a - 1) // a * a


def _imports_blob(va: int) -> tuple[bytes, int]:
    """One descriptor (KERNEL32.dll): 2 named imports + 1 by ordinal. Returns (blob, dir_size)."""
    ilt_off, iat_off, names_off = 40, 56, 72
    hn1 = struct.pack("<H", 0) + b"CreateFileA\0"
    hn2 = struct.pack("<H", 0) + b"ExitProcess\0"
    dll_off = names_off + len(hn1) + len(hn2)
    thunks = struct.pack("<4I", va + names_off, va + names_off + len(hn1), 0x80000005, 0)
    desc = struct.pack("<5I", va + ilt_off, 0, 0, va + dll_off, va + iat_off)
    blob = desc + b"\0" * 20 + thunks + thunks + hn1 + hn2 + b"KERNEL32.dll\0"
    return blob, 40


def build_pe(sections: list[tuple[bytes, bytes]] | None = None, *, pe32plus: bool = False,
             with_imports: bool = False, number_of_sections: int | None = None,
             certificate_table: bytes | None = None) -> bytes:
    """sections: [(name, raw_bytes)]. `number_of_sections` lets tests lie in the COFF header.
    `certificate_table` is appended after the sections and referenced by DATA_DIRECTORY[4]."""
    sections = list(sections or [(b".text", bytes(range(256)) * 8), (b".data", b"\0" * 1024)])
    if with_imports:
        if pe32plus:
            raise ValueError("import fixture is PE32 only")
        va = SECT_ALIGN * (len(sections) + 1)
        blob, dir_size = _imports_blob(va)
        sections.append((b".idata", blob))
    n = len(sections)
    opt_size = 240 if pe32plus else 224
    headers = _align(0x40 + 4 + 20 + opt_size + 40 * n, FILE_ALIGN)

    table, raw, ptr = b"", b"", headers
    for i, (name, data) in enumerate(sections):
        size = _align(len(data), FILE_ALIGN)
        table += struct.pack("<8sIIIIIIHHI", name, len(data), SECT_ALIGN * (i + 1), size, ptr, 0, 0, 0, 0,
                             0x60000020 if name == b".text" else 0xC0000040)
        raw += data.ljust(size, b"\0")
        ptr += size
    size_of_image = SECT_ALIGN * (n + 1)

    dirs = [(0, 0)] * 16
    if with_imports:
        dirs[1] = (SECT_ALIGN * n, dir_size)
    if certificate_table:
        dirs[4] = (ptr, len(certificate_table))  # file offset, right after the last section
    dir_bytes = b"".join(struct.pack("<II", *d) for d in dirs)
    code = _align(len(sections[0][1]), FILE_ALIGN)
    if pe32plus:
        opt = struct.pack("<HBBIIIII", 0x20B, 14, 0, code, 0x200, 0, 0x1000, 0x1000)
        opt += struct.pack("<QII6HIIIIHH4QII", 0x140000000, SECT_ALIGN, FILE_ALIGN, 6, 0, 0, 0, 6, 0, 0,
                           size_of_image, headers, 0, 3, 0x8160, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
        machine = 0x8664
    else:
        opt = struct.pack("<HBBIIIIII", 0x10B, 9, 0, code, 0x200, 0, 0x1000, 0x1000, 0x2000)
        opt += struct.pack("<III6HIIIIHH4III", 0x400000, SECT_ALIGN, FILE_ALIGN, 5, 1, 0, 0, 5, 1, 0,
                           size_of_image, headers, 0, 2, 0x8140, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
        machine = 0x14C
    opt += dir_bytes
    assert len(opt) == opt_size

    coff = struct.pack("<HHIIIHH", machine, n if number_of_sections is None else number_of_sections,
                       0, 0, 0, opt_size, 0x0102)
    dos = b"MZ" + b"\0" * 0x3A + struct.pack("<I", 0x40)
    head = (dos + b"PE\0\0" + coff + opt + table).ljust(headers, b"\0")
    return head + raw + (certificate_table or b"")


def win_certificate(content_len: int = 1500, unsigned_tail: bytes = b"", cert_type: int = 0x0002) -> bytes:
    """One WIN_CERTIFICATE holding a DER SEQUENCE stand-in for PKCS#7 SignedData (structure only,
    no real signature), optional bytes smuggled after it inside dwLength, padded to 8 bytes."""
    der = b"\x30\x82" + content_len.to_bytes(2, "big") + (bytes(range(256)) * 16)[:content_len]
    body = der + unsigned_tail
    entry = struct.pack("<IHH", 8 + len(body), 0x0200, cert_type) + body
    return entry + b"\0" * (-len(entry) % 8)


# Targets for extract_isolated() tests; must be importable top-level functions (spawn pickles by name).
def slow_target(data: bytes):
    time.sleep(60)


def crash_target(data: bytes):
    os._exit(3)


def worker_limits(data: bytes):
    """Report the rlimits the parser worker actually runs under (POSIX only)."""
    import resource
    return {"as": resource.getrlimit(resource.RLIMIT_AS), "cpu": resource.getrlimit(resource.RLIMIT_CPU)}


def allocate_2gib(data: bytes):
    """Try to allocate past RLIMIT_AS; the worker must turn this into a clean error."""
    blob = bytearray(2 * 1024 * 1024 * 1024)
    return len(blob)
