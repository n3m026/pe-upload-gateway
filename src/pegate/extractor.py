"""Static PE feature extraction with pefile. Uploaded bytes are parsed in memory only:
never written to disk as an executable, never loaded, never run.

Feature semantics follow the extractor the training dataset was built with
(pefile-based, 54 fields: headers, section/resource entropy and size stats,
import/export counts, load-config size, version-info entry count).

Defences:
  * size cap before parsing;
  * MZ + PE\\0\\0 signature check before handing bytes to pefile;
  * section-count cap (Windows loader limit: 96) checked on fast_load headers;
  * resource/import walk caps so crafted directory loops cannot blow up;
  * extract_isolated(): parse in a separate worker process with a hard wall-clock
    timeout (worker is killed), plus RLIMIT_AS (memory) and RLIMIT_CPU (worker
    lifetime) on POSIX. On Windows only the wall-clock kill applies.
"""

from __future__ import annotations

import atexit
import multiprocessing as mp
import struct
import threading

import numpy as np
import pefile

from pegate.features import FEATURE_COLUMNS

MAX_FILE_BYTES = 32 * 1024 * 1024
MAX_SECTIONS = 96            # hard limit enforced by the Windows loader
MAX_RESOURCES = 4096
MAX_IMPORTS = 20000
DEFAULT_TIMEOUT_S = 5.0
CHILD_MEMORY_BYTES = 1024 * 1024 * 1024  # RLIMIT_AS for the parser process (POSIX only)
# RLIMIT_CPU is cumulative per process and workers are reused, so it is a lifetime backstop
# (every task is already wall-clock bounded). Workers are recycled after WORKER_MAX_TASKS
# tasks, i.e. at <= 50 x 5 s = 250 s worst-case CPU (single-threaded parse), half the 500 s
# ceiling: a healthy worker is retired before SIGXCPU could kill it mid-scan.
WORKER_MAX_TASKS = 50
WORKER_CPU_SECONDS = 500

MAX_CERTIFICATES = 16
WIN_CERT_TYPE_PKCS_SIGNED_DATA = 0x0002
SECURITY_DIRECTORY = 4  # IMAGE_DIRECTORY_ENTRY_SECURITY: VirtualAddress is a *file offset* here

_DIRECTORIES = [pefile.DIRECTORY_ENTRY[d] for d in (
    "IMAGE_DIRECTORY_ENTRY_IMPORT", "IMAGE_DIRECTORY_ENTRY_EXPORT",
    "IMAGE_DIRECTORY_ENTRY_RESOURCE", "IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG",
)]


class PEParseError(ValueError):
    """Input rejected. `reason` is a stable machine-readable code for the API/policy layer."""

    def __init__(self, reason: str, detail: str = ""):
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason


def entropy(data: bytes) -> float:
    """Shannon entropy in bits/byte; same definition as pefile's SectionStructure.get_entropy()."""
    if not data:
        return 0.0
    counts = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)
    p = counts[counts > 0] / len(data)
    return float(-(p * np.log2(p)).sum())


def check_signature(data: bytes) -> None:
    """Cheap structural gate run before pefile ever sees the bytes."""
    if len(data) > MAX_FILE_BYTES:
        raise PEParseError("too_large", f"{len(data)} > {MAX_FILE_BYTES} bytes")
    if len(data) < 64 or data[:2] != b"MZ":
        raise PEParseError("not_pe", "missing MZ header")
    (e_lfanew,) = struct.unpack_from("<I", data, 0x3C)
    if e_lfanew + 4 > len(data) or data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
        raise PEParseError("not_pe", "missing PE\\0\\0 signature")


def _der_sequence_length(blob: bytes) -> int | None:
    """Total size (tag + length + content) of the DER SEQUENCE starting blob, or None if malformed."""
    if len(blob) < 2 or blob[0] != 0x30:
        return None
    if blob[1] < 0x80:
        return 2 + blob[1]
    n = blob[1] & 0x7F
    if not 1 <= n <= 4 or len(blob) < 2 + n:  # 0x80 = indefinite length, forbidden in DER
        return None
    return 2 + n + int.from_bytes(blob[2:2 + n], "big")


def check_cert_padding(data: bytes, offset: int, size: int) -> None:
    """CVE-2013-3900: Authenticode does not hash the certificate table, so bytes appended
    inside a WIN_CERTIFICATE after the PKCS#7 blob leave the signature "valid". Every entry
    is walked on its 8-byte alignment; for PKCS_SIGNED_DATA the DER SEQUENCE length must
    account for the entry, leaving at most 7 zero alignment bytes (Microsoft's
    EnableCertPaddingCheck semantics). Anything else raises cert_padding_cve_2013_3900."""
    if size == 0:
        return
    end = offset + size
    if offset < 64 or end > len(data):
        raise PEParseError("malformed", "certificate table outside the file")
    pos, count = offset, 0
    while pos < end:
        if end - pos < 8:  # too short for another header: may only be alignment zeros
            tail = data[pos:end]
            if any(tail):
                raise PEParseError("cert_padding_cve_2013_3900", f"{len(tail)} non-zero bytes after last certificate")
            break
        count += 1
        if count > MAX_CERTIFICATES:
            raise PEParseError("malformed", f"> {MAX_CERTIFICATES} certificate entries")
        length, _revision, cert_type = struct.unpack_from("<IHH", data, pos)
        if length < 8 or pos + length > end:
            raise PEParseError("malformed", f"WIN_CERTIFICATE dwLength {length} outside the table")
        aligned_end = min(pos + (length + 7) // 8 * 8, end)
        used_end = pos + length
        if cert_type == WIN_CERT_TYPE_PKCS_SIGNED_DATA:
            der = _der_sequence_length(data[pos + 8:pos + length])
            if der is None or 8 + der > length:
                raise PEParseError("cert_padding_cve_2013_3900", "PKCS#7 SignedData not a DER SEQUENCE within dwLength")
            used_end = pos + 8 + der
        trailing = data[used_end:aligned_end]
        if len(trailing) > 7 or any(trailing):
            raise PEParseError("cert_padding_cve_2013_3900",
                               f"{len(trailing)} unsigned bytes after WIN_CERTIFICATE at file offset {pos}")
        pos = aligned_end


def _stats(values, prefix_mean, prefix_min, prefix_max) -> dict:
    if not values:
        return {prefix_mean: 0.0, prefix_min: 0.0, prefix_max: 0.0}
    return {prefix_mean: sum(values) / len(values), prefix_min: min(values), prefix_max: max(values)}


def _resources(pe: pefile.PE) -> list[tuple[float, int]]:
    """(entropy, size) per leaf resource (type -> id -> language)."""
    out: list[tuple[float, int]] = []
    root = getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None)
    if root is None:
        return out
    for rtype in root.entries:
        for rid in getattr(getattr(rtype, "directory", None), "entries", []):
            for lang in getattr(getattr(rid, "directory", None), "entries", []):
                if len(out) >= MAX_RESOURCES:
                    raise PEParseError("too_many_resources", f"> {MAX_RESOURCES}")
                data_entry = getattr(lang, "data", None)
                if data_entry is None:
                    continue
                size = data_entry.struct.Size
                try:
                    blob = pe.get_data(data_entry.struct.OffsetToData, size)
                except pefile.PEFormatError:
                    blob = b""
                out.append((entropy(blob), size))
    return out


def _version_info_entries(pe: pefile.PE) -> int:
    """Number of version-info keys: StringFileInfo strings + VarFileInfo vars + 7 fixed fields."""
    keys: set = set()
    for group in getattr(pe, "FileInfo", None) or []:
        for info in group if isinstance(group, list) else [group]:
            if getattr(info, "Key", b"") in (b"StringFileInfo", "StringFileInfo"):
                for table in info.StringTable:
                    keys.update(table.entries.keys())
            elif getattr(info, "Key", b"") in (b"VarFileInfo", "VarFileInfo"):
                for var in info.Var:
                    keys.update(var.entry.keys())
    if getattr(pe, "VS_FIXEDFILEINFO", None):
        keys.update(("flags", "os", "type", "file_version", "product_version", "signature", "struct_version"))
    return len(keys)


def extract(data: bytes) -> dict[str, float]:
    """Return the 54 features in FEATURE_COLUMNS order. Raises PEParseError on bad input."""
    check_signature(data)
    try:
        pe = pefile.PE(data=data, fast_load=True)
    except pefile.PEFormatError as e:
        raise PEParseError("malformed", str(e)) from None
    try:
        if pe.FILE_HEADER.NumberOfSections > MAX_SECTIONS or len(pe.sections) > MAX_SECTIONS:
            raise PEParseError("too_many_sections", str(pe.FILE_HEADER.NumberOfSections))
        try:
            pe.parse_data_directories(directories=_DIRECTORIES)
        except pefile.PEFormatError as e:
            raise PEParseError("malformed", str(e)) from None

        fh, oh = pe.FILE_HEADER, pe.OPTIONAL_HEADER
        if len(oh.DATA_DIRECTORY) > SECURITY_DIRECTORY:
            security = oh.DATA_DIRECTORY[SECURITY_DIRECTORY]
            check_cert_padding(data, security.VirtualAddress, security.Size)
        f: dict[str, float] = {
            "Machine": fh.Machine,
            "SizeOfOptionalHeader": fh.SizeOfOptionalHeader,
            "Characteristics": fh.Characteristics,
            "BaseOfData": getattr(oh, "BaseOfData", 0),  # absent in PE32+
        }
        for name in ("MajorLinkerVersion", "MinorLinkerVersion", "SizeOfCode", "SizeOfInitializedData",
                     "SizeOfUninitializedData", "AddressOfEntryPoint", "BaseOfCode", "ImageBase",
                     "SectionAlignment", "FileAlignment", "MajorOperatingSystemVersion",
                     "MinorOperatingSystemVersion", "MajorImageVersion", "MinorImageVersion",
                     "MajorSubsystemVersion", "MinorSubsystemVersion", "SizeOfImage", "SizeOfHeaders",
                     "CheckSum", "Subsystem", "DllCharacteristics", "SizeOfStackReserve",
                     "SizeOfStackCommit", "SizeOfHeapReserve", "SizeOfHeapCommit", "LoaderFlags",
                     "NumberOfRvaAndSizes"):
            f[name] = getattr(oh, name)

        secs = pe.sections
        f["SectionsNb"] = len(secs)
        f |= _stats([entropy(s.get_data()) for s in secs], "SectionsMeanEntropy", "SectionsMinEntropy", "SectionsMaxEntropy")
        f |= _stats([s.SizeOfRawData for s in secs], "SectionsMeanRawsize", "SectionsMinRawsize", "SectionMaxRawsize")
        f |= _stats([s.Misc_VirtualSize for s in secs], "SectionsMeanVirtualsize", "SectionsMinVirtualsize",
                    "SectionMaxVirtualsize")

        dlls = getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])
        imports = [imp for dll in dlls for imp in dll.imports]
        if len(imports) > MAX_IMPORTS:
            raise PEParseError("too_many_imports", f"> {MAX_IMPORTS}")
        f["ImportsNbDLL"] = len(dlls)
        f["ImportsNb"] = len(imports)
        f["ImportsNbOrdinal"] = sum(1 for imp in imports if imp.name is None)

        exports = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
        f["ExportNb"] = len(exports.symbols) if exports else 0

        res = _resources(pe)
        f["ResourcesNb"] = len(res)
        f |= _stats([e for e, _ in res], "ResourcesMeanEntropy", "ResourcesMinEntropy", "ResourcesMaxEntropy")
        f |= _stats([s for _, s in res], "ResourcesMeanSize", "ResourcesMinSize", "ResourcesMaxSize")

        load_cfg = getattr(pe, "DIRECTORY_ENTRY_LOAD_CONFIG", None)
        f["LoadConfigurationSize"] = load_cfg.struct.Size if load_cfg else 0
        f["VersionInformationSize"] = _version_info_entries(pe)
    except PEParseError:
        raise
    except Exception as e:  # pefile on hostile input can raise almost anything
        raise PEParseError("malformed", f"{type(e).__name__}: {e}") from None
    finally:
        pe.close()

    return {c: float(f[c]) for c in FEATURE_COLUMNS}


# ---------------------------------------------------------------- isolation
#
# A warm spawn-context Pool keeps pefile imported in the workers (no per-scan
# process start) and AsyncResult.get(timeout) bounds the *whole* round trip,
# including pickling the upload to the worker. On timeout or worker death the
# pool is terminated (killing the stuck parser) and rebuilt on the next call.

PARSER_WORKERS = 2
_pool = None
_pool_lock = threading.Lock()


def _init_worker() -> None:
    try:
        import resource  # POSIX only; on Windows only the wall-clock kill applies
        resource.setrlimit(resource.RLIMIT_AS, (CHILD_MEMORY_BYTES, CHILD_MEMORY_BYTES))
        resource.setrlimit(resource.RLIMIT_CPU, (WORKER_CPU_SECONDS, WORKER_CPU_SECONDS + 5))
    except (ImportError, ValueError, OSError):
        pass


def _run(target, data: bytes):
    try:
        return ("ok", target(data))
    except PEParseError as e:
        return ("err", e.reason, str(e))
    except MemoryError:
        return ("err", "resource_limit", "parser exceeded memory limit")


def _get_pool():
    global _pool
    with _pool_lock:
        if _pool is None:
            _pool = mp.get_context("spawn").Pool(PARSER_WORKERS, initializer=_init_worker, maxtasksperchild=WORKER_MAX_TASKS)
        return _pool


def _ping(_):
    return True


def warm_up() -> None:
    """Start workers and import this module in them, so the first scan isn't paying startup."""
    _get_pool().map(_ping, range(PARSER_WORKERS))


def shutdown_pool() -> None:
    global _pool
    with _pool_lock:
        if _pool is not None:
            _pool.terminate()
            _pool.join()
            _pool = None


atexit.register(shutdown_pool)  # avoid Pool.__del__ noise at interpreter exit


def extract_isolated(data: bytes, timeout: float = DEFAULT_TIMEOUT_S, target=extract) -> dict[str, float]:
    """Run `target(data)` in a pooled worker process; kill the pool if no result within `timeout`.

    shortcut: a timeout terminates the whole pool, so scans running concurrently in the
    other worker also fail (as timeouts); switch to per-worker supervision if that matters.
    A crashed worker is indistinguishable from a hung one here: both surface as "timeout".
    """
    check_signature(data)  # reject junk without touching the pool
    pending = _get_pool().apply_async(_run, (target, data))
    try:
        msg = pending.get(timeout)
    except mp.TimeoutError:
        shutdown_pool()
        raise PEParseError("timeout", f"no parser result within {timeout}s (hung or crashed worker)") from None
    if msg[0] == "ok":
        return msg[1]
    raise PEParseError(msg[1], msg[2])
