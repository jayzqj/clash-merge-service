"""Pure-Python, zero-dependency MaxMind DB (v2) country code lookup.

Supports standard GeoLite2 / Country.mmdb maps and MetaCubeX geoip.metadb
string/array records, with in-process caching keyed on ``(path, mtime_ns, size)``.
"""
from __future__ import annotations

from collections.abc import Sequence
from collections import OrderedDict
from threading import Lock
import ipaddress
from pathlib import Path
import struct

from app.names import valid_country_code

MMDB_FILENAMES: tuple[str, ...] = (
    "Country.mmdb",
    "GeoLite2-Country.mmdb",
    "geoip.metadb",
)
_METADATA_MARKER = b"\xab\xcd\xefMaxMind.com"
_MAX_METADATA_SEARCH = 128 * 1024
_DATA_SEPARATOR_SIZE = 16
_MAX_DECODE_DEPTH = 64

_TYPE_EXTENDED = 0
_TYPE_POINTER = 1
_TYPE_UTF8_STRING = 2
_TYPE_DOUBLE = 3
_TYPE_BYTES = 4
_TYPE_UINT16 = 5
_TYPE_UINT32 = 6
_TYPE_MAP = 7
_TYPE_INT32 = 8
_TYPE_UINT64 = 9
_TYPE_UINT128 = 10
_TYPE_ARRAY = 11
_TYPE_CONTAINER = 12
_TYPE_END_MARKER = 13
_TYPE_BOOLEAN = 14
_TYPE_FLOAT = 15

_POINTER_BASE = (0, 2048, 526336, 0)


class _MMDBFormatError(ValueError):
    """Internal marker for malformed or truncated MMDB content."""


def _read_size(buf: memoryview, offset: int, size_bits: int, end: int) -> tuple[int, int]:
    if size_bits < 29:
        return size_bits, offset
    if size_bits == 29:
        if offset + 1 > end:
            raise _MMDBFormatError("truncated size29")
        return 29 + buf[offset], offset + 1
    if size_bits == 30:
        if offset + 2 > end:
            raise _MMDBFormatError("truncated size30")
        return 285 + int.from_bytes(buf[offset:offset + 2], "big"), offset + 2
    if offset + 3 > end:
        raise _MMDBFormatError("truncated size31")
    return 65821 + int.from_bytes(buf[offset:offset + 3], "big"), offset + 3


def _decode_value(
    buf: memoryview,
    offset: int,
    base_offset: int,
    end: int,
    depth: int = 0,
) -> tuple[object, int]:
    if depth > _MAX_DECODE_DEPTH:
        raise _MMDBFormatError("max decode depth exceeded")
    if offset < base_offset or offset >= end:
        raise _MMDBFormatError("offset out of bounds")

    ctrl = buf[offset]
    offset += 1
    type_num = ctrl >> 5

    if type_num == _TYPE_POINTER:
        size_idx = (ctrl >> 3) & 0x03
        extra = size_idx + 1
        if offset + extra > end:
            raise _MMDBFormatError("truncated pointer")
        if size_idx == 3:
            ptr = int.from_bytes(buf[offset:offset + 4], "big")
        else:
            val = ctrl & 0x07
            for idx in range(extra):
                val = (val << 8) | buf[offset + idx]
            ptr = val + _POINTER_BASE[size_idx]
        target = base_offset + ptr
        value, _ = _decode_value(buf, target, base_offset, end, depth + 1)
        return value, offset + extra

    size_bits = ctrl & 0x1F
    if type_num == _TYPE_EXTENDED:
        if offset >= end:
            raise _MMDBFormatError("truncated extended type")
        type_num = 7 + buf[offset]
        offset += 1

    if type_num == _TYPE_BOOLEAN:
        return bool(size_bits), offset

    size, offset = _read_size(buf, offset, size_bits, end)

    if type_num == _TYPE_UTF8_STRING:
        if offset + size > end:
            raise _MMDBFormatError("truncated string")
        return bytes(buf[offset:offset + size]).decode("utf-8", errors="replace"), offset + size

    if type_num == _TYPE_BYTES:
        if offset + size > end:
            raise _MMDBFormatError("truncated bytes")
        return bytes(buf[offset:offset + size]), offset + size

    if type_num == _TYPE_DOUBLE:
        if size != 8 or offset + 8 > end:
            raise _MMDBFormatError("invalid double")
        return struct.unpack_from(">d", buf, offset)[0], offset + 8

    if type_num == _TYPE_FLOAT:
        if size != 4 or offset + 4 > end:
            raise _MMDBFormatError("invalid float")
        return struct.unpack_from(">f", buf, offset)[0], offset + 4

    if type_num in (_TYPE_UINT16, _TYPE_UINT32, _TYPE_UINT64, _TYPE_UINT128):
        max_len = {_TYPE_UINT16: 2, _TYPE_UINT32: 4, _TYPE_UINT64: 8, _TYPE_UINT128: 16}[type_num]
        if size > max_len or offset + size > end:
            raise _MMDBFormatError("invalid uint")
        return int.from_bytes(buf[offset:offset + size], "big"), offset + size

    if type_num == _TYPE_INT32:
        if size > 4 or offset + size > end:
            raise _MMDBFormatError("invalid int32")
        if size == 0:
            return 0, offset
        if size == 4:
            return int.from_bytes(buf[offset:offset + 4], "big", signed=True), offset + 4
        return int.from_bytes(buf[offset:offset + size], "big", signed=False), offset + size

    if type_num == _TYPE_MAP:
        result: dict[object, object] = {}
        for _ in range(size):
            key, offset = _decode_value(buf, offset, base_offset, end, depth + 1)
            val, offset = _decode_value(buf, offset, base_offset, end, depth + 1)
            result[key] = val
        return result, offset

    if type_num == _TYPE_ARRAY:
        items: list[object] = []
        for _ in range(size):
            item, offset = _decode_value(buf, offset, base_offset, end, depth + 1)
            items.append(item)
        return items, offset

    if type_num == _TYPE_END_MARKER:
        return None, offset

    if type_num == _TYPE_CONTAINER:
        raise _MMDBFormatError("unsupported container type")

    raise _MMDBFormatError(f"unknown MMDB type {type_num}")


class _MMDBReader:
    """In-memory MaxMind DB v2 reader for country code queries."""

    def __init__(self, raw: bytes) -> None:
        self._raw = raw
        self._buf = memoryview(raw)
        search_start = max(0, len(raw) - _MAX_METADATA_SEARCH)
        marker_pos = raw.rfind(_METADATA_MARKER, search_start)
        if marker_pos < 0:
            raise _MMDBFormatError("metadata marker not found")

        meta_start = marker_pos + len(_METADATA_MARKER)
        meta, _ = _decode_value(self._buf, meta_start, meta_start, len(raw), 0)
        if not isinstance(meta, dict):
            raise _MMDBFormatError("metadata is not a map")

        major = meta.get("binary_format_major_version", 2)
        node_count = meta.get("node_count")
        record_size = meta.get("record_size")
        ip_version = meta.get("ip_version")
        if (
            major != 2
            or not isinstance(node_count, int) or node_count <= 0
            or record_size not in (24, 28, 32)
            or ip_version not in (4, 6)
        ):
            raise _MMDBFormatError("unsupported or invalid metadata")

        self.node_count: int = node_count
        self.record_size: int = record_size
        self.ip_version: int = ip_version
        self.node_byte_size: int = (record_size * 2) // 8
        self.tree_size: int = node_count * self.node_byte_size
        self.data_section_start: int = self.tree_size + _DATA_SEPARATOR_SIZE
        self.data_section_end: int = marker_pos
        if self.data_section_start > self.data_section_end:
            raise _MMDBFormatError("search tree overlaps metadata")

        self._ipv4_start_node: int = 0
        if self.ip_version == 6:
            node = 0
            for _ in range(96):
                if node >= self.node_count:
                    break
                node = self._read_node(node, 0)
            self._ipv4_start_node = node

    def _read_node(self, node_index: int, bit: int) -> int:
        buf = self._buf
        offset = node_index * self.node_byte_size
        if self.record_size == 24:
            if bit == 0:
                return (buf[offset] << 16) | (buf[offset + 1] << 8) | buf[offset + 2]
            return (buf[offset + 3] << 16) | (buf[offset + 4] << 8) | buf[offset + 5]
        if self.record_size == 28:
            mid = buf[offset + 3]
            if bit == 0:
                return ((mid & 0xF0) << 20) | (buf[offset] << 16) | (buf[offset + 1] << 8) | buf[offset + 2]
            return ((mid & 0x0F) << 24) | (buf[offset + 4] << 16) | (buf[offset + 5] << 8) | buf[offset + 6]
        if bit == 0:
            return struct.unpack_from(">I", buf, offset)[0]
        return struct.unpack_from(">I", buf, offset + 4)[0]

    def lookup_record(self, addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> object:
        if addr.version == 4:
            node = self._ipv4_start_node if self.ip_version == 6 else 0
            bit_count = 32
        else:
            if self.ip_version != 6:
                return None
            node = 0
            bit_count = 128

        ip_int = int(addr)
        for shift in range(bit_count - 1, -1, -1):
            if node >= self.node_count:
                break
            node = self._read_node(node, (ip_int >> shift) & 1)

        if node <= self.node_count:
            return None

        data_offset = (node - self.node_count) - _DATA_SEPARATOR_SIZE
        if data_offset < 0:
            return None
        file_offset = self.data_section_start + data_offset
        if file_offset >= self.data_section_end:
            return None
        value, _ = _decode_value(self._buf, file_offset, self.data_section_start, self.data_section_end, 0)
        return value


def _parse_public_ip(ip: str | object) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    if isinstance(ip, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        addr = ip
    elif isinstance(ip, str):
        text = ip.strip()
        if text.startswith("[") and text.endswith("]"):
            text = text[1:-1].strip()
        if not text:
            return None
        try:
            addr = ipaddress.ip_address(text)
        except ValueError:
            return None
    else:
        return None

    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    if (
        not addr.is_global
        or addr.is_multicast
        or addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return None
    return addr


def _extract_country(record: object) -> str | None:
    if isinstance(record, str):
        return valid_country_code(record)
    if isinstance(record, (list, tuple)):
        for item in record:
            code = _extract_country(item)
            if code:
                return code
        return None
    if isinstance(record, dict):
        for key in ("country", "registered_country"):
            sub = record.get(key)
            if isinstance(sub, dict):
                code = valid_country_code(sub.get("iso_code"))
                if code:
                    return code
            elif isinstance(sub, str):
                code = valid_country_code(sub)
                if code:
                    return code
        return valid_country_code(record.get("iso_code"))
    return None


# Worker directories normally link to the same files. Keep at most the
# primary and fallback database, replacing stale versions in place.
_readers: OrderedDict[Path, tuple[tuple[int, int, int], _MMDBReader | None]] = OrderedDict()
_reader_lock = Lock()


def _load_reader(candidate: Path) -> _MMDBReader | None:
    try:
        path = candidate.resolve(strict=True)
        with _reader_lock:
            stat = path.stat()
            version = (stat.st_ino, stat.st_mtime_ns, stat.st_size)
            cached = _readers.get(path)
            if cached and cached[0] == version:
                _readers.move_to_end(path)
                return cached[1]
            _readers.pop(path, None)
            del cached
            if len(_readers) >= 2:
                _readers.popitem(last=False)
            try:
                reader = _MMDBReader(path.read_bytes())
            except (ValueError, TypeError, struct.error):
                reader = None
            _readers[path] = (version, reader)
            return reader
    except (OSError, RuntimeError):
        return None


def _iter_unique_dirs(search_dirs: Sequence[Path | str]) -> list[Path]:
    unique: list[Path] = []
    seen: set[str] = set()
    for entry in search_dirs:
        try:
            path = Path(entry).resolve()
        except (OSError, TypeError, ValueError):
            continue
        key = str(path)
        if key not in seen:
            seen.add(key)
            unique.append(path)
    return unique


def lookup_mmdb_country(ip: str | object, search_dirs: Sequence[Path | str] = ()) -> str | None:
    """Look up an ISO-3166 alpha-2 country code from local MMDB files.

    Queries only public global unicast IP addresses and quietly returns ``None``
    when no valid database exists, a file is corrupt, or the IP is not found.
    """
    addr = _parse_public_ip(ip)
    if addr is None or not search_dirs:
        return None

    for directory in _iter_unique_dirs(search_dirs):
        for filename in MMDB_FILENAMES:
            reader = _load_reader(directory / filename)
            if reader is None:
                continue
            try:
                record = reader.lookup_record(addr)
            except (_MMDBFormatError, ValueError, TypeError, IndexError, struct.error):
                continue
            code = _extract_country(record)
            if code:
                return code
    return None
