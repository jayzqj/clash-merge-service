"""Unit tests for pure-Python offline MMDB v2 country lookup."""
from __future__ import annotations

import ipaddress
import os
import struct
import tempfile
import unittest
from pathlib import Path

from app.mmdb import (
    _DATA_SEPARATOR_SIZE,
    _METADATA_MARKER,
    _MMDBReader,
    lookup_mmdb_country,
)

VENDOR_DIR = Path(__file__).resolve().parents[1] / "vendor"


def _encode_ctrl(type_num: int, size: int) -> bytes:
    if type_num > 7:
        ext = type_num - 7
        if size < 29:
            return bytes([size, ext])
        if size < 285:
            return bytes([29, ext, size - 29])
        return bytes([30, ext]) + (size - 285).to_bytes(2, "big")
    if size < 29:
        return bytes([(type_num << 5) | size])
    if size < 285:
        return bytes([(type_num << 5) | 29, size - 29])
    return bytes([(type_num << 5) | 30]) + (size - 285).to_bytes(2, "big")


def _enc_str(value: str) -> bytes:
    raw = value.encode("utf-8")
    return _encode_ctrl(2, len(raw)) + raw


def _enc_bytes(value: bytes) -> bytes:
    return _encode_ctrl(4, len(value)) + value


def _enc_uint(type_num: int, value: int) -> bytes:
    if value == 0:
        return _encode_ctrl(type_num, 0)
    length = (value.bit_length() + 7) // 8
    return _encode_ctrl(type_num, length) + value.to_bytes(length, "big")


def _enc_int32(value: int) -> bytes:
    if value == 0:
        return _encode_ctrl(8, 0)
    if value < 0:
        return _encode_ctrl(8, 4) + struct.pack(">i", value)
    length = (value.bit_length() + 7) // 8
    return _encode_ctrl(8, length) + value.to_bytes(length, "big")


def _enc_bool(value: bool) -> bytes:
    return bytes([1 if value else 0, 14 - 7])


def _enc_double(value: float) -> bytes:
    return _encode_ctrl(3, 8) + struct.pack(">d", value)


def _enc_float(value: float) -> bytes:
    return _encode_ctrl(15, 4) + struct.pack(">f", value)


def _enc_ptr(offset: int) -> bytes:
    assert 0 <= offset < 2048
    return bytes([(1 << 5) | ((offset >> 8) & 0x07), offset & 0xFF])


def _enc_array(items: list[bytes]) -> bytes:
    return _encode_ctrl(11, len(items)) + b"".join(items)


def _enc_map(entries: list[tuple[bytes, bytes]]) -> bytes:
    body = b"".join(k + v for k, v in entries)
    return _encode_ctrl(7, len(entries)) + body


def _pack_node(left: int, right: int, record_size: int) -> bytes:
    if record_size == 24:
        return left.to_bytes(3, "big") + right.to_bytes(3, "big")
    if record_size == 28:
        mid = (((left >> 24) & 0x0F) << 4) | ((right >> 24) & 0x0F)
        return (left & 0xFFFFFF).to_bytes(3, "big") + bytes([mid]) + (right & 0xFFFFFF).to_bytes(3, "big")
    if record_size == 32:
        return struct.pack(">II", left, right)
    raise ValueError(record_size)


def _build_mmdb(
    entries: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, bytes]],
    *,
    record_size: int = 24,
    ip_version: int = 6,
    extra_data_prefix: bytes = b"",
) -> bytes:
    """Build a minimal valid MMDB v2 binary database for deterministic testing."""
    data_section = bytearray(extra_data_prefix)
    data_offsets: list[int] = []
    for _, encoded in entries:
        data_offsets.append(len(data_section))
        data_section.extend(encoded)

    # Trie nodes: each node is [left, right], initially None (empty).
    # Leaf values stored as ("data", data_offset).
    nodes: list[list[object]] = [[None, None]]

    def _insert(net: ipaddress.IPv4Network | ipaddress.IPv6Network, data_offset: int) -> None:
        if ip_version == 6 and net.version == 4:
            bits = 96 + net.prefixlen
            ip_int = int(net.network_address)
            total_bits = 128
        else:
            bits = net.prefixlen
            ip_int = int(net.network_address)
            total_bits = 128 if ip_version == 6 else 32
        cur = 0
        for depth in range(bits):
            bit = (ip_int >> (total_bits - 1 - depth)) & 1
            if depth == bits - 1:
                nodes[cur][bit] = ("data", data_offset)
            else:
                nxt = nodes[cur][bit]
                if not isinstance(nxt, int):
                    nxt = len(nodes)
                    nodes.append([None, None])
                    nodes[cur][bit] = nxt
                cur = nxt

    for (net, _), data_offset in zip(entries, data_offsets):
        _insert(net, data_offset)

    node_count = len(nodes)

    def _resolve(child: object) -> int:
        if child is None:
            return node_count
        if isinstance(child, int):
            return child
        _, offset = child
        return node_count + _DATA_SEPARATOR_SIZE + offset

    tree = b"".join(
        _pack_node(_resolve(left), _resolve(right), record_size)
        for left, right in nodes
    )
    metadata = _enc_map([
        (_enc_str("binary_format_major_version"), _enc_uint(5, 2)),
        (_enc_str("binary_format_minor_version"), _enc_uint(5, 0)),
        (_enc_str("ip_version"), _enc_uint(5, ip_version)),
        (_enc_str("node_count"), _enc_uint(6, node_count)),
        (_enc_str("record_size"), _enc_uint(5, record_size)),
    ])
    return tree + (b"\x00" * _DATA_SEPARATOR_SIZE) + bytes(data_section) + _METADATA_MARKER + metadata


class SyntheticMMDBTests(unittest.TestCase):
    def test_record_sizes_24_28_32_and_ipv4_ipv6_trees(self):
        jp_map = _enc_map([(_enc_str("country"), _enc_map([(_enc_str("iso_code"), _enc_str("JP"))]))])
        de_reg = _enc_map([(_enc_str("registered_country"), _enc_map([(_enc_str("iso_code"), _enc_str("DE"))]))])
        sg_str = _enc_str("sg")
        us_arr = _enc_array([_enc_str("cloudflare"), _enc_str("us")])

        for record_size in (24, 28, 32):
            with self.subTest(record_size=record_size):
                raw = _build_mmdb(
                    [
                        (ipaddress.ip_network("8.8.8.0/24"), jp_map),
                        (ipaddress.ip_network("1.1.1.0/24"), de_reg),
                        (ipaddress.ip_network("9.9.9.0/24"), sg_str),
                        (ipaddress.ip_network("2606:4700:4700::/48"), us_arr),
                    ],
                    record_size=record_size,
                    ip_version=6,
                )
                with tempfile.TemporaryDirectory() as folder:
                    db = Path(folder) / "Country.mmdb"
                    db.write_bytes(raw)
                    self.assertEqual(lookup_mmdb_country("8.8.8.8", [folder]), "JP")
                    self.assertEqual(lookup_mmdb_country("::ffff:8.8.8.8", [folder]), "JP")
                    self.assertEqual(lookup_mmdb_country("1.1.1.1", [folder]), "DE")
                    self.assertEqual(lookup_mmdb_country("9.9.9.9", [folder]), "SG")
                    self.assertEqual(lookup_mmdb_country("2606:4700:4700::1111", [folder]), "US")
                    self.assertEqual(lookup_mmdb_country("[2606:4700:4700::1111]", [folder]), "US")
                    self.assertIsNone(lookup_mmdb_country("4.2.2.2", [folder]))

        # IPv4-only tree (ip_version=4)
        raw_v4 = _build_mmdb(
            [(ipaddress.ip_network("8.8.4.0/24"), jp_map)],
            record_size=24,
            ip_version=4,
        )
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "GeoLite2-Country.mmdb").write_bytes(raw_v4)
            self.assertEqual(lookup_mmdb_country("8.8.4.4", [folder]), "JP")
            self.assertIsNone(lookup_mmdb_country("2606:4700:4700::1111", [folder]))

    def test_pointer_and_all_data_types_decoding(self):
        # Prefix data section with shared strings so records can reference them via pointers.
        shared_iso_key = _enc_str("iso_code")       # offset 0
        shared_kr = _enc_str("KR")                  # offset len(shared_iso_key)
        prefix = shared_iso_key + shared_kr

        rich_record = _enc_map([
            (_enc_str("flag_true"), _enc_bool(True)),
            (_enc_str("flag_false"), _enc_bool(False)),
            (_enc_str("raw_bytes"), _enc_bytes(b"\x01\x02")),
            (_enc_str("u16"), _enc_uint(5, 512)),
            (_enc_str("u32"), _enc_uint(6, 70000)),
            (_enc_str("u64"), _enc_uint(9, 1 << 40)),
            (_enc_str("u128"), _enc_uint(10, 1 << 80)),
            (_enc_str("neg"), _enc_int32(-42)),
            (_enc_str("pos"), _enc_int32(128)),
            (_enc_str("dbl"), _enc_double(3.5)),
            (_enc_str("flt"), _enc_float(1.25)),
            (_enc_str("arr"), _enc_array([_enc_uint(5, 1), _enc_str("x")])),
            (_enc_str("country"), _enc_map([(_enc_ptr(0), _enc_ptr(len(shared_iso_key)))])),
        ])
        raw = _build_mmdb(
            [(ipaddress.ip_network("203.0.114.0/24"), rich_record)],
            record_size=28,
            ip_version=6,
            extra_data_prefix=prefix,
        )
        reader = _MMDBReader(raw)
        rec = reader.lookup_record(ipaddress.ip_address("203.0.114.9"))
        self.assertIsInstance(rec, dict)
        self.assertTrue(rec["flag_true"])
        self.assertFalse(rec["flag_false"])
        self.assertEqual(rec["raw_bytes"], b"\x01\x02")
        self.assertEqual(rec["u16"], 512)
        self.assertEqual(rec["u32"], 70000)
        self.assertEqual(rec["u64"], 1 << 40)
        self.assertEqual(rec["u128"], 1 << 80)
        self.assertEqual(rec["neg"], -42)
        self.assertEqual(rec["pos"], 128)
        self.assertAlmostEqual(rec["dbl"], 3.5)
        self.assertAlmostEqual(rec["flt"], 1.25)
        self.assertEqual(rec["arr"], [1, "x"])
        self.assertEqual(rec["country"], {"iso_code": "KR"})

        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "geoip.metadb").write_bytes(raw)
            self.assertEqual(lookup_mmdb_country("203.0.114.9", [folder]), "KR")

    def test_private_invalid_corrupt_cyclic_and_fallback_behavior(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            # Corrupt Country.mmdb + cyclic-pointer GeoLite2 + valid geoip.metadb
            (root / "Country.mmdb").write_bytes(b"not a valid mmdb file")
            # Cyclic pointer at data offset 0 pointing to offset 0
            cyclic_raw = _build_mmdb(
                [(ipaddress.ip_network("8.8.8.0/24"), _enc_ptr(0))],
                record_size=24,
                ip_version=6,
            )
            (root / "GeoLite2-Country.mmdb").write_bytes(cyclic_raw)
            valid_raw = _build_mmdb(
                [(ipaddress.ip_network("8.8.8.0/24"), _enc_str("US"))],
                record_size=24,
                ip_version=6,
            )
            (root / "geoip.metadb").write_bytes(valid_raw)

            # Corrupt and cyclic files are silently skipped and fall back to geoip.metadb.
            self.assertEqual(lookup_mmdb_country("8.8.8.8", [root, str(root)]), "US")

            # Non-public / invalid / malformed inputs never raise and return None.
            for bad_ip in (
                None, 12345, "", "not-an-ip", "127.0.0.1", "10.0.0.1", "192.168.1.1",
                "100.64.0.1", "169.254.1.1", "224.0.0.1", "0.0.0.0", "255.255.255.255",
                "::1", "fc00::1", "fe80::1", "ff02::1", "2001:db8::1", "::ffff:127.0.0.1",
            ):
                with self.subTest(bad_ip=bad_ip):
                    self.assertIsNone(lookup_mmdb_country(bad_ip, [root]))

            # Missing dirs or empty search_dirs safely return None.
            self.assertIsNone(lookup_mmdb_country("8.8.8.8", []))
            self.assertIsNone(lookup_mmdb_country("8.8.8.8", [root / "missing"]))

    def test_concurrent_cold_start_and_replacement(self):
        from concurrent.futures import ThreadPoolExecutor
        from unittest.mock import patch
        from app import mmdb

        with tempfile.TemporaryDirectory() as folder:
            db = Path(folder) / "Country.mmdb"
            network = ipaddress.ip_network("8.8.8.0/24")
            for code in ("JP", "US", "DE"):
                db.write_bytes(_build_mmdb([(network, _enc_str(code))]))
                stat = db.stat()
                os.utime(db, ns=(stat.st_atime_ns, stat.st_mtime_ns + ord(code[0]) * 1_000_000))
                with patch.object(mmdb, "_MMDBReader", wraps=_MMDBReader) as create:
                    with ThreadPoolExecutor(8) as workers:
                        results = list(workers.map(lambda _: lookup_mmdb_country("8.8.8.8", [folder]), range(16)))
                    self.assertEqual(results, [code] * 16)
                    self.assertEqual(create.call_count, 1)
                self.assertLessEqual(len(mmdb._readers), 2)

    def test_cache_refreshes_when_file_changes(self):
        with tempfile.TemporaryDirectory() as folder:
            db = Path(folder) / "Country.mmdb"
            db.write_bytes(_build_mmdb([(ipaddress.ip_network("8.8.8.0/24"), _enc_str("US"))]))
            self.assertEqual(lookup_mmdb_country("8.8.8.8", [folder]), "US")

            updated = _build_mmdb([
                (ipaddress.ip_network("8.8.8.0/24"), _enc_map([(_enc_str("country"), _enc_map([(_enc_str("iso_code"), _enc_str("JP"))]))]))
            ])
            db.write_bytes(updated)
            stat = db.stat()
            os.utime(db, ns=(stat.st_atime_ns, stat.st_mtime_ns + 1_000_000))
            self.assertEqual(lookup_mmdb_country("8.8.8.8", [folder]), "JP")


class VendorMMDBTests(unittest.TestCase):
    def test_real_vendor_mmdb_files_if_present(self):
        if not VENDOR_DIR.is_dir():
            self.skipTest("vendor directory not present")
        if not any((VENDOR_DIR / name).is_file() for name in ("Country.mmdb", "geoip.metadb")):
            self.skipTest("vendor MMDB files not present")

        self.assertEqual(lookup_mmdb_country("8.8.8.8", [VENDOR_DIR]), "US")
        self.assertIsNotNone(lookup_mmdb_country("1.1.1.1", [VENDOR_DIR]))
        self.assertEqual(lookup_mmdb_country("2606:4700:4700::1111", [VENDOR_DIR]), "US")
        self.assertEqual(lookup_mmdb_country("223.5.5.5", [VENDOR_DIR]), "CN")
        self.assertIsNone(lookup_mmdb_country("127.0.0.1", [VENDOR_DIR]))


if __name__ == "__main__":
    unittest.main()
