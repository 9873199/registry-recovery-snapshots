from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import pathlib
    from collections.abc import Iterable

REG_SIGNATURE = b"regf"
HBIN_SIGNATURE = b"hbin"
HVLE_SIGNATURE = b"HvLE"

BASE_BLOCK_SIZE = 4096
LOG_BASE_BLOCK_SIZE = 512
HBIN_SIZE = 4096
CELL_OFFSET_NIL = 0xFFFFFFFF

KEY_HIVE_ENTRY = 0x0004
KEY_COMP_NAME = 0x0020
VALUE_COMP_NAME = 0x0001
REG_DWORD = 4


def _checksum(data: bytes) -> int:
    result = 0
    for offset in range(0, 508, 4):
        result ^= struct.unpack_from("<I", data, offset)[0]
    return result


def _base_block(
    *,
    sequence1: int,
    sequence2: int,
    file_type: int,
    hive_bins_size: int,
    root_cell: int,
) -> bytes:
    block = bytearray(BASE_BLOCK_SIZE)
    block[:4] = REG_SIGNATURE
    struct.pack_into("<II", block, 4, sequence1, sequence2)
    struct.pack_into("<Q", block, 12, 0x01D0000000000000)
    struct.pack_into("<IIIIII", block, 20, 1, 6, file_type, 1, root_cell, hive_bins_size)
    struct.pack_into("<I", block, 44, 1)
    name = "NTUSER.DAT".encode("utf-16-le")
    block[48 : 48 + len(name)] = name
    struct.pack_into("<I", block, 508, _checksum(block))
    return bytes(block)


def _cell(data: bytes, allocated: bool = True) -> bytes:
    size = 4 + len(data)
    size = (size + 7) & ~7
    body = data.ljust(size - 4, b"\x00")
    return struct.pack("<i", -size if allocated else size) + body


def _key_node(
    name: str,
    *,
    flags: int,
    parent: int,
    subkey_count: int = 0,
    subkey_list: int = CELL_OFFSET_NIL,
    value_count: int = 0,
    value_list: int = CELL_OFFSET_NIL,
) -> bytes:
    encoded_name = name.encode()
    data = bytearray(76)
    data[:2] = b"nk"
    struct.pack_into("<H", data, 2, flags)
    struct.pack_into("<I", data, 16, parent)
    struct.pack_into("<II", data, 20, subkey_count, 0)
    struct.pack_into("<II", data, 28, subkey_list, CELL_OFFSET_NIL)
    struct.pack_into("<II", data, 36, value_count, value_list)
    struct.pack_into("<I", data, 44, CELL_OFFSET_NIL)
    struct.pack_into("<I", data, 48, CELL_OFFSET_NIL)
    struct.pack_into("<H", data, 72, len(encoded_name))
    return bytes(data) + encoded_name


def _value_node(name: str, value: int) -> bytes:
    encoded_name = name.encode()
    data = bytearray(20)
    data[:2] = b"vk"
    struct.pack_into("<H", data, 2, len(encoded_name))
    struct.pack_into("<I", data, 4, 0x80000000 | 4)
    struct.pack_into("<I", data, 8, value)
    struct.pack_into("<I", data, 12, REG_DWORD)
    struct.pack_into("<H", data, 16, VALUE_COMP_NAME)
    return bytes(data) + encoded_name


def _fast_leaf(child_offset: int, name: str) -> bytes:
    data = bytearray(4)
    data[:2] = b"lf"
    struct.pack_into("<H", data, 2, 1)
    data.extend(struct.pack("<I4s", child_offset, name[:4].encode().ljust(4, b"\x00")))
    return bytes(data)


def _cell_size(data_length: int) -> int:
    return (4 + data_length + 7) & ~7


def _self_cycle_index(self_offset: int) -> bytes:
    data = bytearray(4)
    data[:2] = b"ri"
    struct.pack_into("<H", data, 2, 1)
    data.extend(struct.pack("<I", self_offset))
    return bytes(data)


def build_hive(value: int, *, cycle: bool = False) -> bytes:
    """Build a deterministic one-bin hive with a root, key, value and index."""
    root_offset = 32
    index_offset = root_offset + _cell_size(76 + len("ROOT"))

    if cycle:
        index_data = _self_cycle_index(index_offset)
        child_offset = CELL_OFFSET_NIL
        value_offset = CELL_OFFSET_NIL
        value_list_offset = CELL_OFFSET_NIL
        child = b""
    else:
        index_data = _fast_leaf(0, "Software")
        child_offset = index_offset + _cell_size(len(index_data))
        child = _key_node(
            "Software",
            flags=KEY_COMP_NAME,
            parent=root_offset,
            value_count=1,
            value_list=0,
        )
        value_offset = child_offset + _cell_size(len(child))
        value_data = _value_node("Setting", value)
        value_list_offset = value_offset + _cell_size(len(value_data))
        index_data = _fast_leaf(child_offset, "Software")
        value_list_data = struct.pack("<I", value_offset)
        child = _key_node(
            "Software",
            flags=KEY_COMP_NAME,
            parent=root_offset,
            value_count=1,
            value_list=value_list_offset,
        )

    root = _key_node(
        "ROOT",
        flags=KEY_HIVE_ENTRY | KEY_COMP_NAME,
        parent=CELL_OFFSET_NIL,
        subkey_count=1,
        subkey_list=index_offset,
    )
    cells = bytearray(32)
    struct.pack_into("<4sII", cells, 0, HBIN_SIGNATURE, 0, HBIN_SIZE)
    cells.extend(_cell(root))
    cells.extend(_cell(index_data))
    if not cycle:
        cells.extend(_cell(child))
        cells.extend(_cell(value_data))
        cells.extend(_cell(value_list_data))

    free_size = HBIN_SIZE - len(cells)
    if free_size < 8:
        raise ValueError("Fixture layout does not leave room for a free cell")
    cells.extend(struct.pack("<i", free_size) + b"\x00" * (free_size - 4))
    if len(cells) != HBIN_SIZE:
        raise ValueError(f"Fixture hive bin has invalid size {len(cells)}")

    return _base_block(
        sequence1=1,
        sequence2=1,
        file_type=0,
        hive_bins_size=HBIN_SIZE,
        root_cell=root_offset,
    ) + bytes(cells)


def dirty_hive(value: int, *, cycle: bool = False) -> bytes:
    """Return a hive whose sequence numbers are mid-transaction but checksum is valid."""
    hive = bytearray(build_hive(value, cycle=cycle))
    struct.pack_into("<II", hive, 4, 2, 1)
    struct.pack_into("<I", hive, 508, _checksum(hive))
    return bytes(hive)


def hive_bins(hive: bytes) -> bytes:
    return hive[BASE_BLOCK_SIZE:]


def build_hvle_log(
    entries: Iterable[tuple[int, bytes]],
    *,
    page_offset: int = 0,
    page_size: int = 512,
    target_offset: int | None = None,
) -> bytes:
    """Build a modern HvLE log.

    Each ``(sequence, hive_bins)`` item becomes one hash-protected entry whose
    dirty page is copied from the given hive bins image.
    """
    entries = list(entries)
    first_sequence = entries[0][0]
    header = bytearray(
        _base_block(
            sequence1=first_sequence,
            sequence2=first_sequence,
            file_type=6,
            hive_bins_size=HBIN_SIZE,
            root_cell=32,
        )[:LOG_BASE_BLOCK_SIZE]
    )
    struct.pack_into("<I", header, 508, _checksum(header))

    result = bytearray(header)
    for sequence, hive_bins in entries:
        page = hive_bins[page_offset : page_offset + page_size]
        if len(page) != page_size:
            raise ValueError("Fixture dirty page extends beyond the hive bins image")

        entry_size = 40 + 8 + page_size
        entry_size = (entry_size + 511) & ~511
        entry = bytearray(entry_size)
        struct.pack_into("<4sIIIII", entry, 0, HVLE_SIGNATURE, entry_size, 0, sequence, HBIN_SIZE, 1)
        struct.pack_into("<II", entry, 40, page_offset if target_offset is None else target_offset, page_size)
        entry[48 : 48 + page_size] = page
        struct.pack_into("<Q", entry, 24, _marvin32(entry[40:]))
        struct.pack_into("<Q", entry, 32, _marvin32(entry[:32]))
        result.extend(entry)

    return bytes(result)


def build_legacy_log() -> bytes:
    """Build the smallest recognizable legacy DIRT log header."""
    header = bytearray(
        _base_block(
            sequence1=1,
            sequence2=1,
            file_type=1,
            hive_bins_size=HBIN_SIZE,
            root_cell=32,
        )[:LOG_BASE_BLOCK_SIZE]
    )
    struct.pack_into("<I", header, 508, _checksum(header))
    return bytes(header) + b"DIRT" + b"\x00" * 508


def corrupt_last_byte(data: bytes) -> bytes:
    result = bytearray(data)
    result[-1] ^= 0xFF
    return bytes(result)


def truncate_last_byte(data: bytes) -> bytes:
    return data[:-1]


def _marvin32(data: bytes, seed: int = 0x82EF4D887A4E55C5) -> int:
    mask = 0xFFFFFFFF
    lo = seed & mask
    hi = (seed >> 32) & mask

    def rotate_left(value: int, shift: int) -> int:
        return ((value << shift) | (value >> (32 - shift))) & mask

    def mix(value: int) -> None:
        nonlocal lo, hi
        lo = (lo + value) & mask
        hi ^= lo
        lo = (rotate_left(lo, 20) + hi) & mask
        hi = rotate_left(hi, 9) ^ lo
        lo = (rotate_left(lo, 27) + hi) & mask
        hi = rotate_left(hi, 19)

    position = 0
    remaining = len(data)
    while remaining >= 4:
        mix(struct.unpack_from("<I", data, position)[0])
        position += 4
        remaining -= 4

    final = 0x80
    if remaining == 3:
        final = ((final << 8) | data[position + 2]) & mask
    elif remaining == 2:
        final = ((final << 8) | data[position + 1]) & mask
    elif remaining == 1:
        final = ((final << 8) | data[position]) & mask
    mix(final)
    mix(0)
    return (hi << 32) | lo


@dataclass(frozen=True)
class FixtureSet:
    primary: bytes
    log1: bytes
    log2: bytes

    def manifest(self) -> dict[str, object]:
        return {
            "primary": {"size": len(self.primary), "sha256": hashlib.sha256(self.primary).hexdigest()},
            "log1": {"size": len(self.log1), "sha256": hashlib.sha256(self.log1).hexdigest()},
            "log2": {"size": len(self.log2), "sha256": hashlib.sha256(self.log2).hexdigest()},
        }

    def write(self, directory: pathlib.Path) -> None:
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "NTUSER.DAT").write_bytes(self.primary)
        (directory / "NTUSER.DAT.LOG1").write_bytes(self.log1)
        (directory / "NTUSER.DAT.LOG2").write_bytes(self.log2)


def standard_fixture() -> FixtureSet:
    """Generate the out-of-order, overlapping two-log recovery fixture."""
    primary = dirty_hive(1)
    log1 = build_hvle_log([(2, hive_bins(build_hive(3)))])
    log2 = build_hvle_log([(1, hive_bins(build_hive(2)))])
    return FixtureSet(primary=primary, log1=log1, log2=log2)
