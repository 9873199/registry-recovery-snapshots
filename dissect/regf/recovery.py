from __future__ import annotations

import hashlib
import struct
from contextlib import ExitStack
from dataclasses import dataclass, field
from enum import Enum
from io import BytesIO
from itertools import pairwise
from pathlib import Path
from typing import TYPE_CHECKING, BinaryIO

from dissect.regf.exceptions import Error
from dissect.regf.regf import RegistryHive, xor32_crc

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Sequence
    from os import PathLike

REG_BASE_BLOCK_SIZE = 4096
LOG_BASE_BLOCK_SIZE = 512
HVLE_HEADER_SIZE = 40
HVLE_SIGNATURE = b"HvLE"
LEGACY_LOG_SIGNATURE = b"DIRT"
REG_SIGNATURE = b"regf"
HBIN_SIGNATURE = b"hbin"

FILE_TYPE_PRIMARY = 0
FILE_TYPE_LOG_OLD = 1
FILE_TYPE_LOG_VERY_OLD = 2
FILE_TYPE_LOG_NEW = 6

HIVE_BIN_ALIGNMENT = 4096
CELL_OFFSET_NIL = 0xFFFFFFFF
MAX_RECOVERED_SIZE = 1 << 30

MARVIN32_SEED = 0x82EF4D887A4E55C5

KEY_HIVE_ENTRY = 0x0004
KEY_COMP_NAME = 0x0020


class RecoveryError(Error):
    """Base exception for recovery failures which cannot produce a report."""


class UnsupportedLogFormat(RecoveryError):
    """Raised internally when a transaction log format is not implemented."""


class RecoveryStatus(str, Enum):
    """The outcome of a recovery attempt."""

    CLEAN = "clean"
    RECOVERED = "recovered"
    INCOMPLETE = "incomplete"
    CONFLICT = "conflict"
    UNSUPPORTED = "unsupported"
    ERROR = "error"


class LogFormat(str, Enum):
    """The transaction log format detected for a stream."""

    HVLE = "hvle"
    LEGACY = "legacy"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class ByteRange:
    """A half-open byte range in the recovered view."""

    start: int
    end: int
    description: str = ""

    @property
    def length(self) -> int:
        return self.end - self.start


@dataclass(frozen=True)
class RecoveryIssue:
    """A diagnostic produced while reading a hive or a transaction log."""

    code: str
    message: str
    fatal: bool = False
    log_index: int | None = None
    offset: int | None = None


@dataclass(frozen=True)
class ByteProvenance:
    """The source of a byte range written to the recovered view."""

    target_offset: int
    length: int
    source: str
    source_offset: int
    sequence: int
    sha256: str


@dataclass(frozen=True)
class AppliedEntry:
    """A validated HvLE entry included in the selected recovery chain."""

    sequence: int
    hive_bins_size: int
    source: str
    source_offset: int
    dirty_page_count: int
    sha256: str


@dataclass
class LogReport:
    """Metadata and diagnostics for one candidate transaction log."""

    index: int
    name: str
    sha256: str
    size: int
    format: LogFormat = LogFormat.UNKNOWN
    base_sequence: int | None = None
    header_checksum_valid: bool = False
    entry_count: int = 0
    issues: list[RecoveryIssue] = field(default_factory=list)


@dataclass
class StructureReport:
    """Low-level structural validation of the recovered hive view."""

    valid: bool = False
    issues: list[RecoveryIssue] = field(default_factory=list)
    hbins: int = 0
    cells: int = 0
    allocated_cells: int = 0
    free_cells: int = 0
    root_offset: int | None = None
    root_valid: bool = False
    safe_read_ranges: list[ByteRange] = field(default_factory=list)
    safe_hive_bins_data_size: int = 0

    @property
    def safe_read_range(self) -> tuple[int, int] | None:
        if not self.safe_read_ranges:
            return None
        return self.safe_read_ranges[0].start, self.safe_read_ranges[-1].end

    def add_issue(self, code: str, message: str, fatal: bool = True, offset: int | None = None) -> None:
        self.issues.append(RecoveryIssue(code, message, fatal=fatal, offset=offset))
        if fatal:
            self.valid = False


@dataclass
class RecoveryReport:
    """A verifiable record of what was read, selected, applied and rejected."""

    status: RecoveryStatus
    message: str = ""
    hive_dirty: bool = False
    hive_checksum_valid: bool = False
    hive_sequence: tuple[int, int] | None = None
    expected_first_sequence: int | None = None
    last_sequence: int | None = None
    hive_sha256_before: str | None = None
    hive_sha256_after: str | None = None
    recovered_sha256: str | None = None
    logs: list[LogReport] = field(default_factory=list)
    chain: list[AppliedEntry] = field(default_factory=list)
    provenance: list[ByteProvenance] = field(default_factory=list)
    issues: list[RecoveryIssue] = field(default_factory=list)
    structure: StructureReport = field(default_factory=StructureReport)

    @property
    def safe_read_ranges(self) -> list[ByteRange]:
        return self.structure.safe_read_ranges

    @property
    def safe_hive_bins_data_size(self) -> int:
        return self.structure.safe_hive_bins_data_size

    @property
    def safe_read_range(self) -> tuple[int, int] | None:
        return self.structure.safe_read_range

    def add_issue(self, code: str, message: str, fatal: bool = False, log_index: int | None = None) -> None:
        self.issues.append(RecoveryIssue(code, message, fatal=fatal, log_index=log_index))

    def as_dict(self) -> dict[str, object]:
        """Return a JSON-friendly representation suitable for a forensic report."""

        def issue_dict(issue: RecoveryIssue) -> dict[str, object]:
            return {
                "code": issue.code,
                "message": issue.message,
                "fatal": issue.fatal,
                "log_index": issue.log_index,
                "offset": issue.offset,
            }

        def range_dict(item: ByteRange) -> dict[str, object]:
            return {
                "start": item.start,
                "end": item.end,
                "length": item.length,
                "description": item.description,
            }

        return {
            "status": self.status.value,
            "message": self.message,
            "hive_dirty": self.hive_dirty,
            "hive_checksum_valid": self.hive_checksum_valid,
            "hive_sequence": list(self.hive_sequence) if self.hive_sequence is not None else None,
            "expected_first_sequence": self.expected_first_sequence,
            "last_sequence": self.last_sequence,
            "hashes": {
                "hive_before": self.hive_sha256_before,
                "hive_after": self.hive_sha256_after,
                "recovered": self.recovered_sha256,
            },
            "logs": [
                {
                    "index": log.index,
                    "name": log.name,
                    "sha256": log.sha256,
                    "size": log.size,
                    "format": log.format.value,
                    "base_sequence": log.base_sequence,
                    "header_checksum_valid": log.header_checksum_valid,
                    "entry_count": log.entry_count,
                    "issues": [issue_dict(issue) for issue in log.issues],
                }
                for log in self.logs
            ],
            "chain": [
                {
                    "sequence": entry.sequence,
                    "hive_bins_size": entry.hive_bins_size,
                    "source": entry.source,
                    "source_offset": entry.source_offset,
                    "dirty_page_count": entry.dirty_page_count,
                    "sha256": entry.sha256,
                }
                for entry in self.chain
            ],
            "provenance": [
                {
                    "target_offset": item.target_offset,
                    "length": item.length,
                    "source": item.source,
                    "source_offset": item.source_offset,
                    "sequence": item.sequence,
                    "sha256": item.sha256,
                }
                for item in self.provenance
            ],
            "issues": [issue_dict(issue) for issue in self.issues],
            "structure": {
                "valid": self.structure.valid,
                "issues": [issue_dict(issue) for issue in self.structure.issues],
                "hbins": self.structure.hbins,
                "cells": self.structure.cells,
                "allocated_cells": self.structure.allocated_cells,
                "free_cells": self.structure.free_cells,
                "root_offset": self.structure.root_offset,
                "root_valid": self.structure.root_valid,
                "safe_read_ranges": [range_dict(item) for item in self.structure.safe_read_ranges],
                "safe_read_range": (
                    list(self.structure.safe_read_range) if self.structure.safe_read_range is not None else None
                ),
                "safe_hive_bins_data_size": self.structure.safe_hive_bins_data_size,
            },
        }


@dataclass
class RecoveryResult:
    """A recovered view and its provenance.

    ``data`` is only populated for ``CLEAN`` and ``RECOVERED`` results. A
    partially replayed chain is never exposed.
    """

    report: RecoveryReport
    data: bytes | None = None
    _hive: RegistryHive | None = field(default=None, init=False, repr=False)

    @property
    def status(self) -> RecoveryStatus:
        return self.report.status

    @property
    def recovered(self) -> bool:
        return self.status in (RecoveryStatus.CLEAN, RecoveryStatus.RECOVERED) and self.data is not None

    @property
    def view(self) -> BytesIO:
        """Return a new read-only-friendly stream over the recovered bytes."""
        if self.data is None:
            raise RecoveryError(f"No recovered view is available: {self.report.message}")
        return BytesIO(self.data)

    @property
    def hive(self) -> RegistryHive:
        """Return a parsed ``RegistryHive`` backed by the independent view."""
        if self.data is None:
            raise RecoveryError(f"No recovered view is available: {self.report.message}")
        if self._hive is None:
            self._hive = RegistryHive(BytesIO(self.data))
        return self._hive


@dataclass(frozen=True)
class _BaseBlock:
    signature: bytes
    sequence1: int
    sequence2: int
    timestamp: int
    major: int
    minor: int
    file_type: int
    file_format: int
    root_cell: int
    hive_bins_size: int
    clustering_factor: int
    file_name: str
    checksum: int
    checksum_valid: bool

    @classmethod
    def parse(cls, data: bytes) -> _BaseBlock:
        if len(data) < LOG_BASE_BLOCK_SIZE:
            raise RecoveryError(f"Short base block: expected at least {LOG_BASE_BLOCK_SIZE} bytes, got {len(data)}")

        checksum = struct.unpack_from("<I", data, 508)[0]
        return cls(
            signature=data[:4],
            sequence1=struct.unpack_from("<I", data, 4)[0],
            sequence2=struct.unpack_from("<I", data, 8)[0],
            timestamp=struct.unpack_from("<Q", data, 12)[0],
            major=struct.unpack_from("<I", data, 20)[0],
            minor=struct.unpack_from("<I", data, 24)[0],
            file_type=struct.unpack_from("<I", data, 28)[0],
            file_format=struct.unpack_from("<I", data, 32)[0],
            root_cell=struct.unpack_from("<I", data, 36)[0],
            hive_bins_size=struct.unpack_from("<I", data, 40)[0],
            clustering_factor=struct.unpack_from("<I", data, 44)[0],
            file_name=data[48:112].decode("utf-16-le", "replace").rstrip("\x00"),
            checksum=checksum,
            checksum_valid=xor32_crc(data[:508]) == checksum,
        )


@dataclass(frozen=True)
class _DirtyPageReference:
    offset: int
    size: int


@dataclass(frozen=True)
class _ParsedLogEntry:
    sequence: int
    flags: int
    hive_bins_size: int
    references: tuple[_DirtyPageReference, ...]
    pages: tuple[bytes, ...]
    source: str
    source_offset: int
    raw: bytes

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.raw).hexdigest()

    @property
    def identity(self) -> tuple[int, bytes]:
        return self.sequence, self.raw


@dataclass
class _ParsedLog:
    report: LogReport
    entries: list[_ParsedLogEntry]
    data: bytes
    fatal: bool = False


@dataclass(frozen=True)
class _Cell:
    offset: int
    size: int
    allocated: bool
    data_offset: int

    @property
    def data_end(self) -> int:
        return self.data_offset + self.size - 4


def marvin32(data: bytes, seed: int = MARVIN32_SEED) -> int:
    """Calculate the registry's seeded Marvin32 hash.

    This follows the variant used by the Windows registry for HvLE Hash-1 and
    Hash-2, as specified by Maxim Suhanov's registry file format specification.
    """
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


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _stream_size(stream: BinaryIO) -> int:
    position = stream.tell()
    try:
        stream.seek(0, 2)
        return stream.tell()
    except (AttributeError, OSError) as exc:
        raise RecoveryError(f"Stream is not seekable: {exc}") from exc
    finally:
        stream.seek(position)


def _read_exact_at(stream: BinaryIO, offset: int, size: int) -> bytes:
    """Read exactly *size* bytes at *offset* without closing the caller's stream."""
    position = stream.tell()
    try:
        stream.seek(offset)
        chunks = []
        remaining = size
        while remaining:
            try:
                chunk = stream.read(remaining)
            except (OSError, ValueError) as exc:
                raise RecoveryError(f"Read failed at offset {offset}: {exc}") from exc
            if not chunk:
                raise RecoveryError(f"Short read at offset {offset}: expected {size} bytes, got {size - remaining}")
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)
    finally:
        stream.seek(position)


def _read_stream(stream: BinaryIO) -> bytes:
    return _read_exact_at(stream, 0, _stream_size(stream))


def _next_sequence(sequence: int) -> int:
    return (sequence + 1) & 0xFFFFFFFF


def _sequence_delta(sequence: int, base: int) -> int:
    return (sequence - base) & 0xFFFFFFFF


def _is_after(sequence: int, base: int) -> bool:
    delta = _sequence_delta(sequence, base)
    return 0 < delta < 0x80000000


def _normalize_logs(logs: Iterable[BinaryIO]) -> tuple[BinaryIO, ...]:
    result = []
    for item in logs:
        if isinstance(item, (list, tuple)):
            result.extend(item)
        else:
            result.append(item)
    return tuple(result)


def _format_error(status: RecoveryStatus, message: str, report: RecoveryReport) -> RecoveryResult:
    report.status = status
    report.message = message
    if report.hive_sha256_after is None:
        report.hive_sha256_after = report.hive_sha256_before
    return RecoveryResult(report)


def _parse_hvle_entries(
    data: bytes, log_index: int, name: str
) -> tuple[list[_ParsedLogEntry], list[RecoveryIssue], bool]:
    entries = []
    issues = []
    fatal = False
    offset = LOG_BASE_BLOCK_SIZE

    while offset < len(data):
        remaining = len(data) - offset
        if remaining < 4:
            issues.append(
                RecoveryIssue(
                    "trailing_bytes",
                    f"{remaining} trailing byte(s) after the last complete log entry",
                    log_index=log_index,
                    offset=offset,
                )
            )
            break

        if data[offset : offset + 4] != HVLE_SIGNATURE:
            tail = data[offset:]
            if any(tail):
                issues.append(
                    RecoveryIssue(
                        "trailing_data",
                        "Non-HvLE data follows the last complete log entry",
                        log_index=log_index,
                        offset=offset,
                    )
                )
            break

        if remaining < HVLE_HEADER_SIZE:
            issues.append(
                RecoveryIssue(
                    "truncated_entry_header",
                    f"HvLE entry header is truncated at offset {offset:#x}",
                    fatal=True,
                    log_index=log_index,
                    offset=offset,
                )
            )
            fatal = True
            break

        size = struct.unpack_from("<I", data, offset + 4)[0]
        flags = struct.unpack_from("<I", data, offset + 8)[0]
        sequence = struct.unpack_from("<I", data, offset + 12)[0]
        hive_bins_size = struct.unpack_from("<I", data, offset + 16)[0]
        page_count = struct.unpack_from("<I", data, offset + 20)[0]
        hash1, hash2 = struct.unpack_from("<QQ", data, offset + 24)

        if size < HVLE_HEADER_SIZE or size % LOG_BASE_BLOCK_SIZE:
            issues.append(
                RecoveryIssue(
                    "invalid_entry_size",
                    f"HvLE entry at {offset:#x} has invalid size {size:#x}",
                    fatal=True,
                    log_index=log_index,
                    offset=offset,
                )
            )
            fatal = True
            break

        if offset + size > len(data):
            issues.append(
                RecoveryIssue(
                    "truncated_entry",
                    f"HvLE entry at {offset:#x} declares {size:#x} bytes but only {remaining:#x} remain",
                    fatal=True,
                    log_index=log_index,
                    offset=offset,
                )
            )
            fatal = True
            break

        raw = data[offset : offset + size]
        if marvin32(raw[40:]) != hash1 or marvin32(raw[:32]) != hash2:
            issues.append(
                RecoveryIssue(
                    "entry_hash_mismatch",
                    f"HvLE entry for sequence {sequence} at {offset:#x} failed hash verification",
                    fatal=True,
                    log_index=log_index,
                    offset=offset,
                )
            )
            fatal = True
            break

        if hive_bins_size < HIVE_BIN_ALIGNMENT or hive_bins_size % HIVE_BIN_ALIGNMENT:
            issues.append(
                RecoveryIssue(
                    "invalid_hive_bins_size",
                    f"HvLE entry for sequence {sequence} declares invalid hive bins size {hive_bins_size:#x}",
                    fatal=True,
                    log_index=log_index,
                    offset=offset,
                )
            )
            fatal = True
            break

        if page_count == 0:
            issues.append(
                RecoveryIssue(
                    "no_dirty_pages",
                    f"HvLE entry for sequence {sequence} contains no dirty pages",
                    fatal=True,
                    log_index=log_index,
                    offset=offset,
                )
            )
            fatal = True
            break

        references_offset = HVLE_HEADER_SIZE
        references_end = references_offset + page_count * 8
        if references_end > size:
            issues.append(
                RecoveryIssue(
                    "reference_table_overflow",
                    f"HvLE entry for sequence {sequence} has a dirty page reference table outside the entry",
                    fatal=True,
                    log_index=log_index,
                    offset=offset,
                )
            )
            fatal = True
            break

        references = tuple(
            _DirtyPageReference(*struct.unpack_from("<II", raw, references_offset + index * 8))
            for index in range(page_count)
        )
        page_data_offset = references_end
        page_data_end = page_data_offset + sum(reference.size for reference in references)
        if page_data_end > size:
            issues.append(
                RecoveryIssue(
                    "dirty_page_overflow",
                    f"HvLE entry for sequence {sequence} declares more dirty page data than it contains",
                    fatal=True,
                    log_index=log_index,
                    offset=offset,
                )
            )
            fatal = True
            break

        pages = []
        cursor = page_data_offset
        invalid_reference = None
        for reference in references:
            if (
                reference.size == 0
                or reference.offset > hive_bins_size
                or reference.size > hive_bins_size - reference.offset
            ):
                invalid_reference = reference
                break
            pages.append(raw[cursor : cursor + reference.size])
            cursor += reference.size

        if invalid_reference is not None:
            issues.append(
                RecoveryIssue(
                    "dirty_page_out_of_range",
                    f"HvLE entry for sequence {sequence} references dirty page "
                    f"offset={invalid_reference.offset:#x} size={invalid_reference.size:#x} "
                    f"outside hive bins size {hive_bins_size:#x}",
                    fatal=True,
                    log_index=log_index,
                    offset=offset,
                )
            )
            fatal = True
            break

        entries.append(
            _ParsedLogEntry(
                sequence=sequence,
                flags=flags,
                hive_bins_size=hive_bins_size,
                references=references,
                pages=tuple(pages),
                source=name,
                source_offset=offset,
                raw=raw,
            )
        )
        offset += size

    for previous, current in pairwise(entries):
        if _next_sequence(previous.sequence) != current.sequence:
            issues.append(
                RecoveryIssue(
                    "entry_sequence_gap",
                    f"HvLE sequence gap in {name}: {previous.sequence} is followed by {current.sequence}",
                    fatal=True,
                    log_index=log_index,
                    offset=current.source_offset,
                )
            )
            fatal = True
            break

    return entries, issues, fatal


def _read_log(stream: BinaryIO, index: int, name: str, primary: _BaseBlock) -> _ParsedLog:
    try:
        data = _read_stream(stream)
    except RecoveryError as exc:
        report = LogReport(index=index, name=name, sha256="", size=0)
        report.issues.append(RecoveryIssue("short_read", str(exc), fatal=True, log_index=index))
        return _ParsedLog(report=report, entries=[], data=b"", fatal=True)

    report = LogReport(index=index, name=name, sha256=_sha256(data), size=len(data))
    if len(data) < LOG_BASE_BLOCK_SIZE:
        report.issues.append(
            RecoveryIssue(
                "truncated_log_base_block",
                f"Log is shorter than the {LOG_BASE_BLOCK_SIZE}-byte base block",
                fatal=True,
                log_index=index,
                offset=0,
            )
        )
        return _ParsedLog(report=report, entries=[], data=data, fatal=True)

    try:
        base = _BaseBlock.parse(data[:LOG_BASE_BLOCK_SIZE])
    except RecoveryError as exc:
        report.issues.append(RecoveryIssue("invalid_log_base_block", str(exc), fatal=True, log_index=index))
        return _ParsedLog(report=report, entries=[], data=data, fatal=True)

    report.base_sequence = base.sequence1
    report.header_checksum_valid = base.checksum_valid

    if base.signature != REG_SIGNATURE:
        report.format = LogFormat.UNKNOWN
        report.issues.append(
            RecoveryIssue(
                "invalid_log_signature",
                f"Log does not start with a REGF base block: {base.signature!r}",
                fatal=True,
                log_index=index,
                offset=0,
            )
        )
        return _ParsedLog(report=report, entries=[], data=data, fatal=True)

    if base.file_type in (FILE_TYPE_LOG_OLD, FILE_TYPE_LOG_VERY_OLD) or data[512:516] == LEGACY_LOG_SIGNATURE:
        report.format = LogFormat.LEGACY
        report.issues.append(
            RecoveryIssue(
                "unsupported_legacy_format",
                "The legacy DIRT transaction log format is not implemented",
                fatal=True,
                log_index=index,
                offset=512 if data[512:516] == LEGACY_LOG_SIGNATURE else 28,
            )
        )
        return _ParsedLog(report=report, entries=[], data=data, fatal=True)

    if base.file_type != FILE_TYPE_LOG_NEW:
        report.format = LogFormat.UNKNOWN
        report.issues.append(
            RecoveryIssue(
                "unsupported_file_type",
                f"Unsupported transaction log file type {base.file_type}",
                fatal=True,
                log_index=index,
                offset=28,
            )
        )
        return _ParsedLog(report=report, entries=[], data=data, fatal=True)

    report.format = LogFormat.HVLE
    if not base.checksum_valid:
        report.issues.append(
            RecoveryIssue(
                "log_checksum_mismatch",
                "The transaction log base block checksum is invalid",
                fatal=True,
                log_index=index,
                offset=508,
            )
        )
    if base.sequence1 != base.sequence2:
        report.issues.append(
            RecoveryIssue(
                "log_header_sequence_mismatch",
                f"Transaction log base block sequence numbers differ: {base.sequence1} != {base.sequence2}",
                fatal=True,
                log_index=index,
                offset=4,
            )
        )
    if base.major != primary.major:
        report.issues.append(
            RecoveryIssue(
                "log_major_mismatch",
                f"Transaction log major version {base.major} does not match primary hive version {primary.major}",
                fatal=True,
                log_index=index,
                offset=20,
            )
        )
    if base.minor != primary.minor:
        report.issues.append(
            RecoveryIssue(
                "log_minor_mismatch",
                f"Transaction log minor version {base.minor} does not match primary hive version {primary.minor}",
                fatal=True,
                log_index=index,
                offset=24,
            )
        )
    if base.file_name and primary.file_name and base.file_name.lower() != primary.file_name.lower():
        report.issues.append(
            RecoveryIssue(
                "log_hive_name_mismatch",
                f"Transaction log belongs to {base.file_name!r}, not {primary.file_name!r}",
                fatal=True,
                log_index=index,
                offset=48,
            )
        )
    if base.file_format != 1:
        report.issues.append(
            RecoveryIssue(
                "unsupported_file_format",
                f"Unsupported REGF file format {base.file_format}",
                fatal=True,
                log_index=index,
                offset=32,
            )
        )
    if base.clustering_factor != 1:
        report.issues.append(
            RecoveryIssue(
                "unsupported_clustering_factor",
                f"Unsupported clustering factor {base.clustering_factor}",
                fatal=True,
                log_index=index,
                offset=44,
            )
        )
    invalid_log_bins_size = base.hive_bins_size < HIVE_BIN_ALIGNMENT or base.hive_bins_size % HIVE_BIN_ALIGNMENT
    if invalid_log_bins_size and len(data) > LOG_BASE_BLOCK_SIZE:
        report.issues.append(
            RecoveryIssue(
                "invalid_log_hive_bins_size",
                f"Transaction log base block declares invalid hive bins size {base.hive_bins_size:#x}",
                fatal=True,
                log_index=index,
                offset=40,
            )
        )

    entries, sequence_issues, sequence_fatal = _parse_hvle_entries(data, index, name)
    report.issues.extend(sequence_issues)
    report.entry_count = len(entries)
    if entries and entries[0].sequence != base.sequence1:
        report.issues.append(
            RecoveryIssue(
                "first_entry_sequence_mismatch",
                f"First HvLE entry sequence {entries[0].sequence} does not match log base sequence {base.sequence1}",
                fatal=True,
                log_index=index,
                offset=entries[0].source_offset,
            )
        )

    fatal = any(issue.fatal for issue in report.issues) or sequence_fatal
    return _ParsedLog(report=report, entries=entries, data=data, fatal=fatal)


def _select_chain(
    primary: _BaseBlock, logs: Sequence[_ParsedLog], report: RecoveryReport
) -> list[_ParsedLogEntry] | None:
    start = primary.sequence2
    report.expected_first_sequence = start

    candidates: dict[int, _ParsedLogEntry] = {}
    conflicts: list[str] = []
    for log in logs:
        for entry in log.entries:
            existing = candidates.get(entry.sequence)
            if existing is None:
                candidates[entry.sequence] = entry
            elif existing.raw != entry.raw:
                conflicts.append(f"sequence {entry.sequence} differs between {existing.source} and {entry.source}")

    if conflicts:
        for conflict in conflicts:
            report.add_issue("duplicate_sequence_conflict", conflict, fatal=True)
        report.status = RecoveryStatus.CONFLICT
        report.message = "Conflicting HvLE entries share a sequence number; order cannot be proven without guessing"
        return None

    if start not in candidates:
        report.add_issue(
            "missing_predecessor",
            f"No HvLE entry continues the primary hive at expected sequence {start}",
            fatal=True,
        )
        report.status = RecoveryStatus.INCOMPLETE
        report.message = f"Missing predecessor HvLE entry for sequence {start}"
        return None

    chain = []
    sequence = start
    while sequence in candidates:
        chain.append(candidates[sequence])
        sequence = _next_sequence(sequence)

    applied_sequences = {entry.sequence for entry in chain}
    higher = sorted(
        (
            entry
            for seq, entry in candidates.items()
            if seq not in applied_sequences and _is_after(seq, chain[-1].sequence)
        ),
        key=lambda entry: _sequence_delta(entry.sequence, chain[-1].sequence),
    )
    if higher:
        report.add_issue(
            "sequence_gap",
            f"Recovery chain ends at {chain[-1].sequence}, but a later entry starts at {higher[0].sequence}",
            fatal=True,
        )
        report.status = RecoveryStatus.INCOMPLETE
        report.message = "A sequence gap prevents a complete recovery chain"
        return None

    if any(log.fatal for log in logs):
        report.add_issue(
            "unverified_log_tail",
            "At least one log has an unverifiable tail, so a complete chain cannot be proven",
            fatal=True,
        )
        report.status = RecoveryStatus.INCOMPLETE
        report.message = "The log chain is not fully verifiable because a log is truncated or corrupt"
        return None

    report.chain = [
        AppliedEntry(
            sequence=entry.sequence,
            hive_bins_size=entry.hive_bins_size,
            source=entry.source,
            source_offset=entry.source_offset,
            dirty_page_count=len(entry.references),
            sha256=entry.sha256,
        )
        for entry in chain
    ]
    report.last_sequence = chain[-1].sequence
    return chain


def _build_recovered_view(
    primary_data: bytes,
    chain: Sequence[_ParsedLogEntry],
    report: RecoveryReport,
) -> bytes:
    required_size = len(primary_data)
    for entry in chain:
        entry_end = REG_BASE_BLOCK_SIZE + entry.hive_bins_size
        if entry_end > required_size:
            required_size = entry_end
        for reference in entry.references:
            page_end = REG_BASE_BLOCK_SIZE + reference.offset + reference.size
            if page_end > required_size:
                required_size = page_end

    if required_size > MAX_RECOVERED_SIZE:
        raise RecoveryError(
            f"Recovered view would be {required_size:#x} bytes, above the {MAX_RECOVERED_SIZE:#x}-byte safety limit"
        )

    view = bytearray(primary_data)
    if len(view) < required_size:
        view.extend(b"\x00" * (required_size - len(view)))

    for entry in chain:
        page_offset = entry.source_offset + HVLE_HEADER_SIZE + len(entry.references) * 8
        for reference, page in zip(entry.references, entry.pages, strict=False):
            target = REG_BASE_BLOCK_SIZE + reference.offset
            if target + len(page) > len(view):
                raise RecoveryError(f"Internal bounds error applying sequence {entry.sequence} to offset {target:#x}")
            view[target : target + len(page)] = page
            report.provenance.append(
                ByteProvenance(
                    target_offset=target,
                    length=len(page),
                    source=entry.source,
                    source_offset=page_offset,
                    sequence=entry.sequence,
                    sha256=_sha256(page),
                )
            )
            page_offset += len(page)

    last = chain[-1]
    struct.pack_into("<II", view, 4, last.sequence, last.sequence)
    struct.pack_into("<I", view, 40, last.hive_bins_size)

    flags = struct.unpack_from("<I", view, 144)[0]
    if last.flags & 1:
        flags |= 1
    else:
        flags &= ~1
    struct.pack_into("<I", view, 144, flags)
    struct.pack_into("<I", view, 508, xor32_crc(view[:508]))

    return bytes(view)


def _parse_key_cell(data: bytes, cell: _Cell) -> tuple[int, int, int, int, int, int, int, int, int] | None:
    start = cell.data_offset
    end = cell.data_end
    if end - start < 76 or data[start : start + 2] != b"nk":
        return None

    flags = struct.unpack_from("<H", data, start + 2)[0]
    parent = struct.unpack_from("<I", data, start + 16)[0]
    stable_count, volatile_count = struct.unpack_from("<II", data, start + 20)
    stable_list, volatile_list = struct.unpack_from("<II", data, start + 28)
    value_count, value_list = struct.unpack_from("<II", data, start + 36)
    name_length = struct.unpack_from("<H", data, start + 72)[0]
    return flags, parent, stable_count, stable_list, volatile_count, volatile_list, value_count, value_list, name_length


def _validate_hive_structure(data: bytes, report: RecoveryReport) -> StructureReport:
    structure = StructureReport()
    report.structure = structure

    if len(data) < REG_BASE_BLOCK_SIZE:
        structure.add_issue("short_hive", "Recovered view is shorter than the base block")
        return structure

    try:
        base = _BaseBlock.parse(data)
    except RecoveryError as exc:
        structure.add_issue("invalid_base_block", str(exc))
        return structure

    if base.signature != REG_SIGNATURE:
        structure.add_issue("invalid_base_signature", f"Invalid base block signature {base.signature!r}")
        return structure
    structure.root_offset = base.root_cell
    structure.safe_read_ranges.append(ByteRange(0, REG_BASE_BLOCK_SIZE, "base block"))

    declared_end = REG_BASE_BLOCK_SIZE + base.hive_bins_size
    physical_end = len(data)
    scan_end = min(declared_end, physical_end)
    if declared_end > physical_end:
        structure.add_issue(
            "truncated_hive_bins",
            f"Hive declares {base.hive_bins_size:#x} bytes of hive bins but only "
            f"{max(0, physical_end - REG_BASE_BLOCK_SIZE):#x} are present",
        )

    cells: dict[int, _Cell] = {}
    valid_hbins: list[ByteRange] = []
    position = REG_BASE_BLOCK_SIZE
    while position < scan_end:
        if position + 32 > scan_end:
            structure.add_issue("truncated_hbin_header", f"Truncated hive bin header at {position:#x}", offset=position)
            break

        signature, file_offset, size = struct.unpack_from("<4sII", data, position)
        if signature != HBIN_SIGNATURE:
            structure.add_issue(
                "invalid_hbin_signature",
                f"Invalid hive bin signature {signature!r} at {position:#x}",
                offset=position,
            )
            break
        if size < HIVE_BIN_ALIGNMENT or size % HIVE_BIN_ALIGNMENT:
            structure.add_issue(
                "invalid_hbin_size",
                f"Invalid hive bin size {size:#x} at {position:#x}",
                offset=position,
            )
            break
        if file_offset != position - REG_BASE_BLOCK_SIZE:
            structure.add_issue(
                "hbin_offset_mismatch",
                f"Hive bin at {position:#x} declares offset {file_offset:#x}",
                offset=position,
            )
            break
        if position + size > scan_end:
            structure.add_issue(
                "truncated_hbin",
                f"Hive bin at {position:#x} extends beyond the hive bins data",
                offset=position,
            )
            break

        hbin_valid = True
        cell_position = position + 32
        hbin_end = position + size
        while cell_position < hbin_end:
            if cell_position + 4 > hbin_end:
                structure.add_issue(
                    "truncated_cell_header",
                    f"Truncated cell size field at {cell_position:#x}",
                    offset=cell_position,
                )
                hbin_valid = False
                break

            raw_size = struct.unpack_from("<i", data, cell_position)[0]
            if raw_size == 0:
                structure.add_issue(
                    "zero_cell_size",
                    f"Zero-sized cell at {cell_position:#x}",
                    offset=cell_position,
                )
                hbin_valid = False
                break

            allocated = raw_size < 0
            cell_size = -raw_size if allocated else raw_size
            if cell_size < 8 or cell_size % 8:
                structure.add_issue(
                    "invalid_cell_size",
                    f"Invalid cell size {cell_size:#x} at {cell_position:#x}",
                    offset=cell_position,
                )
                hbin_valid = False
                break
            if cell_position + cell_size > hbin_end:
                structure.add_issue(
                    "cell_overflow",
                    f"Cell at {cell_position:#x} extends beyond its hive bin",
                    offset=cell_position,
                )
                hbin_valid = False
                break

            relative_offset = cell_position - REG_BASE_BLOCK_SIZE
            cells[relative_offset] = _Cell(
                offset=relative_offset,
                size=cell_size,
                allocated=allocated,
                data_offset=cell_position + 4,
            )
            structure.cells += 1
            if allocated:
                structure.allocated_cells += 1
            else:
                structure.free_cells += 1
            cell_position += cell_size

        if hbin_valid and cell_position == hbin_end:
            structure.hbins += 1
            valid_hbins.append(ByteRange(position, hbin_end, "hive bin"))
        else:
            break

        position = hbin_end

    safe_end = REG_BASE_BLOCK_SIZE
    for hbin in valid_hbins:
        if hbin.start != safe_end:
            break
        safe_end = hbin.end
        structure.safe_read_ranges.append(hbin)
    structure.safe_hive_bins_data_size = max(0, safe_end - REG_BASE_BLOCK_SIZE)

    if not structure.hbins:
        structure.add_issue("no_valid_hbins", "No valid hive bin was found")
        return structure

    root = cells.get(base.root_cell)
    if root is None:
        structure.add_issue(
            "root_cell_missing",
            f"Root cell offset {base.root_cell:#x} does not point to a cell",
        )
        return structure
    if not root.allocated:
        structure.add_issue(
            "root_cell_free",
            f"Root cell offset {base.root_cell:#x} is not allocated",
        )
        return structure

    root_data = data[root.data_offset : root.data_end]
    if len(root_data) < 76 or root_data[:2] != b"nk":
        structure.add_issue(
            "root_not_key_node",
            f"Root cell offset {base.root_cell:#x} is not a key node",
        )
        return structure

    structure.root_valid = True
    valid_cell_ranges = {offset: cell for offset, cell in cells.items() if cell.allocated}
    visited_keys: set[int] = set()
    visited_indexes: set[int] = set()
    pending = [base.root_cell]

    def issue(code: str, message: str, offset: int) -> None:
        structure.add_issue(code, message, fatal=False, offset=offset)

    while pending:
        key_offset = pending.pop()
        if key_offset in visited_keys:
            issue("cell_reference_cycle", f"Key cell cycle detected at offset {key_offset:#x}", key_offset)
            continue
        visited_keys.add(key_offset)

        cell = valid_cell_ranges.get(key_offset)
        if cell is None:
            issue("invalid_key_reference", f"Key reference {key_offset:#x} is not an allocated cell", key_offset)
            continue

        parsed = _parse_key_cell(data, cell)
        if parsed is None:
            issue("invalid_key_cell", f"Cell {key_offset:#x} is not a valid key node", key_offset)
            continue
        (
            flags,
            parent,
            stable_count,
            stable_list,
            _volatile_count,
            _volatile_list,
            value_count,
            value_list,
            name_length,
        ) = parsed
        if name_length > cell.size - 4 - 76:
            issue("key_name_overflow", f"Key name at {key_offset:#x} extends beyond its cell", key_offset)
        if flags & KEY_HIVE_ENTRY and key_offset != base.root_cell:
            issue("unexpected_hive_entry", f"Non-root key at {key_offset:#x} has HIVE_ENTRY set", key_offset)
        parent_cell = cells.get(parent)
        if key_offset != base.root_cell and (parent_cell is None or not parent_cell.allocated):
            issue("invalid_parent_reference", f"Key at {key_offset:#x} has invalid parent {parent:#x}", key_offset)

        # Volatile subkey lists are memory-only and are not persisted with
        # usable cell offsets in an offline hive.
        for count, list_offset in ((stable_count, stable_list),):
            if count == 0:
                continue
            if list_offset in visited_indexes:
                issue(
                    "cell_reference_cycle",
                    f"Subkey index cycle detected at offset {list_offset:#x}",
                    list_offset,
                )
                continue
            index_cell = valid_cell_ranges.get(list_offset)
            if index_cell is None:
                issue(
                    "invalid_subkey_list",
                    f"Subkey list {list_offset:#x} is not an allocated cell",
                    list_offset,
                )
                continue
            visited_indexes.add(list_offset)
            entry_offsets = _parse_index_cell(data, index_cell, valid_cell_ranges, visited_indexes, issue)
            if entry_offsets is None:
                continue
            if len(entry_offsets) != count:
                issue(
                    "subkey_count_mismatch",
                    f"Key at {key_offset:#x} declares {count} subkeys but its index contains {len(entry_offsets)}",
                    key_offset,
                )
            pending.extend(entry_offsets)

        if value_count:
            value_cell = valid_cell_ranges.get(value_list)
            if value_cell is None:
                issue(
                    "invalid_value_list",
                    f"Value list {value_list:#x} is not an allocated cell",
                    value_list,
                )
                continue
            available = value_cell.size - 4
            if value_count * 4 > available:
                issue(
                    "value_list_overflow",
                    f"Value list at {value_list:#x} has {available} bytes for {value_count} entries",
                    value_list,
                )
                continue
            for index in range(value_count):
                value_offset = struct.unpack_from("<I", data, value_cell.data_offset + index * 4)[0]
                if value_offset <= 2:
                    continue
                value = valid_cell_ranges.get(value_offset)
                if value is None or value.size < 24 or data[value.data_offset : value.data_offset + 2] != b"vk":
                    issue(
                        "invalid_value_reference",
                        f"Value reference {value_offset:#x} is not a valid key value cell",
                        value_offset,
                    )

    if structure.issues:
        structure.valid = False
    else:
        structure.valid = True
    return structure


def _parse_index_cell(
    data: bytes,
    cell: _Cell,
    cells: dict[int, _Cell],
    visited_indexes: set[int],
    issue: Callable[[str, str, int], None],
) -> list[int] | None:
    start = cell.data_offset
    end = cell.data_end
    if end - start < 4:
        issue("invalid_index_cell", f"Index cell {cell.offset:#x} is too short", cell.offset)
        return None

    signature = data[start : start + 2]
    count = struct.unpack_from("<H", data, start + 2)[0]
    if signature == b"ri":
        if end - start < 4 + count * 4:
            issue("index_overflow", f"Index root {cell.offset:#x} is truncated", cell.offset)
            return None
        result = []
        for index in range(count):
            child_offset = struct.unpack_from("<I", data, start + 4 + index * 4)[0]
            child = cells.get(child_offset)
            if child is None:
                issue("invalid_index_reference", f"Index reference {child_offset:#x} is invalid", child_offset)
                continue
            if child_offset in visited_indexes:
                issue("cell_reference_cycle", f"Index cell cycle detected at {child_offset:#x}", child_offset)
                continue
            visited_indexes.add(child_offset)
            nested = _parse_index_cell(data, child, cells, visited_indexes, issue)
            if nested is not None:
                result.extend(nested)
        return result

    if signature in (b"li", b"lf", b"lh"):
        entry_size = 4 if signature == b"li" else 8
        if end - start < 4 + count * entry_size:
            issue("index_overflow", f"Index cell {cell.offset:#x} is truncated", cell.offset)
            return None
        return [struct.unpack_from("<I", data, start + 4 + index * entry_size)[0] for index in range(count)]

    issue("invalid_index_signature", f"Invalid index signature {signature!r}", cell.offset)
    return None


def recover_hive(
    hive: BinaryIO,
    *logs: BinaryIO,
    log_names: Sequence[str] | None = None,
    validate_structure: bool = True,
) -> RecoveryResult:
    """Build a read-only recovered view from a dirty hive and HvLE logs.

    The source streams are never written to and never closed. The returned
    ``RecoveryResult.data`` is only populated when the selected log chain is
    complete and cryptographically verified from the primary hive's sequence
    number through the last log entry.

    Args:
        hive: The primary REGF stream.
        logs: Candidate modern HvLE transaction log streams.
        log_names: Optional display names for the log streams.
        validate_structure: Validate hive bin, cell, root and index references
            in the recovered view.

    Returns:
        A recovery result containing a report and, on success, an independent
        in-memory recovered view.
    """
    streams = _normalize_logs(logs)
    default_names = [f"log{index + 1}" for index in range(len(streams))]
    names = tuple(default_names) if log_names is None else (*log_names, *default_names[len(log_names) :])
    report = RecoveryReport(status=RecoveryStatus.ERROR)

    try:
        hive_data = _read_stream(hive)
    except RecoveryError as exc:
        report.add_issue("short_read", f"Could not read the primary hive: {exc}", fatal=True)
        return _format_error(RecoveryStatus.ERROR, "The primary hive stream could not be read completely", report)

    report.hive_sha256_before = _sha256(hive_data)
    if len(hive_data) < REG_BASE_BLOCK_SIZE:
        report.add_issue("short_hive", "The primary hive is shorter than its base block", fatal=True)
        return _format_error(RecoveryStatus.ERROR, "The primary hive is truncated", report)

    try:
        primary = _BaseBlock.parse(hive_data)
    except RecoveryError as exc:
        report.add_issue("invalid_base_block", str(exc), fatal=True)
        return _format_error(RecoveryStatus.ERROR, "The primary hive base block is invalid", report)

    report.hive_checksum_valid = primary.checksum_valid
    report.hive_sequence = (primary.sequence1, primary.sequence2)
    if primary.signature != REG_SIGNATURE:
        report.add_issue("invalid_hive_signature", f"Invalid primary hive signature {primary.signature!r}", fatal=True)
        return _format_error(RecoveryStatus.ERROR, "The primary stream is not a REGF hive", report)
    if primary.file_type != FILE_TYPE_PRIMARY:
        report.add_issue(
            "not_a_primary_hive",
            f"Primary stream has REGF file type {primary.file_type}, expected {FILE_TYPE_PRIMARY}",
            fatal=True,
        )
        return _format_error(RecoveryStatus.ERROR, "The primary stream is not a primary REGF hive", report)
    if primary.file_format != 1 or primary.clustering_factor != 1:
        report.add_issue(
            "unsupported_primary_layout",
            f"Unsupported primary file format {primary.file_format} or clustering factor {primary.clustering_factor}",
            fatal=True,
        )
        return _format_error(RecoveryStatus.UNSUPPORTED, "The primary hive layout is not supported", report)
    if primary.major != 1 or primary.minor not in (2, 3, 4, 5, 6):
        report.add_issue(
            "unsupported_hive_version",
            f"Unsupported hive version {primary.major}.{primary.minor}",
            fatal=True,
        )
        return _format_error(RecoveryStatus.UNSUPPORTED, "The primary hive version is not supported", report)

    report.hive_dirty = not primary.checksum_valid or primary.sequence1 != primary.sequence2
    if not report.hive_dirty:
        report.status = RecoveryStatus.CLEAN
        report.message = "The primary hive is clean; transaction logs are ignored"
        report.hive_sha256_after = report.hive_sha256_before
        report.recovered_sha256 = report.hive_sha256_before
        if validate_structure:
            _validate_hive_structure(hive_data, report)
        return RecoveryResult(report=report, data=hive_data)

    if not primary.checksum_valid:
        report.add_issue(
            "invalid_primary_checksum",
            "The primary base block checksum is invalid; base block reconstruction is not implemented",
            fatal=True,
        )
        return _format_error(
            RecoveryStatus.UNSUPPORTED,
            "The primary base block checksum is invalid; only sequence-only dirty hives are supported",
            report,
        )

    if not streams:
        report.add_issue("no_logs", "The hive is dirty but no transaction logs were supplied", fatal=True)
        return _format_error(RecoveryStatus.INCOMPLETE, "No transaction logs were supplied", report)

    parsed_logs = []
    for index, (stream, name) in enumerate(zip(streams, names, strict=False)):
        parsed = _read_log(stream, index, name, primary)
        report.logs.append(parsed.report)
        for issue in parsed.report.issues:
            report.issues.append(issue)
        parsed_logs.append(parsed)

    formats = {log.report.format for log in parsed_logs}
    if LogFormat.LEGACY in formats:
        return _format_error(
            RecoveryStatus.UNSUPPORTED,
            "Legacy DIRT transaction logs are not implemented; no HvLE replay was attempted",
            report,
        )
    if LogFormat.UNKNOWN in formats:
        unsupported_codes = {
            "invalid_log_signature",
            "unsupported_file_type",
            "unsupported_file_format",
            "unsupported_clustering_factor",
        }
        if any(issue.code in unsupported_codes for issue in report.issues):
            return _format_error(
                RecoveryStatus.UNSUPPORTED,
                "At least one transaction log is not a supported modern HvLE log",
                report,
            )
        return _format_error(
            RecoveryStatus.INCOMPLETE,
            "At least one transaction log does not contain a complete readable HvLE base block",
            report,
        )

    chain = _select_chain(primary, parsed_logs, report)
    if chain is None:
        return RecoveryResult(report=report)

    try:
        recovered = _build_recovered_view(hive_data, chain, report)
    except RecoveryError as exc:
        report.add_issue("apply_failed", str(exc), fatal=True)
        report.chain.clear()
        report.provenance.clear()
        return _format_error(RecoveryStatus.ERROR, "The validated chain could not be applied safely", report)

    try:
        after = _read_exact_at(hive, 0, len(hive_data))
        report.hive_sha256_after = _sha256(after)
        if after != hive_data:
            report.add_issue(
                "source_changed",
                "The primary hive stream changed while recovery was in progress",
                fatal=True,
            )
    except RecoveryError as exc:
        report.add_issue("source_reread_failed", f"Could not re-read the primary hive: {exc}", fatal=True)

    report.recovered_sha256 = _sha256(recovered)
    report.status = RecoveryStatus.RECOVERED
    report.message = f"Applied {len(chain)} verified HvLE entr{'y' if len(chain) == 1 else 'ies'}"
    if validate_structure:
        _validate_hive_structure(recovered, report)

    if any(issue.fatal for issue in report.issues):
        report.chain.clear()
        report.provenance.clear()
        return _format_error(RecoveryStatus.ERROR, "Recovery could not be verified end-to-end", report)

    return RecoveryResult(report=report, data=recovered)


recover = recover_hive
RecoveredHive = RecoveryResult


def recover_hive_files(
    hive_path: str | PathLike[str],
    *log_paths: str | PathLike[str],
    log_names: Sequence[str] | None = None,
    validate_structure: bool = True,
) -> RecoveryResult:
    """Open evidence files read-only and return the same result as :func:`recover_hive`."""
    with ExitStack() as stack:
        hive = stack.enter_context(Path(hive_path).open("rb"))
        logs = [stack.enter_context(Path(path).open("rb")) for path in log_paths]
        if log_names is None:
            log_names = [Path(path).name for path in log_paths]
        return recover_hive(
            hive,
            *logs,
            log_names=log_names,
            validate_structure=validate_structure,
        )


recover_files = recover_hive_files


__all__ = [
    "AppliedEntry",
    "ByteProvenance",
    "ByteRange",
    "LogFormat",
    "LogReport",
    "RecoveredHive",
    "RecoveryError",
    "RecoveryIssue",
    "RecoveryReport",
    "RecoveryResult",
    "RecoveryStatus",
    "StructureReport",
    "UnsupportedLogFormat",
    "marvin32",
    "recover",
    "recover_files",
    "recover_hive",
    "recover_hive_files",
]
