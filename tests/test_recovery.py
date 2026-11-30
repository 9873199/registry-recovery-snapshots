from __future__ import annotations

import hashlib
import json
from io import BytesIO
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from dissect.regf.recovery import (
    LogFormat,
    RecoveryStatus,
    marvin32,
    recover_hive,
    recover_hive_files,
)
from tests.recovery_fixtures import (
    BASE_BLOCK_SIZE,
    build_hive,
    build_hvle_log,
    build_legacy_log,
    corrupt_last_byte,
    dirty_hive,
    hive_bins,
    standard_fixture,
    truncate_last_byte,
)

if TYPE_CHECKING:
    from tests.recovery_fixtures import FixtureSet


class ShortReadIO(BytesIO):
    """A stream that returns at most three bytes per read call."""

    def read(self, size: int = -1) -> bytes:
        if size < 0:
            size = 3
        return super().read(min(size, 3))


def _source(name: str, data: bytes) -> tuple[str, BytesIO, bytes]:
    return name, BytesIO(data), data


def test_modern_hvle_out_of_order_overlap_and_provenance() -> None:
    fixture: FixtureSet = standard_fixture()
    primary = _source("NTUSER.DAT", fixture.primary)
    log1 = _source("NTUSER.DAT.LOG1", fixture.log1)
    log2 = _source("NTUSER.DAT.LOG2", fixture.log2)

    result = recover_hive(
        primary[1],
        log1[1],
        log2[1],
        log_names=[log1[0], log2[0]],
    )

    assert result.status is RecoveryStatus.RECOVERED
    assert [entry.sequence for entry in result.report.chain] == [1, 2]
    assert [entry.source for entry in result.report.chain] == ["NTUSER.DAT.LOG2", "NTUSER.DAT.LOG1"]
    assert result.recovered
    assert result.data is not None

    view = result.hive
    assert view.root().name == "ROOT"
    assert view.open("Software").value("Setting").value == 3

    assert len(result.report.provenance) == 2
    assert {item.target_offset for item in result.report.provenance} == {BASE_BLOCK_SIZE}
    assert [item.sequence for item in result.report.provenance] == [1, 2]
    assert result.data[BASE_BLOCK_SIZE : BASE_BLOCK_SIZE + 512] == hive_bins(build_hive(3))[:512]

    assert result.report.hive_sha256_before == hashlib.sha256(fixture.primary).hexdigest()
    assert result.report.hive_sha256_after == result.report.hive_sha256_before
    assert result.report.recovered_sha256 == hashlib.sha256(result.data).hexdigest()
    assert result.report.structure.valid
    assert result.report.safe_hive_bins_data_size == 4096
    assert result.report.safe_read_range == (0, 8192)
    assert json.loads(json.dumps(result.report.as_dict()))["hashes"]["recovered"] == result.report.recovered_sha256

    for name, stream, original in (primary, log1, log2):
        assert not stream.closed, name
        assert stream.getvalue() == original, name


def test_truncated_log_tail_is_not_published() -> None:
    primary = BytesIO(dirty_hive(1))
    log = BytesIO(
        truncate_last_byte(
            build_hvle_log(
                [
                    (1, hive_bins(build_hive(2))),
                    (2, hive_bins(build_hive(3))),
                ]
            )
        )
    )

    result = recover_hive(primary, log)

    assert result.status is RecoveryStatus.INCOMPLETE
    assert result.data is None
    assert not result.recovered
    assert any(issue.code == "truncated_entry" and issue.fatal for issue in result.report.issues)
    assert not primary.closed
    assert not log.closed


def test_corrupt_log_tail_is_not_published() -> None:
    primary = BytesIO(dirty_hive(1))
    log = BytesIO(
        corrupt_last_byte(
            build_hvle_log(
                [
                    (1, hive_bins(build_hive(2))),
                    (2, hive_bins(build_hive(3))),
                ]
            )
        )
    )

    result = recover_hive(primary, log)

    assert result.status is RecoveryStatus.INCOMPLETE
    assert result.data is None
    assert any(issue.code == "entry_hash_mismatch" for issue in result.report.issues)
    assert not log.closed


def test_duplicate_sequence_content_conflict_is_rejected() -> None:
    primary = BytesIO(dirty_hive(1))
    log1 = BytesIO(build_hvle_log([(1, hive_bins(build_hive(2)))]))
    log2 = BytesIO(build_hvle_log([(1, hive_bins(build_hive(3)))]))

    result = recover_hive(primary, log1, log2)

    assert result.status is RecoveryStatus.CONFLICT
    assert result.data is None
    assert any(issue.code == "duplicate_sequence_conflict" for issue in result.report.issues)
    assert not log1.closed
    assert not log2.closed


def test_dirty_page_outside_declared_hive_bins_is_rejected() -> None:
    primary = BytesIO(dirty_hive(1))
    log = BytesIO(
        build_hvle_log(
            [(1, hive_bins(build_hive(2)))],
            target_offset=4096,
        )
    )

    result = recover_hive(primary, log)

    assert result.status is RecoveryStatus.INCOMPLETE
    assert result.data is None
    assert any(issue.code == "dirty_page_out_of_range" for issue in result.report.issues)


def test_missing_predecessor_is_rejected() -> None:
    primary = BytesIO(dirty_hive(1))
    log = BytesIO(build_hvle_log([(2, hive_bins(build_hive(3)))]))

    result = recover_hive(primary, log)

    assert result.status is RecoveryStatus.INCOMPLETE
    assert result.data is None
    assert result.report.expected_first_sequence == 1
    assert any(issue.code == "missing_predecessor" for issue in result.report.issues)


def test_legacy_log_is_explicitly_unsupported() -> None:
    primary = BytesIO(dirty_hive(1))
    log = BytesIO(build_legacy_log())

    result = recover_hive(primary, log)

    assert result.status is RecoveryStatus.UNSUPPORTED
    assert result.data is None
    assert result.report.logs[0].format is LogFormat.LEGACY
    assert any(issue.code == "unsupported_legacy_format" for issue in result.report.issues)
    assert "Legacy DIRT" in result.report.message


def test_cell_reference_cycle_is_reported_after_successful_replay() -> None:
    primary = BytesIO(dirty_hive(1))
    log = BytesIO(build_hvle_log([(1, hive_bins(build_hive(2, cycle=True)))]))

    result = recover_hive(primary, log)

    assert result.status is RecoveryStatus.RECOVERED
    assert result.data is not None
    assert result.report.structure.root_valid
    assert not result.report.structure.valid
    assert any(issue.code == "cell_reference_cycle" for issue in result.report.structure.issues)
    assert result.report.safe_hive_bins_data_size == 4096


def test_invalid_hbin_boundary_limits_safe_read_range() -> None:
    broken = bytearray(build_hive(2))
    broken[BASE_BLOCK_SIZE : BASE_BLOCK_SIZE + 4] = b"bad!"
    primary = BytesIO(dirty_hive(1))
    log = BytesIO(build_hvle_log([(1, hive_bins(bytes(broken)))]))

    result = recover_hive(primary, log)

    assert result.status is RecoveryStatus.RECOVERED
    assert result.data is not None
    assert not result.report.structure.valid
    assert any(issue.code == "invalid_hbin_signature" for issue in result.report.structure.issues)
    assert result.report.safe_hive_bins_data_size == 0
    assert result.report.safe_read_range == (0, BASE_BLOCK_SIZE)
    assert result.report.safe_read_ranges == [result.report.safe_read_ranges[0]]
    assert result.report.safe_read_ranges[0].start == 0
    assert result.report.safe_read_ranges[0].end == BASE_BLOCK_SIZE


def test_short_read_streams_are_looped_and_left_open() -> None:
    fixture = standard_fixture()
    primary = ShortReadIO(fixture.primary)
    log1 = ShortReadIO(fixture.log1)
    log2 = ShortReadIO(fixture.log2)

    result = recover_hive(primary, log1, log2)

    assert result.status is RecoveryStatus.RECOVERED
    assert result.recovered
    assert not primary.closed
    assert not log1.closed
    assert not log2.closed


def test_path_helper_keeps_original_evidence_unchanged(tmp_path: Path) -> None:
    fixture = standard_fixture()
    directory = tmp_path / "evidence"
    fixture.write(directory)
    before = {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in directory.iterdir()}

    result = recover_hive_files(
        directory / "NTUSER.DAT",
        directory / "NTUSER.DAT.LOG1",
        directory / "NTUSER.DAT.LOG2",
    )

    after = {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in directory.iterdir()}
    assert result.status is RecoveryStatus.RECOVERED
    assert result.recovered
    assert before == after


def test_checked_in_binary_fixture_matches_builder() -> None:
    fixture = standard_fixture()
    directory = Path(__file__).parent / "_data" / "recovery" / "minimal"

    assert (directory / "NTUSER.DAT").read_bytes() == fixture.primary
    assert (directory / "NTUSER.DAT.LOG1").read_bytes() == fixture.log1
    assert (directory / "NTUSER.DAT.LOG2").read_bytes() == fixture.log2
    assert json.loads((directory / "manifest.json").read_text(encoding="utf-8")) == fixture.manifest()


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (b"", 0xB39EFCA403966E08),
        (b"a", 0x21A013C726F292F4),
        (b"abcd", 0x20094FB11A6CD086),
    ],
)
def test_marvin32_known_vectors(data: bytes, expected: int) -> None:
    assert marvin32(data) == expected
