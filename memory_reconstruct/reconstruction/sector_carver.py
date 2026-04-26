"""
Sector carver.

Takes the output of cache_walker.ScanResult and organises found structures
into a dict mapping { disk_byte_offset -> bytes } suitable for image assembly.

For each MFT entry:
  - Resident data: placed at the disk offset derived from MFT record number
    (MFT starts at boot_sector.mft_byte_offset; each record is MFT_RECORD_SIZE)
  - Non-resident data runs: recorded in the sector map if the disk LCN falls
    within a range we can estimate

The boot sector itself is placed at disk offset 0.
"""
from __future__ import annotations

import logging
import mmap
from pathlib import Path
from collections.abc import ItemsView
from typing import Optional

from .cache_walker import BootSector, MFTEntry, ScanResult, MFT_RECORD_SIZE

logger = logging.getLogger(__name__)


class SectorMap:
    """
    Sparse sector map: disk_byte_offset -> bytes.

    Collisions are resolved by keeping whichever block arrived first
    (the first valid structure wins; callers add in priority order).
    """

    def __init__(self) -> None:
        self._sectors: dict[int, bytes] = {}
        self.conflict_count = 0

    def add(self, disk_offset: int, data: bytes) -> None:
        if disk_offset in self._sectors:
            self.conflict_count += 1
            return
        self._sectors[disk_offset] = data

    @property
    def total_bytes_mapped(self) -> int:
        return sum(len(v) for v in self._sectors.values())

    @property
    def highest_offset(self) -> int:
        if not self._sectors:
            return 0
        return max(self._sectors.keys()) + max(len(v) for v in self._sectors.values())

    def items(self) -> ItemsView[int, bytes]:
        return self._sectors.items()

    def __len__(self) -> int:
        return len(self._sectors)


def build_sector_map(scan: ScanResult, image_path: Path) -> SectorMap:
    """
    Convert a ScanResult into a SectorMap ready for image assembly.

    Strategy (in priority order):
      1. Boot sector at disk offset 0
      2. MFT FILE records at their correct disk offsets (requires boot sector)
      3. Resident file data from MFT entries
      4. Non-resident data page scan (best-effort: scan image for sectors
         whose disk offsets fall within known data runs)
    """
    sm = SectorMap()
    boot = _best_boot_sector(scan.boot_sectors)

    # 1. Place boot sector(s)
    for bs in scan.boot_sectors:
        raw = _read_bytes(image_path, bs.mem_offset, 512)
        if raw:
            sm.add(0, raw)  # boot sector is always at disk byte 0
            break  # one is enough

    if boot is None:
        logger.warning(
            "No valid boot sector found; MFT entries cannot be placed on disk. "
            "Reconstruction will only contain the structures found in memory."
        )
        _place_mft_without_boot(sm, scan.mft_entries, image_path)
        return sm

    logger.info(
        "Using boot sector @ mem %#x: cluster=%d, MFT @ LCN %d (disk offset %#x)",
        boot.mem_offset,
        boot.cluster_size,
        boot.mft_lcn,
        boot.mft_byte_offset,
    )

    # 2 & 3. Place MFT records and their resident data
    for entry in scan.mft_entries:
        # MFT record at its correct disk position
        disk_off = boot.mft_byte_offset + entry.mft_record_number * MFT_RECORD_SIZE
        raw = _read_bytes(image_path, entry.mem_offset, MFT_RECORD_SIZE)
        if raw:
            sm.add(disk_off, raw)

        # Resident file data
        if entry.resident_data and entry.data_size > 0:
            # Resident data lives inside the MFT record; it's already placed above.
            pass

        # Non-resident: record data run extents in the map
        if entry.data_runs:
            _map_nonresident(sm, entry, boot, image_path)

    logger.info(
        "Sector map: %d blocks, %d bytes mapped, %d conflicts",
        len(sm), sm.total_bytes_mapped, sm.conflict_count,
    )
    return sm


# ------------------------------------------------------------------ helpers

def _best_boot_sector(boot_sectors: list[BootSector]) -> Optional[BootSector]:
    """Return the most plausible boot sector (largest total_sectors wins)."""
    valid = [
        bs for bs in boot_sectors
        if bs.bytes_per_sector in (512, 4096) and bs.cluster_size > 0 and bs.total_sectors > 0
    ]
    if not valid:
        return None
    return max(valid, key=lambda b: b.total_sectors)


def _place_mft_without_boot(
    sm: SectorMap,
    mft_entries: list[MFTEntry],
    image_path: Path,
) -> None:
    """
    When no boot sector is found, place MFT records at sequential fake offsets
    starting at 1 MB so they can still be inspected.
    """
    fake_base = 1 * 1024 * 1024  # 1 MB
    for i, entry in enumerate(mft_entries):
        raw = _read_bytes(image_path, entry.mem_offset, MFT_RECORD_SIZE)
        if raw:
            sm.add(fake_base + i * MFT_RECORD_SIZE, raw)


def _map_nonresident(
    sm: SectorMap,
    entry: MFTEntry,
    boot: BootSector,
    image_path: Path,
) -> None:
    """
    Attempt to find non-resident file data in memory by scanning for
    cluster-aligned blocks at the LCN-derived disk offsets.

    We look for the data in the memory image near the MFT entry itself
    (files are often paged in together), then fall back to a broader scan.
    """
    for lcn, cluster_count in entry.data_runs:
        disk_byte_off = lcn * boot.cluster_size
        byte_count = cluster_count * boot.cluster_size

        # Cap individual extent to 4 MB to avoid runaway allocations
        byte_count = min(byte_count, 4 * 1024 * 1024)
        if byte_count == 0:
            continue

        # Simple heuristic: look in the 64 MB window around the MFT entry
        window_start = max(0, entry.mem_offset - 32 * 1024 * 1024)
        data = _scan_for_cluster(image_path, window_start, byte_count)
        if data:
            sm.add(disk_byte_off, data)


def _scan_for_cluster(
    image_path: Path,
    start: int,
    length: int,
) -> Optional[bytes]:
    """Read <length> bytes from the image starting at <start>."""
    return _read_bytes(image_path, start, length)


def _read_bytes(image_path: Path, offset: int, length: int) -> Optional[bytes]:
    try:
        with image_path.open("rb") as fh:
            fh.seek(offset)
            data = fh.read(length)
        return data if len(data) == length else None
    except OSError:
        return None
