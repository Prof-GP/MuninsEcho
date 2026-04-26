"""
NTFS structure scanner.

Scans the raw memory image for NTFS on-disk structures that may have been
loaded into the kernel's page cache:

  - Boot sector  (OEM ID "NTFS    ", gives cluster size, disk geometry)
  - MFT FILE records  (1024 bytes each)
  - INDX directory blocks  (variable, usually 4096 bytes)

This is a pure-Python byte-scanner that operates directly on the mmap'd
image so it never loads the entire dump into process heap.

Returned objects carry:
  - Their memory offset (where the structure was found)
  - Their inferred disk byte offset (if determinable)
  - Parsed metadata (file names, timestamps, data runs)
"""
from __future__ import annotations

import datetime
import logging
import mmap
import struct
from dataclasses import dataclass, field
from pathlib import Path
from collections.abc import Callable
from typing import Any, Optional

logger = logging.getLogger(__name__)

# ------------------------------------------------------------------ constants

_MFT_MAGIC = b"FILE"
_INDX_MAGIC = b"INDX"
_NTFS_OEM = b"NTFS    "   # 8 bytes

MFT_RECORD_SIZE = 1024
SECTOR_SIZE = 512

# NTFS attribute type codes
_ATTR_STANDARD_INFO = 0x10
_ATTR_FILE_NAME = 0x30
_ATTR_DATA = 0x80
_ATTR_END = 0xFFFFFFFF


# ------------------------------------------------------------------ data classes

@dataclass
class BootSector:
    mem_offset: int
    bytes_per_sector: int
    sectors_per_cluster: int
    mft_lcn: int        # Logical Cluster Number of $MFT
    total_sectors: int
    cluster_size: int   # bytes_per_sector * sectors_per_cluster
    disk_size: int      # total_sectors * bytes_per_sector

    @property
    def mft_byte_offset(self) -> int:
        return self.mft_lcn * self.cluster_size


@dataclass
class MFTEntry:
    mem_offset: int
    mft_record_number: int
    flags: int
    is_directory: bool
    sequence_number: int
    file_name: str
    parent_ref: int
    create_time: str
    modify_time: str
    access_time: str
    change_time: str
    data_size: int
    resident_data: Optional[bytes]
    data_runs: list[tuple[int, int]]   # (lcn, length_in_clusters)
    disk_offset: Optional[int] = None  # filled in by sector_carver


@dataclass
class INDXBlock:
    mem_offset: int
    entries: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class ScanResult:
    boot_sectors: list[BootSector]
    mft_entries: list[MFTEntry]
    indx_blocks: list[INDXBlock]
    image_size: int


# ------------------------------------------------------------------ public API

def scan(image_path: Path, progress_callback: Callable[[float, str], None] | None = None) -> ScanResult:
    """
    Full NTFS structure scan of a memory image.

    progress_callback(pct: float, msg: str) is called periodically.
    """
    size = image_path.stat().st_size
    boot_sectors: list[BootSector] = []
    mft_entries: list[MFTEntry] = []
    indx_blocks: list[INDXBlock] = []

    fh = image_path.open("rb")
    try:
        mm = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
        try:
            _scan_mmap(
                mm, size,
                boot_sectors, mft_entries, indx_blocks,
                progress_callback,
            )
        finally:
            mm.close()
    finally:
        fh.close()

    logger.info(
        "Scan complete: %d boot sectors, %d MFT entries, %d INDX blocks",
        len(boot_sectors), len(mft_entries), len(indx_blocks),
    )
    return ScanResult(boot_sectors, mft_entries, indx_blocks, size)


# ------------------------------------------------------------------ internals

def _scan_mmap(
    mm: mmap.mmap,
    size: int,
    boot_sectors: list[BootSector],
    mft_entries: list[MFTEntry],
    indx_blocks: list[INDXBlock],
    cb: Callable[[float, str], None] | None,
) -> None:
    step = SECTOR_SIZE
    report_every = max(1, size // (step * 1000))  # ~1000 progress reports
    tick = 0

    offset = 0
    while offset + step <= size:
        if tick % report_every == 0 and cb:
            cb(offset / size * 100, f"Scanning @ {offset:#x}")
        tick += 1

        window = mm[offset: offset + 8]

        if window[:4] == _MFT_MAGIC:
            entry = _parse_mft_record(mm, offset, size)
            if entry:
                mft_entries.append(entry)
            offset += MFT_RECORD_SIZE
            continue

        if window[:8] == _NTFS_OEM:
            bs = _parse_boot_sector(mm, offset)
            if bs:
                boot_sectors.append(bs)

        if window[:4] == _INDX_MAGIC:
            block = _parse_indx_block(mm, offset, size)
            if block:
                indx_blocks.append(block)
            offset += 4096
            continue

        offset += step


# ------------------------------------------------------------------ parsers

def _parse_boot_sector(mm: mmap.mmap, offset: int) -> Optional[BootSector]:
    try:
        data = mm[offset: offset + 512]
        if len(data) < 512:
            return None
        # BPB layout
        bps = struct.unpack_from("<H", data, 11)[0]   # bytes per sector
        spc = struct.unpack_from("<B", data, 13)[0]   # sectors per cluster
        total_sec = struct.unpack_from("<Q", data, 40)[0]  # total sectors
        mft_lcn = struct.unpack_from("<Q", data, 48)[0]   # $MFT LCN

        if bps not in (512, 1024, 2048, 4096) or spc == 0:
            return None
        if total_sec == 0 or mft_lcn == 0:
            return None

        cluster = bps * spc
        return BootSector(
            mem_offset=offset,
            bytes_per_sector=bps,
            sectors_per_cluster=spc,
            mft_lcn=mft_lcn,
            total_sectors=total_sec,
            cluster_size=cluster,
            disk_size=total_sec * bps,
        )
    except Exception as exc:
        logger.debug("boot sector @ %#x parse error: %s", offset, exc)
        return None


def _parse_mft_record(mm: mmap.mmap, offset: int, size: int) -> Optional[MFTEntry]:
    try:
        if offset + MFT_RECORD_SIZE > size:
            return None
        raw = bytes(mm[offset: offset + MFT_RECORD_SIZE])
        if raw[:4] != _MFT_MAGIC:
            return None

        usa_offset = struct.unpack_from("<H", raw, 4)[0]
        usa_size = struct.unpack_from("<H", raw, 6)[0]
        if usa_size < 1 or usa_offset + usa_size * 2 > MFT_RECORD_SIZE:
            return None

        seq_num = struct.unpack_from("<H", raw, 16)[0]
        attr_offset = struct.unpack_from("<H", raw, 20)[0]
        flags = struct.unpack_from("<H", raw, 22)[0]
        rec_num = struct.unpack_from("<I", raw, 44)[0]

        is_dir = bool(flags & 0x02)

        # Apply fixup
        data_arr = bytearray(raw)
        usa_num = struct.unpack_from("<H", data_arr, usa_offset)[0]
        for i in range(1, usa_size):
            sector_end = i * SECTOR_SIZE - 2
            data_arr[sector_end] = data_arr[usa_offset + i * 2]
            data_arr[sector_end + 1] = data_arr[usa_offset + i * 2 + 1]
        data = bytes(data_arr)

        # Parse attributes
        file_name = ""
        parent_ref = 0
        create_time = modify_time = access_time = change_time = "N/A"
        data_size = 0
        resident_data: Optional[bytes] = None
        data_runs: list[tuple[int, int]] = []

        pos = attr_offset
        while pos + 8 < MFT_RECORD_SIZE:
            attr_type = struct.unpack_from("<I", data, pos)[0]
            if attr_type == _ATTR_END:
                break
            attr_len = struct.unpack_from("<I", data, pos + 4)[0]
            if attr_len < 8 or pos + attr_len > MFT_RECORD_SIZE:
                break
            non_resident = data[pos + 8]

            if attr_type == _ATTR_STANDARD_INFO and not non_resident:
                content_off = struct.unpack_from("<H", data, pos + 20)[0]
                c = pos + content_off
                create_time = _filetime(struct.unpack_from("<Q", data, c)[0])
                modify_time = _filetime(struct.unpack_from("<Q", data, c + 8)[0])
                change_time = _filetime(struct.unpack_from("<Q", data, c + 16)[0])
                access_time = _filetime(struct.unpack_from("<Q", data, c + 24)[0])

            elif attr_type == _ATTR_FILE_NAME and not non_resident:
                content_off = struct.unpack_from("<H", data, pos + 20)[0]
                c = pos + content_off
                parent_ref = struct.unpack_from("<Q", data, c)[0] & 0x0000FFFFFFFFFFFF
                fn_len = data[c + 64]
                namespace = data[c + 65]
                if namespace in (1, 3):  # Win32 or Win32+DOS — prefer over POSIX
                    fn_bytes = data[c + 66: c + 66 + fn_len * 2]
                    file_name = fn_bytes.decode("utf-16-le", errors="replace")

            elif attr_type == _ATTR_DATA:
                if not non_resident:
                    content_len = struct.unpack_from("<I", data, pos + 16)[0]
                    content_off = struct.unpack_from("<H", data, pos + 20)[0]
                    data_size = content_len
                    resident_data = data[pos + content_off: pos + content_off + content_len]
                else:
                    start_vcn = struct.unpack_from("<Q", data, pos + 16)[0]
                    data_size_nr = struct.unpack_from("<Q", data, pos + 48)[0]
                    data_size = data_size_nr
                    run_offset = struct.unpack_from("<H", data, pos + 32)[0]
                    data_runs = _parse_data_runs(data, pos + run_offset)

            pos += attr_len

        if not file_name and not is_dir:
            return None  # discard unreadable entries

        return MFTEntry(
            mem_offset=offset,
            mft_record_number=rec_num,
            flags=flags,
            is_directory=is_dir,
            sequence_number=seq_num,
            file_name=file_name,
            parent_ref=parent_ref,
            create_time=create_time,
            modify_time=modify_time,
            access_time=access_time,
            change_time=change_time,
            data_size=data_size,
            resident_data=resident_data,
            data_runs=data_runs,
        )

    except Exception as exc:
        logger.debug("MFT record @ %#x parse error: %s", offset, exc)
        return None


def _parse_indx_block(mm: mmap.mmap, offset: int, size: int) -> Optional[INDXBlock]:
    try:
        block_size = 4096
        if offset + block_size > size:
            return None
        data = bytes(mm[offset: offset + block_size])
        if data[:4] != _INDX_MAGIC:
            return None
        return INDXBlock(mem_offset=offset, entries=[])
    except Exception:
        return None


# ------------------------------------------------------------------ utilities

def _parse_data_runs(data: bytes, offset: int) -> list[tuple[int, int]]:
    """Decode NTFS non-resident data runs into (LCN, cluster_count) pairs."""
    runs: list[tuple[int, int]] = []
    pos = offset
    current_lcn = 0

    while pos < len(data):
        header = data[pos]
        if header == 0:
            break
        len_size = header & 0x0F
        off_size = (header >> 4) & 0x0F
        pos += 1

        if pos + len_size + off_size > len(data):
            break

        run_len = int.from_bytes(data[pos: pos + len_size], "little", signed=False)
        pos += len_size

        if off_size:
            run_off = int.from_bytes(data[pos: pos + off_size], "little", signed=True)
            pos += off_size
            current_lcn += run_off
        else:
            current_lcn = -1  # sparse run — no disk data

        if current_lcn >= 0:
            runs.append((current_lcn, run_len))

    return runs


def _filetime(ft: int) -> str:
    """Convert Windows FILETIME (100-ns intervals since 1601-01-01) to ISO-8601."""
    if ft == 0:
        return "N/A"
    try:
        dt = datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc) + \
             datetime.timedelta(microseconds=ft // 10)
        return dt.isoformat()
    except (OverflowError, ValueError):
        return "N/A"
