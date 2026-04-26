"""
Sparse raw disk image builder.

Takes a SectorMap (disk_offset -> bytes) and writes a sparse .img file.
Gaps between known sectors are zero-padded.

The resulting file is a valid raw/dd image that can be:
  - Mounted read-only on Linux:  sudo losetup -r /dev/loop0 disk.img
  - Opened in Arsenal Image Mounter or FTK on Windows
  - Analysed with Autopsy / Sleuth Kit

A companion sector_map.json records which byte ranges are real vs. zero-fill
for chain-of-custody purposes.
"""
from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .sector_carver import SectorMap

if TYPE_CHECKING:
    from memory_reconstruct.utils.path_resolver import PathResolver

logger = logging.getLogger(__name__)

_WRITE_CHUNK = 4 * 1024 * 1024   # 4 MB write buffer


def build_image(
    sector_map: SectorMap,
    output_dir: Path,
    estimated_disk_size: int = 0,
) -> tuple[Path, Path]:
    """
    Write a sparse raw image and a JSON sector manifest.

    Parameters
    ----------
    sector_map:
        The populated SectorMap from sector_carver.build_sector_map().
    output_dir:
        Directory where disk.img and sector_map.json are written.
    estimated_disk_size:
        Total image size in bytes.  If 0, uses highest sector offset + padding.

    Returns
    -------
    (disk_img_path, manifest_path)
    """
    output_dir.mkdir(parents=True, exist_ok=True)

    if not sector_map:
        logger.warning("Sector map is empty; no image will be written")
        empty_manifest = output_dir / "sector_map.json"
        empty_manifest.write_text(
            json.dumps({"status": "empty", "sectors": []}, indent=2)
        )
        return output_dir / "disk.img", empty_manifest

    img_size = estimated_disk_size or (sector_map.highest_offset + 64 * 1024)
    img_path = output_dir / "disk.img"
    manifest_entries: list[dict[str, Any]] = []

    logger.info(
        "Building image: %d sectors → %s (estimated size %d bytes)",
        len(sector_map), img_path, img_size,
    )

    # Write all sectors (seek creates implicit zero-filled gaps on most FS)
    with img_path.open("wb") as fh:
        # Pre-allocate to img_size so the file has its full extent
        fh.seek(img_size - 1)
        fh.write(b"\x00")
        fh.seek(0)

        for disk_offset, data in sorted(sector_map.items()):
            fh.seek(disk_offset)
            fh.write(data)
            manifest_entries.append({
                "disk_offset": disk_offset,
                "disk_offset_hex": hex(disk_offset),
                "length": len(data),
                "source": "memory_cache",
            })

    manifest_path = output_dir / "sector_map.json"
    manifest: dict[str, Any] = {
        "total_image_size": img_size,
        "sectors_recovered": len(manifest_entries),
        "bytes_recovered": sector_map.total_bytes_mapped,
        "coverage_pct": round(
            sector_map.total_bytes_mapped / img_size * 100, 2
        ) if img_size else 0,
        "conflicts_ignored": sector_map.conflict_count,
        "note": (
            "Sectors listed as 'memory_cache' were recovered from the memory image. "
            "All other disk regions are zero-filled and represent absent data. "
            "Mount read-only; do not rely on filesystem consistency checks."
        ),
        "sectors": manifest_entries,
    }
    with manifest_path.open("w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2)

    logger.info(
        "Image written: %.2f%% coverage (%d / %d bytes)",
        manifest["coverage_pct"],
        sector_map.total_bytes_mapped,
        img_size,
    )
    return img_path, manifest_path


def extract_files_from_mft(
    mft_entries: list[Any],
    output_dir: Path,
    path_resolver: PathResolver | None = None,
) -> list[dict[str, Any]]:
    """
    Extract resident file data from parsed MFT entries into the filesystem
    dump tree.  Returns a list of extraction records.
    """
    extracted: list[dict[str, Any]] = []
    fs_root = output_dir / "mft_extracted"

    for entry in mft_entries:
        if entry.is_directory or not entry.resident_data:
            continue
        if entry.data_size == 0 or not entry.file_name:
            continue

        # Build a safe relative path: just use the record number as subdirectory
        safe_name = _sanitise_filename(entry.file_name)
        out_path = fs_root / f"record_{entry.mft_record_number}" / safe_name
        out_path.parent.mkdir(parents=True, exist_ok=True)

        try:
            out_path.write_bytes(entry.resident_data[: entry.data_size])
            extracted.append({
                "mft_record": entry.mft_record_number,
                "file_name": entry.file_name,
                "create_time": entry.create_time,
                "modify_time": entry.modify_time,
                "size": entry.data_size,
                "extracted_to": str(out_path),
            })
        except OSError as exc:
            logger.warning("Failed to write %s: %s", out_path, exc)

    return extracted


def _sanitise_filename(name: str) -> str:
    illegal = set('<>:"/\\|?*\x00')
    return "".join(c if c not in illegal else "_" for c in name) or "unnamed"
