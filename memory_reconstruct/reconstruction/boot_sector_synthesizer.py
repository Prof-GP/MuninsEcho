"""
NTFS boot sector synthesizer.

When a memory image is captured with no NTFS boot sector resident in RAM,
disk.img is built with MFT records at sequential fake offsets from 1 MB.
That image cannot be mounted because no filesystem geometry is recorded.

This module:
  1. Reads MFT FILE records from the sequential layout in an existing disk.img
  2. Derives cluster size from $MFT record 0's non-resident $DATA attribute
  3. Rewrites MFT records sorted by record number (required by NTFS drivers)
  4. Synthesizes a valid NTFS BPB and writes it to offset 0

After repair, the image is mountable (read-only) with:
  - Windows: Arsenal Image Mounter / FTK Imager (read-only mode)
  - Linux: sudo mount -o ro,loop disk.img /mnt/evidence
"""
from __future__ import annotations

import logging
import os
import struct
from pathlib import Path
from typing import Any, Optional, cast

logger = logging.getLogger(__name__)

# Must match sector_carver._place_mft_without_boot
MFT_FAKE_BASE    = 1 * 1024 * 1024   # 1 MB
MFT_RECORD_SIZE  = 1024
SECTOR_SIZE      = 512
DEFAULT_CLUSTER  = 4096               # 8 sectors — standard Windows default
_INDX_BLOCK_SIZE = 4096               # NTFS index record size (always 4 KB)

# Largest reasonable record number we'll try to place by number.
# Records with higher numbers are compacted into sequential positions.
_MAX_RECORD_NUM  = 500_000


def repair(disk_img_path: Path, force: bool = False) -> dict[str, Any]:
    """
    Synthesize a boot sector for disk.img and reorder MFT records.

    Returns a dict with keys:
      ok, cluster_size, mft_lcn, total_sectors, records_found,
      max_record_num, image_size_before, image_size_after, message
    """
    result: dict[str, Any] = {
        "ok": False,
        "message": "",
        "image_path": str(disk_img_path),
    }

    if not disk_img_path.exists():
        result["message"] = f"Image not found: {disk_img_path}"
        return result

    # ---------------------------------------------------- read image
    logger.info("Reading disk.img (%d bytes)…", disk_img_path.stat().st_size)
    img = bytearray(disk_img_path.read_bytes())
    result["image_size_before"] = len(img)

    # Already patched?
    if img[3:11] == b"NTFS    " and not force:
        result["ok"] = True
        result["message"] = "Boot sector already present — no repair needed."
        return result
    if force and img[3:11] == b"NTFS    ":
        logger.info("--force: clearing existing boot sector for re-synthesis")
        img[0:512] = b"\x00" * 512

    # ---------------------------------------------------- read records
    records = _read_mft_records(img)
    result["records_found"] = len(records)
    if not records:
        result["message"] = "No FILE records found in disk.img"
        return result

    logger.info("Found %d MFT records in sequential layout", len(records))

    # ---------------------------------------------------- derive geometry
    cluster_size = DEFAULT_CLUSTER
    if 0 in records:
        derived = _derive_cluster_size(records[0])
        if derived:
            cluster_size = derived
            logger.info("Derived cluster size %d bytes from $MFT $DATA attribute", cluster_size)
        else:
            logger.info("Could not derive cluster size; using default %d bytes", DEFAULT_CLUSTER)
    else:
        logger.warning("$MFT record 0 not found; using default cluster size %d", DEFAULT_CLUSTER)

    sectors_per_cluster = cluster_size // SECTOR_SIZE
    mft_lcn             = MFT_FAKE_BASE // cluster_size
    raw_max_rec_num     = max(records.keys())

    # ---------------------------------------------------- preprocess critical system records
    # Do this BEFORE _reorder_records so modifications are picked up during encoding.
    # Records are in post-fixup (in-memory) state here — real data at byte positions.
    if 3 in records:
        records[3] = _patch_volume_info_flags(records[3], 0x0001)  # clear dirty bit
    # record 5 is rebuilt completely after layout is computed (see below)

    # ---------------------------------------------------- extend / reorder
    if raw_max_rec_num > _MAX_RECORD_NUM:
        logger.warning(
            "Max record number %d exceeds threshold; using compact sequential layout",
            raw_max_rec_num,
        )
        img = _compact_layout(img, records)
        effective_count = len(records)
        result["compact_layout"] = True
    else:
        effective_count = raw_max_rec_num + 1
        needed_size = MFT_FAKE_BASE + (effective_count + 2) * MFT_RECORD_SIZE
        if needed_size > len(img):
            logger.info(
                "Extending image from %d to %d bytes to fit max record %d",
                len(img), needed_size, raw_max_rec_num,
            )
            img.extend(b"\x00" * (needed_size - len(img)))
        _reorder_records(img, records)

    # ---------------------------------------------------- compute all layout positions
    mft_end_offset = MFT_FAKE_BASE + effective_count * MFT_RECORD_SIZE
    mirr_offset    = (mft_end_offset + cluster_size - 1) & ~(cluster_size - 1)
    mft_mirror_lcn = mirr_offset // cluster_size
    mirr_end       = mirr_offset + 4 * MFT_RECORD_SIZE

    # $MFT $BITMAP lives immediately after the mirror, cluster-aligned.
    # Size = ceil(effective_count / 8) bytes, allocated to next cluster boundary.
    bitmap_raw_size  = (effective_count + 7) // 8
    bitmap_alloc     = (bitmap_raw_size + cluster_size - 1) & ~(cluster_size - 1)
    bitmap_offset    = (mirr_end + cluster_size - 1) & ~(cluster_size - 1)
    bitmap_lcn       = bitmap_offset // cluster_size

    # $UpCase table (record 10) must be exactly 131072 bytes (65536 UTF-16 entries).
    # ntfs-3g refuses to mount if this is missing or wrong length.
    _UPCASE_SIZE     = 131072
    upcase_alloc     = (_UPCASE_SIZE + cluster_size - 1) & ~(cluster_size - 1)
    upcase_offset    = bitmap_offset + bitmap_alloc
    upcase_lcn       = upcase_offset // cluster_size

    # Extend image to fit mirror + bitmap + upcase if needed
    needed_end = upcase_offset + upcase_alloc
    if needed_end > len(img):
        img.extend(b"\x00" * (needed_end - len(img)))

    # ---------------------------------------------------- ensure valid record 0
    # Record 0 ($MFT) is critical: if its attribute area is corrupt, ntfs-3g
    # cannot load the MFT at all.  Replace with a synthetic record built from
    # the volume geometry we've already derived.
    rec0_offset = MFT_FAKE_BASE
    if _record_attrs_corrupt(bytes(img[rec0_offset : rec0_offset + MFT_RECORD_SIZE])):
        logger.info("Record 0 has corrupt attributes — synthesizing from volume geometry")
        synth = _synthesize_mft_record_0(
            num_records=len(records),
            cluster_size=cluster_size,
            bitmap_lcn=bitmap_lcn,
            bitmap_alloc=bitmap_alloc,
            bitmap_raw_size=bitmap_raw_size,
        )
        img[rec0_offset : rec0_offset + MFT_RECORD_SIZE] = synth
        records[0] = bytes(synth)
        result["record0_synthesized"] = True

    # Write all-ones $MFT $BITMAP (all records treated as in-use)
    img[bitmap_offset : bitmap_offset + bitmap_alloc] = b"\xff" * bitmap_alloc

    # $AttrDef (record 4) must be exactly 2560 bytes — same issue as $UpCase.
    _ATTRDEF_SIZE   = 2560
    attrdef_alloc   = (_ATTRDEF_SIZE + cluster_size - 1) & ~(cluster_size - 1)
    attrdef_offset  = upcase_offset + upcase_alloc
    attrdef_lcn     = attrdef_offset // cluster_size

    needed_end2 = attrdef_offset + attrdef_alloc
    if needed_end2 > len(img):
        img.extend(b"\x00" * (needed_end2 - len(img)))

    # Write $UpCase table: identity mapping for all 65536 Unicode codepoints.
    # Real mapping isn't critical for read-only forensic access; ntfs-3g only
    # requires the table to be present and exactly 131072 bytes.
    upcase_table = _generate_upcase_table()
    img[upcase_offset : upcase_offset + _UPCASE_SIZE] = upcase_table

    # Write $AttrDef table (standard Windows NTFS attribute definitions).
    attrdef_table = _generate_attrdef_table()
    img[attrdef_offset : attrdef_offset + _ATTRDEF_SIZE] = attrdef_table

    # ---------------------------------------------------- always replace record 10
    # $UpCase ($MFT record 10) — the original $DATA attribute points to an LCN
    # on the source disk that does not exist in our reconstructed image.
    # Always replace with a synthesized record whose $DATA run points to the
    # upcase table we just wrote above.
    rec10_offset = MFT_FAKE_BASE + 10 * MFT_RECORD_SIZE
    upcase_clusters = upcase_alloc // cluster_size
    synth10 = _synthesize_data_record(
        record_num=10, file_name="$UpCase",
        data_lcn=upcase_lcn, data_clusters=upcase_clusters,
        data_size=_UPCASE_SIZE, cluster_size=cluster_size,
    )
    img[rec10_offset : rec10_offset + MFT_RECORD_SIZE] = synth10
    records[10] = bytes(synth10)
    logger.info("Synthesized $UpCase record (LCN %d, %d clusters)", upcase_lcn, upcase_clusters)

    # ---------------------------------------------------- always replace record 4
    rec4_offset = MFT_FAKE_BASE + 4 * MFT_RECORD_SIZE
    attrdef_clusters = attrdef_alloc // cluster_size
    synth4 = _synthesize_data_record(
        record_num=4, file_name="$AttrDef",
        data_lcn=attrdef_lcn, data_clusters=attrdef_clusters,
        data_size=_ATTRDEF_SIZE, cluster_size=cluster_size,
    )
    img[rec4_offset : rec4_offset + MFT_RECORD_SIZE] = synth4
    records[4] = bytes(synth4)
    logger.info("Synthesized $AttrDef record (LCN %d)", attrdef_lcn)

    # ---------------------------------------------------- root directory INDX (record 5)
    # Build INDX leaf blocks from every record whose $FILE_NAME parent == 5,
    # then synthesize a new record 5 with $INDEX_ROOT + $INDEX_ALLOCATION + $BITMAP
    # pointing to those blocks.  This replaces the old approach of stripping
    # $INDEX_ALLOCATION (which hid all files except the one resident index entry).
    root_children = _extract_dir_children(records, 5)
    logger.info("Root directory: %d immediate children", len(root_children))
    indx_data   = _build_indx_blocks(root_children)
    num_indx    = len(indx_data) // _INDX_BLOCK_SIZE
    indx_alloc  = ((len(indx_data) + cluster_size - 1) // cluster_size) * cluster_size
    indx_offset = attrdef_offset + attrdef_alloc
    indx_lcn    = indx_offset // cluster_size

    if indx_offset + indx_alloc > len(img):
        img.extend(b"\x00" * (indx_offset + indx_alloc - len(img)))
    img[indx_offset : indx_offset + len(indx_data)] = indx_data

    rec5_offset = MFT_FAKE_BASE + 5 * MFT_RECORD_SIZE
    synth5 = _synthesize_record5(indx_lcn, num_indx, cluster_size)
    img[rec5_offset : rec5_offset + MFT_RECORD_SIZE] = synth5
    records[5] = bytes(synth5)
    logger.info("Synthesized $Root with %d INDX blocks at LCN %d", num_indx, indx_lcn)

    # ---------------------------------------------------- volume $Bitmap (record 6)
    # Volume cluster allocation bitmap.  We use all-ones (every cluster "allocated")
    # which is safe for read-only forensic access.
    vol_total_clusters  = (len(img) + cluster_size) // cluster_size  # +cluster for next region
    vol_bitmap_raw      = (vol_total_clusters + 7) // 8
    vol_bitmap_alloc    = (vol_bitmap_raw + cluster_size - 1) & ~(cluster_size - 1)
    vol_bitmap_offset   = indx_offset + indx_alloc    # chain after INDX blocks
    vol_bitmap_lcn      = vol_bitmap_offset // cluster_size

    needed_end3 = vol_bitmap_offset + vol_bitmap_alloc
    if needed_end3 > len(img):
        img.extend(b"\x00" * (needed_end3 - len(img)))

    img[vol_bitmap_offset : vol_bitmap_offset + vol_bitmap_alloc] = b"\xff" * vol_bitmap_alloc

    rec6_offset = MFT_FAKE_BASE + 6 * MFT_RECORD_SIZE
    vol_bitmap_clusters = vol_bitmap_alloc // cluster_size
    synth6 = _synthesize_data_record(
        record_num=6, file_name="$Bitmap",
        data_lcn=vol_bitmap_lcn, data_clusters=vol_bitmap_clusters,
        data_size=vol_bitmap_raw, cluster_size=cluster_size,
    )
    img[rec6_offset : rec6_offset + MFT_RECORD_SIZE] = synth6
    records[6] = bytes(synth6)
    logger.info("Synthesized $Bitmap record (LCN %d)", vol_bitmap_lcn)

    # ---------------------------------------------------- ensure valid record 1
    # Record 1 ($MFTMirr) must have $DATA pointing to our mft_mirror_lcn.
    # The captured record 1 likely points to the original disk mirror LCN, which
    # won't match.  Always synthesize record 1 so it's consistent with our image.
    rec1_offset = MFT_FAKE_BASE + MFT_RECORD_SIZE
    synth1 = _synthesize_mft_record_n(
        record_num=1, file_name="$MFTMirr",
        mirror_lcn=mft_mirror_lcn, cluster_size=cluster_size,
    )
    img[rec1_offset : rec1_offset + MFT_RECORD_SIZE] = synth1
    records[1] = bytes(synth1)
    # Keep in-memory records dict updated so the mirror copy below is correct
    logger.info("Synthesized $MFTMirr record with mirror LCN %d", mft_mirror_lcn)

    result.update({
        "cluster_size": cluster_size,
        "sectors_per_cluster": sectors_per_cluster,
        "mft_lcn": mft_lcn,
        "max_record_num": raw_max_rec_num,
    })

    total_sectors = len(img) // SECTOR_SIZE
    result["total_sectors"] = total_sectors

    # ---------------------------------------------------- MFT mirror
    # Copy first 4 MFT records (already USA-encoded in the image) to the mirror.
    # Do NOT call _reencode_usa here — the records in the image are already on-disk
    # format (synthesized ones were encoded during synthesis, captured ones by
    # _reorder_records).  Calling _reencode_usa again would double-encode them.
    for n in range(4):
        src = MFT_FAKE_BASE + n * MFT_RECORD_SIZE
        if src + MFT_RECORD_SIZE <= len(img):
            img[mirr_offset + n * MFT_RECORD_SIZE :
                mirr_offset + (n + 1) * MFT_RECORD_SIZE] = img[src : src + MFT_RECORD_SIZE]

    result["mft_mirror_lcn"] = mft_mirror_lcn

    # ---------------------------------------------------- synthesize boot sector
    boot = _make_ntfs_boot_sector(
        bytes_per_sector=SECTOR_SIZE,
        sectors_per_cluster=sectors_per_cluster,
        total_sectors=total_sectors,
        mft_lcn=mft_lcn,
        mft_mirror_lcn=mft_mirror_lcn,
    )
    img[0:512] = boot

    # ---------------------------------------------------- write back
    disk_img_path.write_bytes(bytes(img))
    result["image_size_after"] = len(img)
    result["ok"] = True
    result["message"] = (
        f"Boot sector synthesized: cluster={cluster_size}B  "
        f"MFT@LCN {mft_lcn}  mirror@LCN {mft_mirror_lcn}  "
        f"total_sectors={total_sectors}"
    )
    logger.info(result["message"])
    return result


# ------------------------------------------------------------------ internals

def _read_mft_records(img: bytearray) -> dict[int, bytes]:
    """
    Scan the sequential region starting at MFT_FAKE_BASE, collect all valid
    FILE records and return {record_number: raw_bytes}.

    A record is accepted only if its record number field is plausible
    (< _MAX_RECORD_NUM) — this filters out corrupt headers where offset 44
    contains garbage rather than a real MFT record index.
    """
    records: dict[int, bytes] = {}
    pos = MFT_FAKE_BASE
    consecutive_empty = 0

    while pos + MFT_RECORD_SIZE <= len(img):
        chunk = bytes(img[pos : pos + MFT_RECORD_SIZE])
        if chunk[:4] == b"FILE":
            consecutive_empty = 0
            try:
                rec_num = struct.unpack_from("<I", chunk, 44)[0]
                if rec_num < _MAX_RECORD_NUM:
                    records[rec_num] = chunk
                # else: garbage record number — skip silently
            except Exception:
                pass
        elif all(b == 0 for b in chunk):
            consecutive_empty += 1
            if consecutive_empty >= 4:
                break   # four empty slots in a row → end of MFT region
        else:
            consecutive_empty = 0
        pos += MFT_RECORD_SIZE

    return records


def _derive_cluster_size(mft_record_0: bytes) -> Optional[int]:
    """
    Parse $MFT record 0's non-resident $DATA attribute.
    cluster_size = allocated_size / (ending_vcn - starting_vcn + 1)
    """
    try:
        attr_offset = struct.unpack_from("<H", mft_record_0, 20)[0]
        pos = attr_offset
        while pos + 8 < MFT_RECORD_SIZE:
            attr_type = struct.unpack_from("<I", mft_record_0, pos)[0]
            if attr_type == 0xFFFFFFFF:
                break
            attr_len = struct.unpack_from("<I", mft_record_0, pos + 4)[0]
            if attr_len < 8 or pos + attr_len > MFT_RECORD_SIZE:
                break
            non_resident = mft_record_0[pos + 8]

            if attr_type == 0x80 and non_resident:  # non-resident $DATA
                start_vcn      = struct.unpack_from("<Q", mft_record_0, pos + 16)[0]
                end_vcn        = struct.unpack_from("<Q", mft_record_0, pos + 24)[0]
                allocated_size = struct.unpack_from("<Q", mft_record_0, pos + 40)[0]
                if end_vcn >= start_vcn and allocated_size > 0:
                    num_clusters = end_vcn - start_vcn + 1
                    if num_clusters > 0:
                        cs = int(allocated_size) // int(num_clusters)
                        if cs in (512, 1024, 2048, 4096, 8192, 16384, 32768, 65536):
                            return cs
            pos += attr_len
    except Exception as exc:
        logger.debug("derive_cluster_size error: %s", exc)
    return None


def _reencode_usa(record: bytes) -> bytes:
    """
    Re-apply on-disk USA encoding to a post-fixup (in-memory) MFT record and
    sanitize header fields that ntfs-3g validates on mount.

    Windows keeps MFT records in RAM with the fixup already applied — real data
    sits at the sector-end bytes (offsets 510-511, 1022-1023) and the USA array
    entries may be zero.  ntfs-3g verifies the on-disk format: sector-end bytes
    must equal the USN stored at usa_offset.  This function:
      1. Fixes bytes_allocated (offset 28) if 0 or oversize.
      2. Clamps bytes_in_use (offset 24) to MFT_RECORD_SIZE if overflowing.
      3. Saves the real bytes at each sector end into the USA array.
      4. Replaces those sector-end bytes with the USN.
    """
    rec = bytearray(record)
    try:
        # ---- header sanity fixes ----------------------------------------
        bytes_in_use    = struct.unpack_from("<I", rec, 24)[0]
        bytes_allocated = struct.unpack_from("<I", rec, 28)[0]

        if bytes_allocated == 0 or bytes_allocated > MFT_RECORD_SIZE:
            struct.pack_into("<I", rec, 28, MFT_RECORD_SIZE)
        if bytes_in_use == 0 or bytes_in_use > MFT_RECORD_SIZE:
            struct.pack_into("<I", rec, 24, MFT_RECORD_SIZE)

        # ---- USA re-encoding --------------------------------------------
        usa_offset = struct.unpack_from("<H", rec, 4)[0]
        usa_count  = struct.unpack_from("<H", rec, 6)[0]

        if usa_offset < 8 or usa_count < 2:
            return bytes(rec)
        if usa_offset + usa_count * 2 > MFT_RECORD_SIZE:
            return bytes(rec)

        usn = struct.unpack_from("<H", rec, usa_offset)[0]
        if usn == 0:
            usn = 1
            struct.pack_into("<H", rec, usa_offset, usn)

        # usa_count entries: entry 0 = USN, entries 1..N-1 = saved sector-end bytes
        for i in range(1, usa_count):
            sector_end = i * SECTOR_SIZE - 2
            if sector_end + 2 > MFT_RECORD_SIZE:
                break
            real_val = struct.unpack_from("<H", rec, sector_end)[0]
            struct.pack_into("<H", rec, usa_offset + i * 2, real_val)
            struct.pack_into("<H", rec, sector_end, usn)

    except Exception:
        pass
    return bytes(rec)


def _reorder_records(img: bytearray, records: dict[int, bytes]) -> None:
    """
    Write each record at position MFT_FAKE_BASE + record_num * MFT_RECORD_SIZE.
    Gaps get zero bytes (already allocated by pre-extension above).
    """
    for rec_num, raw in records.items():
        if rec_num > _MAX_RECORD_NUM:
            continue
        offset = MFT_FAKE_BASE + rec_num * MFT_RECORD_SIZE
        if offset + MFT_RECORD_SIZE <= len(img):
            img[offset : offset + MFT_RECORD_SIZE] = _reencode_usa(raw)


def _compact_layout(img: bytearray, records: dict[int, bytes]) -> bytearray:
    """
    When record numbers are unreasonably large, reassign them 0..N-1 and
    rebuild a compact sequential MFT at MFT_FAKE_BASE.
    """
    sorted_recs = sorted(records.items())
    new_img = bytearray(img[:MFT_FAKE_BASE])
    new_img.extend(b"\x00" * (len(sorted_recs) + 2) * MFT_RECORD_SIZE)
    for new_num, (_, raw) in enumerate(sorted_recs):
        raw_arr = bytearray(_reencode_usa(raw))
        struct.pack_into("<I", raw_arr, 44, new_num)  # patch record number field
        start = MFT_FAKE_BASE + new_num * MFT_RECORD_SIZE
        new_img[start : start + MFT_RECORD_SIZE] = raw_arr
    return new_img


def _make_ntfs_boot_sector(
    bytes_per_sector: int,
    sectors_per_cluster: int,
    total_sectors: int,
    mft_lcn: int,
    mft_mirror_lcn: int,
) -> bytes:
    """
    Build a valid 512-byte NTFS BPB.

    NTFS BPB layout (offsets from start of sector):
      0-2   Jump instruction
      3-10  OEM ID ("NTFS    ")
      11    Bytes Per Sector     (LE16)
      13    Sectors Per Cluster  (B)
      21    Media Descriptor     (0xF8)
      24    Sectors Per Track    (LE16, 63)
      26    Number of Heads      (LE16, 255)
      28    Hidden Sectors       (LE32, 0)
      40    Total Sectors        (LE64)
      48    MFT LCN              (LE64)
      56    MFT Mirror LCN       (LE64)
      64    Clusters/File Record (signed byte: 0xF6 = 2^10 = 1024 B)
      68    Clusters/Index Block (B, 1)
      72    Volume Serial Number (8 bytes random)
      510   Boot signature       (0x55, 0xAA)
    """
    sector = bytearray(512)

    sector[0:3]    = b"\xEB\x52\x90"          # JMP + NOP
    sector[3:11]   = b"NTFS    "               # OEM ID
    struct.pack_into("<H", sector, 11, bytes_per_sector)
    sector[13]     = sectors_per_cluster
    # 14-20: reserved/FAT fields — leave zero
    sector[21]     = 0xF8                       # fixed disk
    struct.pack_into("<H", sector, 24, 63)      # sectors per track
    struct.pack_into("<H", sector, 26, 255)     # heads
    # 28-39: hidden sectors + unused — leave zero
    struct.pack_into("<Q", sector, 40, total_sectors)
    struct.pack_into("<Q", sector, 48, mft_lcn)
    struct.pack_into("<Q", sector, 56, mft_mirror_lcn)
    sector[64]     = 0xF6   # -10 signed → 2^10 = 1024-byte records
    sector[68]     = 0x01   # 1 cluster per index buffer
    sector[72:80]  = os.urandom(8)              # volume serial number
    sector[510]    = 0x55
    sector[511]    = 0xAA

    return bytes(sector)


# ------------------------------------------------------------------ record 0 synthesis

_VALID_ATTR_TYPES: frozenset[int] = frozenset({
    0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70,
    0x80, 0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0xF0,
    0x100, 0x200, 0xFFFFFFFF,
})


def _record_attrs_corrupt(record: bytes) -> bool:
    """Return True if the first attribute in the record has an invalid type."""
    try:
        attrs_off = struct.unpack_from("<H", record, 20)[0]
        if attrs_off + 4 > len(record):
            return True
        first_type = struct.unpack_from("<I", record, attrs_off)[0]
        return first_type not in _VALID_ATTR_TYPES
    except Exception:
        return True


def _synthesize_mft_record_n(
    record_num: int,
    file_name: str,
    mirror_lcn: int,
    cluster_size: int,
) -> bytes:
    """
    Build a synthetic $MFTMirr record (record 1) whose $DATA points to mirror_lcn.
    $MFTMirr holds one cluster that is a copy of the first 4 MFT records.
    """
    rec = bytearray(MFT_RECORD_SIZE)
    USA_OFF   = 48
    ATTRS_OFF = 56

    rec[0:4] = b"FILE"
    struct.pack_into("<H", rec,  4, USA_OFF)
    struct.pack_into("<H", rec,  6, 3)
    struct.pack_into("<H", rec, 16, 1)
    struct.pack_into("<H", rec, 18, 1)
    struct.pack_into("<H", rec, 20, ATTRS_OFF)
    struct.pack_into("<H", rec, 22, 0x0001)
    struct.pack_into("<I", rec, 28, MFT_RECORD_SIZE)
    struct.pack_into("<I", rec, 44, record_num)

    pos = ATTRS_OFF
    attr_id = 0

    si_attr = _pack_resident_attr(0x10, b"\x00" * 72, attr_id)
    rec[pos : pos + len(si_attr)] = si_attr
    pos += len(si_attr)
    attr_id += 1

    fn_attr = _pack_resident_attr(0x30, _pack_file_name(file_name, parent_record=5), attr_id)
    rec[pos : pos + len(fn_attr)] = fn_attr
    pos += len(fn_attr)
    attr_id += 1

    mirror_size = 4 * MFT_RECORD_SIZE
    data_attr = _pack_nonresident_attr(
        0x80, 0, 0, cluster_size, mirror_size, mirror_size,
        _encode_data_run(mirror_lcn, 1), attr_id,
    )
    rec[pos : pos + len(data_attr)] = data_attr
    pos += len(data_attr)
    attr_id += 1

    struct.pack_into("<I", rec, pos, 0xFFFFFFFF)
    pos += 4

    struct.pack_into("<I", rec, 24, pos)
    struct.pack_into("<H", rec, 40, attr_id)

    return _reencode_usa(bytes(rec))


def _synthesize_mft_record_0(
    num_records: int,
    cluster_size: int,
    bitmap_lcn: int,
    bitmap_alloc: int,
    bitmap_raw_size: int,
) -> bytes:
    """
    Build a valid synthetic $MFT record (record 0) from volume geometry.

    Contains $STANDARD_INFORMATION, $FILE_NAME ("$MFT"), non-resident $DATA
    (covering the MFT region), and non-resident $BITMAP (for record allocation
    tracking).  USA encoding is applied so ntfs-3g's fixup check passes.
    """
    rec = bytearray(MFT_RECORD_SIZE)

    USA_OFF   = 48
    USA_CNT   = 3
    ATTRS_OFF = 56   # USA_OFF + USA_CNT*2 = 54, pad 2 bytes → 56

    rec[0:4] = b"FILE"
    struct.pack_into("<H", rec,  4, USA_OFF)
    struct.pack_into("<H", rec,  6, USA_CNT)
    struct.pack_into("<H", rec, 16, 1)              # sequence_number
    struct.pack_into("<H", rec, 18, 1)              # link_count
    struct.pack_into("<H", rec, 20, ATTRS_OFF)
    struct.pack_into("<H", rec, 22, 0x0001)         # flags: in-use
    struct.pack_into("<I", rec, 28, MFT_RECORD_SIZE)
    struct.pack_into("<I", rec, 44, 0)              # record_number = 0

    pos = ATTRS_OFF
    attr_id = 0

    # $STANDARD_INFORMATION (0x10) — 72-byte NTFS 3.1, all zeros
    si_attr = _pack_resident_attr(0x10, b"\x00" * 72, attr_id)
    rec[pos : pos + len(si_attr)] = si_attr
    pos += len(si_attr)
    attr_id += 1

    # $FILE_NAME (0x30)
    fn_attr = _pack_resident_attr(0x30, _pack_file_name("$MFT", parent_record=5), attr_id)
    rec[pos : pos + len(fn_attr)] = fn_attr
    pos += len(fn_attr)
    attr_id += 1

    # $DATA (0x80) — non-resident, single run covering all MFT records
    mft_lcn      = MFT_FAKE_BASE // cluster_size
    num_clusters = (num_records * MFT_RECORD_SIZE + cluster_size - 1) // cluster_size
    real_size    = num_records * MFT_RECORD_SIZE
    alloc_size   = num_clusters * cluster_size
    data_attr    = _pack_nonresident_attr(
        0x80, 0, num_clusters - 1, alloc_size, real_size, real_size,
        _encode_data_run(mft_lcn, num_clusters), attr_id,
    )
    rec[pos : pos + len(data_attr)] = data_attr
    pos += len(data_attr)
    attr_id += 1

    # $BITMAP (0xB0) — non-resident, one bit per MFT record
    bitmap_clusters = bitmap_alloc // cluster_size
    bitmap_attr = _pack_nonresident_attr(
        0xB0, 0, bitmap_clusters - 1,
        bitmap_alloc, bitmap_raw_size, bitmap_raw_size,
        _encode_data_run(bitmap_lcn, bitmap_clusters), attr_id,
    )
    rec[pos : pos + len(bitmap_attr)] = bitmap_attr
    pos += len(bitmap_attr)
    attr_id += 1

    # AT_END marker
    struct.pack_into("<I", rec, pos, 0xFFFFFFFF)
    pos += 4

    struct.pack_into("<I", rec, 24, pos)            # bytes_in_use
    struct.pack_into("<H", rec, 40, attr_id)        # next_attr_id

    return _reencode_usa(bytes(rec))


def _pack_resident_attr(attr_type: int, content: bytes, attr_id: int) -> bytes:
    """Pack a minimal resident NTFS attribute (no name)."""
    VALUE_OFF = 24    # resident header is 24 bytes; value follows immediately
    total = (VALUE_OFF + len(content) + 7) & ~7
    buf = bytearray(total)
    struct.pack_into("<I", buf,  0, attr_type)
    struct.pack_into("<I", buf,  4, total)
    buf[8] = 0                                  # non_resident_flag
    buf[9] = 0                                  # name_length
    struct.pack_into("<H", buf, 10, VALUE_OFF)  # name_offset (unused, no name)
    struct.pack_into("<H", buf, 12, 0)          # flags
    struct.pack_into("<H", buf, 14, attr_id)    # instance
    struct.pack_into("<I", buf, 16, len(content))  # value_length
    struct.pack_into("<H", buf, 20, VALUE_OFF)  # value_offset
    buf[VALUE_OFF : VALUE_OFF + len(content)] = content
    return bytes(buf)


def _pack_nonresident_attr(
    attr_type: int,
    lowest_vcn: int,
    highest_vcn: int,
    allocated_size: int,
    data_size: int,
    initialized_size: int,
    data_runs: bytes,
    attr_id: int,
) -> bytes:
    """Pack a minimal non-resident NTFS attribute (no name)."""
    MAPPING_OFF = 64    # standard: header is 64 bytes for unnamed non-resident attr
    total = (MAPPING_OFF + len(data_runs) + 7) & ~7
    buf = bytearray(total)
    struct.pack_into("<I", buf,  0, attr_type)
    struct.pack_into("<I", buf,  4, total)
    buf[8] = 1                                   # non_resident_flag
    buf[9] = 0                                   # name_length
    struct.pack_into("<H", buf, 10, MAPPING_OFF) # name_offset (unused)
    struct.pack_into("<H", buf, 12, 0)           # flags
    struct.pack_into("<H", buf, 14, attr_id)     # instance
    struct.pack_into("<q", buf, 16, lowest_vcn)
    struct.pack_into("<q", buf, 24, highest_vcn)
    struct.pack_into("<H", buf, 32, MAPPING_OFF) # mapping_pairs_offset
    buf[34] = 0                                  # compression_unit
    struct.pack_into("<q", buf, 40, allocated_size)
    struct.pack_into("<q", buf, 48, data_size)
    struct.pack_into("<q", buf, 56, initialized_size)
    buf[MAPPING_OFF : MAPPING_OFF + len(data_runs)] = data_runs
    return bytes(buf)


def _encode_data_run(start_lcn: int, length: int) -> bytes:
    """Encode a single NTFS data run (LCN is absolute for the first run)."""
    def _min_bytes_unsigned(n: int) -> int:
        b = 1
        while n >= (1 << (b * 8)):
            b += 1
        return b

    def _min_bytes_signed(n: int) -> int:
        b = 1
        while not (-(1 << (b * 8 - 1)) <= n < (1 << (b * 8 - 1))):
            b += 1
        return b

    len_bytes = _min_bytes_unsigned(length)
    lcn_bytes = _min_bytes_signed(start_lcn)
    header    = (lcn_bytes << 4) | len_bytes
    run  = bytes([header])
    run += length.to_bytes(len_bytes, "little", signed=False)
    run += start_lcn.to_bytes(lcn_bytes, "little", signed=True)
    run += b"\x00"   # terminator
    return run


def _pack_file_name(name: str, parent_record: int) -> bytes:
    """Build a minimal $FILE_NAME attribute value."""
    name_utf16  = name.encode("utf-16-le")
    content_len = 66 + len(name_utf16)
    buf = bytearray(content_len)
    # MFT reference: record_num | (seq_num << 48).  Root dir = record 5, seq 1.
    struct.pack_into("<Q", buf, 0, parent_record | (1 << 48))
    # Timestamps at 8..39: leave 0 (not needed for mounting)
    # Allocated / data size at 40..55: leave 0
    struct.pack_into("<I", buf, 56, 0x00000006)  # FILE_ATTR_HIDDEN | FILE_ATTR_SYSTEM
    buf[64] = len(name)
    buf[65] = 3   # namespace: WIN32 & DOS
    buf[66 : 66 + len(name_utf16)] = name_utf16
    return bytes(buf)


def _generate_upcase_table() -> bytes:
    """
    Generate the 131072-byte NTFS uppercase table (65536 UTF-16LE entries).
    Entry i holds the uppercase mapping for codepoint i.
    """
    buf = bytearray(131072)
    for i in range(65536):
        try:
            upper_str = chr(i).upper()
            if len(upper_str) == 1:
                up = ord(upper_str)
                if up > 0xFFFF:
                    up = i
            else:
                up = i   # multi-char mapping (e.g. ß→SS): keep identity
        except Exception:
            up = i
        struct.pack_into("<H", buf, i * 2, up)
    return bytes(buf)


def _synthesize_data_record(
    record_num: int,
    file_name: str,
    data_lcn: int,
    data_clusters: int,
    data_size: int,
    cluster_size: int,
) -> bytes:
    """
    Build a minimal MFT record with $STANDARD_INFORMATION, $FILE_NAME,
    and a single non-resident $DATA attribute pointing to a contiguous run.
    Used for synthesizing system metadata records like $UpCase.
    """
    rec = bytearray(MFT_RECORD_SIZE)
    USA_OFF   = 48
    ATTRS_OFF = 56

    rec[0:4] = b"FILE"
    struct.pack_into("<H", rec,  4, USA_OFF)
    struct.pack_into("<H", rec,  6, 3)
    struct.pack_into("<H", rec, 16, 1)
    struct.pack_into("<H", rec, 18, 1)
    struct.pack_into("<H", rec, 20, ATTRS_OFF)
    struct.pack_into("<H", rec, 22, 0x0001)
    struct.pack_into("<I", rec, 28, MFT_RECORD_SIZE)
    struct.pack_into("<I", rec, 44, record_num)

    pos = ATTRS_OFF
    attr_id = 0

    si_attr = _pack_resident_attr(0x10, b"\x00" * 72, attr_id)
    rec[pos : pos + len(si_attr)] = si_attr
    pos += len(si_attr)
    attr_id += 1

    fn_attr = _pack_resident_attr(0x30, _pack_file_name(file_name, parent_record=5), attr_id)
    rec[pos : pos + len(fn_attr)] = fn_attr
    pos += len(fn_attr)
    attr_id += 1

    alloc_size = data_clusters * cluster_size
    data_attr  = _pack_nonresident_attr(
        0x80, 0, data_clusters - 1,
        alloc_size, data_size, data_size,
        _encode_data_run(data_lcn, data_clusters), attr_id,
    )
    rec[pos : pos + len(data_attr)] = data_attr
    pos += len(data_attr)
    attr_id += 1

    struct.pack_into("<I", rec, pos, 0xFFFFFFFF)
    pos += 4
    struct.pack_into("<I", rec, 24, pos)
    struct.pack_into("<H", rec, 40, attr_id)

    return _reencode_usa(bytes(rec))


_ATTRDEF_ENTRY_SIZE = 160   # 128 (name UTF-16) + 4 + 4 + 4 + 4 + 8 + 8

# Standard NTFS 3.1 attribute definitions: (name, type, flags, min_size, max_size)
# flags: 0x02 = MUST_BE_RESIDENT.  min/max: 0 = none, -1 = unlimited.
_ATTRDEF_ROWS = [
    ("$STANDARD_INFORMATION", 0x10, 0x02,  48,  72),
    ("$ATTRIBUTE_LIST",       0x20, 0x00,   0,  -1),
    ("$FILE_NAME",            0x30, 0x02,  68, 578),
    ("$OBJECT_ID",            0x40, 0x02,   0, 256),
    ("$SECURITY_DESCRIPTOR",  0x50, 0x00,   0,  -1),
    ("$VOLUME_NAME",          0x60, 0x02,   2, 256),
    ("$VOLUME_INFORMATION",   0x70, 0x02,  12,  12),
    ("$DATA",                 0x80, 0x00,   0,  -1),
    ("$INDEX_ROOT",           0x90, 0x02,   0,  -1),
    ("$INDEX_ALLOCATION",     0xA0, 0x00,   0,  -1),
    ("$BITMAP",               0xB0, 0x00,   0,  -1),
    ("$REPARSE_POINT",        0xC0, 0x00,   0, 16384),
    ("$EA_INFORMATION",       0xD0, 0x02,   8,   8),
    ("$EA",                   0xE0, 0x00,   0, 65536),
    ("$LOGGED_UTILITY_STREAM",0x100,0x00,   0, 65536),
    ("",              0xFFFFFFFF,   0x00,   0,   0),  # END marker
]  # 16 entries × 160 bytes = 2560 bytes


def _generate_attrdef_table() -> bytes:
    """Generate the standard 2560-byte NTFS $AttrDef attribute definition table."""
    buf = bytearray(_ATTRDEF_ENTRY_SIZE * len(_ATTRDEF_ROWS))
    for i, (name, typ, flags, min_sz, max_sz) in enumerate(_ATTRDEF_ROWS):
        off = i * _ATTRDEF_ENTRY_SIZE
        name_utf16 = name.encode("utf-16-le")
        buf[off : off + len(name_utf16)] = name_utf16    # name field (128 bytes)
        struct.pack_into("<I", buf, off + 128, typ)       # type
        # display_rule at +132: 0
        # collation_rule at +136: 0
        struct.pack_into("<I", buf, off + 140, flags)     # flags
        struct.pack_into("<q", buf, off + 144, min_sz)    # min_size
        max_val = max_sz if max_sz >= 0 else -1
        struct.pack_into("<q", buf, off + 152, max_val)   # max_size
    return bytes(buf)


def _patch_volume_info_flags(record: bytes, clear_mask: int) -> bytes:
    """Clear specific bits in $VOLUME_INFORMATION flags (e.g. dirty bit = 0x0001)."""
    rec = bytearray(record)
    try:
        attrs_off = struct.unpack_from("<H", rec, 20)[0]
        pos = attrs_off
        while pos + 8 <= MFT_RECORD_SIZE:
            attr_type = struct.unpack_from("<I", rec, pos)[0]
            if attr_type == 0xFFFFFFFF:
                break
            attr_len = struct.unpack_from("<I", rec, pos + 4)[0]
            if attr_len < 8 or pos + attr_len > MFT_RECORD_SIZE:
                break
            if attr_type == 0x70:  # $VOLUME_INFORMATION
                val_off = struct.unpack_from("<H", rec, pos + 20)[0]
                # $VOLUME_INFORMATION: major(1) + minor(1) + reserved(2) + flags(2) at +8
                flags_off = pos + val_off + 8
                if flags_off + 2 <= MFT_RECORD_SIZE:
                    old_flags = struct.unpack_from("<H", rec, flags_off)[0]
                    new_flags = old_flags & ~clear_mask
                    struct.pack_into("<H", rec, flags_off, new_flags)
                    if old_flags != new_flags:
                        logger.info(
                            "$Volume flags patched: 0x%04x -> 0x%04x", old_flags, new_flags
                        )
                break
            pos += attr_len
    except Exception:
        pass
    return bytes(rec)


def _parse_file_name_attrs(record: bytes) -> list[bytes]:
    """Return all resident $FILE_NAME (0x30) values from a post-fixup MFT record."""
    results = []
    try:
        attrs_off = struct.unpack_from("<H", record, 20)[0]
        pos = attrs_off
        while pos + 8 <= MFT_RECORD_SIZE:
            attr_type = struct.unpack_from("<I", record, pos)[0]
            if attr_type == 0xFFFFFFFF:
                break
            attr_len = struct.unpack_from("<I", record, pos + 4)[0]
            if attr_len < 8 or pos + attr_len > MFT_RECORD_SIZE:
                break
            if attr_type == 0x30 and not record[pos + 8]:
                val_off = struct.unpack_from("<H", record, pos + 20)[0]
                val_len = struct.unpack_from("<I", record, pos + 16)[0]
                start   = pos + val_off
                if start + val_len <= MFT_RECORD_SIZE and val_len >= 66:
                    results.append(bytes(record[start : start + val_len]))
            pos += attr_len
    except Exception:
        pass
    return results


def _extract_dir_children(
    records: dict[int, bytes], parent_record: int
) -> list[tuple[int, int, bytes]]:
    """
    Return (record_num, seq_num, fn_value) for every record whose $FILE_NAME
    points to parent_record.  Prefers WIN32/WIN32&DOS namespace over DOS-only.
    """
    results = []
    for rec_num, raw in records.items():
        fn_attrs = _parse_file_name_attrs(raw)
        best: bytes | None = None
        for fn_val in fn_attrs:
            parent_ref = struct.unpack_from("<Q", fn_val, 0)[0]
            if (parent_ref & 0x0000_FFFF_FFFF_FFFF) != parent_record:
                continue
            ns = fn_val[65]
            if ns == 2 and best is None:
                best = fn_val  # DOS fallback
            elif ns != 2:
                best = fn_val  # prefer any non-DOS
                break
        if best is not None:
            try:
                seq = struct.unpack_from("<H", raw, 16)[0]
            except Exception:
                seq = 1
            results.append((rec_num, seq, best))

    def _key(item: tuple[int, int, bytes]) -> str:
        fn_val = item[2]
        n = fn_val[64]
        return fn_val[66 : 66 + n * 2].decode("utf-16-le", errors="replace").upper()

    results.sort(key=_key)
    return results


def _build_indx_blocks(entries: list[tuple[int, int, bytes]]) -> bytes:
    """
    Pack sorted index entries into 4096-byte NTFS INDX leaf blocks.
    Always emits at least one block (handles empty directory gracefully).
    """
    USA_OFF   = 40
    USA_CNT   = 9          # 1 USN + 8 sector replacements (4096 / 512)
    ENTRY_OFF = 64         # first index entry offset in block

    blocks = []
    i, vcn = 0, 0

    while True:
        buf = bytearray(_INDX_BLOCK_SIZE)
        buf[0:4] = b"INDX"
        struct.pack_into("<H", buf,  4, USA_OFF)
        struct.pack_into("<H", buf,  6, USA_CNT)
        struct.pack_into("<Q", buf, 16, vcn)

        pos = ENTRY_OFF
        while i < len(entries):
            rec_num, seq, fn_val = entries[i]
            key_len   = len(fn_val)
            entry_len = (16 + key_len + 7) & ~7
            if pos + entry_len + 16 > _INDX_BLOCK_SIZE:
                break
            file_ref = rec_num | (seq << 48)
            struct.pack_into("<Q", buf, pos,      file_ref)
            struct.pack_into("<H", buf, pos + 8,  entry_len)
            struct.pack_into("<H", buf, pos + 10, key_len)
            struct.pack_into("<H", buf, pos + 12, 0)           # flags: normal
            buf[pos + 16 : pos + 16 + key_len] = fn_val
            pos += entry_len
            i   += 1

        # END entry (no key, leaf node)
        struct.pack_into("<Q", buf, pos,      0)
        struct.pack_into("<H", buf, pos + 8,  16)
        struct.pack_into("<H", buf, pos + 10, 0)
        struct.pack_into("<H", buf, pos + 12, 2)               # END flag
        pos += 16

        # INDEX_HEADER at offset 24 (entries_offset relative to offset 24)
        struct.pack_into("<I", buf, 24, ENTRY_OFF - 24)        # entries_offset = 0x28
        struct.pack_into("<I", buf, 28, pos - 24)              # index_length
        struct.pack_into("<I", buf, 32, _INDX_BLOCK_SIZE - 24) # allocated_size
        buf[36] = 0                                            # flags: leaf

        # USA encoding
        struct.pack_into("<H", buf, USA_OFF, 1)                # USN = 1
        for s in range(1, USA_CNT):
            se = s * 512 - 2
            rv = struct.unpack_from("<H", buf, se)[0]
            struct.pack_into("<H", buf, USA_OFF + s * 2, rv)
            struct.pack_into("<H", buf, se, 1)

        blocks.append(bytes(buf))
        vcn += 1
        if i >= len(entries):
            break

    return b"".join(blocks)


def _pack_named_nonresident_attr(
    attr_type: int, name: str,
    lowest_vcn: int, highest_vcn: int,
    allocated_size: int, data_size: int, initialized_size: int,
    data_runs: bytes, attr_id: int,
) -> bytes:
    """Pack a named non-resident NTFS attribute (e.g. $INDEX_ALLOCATION "$I30")."""
    NAME_OFF    = 64
    name_utf16  = name.encode("utf-16-le")
    mapping_off = (NAME_OFF + len(name_utf16) + 7) & ~7
    total       = (mapping_off + len(data_runs) + 7) & ~7
    buf = bytearray(total)
    struct.pack_into("<I", buf,  0, attr_type)
    struct.pack_into("<I", buf,  4, total)
    buf[8] = 1
    buf[9] = len(name)
    struct.pack_into("<H", buf, 10, NAME_OFF)
    struct.pack_into("<H", buf, 14, attr_id)
    struct.pack_into("<q", buf, 16, lowest_vcn)
    struct.pack_into("<q", buf, 24, highest_vcn)
    struct.pack_into("<H", buf, 32, mapping_off)
    struct.pack_into("<q", buf, 40, allocated_size)
    struct.pack_into("<q", buf, 48, data_size)
    struct.pack_into("<q", buf, 56, initialized_size)
    buf[NAME_OFF : NAME_OFF + len(name_utf16)] = name_utf16
    buf[mapping_off : mapping_off + len(data_runs)] = data_runs
    return bytes(buf)


def _pack_named_resident_attr(
    attr_type: int, name: str, content: bytes, attr_id: int
) -> bytes:
    """Pack a named resident NTFS attribute (e.g. $INDEX_ROOT "$I30")."""
    NAME_OFF   = 24
    name_utf16 = name.encode("utf-16-le")
    val_off    = (NAME_OFF + len(name_utf16) + 7) & ~7
    total      = (val_off + len(content) + 7) & ~7
    buf = bytearray(total)
    struct.pack_into("<I", buf,  0, attr_type)
    struct.pack_into("<I", buf,  4, total)
    buf[8] = 0
    buf[9] = len(name)
    struct.pack_into("<H", buf, 10, NAME_OFF)
    struct.pack_into("<H", buf, 14, attr_id)
    struct.pack_into("<I", buf, 16, len(content))
    struct.pack_into("<H", buf, 20, val_off)
    buf[NAME_OFF : NAME_OFF + len(name_utf16)] = name_utf16
    buf[val_off : val_off + len(content)] = content
    return bytes(buf)


def _synthesize_record5(
    indx_lcn: int,
    num_blocks: int,
    cluster_size: int,
) -> bytes:
    """
    Synthesize $Root (MFT record 5) with:
      - $INDEX_ROOT "$I30": B-tree root node, END entry with sub-node → VCN 0
      - $INDEX_ALLOCATION "$I30": non-resident, pointing to our INDX blocks
      - $BITMAP "$I30": resident, one bit per INDX block
    """
    rec = bytearray(MFT_RECORD_SIZE)
    USA_OFF   = 48
    ATTRS_OFF = 56

    rec[0:4] = b"FILE"
    struct.pack_into("<H", rec,  4, USA_OFF)
    struct.pack_into("<H", rec,  6, 3)
    struct.pack_into("<H", rec, 16, 1)
    struct.pack_into("<H", rec, 18, 1)
    struct.pack_into("<H", rec, 20, ATTRS_OFF)
    struct.pack_into("<H", rec, 22, 0x0003)      # in-use | directory
    struct.pack_into("<I", rec, 28, MFT_RECORD_SIZE)
    struct.pack_into("<I", rec, 44, 5)

    pos = ATTRS_OFF
    aid = 0

    si = _pack_resident_attr(0x10, b"\x00" * 72, aid)
    rec[pos : pos + len(si)] = si; pos += len(si); aid += 1

    fn = _pack_resident_attr(0x30, _pack_file_name(".", parent_record=5), aid)
    rec[pos : pos + len(fn)] = fn; pos += len(fn); aid += 1

    # $INDEX_ROOT: resident B-tree root with one END+VCN entry pointing to VCN 0.
    # Value layout: INDEX_ROOT_HDR(16) + INDEX_HEADER(16) + END_entry_with_VCN(24) = 56 bytes
    ir_val = bytearray(56)
    struct.pack_into("<I", ir_val,  0, 0x30)   # indexed attr type = $FILE_NAME
    struct.pack_into("<I", ir_val,  4, 1)       # collation = COLLATION_FILE_NAME
    struct.pack_into("<I", ir_val,  8, 4096)    # bytes_per_index_record
    ir_val[12] = 1                              # clusters_per_index_record
    # INDEX_HEADER at offset 16; entries_offset relative to INDEX_HEADER start:
    struct.pack_into("<I", ir_val, 16, 0x10)   # entries_offset (entries at ir_val[32])
    struct.pack_into("<I", ir_val, 20, 0x28)   # index_length = 0x10 + 24 (END entry)
    struct.pack_into("<I", ir_val, 24, 0x28)   # allocated_size
    ir_val[28] = 1                              # INDEX_HEADER.flags = NODE (has sub-nodes)
    # END entry with sub-node pointer to VCN 0:
    struct.pack_into("<Q", ir_val, 32, 0)       # file_ref
    struct.pack_into("<H", ir_val, 40, 24)      # entry_length (24 = has VCN)
    struct.pack_into("<H", ir_val, 42, 0)       # key_length
    struct.pack_into("<H", ir_val, 44, 3)       # flags = END(2) | NODE(1)
    struct.pack_into("<Q", ir_val, 48, 0)       # VCN = 0

    ir = _pack_named_resident_attr(0x90, "$I30", bytes(ir_val), aid)
    rec[pos : pos + len(ir)] = ir; pos += len(ir); aid += 1

    # $INDEX_ALLOCATION: non-resident, covers all INDX blocks
    indx_data_size  = num_blocks * _INDX_BLOCK_SIZE
    indx_alloc_size = ((indx_data_size + cluster_size - 1) // cluster_size) * cluster_size
    indx_clusters   = indx_alloc_size // cluster_size
    ia = _pack_named_nonresident_attr(
        0xA0, "$I30",
        0, indx_clusters - 1,
        indx_alloc_size, indx_data_size, indx_data_size,
        _encode_data_run(indx_lcn, indx_clusters), aid,
    )
    rec[pos : pos + len(ia)] = ia; pos += len(ia); aid += 1

    # $BITMAP: resident, one bit per INDX block, all set
    bm_bytes = (num_blocks + 7) // 8
    bm_val   = bytearray(bm_bytes)
    for b in range(num_blocks):
        bm_val[b // 8] |= 1 << (b % 8)
    bm = _pack_named_resident_attr(0xB0, "$I30", bytes(bm_val), aid)
    rec[pos : pos + len(bm)] = bm; pos += len(bm); aid += 1

    struct.pack_into("<I", rec, pos, 0xFFFFFFFF)
    pos += 4
    struct.pack_into("<I", rec, 24, pos)
    struct.pack_into("<H", rec, 40, aid)

    return _reencode_usa(bytes(rec))


def _strip_nonresident_attrs(record: bytes, types_to_remove: set[int]) -> bytes:
    """
    Remove specific non-resident attributes from an MFT record.
    Used to strip $INDEX_ALLOCATION (0xA0) and $BITMAP (0xB0) from the root
    directory so that index B-tree traversal relies only on the resident
    $INDEX_ROOT, avoiding I/O errors on stale data run LCNs.
    """
    rec = bytearray(record)
    try:
        attrs_off = struct.unpack_from("<H", rec, 20)[0]
        pos = attrs_off
        new_pos = attrs_off
        found_end = False

        while pos + 8 <= MFT_RECORD_SIZE:
            attr_type = struct.unpack_from("<I", rec, pos)[0]
            if attr_type == 0xFFFFFFFF:
                struct.pack_into("<I", rec, new_pos, 0xFFFFFFFF)
                new_pos += 4
                found_end = True
                break
            attr_len = struct.unpack_from("<I", rec, pos + 4)[0]
            if attr_len < 8 or pos + attr_len > MFT_RECORD_SIZE:
                break  # truncated/corrupt record — place AT_END below
            non_resident = rec[pos + 8]

            if attr_type in types_to_remove and non_resident:
                pass  # drop this attribute
            else:
                if new_pos != pos:
                    rec[new_pos : new_pos + attr_len] = rec[pos : pos + attr_len]
                new_pos += attr_len
            pos += attr_len

        if not found_end:
            # Ensure AT_END is always present regardless of how the loop exited
            struct.pack_into("<I", rec, new_pos, 0xFFFFFFFF)
            new_pos += 4

        struct.pack_into("<I", rec, 24, new_pos)           # bytes_in_use
        rec[new_pos : MFT_RECORD_SIZE] = b"\x00" * (MFT_RECORD_SIZE - new_pos)
    except Exception:
        pass
    return bytes(rec)
