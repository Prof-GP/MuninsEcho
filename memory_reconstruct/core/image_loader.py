"""
Memory image loader.

Validates, characterises, and memory-maps a memory dump.  Supported formats:
  - Raw / dd  (.mem  .raw  .img  .bin  .dd)
  - LiME      (.lime)  — Linux Memory Extractor
  - Windows crash dump (.dmp)  — PAGEDU64 / PAGEDUMP
  - VMware    (.vmem)
  - Hibernation (hiberfil.sys)

The image is never loaded fully into the process heap; callers use mmap for
random access so arbitrarily large dumps are handled safely.
"""
from __future__ import annotations

import hashlib
import mmap
import struct
from dataclasses import dataclass
from enum import Enum, auto
from pathlib import Path
from typing import Optional


class ImageFormat(Enum):
    RAW = auto()
    LIME = auto()
    CRASH_DUMP = auto()
    VMEM = auto()
    HIBERNATION = auto()
    UNKNOWN = auto()


# ------------------------------------------------------------------ constants

# LiME: struct magic field = 0x4c694d45 stored little-endian
_LIME_MAGIC = struct.pack("<I", 0x4C694D45)
_CRASH64_MAGIC = b"PAGEDU64"
_CRASH32_MAGIC = b"PAGEDUMP"
_HIBE_MAGIC = b"hibr"
_VMEM_MAGIC = b"MRVN"  # VMware not-sure, treat .vmem as raw
_MIN_SIZE = 4096  # anything smaller cannot be a valid dump

_EXT_FORMATS: dict[str, ImageFormat] = {
    ".lime": ImageFormat.LIME,
    ".dmp": ImageFormat.CRASH_DUMP,
    ".vmem": ImageFormat.VMEM,
    ".raw": ImageFormat.RAW,
    ".dd": ImageFormat.RAW,
    ".mem": ImageFormat.RAW,
    ".img": ImageFormat.RAW,
    ".bin": ImageFormat.RAW,
}


# ------------------------------------------------------------------ data class

@dataclass(frozen=True)
class ImageInfo:
    path: Path
    fmt: ImageFormat
    size: int           # bytes
    sha256: str
    vol3_uri: str       # file:// URI consumed by Volatility3
    os_hint: Optional[str] = None   # filled in later by the engine


# ------------------------------------------------------------------ public API

def load_image(image_path: Path) -> ImageInfo:
    """
    Validate and characterise a memory dump file.

    Raises:
        FileNotFoundError – path does not exist
        ValueError        – file is too small or is a directory
    """
    if not image_path.exists():
        raise FileNotFoundError(f"Image not found: {image_path}")
    if not image_path.is_file():
        raise ValueError(f"Not a regular file: {image_path}")

    size = image_path.stat().st_size
    if size < _MIN_SIZE:
        raise ValueError(
            f"Image too small ({size} bytes); minimum is {_MIN_SIZE} bytes"
        )

    fmt = _detect_format(image_path)
    sha256 = _hash_image(image_path)
    vol3_uri = image_path.resolve().as_uri()

    return ImageInfo(
        path=image_path,
        fmt=fmt,
        size=size,
        sha256=sha256,
        vol3_uri=vol3_uri,
    )


def open_mmap(path: Path) -> tuple[mmap.mmap, "typing.BinaryIO"]:  # type: ignore[name-defined]
    """
    Return a read-only mmap of the image together with the underlying file
    handle so the caller can close both.

    Usage::

        mm, fh = open_mmap(path)
        try:
            data = mm[0:512]
        finally:
            mm.close()
            fh.close()
    """
    import typing
    fh = path.open("rb")
    try:
        mm = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
    except Exception:
        fh.close()
        raise
    return mm, fh


# ------------------------------------------------------------------ internals

def _detect_format(path: Path) -> ImageFormat:
    with path.open("rb") as fh:
        header = fh.read(16)

    if header[:4] == _LIME_MAGIC:
        return ImageFormat.LIME
    if header[:8] == _CRASH64_MAGIC:
        return ImageFormat.CRASH_DUMP
    if header[:8] == _CRASH32_MAGIC:
        return ImageFormat.CRASH_DUMP
    if header[:4] == _HIBE_MAGIC:
        return ImageFormat.HIBERNATION
    if header[:4] == _VMEM_MAGIC:
        return ImageFormat.VMEM

    return _EXT_FORMATS.get(path.suffix.lower(), ImageFormat.RAW)


def _hash_image(path: Path) -> str:
    """SHA-256 the image in 8 MB chunks to keep memory usage flat."""
    h = hashlib.sha256()
    chunk = 8 * 1024 * 1024
    with path.open("rb") as fh:
        while data := fh.read(chunk):
            h.update(data)
    return h.hexdigest()
