"""Unit tests for the memory image loader."""
import struct
from pathlib import Path

import pytest

from memory_reconstruct.core.image_loader import (
    ImageFormat,
    ImageInfo,
    _detect_format,
    load_image,
)


def _make_image(tmp_path: Path, name: str, header: bytes, padding: int = 8000) -> Path:
    p = tmp_path / name
    p.write_bytes(header + b"\x00" * padding)
    return p


# ------------------------------------------------------------------ load_image

def test_load_image_not_found():
    with pytest.raises(FileNotFoundError):
        load_image(Path("/nonexistent/dump.mem"))


def test_load_image_directory(tmp_path):
    with pytest.raises(ValueError, match="regular file"):
        load_image(tmp_path)


def test_load_image_too_small(tmp_path):
    p = tmp_path / "tiny.mem"
    p.write_bytes(b"\x00" * 100)
    with pytest.raises(ValueError, match="too small"):
        load_image(p)


def test_load_image_returns_correct_metadata(tmp_path):
    p = _make_image(tmp_path, "dump.raw", b"\xAA" * 16)
    info = load_image(p)

    assert isinstance(info, ImageInfo)
    assert info.path == p
    assert info.size == 16 + 8000
    assert len(info.sha256) == 64
    assert info.vol3_uri.startswith("file:///")
    assert info.fmt == ImageFormat.RAW


def test_sha256_is_deterministic(tmp_path):
    p = _make_image(tmp_path, "dup.mem", b"\xBB" * 16)
    assert load_image(p).sha256 == load_image(p).sha256


# --------------------------------------------------------------- _detect_format

def test_detect_lime(tmp_path):
    magic = struct.pack("<I", 0x4C694D45)  # LiME little-endian
    p = _make_image(tmp_path, "dump.lime", magic + b"\x01\x00\x00\x00" + b"\x00" * 8)
    assert _detect_format(p) == ImageFormat.LIME


def test_detect_crash_dump_64(tmp_path):
    p = _make_image(tmp_path, "dump.dmp", b"PAGEDU64" + b"\x00" * 8)
    assert _detect_format(p) == ImageFormat.CRASH_DUMP


def test_detect_crash_dump_32(tmp_path):
    p = _make_image(tmp_path, "dump.dmp", b"PAGEDUMP" + b"\x00" * 8)
    assert _detect_format(p) == ImageFormat.CRASH_DUMP


def test_detect_hibernation(tmp_path):
    p = _make_image(tmp_path, "hiberfil.sys", b"hibr" + b"\x00" * 12)
    assert _detect_format(p) == ImageFormat.HIBERNATION


def test_detect_raw_by_extension(tmp_path):
    for ext in (".raw", ".dd", ".mem", ".img", ".bin"):
        p = _make_image(tmp_path, f"dump{ext}", b"\xCC" * 16)
        assert _detect_format(p) == ImageFormat.RAW


def test_detect_unknown_falls_back_to_raw(tmp_path):
    p = _make_image(tmp_path, "dump.unknown_ext", b"\xFF" * 16)
    assert _detect_format(p) == ImageFormat.RAW
