"""Unit tests for the Windows device-path resolver."""
import pytest

from memory_reconstruct.utils.path_resolver import PathResolver, _sanitise_component


# --------------------------------------------------------------- basic cases

def test_resolves_c_drive():
    r = PathResolver()
    r.load_from_symlinks([{"Name": "C:", "Target": r"\Device\HarddiskVolume3"}])

    resolved, ok = r.resolve(r"\Device\HarddiskVolume3\Windows\System32\calc.exe")
    assert ok
    assert resolved == r"C:\Windows\System32\calc.exe"


def test_resolves_d_drive():
    r = PathResolver()
    r.load_from_symlinks([{"Name": "D:", "Target": r"\Device\HarddiskVolume2"}])

    resolved, ok = r.resolve(r"\Device\HarddiskVolume2\Users\victim\Desktop\malware.exe")
    assert ok
    assert resolved == r"D:\Users\victim\Desktop\malware.exe"


def test_unresolvable_returns_original():
    r = PathResolver()  # empty map
    path = r"\Device\HarddiskVolume99\Windows\notepad.exe"
    resolved, ok = r.resolve(path)
    assert not ok
    assert resolved == path


def test_empty_path():
    r = PathResolver()
    resolved, ok = r.resolve("")
    assert not ok
    assert resolved == ""


def test_non_device_path_untouched():
    r = PathResolver()
    r.load_from_symlinks([{"Name": "C:", "Target": r"\Device\HarddiskVolume1"}])
    path = r"C:\already\win32\path.exe"
    resolved, ok = r.resolve(path)
    assert not ok
    assert resolved == path


# ----------------------------------------------------------- case insensitivity

def test_case_insensitive_device_path():
    r = PathResolver()
    r.load_from_symlinks([{"Name": "C:", "Target": r"\Device\HarddiskVolume3"}])
    resolved, ok = r.resolve(r"\device\harddiskvolume3\Windows\calc.exe")
    assert ok
    assert resolved.startswith("C:")


def test_case_insensitive_drive_letter():
    r = PathResolver()
    r.load_from_symlinks([{"Name": "c:", "Target": r"\Device\HarddiskVolume3"}])
    resolved, ok = r.resolve(r"\Device\HarddiskVolume3\test.exe")
    assert ok
    assert resolved.startswith("C:")  # always uppercase


# ------------------------------------------------------------ multiple drives

def test_multiple_drives():
    r = PathResolver()
    r.load_from_symlinks([
        {"Name": "C:", "Target": r"\Device\HarddiskVolume3"},
        {"Name": "D:", "Target": r"\Device\HarddiskVolume2"},
        {"Name": "E:", "Target": r"\Device\HarddiskVolume4"},
    ])

    assert r.resolve(r"\Device\HarddiskVolume3\a.exe")[0].startswith("C:")
    assert r.resolve(r"\Device\HarddiskVolume2\b.exe")[0].startswith("D:")
    assert r.resolve(r"\Device\HarddiskVolume4\c.exe")[0].startswith("E:")


# -------------------------------------------------------------- resolve_or_raw

def test_resolve_or_raw_none():
    r = PathResolver()
    result = r.resolve_or_raw(None)
    assert result == {"path": None, "path_raw": None, "path_resolved": False}


def test_resolve_or_raw_resolved():
    r = PathResolver()
    r.load_from_symlinks([{"Name": "C:", "Target": r"\Device\HarddiskVolume1"}])
    result = r.resolve_or_raw(r"\Device\HarddiskVolume1\test.exe")
    assert result["path_resolved"] is True
    assert result["path"] == r"C:\test.exe"
    assert r"\Device" in result["path_raw"]


def test_resolve_or_raw_unresolved():
    r = PathResolver()
    raw = r"\Device\HarddiskVolume99\test.exe"
    result = r.resolve_or_raw(raw)
    assert result["path_resolved"] is False
    assert result["path"] == raw  # original returned as fallback
    assert result["path_raw"] == raw


# ------------------------------------------------------------- safe_dump_path

def test_safe_dump_path():
    r = PathResolver()
    p = r.safe_dump_path(r"C:\Windows\System32\calc.exe")
    # "C:" → "C" (colon stripped), then slash-separated components
    assert p == "C/Windows/System32/calc.exe"


def test_safe_dump_path_no_colon():
    r = PathResolver()
    p = r.safe_dump_path(r"D:\Users\victim\evil.exe")
    assert ":" not in p


# -------------------------------------------------------------- sanitise_component

def test_sanitise_removes_illegal_chars():
    result = _sanitise_component('file<>:"/\\|?*.exe')
    assert "<" not in result
    assert ">" not in result
    assert ":" not in result
    assert '"' not in result
    assert "\\" not in result
    assert "/" not in result
    assert ".exe" in result


def test_sanitise_empty_string():
    assert _sanitise_component("") == ""


def test_sanitise_clean_string_unchanged():
    assert _sanitise_component("notepad.exe") == "notepad.exe"


# ----------------------------------------------------------------- add_mapping

def test_manual_add_mapping():
    r = PathResolver()
    r.add_mapping(r"\Device\HarddiskVolume5", "Z:")
    resolved, ok = r.resolve(r"\Device\HarddiskVolume5\data.bin")
    assert ok
    assert resolved.startswith("Z:")
