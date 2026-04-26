"""
Resolves Windows device paths to Win32 drive-letter paths.

Windows stores all internal paths as device paths:
    \\Device\\HarddiskVolume3\\Windows\\System32\\calc.exe

The mapping to drive letters (\\Device\\HarddiskVolume3 -> C:) lives in the
object-namespace as symlinks, which Volatility3's symlinkscan plugin recovers.
"""
from __future__ import annotations

import re
from typing import Any, Optional

_DEVICE_RE = re.compile(r"^\\Device\\[A-Za-z0-9]+", re.IGNORECASE)
_DRIVE_RE = re.compile(r"^[A-Za-z]:$")


class PathResolver:
    """Maps \\Device\\HarddiskVolumeN prefixes to Win32 drive letters."""

    def __init__(self) -> None:
        # key: lowercase device path, value: uppercase drive letter + colon
        self._map: dict[str, str] = {}

    # ------------------------------------------------------------------ setup

    def load_from_symlinks(self, symlink_rows: list[dict[str, Any]]) -> None:
        """
        Populate the map from Volatility3 symlinkscan output.

        Each row must contain 'Name' (e.g. 'C:') and 'Target'
        (e.g. '\\Device\\HarddiskVolume3').
        """
        for row in symlink_rows:
            name = str(row.get("Name", "")).strip()
            target = str(row.get("Target", "")).strip()
            if _DRIVE_RE.match(name) and _DEVICE_RE.match(target):
                device = _DEVICE_RE.match(target).group(0)  # type: ignore[union-attr]
                self._map[device.lower()] = name.upper()

    def add_mapping(self, device: str, drive: str) -> None:
        """Manually register a mapping (useful for testing or manual override)."""
        self._map[device.lower()] = drive.upper()

    # --------------------------------------------------------------- resolution

    def resolve(self, path: str) -> tuple[str, bool]:
        """
        Convert a device path to a Win32 path.

        Returns (resolved_path, was_resolved).  If the device prefix is not in
        the map the original path is returned unchanged with was_resolved=False.
        """
        if not path:
            return path, False

        m = _DEVICE_RE.match(path)
        if not m:
            return path, False

        device = m.group(0).lower()
        drive = self._map.get(device)
        if drive is None:
            return path, False

        suffix = path[len(m.group(0)):]
        win32 = drive + suffix.replace("/", "\\")
        return win32, True

    def resolve_or_raw(self, path: Optional[str]) -> dict[str, Any]:
        """
        Return a dict with 'path', 'path_raw', and 'path_resolved' fields.

        Suitable for embedding directly in artifact records.
        """
        if path is None:
            return {"path": None, "path_raw": None, "path_resolved": False}

        resolved, ok = self.resolve(path)
        return {
            "path": resolved,
            "path_raw": path,
            "path_resolved": ok,
        }

    def safe_dump_path(self, win32_path: str) -> str:
        """
        Convert 'C:\\Windows\\notepad.exe' to 'C/Windows/notepad.exe'
        for use as a filesystem-safe relative path inside the dump directory.
        """
        p = win32_path.replace("\\", "/").replace(":", "")
        # Strip any leading slashes and sanitise path components
        parts = [_sanitise_component(c) for c in p.split("/") if c]
        return "/".join(parts)


def _sanitise_component(name: str) -> str:
    """Remove characters that are illegal in Windows/Linux file names."""
    illegal = set('<>:"/\\|?*\x00')
    return "".join(c if c not in illegal else "_" for c in name)
