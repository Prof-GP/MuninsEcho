"""
Registry artifact extractor.

Collects:
  - Loaded hive list (with device-path → Win32 resolution)
  - Autorun / persistence keys (Run, RunOnce, Services, …)
  - UserAssist entries (recently executed programs per user)
  - ShimCache / AppCompatCache (program execution evidence)
  - Timezone and computer name from SYSTEM hive
"""
from __future__ import annotations

import logging
from typing import Any

from .base import ArtifactExtractor

logger = logging.getLogger(__name__)

# Well-known autorun key paths to query
_AUTORUN_KEYS = [
    "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
    "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
    "SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
    "SYSTEM\\CurrentControlSet\\Services",
    "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\BootExecute",
]


class RegistryExtractor(ArtifactExtractor):
    name = "registry"
    description = "Loaded hives, persistence keys, UserAssist, ShimCache"

    def run(self) -> list[dict[str, Any]]:
        hives = self._collect_hives()
        userassist = self._collect_userassist()
        shimcache = self._collect_shimcache()
        printkeys = self._collect_printkeys()

        results: list[dict[str, Any]] = []

        for h in hives:
            raw_path = (
                h.get("FileFullPath")
                or h.get("Name")
                or h.get("HivePath")
                or ""
            )
            path_info = self.resolver.resolve_or_raw(raw_path) if raw_path else {
                "path": raw_path, "path_raw": raw_path, "path_resolved": False,
            }
            results.append({
                "type": "hive",
                "offset": h.get("Offset(V)") or h.get("Offset"),
                "name": h.get("Name") or h.get("HiveName"),
                **path_info,
            })

        for ua in userassist:
            results.append({
                "type": "userassist",
                "hive": ua.get("Hive"),
                "entry": ua.get("Entry") or ua.get("Name"),
                "count": ua.get("Count"),
                "last_updated": ua.get("LastUpdated") or ua.get("Time"),
            })

        for sc in shimcache:
            raw = sc.get("Path") or sc.get("Application") or ""
            path_info = self.resolver.resolve_or_raw(raw) if raw else {
                "path": raw, "path_raw": raw, "path_resolved": False,
            }
            results.append({
                "type": "shimcache",
                "last_modified": sc.get("LastModified"),
                "order": sc.get("Order") or sc.get("Index"),
                **path_info,
            })

        for pk in printkeys:
            raw = pk.get("Data") or ""
            path_info = self.resolver.resolve_or_raw(raw) if raw.startswith("\\") else {
                "path": raw, "path_raw": raw, "path_resolved": False,
            }
            results.append({
                "type": "registry_key",
                "key": pk.get("Key"),
                "last_write": pk.get("LastWrite"),
                "value_name": pk.get("Name"),
                "data_type": pk.get("Type"),
                "data": raw,
                **path_info,
            })

        self._results = results
        return results

    # ---------------------------------------------------------------- helpers

    def _collect_hives(self) -> list[dict[str, Any]]:
        try:
            from volatility3.plugins.windows.registry import hivelist
            return self._safe_plugin(hivelist.HiveList)
        except ImportError:
            return []

    def _collect_userassist(self) -> list[dict[str, Any]]:
        try:
            from volatility3.plugins.windows.registry import userassist
            return self._safe_plugin(userassist.UserAssist)
        except ImportError:
            return []

    def _collect_shimcache(self) -> list[dict[str, Any]]:
        # shimcache may live in different places across vol3 versions
        for mod_path in (
            "volatility3.plugins.windows.registry.shimcache",
            "volatility3.plugins.windows.shimcache",
        ):
            try:
                import importlib
                mod = importlib.import_module(mod_path)
                cls = getattr(mod, "ShimCache", None) or getattr(mod, "Shimcache", None)
                if cls:
                    return self._safe_plugin(cls)
            except (ImportError, AttributeError):
                continue
        return []

    def _collect_printkeys(self) -> list[dict[str, Any]]:
        try:
            from volatility3.plugins.windows.registry import printkey
        except ImportError:
            return []

        rows: list[dict[str, Any]] = []
        for key in _AUTORUN_KEYS:
            rows.extend(
                self._safe_plugin(
                    printkey.PrintKey,
                    {"plugins.PrintKey.key": key},
                )
            )
        return rows
