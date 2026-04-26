"""
Kernel artifact extractor.

Collects:
  - Loaded kernel modules (drivers)
  - Pool-tag driver scan (finds hidden drivers)
  - SSDT hooks (rootkit detection)
  - Kernel callbacks (process/image/registry notify routines)
  - IDT entries
"""
from __future__ import annotations

import logging
from typing import Any

from .base import ArtifactExtractor

logger = logging.getLogger(__name__)

# Known-good Microsoft module name prefixes — anything else is flagged
_MS_PREFIXES = {
    "ntoskrnl", "hal", "win32k", "nt", "ndis", "tcpip", "http", "ci",
    "cng", "ksecdd", "wdf", "wdfldr", "pci", "acpi", "storport",
}


class KernelExtractor(ArtifactExtractor):
    name = "kernel"
    description = "Kernel modules, hidden drivers, SSDT hooks, callbacks"

    def run(self) -> list[dict[str, Any]]:
        modules = self._collect_modules()
        hidden = self._collect_driverscan(modules)
        ssdt = self._collect_ssdt()
        callbacks = self._collect_callbacks()

        results: list[dict[str, Any]] = []

        for row in modules:
            raw = row.get("File output") or row.get("Name") or ""
            path_raw = row.get("FullPath") or row.get("FilePath") or raw
            path_info = self.resolver.resolve_or_raw(path_raw) if path_raw else {
                "path": raw, "path_raw": raw, "path_resolved": False,
            }
            name_lower = (row.get("Name") or "").lower().rstrip(".sys")
            suspicious = not any(name_lower.startswith(p) for p in _MS_PREFIXES)

            results.append({
                "type": "module",
                "name": row.get("Name"),
                "base": row.get("Base") or row.get("Offset"),
                "size": row.get("Size"),
                "suspicious": suspicious,
                **path_info,
            })

        for row in hidden:
            raw = row.get("Name") or ""
            path_info = self.resolver.resolve_or_raw(raw) if raw.startswith("\\") else {
                "path": raw, "path_raw": raw, "path_resolved": False,
            }
            results.append({
                "type": "hidden_driver",
                "name": row.get("Name"),
                "base": row.get("Offset(V)") or row.get("Base"),
                "size": row.get("Size"),
                "suspicious": True,
                **path_info,
            })

        for row in ssdt:
            results.append({
                "type": "ssdt_entry",
                "index": row.get("Index"),
                "function": row.get("Symbol") or row.get("Function"),
                "handler": row.get("Address"),
                "module": row.get("Module"),
                "hooked": row.get("isHooked") or self._is_ssdt_hooked(row),
            })

        for row in callbacks:
            raw = row.get("Module") or ""
            results.append({
                "type": "callback",
                "callback_type": row.get("Type"),
                "function": row.get("Function") or row.get("Callback"),
                "module": raw,
                "offset": row.get("Offset"),
                "suspicious": raw.lower() not in _known_good_drivers(),
            })

        self._results = results
        return results

    # ---------------------------------------------------------------- helpers

    def _collect_modules(self) -> list[dict[str, Any]]:
        try:
            from volatility3.plugins.windows import modules
            return self._safe_plugin(modules.Modules)
        except ImportError:
            return []

    def _collect_driverscan(self, known: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Return drivers found by pool scan that are NOT in the module list."""
        try:
            from volatility3.plugins.windows import driverscan
            all_drivers = self._safe_plugin(driverscan.DriverScan)
        except ImportError:
            return []

        known_bases = {r.get("Base") or r.get("Offset") for r in known}
        return [
            r for r in all_drivers
            if (r.get("Offset(V)") or r.get("Base")) not in known_bases
        ]

    def _collect_ssdt(self) -> list[dict[str, Any]]:
        try:
            from volatility3.plugins.windows import ssdt
            return self._safe_plugin(ssdt.SSDT)
        except ImportError:
            return []

    def _collect_callbacks(self) -> list[dict[str, Any]]:
        for mod_path in (
            "volatility3.plugins.windows.callbacks",
            "volatility3.plugins.windows.registry.callbacks",
        ):
            try:
                import importlib
                mod = importlib.import_module(mod_path)
                cls = getattr(mod, "Callbacks", None)
                if cls:
                    return self._safe_plugin(cls)
            except (ImportError, AttributeError):
                continue
        return []

    @staticmethod
    def _is_ssdt_hooked(row: dict[str, Any]) -> bool:
        module = str(row.get("Module") or "").lower()
        return module not in ("ntoskrnl.exe", "win32k.sys", "")


def _known_good_drivers() -> set[str]:
    return {
        "ntoskrnl.exe", "hal.dll", "win32k.sys", "ndis.sys",
        "tcpip.sys", "http.sys", "ci.dll", "cng.sys", "ksecdd.sys",
    }
