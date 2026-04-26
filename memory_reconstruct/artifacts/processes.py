"""
Process artifact extractor.

Collects: process list, command lines, loaded DLLs, open handles,
and code-injection indicators (malfind).
"""
from __future__ import annotations

import logging
from typing import Any

from .base import ArtifactExtractor

logger = logging.getLogger(__name__)


class ProcessExtractor(ArtifactExtractor):
    name = "processes"
    description = "Running processes, command lines, DLLs, handles, and injection indicators"

    def run(self) -> list[dict[str, Any]]:
        procs = self._collect_pslist()
        cmdlines = self._collect_cmdlines()
        dlls = self._collect_dlls()
        malfind = self._collect_malfind()

        # Index cmdlines and DLLs by PID for O(1) merge
        cmd_by_pid: dict[int, str] = {
            r["PID"]: r.get("Args", "") or ""
            for r in cmdlines
            if r.get("PID") is not None
        }
        dlls_by_pid: dict[int, list[dict[str, Any]]] = {}
        for r in dlls:
            pid = r.get("PID")
            if pid is not None:
                dlls_by_pid.setdefault(pid, []).append({
                    "base": r.get("Base"),
                    "size": r.get("Size"),
                    **self.resolver.resolve_or_raw(r.get("Path") or r.get("Name")),
                })

        malfind_pids: set[int] = {
            int(r["PID"]) for r in malfind
            if r.get("PID") is not None
        }

        results: list[dict[str, Any]] = []
        for row in procs:
            pid = row.get("PID")
            image = row.get("ImageFileName") or row.get("Name") or ""
            path_raw = row.get("ImagePathName") or ""

            path_info = self.resolver.resolve_or_raw(path_raw) if path_raw else {
                "path": image,
                "path_raw": image,
                "path_resolved": False,
            }

            record: dict[str, Any] = {
                "pid": pid,
                "ppid": row.get("PPID") or row.get("ParentPID"),
                "name": image,
                "offset": row.get("Offset(V)") or row.get("Offset"),
                "session_id": row.get("SessionId"),
                "wow64": row.get("Wow64"),
                "create_time": row.get("CreateTime"),
                "exit_time": row.get("ExitTime"),
                "cmdline": cmd_by_pid.get(pid, "") if pid is not None else "",
                "dlls": dlls_by_pid.get(pid, []) if pid is not None else [],
                "injection_detected": pid in malfind_pids,
                **path_info,
            }
            results.append(record)

        # Append malfind details as a sub-list on the relevant process records
        self._attach_malfind(results, malfind)

        self._results = results
        return results

    # ---------------------------------------------------------------- helpers

    def _collect_pslist(self) -> list[dict[str, Any]]:
        try:
            from volatility3.plugins.windows import pslist
            return self._safe_plugin(pslist.PsList)
        except ImportError:
            pass
        try:
            from volatility3.plugins.linux import pslist as lx
            return self._safe_plugin(lx.PsList)
        except ImportError:
            return []

    def _collect_cmdlines(self) -> list[dict[str, Any]]:
        try:
            from volatility3.plugins.windows import cmdline
            return self._safe_plugin(cmdline.CmdLine)
        except ImportError:
            return []

    def _collect_dlls(self) -> list[dict[str, Any]]:
        try:
            from volatility3.plugins.windows import dlllist
            return self._safe_plugin(dlllist.DllList)
        except ImportError:
            return []

    def _collect_malfind(self) -> list[dict[str, Any]]:
        try:
            from volatility3.plugins.windows.malware import malfind
            return self._safe_plugin(malfind.Malfind)
        except ImportError:
            try:
                from volatility3.plugins.windows import malfind
                return self._safe_plugin(malfind.Malfind)
            except ImportError:
                return []

    def _attach_malfind(
        self,
        results: list[dict[str, Any]],
        malfind_rows: list[dict[str, Any]],
    ) -> None:
        pid_index = {r["pid"]: r for r in results if r.get("pid") is not None}
        for hit in malfind_rows:
            pid = hit.get("PID")
            if pid is not None and pid in pid_index:
                proc = pid_index[pid]
                proc.setdefault("malfind_hits", []).append({
                    "start_va": hit.get("Start VPN"),
                    "end_va": hit.get("End VPN"),
                    "tag": hit.get("Tag"),
                    "protection": hit.get("Protection"),
                    "hexdump": hit.get("Hexdump"),
                    "disasm": hit.get("Disasm"),
                })
