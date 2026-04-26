"""
Network artifact extractor.

Collects TCP/UDP connections and listening sockets from both
the active connection table (netstat) and pool-tag scan (netscan).
Results are deduplicated by (protocol, local, remote) tuple.
"""
from __future__ import annotations

import logging
from typing import Any

from .base import ArtifactExtractor

logger = logging.getLogger(__name__)


class NetworkExtractor(ArtifactExtractor):
    name = "network"
    description = "Active and recently closed network connections and sockets"

    def run(self) -> list[dict[str, Any]]:
        rows = self._collect_connections()
        seen: set[tuple[str, str, int, str, int]] = set()
        results: list[dict[str, Any]] = []

        for row in rows:
            proto = row.get("Proto") or row.get("Protocol") or ""
            local_addr = row.get("LocalAddr") or row.get("Local Address") or ""
            local_port = row.get("LocalPort") or row.get("Local Port") or 0
            remote_addr = row.get("ForeignAddr") or row.get("Remote Address") or ""
            remote_port = row.get("ForeignPort") or row.get("Remote Port") or 0
            state = row.get("State") or ""
            pid = row.get("PID") or row.get("Owner PID")
            owner = row.get("Owner") or row.get("ImageFileName") or ""
            create_time = row.get("Created") or row.get("CreateTime")
            offset = row.get("Offset") or row.get("Offset(V)")

            key = (proto, str(local_addr), int(local_port if local_port else 0),
                   str(remote_addr), int(remote_port if remote_port else 0))
            if key in seen:
                continue
            seen.add(key)

            results.append({
                "protocol": proto,
                "local_addr": local_addr,
                "local_port": local_port,
                "remote_addr": remote_addr,
                "remote_port": remote_port,
                "state": state,
                "pid": pid,
                "process_name": owner,
                "create_time": create_time,
                "offset": offset,
            })

        self._results = results
        return results

    # ---------------------------------------------------------------- helpers

    def _collect_connections(self) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []

        # Primary: netstat (active connection table — most reliable)
        try:
            from volatility3.plugins.windows import netstat
            rows.extend(self._safe_plugin(netstat.NetStat))
        except ImportError:
            pass

        # Secondary: netscan (pool-tag scan — finds closed connections too)
        try:
            from volatility3.plugins.windows import netscan
            rows.extend(self._safe_plugin(netscan.NetScan))
        except ImportError:
            pass

        # Linux fallback
        if not rows:
            try:
                from volatility3.plugins.linux import sockstat
                rows.extend(self._safe_plugin(sockstat.Sockstat))
            except ImportError:
                pass

        return rows
