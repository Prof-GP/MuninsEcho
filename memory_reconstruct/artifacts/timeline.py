"""
Unified forensic timeline.

Reads completed artifact JSON files and aggregates every timestamped event
into a single sorted timeline.  Must be run after all other extractors have
called dump().
"""
from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from .base import ArtifactExtractor

logger = logging.getLogger(__name__)

# Mapping: module_name -> list of (json_field, human_readable_event_type)
_TIMESTAMP_MAP: dict[str, list[tuple[str, str]]] = {
    "processes": [
        ("create_time", "Process Created"),
        ("exit_time", "Process Exited"),
    ],
    "network": [
        ("create_time", "Network Connection"),
    ],
    "files": [
        ("create_time", "File Created"),
        ("modify_time", "File Modified"),
        ("access_time", "File Accessed"),
        ("change_time", "MFT Record Changed"),
    ],
    "registry": [
        ("last_write", "Registry Key Written"),
        ("last_updated", "UserAssist Entry Updated"),
        ("last_modified", "ShimCache Entry Modified"),
    ],
    "kernel": [],
}


class TimelineExtractor(ArtifactExtractor):
    name = "timeline"
    description = "Unified forensic timeline across all artifact sources"

    def run(self) -> list[dict[str, Any]]:
        artifacts_dir = self.config.artifacts_dir()
        events: list[dict[str, Any]] = []

        for module, ts_fields in _TIMESTAMP_MAP.items():
            artifact_file = artifacts_dir / f"{module}.json"
            if not artifact_file.exists():
                continue

            try:
                with artifact_file.open(encoding="utf-8") as fh:
                    data = json.load(fh)
            except Exception as exc:
                self._errors.append(f"Read {module}.json: {exc}")
                continue

            for record in data.get("results", []):
                for field, event_type in ts_fields:
                    ts = record.get(field)
                    if not ts or ts in ("N/A", "0", None, ""):
                        continue
                    events.append({
                        "timestamp": str(ts),
                        "type": event_type,
                        "subject": _subject_for(module, record),
                        "detail": _detail_for(module, record),
                        "source": module,
                    })

        events.sort(key=lambda e: e.get("timestamp") or "")
        self._results = events
        return events


# ------------------------------------------------------------------ helpers

def _subject_for(module: str, record: dict[str, Any]) -> str:
    if module == "processes":
        return f"PID {record.get('pid')} {record.get('name', '')}"
    if module == "network":
        return (
            f"{record.get('protocol','')} "
            f"{record.get('local_addr','')}:{record.get('local_port','')} -> "
            f"{record.get('remote_addr','')}:{record.get('remote_port','')}"
        )
    if module == "files":
        return record.get("path") or record.get("path_raw") or ""
    if module == "registry":
        return record.get("key") or record.get("entry") or record.get("path") or ""
    return ""


def _detail_for(module: str, record: dict[str, Any]) -> str:
    if module == "processes":
        return record.get("cmdline") or ""
    if module == "network":
        return f"state={record.get('state','')} pid={record.get('pid','')}"
    if module == "files":
        return f"size={record.get('size','')}"
    if module == "registry":
        return str(record.get("data") or record.get("value_name") or "")
    return ""
