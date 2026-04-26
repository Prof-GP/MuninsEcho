"""
Evidence packager.

Walks the entire output directory, computes SHA-256 of every file, and writes
an evidence_manifest.json with chain-of-custody fields.

Optionally creates a ZIP archive of the whole output tree.
"""
from __future__ import annotations

import hashlib
import json
import logging
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from memory_reconstruct.config import AnalysisConfig
from memory_reconstruct.core.image_loader import ImageInfo

logger = logging.getLogger(__name__)


class Packager:
    def __init__(self, config: AnalysisConfig, image_info: ImageInfo) -> None:
        self.config = config
        self.image_info = image_info

    def package(self, create_zip: bool = False) -> Path:
        """
        Hash all output files and write evidence_manifest.json.
        Returns the manifest path.
        """
        output_dir = self.config.output_dir
        entries: list[dict[str, Any]] = []

        for file_path in sorted(output_dir.rglob("*")):
            if not file_path.is_file():
                continue
            if file_path.name == "evidence_manifest.json":
                continue

            rel = file_path.relative_to(output_dir)
            try:
                sha = _sha256(file_path)
                size = file_path.stat().st_size
            except OSError as exc:
                logger.warning("Cannot hash %s: %s", file_path, exc)
                continue

            entries.append({
                "path": str(rel).replace("\\", "/"),
                "sha256": sha,
                "size_bytes": size,
            })

        manifest: dict[str, Any] = {
            "case_id": self.config.case_id,
            "examiner": self.config.examiner,
            "created": datetime.now(timezone.utc).isoformat(),
            "tool": "memory-reconstruct v1.0.0",
            "source_image": {
                "path": str(self.image_info.path),
                "sha256": self.image_info.sha256,
                "size_bytes": self.image_info.size,
                "format": self.image_info.fmt.name,
            },
            "files": entries,
            "file_count": len(entries),
        }

        manifest_path = output_dir / "evidence_manifest.json"
        with manifest_path.open("w", encoding="utf-8") as fh:
            json.dump(manifest, fh, indent=2)

        logger.info("Evidence manifest: %d files hashed → %s", len(entries), manifest_path)

        if create_zip:
            self._create_zip(output_dir, entries)

        return manifest_path

    def verify(self) -> list[str]:
        """
        Re-verify all file hashes against the manifest.
        Returns a list of error strings (empty = all OK).
        """
        manifest_path = self.config.output_dir / "evidence_manifest.json"
        if not manifest_path.exists():
            return ["evidence_manifest.json not found"]

        with manifest_path.open(encoding="utf-8") as fh:
            manifest = json.load(fh)

        errors: list[str] = []
        for entry in manifest.get("files", []):
            file_path = self.config.output_dir / entry["path"]
            if not file_path.exists():
                errors.append(f"MISSING: {entry['path']}")
                continue
            actual = _sha256(file_path)
            if actual != entry["sha256"]:
                errors.append(
                    f"HASH MISMATCH: {entry['path']} "
                    f"expected={entry['sha256']} actual={actual}"
                )

        return errors

    def _create_zip(self, output_dir: Path, entries: list[dict[str, Any]]) -> Path:
        zip_path = output_dir.parent / f"{output_dir.name}.zip"
        with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
            for entry in entries:
                file_path = output_dir / entry["path"]
                zf.write(file_path, entry["path"])
        logger.info("Evidence ZIP: %s", zip_path)
        return zip_path


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(4 * 1024 * 1024):
            h.update(chunk)
    return h.hexdigest()
