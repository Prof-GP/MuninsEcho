"""
File artifact extractor.

Collects:
  - Open file objects from the kernel (filescan)
  - Dumps high-value file contents in one DumpFiles pass using an extension filter
  - Preserves original Win32 paths in the dump directory layout
"""
from __future__ import annotations

import hashlib
import io
import logging
import re
from pathlib import Path
from typing import Any, Type

from .base import ArtifactExtractor

logger = logging.getLogger(__name__)

_HIGH_VALUE_EXT_RE = (
    r"(?i)\.(exe|dll|sys|ps1|bat|cmd|lnk|pf|evtx|reg|xml"
    r"|docx|xlsx|pdf|zip|7z|rar|log|txt)$"
)


class FileExtractor(ArtifactExtractor):
    name = "files"
    description = "Open file handles, file scan, and extracted file contents"

    def run(self) -> list[dict[str, Any]]:
        scan_rows = self._collect_filescan()
        results: list[dict[str, Any]] = []

        for row in scan_rows:
            raw_path = (
                row.get("Name")
                or row.get("FileName")
                or row.get("File")
                or ""
            )
            path_info = self.resolver.resolve_or_raw(raw_path) if raw_path else {
                "path": raw_path, "path_raw": raw_path, "path_resolved": False,
            }

            record: dict[str, Any] = {
                "offset": row.get("Offset(V)") or row.get("Offset"),
                "pointers": row.get("#Ptr"),
                "handles": row.get("#Hnd"),
                "access": row.get("Access"),
                "size": row.get("Size"),
                "dumped": False,
                "dump_path": None,
                "dump_sha256": None,
                **path_info,
            }
            results.append(record)

        if self.config.dump_files:
            self._dump_files(results)

        self._results = results
        return results

    # ---------------------------------------------------------------- helpers

    def _collect_filescan(self) -> list[dict[str, Any]]:
        try:
            from volatility3.plugins.windows import filescan
            return self._safe_plugin(filescan.FileScan)
        except ImportError:
            return []

    def _dump_files(self, records: list[dict[str, Any]]) -> None:
        """
        Dump high-value files via one DumpFiles run with an extension filter.
        Updates records in-place with dump_path and dump_sha256.

        DumpFiles scans all processes and shared cache maps.  We pass a regex
        filter so it only processes high-value extensions, then correlate
        results back to our filescan records via the _FILE_OBJECT virtual address.
        """
        try:
            from volatility3.plugins.windows import dumpfiles
        except ImportError:
            logger.warning("dumpfiles plugin not available; skipping file extraction")
            return

        dump_base = self.config.filesystem_dump_dir()
        dump_base.mkdir(parents=True, exist_ok=True)

        handler_class = _make_file_handler(dump_base)

        rows = self._safe_plugin(
            dumpfiles.DumpFiles,
            {"plugins.DumpFiles.filter": _HIGH_VALUE_EXT_RE},
            file_handler=handler_class,
        )

        # Build an offset → (relative dump path, sha256) lookup from the results.
        # DumpFiles outputs one row per cache type (dat/img/vacb) per file.
        # FileObject column = _FILE_OBJECT virtual address = filescan Offset(V).
        offset_to_dump: dict[str, tuple[str, str]] = {}
        for row in rows:
            result = str(row.get("Result") or "")
            if not result or "Error" in result:
                continue
            fobj = row.get("FileObject")
            if fobj is None:
                continue
            # FileObject is already converted to a hex string by _convert()
            fobj_key = str(fobj).lower().lstrip("0x").lstrip("0") or "0"
            dump_p = dump_base / result
            if dump_p.exists():
                try:
                    rel = str(dump_p.relative_to(self.config.output_dir))
                    offset_to_dump[fobj_key] = (rel, _sha256(dump_p))
                except ValueError:
                    pass

        for record in records:
            raw_off = record.get("offset")
            if raw_off is None:
                continue
            try:
                norm_key = hex(int(raw_off, 16) if isinstance(raw_off, str) else int(raw_off))
                norm_key = norm_key.lstrip("0x").lstrip("0") or "0"
            except (ValueError, TypeError):
                continue
            if norm_key in offset_to_dump:
                dump_path, sha256 = offset_to_dump[norm_key]
                record["dumped"] = True
                record["dump_path"] = dump_path
                record["dump_sha256"] = sha256


# ------------------------------------------------------------------ helpers

def _make_file_handler(output_dir: Path) -> Type[Any]:
    """
    Return a FileHandlerInterface subclass that writes buffered content to
    output_dir when close() is called.  Follows the same pattern as
    vol3's CLIMemFileHandler (io.BytesIO + FileHandlerInterface MRO).
    """
    from volatility3.framework.interfaces.plugins import FileHandlerInterface

    class MemFileHandler(io.BytesIO, FileHandlerInterface):  # type: ignore[misc]
        def __init__(self, filename: str) -> None:
            io.BytesIO.__init__(self)
            FileHandlerInterface.__init__(self, filename)

        def close(self) -> None:
            if self.closed:
                return
            self.seek(0)
            data = self.read()
            if data:
                out = output_dir / self.preferred_filename
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_bytes(data)
            io.BytesIO.close(self)

    return MemFileHandler


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()
