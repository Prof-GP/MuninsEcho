"""
Analysis orchestrator.

Coordinates the full pipeline:
  1. Load and validate the memory image
  2. Initialise the Volatility3 engine
  3. Build the Win32 path resolver from object namespace symlinks
  4. Run each artifact module (independently — one failure doesn't stop others)
  5. Run the timeline aggregator
  6. Run the disk reconstruction pipeline
  7. Generate the HTML + JSON report
  8. Write the evidence manifest (SHA-256 of every output file)
"""
from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from memory_reconstruct.config import AnalysisConfig
from memory_reconstruct.core.image_loader import ImageInfo, load_image
from memory_reconstruct.core.volatility_engine import VolatilityEngine
from memory_reconstruct.utils.path_resolver import PathResolver

logger = logging.getLogger(__name__)


@dataclass
class AnalysisResult:
    image_info: ImageInfo
    os_detected: str
    artifact_results: dict[str, list[dict[str, Any]]]
    reconstruction: dict[str, Any]
    manifest_path: Optional[Path]
    errors: list[str] = field(default_factory=list)
    elapsed_seconds: float = 0.0


class Orchestrator:
    """Runs a complete memory-image analysis according to an AnalysisConfig."""

    def __init__(self, config: AnalysisConfig) -> None:
        self.config = config

    def run(self, progress: Any = None) -> AnalysisResult:
        """
        Execute the full pipeline.

        progress: optional callback.  Accepts either:
          - a simple callable(step: str, pct: float)
          - a MuninMonitor (or any object with the richer callback protocol)
        """
        t0 = time.monotonic()
        cfg = self.config
        cfg.ensure_dirs()
        errors: list[str] = []

        # -------------------------------------------------------------- 1. image
        _call(progress, "on_module_start", "image_load")
        _report(progress, "Loading image", 2)
        image_info = load_image(cfg.image_path)
        _call(progress, "set_image_info", image_info.sha256, image_info.size)
        _call(progress, "on_module_done", "image_load", 1)
        logger.info(
            "Image loaded: %s  format=%s  size=%d  sha256=%s",
            image_info.path, image_info.fmt.name, image_info.size, image_info.sha256,
        )

        # -------------------------------------------------------------- 2. vol3
        _report(progress, "Initialising Volatility3", 5)
        engine = VolatilityEngine(image_info.vol3_uri)
        engine.initialize()

        # -------------------------------------------------------------- 3. OS
        _call(progress, "on_module_start", "os_detect")
        _report(progress, "Detecting OS", 8)
        os_detected = engine.detect_os()
        _call(progress, "set_os", os_detected)   # also marks os_detect DONE
        logger.info("OS detected: %s", os_detected)

        # -------------------------------------------------------------- 4. paths
        _call(progress, "on_module_start", "drive_paths")
        _report(progress, "Resolving drive paths", 10)
        resolver = PathResolver()
        symlinks = _get_symlinks(engine)
        resolver.load_from_symlinks(symlinks)
        _call(progress, "set_drive_map", resolver._map)  # also marks drive_paths DONE
        logger.info("Drive map: %s", resolver._map)

        # -------------------------------------------------------------- 5. artifacts
        artifact_results: dict[str, list[dict[str, Any]]] = {}
        modules_to_run = _select_modules(cfg.modules)
        total = len(modules_to_run)
        selected_names = {n for n, _ in modules_to_run}

        # Mark artifact modules not selected as skipped up front
        _all_artifact_names = ["processes", "network", "registry", "files", "credentials", "kernel"]
        for mn in _all_artifact_names:
            if mn not in selected_names:
                _call(progress, "on_module_skip", mn, "not selected")

        for idx, (module_name, module_class) in enumerate(modules_to_run):
            pct = 10 + int(idx / total * 55)
            _report(progress, f"Extracting: {module_name}", pct)

            kwargs: dict[str, Any] = {}
            if module_name == "credentials":
                if not cfg.extract_credentials:
                    logger.info("Skipping credentials module (not enabled)")
                    _call(progress, "on_module_skip", "credentials", "--credentials flag not set")
                    continue
                kwargs["password"] = getattr(cfg, "_cred_password", "")

            _call(progress, "on_module_start", module_name)
            extractor = module_class(engine, cfg, resolver, **kwargs)
            try:
                results = extractor.run()
                extractor.dump(cfg.artifacts_dir())
                artifact_results[module_name] = results
                _call(progress, "on_module_done", module_name, len(results))
                logger.info("%s: %d records", module_name, len(results))
            except Exception as exc:
                msg = f"{module_name} failed: {exc}"
                errors.append(msg)
                logger.error(msg, exc_info=True)
                artifact_results[module_name] = []
                _call(progress, "on_module_error", module_name, str(exc)[:120])

        # -------------------------------------------------------------- 6. timeline
        _call(progress, "on_module_start", "timeline")
        _report(progress, "Building timeline", 66)
        from memory_reconstruct.artifacts.timeline import TimelineExtractor
        tl = TimelineExtractor(engine, cfg, resolver)
        try:
            tl_results = tl.run()
            tl.dump(cfg.artifacts_dir())
            artifact_results["timeline"] = tl_results
            _call(progress, "on_module_done", "timeline", len(tl_results))
        except Exception as exc:
            errors.append(f"timeline: {exc}")
            artifact_results["timeline"] = []
            _call(progress, "on_module_error", "timeline", str(exc)[:120])

        # -------------------------------------------------------------- 7. reconstruction
        recon_status: dict[str, Any] = {"attempted": False}
        if cfg.attempt_reconstruction:
            _call(progress, "on_module_start", "reconstruct")
            _report(progress, "Scanning for NTFS structures", 70)
            recon_status = _run_reconstruction(cfg, image_info, artifact_results)
            if "error" in recon_status:
                _call(progress, "on_module_error", "reconstruct", recon_status["error"][:120])
            else:
                mft  = recon_status.get("mft_entries_found", 0)
                byt  = recon_status.get("bytes_recovered", 0)
                img  = recon_status.get("image_path", "")
                _call(progress, "on_recon_update", mft, byt,
                      f"image -> {img}" if img else "complete")
                _call(progress, "on_module_done", "reconstruct", mft)
        else:
            _call(progress, "on_module_skip", "reconstruct", "--no-reconstruct flag")

        # -------------------------------------------------------------- 8. report
        _call(progress, "on_module_start", "report")
        _report(progress, "Generating report", 90)
        from memory_reconstruct.output.reporter import Reporter
        reporter = Reporter(cfg, image_info, artifact_results, recon_status)
        reporter.generate()
        _call(progress, "on_module_done", "report", 1)

        # -------------------------------------------------------------- 9. manifest
        _call(progress, "on_module_start", "manifest")
        _report(progress, "Writing evidence manifest", 95)
        from memory_reconstruct.output.packager import Packager
        packager = Packager(cfg, image_info)
        manifest_path = packager.package()
        _call(progress, "on_module_done", "manifest", 1)

        _report(progress, "Done", 100)
        elapsed = time.monotonic() - t0

        return AnalysisResult(
            image_info=image_info,
            os_detected=os_detected,
            artifact_results=artifact_results,
            reconstruction=recon_status,
            manifest_path=manifest_path,
            errors=errors,
            elapsed_seconds=elapsed,
        )


# ------------------------------------------------------------------ helpers

def _report(cb: Any, step: str, pct: float) -> None:
    """Simple (step, pct) progress — works for both MuninMonitor and plain callbacks."""
    if cb:
        try:
            cb(step, pct)
        except Exception:
            pass


def _call(cb: Any, method: str, *args: Any) -> None:
    """Call a named method on cb if it exists (rich monitor protocol)."""
    if cb is None:
        return
    try:
        fn = getattr(cb, method, None)
        if fn is not None:
            fn(*args)
    except Exception:
        pass


def _get_symlinks(engine: VolatilityEngine) -> list[dict[str, Any]]:
    try:
        from volatility3.plugins.windows import symlinkscan
        return engine.run_plugin(symlinkscan.SymlinkScan)
    except Exception as exc:
        logger.debug("symlinkscan failed: %s", exc)
        return []


def _select_modules(requested: list[str]) -> list[tuple[str, type]]:
    """Return (name, class) pairs for the requested modules."""
    from memory_reconstruct.artifacts.processes import ProcessExtractor
    from memory_reconstruct.artifacts.network import NetworkExtractor
    from memory_reconstruct.artifacts.registry import RegistryExtractor
    from memory_reconstruct.artifacts.files import FileExtractor
    from memory_reconstruct.artifacts.credentials import CredentialExtractor
    from memory_reconstruct.artifacts.kernel import KernelExtractor

    all_modules: list[tuple[str, type]] = [
        ("processes", ProcessExtractor),
        ("network", NetworkExtractor),
        ("registry", RegistryExtractor),
        ("files", FileExtractor),
        ("credentials", CredentialExtractor),
        ("kernel", KernelExtractor),
    ]

    if "all" in requested:
        return all_modules
    return [(n, c) for n, c in all_modules if n in requested]


def _run_reconstruction(
    cfg: AnalysisConfig,
    image_info: ImageInfo,
    artifact_results: dict[str, list[dict[str, Any]]],
) -> dict[str, Any]:
    status: dict[str, Any] = {"attempted": True}
    try:
        from memory_reconstruct.reconstruction.cache_walker import scan
        from memory_reconstruct.reconstruction.sector_carver import build_sector_map
        from memory_reconstruct.reconstruction.image_builder import (
            build_image,
            extract_files_from_mft,
        )

        scan_result = scan(cfg.image_path)
        sector_map = build_sector_map(scan_result, cfg.image_path)

        disk_size = 0
        if scan_result.boot_sectors:
            disk_size = scan_result.boot_sectors[0].disk_size

        img_path, manifest_path = build_image(
            sector_map, cfg.reconstruction_dir(), disk_size
        )

        mft_files = extract_files_from_mft(
            scan_result.mft_entries,
            cfg.reconstruction_dir(),
        )

        status.update({
            "boot_sectors_found": len(scan_result.boot_sectors),
            "mft_entries_found": len(scan_result.mft_entries),
            "indx_blocks_found": len(scan_result.indx_blocks),
            "sectors_in_map": len(sector_map),
            "bytes_recovered": sector_map.total_bytes_mapped,
            "estimated_disk_size": disk_size,
            "coverage_pct": (
                round(sector_map.total_bytes_mapped / disk_size * 100, 2)
                if disk_size else 0
            ),
            "image_path": str(img_path),
            "manifest_path": str(manifest_path),
            "mft_files_extracted": len(mft_files),
            "mount_instructions": (
                "Linux: sudo losetup -r /dev/loop0 disk.img && "
                "sudo mount -o ro,noload /dev/loop0 /mnt/evidence  |  "
                "Windows: Arsenal Image Mounter or FTK Imager"
            ),
        })

    except Exception as exc:
        logger.error("Reconstruction failed: %s", exc, exc_info=True)
        status["error"] = str(exc)

    return status
