"""Abstract base class shared by all artifact extraction modules."""
from __future__ import annotations

import json
import logging
from abc import ABC, abstractmethod
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from memory_reconstruct.config import AnalysisConfig
    from memory_reconstruct.core.volatility_engine import VolatilityEngine, _PluginClass
    from memory_reconstruct.utils.path_resolver import PathResolver

logger = logging.getLogger(__name__)


class ArtifactExtractor(ABC):
    """
    Base for every artifact module (processes, network, registry, …).

    Contract
    --------
    • run()  – executes Volatility3 plugins, populates self._results
    • dump() – serialises self._results to JSON in the output directory

    Errors inside run() must be caught internally; the module logs the failure
    and returns whatever it managed to collect so other modules keep running.
    """

    name: str = "unknown"
    description: str = ""

    def __init__(
        self,
        engine: "VolatilityEngine",
        config: "AnalysisConfig",
        resolver: "PathResolver",
    ) -> None:
        self.engine = engine
        self.config = config
        self.resolver = resolver
        self._results: list[dict[str, Any]] = []
        self._errors: list[str] = []

    # ----------------------------------------------------------------- public

    @abstractmethod
    def run(self) -> list[dict[str, Any]]:
        """Run all relevant plugins; return structured records."""
        ...

    def dump(self, output_dir: Path) -> Path:
        """Write results to <output_dir>/<name>.json and return the path."""
        output_dir.mkdir(parents=True, exist_ok=True)
        out_path = output_dir / f"{self.name}.json"
        payload: dict[str, Any] = {
            "module": self.name,
            "description": self.description,
            "count": len(self._results),
            "errors": self._errors,
            "results": self._results,
        }
        with out_path.open("w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, default=str)
        logger.debug("Wrote %d records to %s", len(self._results), out_path)
        return out_path

    # --------------------------------------------------------------- helpers

    def _safe_plugin(
        self,
        plugin_class: "_PluginClass",
        extra_config: dict[str, Any] | None = None,
        file_handler: type | None = None,
    ) -> list[dict[str, Any]]:
        """Run a Volatility3 plugin; catch and log all errors."""
        try:
            return self.engine.run_plugin(plugin_class, extra_config, file_handler=file_handler)
        except Exception as exc:
            msg = f"{plugin_class.__name__}: {exc}"
            self._errors.append(msg)
            logger.warning(msg, exc_info=True)
            return []

    def _resolve_path_fields(
        self,
        record: dict[str, Any],
        *field_names: str,
    ) -> dict[str, Any]:
        """
        For each field_name in record, attempt Win32 path resolution in-place.
        Adds '<field>_raw' and '<field>_resolved' sibling keys.
        """
        for field in field_names:
            raw = record.get(field)
            if raw and isinstance(raw, str):
                resolved, ok = self.resolver.resolve(raw)
                record[field] = resolved
                record[f"{field}_raw"] = raw
                record[f"{field}_resolved"] = ok
        return record
