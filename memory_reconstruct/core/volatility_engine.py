"""
Volatility3 engine wrapper.

Written against the actual Volatility3 source, not guessed API:
  - framework/plugins/__init__.py  construct_plugin()
  - framework/renderers/__init__.py  TreeGrid.populate() / .visit() / .columns / .values()
  - framework/renderers/format_hints.py  Hex, HexBytes, MultiTypeData

Plugin construction follows the same pattern as the vol3 CLI:
  1. automagic.run(all_available, ctx, plugin_class, base_config_path)
  2. plugin_class.unsatisfied(ctx, plugin_config_path)  → must be {}
  3. plugin_class(ctx, plugin_config_path)
  4. plugin.run()  → TreeGrid
  5. grid.populate(visitor, accumulator)  → rows collected via visitor
"""
from __future__ import annotations

import datetime
import logging
from typing import Any, Callable, List, Optional, Protocol

logger = logging.getLogger(__name__)

_BASE_CONFIG = "plugins"


class _PluginClass(Protocol):
    """Structural type for a Volatility3 plugin class (not an instance)."""
    __name__: str

    def unsatisfied(self, context: Any, config_path: str) -> dict[str, Any]: ...

    def __call__(self, context: Any, config_path: str) -> Any: ...


class VolatilityEngine:
    """Single Volatility3 context bound to one memory image URI."""

    def __init__(self, image_uri: str) -> None:
        self._uri = image_uri
        self._initialized = False

    # ------------------------------------------------------------------ setup

    def initialize(self) -> None:
        """Set up the Volatility3 framework. Call once before run_plugin()."""
        if self._initialized:
            return

        import volatility3.framework
        from volatility3.framework import constants

        volatility3.framework.require_interface_version(2, 0, 0)
        constants.PARALLELISM = constants.Parallelism.Off
        self._initialized = True
        logger.debug("Volatility3 engine initialised: %s", self._uri)

    # --------------------------------------------------------------- public API

    def run_plugin(
        self,
        plugin_class: _PluginClass,
        extra_config: Optional[dict[str, Any]] = None,
        progress_callback: Optional[Callable[[float, str], None]] = None,
        file_handler: Optional[type] = None,
    ) -> list[dict[str, Any]]:
        """
        Run a Volatility3 plugin and return rows as plain dicts.

        Column names are preserved as-is from the plugin (e.g. "PID", "ImageFileName").
        file_handler: optional FileHandlerInterface subclass for plugins that write files (e.g. DumpFiles).
        Returns [] on any failure; the error is logged at WARNING level.
        """
        if not self._initialized:
            raise RuntimeError("Call initialize() before run_plugin()")
        try:
            return self._run(plugin_class, extra_config, progress_callback, file_handler)
        except Exception as exc:
            logger.warning("Plugin %s failed: %s", plugin_class.__name__, exc, exc_info=True)
            return []

    def detect_os(self) -> str:
        """Best-effort OS detection. Returns 'windows', 'linux', or 'unknown'."""
        if not self._initialized:
            raise RuntimeError("Call initialize() first")

        try:
            from volatility3.plugins.windows import info as win_info
            rows = self.run_plugin(win_info.Info)
            if rows:
                return "windows"
        except Exception:
            pass

        try:
            from volatility3.plugins.linux import pslist as lx_pslist
            rows = self.run_plugin(lx_pslist.PsList)
            if rows:
                return "linux"
        except Exception:
            pass

        return "unknown"

    # ---------------------------------------------------------------- internals

    def _run(
        self,
        plugin_class: _PluginClass,
        extra_config: Optional[dict[str, Any]],
        progress_callback: Optional[Callable[[float, str], None]],
        file_handler: Optional[type] = None,
    ) -> list[dict[str, Any]]:
        from volatility3.framework import automagic, contexts
        from volatility3.framework.interfaces.configuration import path_join

        ctx = contexts.Context()
        ctx.config["automagic.LayerStacker.single_location"] = self._uri

        if extra_config:
            for key, val in extra_config.items():
                ctx.config[key] = val

        # plugin_config_path mirrors what construct_plugin() uses:
        # base="plugins"  →  plugin path="plugins.<ClassName>"
        plugin_config_path = path_join(_BASE_CONFIG, plugin_class.__name__)

        # Run ALL available automagics — matches vol3 CLI behaviour.
        # Passing only choose_automagic() drops KernelPDBScanner which is
        # required to resolve the symbol table name.
        available = automagic.available(ctx)
        cb = progress_callback if progress_callback is not None else _noop
        automagic_errors = automagic.run(
            available, ctx, plugin_class, _BASE_CONFIG, progress_callback=cb
        )

        # Verify requirements before construction
        unsatisfied = plugin_class.unsatisfied(ctx, plugin_config_path)
        if unsatisfied:
            for err in automagic_errors:
                logger.debug(
                    "automagic error for %s: %s",
                    plugin_class.__name__,
                    "".join(err.format_exception_only()).strip(),
                )
            logger.warning(
                "%s: unsatisfied requirements: %s",
                plugin_class.__name__,
                list(unsatisfied),
            )
            return []

        plugin_obj = plugin_class(ctx, plugin_config_path)
        if file_handler is not None:
            plugin_obj.set_open_method(file_handler)
        grid = plugin_obj.run()
        return _grid_to_rows(grid)


# ------------------------------------------------------------------ helpers

def _noop(*_: Any, **__: Any) -> None:
    pass


def _grid_to_rows(grid: Any) -> list[dict[str, Any]]:
    """
    Convert a Volatility3 TreeGrid to a list of plain Python dicts.

    Uses grid.populate() with a visitor (the documented API) and preserves
    original column names from grid.columns (not the sanitized namedtuple keys).
    """
    if grid is None:
        return []

    rows: list[dict[str, Any]] = []
    columns = list(grid.columns)   # list of Column(name, type) namedtuples

    def _visitor(node: Any, accumulator: list[dict[str, Any]]) -> list[dict[str, Any]]:
        # grid.values(node) returns the raw list of typed values in column order
        raw_values: list[Any] = grid.values(node)
        entry: dict[str, Any] = {}
        for col, val in zip(columns, raw_values):
            entry[col.name] = _convert(val)
        accumulator.append(entry)
        return accumulator

    try:
        grid.populate(_visitor, rows, fail_on_errors=False)
    except Exception as exc:
        logger.debug("TreeGrid.populate error: %s", exc)

    return rows


def _convert(val: Any) -> Any:
    """
    Normalise Volatility3-typed values to JSON-serialisable Python natives.

    Type mapping (from format_hints.py and renderers/__init__.py):
      BaseAbsentValue  → None
      format_hints.Hex        (int subclass)   → "0x..." string
      format_hints.HexBytes   (bytes subclass) → hex string
      format_hints.MultiTypeData (bytes subclass) → decoded string
      datetime.datetime        → ISO-8601 string
      bool, int, float, str    → unchanged
      everything else          → str()
    """
    try:
        from volatility3.framework.interfaces.renderers import BaseAbsentValue
        from volatility3.framework.renderers.format_hints import (
            Hex, HexBytes, MultiTypeData,
        )

        if val is None:
            return None

        if isinstance(val, BaseAbsentValue):
            return None

        # Hex is an int subclass — check before plain int
        if isinstance(val, Hex):
            return hex(int(val))

        # HexBytes and MultiTypeData are bytes subclasses — check before plain bytes
        if isinstance(val, HexBytes):
            return bytes(val).hex()

        if isinstance(val, MultiTypeData):
            try:
                return bytes(val).decode(val.encoding, errors="replace").split("\x00")[0]
            except Exception:
                return bytes(val).hex()

        if isinstance(val, datetime.datetime):
            return val.isoformat()

        if isinstance(val, bytes):
            return val.hex()

        if isinstance(val, (bool, int, float, str)):
            return val

        return str(val)

    except Exception:
        return str(val) if val is not None else None
