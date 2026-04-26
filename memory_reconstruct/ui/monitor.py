"""
Munin's Echo — live terminal status monitor.

Displays a continuously-updating panel showing:
  - Tool banner
  - Image metadata (path, hash, OS)
  - Per-module pipeline status (pending / running / done / error)
  - Reconstruction statistics
  - Overall progress bar + elapsed time
  - Current operation description

Usage
-----
    with MuninMonitor(config, image_info) as mon:
        orchestrator.run(callbacks=mon)
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional

from rich import box
from rich.columns import Columns
from rich.console import Console, Group
from rich.live import Live
from rich.panel import Panel
from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.console import RenderableType
from rich.table import Table
from rich.text import Text

from .banner import render_banner


# ------------------------------------------------------------------ state types

class State(str, Enum):
    PENDING  = "pending"
    RUNNING  = "running"
    DONE     = "done"
    ERROR    = "error"
    SKIPPED  = "skipped"


_STATE_ICON = {
    State.PENDING: ("[dim]○[/dim]",         "dim"),
    State.RUNNING: ("[bold yellow]◉[/bold yellow]", "bold yellow"),
    State.DONE:    ("[bold green]✓[/bold green]",   "bold green"),
    State.ERROR:   ("[bold red]✗[/bold red]",       "bold red"),
    State.SKIPPED: ("[dim]–[/dim]",         "dim"),
}

_MODULE_LABELS = {
    "image_load":   "Load image",
    "os_detect":    "Detect OS",
    "drive_paths":  "Resolve drive paths",
    "processes":    "Processes",
    "network":      "Network",
    "registry":     "Registry",
    "files":        "File objects",
    "credentials":  "Credentials",
    "kernel":       "Kernel modules",
    "timeline":     "Timeline",
    "reconstruct":  "Disk reconstruction",
    "report":       "Generate report",
    "manifest":     "Evidence manifest",
}

_PIPELINE_ORDER = [
    "image_load", "os_detect", "drive_paths",
    "processes", "network", "registry", "files",
    "credentials", "kernel", "timeline",
    "reconstruct", "report", "manifest",
]


@dataclass
class ModuleStatus:
    name: str
    state: State = State.PENDING
    count: int = 0
    detail: str = ""
    elapsed: float = 0.0
    _started_at: float = field(default=0.0, repr=False)


# ------------------------------------------------------------------ monitor

class MuninMonitor:
    """
    Live terminal status monitor.

    Implements the callback protocol expected by the orchestrator:
        on_phase(step, pct)
        on_module_start(name)
        on_module_done(name, count, errors)
        on_module_error(name, error)
        on_recon_update(mft_count, bytes_found, detail)

    Also callable as a simple (step, pct) progress callback for compatibility
    with code that uses the old-style single callback.
    """

    def __init__(
        self,
        case_id: str = "",
        image_path: str = "",
        image_hash: str = "",
        image_size: int = 0,
        examiner: str = "",
        console: Optional[Console] = None,
    ) -> None:
        self._case_id    = case_id
        self._image_path = image_path
        self._image_hash = image_hash
        self._image_size = image_size
        self._examiner   = examiner
        self._console    = console or Console()

        self._modules: dict[str, ModuleStatus] = {
            name: ModuleStatus(name=name) for name in _PIPELINE_ORDER
        }
        self._current_op  = "Initialising…"
        self._pct: float  = 0.0
        self._os_detected = ""
        self._drive_map: dict[str, str] = {}

        # Reconstruction live stats
        self._recon_mft    = 0
        self._recon_bytes  = 0
        self._recon_detail = ""

        self._start_time: float = time.monotonic()
        self._live: Optional[Live] = None

        # Rich progress bar (used in the footer)
        self._progress = Progress(
            SpinnerColumn(style="bold dark_orange"),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(bar_width=40, style="dark_orange", complete_style="bold bright_white"),
            TextColumn("[bold bright_white]{task.percentage:>5.1f}%"),
            TimeElapsedColumn(),
            console=self._console,
            transient=False,
        )
        self._task_id = self._progress.add_task("Analysing…", total=100)

    # ---------------------------------------------------------------- context

    def __enter__(self) -> "MuninMonitor":
        self._start_time = time.monotonic()
        self._console.print(render_banner())
        self._live = Live(
            self._render(),
            console=self._console,
            refresh_per_second=4,
            screen=False,
            vertical_overflow="crop",
        )
        self._live.__enter__()
        return self

    def __exit__(self, *args: Any) -> None:
        if self._live:
            # Final refresh showing all-done state
            self._live.update(self._render())
            self._live.__exit__(*args)

    # ---------------------------------------------------------------- callbacks

    def __call__(self, step: str, pct: float) -> None:
        """Simple (step, pct) callback — compatible with old orchestrator API."""
        self.on_phase(step, pct)

    def on_phase(self, step: str, pct: float) -> None:
        self._current_op = step
        self._pct = pct
        self._progress.update(self._task_id, completed=pct, description=step)
        self._refresh()

    def on_module_start(self, name: str) -> None:
        if name in self._modules:
            self._modules[name].state = State.RUNNING
            self._modules[name]._started_at = time.monotonic()
        self._refresh()

    def on_module_done(self, name: str, count: int, errors: list[str] | None = None) -> None:
        if name in self._modules:
            m = self._modules[name]
            m.state  = State.DONE
            m.count  = count
            m.elapsed = time.monotonic() - (m._started_at or self._start_time)
            if errors:
                m.detail = f"{len(errors)} warning(s)"
        self._refresh()

    def on_module_error(self, name: str, error: str) -> None:
        if name in self._modules:
            m = self._modules[name]
            m.state  = State.ERROR
            m.detail = error[:60]
            m.elapsed = time.monotonic() - (m._started_at or self._start_time)
        self._refresh()

    def on_module_skip(self, name: str, reason: str = "") -> None:
        if name in self._modules:
            self._modules[name].state  = State.SKIPPED
            self._modules[name].detail = reason
        self._refresh()

    def set_os(self, os_name: str) -> None:
        self._os_detected = os_name
        if "os_detect" in self._modules:
            m = self._modules["os_detect"]
            m.state  = State.DONE
            m.detail = os_name
        self._refresh()

    def set_drive_map(self, drive_map: dict[str, str]) -> None:
        self._drive_map = drive_map
        if "drive_paths" in self._modules:
            m = self._modules["drive_paths"]
            m.state  = State.DONE
            m.count  = len(drive_map)
            m.detail = "  ".join(f"{v}→{k.split('Volume')[-1]}" for k, v in drive_map.items())[:50]
        self._refresh()

    def set_image_info(self, image_hash: str = "", image_size: int = 0) -> None:
        self._image_hash = image_hash
        self._image_size = image_size
        self._refresh()

    def on_recon_update(self, mft_count: int = 0, bytes_found: int = 0, detail: str = "") -> None:
        self._recon_mft    = mft_count
        self._recon_bytes  = bytes_found
        self._recon_detail = detail
        self._refresh()

    # ----------------------------------------------------------------- render

    def _refresh(self) -> None:
        if self._live:
            self._live.update(self._render())

    def _render(self) -> Group:
        return Group(
            self._render_image_info(),
            self._render_pipeline(),
            self._render_reconstruction(),
            self._render_footer(),
        )

    def _render_image_info(self) -> Panel:
        grid = Table.grid(padding=(0, 2))
        grid.add_column(style="dim")
        grid.add_column(style="bold bright_white")
        grid.add_column(style="dim")
        grid.add_column(style="bold bright_white")

        short_hash = self._image_hash[:16] + "…" if self._image_hash else "—"
        size_str   = f"{self._image_size / 1024**3:.2f} GB" if self._image_size else "—"
        os_str     = self._os_detected or "detecting…"

        grid.add_row("Case",     self._case_id or "—",
                     "Examiner", self._examiner or "—")
        grid.add_row("Image",    self._image_path or "—",
                     "Size",     size_str)
        grid.add_row("SHA-256",  short_hash,
                     "OS",       os_str)

        return Panel(grid, title="[bold cyan]Image[/bold cyan]",
                     border_style="cyan", box=box.SIMPLE_HEAD, padding=(0, 1))

    def _render_pipeline(self) -> Panel:
        table = Table(
            box=box.SIMPLE_HEAVY,
            show_header=True,
            header_style="bold dim white",
            padding=(0, 1),
            expand=True,
        )
        table.add_column("",       width=3,  no_wrap=True)
        table.add_column("Module", min_width=22, style="bold white")
        table.add_column("Records", justify="right", min_width=8)
        table.add_column("Time",   justify="right", min_width=7, style="dim")
        table.add_column("Detail", style="dim")

        for name in _PIPELINE_ORDER:
            m = self._modules.get(name)
            if m is None:
                continue

            icon_markup, _style = _STATE_ICON[m.state]
            label  = _MODULE_LABELS.get(name, name)
            detail_str: Text | str = ""
            label_styled: Text | str = ""

            if m.state == State.PENDING:
                count_str  = ""
                time_str   = ""
                detail_str = ""
                label_styled = Text(label, style="dim")
            elif m.state == State.RUNNING:
                count_str  = "…"
                time_str   = ""
                detail_str = Text("running", style="bold yellow")
                label_styled = Text(label, style="bold yellow")
            elif m.state == State.DONE:
                count_str  = f"{m.count:,}" if m.count else "—"
                time_str   = f"{m.elapsed:.1f}s"
                detail_str = Text(m.detail, style="dim green") if m.detail else ""
                label_styled = Text(label, style="bold green")
            elif m.state == State.ERROR:
                count_str  = "—"
                time_str   = f"{m.elapsed:.1f}s" if m.elapsed else ""
                detail_str = Text(m.detail, style="bold red")
                label_styled = Text(label, style="bold red")
            else:  # SKIPPED
                count_str  = ""
                time_str   = ""
                detail_str = Text(m.detail or "skipped", style="dim")
                label_styled = Text(label, style="dim")

            table.add_row(
                Text.from_markup(icon_markup),
                label_styled,
                count_str,
                time_str,
                detail_str,
            )

        return Panel(
            table,
            title="[bold bright_white]Analysis Pipeline[/bold bright_white]",
            border_style="bright_white",
            box=box.ROUNDED,
            padding=(0, 1),
        )

    def _render_reconstruction(self) -> Panel:
        recon_m = self._modules.get("reconstruct")
        body: RenderableType

        if recon_m and recon_m.state == State.PENDING:
            body = Text("Waiting for artifact extraction to complete…", style="dim")
        elif recon_m and recon_m.state == State.SKIPPED:
            body = Text("Reconstruction skipped (--no-reconstruct).", style="dim")
        else:
            grid = Table.grid(padding=(0, 3))
            grid.add_column(style="dim")
            grid.add_column(style="bold bright_white")
            grid.add_column(style="dim")
            grid.add_column(style="bold bright_white")

            mft_str   = f"{self._recon_mft:,}"   if self._recon_mft   else "scanning…"
            bytes_str = f"{self._recon_bytes / 1024**2:.1f} MB" if self._recon_bytes else "0 MB"

            grid.add_row(
                "MFT entries",  mft_str,
                "Bytes recovered", bytes_str,
            )
            if self._recon_detail:
                grid.add_row("Status", Text(self._recon_detail, style="italic dim"), "", "")

            body = grid

        return Panel(
            body,
            title="[bold dark_orange]Disk Reconstruction[/bold dark_orange]",
            border_style="dark_orange",
            box=box.ROUNDED,
            padding=(0, 1),
        )

    def _render_footer(self) -> Panel:
        elapsed  = time.monotonic() - self._start_time
        minutes  = int(elapsed) // 60
        seconds  = int(elapsed) % 60
        time_str = f"{minutes:02d}:{seconds:02d}"

        op_text = Text()
        op_text.append("  Current: ", style="dim")
        op_text.append(self._current_op, style="bold bright_white")
        op_text.append(f"   Elapsed: {time_str}", style="dim cyan")

        return Panel(
            Group(self._progress, op_text),
            box=box.SIMPLE_HEAD,
            border_style="dim",
            padding=(0, 1),
        )
