"""
Munin's Echo — banner renderer.

Munin (Old Norse: 'memory') is one of Odin's two ravens, sent each dawn to
fly across the world and return bearing knowledge.  A fitting namesake for a
tool that reads what memory holds.
"""
from __future__ import annotations

from rich.columns import Columns
from rich.panel import Panel
from rich.text import Text
from rich.console import Console, Group
from rich import box


_RAVEN = (
    "       ._.                              \n"
    "     ._   _.                            \n"
    " .___       _.                          \n"
    " '____       |                          \n"
    "      |       _____.                    \n"
    "      |             _.                  \n"
    "      |               __.               \n"
    "      '                  _.             \n"
    "       |                   _.           \n"
    "       '                     .          \n"
    "        '                     .         \n"
    "         '                     .        \n"
    "          '_                    ___.    \n"
    "            '_                      __. \n"
    "              |      ____             ' \n"
    "             .      |    '____       |  \n"
    "          .__        __.      '_     |  \n"
    "        ._              .       '_    _.\n"
    "      ._                 __.      '___ |\n"
    "      |                    |          ''\n"
    "     .                      .           \n"
    "      '_______________________.         \n"
)

_TITLE = "M U N I N ' S   E C H O"
_SUBTITLE = "DFIR Memory Forensics & Artifact Extraction"
_TAGLINE = '"What memory holds, the raven knows."'
_VERSION = "v1.0.0"


def render_banner() -> Panel:
    """Return the full Munin's Echo banner as a Rich renderable."""

    raven_text = Text(_RAVEN, style="bold dark_orange")

    title = Text()
    title.append("\n")
    title.append(_TITLE + "\n", style="bold bright_white")
    title.append("─" * len(_TITLE) + "\n", style="dim white")
    title.append(_SUBTITLE + "\n", style="bold cyan")
    title.append(_VERSION + "\n", style="dim cyan")
    title.append("\n")
    title.append(_TAGLINE + "\n", style="italic dim white")

    content = Columns(
        [raven_text, title],
        expand=False,
        padding=(0, 4),
    )

    return Panel(
        content,
        box=box.DOUBLE_EDGE,
        border_style="bold dark_orange",
        padding=(0, 2),
    )


def print_banner(console: Console | None = None) -> None:
    """Print the banner to the console (or stdout if None)."""
    c = console or Console()
    c.print(render_banner())
