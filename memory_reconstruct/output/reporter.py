"""
HTML + JSON report generator.

Produces a single self-contained HTML file (all CSS and JS inline) that a
forensic examiner can open without an internet connection.  Also writes a
master summary JSON file.
"""
from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from memory_reconstruct.core.image_loader import ImageInfo
from memory_reconstruct.config import AnalysisConfig

logger = logging.getLogger(__name__)


class Reporter:
    def __init__(
        self,
        config: AnalysisConfig,
        image_info: ImageInfo,
        artifact_results: dict[str, list[dict[str, Any]]],
        recon_status: dict[str, Any],
    ) -> None:
        self.config = config
        self.image_info = image_info
        self.artifact_results = artifact_results
        self.recon_status = recon_status

    def generate(self) -> Path:
        """Write the HTML report; return its path."""
        self.config.reports_dir().mkdir(parents=True, exist_ok=True)
        html_path = self.config.reports_dir() / "report.html"
        summary_path = self.config.reports_dir() / "summary.json"

        html = self._build_html()
        html_path.write_text(html, encoding="utf-8")

        summary = self._build_summary()
        with summary_path.open("w", encoding="utf-8") as fh:
            json.dump(summary, fh, indent=2, default=str)

        logger.info("Report written to %s", html_path)
        return html_path

    # ---------------------------------------------------------------- summary

    def _build_summary(self) -> dict[str, Any]:
        return {
            "case_id": self.config.case_id,
            "examiner": self.config.examiner,
            "generated": datetime.now(timezone.utc).isoformat(),
            "image": {
                "path": str(self.image_info.path),
                "sha256": self.image_info.sha256,
                "size_bytes": self.image_info.size,
                "format": self.image_info.fmt.name,
            },
            "artifact_counts": {
                module: len(rows)
                for module, rows in self.artifact_results.items()
            },
            "reconstruction": self.recon_status,
            "notes": self.config.notes,
        }

    # ------------------------------------------------------------------ HTML

    def _build_html(self) -> str:
        tabs = [
            ("overview", "Overview"),
            ("processes", "Processes"),
            ("network", "Network"),
            ("registry", "Registry"),
            ("files", "Files"),
            ("kernel", "Kernel"),
            ("timeline", "Timeline"),
            ("reconstruction", "Reconstruction"),
        ]

        tab_buttons = "\n".join(
            f'<button class="tab-btn" onclick="showTab(\'{tid}\')" id="btn-{tid}">'
            f"{label}</button>"
            for tid, label in tabs
        )

        tab_panels = (
            self._overview_panel()
            + self._table_panel("processes", "Processes", [
                "pid", "ppid", "name", "path", "cmdline",
                "create_time", "session_id", "injection_detected",
            ])
            + self._table_panel("network", "Network Connections", [
                "protocol", "local_addr", "local_port",
                "remote_addr", "remote_port", "state",
                "process_name", "create_time",
            ])
            + self._table_panel("registry", "Registry Artifacts", [
                "type", "key", "value_name", "data", "path", "last_write",
            ])
            + self._table_panel("files", "File Objects", [
                "path", "size", "access", "dumped", "dump_sha256",
            ])
            + self._table_panel("kernel", "Kernel Artifacts", [
                "type", "name", "base", "size", "path", "suspicious",
            ])
            + self._timeline_panel()
            + self._reconstruction_panel()
        )

        return _HTML_TEMPLATE.format(
            case_id=_esc(self.config.case_id),
            examiner=_esc(self.config.examiner),
            generated=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            image_path=_esc(str(self.image_info.path)),
            image_sha256=self.image_info.sha256,
            image_size=f"{self.image_info.size:,}",
            image_format=self.image_info.fmt.name,
            notes=_esc(self.config.notes or "—"),
            tab_buttons=tab_buttons,
            tab_panels=tab_panels,
        )

    def _overview_panel(self) -> str:
        stats = "\n".join(
            f'<div class="stat"><div class="stat-num">'
            f'{len(self.artifact_results.get(m, []))}</div>'
            f'<div class="stat-lbl">{label}</div></div>'
            for m, label in [
                ("processes", "Processes"),
                ("network", "Connections"),
                ("files", "File Objects"),
                ("registry", "Registry Hits"),
                ("kernel", "Kernel Modules"),
                ("timeline", "Timeline Events"),
            ]
        )
        return (
            f'<div id="tab-overview" class="tab-panel">'
            f'<div class="stat-grid">{stats}</div>'
            f'<div class="card" style="margin-top:16px">'
            f'<b>Reconstruction:</b> {_esc(str(self.recon_status))}'
            f'</div></div>'
        )

    def _table_panel(self, module: str, title: str, columns: list[str]) -> str:
        rows = self.artifact_results.get(module, [])
        if not rows:
            body = '<tr><td colspan="100" style="text-align:center;color:#999">No data</td></tr>'
        else:
            body = "\n".join(
                "<tr>" + "".join(
                    f"<td>{_esc(str(row.get(col, '')))}</td>"
                    for col in columns
                ) + "</tr>"
                for row in rows[:5000]  # cap at 5000 rows in HTML
            )

        headers = "".join(f"<th>{_esc(c)}</th>" for c in columns)
        return (
            f'<div id="tab-{module}" class="tab-panel" style="display:none">'
            f'<p style="color:#666;font-size:.85em">'
            f'Showing up to 5,000 of {len(rows):,} records.</p>'
            f'<div class="table-wrap"><table>'
            f"<thead><tr>{headers}</tr></thead>"
            f"<tbody>{body}</tbody>"
            f"</table></div></div>"
        )

    def _timeline_panel(self) -> str:
        rows = self.artifact_results.get("timeline", [])
        headers = "timestamp|type|subject|detail|source".split("|")
        if not rows:
            body = '<tr><td colspan="5" style="text-align:center;color:#999">No timeline data</td></tr>'
        else:
            body = "\n".join(
                "<tr>" + "".join(
                    f"<td>{_esc(str(r.get(c, '')))}</td>"
                    for c in headers
                ) + "</tr>"
                for r in rows[:10000]
            )
        hdr = "".join(f"<th>{_esc(h)}</th>" for h in headers)
        return (
            f'<div id="tab-timeline" class="tab-panel" style="display:none">'
            f'<div class="table-wrap"><table>'
            f"<thead><tr>{hdr}</tr></thead>"
            f"<tbody>{body}</tbody>"
            f"</table></div></div>"
        )

    def _reconstruction_panel(self) -> str:
        content = json.dumps(self.recon_status, indent=2, default=str)
        return (
            f'<div id="tab-reconstruction" class="tab-panel" style="display:none">'
            f'<pre style="background:#1e1e1e;color:#d4d4d4;padding:16px;'
            f'border-radius:4px;overflow:auto">{_esc(content)}</pre>'
            f"</div>"
        )


# ------------------------------------------------------------------ utilities

def _esc(s: str) -> str:
    """Minimal HTML escaping."""
    return (
        s.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


# ------------------------------------------------------------------ template

_HTML_TEMPLATE = """\
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>DFIR Memory Analysis — {case_id}</title>
<style>
*{{box-sizing:border-box;margin:0;padding:0}}
body{{font-family:'Segoe UI',system-ui,sans-serif;background:#f0f2f5;color:#222}}
header{{background:#0d1117;color:#fff;padding:16px 24px}}
header h1{{font-size:1.3em;font-weight:600}}
header .meta{{font-size:.8em;color:#8b949e;margin-top:4px}}
.toolbar{{background:#161b22;padding:8px 16px;display:flex;gap:6px;flex-wrap:wrap}}
.tab-btn{{background:transparent;border:1px solid #30363d;color:#c9d1d9;
  padding:5px 12px;border-radius:4px;cursor:pointer;font-size:.85em}}
.tab-btn.active,.tab-btn:hover{{background:#21262d;color:#fff}}
.content{{padding:16px}}
.tab-panel{{display:block}}
.stat-grid{{display:grid;grid-template-columns:repeat(auto-fill,minmax(140px,1fr));gap:10px}}
.stat{{background:#fff;border-radius:6px;padding:14px;text-align:center;
  box-shadow:0 1px 3px rgba(0,0,0,.08)}}
.stat-num{{font-size:2em;font-weight:700;color:#0969da}}
.stat-lbl{{font-size:.8em;color:#57606a;margin-top:2px}}
.card{{background:#fff;border-radius:6px;padding:14px;box-shadow:0 1px 3px rgba(0,0,0,.08)}}
.info-grid{{display:grid;grid-template-columns:max-content 1fr;gap:4px 16px;font-size:.9em}}
.info-grid .k{{color:#57606a;font-weight:500}}
.table-wrap{{overflow-x:auto}}
table{{width:100%;border-collapse:collapse;background:#fff;
  border-radius:6px;overflow:hidden;font-size:.82em}}
th{{background:#0d1117;color:#fff;padding:7px 10px;text-align:left;white-space:nowrap}}
td{{padding:5px 10px;border-bottom:1px solid #eaecef;word-break:break-all}}
tr:hover td{{background:#f6f8fa}}
.badge{{padding:1px 6px;border-radius:3px;font-size:.75em;font-weight:600}}
.danger{{background:#ffebe9;color:#cf222e}}
.warn{{background:#fff8c5;color:#9a6700}}
</style>
</head>
<body>
<header>
  <h1>DFIR Memory Analysis Report</h1>
  <div class="meta">
    Case: <b>{case_id}</b> &nbsp;|&nbsp;
    Examiner: <b>{examiner}</b> &nbsp;|&nbsp;
    Generated: {generated}
  </div>
</header>
<div class="toolbar">
  {tab_buttons}
</div>
<div class="content">
  <div class="card" style="margin-bottom:14px">
    <div class="info-grid">
      <span class="k">Image Path</span><span>{image_path}</span>
      <span class="k">SHA-256</span><span style="font-family:monospace">{image_sha256}</span>
      <span class="k">Size</span><span>{image_size} bytes ({image_format})</span>
      <span class="k">Notes</span><span>{notes}</span>
    </div>
  </div>
  {tab_panels}
</div>
<script>
function showTab(id){{
  document.querySelectorAll('.tab-panel').forEach(p=>p.style.display='none');
  document.querySelectorAll('.tab-btn').forEach(b=>b.classList.remove('active'));
  document.getElementById('tab-'+id).style.display='block';
  document.getElementById('btn-'+id).classList.add('active');
}}
showTab('overview');
</script>
</body>
</html>
"""
