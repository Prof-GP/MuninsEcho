"""Runtime configuration dataclass for one analysis run."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


@dataclass
class AnalysisConfig:
    """Complete configuration for one analysis run."""

    image_path: Path
    output_dir: Path

    # Volatility3 OS profile (e.g. "Win10x64_19041"); None = auto-detect
    profile: Optional[str] = None

    # Artifact modules to run; ["all"] means every available module
    modules: list[str] = field(default_factory=lambda: ["all"])

    # Enable credential extraction (hashdump / lsadump) — explicit opt-in
    extract_credentials: bool = False

    # Attempt partial disk image reconstruction from cached sectors
    attempt_reconstruction: bool = True

    # Output formats to produce
    formats: list[str] = field(default_factory=lambda: ["json", "html"])

    # Dump extracted file contents to output_dir/dumps/filesystem/
    dump_files: bool = True

    # Per-file size cap for dumps; None = unlimited
    max_dump_size: Optional[int] = 100 * 1024 * 1024  # 100 MB

    # Chain-of-custody metadata
    case_id: str = "CASE-001"
    examiner: str = "Unknown"
    notes: str = ""

    # ------------------------------------------------------------------ paths

    def artifacts_dir(self) -> Path:
        return self.output_dir / "artifacts"

    def dumps_dir(self) -> Path:
        return self.output_dir / "dumps"

    def filesystem_dump_dir(self) -> Path:
        return self.dumps_dir() / "filesystem"

    def reconstruction_dir(self) -> Path:
        return self.output_dir / "reconstruction"

    def reports_dir(self) -> Path:
        return self.output_dir / "reports"

    def credentials_dir(self) -> Path:
        return self.output_dir / "credentials"

    def ensure_dirs(self) -> None:
        """Create all output directories."""
        for d in (
            self.artifacts_dir(),
            self.dumps_dir(),
            self.filesystem_dump_dir(),
            self.reconstruction_dir(),
            self.reports_dir(),
        ):
            d.mkdir(parents=True, exist_ok=True)
        if self.extract_credentials:
            self.credentials_dir().mkdir(parents=True, exist_ok=True)
