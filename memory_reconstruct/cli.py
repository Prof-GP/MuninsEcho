"""
Command-line interface.

Commands
--------
  analyze        Full analysis of a memory image
  verify         Re-verify SHA-256 hashes in an evidence manifest
  decrypt-creds  Decrypt an encrypted credentials file
  list-profiles  Detect OS and print compatible Volatility3 profile hints
"""
from __future__ import annotations

import json
import logging
import sys
from pathlib import Path

import warnings
warnings.filterwarnings("ignore", category=FutureWarning, module="volatility3")

import click
from rich.console import Console
from rich.logging import RichHandler
from rich.table import Table

console = Console()


def _setup_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.WARNING
    logging.basicConfig(
        level=level,
        format="%(message)s",
        handlers=[RichHandler(console=console, rich_tracebacks=True)],
    )
    # Suppress noisy third-party loggers unless verbose
    if not verbose:
        for name in ("volatility3", "urllib3"):
            logging.getLogger(name).setLevel(logging.ERROR)


# ============================================================= main group =====

@click.group(context_settings={"help_option_names": ["-h", "--help"]})
def main() -> None:
    """DFIR Memory Reconstruction and Artifact Extraction Tool."""


# ============================================================== analyze =======

@main.command()
@click.argument(
    "image",
    type=click.Path(exists=True, dir_okay=False, readable=True, path_type=Path),
)
@click.argument(
    "output",
    type=click.Path(path_type=Path),
)
@click.option(
    "--profile", "-p",
    default=None,
    help="Volatility3 OS profile hint (e.g. Win10x64_19041). Auto-detected if omitted.",
)
@click.option(
    "--modules", "-m",
    default="all",
    show_default=True,
    help="Comma-separated list of modules to run (processes,network,registry,files,credentials,kernel) or 'all'.",
)
@click.option(
    "--credentials",
    is_flag=True,
    default=False,
    help="Enable credential extraction (hashdump, lsadump). Output is AES-256 encrypted.",
)
@click.option(
    "--no-reconstruct",
    is_flag=True,
    default=False,
    help="Skip the disk image reconstruction pipeline.",
)
@click.option(
    "--no-dump-files",
    is_flag=True,
    default=False,
    help="Skip dumping extracted file contents.",
)
@click.option(
    "--case-id",
    default="CASE-001",
    show_default=True,
    help="Case identifier for report metadata.",
)
@click.option(
    "--examiner",
    default="Unknown",
    show_default=True,
    help="Examiner name for report metadata.",
)
@click.option(
    "--notes",
    default="",
    help="Free-text notes appended to the report.",
)
@click.option(
    "--zip",
    "create_zip",
    is_flag=True,
    default=False,
    help="Package output directory into a ZIP archive after analysis.",
)
@click.option("--verbose", "-v", is_flag=True, default=False)
def analyze(
    image: Path,
    output: Path,
    profile: str | None,
    modules: str,
    credentials: bool,
    no_reconstruct: bool,
    no_dump_files: bool,
    case_id: str,
    examiner: str,
    notes: str,
    create_zip: bool,
    verbose: bool,
) -> None:
    """Analyse a memory image and extract forensic artifacts.

    IMAGE   Path to the memory dump (.dmp, .mem, .raw, .lime, etc.)

    OUTPUT  Directory to write results (created if it does not exist)
    """
    _setup_logging(verbose)

    from memory_reconstruct.config import AnalysisConfig
    from memory_reconstruct.core.orchestrator import Orchestrator

    module_list = [m.strip() for m in modules.split(",")]

    cfg = AnalysisConfig(
        image_path=image,
        output_dir=output,
        profile=profile,
        modules=module_list,
        extract_credentials=credentials,
        attempt_reconstruction=not no_reconstruct,
        dump_files=not no_dump_files,
        case_id=case_id,
        examiner=examiner,
        notes=notes,
    )

    if credentials:
        password = click.prompt(
            "Credential encryption password",
            hide_input=True,
            confirmation_prompt=True,
        )
        cfg._cred_password = password  # type: ignore[attr-defined]

    from memory_reconstruct.ui.monitor import MuninMonitor

    mon = MuninMonitor(
        case_id=case_id,
        image_path=str(image),
        examiner=examiner,
        console=console,
    )

    orchestrator = Orchestrator(cfg)
    with mon:
        try:
            result = orchestrator.run(progress=mon)
        except Exception as exc:
            console.print(f"[bold red]Analysis failed:[/bold red] {exc}")
            if verbose:
                console.print_exception()
            sys.exit(1)

    if create_zip and result.manifest_path:
        from memory_reconstruct.output.packager import Packager
        pkgr = Packager(cfg, result.image_info)
        pkgr.package(create_zip=True)

    _print_summary(result)


# ============================================================== verify ========

@main.command()
@click.argument(
    "case_dir",
    type=click.Path(exists=True, file_okay=False, path_type=Path),
)
@click.option("--verbose", "-v", is_flag=True, default=False)
def verify(case_dir: Path, verbose: bool) -> None:
    """Re-verify SHA-256 hashes in an evidence manifest.

    CASE_DIR  Directory produced by a previous 'analyze' run.
    """
    _setup_logging(verbose)
    manifest = case_dir / "evidence_manifest.json"
    if not manifest.exists():
        console.print(f"[red]evidence_manifest.json not found in {case_dir}[/red]")
        sys.exit(1)

    from memory_reconstruct.config import AnalysisConfig
    from memory_reconstruct.core.image_loader import ImageInfo, ImageFormat
    from memory_reconstruct.output.packager import Packager

    # Minimal stubs so Packager.verify() can work without a full config
    cfg = AnalysisConfig(image_path=Path("."), output_dir=case_dir)

    with manifest.open() as fh:
        m = json.load(fh)

    image_info = ImageInfo(
        path=Path(m["source_image"]["path"]),
        fmt=ImageFormat[m["source_image"]["format"]],
        size=m["source_image"]["size_bytes"],
        sha256=m["source_image"]["sha256"],
        vol3_uri="",
    )
    pkgr = Packager(cfg, image_info)
    errors = pkgr.verify()

    if not errors:
        console.print("[bold green]All hashes verified — evidence intact.[/bold green]")
    else:
        console.print(f"[bold red]{len(errors)} integrity error(s):[/bold red]")
        for e in errors:
            console.print(f"  [red]{e}[/red]")
        sys.exit(1)


# ============================================================ decrypt-creds ===

@main.command("decrypt-creds")
@click.argument(
    "enc_file",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
)
@click.option(
    "--output", "-o",
    type=click.Path(path_type=Path),
    default=None,
    help="Write decrypted JSON to this file (default: print to stdout).",
)
def decrypt_creds(enc_file: Path, output: Path | None) -> None:
    """Decrypt an encrypted credentials file (credentials.enc)."""
    from memory_reconstruct.artifacts.credentials import decrypt_credentials

    password = click.prompt("Decryption password", hide_input=True)
    try:
        data = decrypt_credentials(enc_file, password)
    except ValueError as exc:
        console.print(f"[red]Decryption failed (wrong password?): {exc}[/red]")
        sys.exit(1)

    payload = json.dumps(data, indent=2, default=str)
    if output:
        output.write_text(payload, encoding="utf-8")
        console.print(f"[green]Decrypted credentials written to {output}[/green]")
    else:
        console.print(payload)


# =========================================================== list-profiles ====

@main.command("list-profiles")
@click.argument(
    "image",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
)
@click.option("--verbose", "-v", is_flag=True, default=False)
def list_profiles(image: Path, verbose: bool) -> None:
    """Detect OS from a memory image and list Volatility3 profile hints."""
    _setup_logging(verbose)

    from memory_reconstruct.core.image_loader import load_image
    from memory_reconstruct.core.volatility_engine import VolatilityEngine

    info = load_image(image)
    engine = VolatilityEngine(info.vol3_uri)
    engine.initialize()
    os_name = engine.detect_os()

    console.print(f"[bold]Image:[/bold] {image}")
    console.print(f"[bold]Format:[/bold] {info.fmt.name}")
    console.print(f"[bold]Size:[/bold] {info.size:,} bytes")
    console.print(f"[bold]SHA-256:[/bold] {info.sha256}")
    console.print(f"[bold]Detected OS:[/bold] [cyan]{os_name}[/cyan]")
    console.print()
    console.print(
        "Pass [bold]--profile[/bold] if autodetection is inaccurate. "
        "For Windows, profile format is e.g. [cyan]Win10x64_19041[/cyan]. "
        "Run [cyan]vol -f image.dmp windows.info[/cyan] for details."
    )


# =========================================================== repair-image ====

@main.command("repair-image")
@click.argument(
    "disk_img",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
)
@click.option("--force", "-f", is_flag=True, default=False,
              help="Re-synthesize even if a boot sector is already present.")
@click.option("--verbose", "-v", is_flag=True, default=False)
def repair_image(disk_img: Path, force: bool, verbose: bool) -> None:
    """Synthesize an NTFS boot sector so disk.img can be mounted.

    DISK_IMG  Path to the disk.img produced by an 'analyze' run.
    """
    _setup_logging(verbose)
    from memory_reconstruct.reconstruction.boot_sector_synthesizer import repair

    console.rule("[bold cyan]NTFS Boot Sector Synthesizer")
    console.print(f"  Image : [cyan]{disk_img}[/cyan]")
    console.print(f"  Size  : [cyan]{disk_img.stat().st_size:,} bytes[/cyan]")
    console.print()

    result = repair(disk_img, force=force)

    if not result["ok"]:
        console.print(f"[bold red]Repair failed:[/bold red] {result['message']}")
        sys.exit(1)

    console.print(f"[bold green]OK[/bold green]  {result['message']}")
    console.print()

    details = [
        ("Cluster size",     f"{result.get('cluster_size', '?')} bytes"),
        ("MFT LCN",          str(result.get('mft_lcn', '?'))),
        ("Mirror LCN",       str(result.get('mft_mirror_lcn', '?'))),
        ("Total sectors",    f"{result.get('total_sectors', '?'):,}" if isinstance(result.get('total_sectors'), int) else '?'),
        ("Records found",    str(result.get('records_found', '?'))),
        ("Image size",       f"{result.get('image_size_after', '?'):,} bytes"),
    ]
    t = Table(show_header=False, box=None, padding=(0, 2))
    t.add_column(style="dim")
    t.add_column(style="bold bright_white")
    for label, value in details:
        t.add_row(label, value)
    console.print(t)
    console.print()
    console.print("[bold]Mount instructions:[/bold]")
    console.print("  Windows : Arsenal Image Mounter -> Mount as read-only disk")
    console.print("  Linux   : [cyan]sudo mount -o ro,loop disk.img /mnt/evidence[/cyan]")


# ============================================================ summary util ====

def _print_summary(result: "AnalysisResult") -> None:  # type: ignore[name-defined]
    console.print()
    console.rule("[bold green]Analysis Complete")

    t = Table(show_header=True, header_style="bold blue")
    t.add_column("Module")
    t.add_column("Records", justify="right")

    for module, rows in result.artifact_results.items():
        flag = " [red](errors)[/red]" if result.errors else ""
        t.add_row(module, str(len(rows)) + flag)

    console.print(t)
    console.print()

    recon = result.reconstruction
    if recon.get("attempted"):
        console.print(
            f"[bold]Reconstruction:[/bold] "
            f"{recon.get('mft_entries_found', 0)} MFT entries, "
            f"{recon.get('bytes_recovered', 0):,} bytes recovered "
            f"({recon.get('coverage_pct', 0):.2f}% disk coverage)"
        )
        if recon.get("image_path"):
            console.print(
                f"  Disk image -> [cyan]{recon['image_path']}[/cyan]"
            )

    console.print(
        f"\n  HTML report -> [cyan]{result.image_info.path.parent / 'reports' / 'report.html'}[/cyan]"
    )
    console.print(
        f"  Manifest    -> [cyan]{result.manifest_path}[/cyan]"
    )
    console.print(
        f"\n  Elapsed: [yellow]{result.elapsed_seconds:.1f}s[/yellow]"
    )

    if result.errors:
        console.print()
        console.print(f"[yellow]{len(result.errors)} non-fatal error(s):[/yellow]")
        for e in result.errors[:10]:
            console.print(f"  [dim]{e}[/dim]")
