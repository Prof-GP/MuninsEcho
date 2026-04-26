# memory-reconstruct

DFIR tool for extracting forensic artifacts from memory images and producing a mountable partial disk reconstruction from captured NTFS structures.

## Features

- **Artifact extraction** via Volatility3: processes, network connections, registry hives, files, credentials, kernel modules, and a unified timeline
- **Disk reconstruction**: scans RAM for NTFS FILE records, MFT entries, and INDX blocks; writes them to a sparse disk image at their correct offsets
- **Boot sector synthesis**: derives NTFS geometry from captured MFT records and synthesises a valid BPB, $MFTMirr, $UpCase, $AttrDef, volume $Bitmap, and root directory index so the image can be mounted read-only
- **Credential encryption**: extracted hashes/LSA secrets are AES-256-GCM encrypted at rest; separate `decrypt-creds` command for offline review
- **Evidence integrity**: SHA-256 manifest for all output files; `verify` command for chain-of-custody re-checks
- **HTML report**: self-contained single-file report with all findings

## Requirements

- Python 3.11+
- Volatility3 ≥ 2.5.0
- Linux host (or WSL2) with `ntfs-3g` for mounting reconstructed images

## Installation

```bash
pip install -e .
```

Or with development extras:

```bash
pip install -e ".[dev]"
```

## Quick start

```bash
# Full analysis — artifacts + disk reconstruction
memrecon analyze memory.dmp output/case001 --case-id CASE-001 --examiner "J. Smith"

# Analysis only, skip reconstruction
memrecon analyze memory.dmp output/case001 --no-reconstruct

# Run specific modules only
memrecon analyze memory.dmp output/case001 --modules processes,network,credentials --credentials

# Re-verify evidence manifest
memrecon verify output/case001

# List detected OS / suggest Volatility3 profile
memrecon list-profiles memory.dmp

# Make a reconstructed disk image mountable (run after analyze)
memrecon repair-image output/case001/reconstruction/disk.img

# Re-synthesize even if a boot sector is already present
memrecon repair-image output/case001/reconstruction/disk.img --force
```

## Mounting the reconstructed image

After `repair-image` succeeds:

**Linux / WSL2 (read-only, recommended)**
```bash
sudo ntfs-3g -o ro,norecovery disk.img /mnt/evidence
ls /mnt/evidence
sudo umount /mnt/evidence
```

**Windows**
Open the image with Arsenal Image Mounter or FTK Imager in read-only mode.

## Output layout

```
output/case001/
  artifacts/
    processes.json
    network.json
    registry.json
    files.json
    credentials.enc      # AES-256-GCM encrypted; use decrypt-creds to read
    kernel.json
    timeline.json
  reconstruction/
    disk.img             # mountable NTFS image (after repair-image)
    sector_map.json      # maps LCN → source byte offset in memory dump
  reports/
    report.html
  evidence_manifest.json
```

## Limitations

The reconstructed disk image contains only structures that were resident in RAM at capture time — typically MFT records, directory indexes, and frequently accessed file data.  Most file content will return I/O errors when read through the mount; only the filesystem metadata (names, timestamps, attributes) is reliably present.  See the [manual](docs/manual.md) for a detailed explanation of coverage and caveats.

## Tests

```bash
pytest
```

28 unit tests covering image loading and path resolution.
