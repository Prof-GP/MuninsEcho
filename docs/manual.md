# memory-reconstruct — Technical Manual

## Contents

1. [Architecture overview](#1-architecture-overview)
2. [CLI reference](#2-cli-reference)
3. [Artifact modules](#3-artifact-modules)
4. [Disk reconstruction pipeline](#4-disk-reconstruction-pipeline)
5. [NTFS boot sector synthesizer](#5-ntfs-boot-sector-synthesizer)
6. [Mounting the reconstructed image](#6-mounting-the-reconstructed-image)
7. [Credential encryption](#7-credential-encryption)
8. [Evidence integrity](#8-evidence-integrity)
9. [Limitations and realism](#9-limitations-and-realism)

---

## 1. Architecture overview

```
memrecon analyze
     │
     ├── ImageLoader          detect format (raw/LiME/DMP), mmap, SHA-256
     ├── VolatilityEngine     Volatility3 as library — fresh context per plugin
     ├── ArtifactExtractors   one module per artifact class (see §3)
     ├── Reconstructor        scan RAM for NTFS structures → disk.img (see §4)
     ├── Reporter             self-contained HTML + summary JSON
     └── Packager             SHA-256 manifest, optional ZIP
```

Volatility3 is always called as a library (never via subprocess).  Each plugin run gets a fresh `Context` to prevent state pollution between modules.  Failures in any single module are caught, logged, and execution continues — a partial result is better than no result.

---

## 2. CLI reference

### `memrecon analyze IMAGE OUTPUT [OPTIONS]`

Full analysis pipeline: artifact extraction + optional disk reconstruction.

| Option | Default | Description |
|--------|---------|-------------|
| `--profile / -p PROFILE` | auto-detect | Volatility3 OS profile hint, e.g. `Win10x64_19041` |
| `--modules / -m LIST` | `all` | Comma-separated subset: `processes,network,registry,files,credentials,kernel` |
| `--credentials` | off | Enable credential extraction (hashdump + lsadump). Prompts for an encryption password. |
| `--no-reconstruct` | off | Skip the disk image reconstruction pipeline |
| `--no-dump-files` | off | Skip writing extracted file contents to disk |
| `--case-id ID` | `CASE-001` | Case identifier written to the HTML report and manifest |
| `--examiner NAME` | `Unknown` | Examiner name written to report and manifest |
| `--notes TEXT` | — | Free-text notes appended to the report |
| `--zip` | off | Package the output directory into a ZIP archive after analysis |
| `--verbose / -v` | off | Enable DEBUG-level logging |

### `memrecon verify CASE_DIR`

Re-verify SHA-256 hashes recorded in `evidence_manifest.json` against the files on disk.  Exits non-zero if any hash mismatches.

### `memrecon list-profiles IMAGE`

Detect the OS from a memory image and print the detected OS name plus Volatility3 profile guidance.  Useful before a full `analyze` run to confirm autodetection is correct.

### `memrecon repair-image DISK_IMG [OPTIONS]`

Synthesise an NTFS boot sector and all required system metadata records so that `disk.img` (produced by a previous `analyze` run) can be mounted.  Modifies `disk.img` in place.

| Option | Description |
|--------|-------------|
| `--force / -f` | Re-synthesise even if a boot sector is already present (use after `analyze --no-reconstruct` or to re-run with updated synthesis logic) |
| `--verbose / -v` | Enable DEBUG-level logging |

Output includes the derived geometry table and Linux/Windows mount instructions.

### `memrecon decrypt-creds ENC_FILE [OPTIONS]`

Decrypt an `credentials.enc` file produced by `analyze --credentials`.  Prompts for the password used at analysis time.

| Option | Description |
|--------|-------------|
| `--output / -o FILE` | Write decrypted JSON to this file instead of stdout |

---

## 3. Artifact modules

### `processes`
Runs `windows.pslist`, `windows.cmdline`, `windows.dlllist`, and `windows.malfind`.  Merges the results by PID; each process record includes:
- PID, PPID, name, session ID, Wow64 flag, create/exit times
- Full command line
- Loaded DLL list with resolved paths
- `injection_detected` flag and `malfind_hits` array if suspicious executable regions were found

### `network`
Runs `windows.netstat` / `windows.netscan`.  Records local address, remote address, protocol, state, and owning PID.

### `registry`
Runs `windows.registry.hivelist` and `windows.registry.printkey` across common forensic keys (Run/RunOnce, services, MRU lists, userassist, SAM).  Each record includes the hive path, key path, value name/type/data, and last-write timestamp.

### `files`
Runs `windows.filescan` and attempts to dump each file via `windows.dumpfiles`.  Records include the file object address, full path (resolved from `\Device\HarddiskVolume3\...` to `C:\...`), size, and whether dump succeeded.

### `credentials`
Runs `windows.hashdump` and `windows.lsadump`.  Only available with `--credentials`; output is written to `credentials.enc` (AES-256-GCM, see §7).

### `kernel`
Runs `windows.modules` (loaded kernel modules) and `windows.ssdt` (SSDT hook check).  Records include base address, size, path, and whether the SSDT entry appears hooked.

### `timeline`
Aggregates create/modify/access timestamps from the process list, file scan, and registry records into a unified chronological timeline.

---

## 4. Disk reconstruction pipeline

### What the scanner finds in RAM

The `cache_walker` module scans the raw memory image for:
- **NTFS FILE records** — the 1 KB MFT entries that describe every file and directory.  Windows keeps recently accessed MFT records in the NTFS metadata cache; coverage is typically 1–10% of the total MFT.
- **NTFS INDX blocks** — 4 KB B-tree index nodes cached in memory for recently browsed directories.
- **Boot sector copy** — the NTFS BPB, if resident in the paged pool or kernel cache.

### In-memory vs. on-disk format (USA fixup)

Windows stores MFT records in RAM in **post-fixup** form: the Update Sequence Array (USA) has already been applied, meaning real file data sits at the last two bytes of each 512-byte sector boundary (offsets 510–511 and 1022–1023 within each 1 KB record).  On-disk NTFS requires the **pre-fixup** (on-disk) form: the USN value replaces those sector-end bytes, and the real bytes are saved in the USA array.

The synthesizer re-encodes every captured record before writing it to `disk.img`.

### How disk.img is built

1. Each found FILE record is placed at offset `1 MB + record_number × 1024` in the image.  Gaps between record numbers are zero-filled.
2. A `sector_map.json` is written alongside the image recording which byte offset in the original memory dump each cluster was sourced from.

### What `repair-image` adds

After `analyze` produces `disk.img`, it is not yet mountable because it has no valid NTFS boot sector and the system metadata files ($MFTMirr, $UpCase, $AttrDef, $Bitmap, root directory index) point to LCNs on the original disk that do not exist in the reconstructed image.  `repair-image` fixes this by:

1. Reading all FILE records from the sequential layout.
2. Deriving cluster size from the non-resident $DATA attribute of record 0 ($MFT).
3. Reordering records to their correct MFT positions (sorted by record number).
4. Synthesising all required system metadata — see §5 for details.
5. Writing a valid NTFS BPB to offset 0.

---

## 5. NTFS boot sector synthesizer

This section documents the exact structures synthesised by `boot_sector_synthesizer.py` and why each is required.

### Layout of the synthesised image

```
Offset 0                   NTFS BPB (boot sector)
Offset 1 MB                MFT records, sorted by record number, 1 KB each
  + 0 × 1024               Record 0  ($MFT)        — synthesised if attrs corrupt
  + 1 × 1024               Record 1  ($MFTMirr)    — always synthesised
  + 3 × 1024               Record 3  ($Volume)     — dirty bit cleared in place
  + 4 × 1024               Record 4  ($AttrDef)    — always synthesised
  + 5 × 1024               Record 5  ($Root)       — always synthesised (see below)
  + 6 × 1024               Record 6  ($Bitmap)     — always synthesised
  + 10 × 1024              Record 10 ($UpCase)     — always synthesised
  + …                      All other captured records
cluster-aligned after MFT  MFT mirror (4 records copied from primary MFT)
cluster-aligned             MFT $BITMAP (all-ones, 1 bit per MFT record)
cluster-aligned             $UpCase table (131072 bytes, Unicode uppercase mapping)
cluster-aligned             $AttrDef table (2560 bytes, 16 attribute definitions)
cluster-aligned             Root directory INDX blocks (see §5.5)
cluster-aligned             Volume $Bitmap (all-ones, 1 bit per cluster)
```

### 5.1 Boot sector (BPB)

The 512-byte NTFS BPB at offset 0 contains:

| Field | Value |
|-------|-------|
| OEM ID | `NTFS    ` |
| Bytes per sector | 512 |
| Sectors per cluster | `cluster_size / 512` |
| Total sectors | `image_size / 512` |
| MFT LCN | `1 MB / cluster_size` (= 256 for 4 KB clusters) |
| MFT mirror LCN | derived from image layout |
| Clusters per file record | `0xF6` (signed −10 → 2^10 = 1024 bytes) |
| Clusters per index record | 1 |
| Volume serial | 8 random bytes |

### 5.2 Record 0 ($MFT)

If the captured record 0 has a corrupt attribute area (first attribute type not in the valid set), it is replaced with a synthesised record containing:
- `$STANDARD_INFORMATION` (72 bytes, zeroed)
- `$FILE_NAME` (`$MFT`, parent = record 5)
- Non-resident `$DATA` with a single data run covering all MFT records
- Non-resident `$BITMAP` tracking per-record allocation (all-ones)

### 5.3 Record 1 ($MFTMirr)

Always synthesised.  The captured record 1 points to the mirror LCN on the original disk, which does not match our synthesised layout.  The new record has a non-resident `$DATA` pointing to the mirror region computed from the image geometry.

### 5.4 Record 3 ($Volume)

Kept from the capture but with the **dirty bit** (flag 0x0001 in `$VOLUME_INFORMATION`) cleared.  ntfs-3g refuses to mount a volume marked dirty without running log replay; the `norecovery` mount option avoids replay but the dirty bit must still be clear.

### 5.5 Record 4 ($AttrDef), Record 10 ($UpCase)

Always synthesised.  Both records' `$DATA` attributes point to LCNs on the original disk that do not exist in the image.  The synthesiser writes the tables to new LCNs in the image and synthesises the records to match:

- **$UpCase** — 131072 bytes: 65536 UTF-16LE entries mapping each Unicode codepoint to its uppercase equivalent.  Codepoints with multi-character uppercase mappings (e.g. ß → SS) keep identity.
- **$AttrDef** — 2560 bytes: 16 standard NTFS 3.1 attribute definitions, each 160 bytes (128-byte UTF-16LE name + type, flags, min/max size fields).

### 5.6 Record 5 ($Root — root directory)

Always synthesised.  The captured record 5 has `$INDEX_ALLOCATION` and `$BITMAP` pointing to B-tree INDX blocks on the original disk.  These LCNs do not exist in the image; reading them produces I/O errors.

The synthesiser rebuilds record 5 from scratch:

1. **Scan all captured records** for `$FILE_NAME` attributes whose parent MFT reference is record 5.  Prefer WIN32 or WIN32&DOS namespace over DOS-only when a file has both.
2. **Sort entries** case-insensitively (COLLATION_FILE_NAME order).
3. **Pack entries into 4096-byte INDX leaf blocks**.  Each block has the standard `INDX` signature, USA array (1 USN + 8 sector-end entries for the 8 × 512-byte sectors per block), and a leaf-node INDEX_HEADER.  Entries that do not fit in the current block start a new one.
4. **Write INDX blocks** to a contiguous cluster-aligned region in the image.
5. **Synthesise record 5** with:
   - `$STANDARD_INFORMATION` and `$FILE_NAME` (`.`, pointing to itself)
   - `$INDEX_ROOT "$I30"` (resident): flags = NODE, single END entry with sub-node pointer to VCN 0 of the INDX stream
   - `$INDEX_ALLOCATION "$I30"` (non-resident): data run pointing to the INDX blocks
   - `$BITMAP "$I30"` (resident): one bit per INDX block, all set

This makes the root directory fully browsable — all immediate children (Windows, Program Files, Users, etc.) appear when the image is mounted.

### 5.7 Record 6 ($Bitmap — volume bitmap)

Always synthesised.  The volume cluster allocation bitmap is written as all-ones (every cluster marked allocated), which is the safe choice for a read-only forensic image.  ntfs-3g only consults the bitmap for writes, so a conservative all-allocated value has no operational impact.

### 5.8 MFT mirror

The first four MFT records (0–3) are copied verbatim from their primary MFT positions to the mirror region.  The records are already in on-disk (USA-encoded) form at this point; no re-encoding is applied.

### 5.9 USA re-encoding

Every captured MFT record is re-encoded from post-fixup (Windows in-memory) to on-disk format before being written to `disk.img`:

1. `bytes_allocated` (offset 28) is set to 1024 if zero or out of range.
2. `bytes_in_use` (offset 24) is clamped to 1024 if out of range.
3. The real 16-bit values at each sector-end position (510–511, 1022–1023) are saved into the USA array.
4. The USN is written to those sector-end positions.

---

## 6. Mounting the reconstructed image

### Linux / WSL2

```bash
# Create mountpoint
sudo mkdir -p /mnt/evidence

# Mount read-only, skip log replay
sudo ntfs-3g -o ro,norecovery disk.img /mnt/evidence

# Browse
ls -la /mnt/evidence
find /mnt/evidence/Windows/System32 -maxdepth 1 -name "*.exe" 2>/dev/null

# Unmount
sudo umount /mnt/evidence
```

The `norecovery` option is required because memory-captured volumes are always flagged as dirty (the NTFS log was not cleanly flushed).  `repair-image` clears the dirty bit in the $Volume metadata record, but `norecovery` remains recommended as a defence against false log replay.

**Expected warnings on mount:**
```
Failed to open index allocation (inode N): No such file or directory
```
These are non-fatal.  They appear for directories other than the root — their INDX blocks were not in RAM at capture time, so ntfs-3g cannot follow the overflow B-tree.  The directory entry names are still visible (they come from the resident $INDEX_ROOT); only subdirectory browsing is affected.

### Windows

Open `disk.img` with **Arsenal Image Mounter** (free edition) or **FTK Imager**, selecting read-only / write-blocked mode.  The image will appear as a standard disk volume.

### What you can and cannot read

| Item | Status |
|------|--------|
| Root directory listing | Full — synthesised from all captured FILE records |
| Subdirectory listings | Partial — only visible if INDX blocks were cached in RAM |
| File metadata (name, size, timestamps, attributes) | Present for all captured records |
| File content | Only for files whose data clusters were paged into RAM; most return I/O error |
| `$Recycle.Bin`, `Users`, `Windows`, `Program Files` | Names visible; content access depends on cache coverage |

---

## 7. Credential encryption

When `--credentials` is passed to `analyze`, the tool prompts for a password before starting extraction.  Extracted NTLM hashes and LSA secrets are never written to disk in plaintext.

Encryption scheme:
- **KDF**: scrypt (N=2^20, r=8, p=1) — deliberately slow to resist offline brute-force
- **Cipher**: AES-256-GCM with a random 96-bit nonce
- **Output**: `credentials.enc` — binary file containing the scrypt parameters, nonce, ciphertext, and GCM authentication tag

To decrypt:
```bash
memrecon decrypt-creds output/case001/artifacts/credentials.enc
# or write to a file
memrecon decrypt-creds credentials.enc --output credentials.json
```

The decrypted output is JSON with `ntlm_hashes` and `lsa_secrets` arrays.  Keep `credentials.enc` access-controlled; the encryption exists to protect the file at rest but the password must be communicated securely to any downstream reviewer.

---

## 8. Evidence integrity

Every `analyze` run produces `evidence_manifest.json` containing:
- SHA-256 of the source memory image
- SHA-256 of every output file (artifacts, disk image, report, etc.)
- Case metadata (examiner, case ID, analysis timestamp)

Re-verify at any time:
```bash
memrecon verify output/case001
# All hashes verified — evidence intact.
```

Any mismatch prints the affected file path and exits non-zero, making it suitable for scripted chain-of-custody checks.

---

## 9. Limitations and realism

### Coverage

A typical Windows memory image yields 1–10% disk coverage in the reconstructed image.  The recovered structures are those resident in RAM at capture time:

- **MFT records**: the NTFS metadata cache and paged pool retain recently accessed file records.  Expect good coverage of system directories (`Windows\System32`, recently run executables, recently opened user files) and poor coverage of cold storage, large media files, and rarely accessed paths.
- **File data**: only pages that were in the working set or page cache at capture time are recoverable.  For most forensic targets this means recently read/written files, memory-mapped executables, and open file handles.

### Root directory vs. subdirectories

`repair-image` synthesises a complete root directory index from all captured FILE records.  This means the full list of immediate root children (Windows, Users, Program Files, etc.) is always visible regardless of whether their INDX blocks were cached.  Subdirectory indexes are only visible if the corresponding INDX blocks were in RAM — otherwise `ls` of a subdirectory produces an I/O error on the content, though the directory name itself is present.

### File content I/O errors

When a file's data clusters are not in the image, any attempt to read the file content returns `Input/output error`.  This is expected behaviour, not a bug.  The file's name, size, timestamps, and attributes are intact — only the payload is absent.

### $Secure permissions

The `?????????` permission display for some files reflects the absence of valid `$Secure` stream data (record 9).  The file entries are real; the permission display is a cosmetic artefact of the missing security descriptor cache.  For read-only forensic access this has no functional impact.

### Not a substitute for disk imaging

This tool is designed for situations where only a memory image is available.  It is not a substitute for a proper disk image acquired with write-blocking hardware.  The reconstructed disk image is suitable for read-only triage and artifact review, not for court-ready evidence presentation without corroboration.
