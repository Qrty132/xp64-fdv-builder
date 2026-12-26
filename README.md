# xp64-fdv-builder

An automated Python build pipeline for producing a streamlined, hardened **Windows XP Professional x64 Edition (SP2)** ISO featuring **FDVfiles** component reductions, optional **5eraph Post-SP2** update pack integration, modern AMD64 storage drivers (RAID/AHCI/NVMe/eMMC), `[GuiRunOnce]` post-install packages, and classic **NT5 / Windows 2000-style** PE resource and sound branding.

Running `python3 build.py` with no arguments prints the CLI help and exits with status `0` without modifying any files.

## Features

- **FDVfiles x64 Port:** Applies precomputed file, INF, and registry hive reductions (`diffs_xp_x86/`) to XP x64 while leaving your original `FDV/` archive untouched.
- **5eraph Post-SP2 Integration (`--post-sp2`):** Integrates `5eraph_Ver20250522.7z` updates, root certificates, and core system refreshes before applying FDV reductions.
- **AMD64 Storage Drivers (`--drivers`):** Validates 64-bit PE (`0x8664`) binaries and integrates text-mode + PnP storage drivers (`1_RAID`, `2_AHCI`, `3_NVMe`, `4_eMMC`) via `txtsetup.oem`.
- **OS Hardening (`--harden`):** Applies MMC-safe and Spooler-safe hardening, with `--allow-lan-print` to preserve LAN file/print sharing.
- **Post-Install `[GuiRunOnce]` (`--extras`):** Stages supported `.exe` installers into ISO-root `EXTRAS/` with short ISO-9660 names and wires them into `WINNT.SIF`.
- **NT5 / Windows 2000 Branding (`--nt5-resources`):** Permanently patches PE resources, Windows NT Workstation branding, and classic sound files as the final stage before `mkisofs`.

## Requirements

- **Python 3**
- **cabextract** (or `p7zip`; on macOS: `brew install cabextract`)
- **mkisofs** (for generating the bootable output ISO)

## Directory Layout

Each drop-in folder includes its own `README.md` with download links, extraction instructions, and exact layout requirements:

| Path | Purpose |
| :--- | :--- |
| [`SOURCE/`](SOURCE/README.md) | Unmodified MSDN Windows XP Professional x64 SP2 media (`AMD64/`, `I386/`). |
| [`FDV/`](FDV/README.md) | Untouched original FDVfiles archive (`fdvfiles-xp`). |
| `diffs_xp_x86/` | Precomputed JSON diffs used to port FDV file, INF, and hive edits to XP x64. |
| [`5eraph-postsp2/`](5eraph-postsp2/README.md) | Extracted contents of `5eraph_Ver20250522.7z` (optional, for `--post-sp2`). |
| [`drivers/`](drivers/README.md) | AMD64 storage driver packs (`1_RAID/`, `2_AHCI/`, `3_NVMe/`, `4_eMMC/`). |
| [`GUIRUNONCE/`](GUIRUNONCE/README.md) | Optional `.exe` installers staged for first-logon `[GuiRunOnce]` setup (`--extras`). |
| [`NT5-resources/`](NT5-resources/README.md) | Flattened NT5 resource pack (`eXPerience2K/`, `scripts/`, `Sounds/`). |
| `stages/` | Modular Python build stages orchestrated by `build.py`. |
| `build.py` | Main CLI orchestrator and workspace cleanup tool. |

## Quick Start

1. **Populate the drop-in folders** following each subfolder's `README.md` (at minimum `SOURCE/` and `FDV/`; add `5eraph-postsp2/`, `drivers/`, `GUIRUNONCE/`, and `NT5-resources/` for the flags you plan to use).
2. **Verify your environment and view CLI flags** (does not start a build):
   ```zsh
   python3 build.py
   ```
3. **Run a full build** (example with 5eraph Post-SP2, FDV reductions, drivers, hardening, extras, and NT5 branding):
   ```zsh
   python3 build.py --post-sp2 --rebuild-base --drivers --extras --harden --nt5-resources --out xp_x64_post_sp2_fdv_test.iso
   ```
4. **Preview or run workspace cleanup** (removes staging directories, caches, backups, and older `xp_x64_*.iso` builds while keeping `--out` or the newest ISO):
   ```zsh
   python3 build.py --clean-only --clean-dry-run
   python3 build.py --clean-only
   ```

## CLI Options

| Flag | Description |
| :--- | :--- |
| `--post-sp2` | Build the 5eraph Post-SP2 + FDV ISO. |
| `--rebuild-base` | Re-run `stages/integrate_5eraph.py` from `SOURCE/` before applying FDV stages. |
| `--drivers [PATH]` | Integrate AMD64 storage driver packs before `mkisofs` (default: `drivers/`). |
| `--extras` | Stage supported `GUIRUNONCE/` installers into ISO-root `EXTRAS/` with a `[GuiRunOnce]` hook. |
| `--harden` | Apply MMC-safe, Spooler-safe OS hardening before `mkisofs`. |
| `--allow-lan-print` | With `--harden`, keep `LanmanServer`/`Browser`/`LmHosts`, SMB 445, and Firewall exceptions enabled. |
| `--nt5-resources [PATH]` | Final stage: permanently patch PE resources, Windows NT Workstation branding, and NT5 sounds from `NT5-resources/` before `mkisofs`. |
| `--out PATH` | Output ISO path for `--post-sp2` (default: `xp_x64_post_sp2_fdv_test.iso`). |
| `--clean` | Remove staging dirs, caches, backups, and older `xp_x64_*.iso` files after building. |
| `--clean-only` | Clean workspace without building (keeps `--out` ISO or newest `xp_x64_*.iso`). |
| `--clean-dry-run` | Preview what `--clean` or `--clean-only` would remove without deleting files. |

## Still To do

- Make FDV integration optional
- All Microsoft redist packages included (.net, C++, etc.)
- Automatic downloading of required files
- Fix start menu banner branding
- Integration of ntvdm / otvdm for 16-bit application support
- Windows XP x86 Support (NT5.1)
- Restarting in "MS-DOS Mode" (basically automatic dualboot)

## Credits & Acknowledgments

- **Fred Vorck** — For **FDVfiles** and foundational Windows reduction work: [vorck.com/windows/xpsp4.html (Wayback Machine)](https://web.archive.org/web/20110429052312/http://www.vorck.com/windows/xpsp4.html)
- **eXPerience2K** — For the **NT5 resources**, scripts, and classic Windows 2000 / NT5 visual assets used in `NT5-resources/`: [github.com/Somehowfreename/eXPerience2K](https://github.com/Somehowfreename/eXPerience2K)
- **5eraph** — For the Windows XP x64 Post-SP2 Update Pack (`5eraph_Ver20250522.7z`): [archive.org/download/5eraphupdatepacks](https://archive.org/download/5eraphupdatepacks)
- **hfslip.org** — For Windows slipstreaming, integration, and setup knowledge.

## AI Disclaimer

Parts of this project's build scripts, refactoring, and documentation were developed and organized with the assistance of AI coding tools. Because modifying Windows setup media, INF files, registry hives, and PE resources can produce subtle incompatibilities or boot issues, always inspect generated diffs and test output ISOs inside a virtual machine before deploying to real hardware.

## Legal Notice

Windows, Windows XP, and Windows 2000 are trademarks of Microsoft Corporation. This repository does **not** redistribute Microsoft installation media, update packs, or proprietary binaries—you must supply your own legitimately obtained copies in the drop-in folders above.
