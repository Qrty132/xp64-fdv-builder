# AMD64 Storage Driver Packs (`drivers/`)

## Expected Layout

`stages/integrate_drivers.py` integrates **AMD64 (`0x8664`) text-mode + PnP storage drivers** into the XP x64 build tree using these four pack folders:

```text
drivers/
├── 1_RAID/
├── 2_AHCI/
├── 3_NVMe/
├── 4_eMMC/
└── README.md
```

## Requirements & Parsing Behavior

- **Architecture check:** Binaries are validated as 64-bit AMD64 PE files (`0x8664`) via `is_amd64_pe()`.
- **Text-mode metadata:** Reads `txtsetup.oem` (`[scsi]`, `[Files.scsi.*]`, and `[HardwareIds.scsi.*]`), preserving original Windows text encoding (UTF-16, UTF-8 with BOM, or CP1252) and writing CRLF line endings.
- **Ignored junk entries:** `SKIP_DIR_NAMES` skips `__macosx` and `.git`; `SKIP_FILE_NAMES` skips `.ds_store`, `thumbs.db`, and `desktop.ini`.
- **Keep pack folders clean:** Check `stages/integrate_drivers.py` before placing extra notes or loose `.md` files inside `1_RAID/`–`4_eMMC/`.

## Usage

Use the default `drivers/` folder:

```zsh
python3 build.py --post-sp2 --rebuild-base --drivers --out xp_x64_post_sp2_fdv_test.iso
```

Or pass a custom directory:

```zsh
python3 build.py --post-sp2 --rebuild-base --drivers /path/to/drivers --out xp_x64_post_sp2_fdv_test.iso
```
