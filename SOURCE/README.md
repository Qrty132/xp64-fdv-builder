# Windows XP Professional x64 SP2 Source Media (`SOURCE/`)

## What to Place Here

Extract an unmodified **MSDN Windows XP Professional x64 Edition with Service Pack 2 (SP2)** ISO directly into this `SOURCE/` folder.

Use a clean, untouched SP2 source image rather than a pre-modified (nLite/repacked) ISO so the FDV diffs, 5eraph Post-SP2 integration, and hardening stages apply cleanly.

## How to Extract

### macOS (Terminal)

Mount the ISO, copy its contents into `SOURCE/`, ensure write permissions, and unmount:

```zsh
hdiutil attach -nobrowse -mountpoint /tmp/xp_x64_iso /path/to/your_msdn_xp_x64_sp2.iso
cp -R /tmp/xp_x64_iso/. ~/Desktop/P22/SOURCE/
chmod -R u+w ~/Desktop/P22/SOURCE
hdiutil detach /tmp/xp_x64_iso
```

*(You can also extract the ISO with `7z x /path/to/image.iso -oSOURCE` or a GUI archive tool.)*

### Verify the Folder Structure

`AMD64/` and `I386/` must sit **directly** inside `SOURCE/` (not nested inside an extra subfolder):

```text
SOURCE/
├── AMD64/
├── I386/
├── SETUP.EXE
└── ... (remaining original ISO root files)
```

## How This Folder Is Used in P22

- Read as the clean base input by `build.py` and the modular build stages (`stages/integrate_5eraph.py`, `stages/fdv_files.py`, `stages/fdv_infs.py`, `stages/fdv_hives.py`).
- P22 writes modified files to staging directories (`FDVFILES_X64/`, `iso_build/`, etc.) so the files inside `SOURCE/` remain intact across rebuilds.
