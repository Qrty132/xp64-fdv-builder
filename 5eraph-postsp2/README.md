# 5eraph Windows XP x64 Post-SP2 Update Pack (`5eraph-postsp2/`)

## Download

Download the update pack archive from the Internet Archive mirror:

- **Download directory:** <https://archive.org/download/5eraphupdatepacks>
- **File to download:** `5eraph_Ver20250522.7z`

*(If newer releases appear in that directory, note that P22 is configured around `5eraph_Ver20250522.7z`.)*

## Where and How to Extract

Extract the contents of `5eraph_Ver20250522.7z` **directly (flat)** into this `5eraph-postsp2/` folder at the root of the project (`P22/5eraph-postsp2/`).

### Extracting with `p7zip` / `7z`

From the root of the `P22` folder:

```zsh
7z x /path/to/5eraph_Ver20250522.7z -o5eraph-postsp2
```

*(There is no space between `-o` and `5eraph-postsp2`. On macOS, you can install `p7zip` via Homebrew or extract using a `.7z`-capable app like Keka or The Unarchiver and move the extracted files here.)*

### Verify the Folder Structure

The pack files and subfolders must sit **directly** inside `5eraph-postsp2/`, not nested inside an extra subfolder:

```text
5eraph-postsp2/
├── entries.ini
├── 5erUpPck.inf
├── 5erUpPck.htm
├── 5erIE6.inf
├── 5erIE8.inf
├── rootsupd.exe
├── rvkroots.exe
├── ASMS/
├── LANG/
├── SVCPACK/
└── ... (updated system binaries, INFs, fonts, catalogs, etc.)
```

If extracting creates a nested folder like `5eraph-postsp2/5eraph_Ver20250522/entries.ini`, move everything inside that inner folder up one level into `5eraph-postsp2/` and delete the empty subfolder.

## How This Folder Is Used in P22

- **Optional pack:** Only required when building with `--post-sp2` (and `--rebuild-base` to re-run integration from `SOURCE/`).
- **Integration & defaults:** `build.py` passes `5eraph-postsp2/` to `stages/integrate_5eraph.py` (whose `--pack` argument also defaults to `5eraph-postsp2`) and pulls native root-certificate files from it during the build (`_replace_roots_sfx_with_native`).
- **WIC interaction with `GUIRUNONCE/`:** When building with `--extras`, `build.py` automatically skips the standalone WIC installer in `GUIRUNONCE/` because WIC is already integrated by 5eraph.

### Quick Build Command

```zsh
python3 build.py --post-sp2 --rebuild-base --out xp_x64_post_sp2_fdv_test.iso
```

*(Add `--drivers`, `--extras`, `--harden`, or `--nt5-resources` as needed—see the main project `../README.md`.)*
