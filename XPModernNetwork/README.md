# XPModernNetwork — TLS 1.3 `schannel.dll` (`XPModernNetwork/`)

Automatically clones, updates, cross-compiles, and stages **r57zone/XPModernNetwork** (powered by **wolfSSL**) during ISO builds.

- **XPModernNetwork:** <https://github.com/r57zone/XPModernNetwork>
- **wolfSSL:** <https://github.com/wolfSSL/wolfssl> (default ref: `v5.9.4-stable`)

Full credit to **r57zone** for XPModernNetwork and to **wolfSSL** for the underlying TLS library.

## Prerequisites (macOS / Homebrew)

- `git`, `make`
- `mingw-w64` (`x86_64-w64-mingw32-*` and `i686-w64-mingw32-*`)
- `cabextract` and `gcab` (required when injecting into an ISO)

Install with: `brew install mingw-w64 cabextract gcab`

> **Path note:** Keep the repository path free of spaces (GNU Make `vpath` limitation).

## Usage

Enable the stage when running `build.py`:

```zsh
python3 build.py --post-sp2 --rebuild-base --drivers --extras --harden --nt5-resources --xp-modern-network --out xp_x64_post_sp2_fdv_test.iso --clean
```

Optional flags:

- `--xp-modern-network [DIR]` — Override the cache/build directory (default: `XPModernNetwork`).
- `--wolfssl-ref REF` — Select a different wolfSSL tag, branch, or commit (default: `v5.9.4-stable`).
- `--xpmn-no-update` — Reuse the cached `repo/` and `wolfssl/` clones without running `git fetch`/`git pull`.

To test cloning and compilation standalone without staging `SOURCE/`:

```zsh
python3 stages/xp_modern_network.py --compile-only
```

## How This Integration Works

1. Clones or updates `XPModernNetwork/` -> `repo/` and `wolfssl/` (all gitignored; only this `README.md` is tracked).
2. Cross-compiles 64-bit `schannel.dll` (`0x8664`), 32-bit `schannel.dll` (`0x014C`), and `CreateLocalCertificate.exe` (`0x014C`) with `-DNOMINMAX` passed via `make CC=...` to avoid MinGW-w64 `windef.h` `min`/`max` macro conflicts with `wolfcrypt/src/misc.c` (upstream clones stay unmodified).
3. Replaces the staged `AMD64/` and WoW64 `I386/` `schannel` targets (repacking single-file `.DL_` cabinets via `gcab` and warning if `SP*.CAB` or `DRIVER.CAB` contains shadowing copies).
4. Saves the original stock DLLs to `$OEM$\$$\System32\XPMN\orig\` (`C:\WINDOWS\System32\XPMN\orig\`) for Live CD / Recovery Console rollback.
5. Stages `CreateLocalCertificate.exe` and `XPMNINIT.CMD` under `[GuiRunOnce]` so each installed machine generates its own unique `schannel-localca.bin` (copied to both `System32\` and `SysWOW64\`, logged to `%SystemRoot%\System32\XPMN\init.log`) rather than shipping a shared private key on the ISO.

## Status & Root Certificate Notes

- **Experimental on x64:** As of December 2026, upstream notes that the 64-bit DLL has been built but is untested—verify boot and TLS behavior in a VM first.
- **Root CAs:** `schannel.dll` validates real certificate chains against the Windows `ROOT` store (plus an optional `schannel-roots.pem` next to the DLL). Use `CertificatesUpdate.exe` or ensure current root certificates are imported after installation.
