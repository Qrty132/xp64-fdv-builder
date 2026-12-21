# Post-Install `[GuiRunOnce]` Installers (`GUIRUNONCE/`)

## How This Folder Is Used in P22

When you build with `--extras`, `build.py` (`_stage_extras_guirunonce`) scans top-level `.exe` files in `GUIRUNONCE/` and wires them into first-logon setup:

- Copies supported installers into ISO-root `EXTRAS/` using short ISO-9660 8.3 filenames.
- Generates `EXTRAS/RUN_EXTRAS.CMD` (install logs are written to `%SystemDrive%\EXTRAS_INSTALL.LOG`).
- Writes `AMD64/EXTRASGO.CMD`, registers `extrasgo.cmd` in `TXTSETUP.SIF` (`[SourceDisksFiles]`) and `DOSNET.INF` (`[Files]`), and adds `"cmd.exe /c %SystemRoot%\System32\EXTRASGO.CMD"` under `[GuiRunOnce]` in `WINNT.SIF`.
- Non-`.exe` files (including this `README.md`) and unrecognized `.exe` filenames are ignored.

## Supported Installers

| Package | Staged ISO Name | Install Switches | Notes |
| :--- | :--- | :--- | :--- |
| DirectX June 2010 | `DX_JUN2010.EXE` | `/Q /T:"%TEMP%\DX2010"` | Staged and run from `EXTRAS/`. |
| Visual C++ Redistributable AIO | `VCREDIST_AIO.EXE` | `/ai /gm2` | Staged and run from `EXTRAS/`. |
| .NET Framework 3.5 | `DOTNET35.EXE` | `/q /norestart` | Staged and run from `EXTRAS/`. |
| .NET 2.0 SP2 update (KB958481) | `NDP20_KB958481.EXE` | `/q /norestart` | Staged and run from `EXTRAS/`. |
| .NET 3.0 SP2 update (KB958483) | `NDP30_KB958483.EXE` | `/q /norestart` | Staged and run from `EXTRAS/`. |
| .NET 3.5 SP1 update (KB958484) | `NDP35_KB958484.EXE` | `/q /norestart` | Staged and run from `EXTRAS/`. |
| .NET Framework 4.0 | `DOTNET40.EXE` | `/q /norestart` | Staged and run from `EXTRAS/`. |
| WIC (KB982670) | *(skipped)* | — | Automatically skipped because WIC is already integrated by 5eraph. |

Any other `.exe` placed in `GUIRUNONCE/` is skipped with `[EXTRAS SKIP unknown]` during the build. Check `_stage_extras_guirunonce()` in `../build.py` to see exact filename-matching rules or add new packages.

## Usage

Include `--extras` in your `build.py` command:

```zsh
python3 build.py --post-sp2 --rebuild-base --extras --out xp_x64_post_sp2_fdv_test.iso
```
