#!/usr/bin/env python3
"""
Standalone WineVDM (otvdm) backup integration stage for Windows XP x64 (NT 5.2).

Stages otvdm/ into $OEM$/$$/otvdm/ (C:\\WINNT\\otvdm\\) WITHOUT creating the
0OTVDM registry override, so NTVDMx64 + HAXM WOW32 remains the default Win16
engine. Adds:
  - Right-click "Run with OTVDM" context menu entry on .exe files
  - C:\\WINNT\\otvdm\\Enable-OTVDM-Default.cmd  (adds 0OTVDM -> otvdm handles Win16)
  - C:\\WINNT\\otvdm\\Use-NTVDMx64-WOW32.cmd    (removes 0OTVDM -> restores WOW32)
"""

from __future__ import annotations

import importlib.util
import re
import shutil
from pathlib import Path

VISTA_ONLY_IMPORTS = {
    "gettickcount64",
    "reggetvaluea",
    "reggetvaluew",
    "initializecriticalsectionex",
    "initonceexecuteonce",
    "initializeconditionvariable",
    "acquiresrwlockexclusive",
    "releasesrwlockexclusive",
    "sleepconditionvariablecs",
    "sleepconditionvariablesrw",
    "wakeconditionvariable",
    "wakeallconditionvariable",
    "k32getprocessmemoryinfo",
    "setthreaderrormode",
    "getlocaleinfoex",
    "comparestringex",
}

ENABLE_OTVDM_CMD = r"""@echo off
if defined ProgramFiles(x86) if exist "%SystemRoot%\Sysnative\cmd.exe" (
  "%SystemRoot%\Sysnative\cmd.exe" /c "%~f0" %*
  exit /b %ERRORLEVEL%
)
echo Enabling WineVDM (otvdm) as the default Win16 handler (0OTVDM)...
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NtVdm64\0OTVDM" /v CommandLine /t REG_SZ /f /d " --ntvdm64: \"%%m\" --ntvdm64-args: %%c"
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NtVdm64\0OTVDM" /v InternalName /t REG_SZ /f /d "*"
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NtVdm64\0OTVDM" /v ProductName /t REG_SZ /f /d "*"
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NtVdm64\0OTVDM" /v ProductVersion /t REG_SZ /f /d "*"
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NtVdm64\0OTVDM" /v MappedExeName /t REG_SZ /f /d "%SystemRoot%\otvdm\otvdmw.exe"

reg add "HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\NtVdm64\0OTVDM" /v CommandLine /t REG_SZ /f /d " --ntvdm64: \"%%m\" --ntvdm64-args: %%c"
reg add "HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\NtVdm64\0OTVDM" /v InternalName /t REG_SZ /f /d "*"
reg add "HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\NtVdm64\0OTVDM" /v ProductName /t REG_SZ /f /d "*"
reg add "HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\NtVdm64\0OTVDM" /v ProductVersion /t REG_SZ /f /d "*"
reg add "HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\NtVdm64\0OTVDM" /v MappedExeName /t REG_SZ /f /d "%SystemRoot%\otvdm\otvdmw.exe"

echo Done. Restart Explorer/cmd (or reboot) so ldntvdm.dll picks up 0OTVDM.
echo NTVDMx64 will continue handling MS-DOS programs.
pause
"""

RESTORE_WOW32_CMD = r"""@echo off
if defined ProgramFiles(x86) if exist "%SystemRoot%\Sysnative\cmd.exe" (
  "%SystemRoot%\Sysnative\cmd.exe" /c "%~f0" %*
  exit /b %ERRORLEVEL%
)
echo Restoring NTVDMx64 WOW32 as the default Win16 handler...
reg delete "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NtVdm64\0OTVDM" /f >nul 2>&1
reg delete "HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\NtVdm64\0OTVDM" /f >nul 2>&1
echo Done. Restart Explorer/cmd (or reboot) so ldntvdm.dll loads WOW32 again.
echo You can still launch stubborn Win16 apps via right-click "Run with OTVDM".
pause
"""

OTVDMGO_CMD = r"""@echo off
set "OTVDM_DIR=%SystemRoot%\otvdm"
set "LOG=%SystemRoot%\OTVDM.LOG"
echo === OTVDM Backup Setup === > "%LOG%"
if not exist "%OTVDM_DIR%\otvdmw.exe" (
  echo ERROR: Missing %OTVDM_DIR%\otvdmw.exe >> "%LOG%"
  exit /b 1
)
rem Keep NTVDMx64 WOW32 active by default (no 0OTVDM key); register right-click backup menu
reg add "HKCR\exefile\shell\RunWithOTVDM" /ve /t REG_SZ /f /d "Run with OTVDM" >> "%LOG%" 2>&1
reg add "HKCR\exefile\shell\RunWithOTVDM\command" /ve /t REG_SZ /f /d "\"%OTVDM_DIR%\otvdmw.exe\" \"%%1\"" >> "%LOG%" 2>&1
echo Right-click menu registered for %OTVDM_DIR%\otvdmw.exe (0OTVDM NOT enabled). >> "%LOG%"
echo === OTVDM Backup Setup Complete === >> "%LOG%"
exit /b 0
"""


def _load_ntvdm_helpers():
    p = Path(__file__).with_name("ntvdmx64.py")
    spec = importlib.util.spec_from_file_location("ntvdmx64_helpers", p)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def audit_otvdm_dir(otvdm_dir: Path) -> tuple[list[str], list[str]]:
    """Audit PEs in otvdm_dir for XP x64 (NT 5.2) blockers and warnings."""
    if not (otvdm_dir / "otvdmw.exe").is_file() or not (otvdm_dir / "otvdm.exe").is_file():
        raise FileNotFoundError(f"[otvdm] Missing otvdm.exe / otvdmw.exe in {otvdm_dir}")

    helpers = _load_ntvdm_helpers()
    errors: list[str] = []
    warnings: list[str] = []
    local_dlls = {p.name.lower() for p in otvdm_dir.rglob("*.dll")}

    for p in sorted(otvdm_dir.rglob("*")):
        if not p.is_file():
            continue
        rel = str(p.relative_to(otvdm_dir))
        if len(p.name) > 31:
            errors.append(f"ISO-9660 >31 chars: {rel}")
        if p.suffix.lower() not in (".exe", ".dll"):
            continue
        try:
            pe = helpers.parse_pe(p.read_bytes())
        except RuntimeError:
            continue  # 16-bit NE stub inside winevdm windows/system/
        if pe["os"] > (5, 2) or pe["sub"] > (5, 2):
            errors.append(f"{rel}: OS={pe['os'][0]}.{pe['os'][1]} Sub={pe['sub'][0]}.{pe['sub'][1]} (exceeds NT 5.2)")
        for dll, syms in pe["imports"].items():
            for sym in syms:
                if sym.lower() in VISTA_ONLY_IMPORTS:
                    errors.append(f"{rel}: Vista+ import {dll}!{sym}")
            if dll.startswith("vcruntime140") or dll.startswith("msvcp140") or dll.startswith("api-ms-win-crt-"):
                if dll not in local_dlls:
                    warnings.append(f"{rel}: imports {dll} (not bundled locally in {otvdm_dir})")

    return errors, warnings


def ensure_software_cpu_ini(ini_path: Path) -> bool:
    """Keep vm=haxmvm.dll / vm=whpxvm.dll commented out so software CPU emu runs."""
    if not ini_path.is_file():
        return False
    txt = ini_path.read_text(encoding="latin-1", errors="replace")
    new_txt, count = re.subn(
        r"(?im)^(\s*)(vm\s*=\s*(?:haxmvm|whpxvm)\.dll\b)",
        r"\1;\2",
        txt,
    )
    if count:
        ini_path.write_bytes(new_txt.encode("latin-1", errors="replace"))
        return True
    return False


def apply_otvdm(build_dir: Path, otvdm_dir: Path) -> None:
    """Stage standalone OTVDM backup into $OEM$/$$/otvdm/ and hook OTVDMGO.CMD."""
    build_dir = Path(build_dir)
    otvdm_dir = Path(otvdm_dir)
    winnt_sif = build_dir / "AMD64" / "WINNT.SIF"
    if not winnt_sif.is_file():
        raise FileNotFoundError(f"[otvdm] Missing {winnt_sif}")

    errors, warnings = audit_otvdm_dir(otvdm_dir)
    for w in warnings:
        print(f"  [otvdm WARN] {w}")
    if errors:
        detail = "\n  ".join(errors)
        raise RuntimeError(f"[otvdm] XP x64 compatibility audit failed:\n  {detail}")

    dst_root = build_dir / "$OEM$" / "$$" / "otvdm"
    if dst_root.exists():
        shutil.rmtree(dst_root)
    shutil.copytree(otvdm_dir, dst_root)

    # Remove top-level upstream install/uninstall INF & REG files to avoid accidental 0OTVDM install
    for f in list(dst_root.iterdir()):
        if f.is_file() and f.suffix.lower() in (".inf", ".reg"):
            if f.stem.lower().startswith(("install", "uninstall")):
                f.unlink()

    ini_patched = ensure_software_cpu_ini(dst_root / "otvdm.ini")
    (dst_root / "Enable-OTVDM-Default.cmd").write_bytes(
        ENABLE_OTVDM_CMD.replace("\n", "\r\n").encode("ascii")
    )
    (dst_root / "Use-NTVDMx64-WOW32.cmd").write_bytes(
        RESTORE_WOW32_CMD.replace("\n", "\r\n").encode("ascii")
    )

    oem_sys32 = build_dir / "$OEM$" / "$$" / "System32"
    oem_sys32.mkdir(parents=True, exist_ok=True)
    go_cmd = oem_sys32 / "OTVDMGO.CMD"
    go_cmd.write_bytes(OTVDMGO_CMD.replace("\n", "\r\n").encode("ascii"))

    helpers = _load_ntvdm_helpers()
    flipped_oem = helpers.ensure_oempreinstall_yes(winnt_sif)
    gro_status = helpers.ensure_guirunonce_cmd(winnt_sif, r"cmd.exe /c %SystemRoot%\System32\OTVDMGO.CMD")

    files = [p for p in dst_root.rglob("*") if p.is_file()]
    total_mb = sum(p.stat().st_size for p in files) / (1024 * 1024)
    print(
        f"  [otvdm] Staged {len(files)} files ({total_mb:.2f} MB) -> {dst_root} "
        f"(ini_cpu_emu_forced={ini_patched}, OemPreinstall={flipped_oem}, GuiRunOnce={gro_status})"
    )


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser(description="Audit otvdm/ for Windows XP x64 (NT 5.2) compatibility.")
    ap.add_argument("--dir", default="otvdm", help="otvdm directory (default: otvdm)")
    ap.add_argument("--verify-only", action="store_true", help="Run PE compatibility audit only")
    ns = ap.parse_args()
    if not ns.verify_only:
        ap.error("Pass --verify-only when running standalone, or use build.py --otvdm.")
    errs, warns = audit_otvdm_dir(Path(ns.dir))
    print(f"OTVDM XP x64 audit: {len(errs)} error(s), {len(warns)} warning(s)")
    for w in warns:
        print("  WARN:", w)
    for e in errs:
        print("  ERR: ", e)
    raise SystemExit(1 if errs else 0)
