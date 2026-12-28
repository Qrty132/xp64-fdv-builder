#!/usr/bin/env python3
"""
NTVDMx64 (MINNT + HAXM) offline integration stage for Windows XP x64 (NT 5.2).

Prepares a clean, XP-x64-only payload from NTVDMx64/release_usa/usa/ (or auto-
extracts NTVDMx64/ntvdmx64_haxm_fre_usa.zip), swaps in the NT 5.2 patched
IntelHaxm_xp64.sys, patches Vista-only PE metadata/imports:
  - dos/ntvdm.exe: bypasses CreateWaitableTimerExW into its built-in
    CreateWaitableTimerW fallback and replaces the import name + checksum
  - ldntvdm/{system32,syswow64}/5.1/ldntvdm.dll: lowers OS/Subsystem 6.0 -> 5.2
    and recomputes PE checksums
Drops all non-XP/Vista+/Win7+/Win10+/debug/duplicate files (csrstub.exe,
xactsrv.dll, NetRap.dll, wow32/write.exe, Win7 olethk32/compobj/ole2, non-5.1
ldntvdm builds, console-chooser.cmd, Hyper-V INF, WfpReplace.exe, PDB/SYM),
stages the clean payload into $OEM$/$$/System32/NTVDMX64/, and hooks a silent
first-logon installer (NTVDMGO.CMD) via WINNT.SIF [GuiRunOnce].
"""

from __future__ import annotations

import re
import shutil
import struct
import zipfile
from pathlib import Path

MACHINE_I386 = 0x014C
MACHINE_AMD64 = 0x8664

# DOS binaries hardlinked from SysWOW64 -> System32 (matching upstream ntvdmx64.inf)
HARDLINK_DOS_FILES = (
    "append.exe",
    "autoexec.nt",
    "backup.exe",
    "command.com",
    "config.nt",
    "debug.exe",
    "dosx.exe",
    "edit.com",
    "edlin.exe",
    "exe2bin.exe",
    "fastopen.exe",
    "forcedos.exe",
    "graftabl.com",
    "graphics.com",
    "kb16.com",
    "loadfix.com",
    "mem.exe",
    "mscdexnt.exe",
    "msherc.com",
    "nlsfunc.exe",
    "ntvdm.exe",
    "qbasic.exe",
    "redir.exe",
    "setver.exe",
    "share.exe",
    "vdmdbg.dll",
)

# Exact XP x64 allowlists / denylists
DOS_SKIP = {"_default.pif", "csrstub.exe", "xactsrv.dll", "netrap.dll"}
WOW32_SKIP = {"write.exe"}
OLE2_XP_KEEP = ("ole2disp.dll", "ole2nls.dll", "storage.dll", "typelib.dll")
VFW16_KEEP = (
    "avicap.dll",
    "avifile.dll",
    "mciavi.drv",
    "mciseq.drv",
    "mciwave.drv",
    "msvideo.dll",
)
SHELL_KEEP = ("pificon32.dll", "pificon64.dll", "pifprop32.dll", "pifprop64.dll")
DBGHELP_KEEP = ("dbghelp.dll", "symsrv.dll", "symsrv.yes")


# ---------------------------------------------------------------------------
# PE helpers (checksum, parser, NT 5.2 binary patches)
# ---------------------------------------------------------------------------

def pe_checksum(raw: bytes | bytearray, chk_off: int) -> int:
    total = 0
    n = len(raw)
    for i in range(0, n - (n % 2), 2):
        if chk_off <= i < chk_off + 4:
            continue
        total += struct.unpack_from("<H", raw, i)[0]
        total = (total & 0xFFFF) + (total >> 16)
    if n % 2:
        total += raw[-1]
        total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (total + n) & 0xFFFFFFFF


def parse_pe(raw: bytes | bytearray) -> dict:
    if len(raw) < 0x40 or raw[:2] != b"MZ":
        raise RuntimeError("Not an MZ image")
    e_lfanew = struct.unpack_from("<I", raw, 0x3C)[0]
    if e_lfanew + 24 > len(raw) or raw[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise RuntimeError("Not a PE image")
    mach, num_sec = struct.unpack_from("<HH", raw, e_lfanew + 4)
    opt_sz = struct.unpack_from("<H", raw, e_lfanew + 20)[0]
    opt = e_lfanew + 24
    magic = struct.unpack_from("<H", raw, opt)[0]
    if magic not in (0x10B, 0x20B):
        raise RuntimeError(f"Unsupported PE optional magic: 0x{magic:04x}")
    is64 = magic == 0x20B
    img_base = struct.unpack_from("<Q" if is64 else "<I", raw, opt + (24 if is64 else 28))[0]
    os_maj, os_min = struct.unpack_from("<HH", raw, opt + 40)
    sub_maj, sub_min = struct.unpack_from("<HH", raw, opt + 48)
    chk_off = opt + 64
    stored_chk = struct.unpack_from("<I", raw, chk_off)[0]
    dd_off = opt + (112 if is64 else 96)

    secs = []
    sec_off = opt + opt_sz
    for i in range(num_sec):
        s = sec_off + i * 40
        nm = bytes(raw[s : s + 8]).rstrip(b"\x00").decode("ascii", errors="replace")
        vsz, va, rsz, rptr = struct.unpack_from("<IIII", raw, s + 8)
        secs.append((nm, va, max(vsz, rsz), rsz, rptr))

    def rva_to_off(rva: int) -> int | None:
        for _, va, span, _, rptr in secs:
            if va <= rva < va + span:
                off = rptr + (rva - va)
                if 0 <= off < len(raw):
                    return off
        return None

    def off_to_rva(off: int) -> int | None:
        for _, va, _, rsz, rptr in secs:
            if rptr <= off < rptr + rsz:
                return va + (off - rptr)
        return None

    def read_cstr(off: int | None) -> str:
        if off is None:
            return ""
        end = raw.find(b"\x00", off)
        return bytes(raw[off:end]).decode("ascii", errors="replace") if end != -1 else ""

    imports: dict[str, list[str]] = {}
    iat_va: dict[tuple[str, str], int] = {}
    hint_off: dict[tuple[str, str], int] = {}
    imp_rva, imp_sz = struct.unpack_from("<II", raw, dd_off + 8)
    if imp_rva and imp_sz:
        desc = rva_to_off(imp_rva)
        step = 8 if is64 else 4
        ord_mask = 1 << (63 if is64 else 31)
        fmt = "<Q" if is64 else "<I"
        while desc is not None and desc + 20 <= len(raw):
            ilt, _, _, name_rva, iat = struct.unpack_from("<IIIII", raw, desc)
            if not (ilt or name_rva or iat):
                break
            dll = read_cstr(rva_to_off(name_rva)).lower()
            syms: list[str] = []
            t_off = rva_to_off(ilt or iat)
            idx = 0
            while t_off is not None and t_off + step <= len(raw):
                val = struct.unpack_from(fmt, raw, t_off)[0]
                if val == 0:
                    break
                if val & ord_mask:
                    sym = f"#{val & 0xFFFF}"
                else:
                    hn = rva_to_off(val & 0x7FFFFFFF)
                    sym = read_cstr(hn + 2) if (hn is not None and hn + 2 < len(raw)) else ""
                    if hn is not None:
                        hint_off[(dll, sym)] = hn
                syms.append(sym)
                iat_va[(dll, sym)] = img_base + iat + idx * step
                t_off += step
                idx += 1
            imports[dll] = syms
            desc += 20

    return {
        "machine": mach,
        "is64": is64,
        "opt": opt,
        "os": (os_maj, os_min),
        "sub": (sub_maj, sub_min),
        "chk_off": chk_off,
        "stored_chk": stored_chk,
        "calc_chk": pe_checksum(raw, chk_off),
        "secs": secs,
        "imports": imports,
        "iat_va": iat_va,
        "hint_off": hint_off,
        "off_to_rva": off_to_rva,
    }


def patch_ntvdm_exe(src: Path, dst: Path) -> str:
    """Remove Vista-only CreateWaitableTimerExW from dos/ntvdm.exe cleanly."""
    buf = bytearray(src.read_bytes())
    pe = parse_pe(buf)
    if pe["machine"] != MACHINE_I386:
        raise RuntimeError(f"{src}: expected x86 PE, got 0x{pe['machine']:04x}")

    key = ("kernel32.dll", "CreateWaitableTimerExW")
    if key not in pe["iat_va"]:
        dst.write_bytes(buf)
        return "already clean (no CreateWaitableTimerExW import)"

    va = pe["iat_va"][key]
    hn_off = pe["hint_off"][key]

    # Locate the unique JMP DWORD PTR [__imp_CreateWaitableTimerExW] thunk
    jmp_pat = b"\xff\x25" + struct.pack("<I", va)
    thunk_offs = [m.start() for m in re.finditer(re.escape(jmp_pat), buf)]
    if len(thunk_offs) != 1:
        raise RuntimeError(f"{src}: expected 1 jmp thunk for CreateWaitableTimerExW, found {len(thunk_offs)}")
    thunk_rva = pe["off_to_rva"](thunk_offs[0])
    if thunk_rva is None:
        raise RuntimeError(f"{src}: thunk offset 0x{thunk_offs[0]:x} outside sections")

    # Find all E8/E9 relative callers of that thunk in .text
    callers: list[int] = []
    for nm, s_va, _, s_rsz, s_rptr in pe["secs"]:
        if nm != ".text":
            continue
        for i in range(s_rsz - 5):
            op = buf[s_rptr + i]
            if op in (0xE8, 0xE9):
                rel = struct.unpack_from("<i", buf, s_rptr + i + 1)[0]
                if (s_va + i + 5 + rel) == thunk_rva:
                    callers.append(s_rptr + i)
    if len(callers) != 1:
        raise RuntimeError(f"{src}: expected 1 caller of CreateWaitableTimerExW thunk, found {len(callers)}")

    call_off = callers[0]
    # Verify exact instruction context before patching:
    #   push 0x1F0003; push 2; push esi; push esi; CALL thunk; mov edi, eax; cmp edi, esi; jne +0x0f
    pre_expected = bytes.fromhex("68 03 00 1f 00 6a 02 56 56")
    post_expected = bytes.fromhex("8b f8 3b fe 75 0f")
    if bytes(buf[call_off - 9 : call_off]) != pre_expected or bytes(buf[call_off + 5 : call_off + 11]) != post_expected:
        raise RuntimeError(
            f"{src}: unexpected code around CreateWaitableTimerExW call @0x{call_off:x}: "
            f"pre={bytes(buf[call_off - 9 : call_off]).hex(' ')} "
            f"post={bytes(buf[call_off + 5 : call_off + 11]).hex(' ')}"
        )

    # Replace 5-byte __stdcall(4) call with: add esp, 16; xor eax, eax (falls into CreateWaitableTimerW)
    buf[call_off : call_off + 5] = bytes.fromhex("83 c4 10 33 c0")

    # Rename IMAGE_IMPORT_BY_NAME in place: Hint=0 + "CreateWaitableTimerW\0\0\0"
    old_name = b"CreateWaitableTimerExW\x00"
    new_name = b"CreateWaitableTimerW\x00\x00\x00"
    if bytes(buf[hn_off + 2 : hn_off + 2 + len(old_name)]) != old_name:
        raise RuntimeError(f"{src}: unexpected Hint/Name string @0x{hn_off:x}")
    struct.pack_into("<H", buf, hn_off, 0)
    buf[hn_off + 2 : hn_off + 2 + len(new_name)] = new_name

    # Recompute PE checksum
    new_chk = pe_checksum(buf, pe["chk_off"])
    struct.pack_into("<I", buf, pe["chk_off"], new_chk)

    # Self-verify patched binary
    check = parse_pe(buf)
    if key in check["iat_va"]:
        raise RuntimeError(f"{src}: CreateWaitableTimerExW still present after patch")
    if check["stored_chk"] != check["calc_chk"]:
        raise RuntimeError(f"{src}: PE checksum mismatch after patch")

    dst.write_bytes(buf)
    return f"patched call @0x{call_off:x} -> CreateWaitableTimerW fallback (chk=0x{new_chk:08x})"


def patch_pe_subsystem_52(src: Path, dst: Path, expected_machine: int) -> str:
    """Ensure PE OS/Subsystem versions are <= 5.2 and recompute PE checksum."""
    buf = bytearray(src.read_bytes())
    pe = parse_pe(buf)
    if pe["machine"] != expected_machine:
        raise RuntimeError(f"{src}: expected machine 0x{expected_machine:04x}, got 0x{pe['machine']:04x}")

    changed = False
    if pe["os"] > (5, 2):
        struct.pack_into("<HH", buf, pe["opt"] + 40, 5, 2)
        changed = True
    if pe["sub"] > (5, 2):
        struct.pack_into("<HH", buf, pe["opt"] + 48, 5, 2)
        changed = True

    if changed:
        new_chk = pe_checksum(buf, pe["chk_off"])
        struct.pack_into("<I", buf, pe["chk_off"], new_chk)
        dst.write_bytes(buf)
        return f"lowered OS={pe['os'][0]}.{pe['os'][1]}/Sub={pe['sub'][0]}.{pe['sub'][1]} -> 5.2 (chk=0x{new_chk:08x})"

    dst.write_bytes(buf)
    return f"already OS={pe['os'][0]}.{pe['os'][1]}/Sub={pe['sub'][0]}.{pe['sub'][1]}"


def verify_haxm_xp64(haxm_sys: Path) -> str:
    """Verify patched IntelHaxm_xp64.sys is valid x64 NT 5.2 kernel driver."""
    pe = parse_pe(haxm_sys.read_bytes())
    if pe["machine"] != MACHINE_AMD64:
        raise RuntimeError(f"{haxm_sys}: expected x64 driver, got 0x{pe['machine']:04x}")
    if pe["os"] > (5, 2) or pe["sub"] > (5, 2):
        raise RuntimeError(f"{haxm_sys}: OS={pe['os']} Sub={pe['sub']} exceeds NT 5.2")
    if pe["stored_chk"] != pe["calc_chk"]:
        raise RuntimeError(
            f"{haxm_sys}: bad PE checksum (stored=0x{pe['stored_chk']:08x}, calc=0x{pe['calc_chk']:08x})"
        )
    dlls = sorted(pe["imports"])
    if dlls != ["ntoskrnl.exe"]:
        raise RuntimeError(f"{haxm_sys}: unexpected kernel imports: {dlls}")
    return f"x64 OS={pe['os'][0]}.{pe['os'][1]} Sub={pe['sub'][0]}.{pe['sub'][1]} chk=0x{pe['stored_chk']:08x} ({haxm_sys.stat().st_size:,d} B)"


# ---------------------------------------------------------------------------
# Source discovery & WINNT.SIF helpers
# ---------------------------------------------------------------------------

def resolve_release_usa(ntvdm_dir: Path) -> Path:
    """Return path to extracted release_usa/usa/, extracting zip if needed."""
    usa = ntvdm_dir / "release_usa" / "usa"
    if (usa / "dos" / "ntvdm.exe").is_file():
        return usa
    zip_path = ntvdm_dir / "ntvdmx64_haxm_fre_usa.zip"
    if not zip_path.is_file():
        raise FileNotFoundError(
            f"[ntvdmx64] Missing {usa / 'dos/ntvdm.exe'} and {zip_path}"
        )
    out_dir = ntvdm_dir / "release_usa"
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True)
    with zipfile.ZipFile(zip_path) as zf:
        zf.extractall(out_dir)
    if not (usa / "dos" / "ntvdm.exe").is_file():
        raise RuntimeError(f"[ntvdmx64] Extracted {zip_path} but {usa / 'dos/ntvdm.exe'} not found")
    return usa


def ensure_oempreinstall_yes(winnt_sif: Path) -> bool:
    txt = winnt_sif.read_text(encoding="latin-1", errors="replace")
    new_txt, count = re.subn(
        r"(?im)^(\s*OemPreinstall\s*=\s*)No\b", r"\1Yes", txt, count=1
    )
    if count:
        winnt_sif.write_bytes(new_txt.encode("ascii", errors="replace"))
        return True
    if not re.search(r"(?im)^\s*OemPreinstall\s*=\s*Yes\b", txt):
        m = re.search(r"(?im)^(\s*\[Unattended\]\s*\r?\n)", txt)
        if m:
            pos = m.end()
            new_txt = txt[:pos] + "    OemPreinstall=Yes\r\n" + txt[pos:]
            winnt_sif.write_bytes(new_txt.encode("ascii", errors="replace"))
            return True
    return False


def ensure_guirunonce_cmd(winnt_sif: Path, cmd: str) -> str:
    txt = winnt_sif.read_text(encoding="latin-1", errors="replace")
    if cmd.lower() in txt.lower():
        return "already present"
    entry = f'    "{cmd}"'
    m = re.search(r"(?im)^\s*\[GuiRunOnce\]\s*$", txt)
    if m:
        pos = m.end()
        m_next = re.search(r"(?m)^\s*\[[^\]]+\]\s*$", txt[pos:])
        ins = pos + m_next.start() if m_next else len(txt)
        before = txt[:ins].rstrip("\r\n")
        after = txt[ins:]
        sep = "\r\n\r\n" if after else "\r\n"
        new_txt = before + "\r\n" + entry + sep + after.lstrip("\r\n")
    else:
        new_txt = txt.rstrip("\r\n") + "\r\n\r\n[GuiRunOnce]\r\n" + entry + "\r\n"
    winnt_sif.write_bytes(new_txt.encode("ascii", errors="replace"))
    return "added"


# ---------------------------------------------------------------------------
# Clean XP x64 INF + silent first-logon installer
# ---------------------------------------------------------------------------

NTVDMREG_INF = """\
[Version]
Signature="$Windows NT$"

[DefaultInstall]
AddReg=Ntvdm.Core.AddReg,Ntvdm.Ldntvdm.AddReg,Ntvdm.PifProp.AddReg

[DefaultInstall.Services]
AddService=IntelHaxmNtvdm,0,HAXM.Service

[HAXM.Service]
DisplayName="Intel HAXM driver with enhancements for NTVDMx64"
ServiceType=1
StartType=2
ErrorControl=0
ServiceBinary=%12%\\IntelHaxmNtvdm.sys
Description="Intel HAXM driver with enhancements for NTVDMx64"

[Ntvdm.Core.AddReg]
; AppInit_DLLs enablement (x64 + WOW6432Node; AppInit_DLLs value appended by NTVDMGO.CMD)
HKLM,"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows","LoadAppInit_DLLs",0x00010001,1
HKLM,"SOFTWARE\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Windows","LoadAppInit_DLLs",0x00010001,1

; Virtual Device Drivers & WOW subsystem config
HKLM,"SYSTEM\\CurrentControlSet\\Control\\VirtualDeviceDrivers","VDD",0x00010002,
HKLM,"SYSTEM\\CurrentControlSet\\Control\\WOW","DefaultSeparateVDM",,"no"
HKLM,"SYSTEM\\CurrentControlSet\\Control\\WOW","KnownDLLs",,"comm.drv commdlg.dll ctl3dv2.dll ddeml.dll keyboard.drv lanman.drv mmsystem.dll mouse.drv netapi.dll olecli.dll olesvr.dll pmspl.dll shell.dll sound.drv system.drv toolhelp.dll vga.drv wfwnet.drv win87em.dll winoldap.mod winsock.dll winspool.exe wowdeb.exe timer.drv compobj.dll storage.dll ole2.dll ole2disp.dll ole2nls.dll typelib.dll msvideo.dll avifile.dll msacm.dll mciavi.drv mciseq.drv mciwave.drv progman.exe avicap.dll mapi.dll"
HKLM,"SYSTEM\\CurrentControlSet\\Control\\WOW","LPT_timeout",,"15"
HKLM,"SYSTEM\\CurrentControlSet\\Control\\WOW","SharedWowTimeout",0x00010001,0x00000e10
HKLM,"SYSTEM\\CurrentControlSet\\Control\\WOW","DisallowedPolicyDefault",0x00010001,0
HKLM,"SYSTEM\\CurrentControlSet\\Control\\WOW","NTVDMInstalled",0x00010001,1

; Win16 MCI drivers (VFW16)
HKLM,"SOFTWARE\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\MCI","AVIVideo",0x00000002,"mciavi.drv"
HKLM,"SOFTWARE\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\MCI","CDAudio",0x00000002,"mcicda.drv"
HKLM,"SOFTWARE\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\MCI","Sequencer",0x00000002,"mciseq.drv"
HKLM,"SOFTWARE\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\MCI","WaveAudio",0x00000002,"mciwave.drv"

; AppCompat layers for ntvdm.exe (XP-applicable flags only; omits Vista DISABLEDWM)
HKLM,"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Layers","%11%\\ntvdm.exe",0x0,"~ DISABLETHEMES DISABLETHEMEMENUS"
HKLM,"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Layers","%16425%\\ntvdm.exe",0x0,"~ DISABLETHEMES DISABLETHEMEMENUS"

[Ntvdm.Ldntvdm.AddReg]
HKLM,"SOFTWARE\\ldntvdm"
HKLM,"SOFTWARE\\WOW6432Node\\ldntvdm"

[Ntvdm.Ldntvdm.AddReg.Security]
"D:(A;CI;KA;;;WD)"

[Ntvdm.PifProp.AddReg]
HKCR,"CLSID\\{86F19A00-42A0-1069-A2E9-08002B30309D}",,0x0,".PIF file property pages"
HKCR,"CLSID\\{86F19A00-42A0-1069-A2E9-08002B30309D}\\InprocServer32",,0x0,"pifprop.dll"
HKCR,"CLSID\\{86F19A00-42A0-1069-A2E9-08002B30309D}\\InprocServer32","ThreadingModel",0x0,"Apartment"
HKCR,"batfile\\shellex\\PropertySheetHandlers\\PifProps",,0x0,"{86F19A00-42A0-1069-A2E9-08002B30309D}"
HKCR,"cmdfile\\shellex\\PropertySheetHandlers\\PifProps",,0x0,"{86F19A00-42A0-1069-A2E9-08002B30309D}"
HKCR,"comfile\\shellex\\PropertySheetHandlers\\PifProps",,0x0,"{86F19A00-42A0-1069-A2E9-08002B30309D}"
HKCR,"exefile\\shellex\\PropertySheetHandlers\\PifProps",,0x0,"{86F19A00-42A0-1069-A2E9-08002B30309D}"
HKCR,"piffile\\shellex\\PropertySheetHandlers\\PifProps",,0x0,"{86F19A00-42A0-1069-A2E9-08002B30309D}"
HKLM,"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Shell Extensions\\Approved","{86F19A00-42A0-1069-A2E9-08002B30309D}",0x0,".PIF file property pages"
HKCR,"CLSID\\{86F19A00-42A0-1069-A2E9-08002B30309D}",,0x4000,".PIF file property pages"
HKCR,"CLSID\\{86F19A00-42A0-1069-A2E9-08002B30309D}\\InprocServer32",,0x4000,"pifprop.dll"
HKCR,"CLSID\\{86F19A00-42A0-1069-A2E9-08002B30309D}\\InprocServer32","ThreadingModel",0x4000,"Apartment"
HKLM,"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Shell Extensions\\Approved","{86F19A00-42A0-1069-A2E9-08002B30309D}",0x4000,".PIF file property pages"
"""


def build_ntvdmgo_cmd() -> str:
    link_list = " ".join(HARDLINK_DOS_FILES)
    return f"""\
@echo off
setlocal EnableDelayedExpansion
set "SRC=%SystemRoot%\\System32\\NTVDMX64"
set "LOG=%SystemRoot%\\NTVDMX64.LOG"

echo === NTVDMx64 XP x64 First-Logon Install === > "%LOG%"
echo SRC=%SRC% >> "%LOG%"
echo SystemRoot=%SystemRoot% >> "%LOG%"
if not exist "%SRC%\\dos\\ntvdm.exe" (
  echo ERROR: Payload missing at %SRC% >> "%LOG%"
  exit /b 1
)

rem 1. Install patched NT 5.2 HAXM driver
copy /y "%SRC%\\haxm\\IntelHaxmNtvdm.sys" "%SystemRoot%\\System32\\drivers\\IntelHaxmNtvdm.sys" >> "%LOG%" 2>&1

rem 2. Back up native SysWOW64 stubs replaced by WOW32 / OLE2XP
if not exist "%SystemRoot%\\Symbols\\Backup" md "%SystemRoot%\\Symbols\\Backup" >> "%LOG%" 2>&1
for %%F in (wow32.dll user.exe ole2nls.dll storage.dll) do (
  if exist "%SystemRoot%\\SysWOW64\\%%F" if not exist "%SystemRoot%\\Symbols\\Backup\\%%F" (
    attrib -r -s -h "%SystemRoot%\\SysWOW64\\%%F" >nul 2>&1
    move /y "%SystemRoot%\\SysWOW64\\%%F" "%SystemRoot%\\Symbols\\Backup\\%%F" >> "%LOG%" 2>&1
  )
)

rem 3. Deploy DOS, WOW32, OLE2XP, VFW16, PIF shell extensions, dbghelp, and 5.1 ldntvdm
xcopy /y /r "%SRC%\\dos\\*" "%SystemRoot%\\SysWOW64\\" >> "%LOG%" 2>&1
xcopy /y /r "%SRC%\\wow32\\*" "%SystemRoot%\\SysWOW64\\" >> "%LOG%" 2>&1
xcopy /y /r "%SRC%\\ole2\\*" "%SystemRoot%\\SysWOW64\\" >> "%LOG%" 2>&1
if not exist "%SystemRoot%\\SYSTEM" md "%SystemRoot%\\SYSTEM" >> "%LOG%" 2>&1
xcopy /y /r "%SRC%\\vfw16\\*" "%SystemRoot%\\SYSTEM\\" >> "%LOG%" 2>&1
if not exist "%SystemRoot%\\_default.pif" copy /y "%SRC%\\windows\\_default.pif" "%SystemRoot%\\_default.pif" >> "%LOG%" 2>&1

copy /y "%SRC%\\shell\\pificon64.dll" "%SystemRoot%\\System32\\pificon.dll" >> "%LOG%" 2>&1
copy /y "%SRC%\\shell\\pificon32.dll" "%SystemRoot%\\SysWOW64\\pificon.dll" >> "%LOG%" 2>&1
copy /y "%SRC%\\shell\\pifprop64.dll" "%SystemRoot%\\System32\\pifprop.dll" >> "%LOG%" 2>&1
copy /y "%SRC%\\shell\\pifprop32.dll" "%SystemRoot%\\SysWOW64\\pifprop.dll" >> "%LOG%" 2>&1

xcopy /e /i /y /r "%SRC%\\symbols\\dbghelp" "%SystemRoot%\\Symbols\\dbghelp" >> "%LOG%" 2>&1
copy /y "%SRC%\\ldntvdm\\system32\\ldntvdm.dll" "%SystemRoot%\\System32\\ldntvdm.dll" >> "%LOG%" 2>&1
copy /y "%SRC%\\ldntvdm\\syswow64\\ldntvdm.dll" "%SystemRoot%\\SysWOW64\\ldntvdm.dll" >> "%LOG%" 2>&1

rem 4. Hardlink 26 DOS binaries from SysWOW64 -> System32 for 64-bit cmd.exe access
for %%F in ({link_list}) do (
  if exist "%SystemRoot%\\SysWOW64\\%%F" (
    if exist "%SystemRoot%\\System32\\%%F" del /f /q "%SystemRoot%\\System32\\%%F" >> "%LOG%" 2>&1
    fsutil hardlink create "%SystemRoot%\\System32\\%%F" "%SystemRoot%\\SysWOW64\\%%F" >> "%LOG%" 2>&1
  )
)

rem 5. Grant Symbol cache and loader DLL permissions
if exist "%SystemRoot%\\System32\\icacls.exe" (
  icacls "%SystemRoot%\\Symbols" /grant *S-1-1-0:(OI)(CI)F /T >> "%LOG%" 2>&1
  icacls "%SystemRoot%\\System32\\ldntvdm.dll" /grant *S-1-1-0:(RX) >> "%LOG%" 2>&1
  icacls "%SystemRoot%\\SysWOW64\\ldntvdm.dll" /grant *S-1-1-0:(RX) >> "%LOG%" 2>&1
) else (
  echo y|cacls "%SystemRoot%\\Symbols" /e /t /g Everyone:F >> "%LOG%" 2>&1
  echo y|cacls "%SystemRoot%\\System32\\ldntvdm.dll" /e /g Everyone:R >> "%LOG%" 2>&1
  echo y|cacls "%SystemRoot%\\SysWOW64\\ldntvdm.dll" /e /g Everyone:R >> "%LOG%" 2>&1
)

rem 6. Apply registry keys, ldntvdm ACLs, pifprop shell ext, and IntelHaxmNtvdm service
rundll32.exe setupapi.dll,InstallHinfSection DefaultInstall 128 %SRC%\\ntvdmreg.inf >> "%LOG%" 2>&1
sc start IntelHaxmNtvdm >> "%LOG%" 2>&1

rem 7. Register PIF icon handlers (64-bit + 32-bit)
"%SystemRoot%\\System32\\regsvr32.exe" /s "%SystemRoot%\\System32\\pificon.dll" >> "%LOG%" 2>&1
"%SystemRoot%\\SysWOW64\\regsvr32.exe" /s "%SystemRoot%\\SysWOW64\\pificon.dll" >> "%LOG%" 2>&1

rem 8. Append ldntvdm.dll to AppInit_DLLs (x64 + WOW6432Node) without clobbering existing entries
call :append_appinit "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows"
call :append_appinit "HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Windows"

rem 9. Best-effort symbol fetch (safe if offline; re-run reload-symcache.cmd once online)
if exist "%SRC%\\util\\symfetch.exe" (
  "%SRC%\\util\\symfetch.exe" "%SystemRoot%\\System32\\kernel32.dll" >> "%LOG%" 2>&1
  "%SRC%\\util\\symfetch.exe" "%SystemRoot%\\SysWOW64\\kernel32.dll" >> "%LOG%" 2>&1
)

echo === NTVDMx64 Install Complete === >> "%LOG%"
exit /b 0

:append_appinit
set "KEY=%~1"
set "CUR="
for /f "skip=2 tokens=2*" %%A in ('reg query "%KEY%" /v AppInit_DLLs 2^>nul') do set "CUR=%%B"
if not defined CUR (
  reg add "%KEY%" /v AppInit_DLLs /t REG_SZ /f /d "ldntvdm.dll" >> "%LOG%" 2>&1
  exit /b 0
)
echo %CUR%| findstr /i /c:"ldntvdm.dll" >nul
if errorlevel 1 (
  reg add "%KEY%" /v AppInit_DLLs /t REG_SZ /f /d "%CUR% ldntvdm.dll" >> "%LOG%" 2>&1
)
exit /b 0
"""


RELOAD_SYMCACHE_CMD = """\
@echo off
setlocal
echo Rebuilding NTVDMx64 symbol cache...
reg delete "HKLM\\SOFTWARE\\ldntvdm" /f >nul 2>&1
reg delete "HKLM\\SOFTWARE\\WOW6432Node\\ldntvdm" /f >nul 2>&1
rundll32.exe setupapi.dll,InstallHinfSection DefaultInstall 128 %SystemRoot%\\System32\\NTVDMX64\\ntvdmreg.inf
if exist "%SystemRoot%\\System32\\NTVDMX64\\util\\symfetch.exe" (
  "%SystemRoot%\\System32\\NTVDMX64\\util\\symfetch.exe" "%SystemRoot%\\System32\\kernel32.dll"
  "%SystemRoot%\\System32\\NTVDMX64\\util\\symfetch.exe" "%SystemRoot%\\SysWOW64\\kernel32.dll"
)
rundll32.exe "%SystemRoot%\\System32\\ldntvdm.dll",RebuildSymbolCache
echo Done.
"""


# ---------------------------------------------------------------------------
# Stage entry point
# ---------------------------------------------------------------------------

def stage_clean_payload(ntvdm_dir: Path, payload_root: Path) -> dict:
    """Build the clean, NT-5.2-patched XP x64 payload under payload_root."""
    usa = resolve_release_usa(ntvdm_dir)
    haxm_xp64 = ntvdm_dir / "IntelHaxm_xp64.sys"
    if not haxm_xp64.is_file():
        raise FileNotFoundError(f"[ntvdmx64] Missing patched XP x64 HAXM driver: {haxm_xp64}")
    haxm_summary = verify_haxm_xp64(haxm_xp64)

    if payload_root.exists():
        shutil.rmtree(payload_root)
    for sub in (
        "haxm",
        "dos",
        "windows",
        "wow32",
        "ole2",
        "vfw16",
        "shell",
        "ldntvdm/system32",
        "ldntvdm/syswow64",
        "symbols/dbghelp/x64",
        "symbols/dbghelp/x86",
        "util",
    ):
        (payload_root / sub).mkdir(parents=True, exist_ok=True)

    # 1. Patched HAXM driver
    shutil.copy2(haxm_xp64, payload_root / "haxm" / "IntelHaxmNtvdm.sys")

    # 2. DOS payload (drop csrstub.exe, xactsrv.dll, NetRap.dll; separate _default.pif; patch ntvdm.exe)
    ntvdm_note = ""
    dos_count = 0
    for p in sorted((usa / "dos").iterdir()):
        if not p.is_file():
            continue
        lo = p.name.lower()
        if lo == "_default.pif":
            shutil.copy2(p, payload_root / "windows" / "_default.pif")
            continue
        if lo in DOS_SKIP:
            continue
        dst = payload_root / "dos" / p.name
        if lo == "ntvdm.exe":
            ntvdm_note = patch_ntvdm_exe(p, dst)
        else:
            shutil.copy2(p, dst)
        dos_count += 1

    # 3. WOW32 payload (drop Win7 write.exe)
    wow_count = 0
    for p in sorted((usa / "wow32").iterdir()):
        if not p.is_file() or p.name.lower() in WOW32_SKIP:
            continue
        shutil.copy2(p, payload_root / "wow32" / p.name)
        wow_count += 1

    # 4. OLE2XP subset only (keeps native XP x64 compobj/ole2/olethk32)
    for name in OLE2_XP_KEEP:
        shutil.copy2(usa / "ole2" / name, payload_root / "ole2" / name)

    # 5. VFW16 runtime files only (drops 3 .sym files)
    vfw_map = {p.name.lower(): p for p in (usa / "vfw16").iterdir() if p.is_file()}
    for name in VFW16_KEEP:
        shutil.copy2(vfw_map[name], payload_root / "vfw16" / vfw_map[name].name)

    # 6. PIF shell extensions (x64 + x86)
    for name in SHELL_KEEP:
        shutil.copy2(usa / "shell" / name, payload_root / "shell" / name)

    # 7. NT 5.x ldntvdm loaders only (patched to OS/Sub 5.2)
    ld64_note = patch_pe_subsystem_52(
        usa / "ldntvdm" / "system32" / "5.1" / "ldntvdm.dll",
        payload_root / "ldntvdm" / "system32" / "ldntvdm.dll",
        MACHINE_AMD64,
    )
    ld32_note = patch_pe_subsystem_52(
        usa / "ldntvdm" / "syswow64" / "5.1" / "ldntvdm.dll",
        payload_root / "ldntvdm" / "syswow64" / "ldntvdm.dll",
        MACHINE_I386,
    )

    # 8. dbghelp / symsrv only (drops all 56 PDB/SYM/debugger files)
    for arch in ("x64", "x86"):
        for name in DBGHELP_KEEP:
            shutil.copy2(
                usa / "symbols" / "dbghelp" / arch / name,
                payload_root / "symbols" / "dbghelp" / arch / name,
            )

    # 9. symfetch.exe only (drops WfpReplace.exe)
    shutil.copy2(usa / "util" / "symfetch.exe", payload_root / "util" / "symfetch.exe")

    # 10. Clean XP x64 INF + reload helper
    (payload_root / "ntvdmreg.inf").write_bytes(NTVDMREG_INF.replace("\n", "\r\n").encode("ascii"))
    (payload_root / "reload-symcache.cmd").write_bytes(
        RELOAD_SYMCACHE_CMD.replace("\n", "\r\n").encode("ascii")
    )

    # Strict ISO-9660 Level 2 filename length guard (<= 31 chars)
    staged_files = [p for p in payload_root.rglob("*") if p.is_file()]
    for p in staged_files:
        if len(p.name) > 31:
            raise RuntimeError(f"[ntvdmx64] Staged filename exceeds 31 chars: {p}")

    return {
        "files": len(staged_files),
        "bytes": sum(p.stat().st_size for p in staged_files),
        "dos_count": dos_count,
        "wow_count": wow_count,
        "haxm": haxm_summary,
        "ntvdm": ntvdm_note,
        "ld64": ld64_note,
        "ld32": ld32_note,
    }


def apply_ntvdmx64(build_dir: Path, ntvdm_dir: Path) -> None:
    """Integrate NTVDMx64 into an XP x64 ISO staging tree before mkisofs."""
    build_dir = Path(build_dir)
    ntvdm_dir = Path(ntvdm_dir)
    oem_sys32 = build_dir / "$OEM$" / "$$" / "System32"
    payload_root = oem_sys32 / "NTVDMX64"
    winnt_sif = build_dir / "AMD64" / "WINNT.SIF"
    if not winnt_sif.is_file():
        raise FileNotFoundError(f"[ntvdmx64] Missing {winnt_sif}")

    print(f"[ntvdmx64] Staging clean XP x64 NTVDMx64 (HAXM) payload from {ntvdm_dir} ...")
    stats = stage_clean_payload(ntvdm_dir, payload_root)

    go_cmd = oem_sys32 / "NTVDMGO.CMD"
    go_cmd.write_bytes(build_ntvdmgo_cmd().replace("\n", "\r\n").encode("ascii"))

    flipped_oem = ensure_oempreinstall_yes(winnt_sif)
    gro_status = ensure_guirunonce_cmd(winnt_sif, r"cmd.exe /c %SystemRoot%\System32\NTVDMGO.CMD")

    print(f"  [ntvdmx64] HAXM:   {stats['haxm']}")
    print(f"  [ntvdmx64] ntvdm:  {stats['ntvdm']}")
    print(f"  [ntvdmx64] ld64:   {stats['ld64']}")
    print(f"  [ntvdmx64] ld32:   {stats['ld32']}")
    print(
        f"  [ntvdmx64] Staged {stats['files']} clean files ({stats['bytes'] / (1024 * 1024):.2f} MB) "
        f"-> {payload_root} (DOS={stats['dos_count']}, WOW32={stats['wow_count']}, OLE2XP=4, VFW16=6)"
    )
    print(
        f"  [ntvdmx64] GuiRunOnce: {go_cmd} (OemPreinstall flipped={flipped_oem}, GuiRunOnce={gro_status})"
    )


if __name__ == "__main__":
    import argparse
    import tempfile

    ap = argparse.ArgumentParser(description="Verify/test NTVDMx64 XP x64 payload preparation.")
    ap.add_argument("--dir", default="NTVDMx64", help="NTVDMx64 directory (default: NTVDMx64)")
    ap.add_argument("--verify-only", action="store_true", help="Stage into a temp dir and audit all PEs")
    ns = ap.parse_args()

    if not ns.verify_only:
        ap.error("Pass --verify-only when running standalone, or use build.py --ntvdmx64.")

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td) / "NTVDMX64"
        info = stage_clean_payload(Path(ns.dir), tmp)
        print("Standalone staging PASSED:")
        for k, v in info.items():
            print(f"  {k}: {v}")
        bad = []
        for p in sorted(tmp.rglob("*")):
            if not p.is_file() or p.suffix.lower() not in (".exe", ".dll", ".sys", ".drv"):
                continue
            try:
                pe = parse_pe(p.read_bytes())
            except RuntimeError:
                continue  # 16-bit NE/MZ
            rel = str(p.relative_to(tmp))
            if pe["sub"] > (5, 2) or (not rel.startswith("symbols/") and pe["os"] > (5, 2)):
                bad.append((rel, pe["os"], pe["sub"]))
            if ("kernel32.dll", "CreateWaitableTimerExW") in pe["iat_va"]:
                bad.append((rel, "CreateWaitableTimerExW still imported"))
            if "netutils.dll" in pe["imports"]:
                bad.append((rel, "netutils.dll still imported"))
            if p.suffix.lower() == ".sys" and pe["stored_chk"] != pe["calc_chk"]:
                bad.append((rel, "bad driver checksum"))
        print(f"PE post-stage audit issues: {len(bad)}")
        for b in bad:
            print("  ISSUE:", b)
        raise SystemExit(1 if bad else 0)
