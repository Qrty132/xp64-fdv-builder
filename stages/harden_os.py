#!/usr/bin/env python3
"""MMC-safe, Spooler-safe, FDV-aware OS hardening stage for XP x64 ISO trees.

Run AFTER FDV Stages 3-6 (and before mkisofs) so FDV hive rewrites cannot
overwrite hardened values. Modifies only live components verified in P22.
"""
from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

ADDREG_RE = re.compile(
    r'^\s*(HKLM|HKCU|HKCR|HKU)\s*,\s*"([^"]+)"\s*,\s*"([^"]*)"\s*,',
    re.I,
)
SECTION_RE = re.compile(r"^\s*\[([^\]]+)\]\s*$")
STARTTYPE_RE = re.compile(r"^(\s*StartType\s*=\s*)([^;\r\n]+?)(?=\s*(?:;|$))(.*)$", re.I)
SCE_REGVAL_RE = re.compile(r"^(\s*(MACHINE\\[^=]+?)\s*=\s*)([^;\r\n]+?)(?=\s*(?:;|$))(.*)$", re.I)
FDV_SHAREDACCESS_RE = re.compile(
    r'^(\s*);FDV\s+(HKLM,"SYSTEM\\CurrentControlSet\\Services\\SharedAccess(?:\\Parameters|\\Setup)?"\s*(?:,.*)?)$',
    re.I,
)


def read_text_auto(path: Path) -> tuple[str, str]:
    raw = path.read_bytes()
    if raw.startswith(b"\xff\xfe"):
        return raw.decode("utf-16-le")[1:], "utf-16-le-bom"
    if raw.startswith(b"\xfe\xff"):
        return raw.decode("utf-16-be")[1:], "utf-16-be-bom"
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig"), "utf-8-sig"
    return raw.decode("cp1252", errors="replace"), "cp1252"


def write_text_crlf(path: Path, text: str, enc: str) -> None:
    norm = text.replace("\r\n", "\n").replace("\r", "\n").replace("\n", "\r\n")
    if enc == "utf-16-le-bom":
        path.write_bytes(b"\xff\xfe" + norm.encode("utf-16-le"))
    elif enc == "utf-16-be-bom":
        path.write_bytes(b"\xfe\xff" + norm.encode("utf-16-be"))
    elif enc == "utf-8-sig":
        path.write_bytes(b"\xef\xbb\xbf" + norm.encode("utf-8"))
    else:
        path.write_bytes(norm.encode("cp1252", errors="replace"))


def _strip_comment(line: str) -> str:
    in_quote = False
    for i, ch in enumerate(line):
        if ch == '"':
            in_quote = not in_quote
        elif ch == ";" and not in_quote:
            return line[:i]
    return line


def _extract_cab_single(cab_path: Path, out_dir: Path) -> Path | None:
    r = subprocess.run(
        ["cabextract", "-q", "-d", str(out_dir), str(cab_path)],
        capture_output=True,
    )
    if r.returncode != 0:
        return None
    files = sorted(p for p in out_dir.iterdir() if p.is_file())
    return files[0] if files else None


def _repack_and_verify_cab(cab_path: Path, src_file: Path, work_dir: Path) -> int:
    with tempfile.TemporaryDirectory() as td_out, tempfile.TemporaryDirectory() as td_chk:
        tmp_cab = Path(td_out) / cab_path.name
        subprocess.run(
            ["gcab", "-c", "-z", str(tmp_cab), src_file.name],
            cwd=str(work_dir),
            check=True,
        )
        subprocess.run(["cabextract", "-q", "-d", td_chk, str(tmp_cab)], check=True)
        chk_file = Path(td_chk) / src_file.name
        if not chk_file.exists() or chk_file.read_bytes() != src_file.read_bytes():
            raise RuntimeError(f"CAB round-trip mismatch for {cab_path.name}")
        size = tmp_cab.stat().st_size
        shutil.copy2(tmp_cab, cab_path)
        return size


def supports_cwd_illegal_in_dll_search(amd64_dir: Path) -> str | None:
    needle_a = re.compile(rb"cwdillegalindllsearch", re.I)
    needle_u = re.compile("cwdillegalindllsearch".encode("utf-16-le"), re.I)
    for stem in ("NTDLL.DL_", "NTDLL.DLL", "KERNEL32.DL_", "KERNEL32.DLL"):
        p = amd64_dir / stem
        if not p.exists():
            continue
        if stem.endswith("_"):
            with tempfile.TemporaryDirectory() as td:
                f = _extract_cab_single(p, Path(td))
                data = f.read_bytes() if f else b""
        else:
            data = p.read_bytes()
        if needle_a.search(data) or needle_u.search(data):
            return stem
    return None


def restore_fdv_sharedaccess(inf_path: Path, dry_run: bool) -> list[str]:
    """Uncomment FDV-stripped SharedAccess lines and drop missing WinMgmt dependency."""
    text, enc = read_text_auto(inf_path)
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    dep_re = re.compile(
        r'(HKLM,"SYSTEM\\CurrentControlSet\\Services\\SharedAccess","DependOnService",0x00010000,)"Netman"\s*,\s*"WinMgmt"',
        re.I,
    )
    restored: list[str] = []
    changed = False
    for i, ln in enumerate(lines):
        m = FDV_SHAREDACCESS_RE.match(ln)
        if m:
            new_ln = f"{m.group(1)}{m.group(2)}"
            if dep_re.search(new_ln):
                new_ln = dep_re.sub(r'\1"Netman"', new_ln)
            lines[i] = new_ln
            restored.append(new_ln.strip())
            changed = True
        elif not ln.lstrip().startswith(";") and dep_re.search(ln):
            new_ln = dep_re.sub(r'\1"Netman"', ln)
            lines[i] = new_ln
            restored.append(new_ln.strip())
            changed = True
    if changed and not dry_run:
        write_text_crlf(inf_path, "\n".join(lines), enc)
    return restored


def ensure_oempreinstall_yes(winnt_sif: Path, dry_run: bool) -> bool:
    """Ensure OemPreinstall=Yes in WINNT.SIF so $OEM$ HRDNET.CMD copies even without --drivers."""
    if not winnt_sif.exists():
        print(f"  [harden] WARN {winnt_sif} missing (HRDNET.CMD will not copy)")
        return False
    text, enc = read_text_auto(winnt_sif)
    norm = text.replace("\r\n", "\n").replace("\r", "\n")
    pat = re.compile(r'^([ \t]*OemPreinstall[ \t]*=[ \t]*)"?No"?([ \t]*)$', re.I | re.M)
    new_text, n = pat.subn(r"\1Yes\2", norm)
    if n and not dry_run:
        write_text_crlf(winnt_sif, new_text, enc)
    return bool(n)


def upsert_addreg_entries(
    inf_path: Path,
    entries: list[tuple[str, str, str, str]],
    dry_run: bool,
) -> tuple[list[str], list[str]]:
    """entries: list of (hive, subkey, value_name, flags_and_data)."""
    text, enc = read_text_auto(inf_path)
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")

    desired = {
        (h.lower(), sk.lower().rstrip("\\"), vn.lower()): f'{h},"{sk}","{vn}",{fd}'
        for h, sk, vn, fd in entries
    }
    found_keys: set[tuple[str, str, str]] = set()
    replaced: list[str] = []
    added: list[str] = []

    cur_sec = ""
    addreg_end = -1
    for i, ln in enumerate(lines):
        ms = SECTION_RE.match(ln)
        if ms:
            if cur_sec == "addreg" and addreg_end == -1:
                addreg_end = i
            cur_sec = ms.group(1).strip().lower()
            continue
        if cur_sec != "addreg":
            continue
        raw = _strip_comment(ln).strip()
        if not raw:
            continue
        ma = ADDREG_RE.match(raw)
        if not ma:
            continue
        key = (ma.group(1).lower(), ma.group(2).lower().rstrip("\\"), ma.group(3).lower())
        if key in desired:
            if key in found_keys:
                continue
            found_keys.add(key)
            new_line = desired[key]
            if raw.lower() != new_line.lower():
                replaced.append(f"{ln.strip()}  =>  {new_line}")
                lines[i] = new_line

    if cur_sec == "addreg" and addreg_end == -1:
        addreg_end = len(lines)
    if addreg_end == -1:
        raise RuntimeError(f"[AddReg] section not found in {inf_path.name}")

    insert_lines: list[str] = []
    for h, sk, vn, fd in entries:
        key = (h.lower(), sk.lower().rstrip("\\"), vn.lower())
        if key not in found_keys:
            line = f'{h},"{sk}","{vn}",{fd}'
            insert_lines.append(line)
            added.append(line)

    if insert_lines:
        ins_at = addreg_end
        while ins_at > 0 and not lines[ins_at - 1].strip():
            ins_at -= 1
        block = ["; [harden_os] MMC-safe / Spooler-safe hardening"] + insert_lines
        lines[ins_at:ins_at] = block

    if (replaced or added) and not dry_run:
        write_text_crlf(inf_path, "\n".join(lines), enc)
    return replaced, added


def patch_sce_registry_values_in_cab(
    cab_path: Path,
    section_name: str,
    updates: dict[str, str],
    dry_run: bool,
) -> list[str]:
    if not cab_path.exists():
        print(f"  [harden] SKIP missing {cab_path.name}")
        return []

    changes: list[str] = []
    target_sec = section_name.strip().lower()
    want = {k.lower(): v for k, v in updates.items()}
    seen: set[str] = set()

    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        inf_file = _extract_cab_single(cab_path, td_path)
        if not inf_file:
            print(f"  [harden] WARN could not extract {cab_path.name}")
            return []

        text, enc = read_text_auto(inf_file)
        lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        cur_sec = ""
        for i, ln in enumerate(lines):
            ms = SECTION_RE.match(ln)
            if ms:
                cur_sec = ms.group(1).strip().lower()
                continue
            if cur_sec != target_sec or ln.lstrip().startswith(";"):
                continue
            m = SCE_REGVAL_RE.match(ln)
            if not m:
                continue
            key_lo = m.group(2).strip().lower()
            if key_lo in want:
                seen.add(key_lo)
                old_val = m.group(3).strip()
                new_val = want[key_lo]
                if old_val != new_val:
                    lines[i] = f"{m.group(1)}{new_val}{m.group(4)}"
                    changes.append(f"{cab_path.name} [{section_name}]: {m.group(2).strip()} {old_val} -> {new_val}")

        for missing in sorted(set(want) - seen):
            print(f"  [harden] WARN {missing} not found in [{section_name}] of {cab_path.name}")

        if changes and not dry_run:
            write_text_crlf(inf_file, "\n".join(lines), enc)
            size = _repack_and_verify_cab(cab_path, inf_file, td_path)
            print(f"  [harden] Repacked {cab_path.name} ({size}B, verified OK)")

    return changes


def patch_addreg_section_in_cab(
    cab_path: Path,
    section_name: str,
    entries: list[tuple[str, str, str, str]],
    dry_run: bool,
) -> list[str]:
    """Update existing AddReg lines inside a named section of a CABbed INF."""
    if not cab_path.exists():
        print(f"  [harden] SKIP missing {cab_path.name}")
        return []

    target_sec = section_name.strip().lower()
    desired = {
        (h.lower(), sk.lower().rstrip("\\"), vn.lower()): f'{h},"{sk}","{vn}",{fd}'
        for h, sk, vn, fd in entries
    }
    seen: set[tuple[str, str, str]] = set()
    changes: list[str] = []

    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        inf_file = _extract_cab_single(cab_path, td_path)
        if not inf_file:
            print(f"  [harden] WARN could not extract {cab_path.name}")
            return []

        text, enc = read_text_auto(inf_file)
        lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        cur_sec = ""
        for i, ln in enumerate(lines):
            ms = SECTION_RE.match(ln)
            if ms:
                cur_sec = ms.group(1).strip().lower()
                continue
            if cur_sec != target_sec:
                continue
            raw = _strip_comment(ln).strip()
            if not raw:
                continue
            ma = ADDREG_RE.match(raw)
            if not ma:
                continue
            key = (ma.group(1).lower(), ma.group(2).lower().rstrip("\\"), ma.group(3).lower())
            if key in desired:
                seen.add(key)
                new_line = desired[key]
                if raw.lower() != new_line.lower():
                    lines[i] = new_line
                    changes.append(f"{cab_path.name} [{section_name}]: {raw} => {new_line}")

        for missing in sorted(set(desired) - seen):
            print(f"  [harden] WARN {missing} not found in [{section_name}] of {cab_path.name}")

        if changes and not dry_run:
            write_text_crlf(inf_file, "\n".join(lines), enc)
            size = _repack_and_verify_cab(cab_path, inf_file, td_path)
            print(f"  [harden] Repacked {cab_path.name} ({size}B, verified OK)")

    return changes


def patch_service_start_in_cab(
    cab_path: Path,
    services: list[str],
    dry_run: bool,
) -> list[str]:
    if not cab_path.exists():
        print(f"  [harden] SKIP missing {cab_path.name}")
        return []

    changes: list[str] = []
    target_svcs = {s.lower() for s in services}

    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        inf_file = _extract_cab_single(cab_path, td_path)
        if not inf_file:
            print(f"  [harden] WARN could not extract {cab_path.name}")
            return []

        text, enc = read_text_auto(inf_file)
        lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")

        inst_secs: dict[str, str] = {}
        for ln in lines:
            clean = _strip_comment(ln).strip()
            if not clean or not clean.lower().startswith("addservice") or "=" not in clean:
                continue
            lhs, rhs = clean.split("=", 1)
            if lhs.strip().lower() != "addservice":
                continue
            parts = [p.strip() for p in rhs.split(",")]
            if len(parts) >= 3 and parts[0].lower() in target_svcs:
                inst_secs[parts[2].lower()] = parts[0]

        for m in sorted(target_svcs - {v.lower() for v in inst_secs.values()}):
            print(f"  [harden] WARN AddService={m} not found in {cab_path.name}")

        cur_sec = ""
        updated_secs: set[str] = set()
        for i, ln in enumerate(lines):
            ms = SECTION_RE.match(ln)
            if ms:
                cur_sec = ms.group(1).strip().lower()
                continue
            if cur_sec not in inst_secs:
                continue
            mt = STARTTYPE_RE.match(ln)
            if mt:
                old_val = mt.group(2).strip()
                updated_secs.add(cur_sec)
                if old_val.lower() in {"4", "0x4", "0x00000004"}:
                    continue
                svc_name = inst_secs[cur_sec]
                lines[i] = f"{mt.group(1)}4 ; [harden_os] was {old_val}"
                changes.append(f"{cab_path.name}: {svc_name} [{cur_sec}] StartType {old_val} -> 4")

        for sec_lo in sorted(set(inst_secs) - updated_secs):
            print(f"  [harden] WARN StartType not found in [{sec_lo}] of {cab_path.name}")

        if changes and not dry_run:
            write_text_crlf(inf_file, "\n".join(lines), enc)
            size = _repack_and_verify_cab(cab_path, inf_file, td_path)
            print(f"  [harden] Repacked {cab_path.name} ({size}B, verified OK)")

    return changes


def patch_netfw_in_cab(cab_path: Path, dry_run: bool) -> list[str]:
    if not cab_path.exists():
        print(f"  [harden] SKIP missing {cab_path.name}")
        return []

    changes: list[str] = []
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        inf_file = _extract_cab_single(cab_path, td_path)
        if not inf_file:
            print(f"  [harden] WARN could not extract {cab_path.name}")
            return []

        text, enc = read_text_auto(inf_file)
        lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        for i, ln in enumerate(lines):
            stripped = ln.strip()
            low = stripped.lower()
            if (
                not stripped.startswith(";")
                and "authorizedapplications\\list" in low
                and "sessmgr.exe" in low
            ):
                lines[i] = "; [harden_os] " + ln
                changes.append(f"{cab_path.name}: commented {stripped[:96]}")

        if changes and not dry_run:
            write_text_crlf(inf_file, "\n".join(lines), enc)
            size = _repack_and_verify_cab(cab_path, inf_file, td_path)
            print(f"  [harden] Repacked {cab_path.name} ({size}B, verified OK)")

    return changes


def stage_runonce_net_script(build_dir: Path, allow_lan_print: bool, dry_run: bool) -> Path:
    """Stage $OEM$/$$/System32/HRDNET.CMD to fix Setup-reset EnableICMPRedirect & NetBIOS."""
    script_path = build_dir / "$OEM$" / "$$" / "System32" / "HRDNET.CMD"
    cmd_lines = [
        "@echo off",
        'set LOG=%SystemRoot%\\hrdnet.log',
        'echo [%DATE% %TIME%] HRDNET start > "%LOG%"',
        'reg add "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters" /v EnableICMPRedirect /t REG_DWORD /d 0 /f >> "%LOG%" 2>&1',
    ]
    if not allow_lan_print:
        cmd_lines.append(
            'for /f "tokens=*" %%k in (\'reg query "HKLM\\SYSTEM\\CurrentControlSet\\Services\\NetBT\\Parameters\\Interfaces" 2^>nul ^| find "Tcpip_"\') do (echo %%k >> "%LOG%" & reg add "%%k" /v NetbiosOptions /t REG_DWORD /d 2 /f >> "%LOG%" 2>&1)'
        )
    # Trim non-essential services that GUI Setup / DllInstall resets to Auto
    svc_trims = (
        ("ALG", "disabled"),
        ("stisvc", "demand"),
        ("Themes", "disabled"),
        ("ShellHWDetection", "disabled"),
        ("SENS", "disabled"),
        ("SysmonLog", "disabled"),
        ("EventSystem", "demand"),
    )
    for svc, mode in svc_trims:
        cmd_lines.append(f'sc config {svc} start= {mode} >> "%LOG%" 2>&1')
    # Stop dependents before their parent services (stisvc->ShellHWDetection, SENS->EventSystem)
    for svc in ("ALG", "stisvc", "Themes", "SENS", "SysmonLog"):
        cmd_lines.append(f'sc stop {svc} >> "%LOG%" 2>&1')
    cmd_lines.append("ping -n 3 127.0.0.1 >nul")
    for svc in ("ShellHWDetection", "EventSystem"):
        cmd_lines.append(f'sc stop {svc} >> "%LOG%" 2>&1')
    cmd_lines.append('echo [%DATE% %TIME%] HRDNET done >> "%LOG%"')
    cmd_lines.append("")
    if not dry_run:
        script_path.parent.mkdir(parents=True, exist_ok=True)
        script_path.write_bytes("\r\n".join(cmd_lines).encode("ascii"))
    return script_path


def set_service_start_all_in_inf(
    inf_path: Path,
    service_name: str,
    start_val: int,
    dry_run: bool,
) -> tuple[int, list[str]]:
    text, enc = read_text_auto(inf_path)
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    pat = re.compile(
        rf'^([ \t]*HKLM[ \t]*,[ \t]*"SYSTEM\\CurrentControlSet\\Services\\{re.escape(service_name)}"[ \t]*,[ \t]*"Start"[ \t]*,[ \t]*0x[0-9a-fA-F]+[ \t]*,[ \t]*)([^;\r\n]+?)(?=[ \t]*(?:;|$))(.*)$',
        re.I,
    )
    found = 0
    changes: list[str] = []
    already_vals = {str(start_val), f"0x{start_val:x}", f"0x{start_val:08x}", f"{start_val:02x},00,00,00"}
    for i, ln in enumerate(lines):
        m = pat.match(ln)
        if not m:
            continue
        found += 1
        old_val = m.group(2).strip()
        if old_val.lower() in already_vals:
            continue
        lines[i] = f"{m.group(1)}{start_val}{m.group(3)}"
        changes.append(f"{inf_path.name}:{i+1}: {service_name} Start {old_val} -> {start_val}")
    if changes and not dry_run:
        write_text_crlf(inf_path, "\n".join(lines), enc)
    return found, changes


def ensure_guirunonce_cmd(winnt_sif: Path, cmd: str, dry_run: bool) -> str:
    """Add cmd to [GuiRunOnce] in WINNT.SIF without clobbering existing entries (e.g. EXTRASGO.CMD)."""
    if not winnt_sif.exists():
        print(f"  [harden] WARN {winnt_sif} missing (cannot add [GuiRunOnce])")
        return "missing-winnt-sif"
    text, enc = read_text_auto(winnt_sif)
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    entry = f'    "{cmd}"'
    sec_idx = next((i for i, ln in enumerate(lines) if ln.strip().lower() == "[guirunonce]"), -1)
    if sec_idx != -1:
        end_idx = next(
            (i for i in range(sec_idx + 1, len(lines)) if re.match(r"^\s*\[[^\]]+\]\s*$", lines[i])),
            len(lines),
        )
        if any(cmd.lower() in ln.lower() for ln in lines[sec_idx + 1:end_idx]):
            return "already-present"
        ins_at = end_idx
        while ins_at > sec_idx + 1 and not lines[ins_at - 1].strip():
            ins_at -= 1
        lines.insert(ins_at, entry)
        status = "appended-to-existing"
    else:
        while lines and not lines[-1].strip():
            lines.pop()
        lines.extend(["", "[GuiRunOnce]", entry, ""])
        status = "created-section"
    if not dry_run:
        write_text_crlf(winnt_sif, "\n".join(lines), enc)
    return status


def harden_os(
    build_dir: Path,
    allow_lan_print: bool = False,
    dry_run: bool = False,
) -> None:
    amd64 = build_dir / "AMD64"
    if not amd64.is_dir():
        raise FileNotFoundError(f"AMD64 directory not found: {amd64}")

    mode = "DRY-RUN" if dry_run else "APPLY"
    print(f"[harden] Mode={mode}, allow_lan_print={allow_lan_print}")

    cwd_hit = supports_cwd_illegal_in_dll_search(amd64)
    print(f"  [harden] CWDIllegalInDllSearch binary support: {cwd_hit or 'NOT FOUND (skipping)'}")

    restored_fw = restore_fdv_sharedaccess(amd64 / "HIVESYS.INF", dry_run)
    print(f"  [harden] HIVESYS.INF SharedAccess ;FDV lines restored: {len(restored_fw)}")
    for line in restored_fw:
        print(f"    RESTORE: {line}")

    fw_no_exc = "0" if allow_lan_print else "1"
    hivesys_entries: list[tuple[str, str, str, str]] = [
        ("HKLM", r"SYSTEM\CurrentControlSet\Control\Lsa", "forceguest", "0x00010001,00,00,00,00"),
        ("HKLM", r"SYSTEM\CurrentControlSet\Control\Lsa", "limitblankpassworduse", "0x00010001,01,00,00,00"),
        ("HKLM", r"SYSTEM\CurrentControlSet\Control\Lsa", "lmcompatibilitylevel", "0x00010001,05,00,00,00"),
        ("HKLM", r"SYSTEM\CurrentControlSet\Control\Lsa", "NoLMHash", "0x00010001,1"),
        ("HKLM", r"SYSTEM\CurrentControlSet\Control\Lsa", "RestrictAnonymousSAM", "0x00010001,1"),
        ("HKLM", r"SYSTEM\CurrentControlSet\Control\Lsa", "RestrictAnonymous", "0x00010001,1"),
        ("HKLM", r"SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0", "NtlmMinClientSec", "0x00010001,0x20080000"),
        ("HKLM", r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "AutoShareWks", "0x00010001,0"),
        ("HKLM", r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "AutoShareServer", "0x00010001,0"),
        ("HKLM", r"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections", "0x00010001,1"),
        ("HKLM", r"SYSTEM\CurrentControlSet\Control\Terminal Server", "AllowTSConnections", "0x00010001,0"),
        ("HKLM", r"SYSTEM\CurrentControlSet\Control\Terminal Server", "fAllowToGetHelp", "0x00010001,0"),
        ("HKLM", r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters", "EnableICMPRedirect", "0x00010001,0"),
        ("HKLM", r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters", "DisableIPSourceRouting", "0x00010001,2"),
        ("HKLM", r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters", "PerformRouterDiscovery", "0x00010001,0"),
        ("HKLM", r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters", "SynAttackProtect", "0x00010001,2"),
        ("HKLM", r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters", "TcpMaxDataRetransmissions", "0x00010001,3"),
        ("HKLM", r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters", "TcpMaxPortsExhausted", "0x00010001,5"),
        ("HKLM", r"SYSTEM\CurrentControlSet\Control\Session Manager", "SafeDllSearchMode", "0x00010001,1"),
        ("HKLM", r"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\SSL 2.0\Server", "Enabled", "0x00010001,0"),
        ("HKLM", r"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\SSL 2.0\Client", "Enabled", "0x00010001,0"),
        ("HKLM", r"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\PCT 1.0\Server", "Enabled", "0x00010001,0"),
        ("HKLM", r"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\SSL 3.0\Server", "Enabled", "0x00010001,0"),
        ("HKLM", r"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\SSL 3.0\Client", "Enabled", "0x00010001,0"),
        ("HKLM", r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile", "EnableFirewall", "0x00010001,1"),
        ("HKLM", r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile", "DoNotAllowExceptions", f"0x00010001,{fw_no_exc}"),
        ("HKLM", r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile", "EnableFirewall", "0x00010001,1"),
        ("HKLM", r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile", "DoNotAllowExceptions", f"0x00010001,{fw_no_exc}"),
    ]

    if not allow_lan_print:
        hivesys_entries.append(
            ("HKLM", r"SYSTEM\CurrentControlSet\Services\NetBT\Parameters", "SMBDeviceEnabled", "0x00010001,0")
        )
    if cwd_hit:
        hivesys_entries.append(
            ("HKLM", r"SYSTEM\CurrentControlSet\Control\Session Manager", "CWDIllegalInDllSearch", "0x00010001,2")
        )

    script_path = stage_runonce_net_script(build_dir, allow_lan_print, dry_run)
    flipped_oem = ensure_oempreinstall_yes(amd64 / "WINNT.SIF", dry_run)
    gro_status = ensure_guirunonce_cmd(amd64 / "WINNT.SIF", r"cmd.exe /c %SystemRoot%\System32\HRDNET.CMD", dry_run)
    print(f"  [harden] GuiRunOnce script: {script_path} (NetBIOS off={not allow_lan_print}, OemPreinstall flipped={flipped_oem}, GuiRunOnce={gro_status})")

    hivesft_entries: list[tuple[str, str, str, str]] = [
        ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoDriveTypeAutoRun", "0x00010001,255"),
        ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "HonorAutoRunSetting", "0x00010001,1"),
        ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoAutorun", "0x00010001,1"),
        ("HKLM", r"Software\Microsoft\Windows NT\CurrentVersion\IniFileMapping\Autorun.inf", "", r'0x00000000,"@SYS:DoesNotExist"'),
        ("HKLM", r"Software\Policies\Microsoft\Windows NT\Rpc", "RestrictRemoteClients", "0x00010001,1"),
        ("HKLM", r"Software\Policies\Microsoft\Windows NT\Rpc", "EnableAuthEpResolution", "0x00010001,1"),
    ]

    rep_sys, add_sys = upsert_addreg_entries(amd64 / "HIVESYS.INF", hivesys_entries, dry_run)
    print(f"  [harden] HIVESYS.INF: replaced={len(rep_sys)}, added={len(add_sys)}")
    if not allow_lan_print:
        lw_found, lw_changes = set_service_start_all_in_inf(amd64 / "HIVESYS.INF", "LanmanWorkstation", 4, dry_run)
        print(f"  [harden] HIVESYS.INF LanmanWorkstation Start lines found={lw_found}, updated={len(lw_changes)}")
        for c in lw_changes:
            print(f"    {c}")
        if lw_found == 0:
            print("  [harden] WARN LanmanWorkstation Start not found in HIVESYS.INF")
    for r in rep_sys:
        print(f"    REPL: {r}")

    rep_sft, add_sft = upsert_addreg_entries(amd64 / "HIVESFT.INF", hivesft_entries, dry_run)
    print(f"  [harden] HIVESFT.INF: replaced={len(rep_sft)}, added={len(add_sft)}")

    # GUI-mode security template / INF overrides confirmed on live XP x64 boot
    defltwk_updates = {
        r"MACHINE\System\CurrentControlSet\Control\Lsa\ForceGuest": "4,0",
        r"MACHINE\System\CurrentControlSet\Control\Lsa\LimitBlankPasswordUse": "4,1",
        r"MACHINE\System\CurrentControlSet\Control\Lsa\LmCompatibilityLevel": "4,5",
        r"MACHINE\System\CurrentControlSet\Control\Lsa\MSV1_0\NTLMMinClientSec": "4,537395200",
        r"MACHINE\System\CurrentControlSet\Control\Lsa\NoLMHash": "4,1",
        r"MACHINE\System\CurrentControlSet\Control\Lsa\RestrictAnonymous": "4,1",
        r"MACHINE\System\CurrentControlSet\Control\Lsa\RestrictAnonymousSAM": "4,1",
    }
    for msg in patch_sce_registry_values_in_cab(amd64 / "DEFLTWK.IN_", "Registry Values", defltwk_updates, dry_run):
        print(f"    {msg}")

    for msg in patch_addreg_section_in_cab(
        amd64 / "AXANT5.IN_",
        "addreg.firstpass",
        [
            ("HKLM", r"SYSTEM\CurrentControlSet\Control\Lsa", "LimitBlankPasswordUse", "0x00010001,01,00,00,00"),
            ("HKLM", r"SYSTEM\CurrentControlSet\Control\Lsa", "RestrictAnonymous", "0x00010001,01,00,00,00"),
        ],
        dry_run,
    ):
        print(f"    {msg}")

    for msg in patch_addreg_section_in_cab(
        amd64 / "5ERUPPCK.IN_",
        "KB968389.AddReg",
        [
            ("HKLM", r"SYSTEM\CurrentControlSet\Control\Lsa", "LmCompatibilityLevel", "0x10001,5"),
        ],
        dry_run,
    ):
        print(f"    {msg}")

    cab_targets: list[tuple[str, list[str]]] = [
        ("NETUPNPH.IN_", ["upnphost", "SSDPSRV"]),
        ("NETDAV.IN_", ["WebClient"]),
    ]
    if not allow_lan_print:
        cab_targets.extend([
            ("NETSERV.IN_", ["LanmanServer"]),
            ("NETMSCLI.IN_", ["Browser", "LanmanWorkstation"]),
            ("NETTCPIP.IN_", ["LmHosts", "PolicyAgent"]),
        ])
    else:
        cab_targets.append(("NETTCPIP.IN_", ["PolicyAgent"]))

    for cab_name, svcs in cab_targets:
        for msg in patch_service_start_in_cab(amd64 / cab_name, svcs, dry_run):
            print(f"    {msg}")

    if not allow_lan_print:
        for msg in patch_netfw_in_cab(amd64 / "NETFW.IN_", dry_run):
            print(f"    {msg}")


def main() -> None:
    ap = argparse.ArgumentParser(description="Apply MMC-safe / Spooler-safe hardening to staged XP x64 ISO tree.")
    ap.add_argument("build_dir", nargs="?", default="/Users/evan/Desktop/P22/iso_build_post_sp2_fdv")
    ap.add_argument("--allow-lan-print", action="store_true", help="Keep LanmanServer/Browser/LmHosts, NetBIOS, SMB 445, and Firewall exceptions enabled.")
    ap.add_argument("--dry-run", action="store_true", help="Report planned edits without writing any files.")
    args = ap.parse_args()
    harden_os(Path(args.build_dir), allow_lan_print=args.allow_lan_print, dry_run=args.dry_run)


if __name__ == "__main__":
    main()
