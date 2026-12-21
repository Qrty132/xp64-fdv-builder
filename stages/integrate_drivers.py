#!/usr/bin/env python3
"""Stage: Integrate AMD64 text-mode + PnP storage drivers into an XP x64 build tree."""
from __future__ import annotations

import argparse
import re
import shutil
import struct
from pathlib import Path
from typing import Any

EXPECTED_PACKS = ("1_RAID", "2_AHCI", "3_NVMe", "4_eMMC")
SKIP_DIR_NAMES = {"__macosx", ".git"}
SKIP_FILE_NAMES = {".ds_store", "thumbs.db", "desktop.ini"}


def is_amd64_pe(path: Path) -> bool:
    """Return True if path is a valid 64-bit AMD64 (0x8664) PE binary."""
    try:
        data = path.read_bytes()
        if len(data) < 0x40 or data[:2] != b"MZ":
            return False
        pe_off = struct.unpack_from("<I", data, 0x3C)[0]
        if pe_off + 6 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
            return False
        machine = struct.unpack_from("<H", data, pe_off + 4)[0]
        return machine == 0x8664
    except OSError:
        return False


def read_text_auto(path: Path) -> tuple[str, str]:
    """Read Windows INF/SIF/OEM text preserving its original encoding."""
    raw = path.read_bytes()
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace"), "utf-16"
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig", errors="replace"), "utf-8-sig"
    if b"\x00" in raw[:256]:
        return raw.decode("utf-16-le", errors="replace"), "utf-16-le"
    return raw.decode("cp1252", errors="replace"), "cp1252"


def write_text_crlf(path: Path, text: str, encoding: str) -> None:
    """Write Windows text file with strict CRLF line endings."""
    normalized = text.replace("\r\n", "\n").replace("\r", "\n").replace("\n", "\r\n")
    path.write_bytes(normalized.encode(encoding, errors="replace"))


def _strip_comment(line: str) -> str:
    in_quotes = False
    for idx, ch in enumerate(line):
        if ch == '"':
            in_quotes = not in_quotes
        elif ch == ";" and not in_quotes:
            return line[:idx]
    return line


def _split_csv_unquoted(text: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    in_quotes = False
    for ch in text:
        if ch == '"':
            in_quotes = not in_quotes
        elif ch == "," and not in_quotes:
            parts.append("".join(buf).strip().strip('"'))
            buf = []
        else:
            buf.append(ch)
    parts.append("".join(buf).strip().strip('"'))
    return parts


def _parse_sections(text: str) -> dict[str, list[str]]:
    sections: dict[str, list[str]] = {}
    cur: str | None = None
    for raw in text.splitlines():
        line = _strip_comment(raw).strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            cur = line[1:-1].strip().lower()
            sections.setdefault(cur, [])
        elif cur is not None:
            sections[cur].append(line)
    return sections


def _resolve_strings(val: str, strings_map: dict[str, str]) -> str:
    def _repl(m: re.Match[str]) -> str:
        tok = m.group(1)
        return strings_map.get(tok.lower(), m.group(0))

    return re.sub(r"%([^%]+)%", _repl, val).strip().strip('"')


def parse_txtsetup_oem(oem_path: Path) -> dict[str, Any]:
    """Parse [scsi], [Files.scsi.*], and [HardwareIds.scsi.*] from txtsetup.oem."""
    text, _ = read_text_auto(oem_path)
    sections = _parse_sections(text)

    scsi_descs: dict[str, str] = {}
    for line in sections.get("scsi", []):
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        scsi_descs[k.strip().strip('"').lower()] = _split_csv_unquoted(v)[0]

    # svc_lower -> (svc_orig, sys_name, desc, group_kind)
    services: dict[str, tuple[str, str, str, str]] = {}
    hwids: dict[str, tuple[str, str]] = {}  # hwid_lower -> (hwid_orig, svc_orig)

    for sec_name, lines in sections.items():
        if not sec_name.startswith("files.scsi."):
            continue
        scsi_id = sec_name[len("files.scsi.") :]
        default_svc = ""
        for line in lines:
            if "=" not in line:
                continue
            k, v = line.split("=", 1)
            if k.strip().lower() != "driver":
                continue
            vals = _split_csv_unquoted(v)
            if len(vals) >= 2:
                sys_name = Path(vals[1].replace("\\", "/")).name
                svc_name = vals[2] if len(vals) >= 3 and vals[2] else Path(sys_name).stem
                default_svc = svc_name
                desc = scsi_descs.get(scsi_id, svc_name)
                services[svc_name.lower()] = (svc_name, sys_name, desc, "scsi")

        for line in sections.get(f"hardwareids.scsi.{scsi_id}", []):
            if "=" not in line:
                continue
            k, v = line.split("=", 1)
            if k.strip().lower() != "id":
                continue
            vals = _split_csv_unquoted(v)
            if vals and vals[0]:
                svc = vals[1] if len(vals) >= 2 and vals[1] else default_svc
                if svc:
                    hwids[vals[0].lower()] = (vals[0], svc)

    return {"services": services, "hwids": hwids}


def parse_driver_inf(inf_path: Path) -> dict[str, Any]:
    """Parse AMD64 boot-start services and hardware IDs from a Windows driver .inf."""
    text, _ = read_text_auto(inf_path)
    sections = _parse_sections(text)

    strings_map: dict[str, str] = {}
    for sec_name in ("strings.0409", "strings"):
        for line in sections.get(sec_name, []):
            if "=" not in line:
                continue
            k, v = line.split("=", 1)
            strings_map[k.strip().lower()] = v.strip().strip('"')

    # Locate AMD64 model sections via [Manufacturer]
    model_secs: list[str] = []
    for line in sections.get("manufacturer", []):
        if "=" not in line:
            continue
        _, rhs = line.split("=", 1)
        parts = [p for p in _split_csv_unquoted(rhs) if p]
        if not parts:
            continue
        base = parts[0].lower()
        decs = [d.lower() for d in parts[1:]]
        amd64_decs = [d for d in decs if "amd64" in d]
        chosen = amd64_decs or [d for d in decs if "x86" not in d]
        if chosen:
            for d in chosen:
                cand = f"{base}.{d}"
                if cand in sections and cand not in model_secs:
                    model_secs.append(cand)
        if not chosen and base in sections and base not in model_secs:
            model_secs.append(base)

    # Fallback: any section containing .ntamd64
    if not model_secs:
        model_secs = [s for s in sections if ".ntamd64" in s and not s.endswith((".services", ".hw", ".coinstallers"))]

    services: dict[str, tuple[str, str, str, str]] = {}
    hwids: dict[str, tuple[str, str]] = {}

    for msec in model_secs:
        for line in sections.get(msec, []):
            if "=" not in line:
                continue
            lhs, rhs = line.split("=", 1)
            vals = _split_csv_unquoted(rhs)
            if len(vals) < 2 or not vals[0] or not vals[1]:
                continue
            install_base = vals[0].lower()
            hwid = vals[1].strip()
            if not hwid:
                continue

            # Resolve [InstallSec*.Services]
            svc_sec_lines: list[str] = []
            for suffix in (".ntamd64.5.2.services", ".ntamd64.services", ".nt.services", ".services"):
                cand = install_base + suffix
                if cand in sections:
                    svc_sec_lines = sections[cand]
                    break
            if not svc_sec_lines:
                continue

            desc = _resolve_strings(lhs, strings_map)
            for sline in svc_sec_lines:
                if "=" not in sline:
                    continue
                sk, sv = sline.split("=", 1)
                if sk.strip().lower() != "addservice":
                    continue
                svals = _split_csv_unquoted(sv)
                if len(svals) < 3:
                    continue
                svc_name = _resolve_strings(svals[0], strings_map)
                svc_inst_sec = svals[2].lower()
                inst_lines = sections.get(svc_inst_sec, [])
                if not inst_lines:
                    continue

                kv: dict[str, str] = {}
                for il in inst_lines:
                    if "=" in il:
                        ik, iv = il.split("=", 1)
                        kv[ik.strip().lower()] = _resolve_strings(iv, strings_map)

                # Boot-start check (StartType == 0)
                st_raw = kv.get("starttype", "").strip()
                is_boot = False
                if st_raw.lower() == "%service_boot_start%":
                    is_boot = True
                else:
                    try:
                        is_boot = int(st_raw, 0) == 0
                    except ValueError:
                        is_boot = False
                if not is_boot:
                    continue

                bin_raw = kv.get("servicebinary", "")
                sys_name = Path(bin_raw.replace("\\", "/")).name
                if not sys_name.lower().endswith(".sys"):
                    continue

                group_raw = kv.get("loadordergroup", "").strip().lower()
                group_kind = "boot_bus_extender" if "boot bus extender" in group_raw else "scsi"

                clean_desc = desc.replace('"', "") if desc and not desc.startswith("%") else svc_name
                if svc_name.lower() not in services:
                    services[svc_name.lower()] = (svc_name, sys_name, clean_desc, group_kind)
                hwids[hwid.lower()] = (hwid, svc_name)

    return {"services": services, "hwids": hwids}



ALWAYS_COPY_SYS = {"ntoskrn8.sys", "dumpsd.sys", "sdbus.sys", "sdstor.sys"}


def _scrub_sdbus_from_spx(amd64_dir: Path) -> bool:
    """Remove competing sdbus.sys from AMD64/SPX.CAB if present."""
    import subprocess, tempfile
    spx = amd64_dir / "SPX.CAB"
    if not spx.exists():
        return False
    chk = subprocess.run(["cabextract", "-l", str(spx)], capture_output=True, text=True)
    if "sdbus.sys" not in chk.stdout.lower():
        return False
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        subprocess.run(["cabextract", "-q", "-d", str(td_p), str(spx)], check=True)
        removed = False
        for f in td_p.rglob("*"):
            if f.is_file() and f.name.lower() == "sdbus.sys":
                f.unlink()
                removed = True
        if not removed:
            return False
        members = [str(f.relative_to(td_p)) for f in sorted(td_p.rglob("*")) if f.is_file()]
        new_cab = amd64_dir / "SPX.CAB.new"
        subprocess.run(["gcab", "-c", "-z", str(new_cab), *members], cwd=str(td_p), check=True)
        subprocess.run(["cabextract", "-t", "-q", str(new_cab)], check=True)
        shutil.move(str(new_cab), str(spx))
    return True




def _dedupe_and_fix_sdf(
    txt_text: str, staged_sys: dict[str, Path], always_copy_sys: set[str]
) -> tuple[str, int]:
    """Keep exactly one SourceDisksFiles entry per staged .sys across base + amd64 blocks."""
    lines = txt_text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    target_secs = {"sourcedisksfiles", "sourcedisksfiles.amd64"}
    cur_sec = ""
    first_amd64_idx = -1
    first_base_idx = -1
    seen: set[str] = set()
    out: list[str] = []
    removed_dupes = 0

    for ln in lines:
        m = re.match(r"^\s*\[([^\]]+)\]\s*$", ln)
        if m:
            cur_sec = m.group(1).strip().lower()
            out.append(ln)
            if cur_sec == "sourcedisksfiles.amd64" and first_amd64_idx == -1:
                first_amd64_idx = len(out)
            elif cur_sec == "sourcedisksfiles" and first_base_idx == -1:
                first_base_idx = len(out)
            continue

        if cur_sec in target_secs:
            stripped = _strip_comment(ln).strip()
            if "=" in stripped and not stripped.startswith(";"):
                k_lo = stripped.split("=", 1)[0].strip().lower()
                if k_lo in staged_sys:
                    if k_lo in seen:
                        removed_dupes += 1
                        continue
                    seen.add(k_lo)
                    if k_lo in always_copy_sys:
                        out.append(f"{staged_sys[k_lo].name} = 1,,,,,,3_,4,0,0,,1,4")
                        continue
        out.append(ln)

    missing = [
        f"{src_sys.name} = {'1,,,,,,3_,4,0,0,,1,4' if lo in always_copy_sys else '1,,,,,,4_,4,1,,,1,4'}"
        for lo, src_sys in sorted(staged_sys.items())
        if lo not in seen
    ]
    if missing:
        insert_at = first_amd64_idx if first_amd64_idx != -1 else first_base_idx
        if insert_at == -1:
            out.extend(["", "[SourceDisksFiles.amd64]", *missing])
        else:
            out[insert_at:insert_at] = missing
    return "\n".join(out), removed_dupes


def _scrub_driver_from_drvindex(amd64_dir: Path, filename: str) -> list[str]:
    """Remove filename references from AMD64/DRVINDEX.INF so Setup uses loose AMD64/<file>."""
    drvidx = amd64_dir / "DRVINDEX.INF"
    if not drvidx.exists():
        return []
    text, enc = read_text_auto(drvidx)
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    target = filename.lower()
    cur_sec = ""
    removed_from: list[str] = []
    out: list[str] = []
    for ln in lines:
        m = re.match(r"^\s*\[([^\]]+)\]\s*$", ln)
        if m:
            cur_sec = m.group(1).strip().lower()
            out.append(ln)
            continue
        if cur_sec not in {"version", "strings", "cabfiles"} and ln.strip().lower() == target:
            removed_from.append(cur_sec)
            continue
        out.append(ln)
    if removed_from:
        write_text_crlf(drvidx, "\n".join(out), enc)
    return removed_from


def _comment_out_oem_nvme_hwid(oem_drivers: Path) -> list[str]:
    """Comment out PCI\\VEN_8086&CC_0108 bindings in non-stornvme staged INFs."""
    patched: list[str] = []
    for inf in sorted(oem_drivers.rglob("*")):
        if not inf.is_file() or inf.suffix.lower() != ".inf" or inf.name.lower() == "stornvme.inf":
            continue
        text, enc = read_text_auto(inf)
        lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        cur_sec = ""
        changed = False
        for i, ln in enumerate(lines):
            stripped = ln.strip()
            m = re.match(r"^\[([^\]]+)\]$", stripped)
            if m:
                cur_sec = m.group(1).strip().lower()
                continue
            if not stripped or stripped.startswith(";") or cur_sec.startswith("strings"):
                continue
            if "=" in stripped and re.search(r",\s*PCI\\VEN_8086&CC_0108\b", stripped, re.I):
                lines[i] = "; [integrate_drivers] disabled in favor of stornvme.sys: " + ln
                changed = True
        if changed:
            write_text_crlf(inf, "\n".join(lines), enc)
            patched.append(str(inf.relative_to(oem_drivers)))
    return patched


def _compressed_sys_name(sys_name: str) -> str:
    return f"{Path(sys_name).stem}.sy_".lower()


def _upsert_ini_sections(
    text: str,
    updates: dict[str, list[tuple[str, str]]],
    dedupe_sections: set[str] | None = None,
    ensure_empty_sections: set[str] | None = None,
) -> tuple[str, dict[str, int]]:
    """Update or append key=value lines in target INI sections while preserving comments and order."""
    dedupe_sections = {s.lower() for s in (dedupe_sections or set())}
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")

    header: list[str] = []
    blocks: list[tuple[str, str, list[str]]] = []
    cur_hdr: str | None = None
    cur_key: str | None = None
    cur_body: list[str] = []

    for ln in lines:
        m = re.match(r"^\s*\[([^\]]+)\]\s*$", ln)
        if m:
            if cur_hdr is not None and cur_key is not None:
                blocks.append((cur_hdr, cur_key, cur_body))
            cur_hdr = ln
            cur_key = m.group(1).strip().lower()
            cur_body = []
        else:
            if cur_hdr is None:
                header.append(ln)
            else:
                cur_body.append(ln)
    if cur_hdr is not None and cur_key is not None:
        blocks.append((cur_hdr, cur_key, cur_body))

    counts: dict[str, int] = {}
    present_sections = {k for _, k, _ in blocks}

    for sec_orig, pairs in updates.items():
        if not pairs:
            continue
        sec_lo = sec_orig.lower()
        if sec_lo not in present_sections:
            blocks.append((f"[{sec_orig}]", sec_lo, [""]))
            present_sections.add(sec_lo)

    for sec_orig in sorted(ensure_empty_sections or set()):
        if sec_orig.lower() not in present_sections:
            blocks.append((f"[{sec_orig}]", sec_orig.lower(), [""]))
            present_sections.add(sec_orig.lower())

    new_blocks: list[tuple[str, str, list[str]]] = []
    for hdr, sec_lo, body in blocks:
        target_pairs = None
        for sec_orig, pairs in updates.items():
            if sec_orig.lower() == sec_lo:
                target_pairs = pairs
                break
        if target_pairs is None and sec_lo not in dedupe_sections:
            new_blocks.append((hdr, sec_lo, body))
            continue

        desired = {k.lower(): f"{k} = {v}" for k, v in (target_pairs or [])}
        seen_keys: set[str] = set()
        out_body: list[str] = []
        changed = 0

        for ln in body:
            stripped = _strip_comment(ln).strip()
            if "=" in stripped and not stripped.startswith(";"):
                k_raw = stripped.split("=", 1)[0].strip().strip('"').lower()
                if k_raw in seen_keys and (sec_lo in dedupe_sections or k_raw in desired):
                    continue
                if k_raw in desired:
                    out_body.append(desired[k_raw])
                    seen_keys.add(k_raw)
                    changed += 1
                    continue
                seen_keys.add(k_raw)
            out_body.append(ln)

        trailing_blanks: list[str] = []
        while out_body and out_body[-1].strip() == "":
            trailing_blanks.append(out_body.pop())

        for k, v in target_pairs or []:
            if k.lower() not in seen_keys:
                out_body.append(f"{k} = {v}")
                seen_keys.add(k.lower())
                changed += 1

        out_body.extend(reversed(trailing_blanks))
        counts[sec_lo] = changed
        new_blocks.append((hdr, sec_lo, out_body))

    out_lines = list(header)
    for hdr, _, body in new_blocks:
        out_lines.append(hdr)
        out_lines.extend(body)
    return "\n".join(out_lines), counts


def _copy_pnp_pack(src_pack: Path, dst_pack: Path) -> list[Path]:
    """Copy a driver pack into $OEM$/$1/Drivers/<pack>, skipping x86-only sibling trees."""
    if dst_pack.exists():
        shutil.rmtree(dst_pack)

    def _ignore(dirpath: str, names: list[str]) -> set[str]:
        cur = Path(dirpath)
        ignored: set[str] = set()
        lower_dirs = {n.lower() for n in names if (cur / n).is_dir()}
        has_x64_sibling = bool(lower_dirs & {"x64", "amd64", "win64"})
        for n in names:
            lo = n.lower()
            if lo in SKIP_FILE_NAMES or lo in SKIP_DIR_NAMES:
                ignored.add(n)
            elif has_x64_sibling and lo in {"x86", "i386", "win32"}:
                ignored.add(n)
        return ignored

    shutil.copytree(src_pack, dst_pack, ignore=_ignore)
    return sorted({p.parent for p in dst_pack.rglob("*") if p.is_file() and p.suffix.lower() == ".inf"})


def _patch_dosnet_inf(dosnet_path: Path, sys_names: list[str]) -> int:
    """Ensure every staged AMD64 .sys is listed under [Files] in DOSNET.INF."""
    if not dosnet_path.exists():
        return 0
    text, enc = read_text_auto(dosnet_path)
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")

    existing: set[str] = set()
    files_end_idx = -1
    in_files = False
    for idx, ln in enumerate(lines):
        m = re.match(r"^\s*\[([^\]]+)\]\s*$", ln)
        if m:
            if in_files:
                files_end_idx = idx
                in_files = False
            elif m.group(1).strip().lower() == "files":
                in_files = True
        elif in_files:
            s = _strip_comment(ln).strip()
            if s.lower().startswith("d1,"):
                existing.add(s.split(",", 1)[1].strip().lower())

    if in_files:
        files_end_idx = len(lines)

    to_add = [f"d1,{name}" for name in sys_names if name.lower() not in existing]
    if to_add and files_end_idx != -1:
        insert_at = files_end_idx
        while insert_at > 0 and lines[insert_at - 1].strip() == "":
            insert_at -= 1
        lines[insert_at:insert_at] = to_add
        write_text_crlf(dosnet_path, "\n".join(lines), enc)
    return len(to_add)


def _patch_winnt_sif(winnt_path: Path, pnp_rel_paths: list[str]) -> None:
    if winnt_path.exists():
        text, enc = read_text_auto(winnt_path)
    else:
        text, enc = "[Unattended]\n", "cp1252"

    existing_paths: list[str] = []
    m = re.search(r'(?im)^\s*OemPnPDriversPath\s*=\s*"?([^"\r\n]+)"?', text)
    if m:
        existing_paths = [p.strip() for p in m.group(1).split(";") if p.strip()]

    merged: list[str] = []
    seen: set[str] = set()
    for p in existing_paths + pnp_rel_paths:
        if p.lower() not in seen:
            seen.add(p.lower())
            merged.append(p)

    unattended_updates = [
        ("OemPreinstall", "Yes"),
        ("DriverSigningPolicy", "Ignore"),
        ("NonDriverSigningPolicy", "Ignore"),
    ]
    if merged:
        unattended_updates.append(("OemPnPDriversPath", f'"{";".join(merged)}"'))

    updated, _ = _upsert_ini_sections(
        text,
        {"Unattended": unattended_updates},
        dedupe_sections={"unattended"},
    )
    write_text_crlf(winnt_path, updated, enc)


def integrate_drivers(build_dir: Path, drivers_dir: Path) -> dict[str, Any]:
    """Integrate all driver packs under drivers_dir into build_dir."""
    build_dir = build_dir.resolve()
    drivers_dir = drivers_dir.resolve()
    amd64_dir = build_dir / "AMD64"
    txtsetup_path = amd64_dir / "TXTSETUP.SIF"
    dosnet_path = amd64_dir / "DOSNET.INF"
    winnt_path = amd64_dir / "WINNT.SIF"

    if not amd64_dir.is_dir() or not txtsetup_path.is_file():
        raise FileNotFoundError(f"Expected AMD64/TXTSETUP.SIF inside {build_dir}")
    if not drivers_dir.is_dir():
        raise FileNotFoundError(f"Drivers directory not found: {drivers_dir}")

    packs = [
        p
        for p in sorted(drivers_dir.iterdir(), key=lambda x: x.name.lower())
        if p.is_dir() and not p.name.startswith(".") and p.name.lower() not in SKIP_DIR_NAMES
    ]
    if not packs:
        raise FileNotFoundError(f"No driver pack folders found in {drivers_dir}")

    missing_expected = [n for n in EXPECTED_PACKS if not (drivers_dir / n).is_dir()]
    if missing_expected:
        print(f"  [drivers] Note: expected pack(s) not present: {', '.join(missing_expected)}")

    oem_root = build_dir / "$OEM$" / "$1"
    oem_drivers = oem_root / "Drivers"
    oem_drivers.mkdir(parents=True, exist_ok=True)

    amd64_index = {f.name.lower(): f for f in amd64_dir.iterdir() if f.is_file()}

    staged_sys: dict[str, Path] = {}
    removed_compressed: list[str] = []
    pnp_rel_paths: list[str] = []

    all_services: dict[str, tuple[str, str, str, str]] = {}
    all_hwids: dict[str, tuple[str, str]] = {}

    for pack in packs:
        # 1. Stage PnP folder under $OEM$/$1/Drivers/<pack>
        dst_pack = oem_drivers / pack.name
        inf_dirs = _copy_pnp_pack(pack, dst_pack)
        for d in inf_dirs:
            rel = str(d.relative_to(oem_root)).replace("/", "\\")
            if rel.lower() not in {x.lower() for x in pnp_rel_paths}:
                pnp_rel_paths.append(rel)

        # 2. Collect unique AMD64 .sys binaries
        for f in sorted(dst_pack.rglob("*")):
            if not f.is_file() or f.suffix.lower() != ".sys":
                continue
            if not is_amd64_pe(f):
                continue
            lo = f.name.lower()
            prev = staged_sys.get(lo)
            if prev is None:
                staged_sys[lo] = f
            elif prev.read_bytes() != f.read_bytes() and f.stat().st_size >= prev.stat().st_size:
                staged_sys[lo] = f
                print(f"  [drivers] Duplicate {f.name} across packs; using {pack.name} copy")

        # 3. Parse txtsetup.oem if present, otherwise parse AMD64 .inf files
        oem_files = sorted(f for f in dst_pack.rglob("*") if f.is_file() and f.name.lower() == "txtsetup.oem")
        if oem_files:
            for oem_file in oem_files:
                parsed = parse_txtsetup_oem(oem_file)
                all_services.update(parsed["services"])
                all_hwids.update(parsed["hwids"])
        else:
            for inf_file in sorted(f for f in dst_pack.rglob("*") if f.is_file() and f.suffix.lower() == ".inf"):
                parsed = parse_driver_inf(inf_file)
                for k, v in parsed["services"].items():
                    all_services.setdefault(k, v)
                for k, v in parsed["hwids"].items():
                    all_hwids.setdefault(k, v)

    # 4. Copy unique AMD64 .sys files into AMD64/ and remove competing .sy_ files
    for lo_name, src_sys in sorted(staged_sys.items()):
        comp_lo = _compressed_sys_name(src_sys.name)
        if comp_lo in amd64_index and amd64_index[comp_lo].exists():
            amd64_index[comp_lo].unlink()
            removed_compressed.append(amd64_index[comp_lo].name)
            del amd64_index[comp_lo]
        if lo_name in amd64_index and amd64_index[lo_name].name != src_sys.name:
            amd64_index[lo_name].unlink()
        dst_sys = amd64_dir / src_sys.name
        shutil.copy2(src_sys, dst_sys)
        amd64_index[lo_name] = dst_sys

    # 5. Patch TXTSETUP.SIF
    txt_text, txt_enc = read_text_auto(txtsetup_path)

    has_sdf_amd64 = bool(re.search(r"(?im)^\s*\[SourceDisksFiles\.amd64\]\s*$", txt_text))
    sdf_target = "SourceDisksFiles.amd64" if has_sdf_amd64 else "SourceDisksFiles"
    existing_sdf_keys = {
        m.group(1).strip().lower()
        for m in re.finditer(r"(?im)^\s*([A-Za-z0-9_.\-]+\.sys)\s*=", txt_text)
    }

    sdf_pairs = [
        (
            src_sys.name,
            "1,,,,,,3_,4,0,0,,1,4" if lo_name in ALWAYS_COPY_SYS else "1,,,,,,4_,4,1,,,1,4",
        )
        for lo_name, src_sys in sorted(staged_sys.items())
        if lo_name not in existing_sdf_keys or lo_name in ALWAYS_COPY_SYS
    ]

    valid_services: dict[str, tuple[str, str, str, str]] = {}
    scsi_load_pairs: list[tuple[str, str]] = []
    scsi_pairs: list[tuple[str, str]] = []
    bbe_load_pairs: list[tuple[str, str]] = []
    bbe_pairs: list[tuple[str, str]] = []

    for svc_lo, (svc_orig, sys_name, desc, group_kind) in sorted(all_services.items()):
        if sys_name.lower() not in amd64_index:
            continue
        actual_name = amd64_index[sys_name.lower()].name
        valid_services[svc_lo] = (svc_orig, actual_name, desc, group_kind)
        if group_kind == "boot_bus_extender":
            bbe_load_pairs.append((svc_orig, actual_name))
            bbe_pairs.append((svc_orig, f'"{desc}",files.none,{svc_orig}'))
        else:
            scsi_load_pairs.append((svc_orig, f"{actual_name},4"))
            scsi_pairs.append((svc_orig, f'"{desc}"'))

    nvme_svc = next((s for s in valid_services if s == "stornvme"), None)
    hwid_pairs = []
    remapped_0108 = 0
    for _, (hwid_orig, svc_orig) in sorted(all_hwids.items()):
        svc_lo = svc_orig.lower()
        if svc_lo not in valid_services:
            continue
        target_svc = svc_orig
        if nvme_svc and ("cc_0108" in hwid_orig.lower() or "010802" in hwid_orig.lower()):
            if svc_lo != "stornvme":
                remapped_0108 += 1
            target_svc = "stornvme"
        hwid_pairs.append((hwid_orig, f'"{target_svc}"'))
    if remapped_0108:
        print(f"  [drivers] Remapped {remapped_0108} NVMe (0108) HWID(s) -> stornvme")

    ensure_empty = {"files.none"} if bbe_pairs else set()
    updated_txt, sec_counts = _upsert_ini_sections(
        txt_text,
        {
            "HardwareIdsDatabase": hwid_pairs,
            "SCSI.Load": scsi_load_pairs,
            "SCSI": scsi_pairs,
            "BootBusExtenders.Load": bbe_load_pairs,
            "BootBusExtenders": bbe_pairs,
        },
        dedupe_sections={
            "HardwareIdsDatabase",
            "SCSI.Load",
            "SCSI",
            "BootBusExtenders.Load",
            "BootBusExtenders",
        },
        ensure_empty_sections=ensure_empty,
    )
    scrubbed_spx = _scrub_sdbus_from_spx(amd64_dir)
    if scrubbed_spx:
        print("  [drivers] Removed competing sdbus.sys from AMD64/SPX.CAB")
    updated_txt, removed_sdf_dupes = _dedupe_and_fix_sdf(updated_txt, staged_sys, ALWAYS_COPY_SYS)
    if removed_sdf_dupes:
        print(f"  [drivers] Removed {removed_sdf_dupes} duplicate SourceDisksFiles line(s)")
    drvidx_cleaned = _scrub_driver_from_drvindex(amd64_dir, "sdbus.sys")
    if drvidx_cleaned:
        print(f"  [drivers] Removed sdbus.sys from DRVINDEX.INF sections: {drvidx_cleaned}")
    if nvme_svc:
        oem_patched = _comment_out_oem_nvme_hwid(oem_drivers)
        if oem_patched:
            print(f"  [drivers] Disabled PCI\\VEN_8086&CC_0108 in staged INF(s): {oem_patched}")
    write_text_crlf(txtsetup_path, updated_txt, txt_enc)

    # 6. Patch DOSNET.INF and WINNT.SIF
    dosnet_added = _patch_dosnet_inf(dosnet_path, sorted(p.name for p in staged_sys.values()))
    _patch_winnt_sif(winnt_path, pnp_rel_paths)

    summary = {
        "packs": [p.name for p in packs],
        "staged_sys": sorted(p.name for p in staged_sys.values()),
        "removed_sy_": sorted(removed_compressed),
        "pnp_paths": pnp_rel_paths,
        "scsi_services": [k for k, _ in scsi_load_pairs],
        "bbe_services": [k for k, _ in bbe_load_pairs],
        "hwid_count": len(hwid_pairs),
        "dosnet_added": dosnet_added,
        "txtsetup_counts": sec_counts,
    }

    errs = verify_drivers(build_dir, summary)
    if errs:
        raise RuntimeError("Driver integration verification failed:\n  " + "\n  ".join(errs))

    print(
        f"[drivers] Integrated {len(packs)} pack(s) -> {build_dir.name}/: "
        f"{len(summary['staged_sys'])} AMD64 .sys ({', '.join(summary['staged_sys'])}), "
        f"{summary['hwid_count']} HWIDs, "
        f"SCSI.Load={summary['scsi_services']}, "
        f"BootBusExtenders.Load={summary['bbe_services']}, "
        f"DOSNET+{dosnet_added}, {len(pnp_rel_paths)} PnP path(s)."
    )
    return summary


def verify_drivers(build_dir: Path, summary: dict[str, Any]) -> list[str]:
    errs: list[str] = []
    amd64_dir = build_dir / "AMD64"
    oem_root = build_dir / "$OEM$" / "$1"
    amd64_files = {f.name.lower() for f in amd64_dir.iterdir() if f.is_file()}

    for sys_name in summary["staged_sys"]:
        if sys_name.lower() not in amd64_files:
            errs.append(f"Missing staged driver in AMD64/: {sys_name}")
        if _compressed_sys_name(sys_name) in amd64_files:
            errs.append(f"Competing compressed file still in AMD64/: {_compressed_sys_name(sys_name)}")

    if summary["hwid_count"] == 0:
        errs.append("Zero HardwareIdsDatabase entries extracted from driver packs")
    if not (summary["scsi_services"] or summary["bbe_services"]):
        errs.append("Zero text-mode services registered in SCSI.Load / BootBusExtenders.Load")

    winnt_path = amd64_dir / "WINNT.SIF"
    if not winnt_path.exists():
        errs.append("AMD64/WINNT.SIF missing after driver integration")
    else:
        winnt_txt, _ = read_text_auto(winnt_path)
        if not re.search(r"(?im)^\s*OemPreinstall\s*=\s*Yes\s*$", winnt_txt):
            errs.append("OemPreinstall=Yes missing in AMD64/WINNT.SIF")

    for rel in summary["pnp_paths"]:
        if not (oem_root / Path(rel.replace("\\", "/"))).is_dir():
            errs.append(f"OemPnPDriversPath target missing under $OEM$/$1/: {rel}")

    return errs


def main() -> int:
    ap = argparse.ArgumentParser(description="Integrate AMD64 storage drivers into XP x64 build tree.")
    ap.add_argument("--build-dir", required=True, help="Target ISO build directory (contains AMD64/)")
    ap.add_argument("--drivers-dir", default="drivers", help="Directory containing 1_RAID..4_eMMC packs")
    args = ap.parse_args()
    integrate_drivers(Path(args.build_dir), Path(args.drivers_dir))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
