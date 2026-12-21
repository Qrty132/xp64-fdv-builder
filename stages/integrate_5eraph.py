#!/usr/bin/env python3
"""Integrate 5eraph's XP x64 Post-SP2 Update Pack onto vanilla XP x64 SP2 on macOS.

Strips MRT/KB890830 bloat (144.7 MB) and IE/WMP stubs, overlays ASMS01.CAB and
DRIVER32.CAB, packs updated driver-CAB binaries into SPX.CAB, and writes
5eraph-manifest.json so FDV stages can re-inject all required INF entries.
"""

from __future__ import annotations

import argparse
import json
import hashlib
import re
import shutil
import xml.etree.ElementTree as ET
import struct
import subprocess
import tempfile
import zlib
from pathlib import Path
from typing import Any

SKIP_ROOT_FILES = {
    "entries.ini",
    "mrt.exe",
    "5erie6.inf",
    "5erie8.inf",
    "mplayer2.inf",
    "swflash.inf",
    "adprop.dll",
    "certmmc.dll",
    "certocm.dll",
    "dhcpssvc.dll",
    "msvidcts.dll",
}
SKIP_I386_FILES = {
    "wmsvidcts.dll",
}
LEAN_SKIP_FILES = {
    "5eruppck.htm",
    "datastor.edb",
    "bitsinst.exe",
    "bitsprx2.dll", "wbitsprx2.dll",
    "bitsprx3.dll", "wbitsprx3.dll",
    "bitsprx4.dll", "wbitsprx4.dll",
    "qmgr.dll", "wqmgr.dll",
    "qmgrprxy.dll", "wqmgrprxy.dll",
    "xpob2res.dll", "wxpob2res.dll",
    "muweb.dll", "wmuweb.dll",
    "mucltui.dll", "wmucltui.dll",
    "mucltui.mui", "wmucltui.mui",
    "wmucweb.dll",
    "wups.dll", "wwups.dll",
    "wups2.dll", "wwups2.dll",
    "wuapi.dll", "wwuapi.dll",
    "wuapi.mui", "wwuapi.mui",
    "wuaucpl.cpl", "wwuaucpl.cpl",
    "wuaucpl.mui", "wwuaucpl.mui",
    "wuaueng.dll", "wwuaueng.dll",
    "wuaueng.mui", "wwuaueng.mui",
    "wuauclt.exe", "wuauclt1.exe",
    "wucltui.dll", "wwucltui.dll",
    "wucltui.mui", "wwucltui.mui",
    "wuweb.dll", "wwuweb.dll",
    "cdm.dll", "wcdm.dll",
}
SKIP_ENTRY_KEYS = {"mrt.exe", "5erie6.inf", "5erie8.inf", "mplayer2.inf", "swflash.inf"} | LEAN_SKIP_FILES
FOREIGN_MSI_MUI_RE = re.compile(r"^w?msims(?!409)[0-9a-f]{3}\.mui$", re.I)


def is_skipped_entry(fname: str) -> bool:
    lo = fname.strip().lower()
    return (lo in SKIP_ENTRY_KEYS) or bool(FOREIGN_MSI_MUI_RE.match(lo))


def is_skipped_dir(dir_line: str) -> bool:
    if re.search(r"\\mui\\(?!0409\b)[0-9a-f]{4}\b", dir_line, re.I):
        return True
    if re.match(r"^\s*270\s*=\s*SoftwareDistribution\\DataStore\b", dir_line, re.I):
        return True
    return False


def read_text_auto(path: Path) -> tuple[str, str]:
    raw = path.read_bytes()
    if raw[:2] == b"\xff\xfe":
        return raw.decode("utf-16", errors="ignore"), "utf-16-le-bom"
    if raw[:2] == b"\xfe\xff":
        return raw.decode("utf-16", errors="ignore"), "utf-16-be-bom"
    if raw[:3] == b"\xef\xbb\xbf":
        return raw.decode("utf-8-sig", errors="ignore"), "utf-8-sig"
    if b"\x00" in raw[:400]:
        return raw.decode("utf-16-le", errors="ignore"), "utf-16-le"
    return raw.decode("latin-1", errors="ignore"), "latin-1"


def write_text_mode(path: Path, text: str, mode: str) -> None:
    norm = text.replace("\r\n", "\n").replace("\r", "\n").replace("\n", "\r\n")
    if mode == "utf-16-le-bom":
        path.write_bytes(b"\xff\xfe" + norm.encode("utf-16-le"))
    elif mode == "utf-16-le":
        path.write_bytes(norm.encode("utf-16-le"))
    elif mode == "utf-8-sig":
        path.write_bytes(b"\xef\xbb\xbf" + norm.encode("utf-8"))
    else:
        path.write_bytes(norm.encode("latin-1", errors="replace"))


def parse_ini_sections(text: str) -> dict[str, list[str]]:
    secs: dict[str, list[str]] = {}
    cur: str | None = None
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith(";"):
            continue
        m = re.match(r"^\[([^\]]+)\]", s)
        if m:
            cur = m.group(1).strip()
            secs.setdefault(cur, [])
        elif cur is not None:
            secs[cur].append(s)
    return secs


def compressed_name(fname: str) -> str:
    if "." in fname:
        stem, ext = fname.rsplit(".", 1)
        if len(ext) >= 3:
            return f"{stem}.{ext[:-1]}_"
        return f"{stem}.{ext}_"
    return f"{fname}_"


def _cab_csum(data: bytes, seed: int = 0) -> int:
    csum = seed
    n = len(data)
    rem = n & 3
    end = n - rem
    for i in range(0, end, 4):
        csum ^= int.from_bytes(data[i : i + 4], "little")
    if rem == 3:
        csum ^= (data[end] << 16) | (data[end + 1] << 8) | data[end + 2]
    elif rem == 2:
        csum ^= (data[end] << 8) | data[end + 1]
    elif rem == 1:
        csum ^= data[end]
    return csum & 0xFFFFFFFF


def write_mszip_cab(entries: list[tuple[str, bytes]], out_path: Path) -> None:
    """Write a spec-compliant MSZIP MS-CAB archive (supports subdirs)."""
    cffile_chunks: list[bytes] = []
    stream_parts: list[bytes] = []
    uoff = 0
    dos_date = ((2019 - 1980) << 9) | (8 << 5) | 1
    dos_time = (12 << 11) | (0 << 5) | 0

    for arc_name, data in entries:
        win_name = arc_name.replace("/", "\\").encode("ascii", errors="replace") + b"\x00"
        cffile_chunks.append(
            struct.pack("<IIHHHH", len(data), uoff, 0, dos_date, dos_time, 0x20) + win_name
        )
        stream_parts.append(data)
        uoff += len(data)

    raw_stream = b"".join(stream_parts)
    cfdata_blocks: list[bytes] = []
    if not raw_stream:
        comp = zlib.compressobj(6, zlib.DEFLATED, -15)
        cchunk = b"CK" + comp.compress(b"") + comp.flush()
        csum = _cab_csum(struct.pack("<HH", len(cchunk), 0), _cab_csum(cchunk, 0))
        cfdata_blocks.append(struct.pack("<IHH", csum, len(cchunk), 0) + cchunk)
    else:
        for pos in range(0, len(raw_stream), 32768):
            chunk = raw_stream[pos : pos + 32768]
            comp = zlib.compressobj(6, zlib.DEFLATED, -15)
            cchunk = b"CK" + comp.compress(chunk) + comp.flush()
            if len(cchunk) > 32780:
                comp0 = zlib.compressobj(0, zlib.DEFLATED, -15)
                cchunk = b"CK" + comp0.compress(chunk) + comp0.flush()
            csum = _cab_csum(struct.pack("<HH", len(cchunk), len(chunk)), _cab_csum(cchunk, 0))
            cfdata_blocks.append(struct.pack("<IHH", csum, len(cchunk), len(chunk)) + cchunk)

    assert len(cfdata_blocks) <= 65535, f"Too many CFDATA blocks: {len(cfdata_blocks)}"
    cffiles_blob = b"".join(cffile_chunks)
    cfdata_blob = b"".join(cfdata_blocks)
    coff_files = 36 + 8
    coff_data = coff_files + len(cffiles_blob)
    total_size = coff_data + len(cfdata_blob)

    cfheader = struct.pack(
        "<4sIIIIIBBHHHHH",
        b"MSCF",
        0,
        total_size,
        0,
        coff_files,
        0,
        3,
        1,
        1,
        len(entries),
        0,
        1234,
        0,
    )
    cffolder = struct.pack("<IHH", coff_data, len(cfdata_blocks), 1)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(cfheader + cffolder + cffiles_blob + cfdata_blob)


def verify_cab(path: Path) -> None:
    res = subprocess.run(["cabextract", "-t", "-q", str(path)], capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"cabextract -t FAILED on {path}: {res.stderr.strip()}")


def parse_pe_version(data: bytes) -> tuple[int, int, int, int] | None:
    marker = b"\xbd\x04\xef\xfe"
    idx = data.find(marker)
    if idx < 0 or idx + 16 > len(data):
        return None
    ms, ls = struct.unpack_from("<II", data, idx + 8)
    return (ms >> 16, ms & 0xFFFF, ls >> 16, ls & 0xFFFF)


def stage_single_file(
    src_path: Path,
    dest_dir: Path,
    dir_map: dict[str, Path],
    want_compress: bool | None,
    override_bytes: bytes | None = None,
) -> tuple[str, bool]:
    """Stage a single file into dest_dir, matching existing compression if present."""
    fname = src_path.name
    lo = fname.lower()
    raw_bytes = override_bytes if override_bytes is not None else src_path.read_bytes()

    # Already pre-compressed in update pack (e.g. WMMCNDMGR.DL_)
    if lo.endswith("_"):
        existing = dir_map.get(lo)
        target = existing if existing else dest_dir / fname.upper()
        target.write_bytes(raw_bytes)
        dir_map[target.name.lower()] = target
        return target.name, True

    comp_lo = compressed_name(fname).lower()
    ex_comp = dir_map.get(comp_lo)
    ex_raw = dir_map.get(lo)

    if ex_comp is not None:
        do_comp = True
        target_name = ex_comp.name
    elif ex_raw is not None:
        do_comp = False
        target_name = ex_raw.name
    else:
        do_comp = bool(want_compress)
        target_name = compressed_name(fname).upper() if do_comp else fname.upper()

    # Remove competing twin if both compressed and raw would exist
    if do_comp and ex_raw is not None and ex_raw.exists():
        ex_raw.unlink()
        dir_map.pop(lo, None)
    if not do_comp and ex_comp is not None and ex_comp.exists():
        ex_comp.unlink()
        dir_map.pop(comp_lo, None)

    target = dest_dir / target_name
    if do_comp:
        write_mszip_cab([(fname, raw_bytes)], target)
    else:
        target.write_bytes(raw_bytes)
    dir_map[target.name.lower()] = target
    return target.name, do_comp


def _strip_inf_rhs_tokens(line: str, drop_tokens: set[str]) -> str:
    lhs, rhs = line.split("=", 1)
    kept = [tok.strip() for tok in rhs.split(",") if tok.strip() and tok.strip().lower() not in drop_tokens]
    if not kept:
        return "; [FDV-STRIP] " + line
    return f"{lhs}= {','.join(kept)}"


def sanitize_5eruppck_inf(src_path: Path) -> bytes:
    """Strip KB890830/MRT, BITS (KB923845), MU/WU registration, and IE shortcuts from 5erUpPck.inf."""
    text, mode = read_text_auto(src_path)
    drop_addreg = {"kb890830.addreg", "kb923845.addreg", "ie_mu_preapprove"}
    drop_copy = {"kb923845.copyfiles"}
    drop_reg = {"mu.register", "kb948459-v2.register"}
    out_lines: list[str] = []
    cur_sec = ""
    for line in text.splitlines():
        s = line.strip()
        m = re.match(r"^\[([^\]]+)\]", s)
        if m:
            cur_sec = m.group(1).strip().lower()
            out_lines.append(line)
            continue

        if cur_sec == "5erupdatepack" and "=" in s and not s.startswith(";"):
            key_lo = s.split("=", 1)[0].strip().lower()
            if key_lo == "profileitems" and "mu.shortcut" in s.lower():
                out_lines.append("; [FDV-STRIP] " + line)
                continue
            if key_lo == "addreg":
                out_lines.append(_strip_inf_rhs_tokens(line, drop_addreg))
                continue
            if key_lo == "copyfiles":
                out_lines.append(_strip_inf_rhs_tokens(line, drop_copy))
                continue
            if key_lo == "registerdlls":
                out_lines.append(_strip_inf_rhs_tokens(line, drop_reg))
                continue
        elif cur_sec == "t-13.runcommands":
            if "bitsinst.exe" in s.lower():
                out_lines.append("; [FDV-STRIP] " + line)
                continue
        elif cur_sec == "1st_logon":
            if re.match(r"^AddReg\s*=\s*1st_Logon\.KB2900986\.AddReg\b", s, re.I):
                out_lines.append("; [FDV-STRIP] " + line)
                continue

        out_lines.append(line)

    norm = "\r\n".join(out_lines) + "\r\n"
    if mode.startswith("utf-16"):
        return b"\xff\xfe" + norm.encode("utf-16-le")
    return norm.encode("latin-1", errors="replace")


def ensure_section_lines(
    lines: list[str], section: str, new_entries: list[str], dedup_by_key: bool = False
) -> list[str]:
    sec_re = re.compile(rf"^\s*\[{re.escape(section)}\]\s*(?:;.*)?$", re.I)
    hdr_re = re.compile(r"^\s*\[[^\]]+\]")
    start = None
    for i, l in enumerate(lines):
        if sec_re.match(l):
            start = i
            break
    if start is None:
        out = list(lines)
        if out and out[-1].strip():
            out.append("")
        out.append(f"[{section}]")
        out.extend(new_entries)
        return out

    end = len(lines)
    for i in range(start + 1, len(lines)):
        if hdr_re.match(lines[i]):
            end = i
            break

    block = list(lines[start + 1 : end])
    if dedup_by_key:
        existing_idx: dict[str, int] = {}
        for idx, l in enumerate(block):
            st = l.strip()
            if not st or st.startswith(";"):
                continue
            if "=" in st:
                existing_idx[st.split("=", 1)[0].strip().lower()] = idx
        to_add: list[str] = []
        for entry in new_entries:
            key = entry.split("=", 1)[0].strip().lower() if "=" in entry else entry.strip().lower()
            if key in existing_idx:
                block[existing_idx[key]] = entry
            else:
                existing_idx[key] = len(block) + len(to_add)
                to_add.append(entry)
    else:
        existing_norm = {
            re.sub(r"\s+", "", l.strip()).lower()
            for l in block
            if l.strip() and not l.strip().startswith(";")
        }
        to_add = []
        for entry in new_entries:
            norm = re.sub(r"\s+", "", entry.strip()).lower()
            if norm not in existing_norm:
                existing_norm.add(norm)
                to_add.append(entry)

    # Insert before trailing blank lines of the section
    ins = len(block)
    while ins > 0 and not block[ins - 1].strip():
        ins -= 1
    new_block = block[:ins] + to_add + block[ins:]
    return lines[: start + 1] + new_block + lines[end:]


def apply_extra_file_edits(lines: list[str], edits: list[str]) -> tuple[list[str], list[dict[str, str]]]:
    applied: list[dict[str, str]] = []
    cur = list(lines)
    for raw in edits:
        parts = raw.split("|")
        if len(parts) < 3 or parts[0].strip().lower() != "txtsetup.sif":
            continue
        find_s = parts[1].strip()
        repl_s = parts[2].strip()
        repl_lines = [r.strip() for r in repl_s.split("<NEXT>")]
        find_norm = re.sub(r"\s+", " ", find_s).lower()
        repl_first_norm = re.sub(r"\s+", " ", repl_lines[0]).lower()

        # Skip if already applied (e.g. duplicate whitespace variants in entries.ini)
        if any(
            re.sub(r"\s+", " ", l.strip()).lower() == repl_first_norm
            and (
                len(repl_lines) == 1
                or (
                    idx + 1 < len(cur)
                    and re.sub(r"\s+", " ", cur[idx + 1].strip()).lower()
                    == re.sub(r"\s+", " ", repl_lines[1]).lower()
                )
            )
            for idx, l in enumerate(cur)
        ):
            continue

        matched = False
        new_cur: list[str] = []
        for l in cur:
            if not matched and re.sub(r"\s+", " ", l.strip()).lower() == find_norm:
                new_cur.extend(repl_lines)
                matched = True
            else:
                new_cur.append(l)
        if matched:
            cur = new_cur
            applied.append({"find": find_s, "replace": repl_s})
    return cur, applied


def repack_cab_with_overlay(
    cab_path: Path, overlay_files: dict[str, Path], detect_subdir: str | None = None
) -> tuple[int, int]:
    """Extract cab_path, overlay files (case-preserving), repack MSZIP CAB, verify."""
    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        subprocess.run(["cabextract", "-q", "-d", str(tdir), str(cab_path)], check=True)

        # Detect optional root subdirectory (e.g. 'asms/' inside ASMS01.CAB)
        base_dir = tdir
        if detect_subdir:
            cand = next((p for p in tdir.iterdir() if p.is_dir() and p.name.lower() == detect_subdir.lower()), None)
            if cand is not None:
                base_dir = cand

        existing_map = {
            p.relative_to(base_dir).as_posix().lower(): p
            for p in base_dir.rglob("*")
            if p.is_file()
        }
        overlaid = 0
        for rel_key, src in sorted(overlay_files.items()):
            rel_norm = rel_key.replace("\\", "/").lstrip("/")
            dst = existing_map.get(rel_norm.lower())
            if dst is None:
                dst = base_dir / rel_norm
                dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
            overlaid += 1

        all_files = sorted(
            (p.relative_to(tdir).as_posix(), p.read_bytes())
            for p in tdir.rglob("*")
            if p.is_file() and p.name != ".DS_Store"
        )
        write_mszip_cab(all_files, cab_path)
        verify_cab(cab_path)
        return overlaid, len(all_files)



def _sxs_hash_str(s: str) -> int:
    h = 0
    for ch in s.upper():
        h = (h * 65599 + ord(ch)) & 0xFFFFFFFF
    return h


def _sxs_identity_hash(attrs: dict[str, str]) -> str:
    h = 0
    for k, v in sorted(attrs.items()):
        ah = (_sxs_hash_str(k) * 65599 + _sxs_hash_str(v)) & 0xFFFFFFFF
        h = (h * 65599 + ah) & 0xFFFFFFFF
    return f"{h:08X}"


def build_asms_winsxs_overlay(asms_dir: Path) -> dict[str, Path]:
    """Compile Setup-source ASMS tree into pre-installed WinSxS layout for ASMS01.CAB."""
    overlay: dict[str, Path] = {}
    for man in sorted(asms_dir.rglob("*.man")):
        root = ET.fromstring(man.read_bytes())
        aid = next(el for el in root if el.tag.endswith("assemblyIdentity"))
        a = aid.attrib
        arch = a["processorArchitecture"]
        name = a["name"]
        pkt = a["publicKeyToken"]
        ver = a["version"]
        lang = a.get("language")
        has_lang = bool(lang and lang != "*")
        lang_tag = lang if has_lang else "x-ww"
        is_policy = a.get("type") == "win32-policy"

        cat = next((p for p in man.parent.iterdir() if p.is_file() and p.name.lower() == f"{man.stem}.cat".lower()), None)
        if cat is None:
            raise FileNotFoundError(f"Missing catalog for ASMS manifest: {man}")

        keys = ("name", "processorArchitecture", "publicKeyToken", "type")
        if not is_policy:
            keys += ("version",)
        if has_lang:
            keys += ("language",)
        h = _sxs_identity_hash({k: a[k] for k in keys if k in a})

        if is_policy:
            pdir = f"{arch}_{name}_{pkt}_{lang_tag}_{h}"
            overlay[f"policies/{pdir}/{ver}.policy"] = man
            overlay[f"policies/{pdir}/{ver}.cat"] = cat
            overlay[f"setuppolicies/{pdir}/{ver}.policy"] = man
        else:
            adir = f"{arch}_{name}_{pkt}_{ver}_{lang_tag}_{h}"
            overlay[f"manifests/{adir}.manifest"] = man
            overlay[f"manifests/{adir}.cat"] = cat
            dir_files = {p.name.lower(): p for p in man.parent.iterdir() if p.is_file()}
            for fel in (el for el in root if el.tag.endswith("file")):
                fname = fel.attrib["name"]
                fpath = dir_files.get(fname.lower())
                if fpath is None:
                    raise FileNotFoundError(f"Missing payload {fname} for {man}")
                overlay[f"{adir}/{fname}"] = fpath
    return overlay

def integrate(source_dir: Path, pack_dir: Path, out_dir: Path) -> dict[str, Any]:
    if not source_dir.is_dir():
        raise FileNotFoundError(f"Missing vanilla source dir: {source_dir}")
    if not (pack_dir / "entries.ini").is_file():
        raise FileNotFoundError(f"Missing 5eraph entries.ini in: {pack_dir}")

    print(f"Cloning {source_dir}/ -> {out_dir}/ ...")
    if out_dir.exists():
        shutil.rmtree(out_dir)
    shutil.copytree(source_dir, out_dir, symlinks=True)

    amd64 = out_dir / "AMD64"
    i386 = out_dir / "I386"
    amd64_map = {p.name.lower(): p for p in amd64.iterdir() if p.is_file()}
    i386_map = {p.name.lower(): p for p in i386.iterdir() if p.is_file()}

    ent_text, _ = read_text_auto(pack_dir / "entries.ini")
    ent = parse_ini_sections(ent_text)

    # Compression lookup from [i386_compress]
    compress_set = {
        Path(l.replace("\\", "/")).name.lower()
        for l in ent.get("i386_compress", [])
        if l.strip()
    }

    # Parse DRVINDEX.INF sets
    drv_path = amd64 / "DRVINDEX.INF"
    drv_text, drv_mode = read_text_auto(drv_path)
    drv_secs = parse_ini_sections(drv_text)
    drv_sets = {
        k.lower(): {x.strip().lower() for x in v}
        for k, v in drv_secs.items()
        if k.lower() not in {"version", "cabs"}
    }
    drv_amd64_all = drv_sets.get("driver", set()) | drv_sets.get("sp2", set())

    # Parse vanilla TXTSETUP.SIF keys & disks
    txt_path = amd64 / "TXTSETUP.SIF"
    txt_text, txt_mode = read_text_auto(txt_path)
    txt_secs = parse_ini_sections(txt_text)
    van_txt_disks: dict[str, str] = {}
    for l in txt_secs.get("SourceDisksFiles", []) + txt_secs.get("SourceDisksFiles.amd64", []):
        if "=" in l:
            k, v = l.split("=", 1)
            van_txt_disks[k.strip().lower()] = v.split(",", 1)[0].strip()

    # Collect filtered entries.ini lines (drop MRT, IE/WMP, BITS, WU/MU, and foreign MSI MUIs)
    txt_dirs_add = [d for d in ent.get("txtsetup_dirs", []) if not is_skipped_dir(d)]
    txt_files_add: list[str] = []
    txt_new_disk: dict[str, str] = {}
    for l in ent.get("txtsetup_files", []):
        if "=" not in l:
            continue
        k, v = l.split("=", 1)
        kl = k.strip().lower()
        if is_skipped_entry(kl):
            continue
        txt_files_add.append(l)
        txt_new_disk[kl] = v.split(",", 1)[0].strip()

    dosnet_files_add: list[str] = []
    for l in ent.get("dosnet_files", []):
        # Fix upstream 5eraph typo: d2.wwindowscodecs.dll -> d2,wwindowscodecs.dll
        fixed = re.sub(r"^(d\d+)\.", r"\1,", l.strip(), flags=re.I)
        if "," not in fixed:
            continue
        fname = fixed.split(",", 1)[1].strip().lower()
        if is_skipped_entry(fname):
            continue
        dosnet_files_add.append(fixed)

    # ExtraFileEdits targets that must also exist in AMD64/ for Dir 39 copy
    extra_edit_files = {
        l.split("|")[1].split("=")[0].strip().lower()
        for l in ent.get("ExtraFileEdits", [])
        if "|" in l and "=" in l.split("|")[1] and not l.split("|")[1].strip()[0].isdigit()
    }

    # [FileCopy] and [FileMove] targets
    filecopy_driver: set[str] = set()
    filecopy_sys32: set[str] = set()
    for l in ent.get("FileCopy", []):
        if "," not in l:
            continue
        fn, dst = [x.strip() for x in l.split(",", 1)]
        if "system32" in dst.lower():
            filecopy_sys32.add(fn.lower())
        elif "driver" in dst.lower():
            filecopy_driver.add(fn.lower())

    filemove_drv32: set[str] = set()
    for l in ent.get("FileMove", []):
        if "," not in l:
            continue
        fn, dst = [x.strip() for x in l.split(",", 1)]
        if "driver32" in dst.lower():
            filemove_drv32.add(fn.lower())

    # 1. Apply [FileDelete] and [obsolete_files]
    deleted_files: list[str] = []
    for l in ent.get("FileDelete", []):
        rel = l.replace("\\", "/").lstrip("./")
        cand = out_dir / rel
        if cand.is_file():
            cand.unlink()
            deleted_files.append(rel)
            if cand.parent == i386:
                i386_map.pop(cand.name.lower(), None)
            elif cand.parent == amd64:
                amd64_map.pop(cand.name.lower(), None)
    for obs in ent.get("obsolete_files", []):
        lo = obs.strip().lower()
        for dmap in (amd64_map, i386_map):
            for cand_key in (lo, compressed_name(lo).lower()):
                p = dmap.pop(cand_key, None)
                if p and p.is_file():
                    p.unlink()
                    deleted_files.append(p.relative_to(out_dir).as_posix())

    # 2. Stage 5eraph root files -> AMD64/, SYSTEM32/, SPX.CAB, DRIVER32.CAB
    spx_entries: dict[str, Path] = {}
    drv32_overlay: dict[str, Path] = {}
    staged_amd64 = 0
    skipped_root: list[str] = []

    for src in sorted(p for p in pack_dir.iterdir() if p.is_file()):
        lo = src.name.lower()
        if lo in SKIP_ROOT_FILES or is_skipped_entry(lo):
            skipped_root.append(src.name)
            continue

        if lo in filemove_drv32:
            drv32_overlay[src.name] = src
            continue

        if lo in filecopy_sys32:
            sys32_dir = amd64 / "SYSTEM32"
            if sys32_dir.is_dir():
                ex = next((x for x in sys32_dir.iterdir() if x.name.lower() == lo), sys32_dir / src.name.upper())
                shutil.copy2(src, ex)

        if lo in filecopy_driver:
            spx_entries[lo] = src

        in_amd64 = (lo in amd64_map) or (compressed_name(lo).lower() in amd64_map)
        in_new_amd64 = lo in txt_new_disk and txt_new_disk[lo] in {"1", "100"}
        in_van_txt_amd64 = lo in van_txt_disks and van_txt_disks[lo] in {"1", "100"}
        in_drv = lo in drv_amd64_all
        force_amd64 = lo in extra_edit_files

        if lo == "5eruppck.inf":
            sanitized = sanitize_5eruppck_inf(src)
            stage_single_file(src, amd64, amd64_map, want_compress=True, override_bytes=sanitized)
            staged_amd64 += 1
        elif in_amd64 or in_new_amd64 or in_van_txt_amd64 or force_amd64:
            stage_single_file(src, amd64, amd64_map, want_compress=(lo in compress_set or not in_amd64))
            staged_amd64 += 1
            if in_drv:
                spx_entries[lo] = src
        elif in_drv:
            spx_entries[lo] = src
        else:
            skipped_root.append(src.name)

    # 3. Stage x64_I386/ -> I386/
    staged_i386 = 0
    skipped_i386: list[str] = []
    i386_pack = pack_dir / "x64_I386"
    for src in sorted(p for p in i386_pack.iterdir() if p.is_file()):
        lo = src.name.lower()
        if lo in SKIP_I386_FILES or is_skipped_entry(lo):
            skipped_i386.append(src.name)
            continue
        in_i386 = (lo in i386_map) or (compressed_name(lo).lower() in i386_map)
        in_new_i386 = lo in txt_new_disk and txt_new_disk[lo] in {"55", "155"}
        in_van_txt_i386 = lo in van_txt_disks and van_txt_disks[lo] in {"55", "155"}
        if in_i386 or in_new_i386 or in_van_txt_i386 or lo.endswith("_"):
            stage_single_file(src, i386, i386_map, want_compress=(lo in compress_set or not in_i386))
            staged_i386 += 1
        else:
            skipped_i386.append(src.name)

    # 4. Stage LANG/ and x64_I386/LANG/
    lang_counts = {"AMD64": 0, "I386": 0}
    for src_lang, dst_lang, label in (
        (pack_dir / "LANG", amd64 / "LANG", "AMD64"),
        (pack_dir / "x64_I386/LANG", i386 / "LANG", "I386"),
    ):
        if src_lang.is_dir() and dst_lang.is_dir():
            lmap = {p.name.lower(): p for p in dst_lang.iterdir() if p.is_file()}
            for f in sorted(p for p in src_lang.iterdir() if p.is_file()):
                stage_single_file(f, dst_lang, lmap, want_compress=True)
                lang_counts[label] += 1

    # 5. Compile ASMS/ into pre-installed WinSxS layout inside AMD64/ASMS01.CAB
    asms_overlay = build_asms_winsxs_overlay(pack_dir / "ASMS")
    asms_overlaid, asms_total = repack_cab_with_overlay(
        amd64 / "ASMS01.CAB", asms_overlay
    )

    # 6. Overlay DRIVER32.CAB with [FileMove] files and update DRVINDEX.INF [driver32]
    drv32_overlaid, drv32_total = repack_cab_with_overlay(amd64 / "DRIVER32.CAB", drv32_overlay)

    # 7. Build AMD64/SPX.CAB and update AMD64/DRVINDEX.INF
    spx_list = sorted(spx_entries.items())
    write_mszip_cab([(p.name, p.read_bytes()) for _, p in spx_list], amd64 / "SPX.CAB")
    verify_cab(amd64 / "SPX.CAB")

    drv_lines = drv_text.splitlines()
    # Prepend spx=spx.cab inside [Cabs] so Setup searches SPX.CAB before SP2.CAB/DRIVER.CAB
    cabs_idx = next(i for i, l in enumerate(drv_lines) if re.match(r"^\s*\[Cabs\]\s*$", l, re.I))
    if not any(re.match(r"^\s*spx\s*=", l, re.I) for l in drv_lines[cabs_idx + 1 : cabs_idx + 10]):
        drv_lines.insert(cabs_idx + 1, "spx=spx.cab")
    drv_lines = ensure_section_lines(drv_lines, "driver32", sorted(drv32_overlay.keys()))
    drv_lines = ensure_section_lines(drv_lines, "spx", [p.name for _, p in spx_list])
    write_text_mode(drv_path, "\n".join(drv_lines) + "\n", drv_mode)

    # 8. Skip SVCPACK/*.cat catalogs (FDV disables SFC/catalog signing; keeps CatRoot & ISO clean)
    cats: list[Path] = []
    svc_out = amd64 / "SVCPACK"
    if svc_out.exists():
        shutil.rmtree(svc_out)

    # 9. Patch TXTSETUP.SIF, DOSNET.INF, SYSOC.INF
    txt_lines = txt_text.splitlines()
    txt_lines, applied_edits = apply_extra_file_edits(txt_lines, ent.get("ExtraFileEdits", []))
    txt_files_all = list(txt_files_add) + ["spx.cab = 100,,,,,,_x,39,0,0"]
    txt_flags_add = ["spx.cab = 16"]
    txt_lines = ensure_section_lines(txt_lines, "WinntDirectories", txt_dirs_add, dedup_by_key=True)
    txt_lines = ensure_section_lines(txt_lines, "SourceDisksFiles", txt_files_all, dedup_by_key=True)
    txt_lines = ensure_section_lines(txt_lines, "FileFlags", txt_flags_add, dedup_by_key=True)
    write_text_mode(txt_path, "\n".join(txt_lines) + "\n", txt_mode)

    dos_path = amd64 / "DOSNET.INF"
    dos_text, dos_mode = read_text_auto(dos_path)
    dos_lines = dos_text.splitlines()
    dos_files_all = list(dosnet_files_add) + ["d1,spx.cab"]
    dos_lines = ensure_section_lines(dos_lines, "Files", dos_files_all)
    write_text_mode(dos_path, "\n".join(dos_lines) + "\n", dos_mode)

    sysoc_inf = amd64 / "SYSOC.INF"
    sysoc_in_ = amd64 / "SYSOC.IN_"
    if not sysoc_inf.exists() and sysoc_in_.exists():
        with tempfile.TemporaryDirectory() as td:
            subprocess.run(["cabextract", "-q", "-d", td, str(sysoc_in_)], check=True)
            ex = next(Path(td).iterdir())
            shutil.copy2(ex, sysoc_inf)
        sysoc_in_.unlink()
    sysoc_text, sysoc_mode = read_text_auto(sysoc_inf)
    sysoc_entries = list(ent.get("sysoc", []))
    sysoc_lines = ensure_section_lines(sysoc_text.splitlines(), "Components", sysoc_entries, dedup_by_key=True)
    write_text_mode(sysoc_inf, "\n".join(sysoc_lines) + "\n", sysoc_mode)

    manifest: dict[str, Any] = {
        "schema_version": 1,
        "pack_dir": str(pack_dir),
        "source_dir": str(source_dir),
        "output_dir": str(out_dir),
        "staged_amd64": staged_amd64,
        "staged_i386": staged_i386,
        "lang_counts": lang_counts,
        "skipped_root": skipped_root,
        "skipped_i386": skipped_i386,
        "deleted_files": deleted_files,
        "asms01_cab": {"overlaid": asms_overlaid, "total_files": asms_total},
        "driver32_cab": {"overlaid": drv32_overlaid, "total_files": drv32_total, "files": sorted(drv32_overlay)},
        "spx_cab": {"count": len(spx_list), "entries": [p.name for _, p in spx_list]},
        "svcpack_cats_count": len(cats),
        "extra_file_edits_applied": applied_edits,
        "inf_patches": {
            "TXTSETUP_DIRS": txt_dirs_add,
            "TXTSETUP_EXTRA_EDITS": ent.get("ExtraFileEdits", []),
            "TXTSETUP.SIF": txt_files_all,
            "TXTSETUP_FILEFLAGS": txt_flags_add,
            "DOSNET.INF": dos_files_all,
            "DOSNET_OPTIONAL": [],
            "SYSOC.INF": sysoc_entries,
        },
    }
    (out_dir / "5eraph-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def verify_tree(out_dir: Path) -> list[str]:
    errs: list[str] = []
    amd64 = out_dir / "AMD64"
    i386 = out_dir / "I386"
    mf = json.loads((out_dir / "5eraph-manifest.json").read_text(encoding="utf-8"))

    # 1. Confirm MRT, BITS, WU/MU, and foreign MSI MUIs stripped
    for bad in ("MRT.EX_", "MRT.EXE", "BITSINST.EX_", "DATASTOR.ED_", "MUWEB.DL_", "MSIMS401.MU_"):
        if (amd64 / bad).exists():
            errs.append(f"Stripped binary leaked into AMD64/: {bad}")
    txt_text, _ = read_text_auto(amd64 / "TXTSETUP.SIF")
    dos_text, _ = read_text_auto(amd64 / "DOSNET.INF")
    for bad_key in ("mrt.exe", "bitsinst.exe", "datastor.edb", "muweb.dll", "msims401.mui", "5eruppck.htm"):
        if re.search(rf"(?im)^\s*{re.escape(bad_key)}\s*=", txt_text):
            errs.append(f"{bad_key} still active in TXTSETUP.SIF")
    if re.search(r"(?im)^d\d+\.", dos_text):
        errs.append("Malformed dot-prefix entry still present in DOSNET.INF")
    if any(re.search(r"\\mui\\(?!0409\b)[0-9a-f]{4}\b", d, re.I) for d in mf["inf_patches"].get("TXTSETUP_DIRS", [])):
        errs.append("Non-English MUI directory leaked into 5eraph TXTSETUP_DIRS")
    if re.search(r"(?im)^\s*w?msims(?!409)[0-9a-f]{3}\.mui\s*=", txt_text):
        errs.append("Non-English MSI MUI file leaked into TXTSETUP.SIF")

    # 2. Verify sanitized 5erUpPck.in_
    up_cab = amd64 / "5ERUPPCK.IN_"
    if not up_cab.exists():
        errs.append("Missing AMD64/5ERUPPCK.IN_")
    else:
        verify_cab(up_cab)
        with tempfile.TemporaryDirectory() as td:
            subprocess.run(["cabextract", "-q", "-d", td, str(up_cab)], check=True)
            inf_txt, _ = read_text_auto(next(Path(td).iterdir()))
            for bad_pat, label in (
                (r"(?im)^\s*AddReg\s*=.*KB890830\.AddReg", "KB890830.AddReg"),
                (r"(?im)^\s*AddReg\s*=.*KB923845\.AddReg", "KB923845.AddReg"),
                (r"(?im)^\s*CopyFiles\s*=.*KB923845\.CopyFiles", "KB923845.CopyFiles"),
                (r"(?im)^\s*RegisterDlls\s*=.*MU\.Register", "MU.Register"),
                (r"(?im)^\s*ProfileItems\s*=\s*MU\.Shortcut", "MU.Shortcut"),
                (r"(?im)^[^;]*bitsinst\.exe", "bitsinst.exe"),
            ):
                if re.search(bad_pat, inf_txt):
                    errs.append(f"{label} still active in 5erUpPck.inf")
            if "rootsupd.exe" not in inf_txt.lower() or "rvkroots.exe" not in inf_txt.lower():
                errs.append("rootsupd/rvkroots missing from 5erUpPck.inf")

    # 3. Verify repacked CABs & zero SVCPACK catalogs
    for cab_name in ("ASMS01.CAB", "DRIVER32.CAB", "SPX.CAB"):
        p = amd64 / cab_name
        if not p.exists():
            errs.append(f"Missing {cab_name}")
        else:
            verify_cab(p)
    cats = list((amd64 / "SVCPACK").glob("*.[cC][aA][tT]")) if (amd64 / "SVCPACK").is_dir() else []
    if cats:
        errs.append(f"Expected 0 SVCPACK catalogs in lean mode, found {len(cats)}")

    # 4. Spot-check critical updated PE versions inside output tree
    def read_staged_ver(path: Path) -> tuple[int, int, int, int] | None:
        if not path.exists():
            return None
        if path.name.lower().endswith("_"):
            with tempfile.TemporaryDirectory() as td:
                subprocess.run(["cabextract", "-q", "-d", td, str(path)], check=True)
                return parse_pe_version(next(Path(td).iterdir()).read_bytes())
        return parse_pe_version(path.read_bytes())

    checks = [
        (amd64 / "NTOSKRNL.EX_", (5, 2, 3790, 6912)),
        (amd64 / "WIN32K.SY_", (5, 2, 3790, 6946)),
        (amd64 / "MSI.DL_", (4, 5, 6003, 20535)),
        (amd64 / "EXFAT.SY_", (5, 2, 3790, 4516)),
        (amd64 / "WDF01000.SY_", (1, 9, 7600, 16385)),
        (amd64 / "MSXML6.DL_", (6, 20, 2018, 0)),
        (amd64 / "RDPWD.SY_", (5, 2, 3790, 4996)),
        (amd64 / "SYSTEM32/NTDLL.DLL", (5, 2, 3790, 0)),
    ]
    for p, min_v in checks:
        v = read_staged_ver(p)
        if v is None or v < min_v:
            errs.append(f"Version check failed for {p.relative_to(out_dir)}: got {v}, want >= {min_v}")

    # Verify termdd.sys in SPX.CAB
    with tempfile.TemporaryDirectory() as td:
        subprocess.run(["cabextract", "-q", "-d", td, "-F", "termdd.sys", str(amd64 / "SPX.CAB")], check=True)
        td_files = list(Path(td).rglob("termdd.sys"))
        tv = parse_pe_version(td_files[0].read_bytes()) if td_files else None
        if tv != (5, 2, 3790, 6787):
            errs.append(f"SPX.CAB termdd.sys version={tv}, expected (5, 2, 3790, 6787)")

    # Verify SYSOC.INF contains 5erUpdatePack
    sysoc_txt, _ = read_text_auto(amd64 / "SYSOC.INF")
    if "5erUpdatePack=" not in sysoc_txt:
        errs.append("SYSOC.INF missing 5erUpdatePack= entry")

    # Verify every 5eraph-added file in TXTSETUP.SIF exists in AMD64 or I386
    a_set = {p.name.lower() for p in amd64.iterdir() if p.is_file()}
    i_set = {p.name.lower() for p in i386.iterdir() if p.is_file()}
    missing_staged: list[str] = []
    for entry in mf["inf_patches"]["TXTSETUP.SIF"]:
        fname, rhs = [x.strip() for x in entry.split("=", 1)]
        disk = rhs.split(",", 1)[0].strip()
        target_set = i_set if disk in {"55", "155"} else a_set
        if fname.lower() not in target_set and compressed_name(fname).lower() not in target_set:
            missing_staged.append(f"{fname} (disk={disk})")
    if missing_staged:
        errs.append(f"Missing {len(missing_staged)} staged files from TXTSETUP.SIF: {missing_staged[:10]}")

    return errs


def main() -> int:
    ap = argparse.ArgumentParser(description="Integrate 5eraph XP x64 Update Pack on macOS.")
    ap.add_argument("--source", default="SOURCE")
    ap.add_argument("--pack", default="5eraph-postsp2")
    ap.add_argument("--out", default="iso_post_sp2_5eraph")
    args = ap.parse_args()

    mf = integrate(Path(args.source), Path(args.pack), Path(args.out))
    print(
        f"5eraph integration complete -> {args.out}/: "
        f"AMD64={mf['staged_amd64']}, I386={mf['staged_i386']}, "
        f"LANG={mf['lang_counts']}, SPX.CAB={mf['spx_cab']['count']}, "
        f"DRIVER32={mf['driver32_cab']['overlaid']}/{mf['driver32_cab']['total_files']}, "
        f"ASMS01={mf['asms01_cab']['overlaid']}/{mf['asms01_cab']['total_files']}, "
        f"SVCPACK_CATs={mf['svcpack_cats_count']}, "
        f"ExtraFileEdits={len(mf['extra_file_edits_applied'])}"
    )
    print(f"Skipped root ({len(mf['skipped_root'])}): {mf['skipped_root']}")
    print(f"Skipped I386 ({len(mf['skipped_i386'])}): {mf['skipped_i386']}")

    errs = verify_tree(Path(args.out))
    if errs:
        print(f"VERIFICATION FAILED ({len(errs)} errors):")
        for e in errs:
            print("  ERROR:", e)
        return 1
    print("5eraph tree verification PASSED (0 errors).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
