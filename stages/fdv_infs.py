#!/usr/bin/env python3
"""stages/fdv_infs.py – Patch vanilla XP x64 .INF files with FDV diffs and copy static helpers."""
import re
import argparse, json, re, shutil, subprocess, tempfile
from pathlib import Path

ROOT      = Path(__file__).resolve().parent.parent
DIFFS     = ROOT / "diffs_xp_x86"
AMD64_SRC = ROOT / "SOURCE" / "AMD64"
I386_SRC  = ROOT / "SOURCE" / "I386"
FDV_SRC   = ROOT / "FDV"
OUT_AMD64 = ROOT / "FDVFILES_X64" / "AMD64"
OUT_I386  = ROOT / "FDVFILES_X64" / "I386"

SKIP_NAMES   = {"TXTSETUP","LAYOUT","DOSNET","HIVECLS","HIVEDEF","HIVESFT","HIVESYS","HIVEUSD","DEFLTWK","INTL"}
BINARY_EXTS  = {".DLL",".EXE",".SYS",".OCX",".CPL",".CAT",".CHM",".HLP",".TTF"}
STATIC_EXTS  = {".CMD",".SCF",".TXT"}   # never copy raw x86 .INF/.SIF over x64 system INFs
SAFE_GUARDS = {"cryptsvc", "driver signing"}


def load_inf(src_dir: Path, stem: str):
    """Return (text, compressed). Expands .IN_ via cabextract into a tempdir."""
    inf = src_dir / (stem + ".INF")
    if inf.exists():
        return inf.read_bytes().decode("cp1252", errors="ignore"), False
    in_ = src_dir / (stem + ".IN_")
    if in_.exists():
        td = tempfile.mkdtemp()
        subprocess.run(["cabextract", "-q", "-d", td, str(in_)], check=True)
        hits = list(Path(td).glob("*.INF")) + list(Path(td).glob("*.inf"))
        if not hits:
            raise FileNotFoundError(f"cabextract yielded no .INF for {in_}")
        text = hits[0].read_bytes().decode("cp1252", errors="ignore")
        shutil.rmtree(td, ignore_errors=True)
        return text, True
    return None, False


def normalize(s: str) -> str:
    return re.sub(r"\s+", " ", s.strip().lower())


def apply_diff(text: str, removed: dict, added: dict):
    lines = text.splitlines()
    sec_map: dict[str, list[int]] = {}
    cur = None
    for i, raw in enumerate(lines):
        m = re.match(r"^\[([^\]]+)\]", raw.strip())
        if m:
            cur = m.group(1).lower()
            sec_map.setdefault(cur, [])
        elif cur is not None:
            sec_map[cur].append(i)

    removed_norm = {sec.lower(): {normalize(v) for v in vals}
                    for sec, vals in removed.items()}
    skip: set[int] = set()
    for sec, norms in removed_norm.items():
        for idx in sec_map.get(sec, []):
            s = lines[idx].strip()
            if not s or s.startswith(";"):
                continue
            if any(g in s.lower() for g in SAFE_GUARDS):
                continue
            if normalize(s) in norms:
                skip.add(idx)

    # Carry continuation lines (trailing backslash) with bounds check
    extra: set[int] = set()
    for idx in sorted(skip):
        j = idx
        while j + 1 < len(lines) and lines[j].rstrip().endswith("\\"):
            j += 1
            extra.add(j)
    skip |= extra

    new_lines, commented = [], 0
    for i, raw in enumerate(lines):
        if i in skip and not lines[i].strip().startswith(";"):
            new_lines.append(";FDV " + raw)
            commented += 1
        else:
            new_lines.append(raw)

    # Insert added lines using live section bounds (no index-shift drift)
    # and create missing [Section] headers cleanly instead of spilling into EOF
    added_count = 0
    for sec, vals in added.items():
        if not vals:
            continue
        sec_low = sec.lower()
        sec_start = None
        sec_end = None
        for i, raw in enumerate(new_lines):
            m = re.match(r"^\[([^\]]+)\]", raw.strip())
            if m:
                if sec_start is not None:
                    sec_end = i
                    break
                if m.group(1).lower() == sec_low:
                    sec_start = i
        if sec_start is not None:
            if sec_end is None:
                sec_end = len(new_lines)
            existing = {
                normalize(l) for l in new_lines[sec_start + 1 : sec_end]
                if l.strip() and not l.strip().startswith(";")
            }
            pos = sec_end
            while pos > sec_start + 1 and not new_lines[pos - 1].strip():
                pos -= 1
            for v in vals:
                nv = normalize(v)
                if nv in existing:
                    continue
                new_lines.insert(pos, v)
                existing.add(nv)
                pos += 1
                added_count += 1
        else:
            new_lines.append("")
            new_lines.append(f"[{sec}]")
            for v in vals:
                new_lines.append(v)
                added_count += 1

    return "\r\n".join(new_lines) + "\r\n", commented, added_count

def write_out(path: Path, data: str, dry: bool):
    if not dry:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data.encode("cp1252"))


def process_diff(diff_path: Path, dry: bool):
    d = json.loads(diff_path.read_text())
    stem = Path(d["file"]).stem.upper()
    removed, added = d.get("removed", {}), d.get("added", {})
    if stem == "WSH":
        added = {k: [v for v in vals if "msscript.ocx" not in v.lower()] for k, vals in added.items()}
    elif stem == "AXANT5":
        added = {k: [v for v in vals if "450d8fba-ad25-11d0-98a8-0800361b1103" not in v.lower()] for k, vals in added.items()}
    elif stem == "SHELL":
        added = {
            k: [re.sub(r",\s*%REGSZ%\s*,", ",0x00000000,", v, flags=re.I) for v in vals]
            for k, vals in added.items()
        }
    for src_dir, out_dir in [(AMD64_SRC, OUT_AMD64), (I386_SRC, OUT_I386)]:
        text, _compressed = load_inf(src_dir, stem)
        if text is None:
            continue
        # Check independently whether a .IN_ exists in vanilla (not based on extraction)
        compressed = (src_dir / f"{stem}.IN_").exists()
        patched, nc, na = apply_diff(text, removed, added)
        if stem == "SHELL":
            fixed_lines = []
            for ln in patched.split("\r\n"):
                if not ln.lstrip().startswith(";"):
                    ln = re.sub(r",\s*%REGSZ%\s*,", ",0x00000000,", ln, flags=re.I)
                fixed_lines.append(ln)
            patched = "\r\n".join(fixed_lines)
            if not re.search(r"(?im)^[ \t]*REG_SPOPTIONS[ \t]*=", patched):
                sp_line = 'REG_SPOPTIONS       = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartMenu\\StartPanel"\r\n'
                if re.search(r"(?im)^[ \t]*\[Strings\][ \t]*\r?$", patched):
                    patched = re.sub(
                        r"(?im)^([ \t]*\[Strings\][ \t]*\r?\n)",
                        lambda m: m.group(1) + sp_line,
                        patched,
                        count=1,
                    )
                else:
                    patched += "\r\n[Strings]\r\n" + sp_line
        print(f"  [DIFF] {src_dir.name}/{stem}.INF  commented={nc}  added={na}")
        out_dir.mkdir(parents=True, exist_ok=True)
        out_inf = out_dir / (stem + ".INF")
        write_out(out_inf, patched, dry)
        if compressed:
            if not dry:
                in_path = out_dir / (stem + ".IN_")
                subprocess.run(["gcab", "-c", "-z", str(in_path), out_inf.name],
                               check=True, cwd=str(out_dir))
                out_inf.unlink()
            else:
                print(f"    -> would compress to {stem}.IN_")


def copy_static(dry: bool):
    diff_stems = {Path(p).stem.upper() for p in DIFFS.glob("*.json")}
    for src in sorted(FDV_SRC.iterdir()):
        if src.is_dir():
            continue
        stem = src.stem.upper()
        ext  = src.suffix.upper()
        # 1. Must be one of the allowed plain-text helper extensions
        if ext not in STATIC_EXTS:
            continue
        # 2. Skip stems that were already ported to x64 by 01/02 scripts
        if stem in SKIP_NAMES:
            continue
        # 3. Skip INFs whose stem has a diff JSON (we patch those from vanilla)
        if ext == ".INF" and stem in diff_stems:
            continue
        # 4. Skip anything already written into FDVFILES_X64/AMD64/ by an earlier step
        if (OUT_AMD64 / src.name).exists():
            continue
        print(f"  [STATIC] {src.name}  -> AMD64/")
        if not dry:
            dest = OUT_AMD64 / src.name
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dest)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    dry = args.dry_run
    if dry:
        print("=== DRY RUN ===")
    # Always ensure both output directories exist.
    OUT_AMD64.mkdir(parents=True, exist_ok=True)
    OUT_I386.mkdir(parents=True, exist_ok=True)
    for diff_path in sorted(DIFFS.glob("*.json")):
        if diff_path.stem.upper() not in SKIP_NAMES:
            process_diff(diff_path, dry)
    copy_static(dry)
    print("Done.")


if __name__ == "__main__":
    main()
