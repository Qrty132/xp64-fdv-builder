"""stages/fdv_files.py – comment out removed-file entries in TXTSETUP.SIF,
LAYOUT.INF, DOSNET.INF for the x64 FDV fileset."""

import argparse, json, os, re

BASE    = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DIFFS   = os.path.join(BASE, "diffs_xp_x86")
SRC_DIR = os.path.join(BASE, "SOURCE", "AMD64")
OUT_DIR = os.path.join(BASE, "FDVFILES_X64", "AMD64")
TARGETS = ["TXTSETUP.SIF", "LAYOUT.INF", "DOSNET.INF"]

# NT 5.2 x64 protected filenames – never touched
PROTECTED = {
    "wininet.dll", "urlmon.dll", "shdocvw.dll", "mshtml.dll",
    "mshtmled.dll", "mshtmler.dll", "advpack.dll", "iernonce.dll",
    "wintrust.dll", "crypt32.dll", "initpki.dll", "mscat32.dll",
    "softpub.dll", "rsaenh.dll", "dssenh.dll", "volsnap.sys", "volsnap.inf", "sp2.cab", "driver.cab", "mydocs.dll",
}

def build_removal_set() -> set:
    """Union removed_filenames from TXTSETUP.json + LAYOUT.json, expand to
    <file> and w<file>, remove NT 5.2 protected names (and their w-variants)."""
    bases: set = set()
    for name in ("TXTSETUP.json", "LAYOUT.json"):
        data = json.load(open(os.path.join(DIFFS, name), encoding="utf-8"))
        bases.update(n.lower() for n in data.get("removed_filenames", []))
    bases.update({"wpabaln.exe", "hnetwiz.dll", "netsetup.cpl", "netsetup.exe", "netsetup.dll", "shimgvw.dll"})
    expanded = set()
    for n in bases:
        expanded.add(n)
        expanded.add("w" + n)
    guard = {p.lower() for p in PROTECTED} | {"w" + p.lower() for p in PROTECTED}
    return {f for f in (expanded - guard) if not f.startswith(("agt0", "wagt0", "agtintl", "wagtintl"))}

# TXTSETUP.SIF / LAYOUT.INF: filename is left of first "="
_RE_INF    = re.compile(r"^([A-Za-z0-9_.+\-$@%^&(){}\[\]~`!#]+)\s*=", re.ASCII)
# DOSNET.INF: filename is after the last comma
_RE_DOSNET = re.compile(r",([A-Za-z0-9_.+\-$@%^&(){}\[\]~`!#]+)\s*$", re.ASCII)

def _extract(line: str, is_dosnet: bool) -> str | None:
    m = (_RE_DOSNET.search if is_dosnet else _RE_INF.match)(line)
    return m.group(1).lower() if m else None

def process_file(src: str, removal_set: set, dry_run: bool) -> int:
    is_dosnet = os.path.basename(src).upper() == "DOSNET.INF"
    text = open(src, "rb").read().decode("cp1252").replace("\r\n", "\n").replace("\r", "\n")
    out, count = [], 0
    for line in text.split("\n"):
        name = _extract(line, is_dosnet)
        if name and name in removal_set:
            out.append(";FDV " + line)
            count += 1
        else:
            out.append(line)
    if not dry_run:
        os.makedirs(OUT_DIR, exist_ok=True)
        open(os.path.join(OUT_DIR, os.path.basename(src)), "wb").write(
            "\r\n".join(out).encode("cp1252"))
    return count


# Auto-protect all early-boot drivers referenced in TXTSETUP.SIF boot sections
txt_sif = open("SOURCE/AMD64/TXTSETUP.SIF", encoding="latin-1").read()
boot_secs = ("BootBusExtenders", "BusExtenders", "SCSI", "Display", "FileSystems", "InputDevicesSupport", "Keyboard", "PointingDevice")
sec = None
for line in txt_sif.splitlines():
    st = line.strip()
    if st.startswith("[") and st.endswith("]"):
        sec = st[1:-1]
    elif sec in boot_secs and "=" in st and not st.startswith(";"):
        rhs = st.split("=", 1)[1]
        for m in re.findall(r"[A-Za-z0-9_.-]+\.(?:sys|dll)", rhs, re.I):
            PROTECTED.add(m.lower())
PROTECTED.update({"framebuf.dll", "vga.sys", "vga.dll", "videoprt.sys", "dxg.sys", "dxgthk.sys", "watchdog.sys"})


# Protect wwowreg32.exe and essential SysWOW64 (dirid 16425) registration/runtime binaries
PROTECTED.update({"wwowreg32.exe", "wowreg32.exe", "wregsvr32.exe", "wrundll32.exe", "wcmd.exe", "wmsiexec.exe", "wnotepad.exe", "wlnotify.dll", "is_wow64.inf", "psapi.dll", "powrprof.dll", "polstore.dll", "netmsg.dll"})


# Protect Network Connections (Netman / SENS / EventSystem) dependencies
PROTECTED.update({
    "es.dll", "sens.dll", "netman.dll", "netshell.dll", "netcfgx.dll",
    "ncpa.cpl", "rasman.dll", "rasmans.dll", "rasapi32.dll", "tapisrv.dll", "tapi32.dll",
})

def main():
    ap = argparse.ArgumentParser(description="Comment out removed-file entries.")
    ap.add_argument("--dry-run", action="store_true",
                    help="Print counts only; do not write files.")
    args = ap.parse_args()

    removal_set = build_removal_set()
    print(f"Removal set size (after expansion + protected exclusion): {len(removal_set)}")

    for target in TARGETS:
        src = os.path.join(SRC_DIR, target)
        if not os.path.exists(src):
            print(f"  {target}: NOT FOUND, skipping.")
            continue
        count = process_file(src, removal_set, dry_run=args.dry_run)
        verb = "would comment out" if args.dry_run else "commented out"
        print(f"  {target}: {verb} {count} lines")

    if not args.dry_run:
        print(f"\nOutput written to: {OUT_DIR}")

if __name__ == "__main__":
    main()
