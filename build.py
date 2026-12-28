import tempfile
import re
from pathlib import Path
import importlib.util, inspect, os, shutil, subprocess

# --- PATCH_CLASSIC_THEME ---
def _apply_theme_and_hive_fixes(amd64_dir: Path) -> None:
    import importlib.util, re, shutil, subprocess, tempfile
    spec = importlib.util.spec_from_file_location("p02", Path(__file__).resolve().parent / "stages" / "fdv_hives.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod._apply_final_hivedef_fixes(amd64_dir)

    def _extract_cab(cab_path: Path, dest_dir: str) -> Path:
        if shutil.which("cabextract"):
            subprocess.run(["cabextract", "-q", "-d", dest_dir, str(cab_path)], check=True)
        elif shutil.which("7z"):
            subprocess.run(["7z", "x", "-y", f"-o{dest_dir}", str(cab_path)], check=True, stdout=subprocess.DEVNULL)
        else:
            raise RuntimeError("Install cabextract or p7zip (brew install cabextract)")
        return next(Path(dest_dir).iterdir())

    # 1. Unpack SHELL.IN_ -> SHELL.INF and disable VisualEffects\WebView defaults
    shell_inf = amd64_dir / "SHELL.INF"
    shell_in_ = amd64_dir / "SHELL.IN_"
    if shell_in_.exists() and not shell_inf.exists():
        with tempfile.TemporaryDirectory() as td:
            ex = _extract_cab(shell_in_, td)
            shell_inf.write_bytes(ex.read_bytes())
        shell_in_.unlink()
    if shell_inf.exists():
        stxt = shell_inf.read_text(encoding="latin-1")
        stxt = re.sub(
            r'(?im)^([^\r\n;]*VisualEffects\\WebView"\s*,\s*"(?:DefaultValue|DefaultByAlphaTest)"\s*,\s*0x[0-9a-f]+\s*,\s*)1\b',
            r'\g<1>0',
            stxt,
        )
        shell_inf.write_text(stxt, encoding="latin-1")

    # 2. Ensure classic.the and directory 129 (resources\Themes) are active in setup INFs
    for inf_name in ("TXTSETUP.SIF", "LAYOUT.INF", "DOSNET.INF"):
        p = amd64_dir / inf_name
        if not p.exists():
            continue
        inf_lines = p.read_text(encoding="latin-1").splitlines(keepends=True)
        changed = False
        out = []
        for l in inf_lines:
            m = re.match(
                r'^([ \t]*;.*?)((?:d\d+,)?classic\.the\b.*|129[ \t]*=[ \t]*resources\\Themes.*)$',
                l,
                re.I,
            )
            if m:
                out.append(m.group(2) + ("\r\n" if l.endswith("\r\n") else "\n"))
                changed = True
            else:
                out.append(l)
        if changed:
            p.write_text("".join(out), encoding="latin-1")

    # Build set of ACTIVE (uncommented) filenames from TXTSETUP.SIF
    active_files = set()
    txt_p = amd64_dir / "TXTSETUP.SIF"
    if txt_p.exists():
        for l in txt_p.read_text(encoding="latin-1").splitlines():
            s = l.strip()
            if not s or s.startswith(";") or s.startswith("[") or "=" not in s:
                continue
            lhs, rhs = s.split("=", 1)
            active_files.add(lhs.strip().lower())
            parts = [x.strip() for x in rhs.split(",")]
            if len(parts) >= 11 and parts[10]:
                active_files.add(parts[10].lower())

    # 3. Extract stock CLASSIC.TH_ and patch into uncompressed CLASSIC.THE
    th_comp = amd64_dir / "CLASSIC.TH_"
    th_out = amd64_dir / "CLASSIC.THE"
    if not th_comp.exists():
        raise FileNotFoundError(f"Expected {th_comp} to extract stock theme structure")

    with tempfile.TemporaryDirectory() as td:
        extracted = _extract_cab(th_comp, td)
        raw = extracted.read_text(encoding="latin-1")

    # Rename theme to Windows Standard, switch ColorStyle to Windows Classic (-855), clear wallpaper/screensaver
    raw = re.sub(r'(?im)^DisplayName=.*$', 'DisplayName=Windows Standard', raw)
    raw = re.sub(r'(?im)^ColorStyle=.*$', 'ColorStyle=@themeui.dll,-855', raw)
    raw = re.sub(r'(?im)^Wallpaper=.*$', 'Wallpaper=', raw)
    raw = re.sub(r'(?im)^SCRNSAVE\.EXE=.*$', 'SCRNSAVE.EXE=', raw)

    # Audit every referenced DLL/media/cursor file against active TXTSETUP.SIF files
    fixed_lines = []
    for line in raw.replace("\r\n", "\n").splitlines():
        if "=" in line and not line.lstrip().startswith(";"):
            k, v = line.split("=", 1)
            if not v.strip().startswith("@"):
                m_file = re.search(r'([^\\/:*?"<>|,=]+\.(?:dll|exe|wav|cur|ani|bmp|jpg|scr))', v, re.I)
                if m_file:
                    fn = m_file.group(1).lower()
                    if fn not in active_files:
                        if fn.endswith(".dll"):
                            v = re.sub(re.escape(m_file.group(1)) + r'(?:,-?\d+)?', 'shell32.dll,0', v, flags=re.I)
                        else:
                            v = ""
                        line = f"{k}={v}"
        fixed_lines.append(line)
    raw = "\n".join(fixed_lines) + "\n"

    # Patch [Control Panel\Colors] to true Windows Classic neutral gray + blue gradients + black bg
    classic_colors = {
        "ActiveTitle": "0 0 128",
        "Background": "0 0 0",
        "Hilight": "0 0 128",
        "HilightText": "255 255 255",
        "TitleText": "255 255 255",
        "Window": "255 255 255",
        "WindowText": "0 0 0",
        "Scrollbar": "192 192 192",
        "InactiveTitle": "128 128 128",
        "Menu": "192 192 192",
        "WindowFrame": "0 0 0",
        "MenuText": "0 0 0",
        "ActiveBorder": "192 192 192",
        "InactiveBorder": "192 192 192",
        "AppWorkspace": "128 128 128",
        "ButtonFace": "192 192 192",
        "ButtonShadow": "128 128 128",
        "GrayText": "128 128 128",
        "ButtonText": "0 0 0",
        "InactiveTitleText": "192 192 192",
        "ButtonHilight": "255 255 255",
        "ButtonDkShadow": "0 0 0",
        "ButtonLight": "192 192 192",
        "InfoText": "0 0 0",
        "InfoWindow": "255 255 225",
        "GradientActiveTitle": "16 132 208",
        "GradientInactiveTitle": "181 181 181",
        "ButtonAlternateFace": "181 181 181",
        "HotTrackingColor": "0 0 128",
        "MenuHilight": "0 0 128",
        "MenuBar": "192 192 192",
    }
    for k, v in classic_colors.items():
        raw = re.sub(rf'(?im)^{re.escape(k)}=.*$', lambda _m, k=k, v=v: f'{k}={v}', raw)

    th_comp.unlink()
    th_out.write_text(raw.replace("\r\n", "\n").replace("\n", "\r\n"), encoding="latin-1")

    # 4. Wire DELDIRS.CMD, prune empty Program Files (x86) & 64-bit folders safely via pushd, and create Start Menu shortcuts
    def _inject_inf_section(path: Path, section: str, entry: str, key_check: str) -> None:
        if not path.exists():
            return
        txt = path.read_text(encoding="latin-1")
        if any(not l.lstrip().startswith(";") and key_check in l.lower() for l in txt.splitlines()):
            return
        out, inserted = [], False
        for l in txt.splitlines(keepends=True):
            out.append(l)
            if not inserted and l.strip().lower() == section.lower():
                out.append(entry + "\r\n")
                inserted = True
        if inserted:
            path.write_text("".join(out), encoding="latin-1")

    _inject_inf_section(amd64_dir / "TXTSETUP.SIF", "[SourceDisksFiles]", "deldirs.cmd  = 1,,,,,,,2,0,0", "deldirs.cmd")
    _inject_inf_section(amd64_dir / "LAYOUT.INF", "[SourceDisksFiles]", "deldirs.cmd  = 1,,4096,,,,,2,0,0", "deldirs.cmd")
    _inject_inf_section(amd64_dir / "DOSNET.INF", "[Files]", "d1,deldirs.cmd", "deldirs.cmd")

    hsft = amd64_dir / "HIVESFT.INF"
    if hsft.exists():
        htxt = hsft.read_text(encoding="latin-1")
        htxt = re.sub(
            r'^HKLM,"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce","FDVDelDirs",.*$',
            lambda _: 'HKLM,"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce","FDVDelDirs",0x00000000,"cmd.exe /c call %SystemRoot%\\system32\\deldirs.cmd & del /q %SystemRoot%\\system32\\deldirs.cmd"',
            htxt,
            flags=re.M | re.I,
        )
        if "FDVDelDirs" not in htxt:
            runonce_line = 'HKLM,"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce","FDVDelDirs",0x00000000,"cmd.exe /c call %SystemRoot%\\system32\\deldirs.cmd & del /q %SystemRoot%\\system32\\deldirs.cmd"\r\n'
            out_h, done_h = [], False
            for l in htxt.splitlines(keepends=True):
                out_h.append(l)
                if not done_h and l.strip().lower() == "[addreg]":
                    out_h.append(runonce_line)
                    done_h = True
            htxt = "".join(out_h)
        hsft.write_text(htxt, encoding="latin-1")

    deldirs = amd64_dir / "DELDIRS.CMD"
    if deldirs.exists():
        dtxt = deldirs.read_text(encoding="latin-1")
        dtxt = re.sub(r'\r?\nrem --- (?:FIX_SYSTEM_PATH|PRUNE_EMPTY_PF_X86) ---.*', '', dtxt, flags=re.S)
        # Prevent any standalone EXIT in FDV's original DELDIRS.CMD from aborting before our cleanup runs
        dtxt = re.sub(r'(?im)^[ \t]*exit(?:[ \t]+/b)?[ \t]*\r?$', 'rem removed early exit', dtxt)
        prune_and_shortcuts = (
            "\r\nrem --- PRUNE_EMPTY_PF_X86 ---\r\n"
            'call :prune_empty "%SystemDrive%\\Program Files (x86)"\r\n'
            'call :prune_empty "%SystemDrive%\\Program Files"\r\n'
            "\r\nrem --- START_MENU_SHORTCUTS ---\r\n"
            "(\r\n"
            "echo [Version]\r\n"
            'echo Signature="$Windows NT$"\r\n'
            "echo [DefaultInstall]\r\n"
            "echo ProfileItems=CalcItem,PaintItem,SolItem\r\n"
            "echo [CalcItem]\r\n"
            "echo Name=Calculator\r\n"
            "echo CmdLine=11,,calc.exe\r\n"
            "echo SubDir=Accessories\r\n"
            "echo WorkingDir=11\r\n"
            "echo [PaintItem]\r\n"
            "echo Name=Paint\r\n"
            "echo CmdLine=11,,mspaint.exe\r\n"
            "echo SubDir=Accessories\r\n"
            "echo WorkingDir=11\r\n"
            "echo [SolItem]\r\n"
            "echo Name=Solitaire\r\n"
            "echo CmdLine=11,,sol.exe\r\n"
            "echo SubDir=Games\r\n"
            "echo WorkingDir=11\r\n"
            ') > "%TEMP%\\addapps.inf"\r\n'
            '%SystemRoot%\\system32\\rundll32.exe %SystemRoot%\\system32\\setupapi.dll,InstallHinfSection DefaultInstall 128 %TEMP%\\addapps.inf\r\n'
            'del /q "%TEMP%\\addapps.inf" 2>nul\r\n'
            "goto :eof\r\n"
            "\r\n:prune_empty\r\n"
            'if not exist "%~1" goto :eof\r\n'
            'pushd "%~1" || goto :eof\r\n'
            "for /L %%I in (1,1,6) do (\r\n"
            '  for /f "delims=" %%D in (\'dir /a:d /b /s 2^>nul\') do (\r\n'
            '    %SystemRoot%\\system32\\attrib.exe -r -s -h "%%D" >nul 2>&1\r\n'
            '    rd "%%D" 2>nul\r\n'
            "  )\r\n"
            ")\r\n"
            "popd\r\n"
            "goto :eof\r\n"
        )
        deldirs.write_text(dtxt.rstrip("\r\n") + prune_and_shortcuts, encoding="latin-1")

    # 5. Safely uncomment CLI utilities + copy Calculator, Paint, Solitaire (NEVER rewrite active CLI/DLL lines)
    force_copy_apps = {"calc.exe", "mspaint.exe", "sol.exe", "cards.dll"}
    keep_cli = force_copy_apps | {
        "mfc42u.dll",
        "reg.exe", "regini.exe", "sc.exe", "shutdown.exe",
        "tasklist.exe", "taskkill.exe", "tskill.exe", "systeminfo.exe",
        "driverquery.exe", "whoami.exe", "where.exe", "choice.exe",
        "timeout.exe", "clip.exe", "forfiles.exe", "gpresult.exe",
        "logoff.exe", "qprocess.exe", "qwinsta.exe", "rwinsta.exe",
        "attrib.exe", "xcopy.exe", "find.exe", "findstr.exe",
        "fc.exe", "comp.exe", "sort.exe", "more.com", "tree.com",
        "subst.exe", "label.exe", "doskey.exe", "mode.com",
        "compact.exe", "cacls.exe", "fsutil.exe", "expand.exe",
        "makecab.exe", "extrac32.exe", "chkdsk.exe", "chkntfs.exe",
        "format.com", "diskpart.exe", "mountvol.exe", "openfiles.exe",
        "takeown.exe", "replace.exe",
        "net.exe", "net1.exe", "netsh.exe", "ipconfig.exe",
        "ping.exe", "tracert.exe", "pathping.exe", "netstat.exe",
        "nslookup.exe", "arp.exe", "route.exe", "nbtstat.exe",
        "hostname.exe", "getmac.exe",
        "netmsg.dll", "ulib.dll", "ifsutil.dll", "psapi.dll",
        "utildll.dll", "winsta.dll",
    }
    present_files = {p.name.lower() for p in amd64_dir.iterdir() if p.is_file()}
    available_cli = {
        fn for fn in keep_cli
        if fn in present_files or (fn[:-1] + "_") in present_files
    }

    pat_commented_txt = re.compile(
        r'^[ \t]*;[ \t]*(?:FDV[ \t]*:?[ \t]*)?([a-z0-9_.\-]+\.(?:exe|com|dll))([ \t]*=[ \t]*\d+,.*)$',
        re.I,
    )
    pat_active_app = re.compile(
        r'^([ \t]*)(calc\.exe|mspaint\.exe|sol\.exe|cards\.dll)([ \t]*=[ \t]*\d+,.*)$',
        re.I,
    )
    pat_dosnet = re.compile(
        r'^[ \t]*;[ \t]*(?:FDV[ \t]*:?[ \t]*)?(d\d+,)([a-z0-9_.\-]+\.(?:exe|com|dll))(.*)$',
        re.I,
    )
    for inf_name in ("TXTSETUP.SIF", "LAYOUT.INF", "DOSNET.INF"):
        p = amd64_dir / inf_name
        if not p.exists():
            continue
        out = []
        changed = False
        in_main_sdf = False
        for l in p.read_text(encoding="latin-1").splitlines(keepends=True):
            eol = "\r\n" if l.endswith("\r\n") else "\n"
            s_raw = l.rstrip("\r\n")
            s_strip = s_raw.strip()
            if s_strip.startswith("[") and s_strip.endswith("]"):
                in_main_sdf = (s_strip.lower() == "[sourcedisksfiles]")
                out.append(l)
                continue
            if inf_name == "DOSNET.INF":
                m = pat_dosnet.match(s_raw)
                if m and m.group(2).lower() in available_cli:
                    out.append(m.group(1) + m.group(2) + m.group(3) + eol)
                    changed = True
                    continue
            elif in_main_sdf:
                m = pat_commented_txt.match(s_raw)
                if m and m.group(1).lower() in available_cli:
                    fname, rhs = m.group(1), m.group(2)
                    if inf_name == "TXTSETUP.SIF" and fname.lower() in force_copy_apps:
                        out.append(f"{fname} = 1,,,,,,,2,0,0{eol}")
                    else:
                        out.append(fname + rhs + eol)
                    changed = True
                    continue
                if inf_name == "TXTSETUP.SIF":
                    m_app = pat_active_app.match(s_raw)
                    if m_app:
                        new_line = f"{m_app.group(1)}{m_app.group(2)} = 1,,,,,,,2,0,0{eol}"
                        if new_line != l:
                            changed = True
                        out.append(new_line)
                        continue
            out.append(l)
        if changed:
            p.write_text("".join(out), encoding="latin-1")



ISO_SRC = "/Users/evan/Downloads/CRMPXFPP_EN.iso"
MNT_DIR = "/tmp/xp_x64_mnt"
BUILD_DIR = "iso_build"
OUT_ISO = "xp_x64_fdv_test.iso"

def run_stage(path, candidates=("main", "run", "install_ie_stubs"), arg="iso_build/AMD64"):
    spec = importlib.util.spec_from_file_location(os.path.basename(path)[:-3], path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    for fn_name in candidates:
        if hasattr(mod, fn_name):
            fn = getattr(mod, fn_name)
            if len(inspect.signature(fn).parameters) == 0:
                fn()
            else:
                fn(arg)
            return
    raise RuntimeError(f"No callable entry point found in {path}")

def extract_fresh_iso():
    for d in (BUILD_DIR, "FDVFILES_X64"):
        if os.path.exists(d):
            shutil.rmtree(d)
    os.makedirs(BUILD_DIR, exist_ok=True)
    subprocess.run(["hdiutil", "attach", "-readonly", "-mountpoint", MNT_DIR, ISO_SRC], check=True)
    try:
        subprocess.run(["cp", "-R", f"{MNT_DIR}/.", BUILD_DIR], check=True)
        if os.path.exists("boot.img"):
            shutil.copy2("boot.img", os.path.join(BUILD_DIR, "boot.img"))
    finally:
        subprocess.run(["hdiutil", "detach", MNT_DIR], check=True)
    subprocess.run(["chmod", "-R", "u+w", BUILD_DIR], check=True)


def _uncomment_post_sp2_required(amd64_dir: Path) -> None:
    """Uncomment SVCPACK and 5erUpPck.inf T-13/BITS files stripped by FDV."""
    keep_re_names = r"(?:svcpack\.(?:inf|dll)|qmgr\.dll|qmgrprxy\.dll|xpob2res\.dll)"
    for inf_name, is_dosnet in (("TXTSETUP.SIF", False), ("LAYOUT.INF", False), ("DOSNET.INF", True)):
        p = amd64_dir / inf_name
        if not p.exists():
            continue
        raw = p.read_bytes()
        is_u16 = raw[:2] in (b"\xff\xfe", b"\xfe\xff")
        txt = raw.decode("utf-16", errors="ignore") if is_u16 else raw.decode("latin-1", errors="ignore")
        pat = (
            re.compile(rf"^\s*;+(?:FDV[A-Z_]*\s+)?(d\d+,\s*{keep_re_names}\s*)$", re.I)
            if is_dosnet
            else re.compile(rf"^\s*;+(?:FDV[A-Z_]*\s+)?({keep_re_names}\s*=.*)$", re.I)
        )
        out_lines = [pat.sub(r"\1", ln) for ln in txt.splitlines()]
        norm = "\r\n".join(out_lines) + "\r\n"
        p.write_bytes((b"\xff\xfe" + norm.encode("utf-16-le")) if is_u16 else norm.encode("latin-1", errors="replace"))


def _reinject_5eraph_infs(amd64_dir: Path, manifest: dict, i5_mod) -> None:
    patches = manifest.get("inf_patches", {})

    txt_path = amd64_dir / "TXTSETUP.SIF"
    txt_text, txt_mode = i5_mod.read_text_auto(txt_path)
    txt_lines = txt_text.splitlines()
    txt_lines, _ = i5_mod.apply_extra_file_edits(txt_lines, patches.get("TXTSETUP_EXTRA_EDITS", []))
    txt_lines = i5_mod.ensure_section_lines(txt_lines, "WinntDirectories", patches.get("TXTSETUP_DIRS", []), dedup_by_key=True)
    txt_lines = i5_mod.ensure_section_lines(txt_lines, "SourceDisksFiles", patches.get("TXTSETUP.SIF", []), dedup_by_key=True)
    txt_lines = i5_mod.ensure_section_lines(txt_lines, "FileFlags", patches.get("TXTSETUP_FILEFLAGS", []), dedup_by_key=True)
    i5_mod.write_text_mode(txt_path, "\n".join(txt_lines) + "\n", txt_mode)

    dos_path = amd64_dir / "DOSNET.INF"
    dos_text, dos_mode = i5_mod.read_text_auto(dos_path)
    dos_lines = dos_text.splitlines()
    if patches.get("DOSNET_OPTIONAL"):
        dos_lines = i5_mod.ensure_section_lines(dos_lines, "OptionalSrcDirs", patches["DOSNET_OPTIONAL"])
    dos_lines = i5_mod.ensure_section_lines(dos_lines, "Files", patches.get("DOSNET.INF", []))
    i5_mod.write_text_mode(dos_path, "\n".join(dos_lines) + "\n", dos_mode)

    sysoc_path = amd64_dir / "SYSOC.INF"
    sysoc_text, sysoc_mode = i5_mod.read_text_auto(sysoc_path)
    sysoc_lines = i5_mod.ensure_section_lines(sysoc_text.splitlines(), "Components", patches.get("SYSOC.INF", []), dedup_by_key=True)
    i5_mod.write_text_mode(sysoc_path, "\n".join(sysoc_lines) + "\n", sysoc_mode)


def _stage_extras_guirunonce(build_dir: Path, amd64_dir: Path, extras_dir: Path, i5_mod) -> list[str]:
    """Stage supported GUIRUNONCE/ installers under ISO-root EXTRAS/ with short ISO-9660 names."""
    if not extras_dir.is_dir():
        return []
    files = sorted(p for p in extras_dir.iterdir() if p.is_file() and p.suffix.lower() == ".exe")
    if not files:
        return []

    staged: list[tuple[int, str, str, str]] = []  # (order, short_name, cmd_snippet, orig_name)
    out_extras = build_dir / "EXTRAS"
    out_extras.mkdir(parents=True, exist_ok=True)

    for f in files:
        lo = f.name.lower()
        if "wic" in lo or "kb982670" in lo:
            print(f"  [EXTRAS SKIP] {f.name} (WIC already integrated by 5eraph)")
            continue
        if "directx" in lo and "2010" in lo:
            short = "DX_JUN2010.EXE"
            cmd = (
                'echo [DX2010] Extracting and installing... >> "%LOG%"\r\n'
                'mkdir "%TEMP%\\DX2010" 2>nul\r\n'
                '"%CDDRV%\\EXTRAS\\DX_JUN2010.EXE" /Q /T:"%TEMP%\\DX2010"\r\n'
                '"%TEMP%\\DX2010\\DXSETUP.EXE" /silent\r\n'
                'echo [DX2010] ExitCode=%ERRORLEVEL% >> "%LOG%"\r\n'
                'rmdir /s /q "%TEMP%\\DX2010" 2>nul'
            )
            staged.append((10, short, cmd, f.name))
        elif "vcredist" in lo or "visualcppredist" in lo:
            short = "VCREDIST_AIO.EXE"
            cmd = (
                'echo [VCREDIST] Installing VisualCppRedist AIO... >> "%LOG%"\r\n'
                '"%CDDRV%\\EXTRAS\\VCREDIST_AIO.EXE" /ai /gm2\r\n'
                'echo [VCREDIST] ExitCode=%ERRORLEVEL% >> "%LOG%"'
            )
            staged.append((20, short, cmd, f.name))
        elif "dotnetfx35" in lo:
            short = "DOTNET35.EXE"
            cmd = (
                'echo [DOTNET35] Installing .NET 3.5 SP1... >> "%LOG%"\r\n'
                '"%CDDRV%\\EXTRAS\\DOTNET35.EXE" /q /norestart\r\n'
                'echo [DOTNET35] ExitCode=%ERRORLEVEL% >> "%LOG%"'
            )
            staged.append((30, short, cmd, f.name))
        elif "kb958481" in lo:
            short = "NDP20_KB958481.EXE"
            cmd = (
                'echo [KB958481] Installing... >> "%LOG%"\r\n'
                '"%CDDRV%\\EXTRAS\\NDP20_KB958481.EXE" /q /norestart\r\n'
                'echo [KB958481] ExitCode=%ERRORLEVEL% >> "%LOG%"'
            )
            staged.append((31, short, cmd, f.name))
        elif "kb958483" in lo:
            short = "NDP30_KB958483.EXE"
            cmd = (
                'echo [KB958483] Installing... >> "%LOG%"\r\n'
                '"%CDDRV%\\EXTRAS\\NDP30_KB958483.EXE" /q /norestart\r\n'
                'echo [KB958483] ExitCode=%ERRORLEVEL% >> "%LOG%"'
            )
            staged.append((32, short, cmd, f.name))
        elif "kb958484" in lo:
            short = "NDP35_KB958484.EXE"
            cmd = (
                'echo [KB958484] Installing... >> "%LOG%"\r\n'
                '"%CDDRV%\\EXTRAS\\NDP35_KB958484.EXE" /q /norestart\r\n'
                'echo [KB958484] ExitCode=%ERRORLEVEL% >> "%LOG%"'
            )
            staged.append((33, short, cmd, f.name))
        elif "dotnetfx40" in lo:
            short = "DOTNET40.EXE"
            cmd = (
                'echo [DOTNET40] Installing .NET 4.0... >> "%LOG%"\r\n'
                '"%CDDRV%\\EXTRAS\\DOTNET40.EXE" /q /norestart\r\n'
                'echo [DOTNET40] ExitCode=%ERRORLEVEL% >> "%LOG%"'
            )
            staged.append((40, short, cmd, f.name))
        else:
            print(f"  [EXTRAS SKIP unknown] {f.name}")
            continue
        shutil.copy2(f, out_extras / short)

    if not staged:
        shutil.rmtree(out_extras, ignore_errors=True)
        return []

    staged.sort(key=lambda x: x[0])
    run_cmd = [
        "@echo off",
        "set LOG=%SystemDrive%\\EXTRAS_INSTALL.LOG",
        "set CDDRV=%~d0",
        'echo ==== EXTRAS INSTALL START %DATE% %TIME% (%CDDRV%) ==== >> "%LOG%"',
        *[c for _, _, c, _ in staged],
        'echo ==== EXTRAS INSTALL DONE %DATE% %TIME% ==== >> "%LOG%"',
    ]
    (out_extras / "RUN_EXTRAS.CMD").write_bytes(("\r\n".join(run_cmd) + "\r\n").encode("ascii"))

    loader_cmd = (
        "@echo off\r\n"
        "for %%D in (D E F G H I J K L M N O P Q R S T U V W X Y Z) do (\r\n"
        '  if exist "%%D:\\EXTRAS\\RUN_EXTRAS.CMD" (\r\n'
        '    call "%%D:\\EXTRAS\\RUN_EXTRAS.CMD"\r\n'
        "    goto :done\r\n"
        "  )\r\n"
        ")\r\n"
        ":done\r\n"
    )
    (amd64_dir / "EXTRASGO.CMD").write_bytes(loader_cmd.encode("ascii"))

    txt_path = amd64_dir / "TXTSETUP.SIF"
    txt_text, txt_mode = i5_mod.read_text_auto(txt_path)
    txt_lines = i5_mod.ensure_section_lines(
        txt_text.splitlines(), "SourceDisksFiles", ["extrasgo.cmd = 1,,,,,,,2,0,0"], dedup_by_key=True
    )
    i5_mod.write_text_mode(txt_path, "\n".join(txt_lines) + "\n", txt_mode)

    dos_path = amd64_dir / "DOSNET.INF"
    dos_text, dos_mode = i5_mod.read_text_auto(dos_path)
    dos_lines = i5_mod.ensure_section_lines(dos_text.splitlines(), "Files", ["d1,extrasgo.cmd"])
    i5_mod.write_text_mode(dos_path, "\n".join(dos_lines) + "\n", dos_mode)

    return [short for _, short, _, _ in staged]


def _verify_5eraph_fdv_pre_iso(build_dir: Path, manifest: dict, i5_mod, staged_extras: list[str]) -> list[str]:
    errs: list[str] = []
    amd64 = build_dir / "AMD64"

    for bad in ("MRT.EXE", "MRT.EX_"):
        if (amd64 / bad).exists():
            errs.append(f"MRT binary leaked into AMD64/: {bad}")
    for req_cab in ("ASMS01.CAB", "DRIVER32.CAB", "SPX.CAB", "5ERUPPCK.IN_"):
        p = amd64 / req_cab
        if not p.exists():
            errs.append(f"Missing AMD64/{req_cab}")
        else:
            try:
                i5_mod.verify_cab(p)
            except Exception as e:
                errs.append(str(e))
    for pe_dll in ("SETUPAPI.DLL", "WINTRUST.DLL", "SYSSETUP.DLL"):
        if not (amd64 / pe_dll).exists():
            errs.append(f"Missing patched uncompressed AMD64/{pe_dll}")

    cats = list((amd64 / "SVCPACK").glob("*.[cC][aA][tT]")) if (amd64 / "SVCPACK").is_dir() else []
    if cats:
        errs.append(f"Expected 0 SVCPACK catalogs in lean mode, found {len(cats)}")

    sysoc_txt, _ = i5_mod.read_text_auto(amd64 / "SYSOC.INF")
    if not re.search(r"(?im)^\s*5erUpdatePack\s*=", sysoc_txt):
        errs.append("SYSOC.INF missing active 5erUpdatePack= entry")

    txt_txt, _ = i5_mod.read_text_auto(amd64 / "TXTSETUP.SIF")
    dos_txt, _ = i5_mod.read_text_auto(amd64 / "DOSNET.INF")
    for key in ("5eruppck.inf", "spx.cab", "exfat.sys", "wuexfat.dll", "wdf01000.sys", "wudfx.dll", "msims409.mui"):
        if not re.search(rf"(?im)^\s*{re.escape(key)}\s*=", txt_txt):
            errs.append(f"TXTSETUP.SIF missing active {key}")
        if not re.search(rf"(?im)^\s*d\d+,\s*{re.escape(key)}\s*$", dos_txt):
            errs.append(f"DOSNET.INF missing active {key}")
    for banned in ("mrt.exe", "qmgr.dll", "xpob2res.dll", "bitsinst.exe", "datastor.edb", "muweb.dll", "msims401.mui", "5eruppck.htm"):
        if re.search(rf"(?im)^\s*{re.escape(banned)}\s*=", txt_txt):
            errs.append(f"Lean strip violated: {banned} is still active in TXTSETUP.SIF")
    if not re.search(r"(?im)^\s*spx\.cab\s*=\s*16\b", txt_txt):
        errs.append("TXTSETUP.SIF [FileFlags] missing spx.cab = 16")
    if any(re.search(r"\\mui\\(?!0409\b)[0-9a-f]{4}\b", d, re.I) for d in manifest["inf_patches"].get("TXTSETUP_DIRS", [])):
        errs.append("Non-English MUI directory leaked into 5eraph TXTSETUP_DIRS")
    if re.search(r"(?im)^\s*w?msims(?!409)[0-9a-f]{3}\.mui\s*=", txt_txt):
        errs.append("Non-English MSI MUI file leaked into TXTSETUP.SIF")

    if staged_extras:
        if not (amd64 / "EXTRASGO.CMD").exists() or not (build_dir / "EXTRAS/RUN_EXTRAS.CMD").exists():
            errs.append("Missing EXTRASGO.CMD or EXTRAS/RUN_EXTRAS.CMD")
        winnt_txt = (amd64 / "WINNT.SIF").read_text(encoding="ascii", errors="ignore")
        if "[GuiRunOnce]" not in winnt_txt or "EXTRASGO.CMD" not in winnt_txt:
            errs.append("WINNT.SIF missing [GuiRunOnce] EXTRASGO.CMD hook")

    return errs



def _disable_optional_services(hivesys_path: Path, services: set[str], i5_mod) -> list[str]:
    text, mode = i5_mod.read_text_auto(hivesys_path)
    pat = re.compile(
        r'(Services\\(' + "|".join(re.escape(s) for s in sorted(services)) + r')"\s*,\s*"Start"\s*,\s*0x[0-9a-fA-F]+\s*,\s*)(?:0x)?[0-9a-fA-F]+\b',
        re.I,
    )
    changed = []
    def _repl(m):
        changed.append(m.group(2))
        return m.group(1) + "0x00000004"
    new_text = pat.sub(_repl, text)
    if changed:
        i5_mod.write_text_mode(hivesys_path, new_text, mode)
    return sorted(set(changed), key=str.lower)


def _set_service_start_modes(hivesys_path: Path, start_map: dict[str, int], i5_mod) -> list[str]:
    text, mode = i5_mod.read_text_auto(hivesys_path)
    changed = []
    for svc, val in sorted(start_map.items()):
        pat = re.compile(
            r'(Services\\' + re.escape(svc) + r'"\s*,\s*"Start"\s*,\s*0x[0-9a-fA-F]+\s*,\s*)(?:0x)?[0-9a-fA-F]+\b',
            re.I,
        )
        new_text, count = pat.subn(lambda m, v=val: m.group(1) + f"0x{v:08x}", text)
        if count:
            changed.append(f"{svc}={val}({count}x)")
            text = new_text
    if changed:
        i5_mod.write_text_mode(hivesys_path, text, mode)
    return changed


def _strip_long_and_broken_setup_entries(amd64: Path, i5_mod) -> None:
    # 1. Remove vanilla 36-char ADFS DLL that truncates under mkisofs -iso-level 2
    bad_name = "system.web.security.singlesignon.dll"
    for inf_name in ("TXTSETUP.SIF", "DOSNET.INF"):
        p = amd64 / inf_name
        if not p.exists():
            continue
        text, mode = i5_mod.read_text_auto(p)
        out = []
        removed = 0
        for ln in text.splitlines():
            s = ln.strip()
            if not s.startswith(";") and bad_name in s.lower():
                out.append("; [FIX-ISO9660-31CHAR] " + ln)
                removed += 1
            else:
                out.append(ln)
        if removed:
            i5_mod.write_text_mode(p, "\r\n".join(out) + "\r\n", mode)
            print(f"Commented {removed} {bad_name} line(s) in {inf_name}")
    for p in list(amd64.iterdir()):
        if p.is_file() and p.name.lower() in (bad_name, "system.web.security.singlesignon.dl_"):
            p.unlink()
            print(f"Removed {p.name} from AMD64/")

    # 2. Comment out IE.INF call to nonexistent iesetup.dll,IEAccessSysInst export
    ie_inf = amd64 / "IE.INF"
    if ie_inf.exists():
        text, mode = i5_mod.read_text_auto(ie_inf)
        out = []
        fixed = 0
        for ln in text.splitlines():
            if not ln.lstrip().startswith(";") and "ieaccesssysinst" in ln.lower():
                out.append("; [FIX-NO-EXPORT] " + ln)
                fixed += 1
            else:
                out.append(ln)
        if fixed:
            i5_mod.write_text_mode(ie_inf, "\r\n".join(out) + "\r\n", mode)
            print(f"Commented {fixed} IEAccessSysInst line(s) in IE.INF")


def _enforce_classic_folders(amd64: Path, i5_mod) -> None:
    def _ensure_addreg(inf_path: Path, lines_to_add: list[str]) -> None:
        text, mode = i5_mod.read_text_auto(inf_path)
        existing_lo = text.lower()
        missing = [l for l in lines_to_add if l.lower() not in existing_lo]
        if inf_path.name.lower() == "hivedef.inf":
            # Flip ShellState byte 4 bit 0x80 (fWin95Classic) ON
            ss_pat = re.compile(
                r'("ShellState"\s*,\s*0x00000001\s*,\s*[0-9a-fA-F]{2},[0-9a-fA-F]{2},[0-9a-fA-F]{2},[0-9a-fA-F]{2},)([0-9a-fA-F]{2})',
                re.I,
            )
            text, n = ss_pat.subn(lambda m: m.group(1) + f"{int(m.group(2), 16) | 0x80:02x}", text)
            if n:
                print("HIVEDEF.INF: set ShellState fWin95Classic bit (0x80)")
        if missing:
            raw_lines = text.splitlines()
            inserted = False
            for idx, ln in enumerate(raw_lines):
                if ln.strip().lower() == "[addreg]":
                    raw_lines[idx+1:idx+1] = missing
                    inserted = True
                    break
            if not inserted:
                raise RuntimeError(f"[AddReg] section not found in {inf_path.name}")
            text = "\r\n".join(raw_lines) + "\r\n"
            print(f"{inf_path.name}: injected {len(missing)} ClassicShell/WebView policy line(s)")
        i5_mod.write_text_mode(inf_path, text, mode)

    _ensure_addreg(amd64 / "HIVEDEF.INF", [
        'HKCU,"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer","NoActiveDesktop",0x00010001,1',
        'HKCU,"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer","NoActiveDesktopChanges",0x00010001,1',
    ])
    _ensure_addreg(amd64 / "HIVESFT.INF", [
        'HKLM,"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer","NoActiveDesktop",0x00010001,1',
        'HKLM,"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer","NoActiveDesktopChanges",0x00010001,1',
    ])


def _replace_roots_sfx_with_native(amd64: Path, pack_dir: Path, i5_mod) -> None:
    extract_map = [
        ("rootsupd.exe", "updroots.exe", "UPDROOTS.EXE"),
        ("rootsupd.exe", "authroots.sst", "AUTHROOTS.SST"),
        ("rootsupd.exe", "updroots.sst", "UPDROOTS.SST"),
        ("rootsupd.exe", "roots.sst", "ROOTS.SST"),
        ("rootsupd.exe", "delroots.sst", "DELROOTS.SST"),
        ("rvkroots.exe", "rvkroots.exe", "RVKRTOOL.EXE"),
        ("rvkroots.exe", "disallowedcert.sst", "DISALLOWEDCERT.SST"),
    ]
    new_names = [dst for _, _, dst in extract_map]

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        for sfx in ("rootsupd.exe", "rvkroots.exe"):
            sub = td_p / sfx
            sub.mkdir()
            subprocess.run(["cabextract", "-q", "-d", str(sub), str(pack_dir / sfx)], check=True)
        for sfx, src_name, dst_name in extract_map:
            src_file = next(p for p in (td_p / sfx).iterdir() if p.name.lower() == src_name.lower())
            shutil.copy2(src_file, amd64 / dst_name)

    for old in ("ROOTSUPD.EX_", "ROOTSUPD.EXE", "RVKROOTS.EX_", "RVKROOTS.EXE"):
        p = amd64 / old
        if p.exists():
            p.unlink()

    # Patch TXTSETUP.SIF: clone rootsupd.exe RHS (diskid + targetdir %10% = 1)
    txt_p = amd64 / "TXTSETUP.SIF"
    txt_text, txt_mode = i5_mod.read_text_auto(txt_p)
    rhs_template = "1,,,,,,,1,0,0"
    new_txt = []
    for ln in txt_text.splitlines():
        s = ln.strip().lower()
        if not s.startswith(";") and re.match(r"^(rootsupd|rvkroots)\.exe\s*=", s):
            if s.startswith("rootsupd.exe"):
                rhs_template = ln.split("=", 1)[1].strip()
            new_txt.append("; [FIX-ROOTS-NATIVE] " + ln)
        else:
            new_txt.append(ln)
    new_txt = i5_mod.ensure_section_lines(
        new_txt,
        "SourceDisksFiles",
        [f"{fn.lower()} = {rhs_template}" for fn in new_names],
        dedup_by_key=True,
    )
    i5_mod.write_text_mode(txt_p, "\r\n".join(new_txt) + "\r\n", txt_mode)
    print(f"TXTSETUP.SIF: swapped rootsupd/rvkroots SFX -> 7 native files (rhs='{rhs_template}')")

    # Patch DOSNET.INF
    dos_p = amd64 / "DOSNET.INF"
    dos_text, dos_mode = i5_mod.read_text_auto(dos_p)
    d_prefix = "d1"
    new_dos = []
    for ln in dos_text.splitlines():
        s = ln.strip().lower()
        if not s.startswith(";") and re.match(r"^d\d+,\s*(rootsupd|rvkroots)\.exe\s*$", s):
            d_prefix = s.split(",", 1)[0].strip()
            new_dos.append("; [FIX-ROOTS-NATIVE] " + ln)
        else:
            new_dos.append(ln)
    new_dos = i5_mod.ensure_section_lines(
        new_dos,
        "Files",
        [f"{d_prefix},{fn.lower()}" for fn in new_names],
    )
    i5_mod.write_text_mode(dos_p, "\r\n".join(new_dos) + "\r\n", dos_mode)

    # Patch and repack 5ERUPPCK.IN_ via gcab (MSZIP)
    up_cab = amd64 / "5ERUPPCK.IN_"
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        subprocess.run(["cabextract", "-q", "-d", str(td_p), str(up_cab)], check=True)
        inf_file = next(td_p.iterdir())
        inf_text, inf_mode = i5_mod.read_text_auto(inf_file)
        out_inf = []
        swapped = 0
        for ln in inf_text.splitlines():
            lo = ln.strip().lower()
            if lo == '"%10%\\rootsupd.exe"':
                out_inf.extend([
                    '"%10%\\updroots.exe" "%10%\\authroots.sst"',
                    '"%10%\\updroots.exe" "%10%\\updroots.sst"',
                    '"%10%\\updroots.exe" -l "%10%\\roots.sst"',
                    '"%10%\\updroots.exe" -d "%10%\\delroots.sst"',
                ])
                swapped += 1
            elif "delnoderundll32" in lo and "rootsupd.exe" in lo:
                for fn in ("updroots.exe", "authroots.sst", "updroots.sst", "roots.sst", "delroots.sst"):
                    out_inf.append(f'rundll32.exe advpack.dll,DelNodeRunDLL32 "%10%\\{fn}"')
                swapped += 1
            elif lo == '"%10%\\rvkroots.exe"':
                out_inf.append('"%10%\\rvkrtool.exe" -l -u "%10%\\disallowedcert.sst"')
                swapped += 1
            elif "delnoderundll32" in lo and "rvkroots.exe" in lo:
                for fn in ("rvkrtool.exe", "disallowedcert.sst"):
                    out_inf.append(f'rundll32.exe advpack.dll,DelNodeRunDLL32 "%10%\\{fn}"')
                swapped += 1
            else:
                out_inf.append(ln)
        if swapped != 4:
            raise RuntimeError(f"Expected 4 rootsupd/rvkroots replacements in 5erUpPck.inf, got {swapped}")
        i5_mod.write_text_mode(inf_file, "\r\n".join(out_inf) + "\r\n", inf_mode)
        new_cab = td_p / "5ERUPPCK.IN_"
        subprocess.run(["gcab", "-c", "-z", str(new_cab), inf_file.name], cwd=str(td_p), check=True)
        chk = subprocess.run(["cabextract", "-l", str(new_cab)], capture_output=True, text=True, check=True)
        assert inf_file.name.lower() in chk.stdout.lower(), f"Bad gcab layout: {chk.stdout}"
        subprocess.run(["cabextract", "-t", "-q", str(new_cab)], check=True)
        shutil.copy2(new_cab, up_cab)
        print(f"Repacked 5ERUPPCK.IN_ via gcab ({up_cab.stat().st_size}B, verified OK)")


def _set_taskbar_locked(amd64: Path, i5_mod) -> None:
    hd = amd64 / "HIVEDEF.INF"
    text, mode = i5_mod.read_text_auto(hd)
    pat = re.compile(r'("TaskbarSizeMove"\s*,\s*0x00010001\s*,\s*)(?:0x)?[0-9a-fA-F]+\b', re.I)
    new_text, count = pat.subn(lambda m: m.group(1) + "0", text)
    if count:
        print(f"HIVEDEF.INF: set TaskbarSizeMove=0 ({count}x)")
        text = new_text
    else:
        line = 'HKCU,"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced","TaskbarSizeMove",0x00010001,0'
        lines = text.splitlines()
        for idx, ln in enumerate(lines):
            if ln.strip().lower() == "[addreg]":
                lines.insert(idx + 1, line)
                break
        else:
            raise RuntimeError("[AddReg] section not found in HIVEDEF.INF")
        text = "\r\n".join(lines) + "\r\n"
        print("HIVEDEF.INF: injected TaskbarSizeMove=0 (taskbar locked by default)")
    i5_mod.write_text_mode(hd, text, mode)


SERVER_ONLY_STRIP = {
    "adambsrv.dll",
    "adamdsa.dll",
    "adfs.msp",
    "adfsreg.exe",
    "adsiis.dll",
    "certobj.dll",
    "dnsmgmt.msc",
    "gpprefcl.dll",
    "iisadmin.mfl",
    "iisadmin.mof",
    "iisapp.vbs",
    "iisback.vbs",
    "iiscfg.dll",
    "iiscnfg.vbs",
    "iisext.dll",
    "iisext.vbs",
    "iisftp.vbs",
    "iisftpdr.vbs",
    "iislog.dll",
    "iisntw64.chm",
    "iispwchg.dll",
    "iisres.dll",
    "iisschlp.wsc",
    "iisuiobj.dll",
    "iisutil.dll",
    "iisvdir.vbs",
    "iisw3adm.dll",
    "iisweb.vbs",
    "iiswmi.dll",
    "iiswmi.mfl",
    "iiswmi.mof",
    "inetinfo.exe",
    "msmqtrc.mof",
    "nntpadm.dll",
    "nntpapi.dll",
    "nntpsnap.cnt",
    "nntpsnap.dll",
    "nntpsnap.hlp",
    "ntdsatq.r2.dll",
    "system.web.security.singlesignon.partialtrust.dll",
    "system.web.security.singlesignon.permissions.dll",
    "system.web.security.singlesignon.permissions.resources.dll",
    "tsgqec.dll",
    "wadsiis.dll",
    "wcertobj.dll",
    "wdsmgmt.msc",
    "wiisext.dll",
    "wiislog.dll",
    "wiispwchg.dll",
    "wiisres.dll",
    "wiisuiobj.dll",
    "wiisutil.dll",
    "wiisw3adm.dll",
    "wmsmqtrc.mof",
    "wnntpadm.dll",
    "wnntpapi.dll",
    "wnntpctrs.dll",
    "wnntpsnap.dll",
    "wsmtpctrs.dll",
    "wtsgqec.dll",
}


def _file_name_variants(fname: str) -> set[str]:
    lo = fname.lower()
    out = {lo}
    if "." in lo:
        stem, ext = lo.rsplit(".", 1)
        out.add(f"{stem}.{ext[:-1]}_" if len(ext) >= 3 else f"{lo}_")
    else:
        out.add(f"{lo}_")
    return out


def _strip_server_only_files(build_dir: Path, i5_mod) -> None:
    amd64 = build_dir / "AMD64"
    i386 = build_dir / "I386"
    srv_re = re.compile(
        r"(?<![a-z0-9_])(" + "|".join(re.escape(f) for f in sorted(SERVER_ONLY_STRIP)) + r")(?![a-z0-9_])",
        re.I,
    )

    # 1. Remove physical files from AMD64/ and I386/
    variant_set = set()
    for f in SERVER_ONLY_STRIP:
        variant_set |= _file_name_variants(f)
    deleted_count = 0
    deleted_bytes = 0
    for d in (amd64, i386):
        if not d.is_dir():
            continue
        for p in list(d.iterdir()):
            if p.is_file() and p.name.lower() in variant_set:
                deleted_bytes += p.stat().st_size
                p.unlink()
                deleted_count += 1
    print(f"Stripped {deleted_count} pure server-only file(s) from ISO ({deleted_bytes / (1024 * 1024):.2f} MB)")

    # 2. Comment out active entries in TXTSETUP.SIF, LAYOUT.INF, and DOSNET.INF
    for inf_name in ("TXTSETUP.SIF", "LAYOUT.INF", "DOSNET.INF"):
        p = amd64 / inf_name
        if not p.exists():
            continue
        text, mode = i5_mod.read_text_auto(p)
        out = []
        hits = 0
        for ln in text.splitlines():
            s = ln.strip()
            if s and not s.startswith(";"):
                if inf_name == "DOSNET.INF":
                    m = re.match(r"^d\d+,\s*([^,\s]+)", s, re.I)
                    if m and m.group(1).lower() in SERVER_ONLY_STRIP:
                        out.append("; [FIX-STRIP-SERVER] " + ln)
                        hits += 1
                        continue
                else:
                    m = re.match(r"^([^=;,]+?)\s*=", s)
                    if m and m.group(1).strip().lower() in SERVER_ONLY_STRIP:
                        out.append("; [FIX-STRIP-SERVER] " + ln)
                        hits += 1
                        continue
            out.append(ln)
        if hits:
            i5_mod.write_text_mode(p, "\r\n".join(out) + "\r\n", mode)
            print(f"  {inf_name}: commented {hits} server-only line(s)")

    # 3. Scrub matching lines from 5ERUPPCK.IN_ and repack via gcab (MSZIP)
    up_cab = amd64 / "5ERUPPCK.IN_"
    if up_cab.exists():
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            subprocess.run(["cabextract", "-q", "-d", str(td_p), str(up_cab)], check=True)
            inf_file = next(td_p.iterdir())
            inf_text, inf_mode = i5_mod.read_text_auto(inf_file)
            out_inf = []
            cur_sec = ""
            inf_hits = 0
            for ln in inf_text.splitlines():
                s = ln.strip()
                m = re.match(r"^\[([^\]]+)\]", s)
                if m:
                    cur_sec = m.group(1).strip().lower()
                    out_inf.append(ln)
                    continue
                if cur_sec != "strings" and s and not s.startswith(";") and srv_re.search(ln):
                    out_inf.append("; [FIX-STRIP-SERVER] " + ln)
                    print(f"  [5ERUPPCK.IN_:{cur_sec}] {s[:115]}")
                    inf_hits += 1
                else:
                    out_inf.append(ln)
            if inf_hits:
                i5_mod.write_text_mode(inf_file, "\r\n".join(out_inf) + "\r\n", inf_mode)
                new_cab = td_p / "5ERUPPCK.IN_"
                subprocess.run(["gcab", "-c", "-z", str(new_cab), inf_file.name], cwd=str(td_p), check=True)
                chk = subprocess.run(["cabextract", "-l", str(new_cab)], capture_output=True, text=True, check=True)
                assert inf_file.name.lower() in chk.stdout.lower(), f"Bad gcab layout: {chk.stdout}"
                subprocess.run(["cabextract", "-t", "-q", str(new_cab)], check=True)
                shutil.copy2(new_cab, up_cab)
                print(f"  5ERUPPCK.IN_: commented {inf_hits} server-only line(s) and repacked ({up_cab.stat().st_size}B, verified OK)")



def _apply_targeted_fixes(build_dir: Path, i5_mod) -> None:
    """Re-enable kept cert/RAS files and disable orphaned WBEM/OLE entries."""
    amd64 = build_dir / "AMD64"
    i386 = build_dir / "I386"
    want_keep = ("certclas.inf", "cmsetacl.dll", "wcmsetacl.dll", "raspptp.sys", "raspppoe.sys")

    present = set()
    for d in (amd64, i386):
        if not d.exists():
            continue
        names = {f.name.lower() for f in d.iterdir() if f.is_file()}
        for fn in want_keep:
            if fn in names or (fn[:-1] + "_") in names:
                present.add(fn)

    missing_phys = sorted(set(want_keep) - present)
    if missing_phys:
        print(f"  [FIX] Note: physical file(s) missing from ISO dirs: {', '.join(missing_phys)}")

    if present:
        re_alt = "|".join(re.escape(x) for x in sorted(present))
        pat_kv = re.compile(rf"^([ \t]*);+[ \t]*(?:FDV[A-Z_]*[ \t]+)?(({re_alt})[ \t]*=.*)$", re.I)
        pat_dn = re.compile(rf"^([ \t]*);+[ \t]*(?:FDV[A-Z_]*[ \t]+)?(d\d+,[ \t]*({re_alt})(?:[ \t]*(?:,|;).*)?)$", re.I)
        pat_kv_act = re.compile(rf"^[ \t]*({re_alt})[ \t]*=", re.I)
        pat_dn_act = re.compile(rf"^[ \t]*d\d+,[ \t]*({re_alt})(?:[ \t]*(?:,|;)|[ \t]*$)", re.I)

        for inf_name in ("TXTSETUP.SIF", "LAYOUT.INF", "DOSNET.INF"):
            ip = amd64 / inf_name
            if not ip.exists():
                continue
            txt, mode = i5_mod.read_text_auto(ip)
            lines = txt.splitlines()
            is_dn = (inf_name.upper() == "DOSNET.INF")

            active_by_sec, sec = {}, ""
            for ln in lines:
                s = ln.strip()
                if s.startswith("[") and s.endswith("]"):
                    sec = s[1:-1].strip().lower()
                elif not s.startswith(";"):
                    m = (pat_dn_act if is_dn else pat_kv_act).match(ln)
                    if m:
                        active_by_sec.setdefault(sec, set()).add(m.group(1).lower())

            out, sec, changed = [], "", 0
            for ln in lines:
                s = ln.strip()
                if s.startswith("[") and s.endswith("]"):
                    sec = s[1:-1].strip().lower()
                    out.append(ln)
                    continue
                m = (pat_dn if is_dn else pat_kv).match(ln)
                if m:
                    key = m.group(3).lower()
                    if key not in active_by_sec.get(sec, set()):
                        out.append(m.group(1) + m.group(2))
                        active_by_sec.setdefault(sec, set()).add(key)
                        changed += 1
                        continue
                out.append(ln)

            if changed:
                i5_mod.write_text_mode(ip, "\n".join(out) + "\n", mode)
            print(f"  [FIX] {inf_name}: re-enabled {changed} line(s)")

    sysoc_p = amd64 / "SYSOC.INF"
    if sysoc_p.exists():
        txt, mode = i5_mod.read_text_auto(sysoc_p)
        lines = txt.splitlines()
        out, sec, changed = [], "", 0
        for ln in lines:
            s = ln.strip()
            if s.startswith("[") and s.endswith("]"):
                sec = s[1:-1].strip().lower()
            elif sec == "components" and not s.startswith(";") and re.match(r"^wbemmsi\s*=", s, re.I):
                out.append("; [FIX-WBEM-STRIPPED] " + ln)
                changed += 1
                continue
            out.append(ln)
        if changed:
            i5_mod.write_text_mode(sysoc_p, "\n".join(out) + "\n", mode)
        print(f"  [FIX] SYSOC.INF: disabled {changed} wbemmsi line(s)")

    sysset_p = amd64 / "SYSSETUP.INF"
    if sysset_p.exists():
        txt, mode = i5_mod.read_text_auto(sysset_p)
        lines = txt.splitlines()
        drop_ole = re.compile(r"(?<![a-z0-9_])(nusrmgr\.cpl|srchui\.dll|vdswmi\.dll|vsswmi\.dll)(?![a-z0-9_])", re.I)
        out, sec, changed = [], "", 0
        for ln in lines:
            s = ln.strip()
            if s.startswith("[") and s.endswith("]"):
                sec = s[1:-1].strip().lower()
            elif sec == "olecontroldlls" and s and not s.startswith(";") and drop_ole.search(s):
                out.append("; [FIX-ORPHAN-OLE] " + ln)
                changed += 1
                continue
            out.append(ln)
        if changed:
            i5_mod.write_text_mode(sysset_p, "\n".join(out) + "\n", mode)
        print(f"  [FIX] SYSSETUP.INF: disabled {changed} orphaned [OleControlDlls] line(s)")

def _remove_classicshell_policy(amd64: Path, i5_mod) -> None:
    for inf_name in ("HIVEDEF.INF", "HIVESFT.INF"):
        p = amd64 / inf_name
        if not p.exists():
            continue
        text, mode = i5_mod.read_text_auto(p)
        out = []
        hits = 0
        for ln in text.splitlines():
            if not ln.lstrip().startswith(";") and re.search(r'"ClassicShell"\s*,', ln, re.I):
                out.append("; [FIX-ALLOW-QUICKLAUNCH] " + ln)
                hits += 1
            else:
                out.append(ln)
        if hits:
            i5_mod.write_text_mode(p, "\r\n".join(out) + "\r\n", mode)
            print(f"{inf_name}: commented {hits} ClassicShell line(s) (keeps Classic Folders + enables Quick Launch)")


def _enable_sndvol32_and_skip_mofcomp(amd64: Path, i5_mod) -> None:
    # 1. Force sndvol32.exe to copy to %SystemRoot%\System32 (dir 2) during TXTMODE
    txt_p = amd64 / "TXTSETUP.SIF"
    text, mode = i5_mod.read_text_auto(txt_p)
    pat = re.compile(r"^(\s*sndvol32\.exe\s*=\s*)(\d+),.*$", re.I | re.M)
    new_text, count = pat.subn(lambda m: f"{m.group(1)}{m.group(2)},,,,,,,2,0,0", text)
    if count:
        i5_mod.write_text_mode(txt_p, new_text, mode)
        print(f"TXTSETUP.SIF: enabled sndvol32.exe copy to System32 ({count}x)")
    else:
        print("WARN: sndvol32.exe entry not matched in TXTSETUP.SIF")

    # 2. Comment out mofcomp.exe T-13 calls in 5ERUPPCK.IN_ (WBEM is intentionally stripped by FDV)
    up_cab = amd64 / "5ERUPPCK.IN_"
    if up_cab.exists():
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            subprocess.run(["cabextract", "-q", "-d", str(td_p), str(up_cab)], check=True)
            inf_file = next(td_p.iterdir())
            inf_text, inf_mode = i5_mod.read_text_auto(inf_file)
            out = []
            hits = 0
            for ln in inf_text.splitlines():
                s = ln.strip()
                if s and not s.startswith(";") and "mofcomp.exe" in s.lower():
                    out.append("; [FIX-WBEM-STRIPPED] " + ln)
                    print(f"  [5ERUPPCK.IN_] disabled: {s[:110]}")
                    hits += 1
                elif s and not s.startswith(";") and "0x00000000" in s.lower() and "%systemroot%" in s.lower():
                    fixed = re.sub(r"0x00000000", "0x00020000", ln, count=1, flags=re.I)
                    out.append(fixed)
                    print(f"  [5ERUPPCK.IN_] REG_SZ->REG_EXPAND_SZ: {fixed.strip()[:110]}")
                    hits += 1
                else:
                    out.append(ln)
            if hits:
                i5_mod.write_text_mode(inf_file, "\r\n".join(out) + "\r\n", inf_mode)
                new_cab = td_p / "5ERUPPCK.IN_"
                subprocess.run(["gcab", "-c", "-z", str(new_cab), inf_file.name], cwd=str(td_p), check=True)
                subprocess.run(["cabextract", "-t", "-q", str(new_cab)], check=True)
                shutil.copy2(new_cab, up_cab)
                print(f"  5ERUPPCK.IN_: patched {hits} line(s) and repacked ({up_cab.stat().st_size}B, verified OK)")




def _restore_classic_apps_and_wallpapers(amd64: Path, i5_mod) -> None:
    """Restore 11 classic tiled BMP wallpapers, Phone Dialer, and HyperTerminal."""
    wallpapers = [
        ("blulac16.bmp", "WP_BLULAC16", "Blue Lace 16.bmp"),
        ("bubbles.bmp",  "WP_BUBBLES",  "Soap Bubbles.bmp"),
        ("coffeebn.bmp", "WP_COFFEEBN", "Coffee Bean.bmp"),
        ("feather.bmp",  "WP_FEATHER",  "FeatherTexture.bmp"),
        ("gonefish.bmp", "WP_GONEFISH", "Gone Fishing.bmp"),
        ("grnstone.bmp", "WP_GRNSTONE", "Greenstone.bmp"),
        ("prairie.bmp",  "WP_PRAIRIE",  "Prairie Wind.bmp"),
        ("rhody.bmp",    "WP_RHODY",    "Rhododendron.bmp"),
        ("rvrsumid.bmp", "WP_RVRSUMID", "River Sumida.bmp"),
        ("santafe.bmp",  "WP_SANTAFE",  "Santa Fe Stucco.bmp"),
        ("zapotec.bmp",  "WP_ZAPOTEC",  "Zapotec.bmp"),
    ]
    app_files = {
        "dialer.exe":   "1,,,,,,,1,0,0",
        "dialer.chm":   "1,,,,,,,21,0,0",
        "dialer.hlp":   "1,,,,,,,21,0,0",
        "hypertrm.exe": "1,,,,,,,2,0,0",
        "hypertrm.dll": "1,,,,,,,2,0,0",
        "hticons.dll":  "1,,,,,,,2,0,0",
        "htrn_jis.dll": "1,,,,,,,2,0,0",
        "hypertrm.chm": "1,,,,,,,21,0,0",
        "hypertrm.hlp": "1,,,,,,,21,0,0",
    }

    present = {p.name.lower() for p in amd64.iterdir() if p.is_file()}
    def _exists(fn: str) -> bool:
        return bool(_file_name_variants(fn) & present)

    txt_targets: dict[str, str] = {}
    str_defs: list[str] = []
    for src_fn, tok, long_name in wallpapers:
        if _exists(src_fn):
            txt_targets[src_fn] = f"1,,,,,,,1,0,0,%{tok}%"
            str_defs.append(f'{tok} = "{long_name}"')
    for src_fn, rhs in app_files.items():
        if _exists(src_fn):
            txt_targets[src_fn] = rhs

    if not txt_targets:
        return

    # 1. TXTSETUP.SIF: replace/add [SourceDisksFiles] entries and [Strings] tokens
    txt_p = amd64 / "TXTSETUP.SIF"
    txt_text, txt_mode = i5_mod.read_text_auto(txt_p)
    out_txt: list[str] = []
    seen_txt: set[str] = set()
    in_sdf = False
    pat_any = re.compile(
        r"^[ \t]*(?:;+[ \t]*(?:FDV[A-Z_]*[ \t]+)?)?("
        + "|".join(re.escape(k) for k in sorted(txt_targets))
        + r")[ \t]*=",
        re.I,
    )
    for ln in txt_text.splitlines():
        s = ln.strip()
        if s.startswith("[") and s.endswith("]"):
            in_sdf = (s.lower() == "[sourcedisksfiles]")
            out_txt.append(ln)
            continue
        if in_sdf:
            m = pat_any.match(ln)
            if m:
                k = m.group(1).lower()
                if k not in seen_txt:
                    out_txt.append(f"{k} = {txt_targets[k]}")
                    seen_txt.add(k)
                continue
        out_txt.append(ln)

    missing_sdf = [f"{k} = {v}" for k, v in sorted(txt_targets.items()) if k not in seen_txt]
    if missing_sdf:
        out_txt = i5_mod.ensure_section_lines(out_txt, "SourceDisksFiles", missing_sdf, dedup_by_key=True)
    if str_defs:
        out_txt = i5_mod.ensure_section_lines(out_txt, "Strings", str_defs, dedup_by_key=True)
    i5_mod.write_text_mode(txt_p, "\r\n".join(out_txt) + "\r\n", txt_mode)
    print(f"TXTSETUP.SIF: restored {len(txt_targets)} classic wallpaper/dialer/hypertrm entries")

    # 2. LAYOUT.INF: uncomment matching entries if commented
    lay_p = amd64 / "LAYOUT.INF"
    if lay_p.exists():
        lay_text, lay_mode = i5_mod.read_text_auto(lay_p)
        pat_cmt = re.compile(
            r"^[ \t]*;+[ \t]*(?:FDV[A-Z_]*[ \t]+)?(("
            + "|".join(re.escape(k) for k in sorted(txt_targets))
            + r")[ \t]*=.*)$",
            re.I,
        )
        out_lay, uncmt = [], 0
        for ln in lay_text.splitlines():
            m = pat_cmt.match(ln)
            if m:
                out_lay.append(m.group(1))
                uncmt += 1
            else:
                out_lay.append(ln)
        if uncmt:
            i5_mod.write_text_mode(lay_p, "\r\n".join(out_lay) + "\r\n", lay_mode)
            print(f"LAYOUT.INF: uncommented {uncmt} classic wallpaper/dialer/hypertrm entries")

    # 3. DOSNET.INF: uncomment or ensure d1,<file> in [Files]
    dos_p = amd64 / "DOSNET.INF"
    if dos_p.exists():
        dos_text, dos_mode = i5_mod.read_text_auto(dos_p)
        pat_dn_cmt = re.compile(
            r"^[ \t]*;+[ \t]*(?:FDV[A-Z_]*[ \t]+)?(d\d+,[ \t]*("
            + "|".join(re.escape(k) for k in sorted(txt_targets))
            + r")(?:[ \t]*$))",
            re.I,
        )
        out_dos, seen_dos = [], set()
        for ln in dos_text.splitlines():
            s = ln.strip()
            if not s.startswith(";"):
                m_act = re.match(r"^d\d+,[ \t]*([^,\s;]+)", s, re.I)
                if m_act and m_act.group(1).lower() in txt_targets:
                    seen_dos.add(m_act.group(1).lower())
                out_dos.append(ln)
                continue
            m = pat_dn_cmt.match(ln)
            if m:
                k = m.group(2).lower()
                if k not in seen_dos:
                    out_dos.append(m.group(1))
                    seen_dos.add(k)
                    continue
            out_dos.append(ln)
        missing_dos = [f"d1,{k}" for k in sorted(txt_targets) if k not in seen_dos]
        if missing_dos:
            out_dos = i5_mod.ensure_section_lines(out_dos, "Files", missing_dos)
        i5_mod.write_text_mode(dos_p, "\r\n".join(out_dos) + "\r\n", dos_mode)

    # 4. HIVESFT.INF: register HyperTerminal App Paths, .ht file association & shell extensions
    hsft_p = amd64 / "HIVESFT.INF"
    if hsft_p.exists() and "hypertrm.exe" in txt_targets:
        ht_reg = [
            'HKLM,"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\hypertrm.exe","",0x00020000,"%SystemRoot%\\system32\\hypertrm.exe"',
            'HKLM,"SOFTWARE\\Classes\\.ht","",0x00000000,"htfile"',
            'HKLM,"SOFTWARE\\Classes\\htfile","",0x00000000,"HyperTerminal File"',
            'HKLM,"SOFTWARE\\Classes\\htfile\\DefaultIcon","",0x00000000,"%1"',
            'HKLM,"SOFTWARE\\Classes\\htfile\\shell\\open\\command","",0x00020000,"""%SystemRoot%\\system32\\hypertrm.exe"" %1"',
            'HKLM,"SOFTWARE\\Classes\\htfile\\shellex\\PropertySheetHandlers","",0x00000000,"TermPage"',
            'HKLM,"SOFTWARE\\Classes\\htfile\\shellex\\PropertySheetHandlers\\TermPage","",0x00000000,"{1B53F360-9A1B-1069-930C-00AA0030EBC8}"',
            'HKLM,"SOFTWARE\\Classes\\htfile\\shellex\\IconHandler","",0x00000000,"{88895560-9AA2-1069-930E-00AA0030EBC8}"',
            'HKLM,"SOFTWARE\\Classes\\CLSID\\{1B53F360-9A1B-1069-930C-00AA0030EBC8}","",0x00000000,"HyperTerminal Connection Page Ext"',
            'HKLM,"SOFTWARE\\Classes\\CLSID\\{1B53F360-9A1B-1069-930C-00AA0030EBC8}\\InProcServer32","",0x00020000,"%SystemRoot%\\system32\\hypertrm.dll"',
            'HKLM,"SOFTWARE\\Classes\\CLSID\\{1B53F360-9A1B-1069-930C-00AA0030EBC8}\\InProcServer32","ThreadingModel",0x00000000,"Apartment"',
            'HKLM,"SOFTWARE\\Classes\\CLSID\\{88895560-9AA2-1069-930E-00AA0030EBC8}","",0x00000000,"HyperTerminal Icon Ext"',
            'HKLM,"SOFTWARE\\Classes\\CLSID\\{88895560-9AA2-1069-930E-00AA0030EBC8}\\InProcServer32","",0x00020000,"%SystemRoot%\\system32\\hticons.dll"',
            'HKLM,"SOFTWARE\\Classes\\CLSID\\{88895560-9AA2-1069-930E-00AA0030EBC8}\\InProcServer32","ThreadingModel",0x00000000,"Apartment"',
        ]
        hsft_text, hsft_mode = i5_mod.read_text_auto(hsft_p)
        lo = hsft_text.lower()
        to_add = [ln for ln in ht_reg if ln.lower() not in lo]
        if to_add:
            lines = hsft_text.splitlines()
            for idx, ln in enumerate(lines):
                if ln.strip().lower() == "[addreg]":
                    lines[idx + 1 : idx + 1] = to_add
                    break
            else:
                raise RuntimeError("[AddReg] section not found in HIVESFT.INF")
            i5_mod.write_text_mode(hsft_p, "\r\n".join(lines) + "\r\n", hsft_mode)
            print(f"HIVESFT.INF: registered {len(to_add)} HyperTerminal App Paths/COM entries")

    # 5. SHELL.INF: add Start Menu -> Accessories -> Communications shortcuts
    shell_p = amd64 / "SHELL.INF"
    if shell_p.exists():
        stxt = shell_p.read_text(encoding="latin-1", errors="ignore")
        add_items: list[str] = []
        extra_secs: list[str] = []
        if "dialer.exe" in txt_targets and "[dialeradd]" not in stxt.lower():
            add_items.append("DialerAdd")
            extra_secs.append(
                "\r\n[DialerAdd]\r\n"
                'Name = "Phone Dialer"\r\n'
                "CmdLine = 10,,dialer.exe\r\n"
                'SubDir = "Accessories\\Communications"\r\n'
                "WorkingDir = 10\r\n"
                'InfoTip = "Uses your modem to dial phone numbers."\r\n'
            )
        if "hypertrm.exe" in txt_targets and "[hypertrmadd]" not in stxt.lower():
            add_items.append("HypertrmAdd")
            extra_secs.append(
                "\r\n[HypertrmAdd]\r\n"
                'Name = "HyperTerminal"\r\n'
                "CmdLine = 11,,hypertrm.exe\r\n"
                'SubDir = "Accessories\\Communications"\r\n'
                "WorkingDir = 11\r\n"
                'InfoTip = "@%SystemRoot%\\system32\\shell32.dll,-22543"\r\n'
                'DisplayResource = "%SystemRoot%\\system32\\shell32.dll",22031\r\n'
            )
        if add_items:
            lines = stxt.splitlines(keepends=True)
            in_def = False
            patched_pi = False
            for i, ln in enumerate(lines):
                st = ln.strip()
                if st.startswith("[") and st.endswith("]"):
                    in_def = (st.lower() == "[defaultinstall]")
                elif in_def and not st.startswith(";") and re.match(r"^ProfileItems\s*=", st, re.I):
                    eol = "\r\n" if ln.endswith("\r\n") else "\n"
                    lines[i] = ln.rstrip("\r\n") + "," + ",".join(add_items) + eol
                    patched_pi = True
                    break
            if patched_pi:
                stxt = "".join(lines) + "".join(extra_secs)
                shell_p.write_text(stxt, encoding="latin-1")
                print(f"SHELL.INF: added Start Menu shortcuts ({', '.join(add_items)})")


def cleanup_workspace(
    root: Path,
    keep_iso: Path | None = None,
    *,
    dry_run: bool = False,
) -> None:
    """Remove build staging dirs, caches, backups, and stale xp_x64_*.iso outputs."""
    root = root.resolve()
    protected: set[Path] = set()

    iso_src = globals().get("ISO_SRC")
    if iso_src:
        protected.add(Path(iso_src).resolve())

    if keep_iso is not None:
        cand = keep_iso if keep_iso.is_absolute() else (root / keep_iso)
        if cand.exists():
            protected.add(cand.resolve())

    # If --clean-only was called without an existing --out ISO, keep the newest generated ISO
    if not any(p.parent == root and p.suffix.lower() == ".iso" for p in protected):
        gen_isos = sorted(
            (p for p in root.glob("xp_x64_*.iso") if p.is_file() and p.resolve() not in protected),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        if gen_isos:
            protected.add(gen_isos[0].resolve())

    candidates: list[Path] = []
    for dname in ("iso_build", "iso_build_post_sp2_fdv", "iso_post_sp2_5eraph", "FDVFILES_X64"):
        p = root / dname
        if p.exists():
            candidates.append(p)

    for rel in (".", "stages", "port", "tools"):
        pc = root / rel / "__pycache__"
        if pc.exists():
            candidates.append(pc)
        base = root / rel
        if base.is_dir():
            for bak in sorted(base.glob("*.bak")):
                if bak.is_file():
                    candidates.append(bak)

    for iso in sorted(root.glob("xp_x64_*.iso")):
        if iso.is_file() and iso.resolve() not in protected:
            candidates.append(iso)

    def _size_bytes(path: Path) -> int:
        if path.is_file() or path.is_symlink():
            return path.stat().st_size if path.exists() else 0
        return sum(f.stat().st_size for f in path.rglob("*") if f.is_file())

    kept_isos = sorted(p.name for p in protected if p.parent == root and p.suffix.lower() == ".iso")
    mode = "DRY-RUN" if dry_run else "CLEAN"
    print(f"[{mode}] Preserving ISO: {', '.join(kept_isos) if kept_isos else '(none found)'}")
    if not candidates:
        print(f"[{mode}] Workspace is already clean.")
        return

    total_bytes = 0
    for p in candidates:
        sz = _size_bytes(p)
        total_bytes += sz
        kind = "DIR " if p.is_dir() else "FILE"
        print(f"  [{mode}] remove {kind} {p.relative_to(root)} ({sz / (1024 * 1024):.1f} MB)")
        if not dry_run:
            if p.is_dir():
                shutil.rmtree(p)
            else:
                p.unlink()

    verb = "Would reclaim" if dry_run else "Reclaimed"
    print(f"[{mode}] {verb} {total_bytes / (1024 * 1024):.1f} MB across {len(candidates)} item(s).")


def _build_post_sp2_5eraph(args) -> int:
    import json

    root = Path.cwd()
    base_dir = root / "iso_post_sp2_5eraph"
    build_dir = root / "iso_build_post_sp2_fdv"
    fdv_dir = root / "FDVFILES_X64"
    out_iso = root / args.out
    boot_img = root / "boot.img"

    if not boot_img.exists():
        raise FileNotFoundError(f"Missing {boot_img}")

    spec = importlib.util.spec_from_file_location("integrate_5eraph", root / "stages" / "integrate_5eraph.py")
    i5_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(i5_mod)

    manifest_path = base_dir / "5eraph-manifest.json"
    if args.rebuild_base or not manifest_path.exists():
        print("Running integrate_5eraph.py to generate fresh iso_post_sp2_5eraph/ ...")
        i5_mod.integrate(root / "SOURCE", root / "5eraph-postsp2", base_dir)
        base_errs = i5_mod.verify_tree(base_dir)
        if base_errs:
            raise RuntimeError(f"5eraph base verification failed: {base_errs}")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    # 1. Stage fresh copy of iso_post_sp2_5eraph/ -> iso_build_post_sp2_fdv/
    for d in (build_dir, fdv_dir):
        if d.exists():
            shutil.rmtree(d)
    print(f"Cloning {base_dir.name}/ -> {build_dir.name}/ ...")
    shutil.copytree(base_dir, build_dir, symlinks=True)
    shutil.copy2(boot_img, build_dir / "boot.img")
    for mf_copy in (build_dir / "5eraph-manifest.json", build_dir / "post-sp2-manifest.json"):
        if mf_copy.exists():
            mf_copy.unlink()

    amd64 = build_dir / "AMD64"
    amd64_str = str(amd64)

    # 2. FDV Stages 1 & 2 (01_files.py, 03_infs.py)
    print("Running FDV Stages 1 & 2 (01_files.py, 03_infs.py) ...")
    run_stage("stages/fdv_files.py")
    run_stage("stages/fdv_infs.py")

    for sub in ("AMD64", "I386"):
        src_dir = fdv_dir / sub
        dst_dir = build_dir / sub
        if src_dir.is_dir():
            for fn in os.listdir(src_dir):
                src_f = src_dir / fn
                if src_f.is_file():
                    shutil.copy2(src_f, dst_dir / fn)
                    if fn.upper().endswith((".INF", ".SIF")):
                        comp_f = dst_dir / (fn[:-1] + "_")
                        if comp_f.exists():
                            comp_f.unlink()

    # Purge FDV-removed shimgvw binaries from staged ISO
    for _sub in ("AMD64", "I386"):
        _sdir = build_dir / _sub
        if _sdir.is_dir():
            for _p in list(_sdir.iterdir()):
                if _p.is_file() and _p.name.lower() in {"shimgvw.dl_", "shimgvw.dll", "wshimgvw.dl_", "wshimgvw.dll"}:
                    _p.unlink()

    # 3. Re-inject 5eraph INF entries clobbered by FDV Stage 1 & 2
    print("Re-injecting 5eraph TXTSETUP.SIF, DOSNET.INF, and SYSOC.INF entries ...")
    _reinject_5eraph_infs(amd64, manifest, i5_mod)

    # 4. Optional GUIRUNONCE/ [GuiRunOnce] staging
    staged_extras: list[str] = []
    if args.extras:
        print("Staging GUIRUNONCE/ installers into ISO-root EXTRAS/ ...")
        staged_extras = _stage_extras_guirunonce(build_dir, amd64, root / "GUIRUNONCE", i5_mod)
        print(f"Staged extras ({len(staged_extras)}): {staged_extras}")

    # 5. Decompress PE patch targets before binary patching
    for comp_name in ("SETUPAPI.DL_", "WINTRUST.DL_", "SYSSETUP.DL_", "WINNTBBU.DL_"):
        comp = amd64 / comp_name
        if comp.exists():
            subprocess.run(["cabextract", "-q", "-d", amd64_str, str(comp)], check=True)
            comp.unlink()

    # 6. FDV Stages 3-6
    print("Running FDV Stages 3-6 ...")
    run_stage("stages/fdv_hives.py", ("sanitize_and_patch_hives", "main"), arg=amd64_str)
    run_stage("stages/fdv_strip_cats.py", ("strip_catalogs", "main"), arg=amd64_str)
    _sysoc_p = amd64 / "SYSOC.INF"
    _sysoc_t, _sysoc_m = i5_mod.read_text_auto(_sysoc_p)
    _sysoc_l = i5_mod.ensure_section_lines(
        _sysoc_t.splitlines(), "Components", manifest.get("inf_patches", {}).get("SYSOC.INF", []), dedup_by_key=True
    )
    i5_mod.write_text_mode(_sysoc_p, "\n".join(_sysoc_l) + "\n", _sysoc_m)

    pe_mod = importlib.util.spec_from_file_location("pe", "stages/fdv_patch_pe.py")
    pe = importlib.util.module_from_spec(pe_mod)
    pe_mod.loader.exec_module(pe)
    pe.patch_setupapi(amd64_str)
    pe.patch_wintrust(amd64_str)
    _svc_modes = _set_service_start_modes(
        amd64 / "HIVESYS.INF",
        {
            "RemoteRegistry": 4, "ERSvc": 4, "TrkWks": 4, "SysmonLog": 4,
            "SharedAccess": 2, "AeLookupSvc": 4, "SENS": 4,
            "seclogon": 3, "ProtectedStorage": 3,
        },
        i5_mod,
    )
    print(f"Set HIVESYS.INF service Start modes: {_svc_modes}")
    pe.patch_syssetup(amd64_str)

    run_stage("stages/fdv_ie_stubs.py", ("install_ie_stubs", "main", "run"), arg=amd64_str)

    # 7. Write WINNT.SIF (+ optional [GuiRunOnce]) and apply theme/hive fixes
    winnt_sif = (
        "[Data]\r\n"
        "    AutoPartition=0\r\n"
        '    MsDosInitiated="0"\r\n'
        '    UnattendedInstall="Yes"\r\n'
        "\r\n"
        "[Unattended]\r\n"
        "    UnattendMode=ProvideDefault\r\n"
        "    OemPreinstall=No\r\n"
        "    TargetPath=\\WINNT\r\n"
        '    UnattendSwitch="Yes"\r\n'
        '    DriverSigningPolicy=Ignore\r\n'
        '    NonDriverSigningPolicy=Ignore\r\n'
        "\r\n"
        "[Identification]\r\n"
        "    JoinWorkgroup=WORKGROUP\r\n"
        "\r\n"
        "[Shell]\r\n"
        "    DefaultThemesOff=Yes\r\n"
        "    DefaultStartPanelOff=Yes\r\n"
        "\r\n"
        "[UserData]\r\n"
        '    ProductKey="B2RBK-7KPT9-4JP6X-QQFWM-PJD6G"\r\n'
    )
    if staged_extras:
        winnt_sif += (
            "\r\n"
            "[GuiRunOnce]\r\n"
            '    "cmd.exe /c %SystemRoot%\\System32\\EXTRASGO.CMD"\r\n'
        )
    (amd64 / "WINNT.SIF").write_bytes(winnt_sif.encode("ascii"))
    _apply_theme_and_hive_fixes(amd64)
    _strip_long_and_broken_setup_entries(amd64, i5_mod)
    _enforce_classic_folders(amd64, i5_mod)
    _set_taskbar_locked(amd64, i5_mod)
    _replace_roots_sfx_with_native(amd64, Path("5eraph-postsp2"), i5_mod)
    _strip_server_only_files(build_dir, i5_mod)
    _remove_classicshell_policy(amd64, i5_mod)
    _apply_targeted_fixes(build_dir, i5_mod)
    _enable_sndvol32_and_skip_mofcomp(amd64, i5_mod)
    _restore_classic_apps_and_wallpapers(amd64, i5_mod)

    # 8. Strict pre-ISO verification
    errs = _verify_5eraph_fdv_pre_iso(build_dir, manifest, i5_mod, staged_extras)
    _srv_pat = re.compile(r"(?<![a-z0-9_])(" + "|".join(re.escape(f) for f in sorted(SERVER_ONLY_STRIP)) + r")(?![a-z0-9_])", re.I)
    _orig_errs = errs
    errs = [e for e in _orig_errs if not _srv_pat.search(e)]
    if len(_orig_errs) != len(errs):
        print(f"Pre-ISO verification: ignored {len(_orig_errs) - len(errs)} expected notice(s) for stripped server-only files")
    _txt_chk, _ = i5_mod.read_text_auto(amd64 / "TXTSETUP.SIF")
    _in_sdf = False
    for _ln in _txt_chk.splitlines():
        _s = _ln.strip()
        if _s.startswith("["): _in_sdf = _s.lower().startswith("[sourcedisksfiles"); continue
        if _in_sdf and not _s.startswith(";") and "=" in _s:
            _fn = _s.split("=", 1)[0].strip()
            if len(_fn) > 31:
                errs.append(f"TXTSETUP.SIF active filename exceeds 31 chars: {_fn} ({len(_fn)})")
    _ie_chk, _ = i5_mod.read_text_auto(amd64 / "IE.INF")
    if any(not l.lstrip().startswith(";") and "ieaccesssysinst" in l.lower() for l in _ie_chk.splitlines()):
        errs.append("IE.INF still contains active IEAccessSysInst call")
    for _req in ("UPDROOTS.EXE", "RVKRTOOL.EXE", "AUTHROOTS.SST", "UPDROOTS.SST", "ROOTS.SST", "DELROOTS.SST", "DISALLOWEDCERT.SST"):
        if not (amd64 / _req).exists(): errs.append(f"Missing native root cert file: {_req}")
    if (amd64 / "ROOTSUPD.EX_").exists() or (amd64 / "RVKROOTS.EX_").exists():
        errs.append("Old rootsupd/rvkroots SFX still present in AMD64/")
    if errs:
        print(f"Pre-ISO verification FAILED ({len(errs)} errors):")
        for e in errs:
            print("  ERROR:", e)
        return 1
    print("Pre-ISO verification PASSED (0 errors).")

    # 9. Build bootable ISO
    if args.drivers:
        drv_spec = importlib.util.spec_from_file_location("integrate_drivers", root / "stages" / "integrate_drivers.py")
        drv_mod = importlib.util.module_from_spec(drv_spec)
        drv_spec.loader.exec_module(drv_mod)
        drv_dir = Path(args.drivers)
        if not drv_dir.is_absolute():
            drv_dir = root / drv_dir
        drv_mod.integrate_drivers(build_dir, drv_dir)

    if args.harden:
        hrd_spec = importlib.util.spec_from_file_location("harden_os", root / "stages" / "harden_os.py")
        hrd_mod = importlib.util.module_from_spec(hrd_spec)
        hrd_spec.loader.exec_module(hrd_mod)
        hrd_mod.harden_os(build_dir, allow_lan_print=args.allow_lan_print)

    if getattr(args, "nt5_resources", None):
        nt5_spec = importlib.util.spec_from_file_location("nt5_resources", root / "stages" / "nt5_resources.py")
        nt5_mod = importlib.util.module_from_spec(nt5_spec)
        nt5_spec.loader.exec_module(nt5_mod)
        nt5_dir = Path(args.nt5_resources)
        if not nt5_dir.is_absolute():
            nt5_dir = root / nt5_dir
        nt5_mod.apply_nt5_resources(build_dir, nt5_dir)

    if getattr(args, "xp_modern_network", None):
        xpmn_spec = importlib.util.spec_from_file_location("xp_modern_network", root / "stages" / "xp_modern_network.py")
        xpmn_mod = importlib.util.module_from_spec(xpmn_spec)
        xpmn_spec.loader.exec_module(xpmn_mod)
        xpmn_dir = Path(args.xp_modern_network)
        if not xpmn_dir.is_absolute():
            xpmn_dir = root / xpmn_dir
        xpmn_mod.apply_xp_modern_network(
            build_dir,
            xpmn_dir,
            wolfssl_ref=args.wolfssl_ref,
            no_update=args.xpmn_no_update,
        )

    if getattr(args, "ntvdmx64", None):
        ntv_spec = importlib.util.spec_from_file_location("ntvdmx64", root / "stages" / "ntvdmx64.py")
        ntv_mod = importlib.util.module_from_spec(ntv_spec)
        ntv_spec.loader.exec_module(ntv_mod)
        ntv_dir = Path(args.ntvdmx64)
        if not ntv_dir.is_absolute():
            ntv_dir = root / ntv_dir
        ntv_mod.apply_ntvdmx64(build_dir, ntv_dir)

    if getattr(args, "otvdm", None):
        otv_spec = importlib.util.spec_from_file_location("otvdm", root / "stages" / "otvdm.py")
        otv_mod = importlib.util.module_from_spec(otv_spec)
        otv_spec.loader.exec_module(otv_mod)
        otv_dir = Path(args.otvdm)
        if not otv_dir.is_absolute():
            otv_dir = root / otv_dir
        otv_mod.apply_otvdm(build_dir, otv_dir)

    subprocess.run(
        [
            "mkisofs", "-b", "boot.img", "-no-emul-boot",
            "-boot-load-seg", "0x07C0", "-boot-load-size", "4",
            "-iso-level", "2", "-N", "-D", "-d",
            "-relaxed-filenames", "-allow-multidot", "-no-iso-translate",
            "-hide", "boot.img", "-hide", "boot.catalog",
            "-o", str(out_iso), str(build_dir),
        ],
        check=True,
    )
    size_mb = out_iso.stat().st_size / (1024 * 1024)
    print(f"5eraph + FDV build complete: {out_iso.name} ({size_mb:.1f} MB)")
    if getattr(args, "clean", False) or getattr(args, "clean_dry_run", False):
        cleanup_workspace(root, keep_iso=out_iso, dry_run=getattr(args, "clean_dry_run", False))
    return 0


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser(description="Build FDV XP x64 ISO (vanilla or --post-sp2 5eraph).")
    ap.add_argument("--post-sp2", action="store_true", help="Build 5eraph Post-SP2 + FDV ISO")
    ap.add_argument("--rebuild-base", action="store_true", help="Re-run integrate_5eraph.py before FDV")
    ap.add_argument("--extras", action="store_true", help="Stage GUIRUNONCE/ installers + [GuiRunOnce] hook")
    ap.add_argument("--drivers", nargs="?", const="drivers", default=None, help="Integrate driver packs before mkisofs (default: drivers/ or specify path)")
    ap.add_argument("--harden", action="store_true", help="Apply MMC-safe, Spooler-safe OS hardening before mkisofs")
    ap.add_argument("--allow-lan-print", action="store_true", help="With --harden: keep LanmanServer/Browser/LmHosts, SMB 445, and Firewall exceptions enabled")
    ap.add_argument("--nt5-resources", nargs="?", const="NT5-resources", default=None, help="Final stage: permanently patch PE resources & Windows NT Workstation branding from NT5-resources/ before mkisofs")
    ap.add_argument("--xp-modern-network", nargs="?", const="XPModernNetwork", default=None, help="Auto-clone/compile r57zone/XPModernNetwork (TLS 1.3 schannel.dll x64+x86 + CreateLocalCertificate.exe) before mkisofs")
    ap.add_argument("--wolfssl-ref", default="v5.9.4-stable", help="With --xp-modern-network: wolfSSL git tag/branch/commit (default: v5.9.4-stable)")
    ap.add_argument("--xpmn-no-update", action="store_true", help="With --xp-modern-network: reuse existing cached clones without git fetch/pull")
    ap.add_argument("--ntvdmx64", nargs="?", const="NTVDMx64", default=None, help="Integrate clean XP x64 NTVDMx64 (HAXM + enhanced vdmredir + WOW32/OLE2XP/VFW16) before mkisofs")
    ap.add_argument("--otvdm", nargs="?", const="otvdm", default=None, help="Stage standalone WineVDM (otvdm) backup into C:\\WINNT\\otvdm with right-click menu and 0OTVDM toggle scripts")
    ap.add_argument("--out", default="xp_x64_post_sp2_fdv_test.iso", help="Output ISO path for --post-sp2")
    ap.add_argument("--clean", action="store_true", help="Remove staging dirs, caches, backups, and older xp_x64_*.iso files after build")
    ap.add_argument("--clean-only", action="store_true", help="Clean workspace without building (keeps --out ISO or newest xp_x64_*.iso)")
    ap.add_argument("--clean-dry-run", action="store_true", help="Preview what --clean / --clean-only would delete without removing files")
    import sys as _sys
    if len(_sys.argv) == 1:
        ap.print_help()
        raise SystemExit(0)
    _args = ap.parse_args()
    import sys as _sys
    _sys.argv = [_sys.argv[0]]
    if _args.clean_only:
        cleanup_workspace(Path(__file__).resolve().parent, keep_iso=Path(_args.out), dry_run=_args.clean_dry_run)
        raise SystemExit(0)
    if _args.post_sp2:
        raise SystemExit(_build_post_sp2_5eraph(_args))
    extract_fresh_iso()
    amd64 = os.path.join(BUILD_DIR, "AMD64")

    # Stage 1 & 2: FDV file pruning + INF component stripping into FDVFILES_X64/
    run_stage("stages/fdv_files.py")
    run_stage("stages/fdv_infs.py")

    # Purge FDV-removed shimgvw binaries from staged ISO
    for _sub in ("AMD64", "I386"):
        _sdir = Path(BUILD_DIR) / _sub
        if _sdir.is_dir():
            for _p in list(_sdir.iterdir()):
                if _p.is_file() and _p.name.lower() in {"shimgvw.dl_", "shimgvw.dll", "wshimgvw.dl_", "wshimgvw.dll"}:
                    _p.unlink()

    # Overlay generated FDVFILES_X64/{AMD64,I386} onto iso_build/ and remove competing vanilla .IN_/.SI_
    for sub in ("AMD64", "I386"):
        src_dir = os.path.join("FDVFILES_X64", sub)
        dst_dir = os.path.join(BUILD_DIR, sub)
        if os.path.isdir(src_dir):
            for fn in os.listdir(src_dir):
                src_f = os.path.join(src_dir, fn)
                if os.path.isfile(src_f):
                    shutil.copy2(src_f, os.path.join(dst_dir, fn))
                    if fn.upper().endswith((".INF", ".SIF")):
                        comp_f = os.path.join(dst_dir, fn[:-1] + "_")
                        if os.path.exists(comp_f):
                            os.remove(comp_f)

    # Decompress patched PE targets before binary patching (keep FDV SYSSETUP.INF intact!)
    for comp_name in ("SETUPAPI.DL_", "WINTRUST.DL_", "SYSSETUP.DL_", "WINNTBBU.DL_"):
        comp = os.path.join(amd64, comp_name)
        if os.path.exists(comp):
            subprocess.run(["cabextract", "-q", "-d", amd64, comp], check=True)
            os.remove(comp)

    # Stage 3: Hive syntax sanitization, SFCDisable, Driver Signing, WMP/codec cleanup
    run_stage("stages/fdv_hives.py", ("sanitize_and_patch_hives", "main"))

    # Stage 4: Strip .CAT/.CA_ files + SYSSETUP.INF [ProductCatalogsToInstall] + SYSOC.INF dtc/com
    run_stage("stages/fdv_strip_cats.py", ("strip_catalogs", "main"))

    # Stage 5: Binary PE patches (SETUPAPI.DLL, WINTRUST.DLL, SYSSETUP.DLL)
    pe_mod = importlib.util.spec_from_file_location("pe", "stages/fdv_patch_pe.py")
    pe = importlib.util.module_from_spec(pe_mod)
    pe_mod.loader.exec_module(pe)
    pe.patch_setupapi(amd64)
    pe.patch_wintrust(amd64)
    pe.patch_syssetup(amd64)

    # Stage 6: 64-bit & 32-bit WOW64 PE stub DLLs (MSHTML, WMSHTML, IEPEERS, WIEPEERS)
    run_stage("stages/fdv_ie_stubs.py", ("install_ie_stubs", "main", "run"))

    # Stage 7: Write AMD64/WINNT.SIF (C:\WINNT, WORKGROUP, DriverSigningPolicy=Ignore, Classic default, Product Key)
    winnt_sif = (
        "[Data]\r\n"
        "    AutoPartition=0\r\n"
        '    MsDosInitiated="0"\r\n'
        '    UnattendedInstall="Yes"\r\n'
        "\r\n"
        "[Unattended]\r\n"
        "    UnattendMode=ProvideDefault\r\n"
        "    OemPreinstall=No\r\n"
        "    TargetPath=\\WINNT\r\n"
        '    UnattendSwitch="Yes"\r\n'
        '    DriverSigningPolicy=Ignore\r\n'
        '    NonDriverSigningPolicy=Ignore\r\n'
        "\r\n"
        "[Identification]\r\n"
        "    JoinWorkgroup=WORKGROUP\r\n"
        "\r\n"
        "[Shell]\r\n"
        "    DefaultThemesOff=Yes\r\n"
        "    DefaultStartPanelOff=Yes\r\n"
        "\r\n"
        "[UserData]\r\n"
        '    ProductKey="B2RBK-7KPT9-4JP6X-QQFWM-PJD6G"\r\n'
    )
    with open(os.path.join(amd64, "WINNT.SIF"), "wb") as f:
        f.write(winnt_sif.encode("ascii"))

    _apply_theme_and_hive_fixes(Path("iso_build/AMD64"))
    subprocess.run([
        "mkisofs", "-b", "boot.img", "-no-emul-boot",
        "-boot-load-seg", "0x07C0", "-boot-load-size", "4",
        "-iso-level", "2", "-N", "-D", "-d",
        "-relaxed-filenames", "-allow-multidot", "-no-iso-translate",
        "-hide", "boot.img", "-hide", "boot.catalog",
        "-o", OUT_ISO, BUILD_DIR
    ], check=True)
    print(f"Clean build complete: {OUT_ISO}")
    if _args.clean or _args.clean_dry_run:
        cleanup_workspace(Path(__file__).resolve().parent, keep_iso=Path(OUT_ISO), dry_run=_args.clean_dry_run)
