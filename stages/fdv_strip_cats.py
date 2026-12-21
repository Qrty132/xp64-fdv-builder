import os, re, shutil, subprocess, tempfile

def strip_catalogs(amd64_dir: str):
    syssetup_in_ = os.path.join(amd64_dir, "SYSSETUP.IN_")
    syssetup_inf = os.path.join(amd64_dir, "SYSSETUP.INF")
    if os.path.exists(syssetup_in_):
        subprocess.run(["cabextract", "-q", "-d", amd64_dir, syssetup_in_], check=True)
        os.remove(syssetup_in_)

    # Strip all .CAT/.CA_ catalog files from ISO
    removed_cats = 0
    for fn in list(os.listdir(amd64_dir)):
        if fn.upper().endswith((".CAT", ".CA_")):
            os.remove(os.path.join(amd64_dir, fn))
            removed_cats += 1
    print(f"Removed {removed_cats} .CAT/.CA_ catalog files from ISO.")

    # Remove unwanted binaries from ISO
    for fn in (
        "WINNTBBU.DLL", "WINNTBBU.DL_",
        "WPABALN.EXE", "WPABALN.EX_",
        "MSTASK.INF", "MSTASK.IN_",
        "HNETWIZ.DLL", "HNETWIZ.DL_",
        "NETSETUP.CPL", "NETSETUP.CP_",
        "WNETSETUP.EXE", "WNETSETUP.EX_",
        "NETSETUP.EXE", "NETSETUP.EX_",
    ):
        fp = os.path.join(amd64_dir, fn)
        if os.path.exists(fp):
            os.remove(fp)

    iso_files_lower = {f.lower() for f in os.listdir(amd64_dir)}

    # Keep SYSSETUP.INF copied, strip .cat / winntbbu.dll entries, set DefaultPath=\WINNT
    for fn in ("TXTSETUP.SIF", "LAYOUT.INF", "DOSNET.INF"):
        fp = os.path.join(amd64_dir, fn)
        if not os.path.exists(fp):
            continue
        is_dosnet = (fn == "DOSNET.INF")
        out = []
        for line in open(fp, encoding="latin-1"):
            st = line.strip()
            m_sys = re.match(r"^\s*;+(?:FDV\s*)?(syssetup\.inf\s*=.*)$", line, re.I)
            if m_sys:
                line = m_sys.group(1) + "\r\n"
            elif not st.startswith(";") and re.match(r"^winntbbu\.dll\s*=", st, re.I):
                line = ";FDV " + line
            elif not st.startswith(";") and (
                (is_dosnet and re.search(r",\s*[A-Za-z0-9_.-]+\.cat\s*$", st, re.I))
                or (not is_dosnet and re.match(r"^[A-Za-z0-9_.-]+\.cat\s*=", st, re.I))
            ):
                line = ";FDV_CAT " + line
            elif fn == "TXTSETUP.SIF" and re.match(r"^\s*DefaultPath\s*=\s*\\WINDOWS\s*$", line, re.I):
                line = "DefaultPath=\\WINNT\r\n"
            elif fn == "TXTSETUP.SIF" and re.match(r"^\s*framedyn\.dll\s*=\s*1,,,,,,,,3,3\b", line, re.I):
                line = "framedyn.dll = 1,,,,,,,2,0,0\r\n"
            elif fn == "TXTSETUP.SIF" and re.match(r"^\s*wframedyn\.dll\s*=\s*55,,,,,,,,3,3\b", line, re.I):
                line = "wframedyn.dll=55,,,,,,,82,0,0,framedyn.dll\r\n"
            elif fn == "LAYOUT.INF" and re.match(r"^\s*framedyn\.dll\s*=\s*1,,(\d+),,,,,3,3\b", line, re.I):
                sz = re.match(r"^\s*framedyn\.dll\s*=\s*1,,(\d+)", line, re.I).group(1)
                line = f"framedyn.dll = 1,,{sz},,,,2,0,0\r\n"
            elif fn == "LAYOUT.INF" and re.match(r"^\s*wframedyn\.dll\s*=\s*55,,(\d+),,,,,3,3\b", line, re.I):
                sz = re.match(r"^\s*wframedyn\.dll\s*=\s*55,,(\d+)", line, re.I).group(1)
                line = f"wframedyn.dll=55,,{sz},,,,82,0,0,framedyn.dll\r\n"
            out.append(line)
        open(fp, "w", encoding="latin-1").writelines(out)

    # Index active and removed filenames from TXTSETUP.SIF and LAYOUT.INF
    txt_active, txt_removed = set(), set()
    for idx_fn in ("TXTSETUP.SIF", "LAYOUT.INF"):
        idx_p = os.path.join(amd64_dir, idx_fn)
        if not os.path.exists(idx_p):
            continue
        for l in open(idx_p, encoding="latin-1"):
            m_rem = re.match(r"^;FDV(?:_CAT)?\s+([A-Za-z0-9_.-]+)\s*=", l)
            if m_rem:
                txt_removed.add(m_rem.group(1).lower())
                parts = [p.strip() for p in l.split("=", 1)[1].split(",")]
                if len(parts) > 10 and parts[10]:
                    txt_removed.add(parts[10].lower())
            elif not l.lstrip().startswith(";"):
                m_act = re.match(r"^([A-Za-z0-9_.-]+)\s*=", l)
                if m_act:
                    txt_active.add(m_act.group(1).lower())
                    parts = [p.strip() for p in l.split("=", 1)[1].split(",")]
                    if len(parts) > 10 and parts[10]:
                        txt_active.add(parts[10].lower())

    # Patch SYSSETUP.INF:
    # 1) Comment out ALL [ProductCatalogsToInstall] entries
    # 2) Drop missing INFs + mstask.inf/oobe.inf in [Infs.Always]
    # 3) Keep core 64-bit shell/network DLLs, drop stripped/NSW/webcheck DLLs in [OleControlDlls]
    # 4) Append Quick Launch, Task Scheduler CLSID cleanup, and empty-bloat-dir cleanup
    #    at the BOTTOM of [OleControlDlls] (runs AFTER shell32.dll registers!)
    if os.path.exists(syssetup_inf):
        core_shell = {
            "browseui.dll", "shdocvw.dll", "shell32.dll", "themeui.dll",
            "wininet.dll", "actxprxy.dll", "ole32.dll", "mydocs.dll",
            "appwiz.cpl", "sendmail.dll",
            "netcfgx.dll", "netman.dll", "netshell.dll",
        }
        force_drop_dlls = {
            "hnetwiz.dll", "netsetup.cpl", "webcheck.dll", "msxml6.dll",
            "nusrmgr.cpl", "srchui.dll", "vdswmi.dll", "vsswmi.dll",
            "inetcfg.dll", "upnphost.dll",
        }

        post_ole_lines = [
            '11,,cmd.exe,,,"/c md ""%SystemDrive%\\Documents and Settings\\Default User\\Application Data\\Microsoft\\Internet Explorer\\Quick Launch"" 2>nul"\r\n',
            '11,,cmd.exe,,,"/c (echo [Shell]&echo Command=2&echo IconFile=explorer.exe,3&echo [Taskbar]&echo Command=ToggleDesktop)>""%SystemDrive%\\Documents and Settings\\Default User\\Application Data\\Microsoft\\Internet Explorer\\Quick Launch\\Show Desktop.scf"""\r\n',
            '11,,reg.exe,,,"delete HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ControlPanel\\NameSpace\\{D6277990-4C6A-11CF-8D87-00AA0060F5BF} /f"\r\n',
            '11,,reg.exe,,,"delete HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MyComputer\\NameSpace\\{D6277990-4C6A-11CF-8D87-00AA0060F5BF} /f"\r\n',
            '11,,reg.exe,,,"delete HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RemoteComputer\\NameSpace\\{D6277990-4C6A-11CF-8D87-00AA0060F5BF} /f"\r\n',
            '11,,reg.exe,,,"delete HKLM\\SOFTWARE\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ControlPanel\\NameSpace\\{D6277990-4C6A-11CF-8D87-00AA0060F5BF} /f"\r\n',
            '11,,reg.exe,,,"delete HKLM\\SOFTWARE\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MyComputer\\NameSpace\\{D6277990-4C6A-11CF-8D87-00AA0060F5BF} /f"\r\n',
            '11,,reg.exe,,,"delete HKLM\\SOFTWARE\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RemoteComputer\\NameSpace\\{D6277990-4C6A-11CF-8D87-00AA0060F5BF} /f"\r\n',
            '11,,reg.exe,,,"delete HKCR\\CLSID\\{D6277990-4C6A-11CF-8D87-00AA0060F5BF} /f"\r\n',
            '11,,reg.exe,,,"delete HKCR\\Wow6432Node\\CLSID\\{D6277990-4C6A-11CF-8D87-00AA0060F5BF} /f"\r\n',
            '11,,cmd.exe,,,"/c rd ""%ProgramFiles%\\Movie Maker"" 2>nul & rd ""%ProgramFiles%\\MSN Gaming Zone\\Windows"" 2>nul & rd ""%ProgramFiles%\\MSN Gaming Zone"" 2>nul & rd ""%ProgramFiles%\\Outlook Express"" 2>nul & rd ""%ProgramFiles%\\Windows Media Player"" 2>nul & rd ""%ProgramFiles%\\Windows NT\\Accessories"" 2>nul & rd ""%ProgramFiles%\\Windows NT\\Pinball"" 2>nul & rd ""%ProgramFiles%\\Windows NT"" 2>nul"\r\n',
            '11,,cmd.exe,,,"/c rd ""%ProgramFiles(x86)%\\Movie Maker"" 2>nul & rd ""%ProgramFiles(x86)%\\MSN Gaming Zone\\Windows"" 2>nul & rd ""%ProgramFiles(x86)%\\MSN Gaming Zone"" 2>nul & rd ""%ProgramFiles(x86)%\\Outlook Express"" 2>nul & rd ""%ProgramFiles(x86)%\\Windows Media Player"" 2>nul & rd ""%ProgramFiles(x86)%\\Windows NT\\Accessories"" 2>nul & rd ""%ProgramFiles(x86)%\\Windows NT\\Pinball"" 2>nul & rd ""%ProgramFiles(x86)%\\Windows NT"" 2>nul"\r\n',
            '16427,"System\\Ole DB",msdasql.dll,1\r\n',
        ]

        # Pre-pass: collect DLLs FDV commented out on 64-bit (dirid 11) so their 32-bit (16425) twins match
        syssetup_lines = open(syssetup_inf, encoding="latin-1").readlines()
        fdv_dropped_64 = set()
        _psec = ""
        for _l in syssetup_lines:
            _s = _l.strip()
            if _s.startswith("[") and _s.endswith("]"):
                _psec = _s[1:-1].lower()
            elif _psec in ("olecontroldlls", "earlyolecontroldlls") and _s.startswith(";FDV "):
                _parts = [x.strip() for x in _s[5:].strip().split(",")]
                if len(_parts) >= 3 and _parts[0] == "11":
                    _fn = _parts[2].lower()
                    if _fn not in core_shell:
                        fdv_dropped_64.add(_fn)

        sec = ""
        fixed = []
        mirrored_wow64 = []
        inserted_post_ole = False
        for line in syssetup_lines:
            s = line.strip()
            if s.startswith("[") and s.endswith("]"):
                if sec == "olecontroldlls" and not inserted_post_ole:
                    fixed.extend(post_ole_lines)
                    inserted_post_ole = True
                sec = s[1:-1].lower()
                fixed.append(line)
                continue

            if sec == "productcatalogstoinstall" and s and not s.startswith(";"):
                line = ";FDV_CAT " + line
            elif sec == "infs.always" and s and not s.startswith(";"):
                inf_name = s.split(",", 1)[0].strip().lower()
                if inf_name in ("mstask.inf", "oobe.inf"):
                    line = ";FDV_SKIP_INF " + line
                elif inf_name.endswith(".inf"):
                    comp_name = inf_name[:-1] + "_"
                    if inf_name not in iso_files_lower and comp_name not in iso_files_lower:
                        line = ";FDV_MISSING_INF " + line
            elif sec == "accessibility" and s and not s.startswith(";") and "=" in s:
                rhs = s.split("=", 1)[1].strip()
                exe_name = rhs.split(",", 1)[0].strip().lower()
                if exe_name.endswith(".exe"):
                    comp_name = exe_name[:-1] + "_"
                    is_stripped = exe_name in txt_removed and exe_name not in txt_active
                    is_missing = exe_name not in iso_files_lower and comp_name not in iso_files_lower
                    if is_stripped or is_missing:
                        line = ";FDV_MISSING_ACC " + line
            elif sec in ("olecontroldlls", "earlyolecontroldlls"):
                if s.startswith(";FDV "):
                    inner = s[5:].strip()
                    parts = [p.strip() for p in inner.split(",")]
                    if len(parts) >= 3 and parts[2].lower() in core_shell:
                        line = inner + "\r\n"
                        s = inner
                if s and not s.startswith(";"):
                    parts = [p.strip() for p in s.split(",")]
                    if len(parts) >= 3:
                        dirid, fn = parts[0], parts[2].lower()
                        if fn in force_drop_dlls:
                            line = ";FDV_DROP_DLL " + line
                        elif dirid == "11" and fn == "userenv.dll" and len(parts) >= 4 and parts[3] == "3":
                            parts[3] = "1"
                            line = ",".join(parts) + "\r\n"
                            print("Patched SYSSETUP.INF [OleControlDlls]: userenv.dll flags 3 -> 1 (skip WMI/RSoP DllInstall)")
                        elif dirid == "11" and fn == "smbinst.exe" and len(parts) >= 5 and parts[4] == "":
                            parts[4] = "300"
                            line = ",".join(parts) + "\r\n"
                            print("Patched SYSSETUP.INF [OleControlDlls]: smbinst.exe timeout -> 300s")
                        elif dirid == "16425" and fn in fdv_dropped_64:
                            line = ";FDV_MIRROR_64 " + line
                            mirrored_wow64.append(fn)
                        elif fn not in core_shell:
                            check_names = ("w" + fn, fn) if dirid == "16425" else (fn,)
                            is_stripped = any(n in txt_removed and n not in txt_active for n in check_names)
                            if is_stripped:
                                line = ";FDV_MISSING_DLL " + line
            fixed.append(line)

        if sec == "olecontroldlls" and not inserted_post_ole:
            fixed.extend(post_ole_lines)

        open(syssetup_inf, "w", encoding="latin-1").writelines(fixed)
        if mirrored_wow64:
            print(f"Mirrored {len(mirrored_wow64)} ;FDV 64-bit drops onto SysWOW64 [OleControlDlls]: {sorted(mirrored_wow64)}")

    # Clean DEFLTWK.IN_ [Service General Setting]: drop stripped ClipSrv/NetDDE/NetDDEdsdm (fixes 1060 warnings)
    defltwk_in_ = os.path.join(amd64_dir, "DEFLTWK.IN_")
    if os.path.exists(defltwk_in_):
        with tempfile.TemporaryDirectory() as _td:
            subprocess.run(["cabextract", "-q", "-d", _td, defltwk_in_], check=True)
            _files = [f for f in os.listdir(_td) if os.path.isfile(os.path.join(_td, f))]
            assert len(_files) == 1, f"Unexpected DEFLTWK.IN_ contents: {_files}"
            _inf_name = _files[0]
            _inf_path = os.path.join(_td, _inf_name)
            _raw = open(_inf_path, "rb").read()
            if _raw.startswith(b"\xff\xfe"):
                _enc, _bom = "utf-16-le", b"\xff\xfe"
                _txt = _raw[2:].decode("utf-16-le")
            elif _raw.startswith(b"\xfe\xff"):
                _enc, _bom = "utf-16-be", b"\xfe\xff"
                _txt = _raw[2:].decode("utf-16-be")
            else:
                _enc, _bom = "latin-1", b""
                _txt = _raw.decode("latin-1")

            _sec = ""
            _dropped_svcs = []
            _out_lines = []
            for _ln in _txt.splitlines(keepends=True):
                _st = _ln.strip()
                if _st.startswith("[") and _st.endswith("]"):
                    _sec = _st[1:-1].strip().lower()
                elif _sec == "service general setting" and _st and not _st.startswith(";"):
                    _m = re.match(r"^(clipsrv|netdde|netddedsdm)\s*,", _st, re.I)
                    if _m:
                        _dropped_svcs.append(_m.group(1))
                        _ln = ";FDV_MISSING_SVC " + _ln
                _out_lines.append(_ln)

            if _dropped_svcs:
                _new_raw = _bom + "".join(_out_lines).encode(_enc)
                with open(_inf_path, "wb") as _fh:
                    _fh.write(_new_raw)
                _out_cab = os.path.join(_td, "_repack.cab")
                subprocess.run(["gcab", "-c", "-z", _out_cab, _inf_name], cwd=_td, check=True)
                _vdir = os.path.join(_td, "_verify")
                os.makedirs(_vdir, exist_ok=True)
                subprocess.run(["cabextract", "-q", "-d", _vdir, _out_cab], check=True)
                _vbytes = open(os.path.join(_vdir, _inf_name), "rb").read()
                assert _vbytes == _new_raw, "DEFLTWK.IN_ repack verification mismatch"
                shutil.copy2(_out_cab, defltwk_in_)
                print(f"DEFLTWK.IN_: commented {len(_dropped_svcs)} stripped service(s) in [Service General Setting]: {_dropped_svcs}")

    # Clean SYSOC.INF: keep com= (clbcatq.dll), disable dtc=/fax=, drop x86 DriverVer & dup [Components]
    sysoc_in_ = os.path.join(amd64_dir, "SYSOC.IN_")
    sysoc_inf = os.path.join(amd64_dir, "SYSOC.INF")
    if os.path.exists(sysoc_in_):
        subprocess.run(["cabextract", "-q", "-d", amd64_dir, sysoc_in_], check=True)
        os.remove(sysoc_in_)
    if os.path.exists(sysoc_inf):
        seen_comp = False
        sysoc_out = []
        for l in open(sysoc_inf, encoding="latin-1"):
            st = l.strip()
            if st.lower() == "[components]":
                if seen_comp:
                    sysoc_out.append(";FDV_DUP " + l)
                    continue
                seen_comp = True
            elif st.lower().startswith("driverver=07/01/2001,5.1."):
                sysoc_out.append(";FDV_X86 " + l)
                continue
            elif not st.startswith(";") and re.match(r"^(dtc|fax|wbemmsi)\s*=", st, re.I):
                sysoc_out.append(";FDV " + l)
                continue
            sysoc_out.append(l)
        open(sysoc_inf, "w", encoding="latin-1").writelines(sysoc_out)

    # CopyFiles integrity audit across active component INFs (eliminates "Files Needed" prompts)
    audit_infs = [
        "SYSSETUP.INF", "IE.IN_", "SHELL.IN_", "WSH.IN_", "WBEMOC.IN_",
        "WMP.IN_", "COMSETUP.IN_", "KOC.IN_", "IPPOCM.IN_", "WBEMMSI.IN_",
    ]
    for inf_name in audit_infs:
        p = os.path.join(amd64_dir, inf_name)
        if not os.path.exists(p):
            continue
        is_cab = inf_name.upper().endswith("_")
        td = tempfile.mkdtemp() if is_cab else None
        try:
            if is_cab:
                subprocess.run(["cabextract", "-q", "-d", td, p], check=True)
                hits = [f for f in os.listdir(td) if f.lower().endswith(".inf")]
                if not hits:
                    continue
                target_inf = os.path.join(td, hits[0])
            else:
                target_inf = p

            lines = open(target_inf, encoding="latin-1").readlines()
            cur, active_cf = "", set()
            for l in lines:
                s = l.strip()
                if s.startswith("[") and s.endswith("]"):
                    cur = s[1:-1].lower()
                elif s and not s.startswith(";") and cur:
                    m = re.match(r"^CopyFiles\s*=\s*(.+)$", s, re.I)
                    if m:
                        for part in m.group(1).split(","):
                            tok = part.strip().lstrip("@").lower()
                            if tok:
                                active_cf.add(tok)

            cur, patched, dropped = "", [], []
            for l in lines:
                s = l.strip()
                if s.startswith("[") and s.endswith("]"):
                    cur = s[1:-1].lower()
                    patched.append(l)
                    continue
                if cur in active_cf and s and not s.startswith(";") and "=" not in s:
                    parts = [x.strip().strip('"') for x in s.split(",")]
                    src_fn = (parts[1] if len(parts) >= 2 and parts[1] else parts[0]).lower()
                    if src_fn and "%" not in src_fn and "." in src_fn:
                        comp_fn = src_fn[:-1] + "_"
                        on_iso = (src_fn in iso_files_lower) or (comp_fn in iso_files_lower)
                        in_layout = src_fn in txt_active
                        if not in_layout and not on_iso:
                            dropped.append(f"[{cur}] {src_fn}")
                            patched.append(";FDV_MISSING_COPY " + l)
                            continue
                patched.append(l)

            if dropped:
                print(f"  [COPYFILES_AUDIT] {inf_name}: neutralized {len(dropped)} missing files -> {dropped[:10]}")
                if is_cab:
                    out_inf = os.path.join(amd64_dir, os.path.basename(target_inf).upper())
                    open(out_inf, "w", encoding="latin-1").writelines(patched)
                    os.remove(p)
                else:
                    open(target_inf, "w", encoding="latin-1").writelines(patched)
        finally:
            if td:
                shutil.rmtree(td, ignore_errors=True)

if __name__ == "__main__":
    strip_catalogs("iso_build/AMD64")
    print("Stripped .CAT/.CA_ files, cleaned SYSSETUP/SYSOC, and audited CopyFiles.")
