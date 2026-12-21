import glob, importlib.util, json, os, re

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DIFFS = os.path.join(BASE, "diffs_xp_x86")

_spec = importlib.util.spec_from_file_location("infs03", os.path.join(BASE, "stages", "fdv_infs.py"))
_infs03 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_infs03)

X64_PROTECT_PAT = re.compile(
    r"(wow64|syswow64|cryptsvc|rpcss|plugplay|eventlog|samss|netsvcs|lanmanserver|lanmanworkstation|winlogon\\shell|userinit|hkmsvc|napagent|dot3svc|eaphost|eapqec|ole32\.dll|shdocvw\.dll|browseui\.dll|themeui\.dll|shell32\.dll|senslogn|u_shell_folders|user shell folders|00021400-0000-0000-c000-000000000046|e2bf9676-5f8f-435c-97eb-11607a5bedf7|csdversion|csdbuildnumber|currentbuildnumber|control panel\\colors|450d8fba-ad25-11d0-98a8-0800361b1103|services\\(?:sens|eventsystem|netman|nla|rasman|tapisrv|winmgmt))",
    re.I,
)

def apply_fdv_hive_diffs(amd64_dir: str):
    for stem in ("HIVECLS", "HIVEDEF", "HIVESFT", "HIVESYS", "HIVEUSD"):
        diff_path = os.path.join(DIFFS, f"{stem}.json")
        inf_path = os.path.join(amd64_dir, f"{stem}.INF")
        if not (os.path.exists(diff_path) and os.path.exists(inf_path)):
            continue
        d = json.loads(open(diff_path, encoding="utf-8").read())
        removed = d.get("removed", {})
        added = {
            sec: [
                v for v in vals
                if not X64_PROTECT_PAT.search(v)
                and (sec.lower() != "addreg" or re.match(r"^(HKCR|HKCU|HKLM|HKU|HKR)\s*,", v.strip(), re.I))
            ]
            for sec, vals in d.get("added", {}).items() if sec.lower() != "version"
        }
        orig_text = open(inf_path, encoding="latin-1").read()
        patched_text, nc, na = _infs03.apply_diff(orig_text, removed, added)

        out_lines = []
        restored = 0
        for line in patched_text.splitlines():
            if line.startswith(";FDV "):
                inner = line[5:]
                # Never comment out section headers like [Strings] or [AddReg], or x64-critical lines
                if inner.strip().startswith("[") or X64_PROTECT_PAT.search(inner):
                    line = inner
                    restored += 1
            out_lines.append(line)
        open(inf_path, "wb").write(("\r\n".join(out_lines) + "\r\n").encode("latin-1"))
        print(f"  [HIVE_DIFF] {stem}.INF  commented={nc}  added={na}  restored={restored}")

def sanitize_and_patch_hives(amd64_dir: str):
    apply_fdv_hive_diffs(amd64_dir)

    for p in sorted(glob.glob(os.path.join(amd64_dir, "HIVE*.INF"))):
        raw = open(p, encoding="latin-1").readlines()

        # Pass 1: Remove comment lines inside multi-line '\' continuations and comment out orphaned continuation lines
        pass1 = []
        in_cont = False
        section = ""
        for line in raw:
            s = line.strip()
            if s.startswith("[") and s.endswith("]"):
                section = s.lower()
                in_cont = False
                pass1.append(line)
                continue
            if in_cont:
                if not s or s.startswith(";"):
                    # Drop blank/comment lines inside a backslash continuation so INF parser doesn't break
                    continue
                pass1.append(line)
                # Strip inline comment before checking trailing '\'
                in_q = False
                cs = []
                for ch in s:
                    if ch == '"':
                        in_q = not in_q
                    if ch == ';' and not in_q:
                        break
                    cs.append(ch)
                in_cont = "".join(cs).strip().endswith("\\")
                continue

            # Not inside a continuation: if we are in [AddReg] and line is a bare quoted string or hex line, comment it out
            if s and not s.startswith(";"):
                if section == "[addreg]" and not re.match(r"^(HKCR|HKCU|HKLM|HKU|HKR)\s*,", s, re.I):
                    line = ";FDV_ORPHAN " + line
                    s = line.strip()
            pass1.append(line)
            if s and not s.startswith(";"):
                in_q = False
                cs = []
                for ch in s:
                    if ch == '"':
                        in_q = not in_q
                    if ch == ';' and not in_q:
                        break
                    cs.append(ch)
                in_cont = "".join(cs).strip().endswith("\\")

        # Pass 2: Strip dangling trailing backslashes (and trailing commas on REG_MULTI_SZ) before blank/comment/new-key lines
        pass2 = []
        for i, line in enumerate(pass1):
            s = line.strip()
            if s and not s.startswith(";"):
                in_q = False
                code, comment = [], ""
                for idx_c, ch in enumerate(line.rstrip("\r\n")):
                    if ch == '"':
                        in_q = not in_q
                    if ch == ';' and not in_q:
                        comment = line.rstrip("\r\n")[idx_c:]
                        break
                    code.append(ch)
                code_s = "".join(code).rstrip()
                if code_s.endswith("\\"):
                    nxt = ""
                    for j in range(i + 1, len(pass1)):
                        ns = pass1[j].strip()
                        if ns and not ns.startswith(";"):
                            nxt = ns
                            break
                    if not nxt or nxt.startswith(("[", "HKCR", "HKCU", "HKLM", "HKU", "HKR")):
                        code_s = code_s.rstrip("\\").rstrip().rstrip(",")
                        line = code_s + (" " + comment if comment else "") + "\r\n"
            pass2.append(line)

        # Pass 3: Close unterminated double-quoted strings
        pass3 = []
        for line in pass2:
            s = line.rstrip("\r\n")
            st = s.strip()
            if st and not st.startswith(";") and not st.endswith("\\") and s.count('"') % 2 == 1:
                line = s + '"\r\n'
            pass3.append(line)

        open(p, "w", encoding="latin-1").writelines(pass3)

    # Ensure WFP is disabled and unsigned inbox drivers install silently without .CAT files
    hivesft = os.path.join(amd64_dir, "HIVESFT.INF")
    if os.path.exists(hivesft):
        txt = open(hivesft, encoding="latin-1").read()
        inject = []
        if "SFCDisable" not in txt:
            inject.append('HKLM,"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon","SFCDisable",0x00010001,0xffffff9d')
            inject.append('HKLM,"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon","SFCQuota",0x00010001,0x00000000')
        if inject:
            txt = txt.replace("[AddReg]\n", "[AddReg]\n" + "\n".join(inject) + "\n", 1)
            open(hivesft, "w", encoding="latin-1").write(txt)

    # Silence first-boot WMP / AV codec RunOnce popups
    codec_pat = re.compile(r"(mplayer2\.inf|wmp\.inf|wmplayer|6BF52A52-394A-11d3-B153-00C04F79FAA6|22d6f312-b0f6-11d0-94ab-0080c74c7e95|icmfilter|mpg4ds32|msaud32)", re.I)
    for fn in ("HIVESFT.INF", "HIVEDEF.INF"):
        fp = os.path.join(amd64_dir, fn)
        if os.path.exists(fp):
            out = []
            for line in open(fp, encoding="latin-1"):
                if not line.lstrip().startswith(";") and codec_pat.search(line):
                    line = ";FDV_CODEC " + line
                out.append(line)
            open(fp, "w", encoding="latin-1").writelines(out)

    apply_x64_netsvcs_and_classic_scheme(amd64_dir)

def apply_x64_netsvcs_and_classic_scheme(amd64_dir: str):
    # 1) Restore full native x64 Svchost\netsvcs list so Netman/SENS/Nla/RasMan/Themes work
    hivesft = os.path.join(amd64_dir, "HIVESFT.INF")
    if os.path.exists(hivesft):
        txt = open(hivesft, encoding="latin-1").read()
        full_netsvcs = (
            'HKLM,"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Svchost",netsvcs,0x00010000,\\\r\n'
            '    "AeLookupSvc",\\\r\n'
            '    "AppMgmt",\\\r\n'
            '    "AudioSrv",\\\r\n'
            '    "Browser",\\\r\n'
            '    "CryptSvc",\\\r\n'
            '    "DMServer",\\\r\n'
            '    "EventSystem",\\\r\n'
            '    "HidServ",\\\r\n'
            '    "Ias",\\\r\n'
            '    "Iprip",\\\r\n'
            '    "Irmon",\\\r\n'
            '    "LanmanServer",\\\r\n'
            '    "LanmanWorkstation",\\\r\n'
            '    "Netman",\\\r\n'
            '    "Nla",\\\r\n'
            '    "Ntmssvc",\\\r\n'
            '    "NWCWorkstation",\\\r\n'
            '    "Nwsapagent",\\\r\n'
            '    "Rasauto",\\\r\n'
            '    "Rasman",\\\r\n'
            '    "Remoteaccess",\\\r\n'
            '    "Seclogon",\\\r\n'
            '    "SENS",\\\r\n'
            '    "Sharedaccess",\\\r\n'
            '    "Tapisrv",\\\r\n'
            '    "Themes",\\\r\n'
            '    "TrkWks",\\\r\n'
            '    "WZCSVC",\\\r\n'
            '    "Wmi",\\\r\n'
            '    "winmgmt",\\\r\n'
            '    "xmlprov"\r\n'
        )
        netsvcs_rx = re.compile(
            r'^HKLM,"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Svchost",netsvcs,0x00010000,\\\r?\n'
            r'(?:[ \t]+"[^"]+",?[ \t]*\\?\r?\n)+',
            re.M | re.I,
        )
        txt, nrep = netsvcs_rx.subn(lambda _: full_netsvcs, txt, count=1)
        assert nrep == 1, "Could not locate Svchost\\netsvcs block in HIVESFT.INF"
        open(hivesft, "w", encoding="latin-1").write(txt)

    # 2) Set Control Panel\Colors to Windows Classic + solid black desktop (0 0 0)
    #    and overwrite %WINDOWS_STANDARD% schemes with black-desktop %WINDOWS_CLASSIC%
    hivedef = os.path.join(amd64_dir, "HIVEDEF.INF")
    if os.path.exists(hivedef):
        classic_colors = {
            "ActiveBorder": "192 192 192",
            "ActiveTitle": "0 0 128",
            "AppWorkSpace": "128 128 128",
            "Background": "0 0 0",
            "ButtonAlternateFace": "181 181 181",
            "ButtonDkShadow": "0 0 0",
            "ButtonFace": "192 192 192",
            "ButtonHilight": "255 255 255",
            "ButtonLight": "223 223 223",
            "ButtonShadow": "128 128 128",
            "ButtonText": "0 0 0",
            "GradientActiveTitle": "16 132 208",
            "GradientInactiveTitle": "181 181 181",
            "GrayText": "128 128 128",
            "Hilight": "0 0 128",
            "HilightText": "255 255 255",
            "HotTrackingColor": "0 0 128",
            "InactiveBorder": "192 192 192",
            "InactiveTitle": "128 128 128",
            "InactiveTitleText": "192 192 192",
            "InfoText": "0 0 0",
            "InfoWindow": "255 255 225",
            "Menu": "192 192 192",
            "MenuText": "0 0 0",
            "Scrollbar": "192 192 192",
            "TitleText": "255 255 255",
            "Window": "255 255 255",
            "WindowFrame": "0 0 0",
            "WindowText": "0 0 0",
        }
        lines = open(hivedef, encoding="latin-1").read().splitlines()

        # Extract the 3 WINDOWS_CLASSIC binary scheme blobs and patch Color 1 (Desktop) -> 00,00,00,00
        classic_map = {
            "%WINDOWS_CLASSIC%": "%WINDOWS_STANDARD%",
            "%WINDOWS_CLASSIC_LARGE%": "%WINDOWS_STANDARD_LARGE%",
            "%WINDOWS_CLASSIC_EXTRA_LARGE%": "%WINDOWS_STANDARD_EXTRA_LARGE%",
        }
        std_replacements = {}
        i = 0
        while i < len(lines):
            m = re.match(r'^HKCU,"Control Panel\\Appearance\\Schemes","(%WINDOWS_CLASSIC(?:_LARGE|_EXTRA_LARGE)?%)",(0x[0-9a-fA-F]+),\\$', lines[i].strip(), re.I)
            if m:
                src_tok = m.group(1).upper()
                flags = m.group(2)
                j = i + 1
                hex_bytes = []
                while j < len(lines):
                    hex_bytes.extend(re.findall(r'[0-9a-fA-F]{2}', lines[j]))
                    if not lines[j].rstrip().endswith("\\"):
                        break
                    j += 1
                low = [b.lower() for b in hex_bytes]
                sig = ["c0","c0","c0","00","3a","6e","a5","00","00","00","80","00"]
                for k in range(len(low) - len(sig) + 1):
                    if low[k:k + len(sig)] == sig:
                        low[k+4:k+8] = ["00","00","00","00"]
                        break
                dst_tok = classic_map[src_tok]
                formatted = [f'HKCU,"Control Panel\\Appearance\\Schemes","{dst_tok}",{flags},\\']
                for k in range(0, len(low), 25):
                    chunk = ",".join(low[k:k+25])
                    if k + 25 < len(low):
                        formatted.append("    " + chunk + ",\\")
                    else:
                        formatted.append("    " + chunk)
                std_replacements[dst_tok] = formatted
                i = j + 1
                continue
            i += 1

        # Rewrite HIVEDEF.INF with Classic+Black Colors, NewCurrent, and replaced schemes
        out = []
        i = 0
        new_current_added = False
        while i < len(lines):
            l = lines[i]
            s = l.strip()
            # Comment out old %WINDOWS_CLASSIC*% blocks
            m_cl = re.match(r'^HKCU,"Control Panel\\Appearance\\Schemes","(%WINDOWS_CLASSIC(?:_LARGE|_EXTRA_LARGE)?%)",', s, re.I)
            if m_cl:
                while i < len(lines):
                    out.append(";FDV_MERGED_CLASSIC " + lines[i])
                    if not lines[i].rstrip().endswith("\\"):
                        break
                    i += 1
                i += 1
                continue
            # Replace %WINDOWS_STANDARD*% blocks with patched Classic+Black blocks
            m_st = re.match(r'^HKCU,"Control Panel\\Appearance\\Schemes","(%WINDOWS_STANDARD(?:_LARGE|_EXTRA_LARGE)?%)",', s, re.I)
            if m_st and m_st.group(1).upper() in std_replacements:
                tok = m_st.group(1).upper()
                while i < len(lines):
                    if not lines[i].rstrip().endswith("\\"):
                        break
                    i += 1
                out.extend(std_replacements[tok])
                i += 1
                continue
            # Update active Control Panel\Colors entries
            m_col = re.match(r'^(HKCU,"Control Panel\\Colors","([^"]+)",[^,]*),"[^"]*"$', s, re.I)
            if m_col and m_col.group(2) in classic_colors:
                out.append(f'{m_col.group(1)},"{classic_colors[m_col.group(2)]}"')
                i += 1
                continue
            out.append(l)
            if not new_current_added and '"Control Panel\\Appearance","Current"' in s and not s.startswith(";"):
                out.append('HKCU,"Control Panel\\Appearance","NewCurrent",0x00000000,"%WINDOWS_STANDARD%"')
                new_current_added = True
            i += 1

        open(hivedef, "wb").write(("\r\n".join(out) + "\r\n").encode("latin-1"))

    apply_final_x64_overrides(amd64_dir)

# --- FINAL_X64_OVERRIDES ---
def apply_final_x64_overrides(amd64_dir: str):
    # 1. HIVESYS.INF: Enable SENS (Start=2) and Netman (Start=2) so Network Connections lists adapters
    hsys_p = os.path.join(amd64_dir, "HIVESYS.INF")
    if os.path.exists(hsys_p):
        out = []
        for l in open(hsys_p, encoding="latin-1"):
            if re.search(r'\\Services\\(SENS|Netman)","Start",', l, re.I) and not l.lstrip().startswith(";"):
                l = re.sub(r",\s*\d+\s*$", ",2\r\n", l.rstrip("\r\n"))
            out.append(l)
        open(hsys_p, "w", encoding="latin-1").writelines(out)

    # 2. HIVESFT.INF: Restore retail Driver Signing Policy=01 (Warn) & strip Network Setup Wizard
    hsft_p = os.path.join(amd64_dir, "HIVESFT.INF")
    if os.path.exists(hsft_p):
        out = []
        for l in open(hsft_p, encoding="latin-1"):
            if not l.lstrip().startswith(";"):
                if re.search(r'(NetSetupWizard|NetSetup\.cpl|hnetwiz\.dll)', l, re.I):
                    l = ";FDV_NSW " + l
                elif re.search(r'Driver Signing","Policy"', l, re.I):
                    l = 'HKLM,"SOFTWARE\\Microsoft\\Driver Signing","Policy",0x00000001,00\r\n'
            out.append(l)
        out_sft2 = []
        seen_wv_def = False
        seen_nds = False
        for l in out:
            if not l.lstrip().startswith(";"):
                if re.search(r'VisualEffects\\WebView","DefaultValue"', l, re.I):
                    l = 'HKLM,"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\VisualEffects\\WebView","DefaultValue",0x00010001,0\r\n'
                    seen_wv_def = True
                elif re.search(r'Non-Driver Signing","Policy"', l, re.I):
                    l = 'HKLM,"SOFTWARE\\Microsoft\\Non-Driver Signing","Policy",0x00000001,00\r\n'
                    seen_nds = True
            out_sft2.append(l)
        extra_sft = []
        if not seen_wv_def:
            extra_sft.append('HKLM,"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\VisualEffects\\WebView","DefaultValue",0x00010001,0\r\n')
        if not seen_nds:
            extra_sft.append('HKLM,"SOFTWARE\\Microsoft\\Non-Driver Signing","Policy",0x00000001,00\r\n')
        extra_sft.append('HKLM,"SOFTWARE\\Policies\\Microsoft\\Windows\\Network Connections","NC_EnableAdminProhibits",0x00010001,1\r\n')
        extra_sft.append('HKLM,"SOFTWARE\\Policies\\Microsoft\\Windows\\Network Connections","NC_NewConnectionWizard",0x00010001,0\r\n')
        if extra_sft:
            merged_sft, in_add, done = [], False, False
            for l in out_sft2:
                st = l.strip()
                if st.startswith("[") and st.endswith("]"):
                    if in_add and not done:
                        merged_sft.extend(extra_sft)
                        done = True
                    in_add = (st.lower() == "[addreg]")
                merged_sft.append(l)
            if not done:
                merged_sft.extend(extra_sft)
            out_sft2 = merged_sft
        open(hsft_p, "w", encoding="latin-1").writelines(out_sft2)

    # 3. HIVECLS.INF: Strip Network Setup Wizard entries
    hcls_p = os.path.join(amd64_dir, "HIVECLS.INF")
    if os.path.exists(hcls_p):
        out = []
        for l in open(hcls_p, encoding="latin-1"):
            if not l.lstrip().startswith(";") and re.search(r'(NetSetup\.cpl|hnetwiz\.dll)', l, re.I):
                l = ";FDV_NSW " + l
            out.append(l)
        open(hcls_p, "w", encoding="latin-1").writelines(out)

    # 4. HIVEDEF.INF:
    #    - Enforce Explorer left-side task pane (WebView) strictly DISABLED (0)
    #    - Overwrite Windows Standard (Normal / Large / Extra Large) with vanilla Windows Classic
    #      binary scheme preserving gradients, with ONLY Background RGB set to 0,0,0 (black)
    #    - Set active Control Panel\Colors to Windows Classic + gradients + Background="0 0 0"
    hdef_p = os.path.join(amd64_dir, "HIVEDEF.INF")
    van_hdef_p = os.path.join(BASE, "SOURCE", "AMD64", "HIVEDEF.INF")
    if os.path.exists(hdef_p):
        # Extract vanilla Windows Classic binary schemes and patch ONLY Background color -> black
        classic_blocks = {}
        if os.path.exists(van_hdef_p):
            vlines = open(van_hdef_p, encoding="latin-1").readlines()
            i = 0
            while i < len(vlines):
                m = re.match(
                    r'^HKCU,"Control Panel\\Appearance\\Schemes","%(WINDOWS_CLASSIC(?:_LARGE|_EXTRA_LARGE)?)%",0x00030001,\\',
                    vlines[i].strip(), re.I
                )
                if m:
                    key = m.group(1).upper()
                    blk = [vlines[i]]
                    while blk[-1].rstrip().endswith("\\") and i + 1 < len(vlines):
                        i += 1
                        blk.append(vlines[i])
                    raw_hex = "".join(blk[1:])
                    bvals = re.findall(r"\b([0-9a-fA-F]{2})\b", raw_hex)
                    # Locate COLOR_BACKGROUND (3a,6e,a5,00) inside the 29-color array at tail of struct
                    patched_bg = False
                    for idx in range(max(0, len(bvals) - 120), len(bvals) - 4, 4):
                        if [x.lower() for x in bvals[idx:idx+4]] == ["3a", "6e", "a5", "00"]:
                            bvals[idx:idx+4] = ["00", "00", "00", "00"]
                            patched_bg = True
                            break
                    if not patched_bg and len(bvals) >= 116:
                        # Fallback: COLOR_BACKGROUND is index 1 (offset +4) of the final 29 COLORREFs (116 bytes)
                        bg_off = len(bvals) - 116 + 4
                        bvals[bg_off:bg_off+4] = ["00", "00", "00", "00"]
                    std_key = key.replace("WINDOWS_CLASSIC", "WINDOWS_STANDARD")
                    rebuilt = [f'HKCU,"Control Panel\\Appearance\\Schemes","%{std_key}%",0x00030001,\\\r\n']
                    for c in range(0, len(bvals), 16):
                        chunk = ",".join(bvals[c:c+16])
                        suffix = ",\\\r\n" if c + 16 < len(bvals) else "\r\n"
                        rebuilt.append("  " + chunk + suffix)
                    classic_blocks[std_key] = rebuilt
                i += 1

        classic_colors = {
            "ActiveBorder": "192 192 192",
            "ActiveTitle": "0 0 128",
            "AppWorkSpace": "128 128 128",
            "Background": "0 0 0",
            "ButtonAlternateFace": "181 181 181",
            "ButtonDkShadow": "0 0 0",
            "ButtonFace": "192 192 192",
            "ButtonHilight": "255 255 255",
            "ButtonLight": "192 192 192",
            "ButtonShadow": "128 128 128",
            "ButtonText": "0 0 0",
            "GradientActiveTitle": "16 132 208",
            "GradientInactiveTitle": "181 181 181",
            "GrayText": "128 128 128",
            "Hilight": "0 0 128",
            "HilightText": "255 255 255",
            "HotTrackingColor": "0 0 128",
            "InactiveBorder": "192 192 192",
            "InactiveTitle": "128 128 128",
            "InactiveTitleText": "192 192 192",
            "InfoText": "0 0 0",
            "InfoWindow": "255 255 225",
            "Menu": "192 192 192",
            "MenuText": "0 0 0",
            "Scrollbar": "192 192 192",
            "TitleText": "255 255 255",
            "Window": "255 255 255",
            "WindowFrame": "0 0 0",
            "WindowText": "0 0 0",
        }
        classic_colors_low = {k.lower(): (k, v) for k, v in classic_colors.items()}

        dlines = open(hdef_p, encoding="latin-1").readlines()
        out = []
        i = 0
        seen_colors = set()
        seen_webview = False
        while i < len(dlines):
            raw = dlines[i]
            s = raw.strip()
            # Replace WINDOWS_STANDARD binary scheme blocks with Classic+Black blocks
            m_std = re.match(
                r'^HKCU,"Control Panel\\Appearance\\Schemes","%(WINDOWS_STANDARD(?:_LARGE|_EXTRA_LARGE)?)%",0x00030001,\\',
                s, re.I
            )
            if m_std and m_std.group(1).upper() in classic_blocks:
                out.extend(classic_blocks[m_std.group(1).upper()])
                while dlines[i].rstrip().endswith("\\") and i + 1 < len(dlines):
                    i += 1
                i += 1
                continue

            # Replace Control Panel\Colors values with Classic + Gradients + Black Background
            m_col = re.match(r'^HKCU,"Control Panel\\Colors","([^"]+)",', s, re.I)
            if m_col and m_col.group(1).lower() in classic_colors_low:
                ck, cv = classic_colors_low[m_col.group(1).lower()]
                out.append(f'HKCU,"Control Panel\\Colors","{ck}",0x00000000,"{cv}"\r\n')
                seen_colors.add(ck.lower())
                i += 1
                continue

            # Enforce WebView = 0 (never enable Explorer left-side task pane)
            if not s.startswith(";") and re.search(r'Explorer\\Advanced","WebView"', s, re.I):
                out.append('HKCU,"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced","WebView",0x00010001,0\r\n')
                seen_webview = True
                i += 1
                continue
            if not s.startswith(";") and re.search(r'VisualEffects\\WebView","DefaultApplied"', s, re.I):
                out.append('HKCU,"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\VisualEffects\\WebView","DefaultApplied",0x00010001,0\r\n')
                i += 1
                continue

            out.append(raw)
            i += 1

        # Inject any missing color entries or WebView=0 at end of [AddReg]
        extra_add = []
        for low_k, (ck, cv) in classic_colors_low.items():
            if low_k not in seen_colors:
                extra_add.append(f'HKCU,"Control Panel\\Colors","{ck}",0x00000000,"{cv}"\r\n')
        if not seen_webview:
            extra_add.append('HKCU,"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced","WebView",0x00010001,0\r\n')
            extra_add.append('HKCU,"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\VisualEffects\\WebView","DefaultApplied",0x00010001,0\r\n')
        if extra_add:
            final_d = []
            inserted = False
            in_add = False
            for l in out:
                st = l.strip()
                if st.startswith("[") and st.endswith("]"):
                    if in_add and not inserted:
                        final_d.extend(extra_add)
                        inserted = True
                    in_add = (st.lower() == "[addreg]")
                final_d.append(l)
            if not inserted:
                final_d.extend(extra_add)
            out = final_d

        open(hdef_p, "w", encoding="latin-1").writelines(out)

if __name__ == "__main__":
    sanitize_and_patch_hives("iso_build/AMD64")
    print("Applied FDV hive diffs + syntax sanitization + SFCDisable/Driver Signing.")

# --- PATCH_FINAL_FIXES ---
def _append_to_addreg(lines: list[str], inject: list[str]) -> list[str]:
    out = []
    in_addreg = False
    inserted = False
    for l in lines:
        s = l.strip()
        if s.startswith("[") and s.endswith("]"):
            if in_addreg and not inserted:
                out.extend(inject)
                inserted = True
            in_addreg = (s.lower() == "[addreg]")
        out.append(l)
    if in_addreg and not inserted:
        out.extend(inject)
    elif not inserted:
        out.append("\r\n[AddReg]\r\n")
        out.extend(inject)
    return out


def _apply_final_hivedef_fixes(amd64_dir: Path) -> None:
    # --- 1. HIVEDEF.INF ---
    hdef = amd64_dir / "HIVEDEF.INF"
    if hdef.exists():
        lines = hdef.read_text(encoding="latin-1").splitlines(keepends=True)
        drop_pats = (
            '"ClassicShell"',
            '"ShellState"',
            'Explorer\\Advanced","WebView"',
            '"TaskbarSizeMove"',
            '"VisualFXSetting"',
            'VisualEffects\\WebView"',
            '"NoSimpleStartMenu"',
        )
        cleaned = []
        for l in lines:
            m_ns = re.match(
                r'^[ \t]*;.*?(HKCU,"Control Panel\\Appearance\\New Schemes.*)$',
                l,
                re.I,
            )
            if m_ns:
                cleaned.append(m_ns.group(1) + ("\r\n" if l.endswith("\r\n") else "\n"))
                continue
            if not l.lstrip().startswith(";") and any(p.lower() in l.lower() for p in drop_pats):
                continue
            m_intl = re.match(
                r'^([ \t]*)(INTL_(?:ITIME|ITLZERO|S1159|S2359|STFORMAT))([ \t]*=[ \t]*)"[^"]*"[ \t]*(\r?\n)?$',
                l,
                re.I,
            )
            if m_intl:
                intl_map = {
                    "INTL_ITIME": "1",
                    "INTL_ITLZERO": "1",
                    "INTL_S1159": "",
                    "INTL_S2359": "",
                    "INTL_STFORMAT": "HH:mm:ss",
                }
                eol = "\r\n" if l.endswith("\r\n") else ("\n" if l.endswith("\n") else "")
                cleaned.append(f'{m_intl.group(1)}{m_intl.group(2)}{m_intl.group(3)}"{intl_map[m_intl.group(2).upper()]}"{eol}')
                continue
            cleaned.append(l)

        inject_def = [
            'HKCU,"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer","ShellState",0x00000001,24,00,00,00,b3,08,00,00,00,00,00,00,00,00,00,00,00,00,00,00,01,00,00,00,0d,00,00,00,00,00,00,00,00,00,00,00\r\n',
            'HKCU,"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced","WebView",0x00010001,0\r\n',
            'HKCU,"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced","TaskbarSizeMove",0x00010001,0\r\n',
            'HKCU,"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\VisualEffects","VisualFXSetting",0x00010001,3\r\n',
            'HKCU,"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\VisualEffects\\WebView","DefaultApplied",0x00010001,1\r\n',
            'HKCU,"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer","NoSimpleStartMenu",0x00010001,1\r\n',
        ]
        hdef.write_text("".join(_append_to_addreg(cleaned, inject_def)), encoding="latin-1")

    # --- 2. HIVESFT.INF ---
    hsft = amd64_dir / "HIVESFT.INF"
    if hsft.exists():
        lines = hsft.read_text(encoding="latin-1").splitlines(keepends=True)
        drop_sft = (
            'VisualEffects\\WebView","DefaultValue"',
            'VisualEffects\\WebView","DefaultByAlphaTest"',
            '"TaskbarSizeMove"',
            '"FDVDelDirs"',
            '"FDVTime24_',
        )
        cleaned = [
            l for l in lines
            if l.lstrip().startswith(";") or not any(p.lower() in l.lower() for p in drop_sft)
        ]
        inject_sft = [
            'HKLM,"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\VisualEffects\\WebView","DefaultValue",0x00010001,0\r\n',
            'HKLM,"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\VisualEffects\\WebView","DefaultByAlphaTest",0x00010001,0\r\n',
            'HKLM,"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced","TaskbarSizeMove",0x00010001,0\r\n',
            'HKLM,"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce","FDVDelDirs",0x00000000,"cmd.exe /c call %SystemRoot%\\system32\\deldirs.cmd & del /q %SystemRoot%\\system32\\deldirs.cmd"\r\n',
            'HKLM,"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce","FDVTime24_01",0x00000000,"reg.exe add ""HKCU\\Control Panel\\International"" /v iTime /t REG_SZ /d 1 /f"\r\n',
            'HKLM,"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce","FDVTime24_02",0x00000000,"reg.exe add ""HKCU\\Control Panel\\International"" /v iTLZero /t REG_SZ /d 1 /f"\r\n',
            'HKLM,"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce","FDVTime24_03",0x00000000,"reg.exe add ""HKCU\\Control Panel\\International"" /v s1159 /t REG_SZ /d """" /f"\r\n',
            'HKLM,"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce","FDVTime24_04",0x00000000,"reg.exe add ""HKCU\\Control Panel\\International"" /v s2359 /t REG_SZ /d """" /f"\r\n',
            'HKLM,"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce","FDVTime24_05",0x00000000,"reg.exe add ""HKCU\\Control Panel\\International"" /v sTimeFormat /t REG_SZ /d HH:mm:ss /f"\r\n',
            'HKLM,"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce","FDVTime24_06",0x00000000,"reg.exe add ""HKU\\.DEFAULT\\Control Panel\\International"" /v iTime /t REG_SZ /d 1 /f"\r\n',
            'HKLM,"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce","FDVTime24_07",0x00000000,"reg.exe add ""HKU\\.DEFAULT\\Control Panel\\International"" /v iTLZero /t REG_SZ /d 1 /f"\r\n',
            'HKLM,"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce","FDVTime24_08",0x00000000,"reg.exe add ""HKU\\.DEFAULT\\Control Panel\\International"" /v s1159 /t REG_SZ /d """" /f"\r\n',
            'HKLM,"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce","FDVTime24_09",0x00000000,"reg.exe add ""HKU\\.DEFAULT\\Control Panel\\International"" /v s2359 /t REG_SZ /d """" /f"\r\n',
            'HKLM,"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce","FDVTime24_10",0x00000000,"reg.exe add ""HKU\\.DEFAULT\\Control Panel\\International"" /v sTimeFormat /t REG_SZ /d HH:mm:ss /f"\r\n',
        ]
        hsft.write_text("".join(_append_to_addreg(cleaned, inject_sft)), encoding="latin-1")

    # --- FDV_SHELL_UI_AND_LOCALE_TWEAKS ---
    _patch_fdv_startmenu_shortcuts(amd64_dir)


def _strip_profile_item(text: str, item_name: str) -> tuple[str, int]:
    out = []
    removed = 0
    for ln in text.splitlines(keepends=True):
        if not ln.lstrip().startswith(";") and re.match(r"^[ \t]*ProfileItems[ \t]*=", ln, re.I):
            new_ln = re.sub(rf"\b{re.escape(item_name)}[ \t]*,[ \t]*", "", ln, flags=re.I)
            new_ln = re.sub(rf",[ \t]*\b{re.escape(item_name)}\b", "", new_ln, flags=re.I)
            if re.match(rf"^[ \t]*ProfileItems[ \t]*=[ \t]*{re.escape(item_name)}[ \t]*$", new_ln.strip(), re.I):
                new_ln = ";FDV " + new_ln
            if new_ln != ln:
                removed += 1
            out.append(new_ln)
        else:
            out.append(ln)
    return "".join(out), removed


def _patch_fdv_startmenu_shortcuts(amd64_dir: Path) -> None:
    import importlib.util, subprocess, tempfile
    from pathlib import Path

    # A. SHELL.INF / SHELL.IN_: remove Start Menu -> Accessories -> Windows Components (SysocAdd)
    shell_inf = amd64_dir / "SHELL.INF"
    shell_in_ = amd64_dir / "SHELL.IN_"
    if not shell_inf.exists() and shell_in_.exists():
        with tempfile.TemporaryDirectory() as td:
            subprocess.run(["cabextract", "-q", "-d", td, str(shell_in_)], check=True)
            extracted = next(Path(td).iterdir())
            shell_inf.write_bytes(extracted.read_bytes())
        shell_in_.unlink()
    if shell_inf.exists():
        stxt = shell_inf.read_text(encoding="latin-1", errors="ignore")
        new_stxt, n = _strip_profile_item(stxt, "SysocAdd")
        if n:
            shell_inf.write_text(new_stxt, encoding="latin-1")
            print(f"[fdv_hives] SHELL.INF: removed SysocAdd (Windows Components) from {n} ProfileItems line(s)")

    # B. TSOC.IN_ / TSOC.INF: remove Start Menu -> Communications -> Remote Desktop Connection (TSClient.InstallLink)
    tsoc_in_ = amd64_dir / "TSOC.IN_"
    tsoc_inf = amd64_dir / "TSOC.INF"
    if tsoc_in_.exists():
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            subprocess.run(["cabextract", "-q", "-d", str(td_path), str(tsoc_in_)], check=True)
            inf_file = next(td_path.iterdir())
            ttxt = inf_file.read_text(encoding="latin-1", errors="ignore")
            new_ttxt, n = _strip_profile_item(ttxt, "TSClient.InstallLink")
            if n:
                inf_file.write_text(new_ttxt, encoding="latin-1")
                repack = None
                harden_py = Path(__file__).resolve().parent / "harden_os.py"
                if harden_py.exists():
                    spec = importlib.util.spec_from_file_location("_harden_repack", harden_py)
                    mod = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(mod)
                    repack = getattr(mod, "_repack_and_verify_cab", None)
                if repack:
                    size = repack(tsoc_in_, inf_file, td_path)
                    print(f"[fdv_hives] TSOC.IN_: removed TSClient.InstallLink from {n} line(s) (repacked {size}B)")
                else:
                    tsoc_inf.write_bytes(inf_file.read_bytes())
                    tsoc_in_.unlink()
                    print(f"[fdv_hives] TSOC.INF: removed TSClient.InstallLink from {n} line(s) (unpacked)")
    elif tsoc_inf.exists():
        ttxt = tsoc_inf.read_text(encoding="latin-1", errors="ignore")
        new_ttxt, n = _strip_profile_item(ttxt, "TSClient.InstallLink")
        if n:
            tsoc_inf.write_text(new_ttxt, encoding="latin-1")
            print(f"[fdv_hives] TSOC.INF: removed TSClient.InstallLink from {n} line(s)")

