import os, re, struct

def recalc_pe_checksum(buf: bytearray) -> int:
    pe = struct.unpack_from("<I", buf, 0x3C)[0]
    csum_off = pe + 24 + 64
    struct.pack_into("<I", buf, csum_off, 0)
    csum = 0
    for i in range(0, len(buf), 2):
        w = struct.unpack_from("<H", buf, i)[0] if i + 1 < len(buf) else buf[i]
        csum += w
        csum = (csum & 0xFFFF) + (csum >> 16)
    csum = (csum & 0xFFFF) + (csum >> 16)
    csum += len(buf)
    struct.pack_into("<I", buf, csum_off, csum)
    return csum

def build_stub_dll(is_64bit: bool, dll_name: str) -> bytes:
    # 0x400-byte headers + 0x200 .text (RVA 0x1000) + 0x200 .edata (RVA 0x2000) = 0x800 bytes
    buf = bytearray(0x800)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)

    pe = 0x80
    buf[pe:pe+4] = b"PE\x00\x00"
    machine = 0x8664 if is_64bit else 0x014C
    opt_size = 0xF0 if is_64bit else 0xE0
    chars = 0x2022 if is_64bit else 0x2102  # EXECUTABLE_IMAGE | DLL | (32BIT_MACHINE)
    struct.pack_into("<HHIIIHH", buf, pe + 4, machine, 2, 0x447F3A00, 0, 0, opt_size, chars)

    opt = pe + 24
    if is_64bit:
        struct.pack_into("<HBBIIIIIQIIHHHHHHIIIIHHQQQQII", buf, opt,
            0x020B, 8, 0, 0x200, 0x200, 0, 0x1000, 0x1000,
            0x180000000, 0x1000, 0x200, 5, 2, 0, 0, 5, 2, 0,
            0x3000, 0x400, 0, 3, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
        dd_off = opt + 112
    else:
        struct.pack_into("<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII", buf, opt,
            0x010B, 8, 0, 0x200, 0x200, 0, 0x1000, 0x1000, 0x2000,
            0x10000000, 0x1000, 0x200, 5, 2, 0, 0, 5, 2, 0,
            0x3000, 0x400, 0, 3, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
        dd_off = opt + 96

    # Export DataDirectory[0]: RVA 0x2000, Size 0x140
    struct.pack_into("<II", buf, dd_off, 0x2000, 0x140)

    sec = opt + opt_size
    # .text -> RVA 0x1000, raw 0x400
    buf[sec:sec+8] = b".text\x00\x00\x00"
    struct.pack_into("<IIIIIIHHI", buf, sec + 8, 0x40, 0x1000, 0x200, 0x400, 0, 0, 0, 0, 0x60000020)
    # .edata -> RVA 0x2000, raw 0x600
    buf[sec+40:sec+48] = b".edata\x00\x00"
    struct.pack_into("<IIIIIIHHI", buf, sec + 48, 0x140, 0x2000, 0x200, 0x600, 0, 0, 0, 0, 0x40000040)

    # .text code (raw 0x400, RVA 0x1000):
    # +0x00: DllMain -> mov eax, 1; ret (x64) / ret 0x0C (x86)
    # +0x10: ret_s_ok -> xor eax, eax; ret (x64) / ret 0x08 (stdcall safe for DllInstall)
    # +0x20: ret_s_ok_0 -> xor eax, eax; ret (DllRegisterServer / DllUnregisterServer / DllCanUnloadNow)
    # +0x30: ret_no_class -> mov eax, 0x80040111; ret (x64) / ret 0x0C (x86)
    if is_64bit:
        buf[0x400:0x406] = b"\xB8\x01\x00\x00\x00\xC3"
        buf[0x410:0x413] = b"\x31\xC0\xC3"
        buf[0x420:0x423] = b"\x31\xC0\xC3"
        buf[0x430:0x436] = b"\xB8\x11\x01\x04\x80\xC3"
    else:
        buf[0x400:0x408] = b"\xB8\x01\x00\x00\x00\xC2\x0C\x00"
        buf[0x410:0x415] = b"\x31\xC0\xC2\x08\x00"
        buf[0x420:0x423] = b"\x31\xC0\xC3"
        buf[0x430:0x438] = b"\xB8\x11\x01\x04\x80\xC2\x0C\x00"

    # .edata (raw 0x600, RVA 0x2000): 5 sorted exports
    exports = [
        (b"DllCanUnloadNow\x00", 0x1020),
        (b"DllGetClassObject\x00", 0x1030),
        (b"DllInstall\x00", 0x1010),
        (b"DllRegisterServer\x00", 0x1020),
        (b"DllUnregisterServer\x00", 0x1020),
    ]
    # Header (40B) + EAT (20B) + ENT (20B) + EOT (10B) -> strings at +0x60
    struct.pack_into("<IIHHIIIIIII", buf, 0x600,
        0, 0x447F3A00, 0, 0, 0, 1, 5, 5, 0x2028, 0x203C, 0x2050)
    str_pos = 0x60
    dll_b = dll_name.encode("ascii") + b"\x00"
    buf[0x600 + str_pos : 0x600 + str_pos + len(dll_b)] = dll_b
    struct.pack_into("<I", buf, 0x60C, 0x2000 + str_pos)
    str_pos += len(dll_b)

    for idx, (ename, frva) in enumerate(exports):
        struct.pack_into("<I", buf, 0x628 + idx * 4, frva)
        struct.pack_into("<I", buf, 0x63C + idx * 4, 0x2000 + str_pos)
        struct.pack_into("<H", buf, 0x650 + idx * 2, idx)
        buf[0x600 + str_pos : 0x600 + str_pos + len(ename)] = ename
        str_pos += len(ename)

    recalc_pe_checksum(buf)
    return bytes(buf)

def install_ie_stubs(amd64_dir: str):
    stubs = [
        ("MSHTML.DLL", True, "mshtml.dll"),
        ("WMSHTML.DLL", False, "mshtml.dll"),
        ("IEPEERS.DLL", True, "iepeers.dll"),
        ("WIEPEERS.DLL", False, "iepeers.dll"),
    ]
    for iso_fn, is_64, orig_name in stubs:
        open(os.path.join(amd64_dir, iso_fn), "wb").write(build_stub_dll(is_64, orig_name))
        comp = os.path.join(amd64_dir, iso_fn[:-1] + "_")
        if os.path.exists(comp):
            os.remove(comp)

    # Ensure TXTSETUP.SIF, LAYOUT.INF, DOSNET.INF don't have these 4 commented out
    targets = {s[0].lower() for s in stubs}
    for inf in ("TXTSETUP.SIF", "LAYOUT.INF", "DOSNET.INF"):
        p = os.path.join(amd64_dir, inf)
        out = []
        for line in open(p, encoding="latin-1"):
            m = re.match(r"^;FDV\s+(.*)$", line)
            if m:
                key = m.group(1).split("=")[0].split(",")[-1].strip().lower()
                if key in targets:
                    line = m.group(1) + "\n"
            out.append(line)
        open(p, "w", encoding="latin-1").writelines(out)

if __name__ == "__main__":
    install_ie_stubs("iso_build/AMD64")
    print("Generated 64-bit & 32-bit PE DLL stubs: MSHTML.DLL, WMSHTML.DLL, IEPEERS.DLL, WIEPEERS.DLL.")
