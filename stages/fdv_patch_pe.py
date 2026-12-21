import struct
import os, re, struct, subprocess

def recalc_pe_checksum(dll: bytearray) -> int:
    pe = struct.unpack_from("<I", dll, 0x3C)[0]
    csum_off = pe + 24 + 64
    struct.pack_into("<I", dll, csum_off, 0)
    csum = 0
    for i in range(0, len(dll), 2):
        w = struct.unpack_from("<H", dll, i)[0] if i + 1 < len(dll) else dll[i]
        csum += w
        csum = (csum & 0xFFFF) + (csum >> 16)
    csum = (csum & 0xFFFF) + (csum >> 16)
    csum += len(dll)
    struct.pack_into("<I", dll, csum_off, csum)
    return csum

def patch_exports(dll_path: str, export_names: set, patch_bytes: bytes):
    if not os.path.exists(dll_path):
        return
    dll = bytearray(open(dll_path, "rb").read())
    pe = struct.unpack_from("<I", dll, 0x3C)[0]
    num_sec = struct.unpack_from("<H", dll, pe + 6)[0]
    opt_sz = struct.unpack_from("<H", dll, pe + 20)[0]
    sec_off = pe + 24 + opt_sz
    secs = [struct.unpack_from("<IIII", dll, sec_off + i * 40 + 8) for i in range(num_sec)]

    def rva2off(rva):
        for vs, va, rs, rp in secs:
            if va <= rva < va + max(vs, rs):
                return rp + (rva - va)
        return None

    out = subprocess.check_output(["objdump", "-p", dll_path], text=True)
    patched = []
    for line in out.splitlines():
        m = re.match(r"^\s*\d+\s+0x([0-9a-fA-F]+)\s+(\S+)\s*$", line)
        if m and m.group(2) in export_names:
            foff = rva2off(int(m.group(1), 16))
            dll[foff:foff + len(patch_bytes)] = patch_bytes
            patched.append(m.group(2))
    recalc_pe_checksum(dll)
    open(dll_path, "wb").write(dll)
    print(f"Patched {os.path.basename(dll_path)}: {patched}")

def _resolve_wrapper_call_targets(dll_path: str, wrapper_exports: set) -> dict:
    dll = open(dll_path, "rb").read()
    pe = struct.unpack_from("<I", dll, 0x3C)[0]
    num_sec = struct.unpack_from("<H", dll, pe + 6)[0]
    opt_sz = struct.unpack_from("<H", dll, pe + 20)[0]
    sec_off = pe + 24 + opt_sz
    secs = [struct.unpack_from("<IIII", dll, sec_off + i * 40 + 8) for i in range(num_sec)]

    def rva2off(rva):
        for vs, va, rs, rp in secs:
            if va <= rva < va + max(vs, rs):
                return rp + (rva - va)
        return None

    out = subprocess.check_output(["objdump", "-p", dll_path], text=True)
    targets = {}
    for line in out.splitlines():
        m = re.match(r"^\s*\d+\s+0x([0-9a-fA-F]+)\s+(\S+)\s*$", line)
        if not m or m.group(2) not in wrapper_exports:
            continue
        name = m.group(2)
        rva = int(m.group(1), 16)
        foff = rva2off(rva)
        window = dll[foff:foff + 0xE0]
        # Match tail call: E8 <rel32> followed by add rsp, imm8/imm32; ret
        for i in range(len(window) - 10):
            if window[i] != 0xE8:
                continue
            after = window[i + 5:i + 13]
            if (after[:3] == b"\x48\x83\xC4" and after[4:5] == b"\xC3") or (
                after[:3] == b"\x48\x81\xC4" and after[7:8] == b"\xC3"
            ):
                rel = struct.unpack_from("<i", window, i + 1)[0]
                targets[name] = rva + i + 5 + rel
                break
        if name not in targets:
            raise RuntimeError(f"Could not resolve internal call target for {name} in {dll_path}")
    return targets

def patch_rvas(dll_path: str, rva_map: dict, patch_bytes: bytes):
    if not os.path.exists(dll_path) or not rva_map:
        return
    dll = bytearray(open(dll_path, "rb").read())
    pe = struct.unpack_from("<I", dll, 0x3C)[0]
    num_sec = struct.unpack_from("<H", dll, pe + 6)[0]
    opt_sz = struct.unpack_from("<H", dll, pe + 20)[0]
    sec_off = pe + 24 + opt_sz
    secs = [struct.unpack_from("<IIII", dll, sec_off + i * 40 + 8) for i in range(num_sec)]

    def rva2off(rva):
        for vs, va, rs, rp in secs:
            if va <= rva < va + max(vs, rs):
                return rp + (rva - va)
        return None

    patched = []
    for label, rva in rva_map.items():
        foff = rva2off(rva)
        assert foff is not None, f"RVA 0x{rva:x} not mapped for {label}"
        dll[foff:foff + len(patch_bytes)] = patch_bytes
        patched.append(f"{label}@0x{rva:x}")
    recalc_pe_checksum(dll)
    open(dll_path, "wb").write(dll)
    print(f"Patched internal {os.path.basename(dll_path)} targets: {patched}")

def patch_setupapi(amd64_dir: str):
    setupapi_path = os.path.join(amd64_dir, "SETUPAPI.DLL")
    # Patch only exported wrappers (matching working CLEAN iso_build).
    # Patching internal 0x20550 / 0x93f50 caused SetupAPI to copy 0 files.
    # DWORD (Win32 error) exports -> 0 (NO_ERROR)
    patch_exports(
        setupapi_path,
        {"pSetupVerifyCatalogFile", "pSetupVerifyFile"},
        b"\x31\xC0\xC3"  # xor eax, eax; ret
    )
    # BOOL exports -> 1 (TRUE = INF signature passed; prevents Windows Logo prompts)
    patch_exports(
        os.path.join(amd64_dir, "SETUPAPI.DLL"),
        {"SetupVerifyInfFileA", "SetupVerifyInfFileW"},
        b"\xB8\x01\x00\x00\x00\xC3"  # mov eax, 1; ret
    )

def patch_wintrust(amd64_dir: str):
    patch_exports(
        os.path.join(amd64_dir, "WINTRUST.DLL"),
        {"WinVerifyTrust", "WinVerifyTrustEx"},
        b"\x31\xC0\xC3"  # xor eax, eax; ret (ERROR_SUCCESS)
    )

def _find_unique(buf: bytes | bytearray, sig: bytes, label: str) -> int:
    first = buf.find(sig)
    assert first >= 0, f"Pattern not found for {label}"
    assert buf.find(sig, first + 1) < 0, f"Pattern not unique for {label}"
    return first

def patch_syssetup_fdv_warnings(dll: bytearray) -> list[str]:
    """Patch stripped-component calls in XP x64 SYSSETUP.DLL (ClipSrv/NetDDE/NetDDEdsdm + accessibility)."""
    pe = struct.unpack_from("<I", dll, 0x3C)[0]
    num_sec = struct.unpack_from("<H", dll, pe + 6)[0]
    opt_sz = struct.unpack_from("<H", dll, pe + 20)[0]
    sec_off = pe + 24 + opt_sz
    secs = []
    for i in range(num_sec):
        vs, va, rs, rp = struct.unpack_from("<IIII", dll, sec_off + i * 40 + 8)
        chars = struct.unpack_from("<I", dll, sec_off + i * 40 + 36)[0]
        secs.append((va, vs, rp, rs, chars))

    def off2rva(off: int) -> int | None:
        for va, vs, rp, rs, _ in secs:
            if rp <= off < rp + rs:
                return va + (off - rp)
        return None

    def find_u16_rva(label: str) -> int:
        pat = label.encode("utf-16-le") + b"\x00\x00"
        hits = []
        i = dll.find(pat)
        while i != -1:
            if i >= 2 and dll[i - 2:i] == b"\x00\x00" and i % 2 == 0:
                rva = off2rva(i)
                if rva is not None:
                    hits.append(rva)
            i = dll.find(pat, i + 2)
        assert len(hits) == 1, f"Expected 1 UTF-16 string for {label}, got {[hex(h) for h in hits]}"
        return hits[0]

    def find_lea_rcx_sites(target_rva: int) -> list[int]:
        sites = []
        for va, vs, rp, rs, chars in secs:
            if not (chars & 0x20000000):  # IMAGE_SCN_MEM_EXECUTE
                continue
            end = rp + rs - 7
            pos = rp
            while True:
                hit = dll.find(b"\x48\x8d\x0d", pos, end)
                if hit == -1:
                    break
                disp = struct.unpack_from("<i", dll, hit + 3)[0]
                if off2rva(hit) + 7 + disp == target_rva:
                    sites.append(hit)
                pos = hit + 1
        return sites

    applied = []

    # 1. ClipSrv / NetDDE / NetDDEdsdm -> replace 6 calls to MyChangeServiceStart with mov eax, 1
    svc_calls = []
    for svc in ("ClipSrv", "NetDDE", "NetDDEdsdm"):
        str_rva = find_u16_rva(svc)
        lea_sites = find_lea_rcx_sites(str_rva)
        assert len(lea_sites) == 2, f"{svc}: expected 2 lea rcx refs, got {len(lea_sites)}"
        for lp in lea_sites:
            hit = None
            for cp in range(lp + 7, lp + 7 + 28):
                if dll[cp] == 0xE8 and dll[cp + 5:cp + 8] == b"\x85\xc0\x75":
                    disp = struct.unpack_from("<i", dll, cp + 1)[0]
                    hit = (svc, cp, off2rva(cp) + 5 + disp)
                    break
            assert hit is not None, f"Could not find call/test/jne after {svc} lea @0x{lp:x}"
            svc_calls.append(hit)

    assert len(svc_calls) == 6 and len({t for _, _, t in svc_calls}) == 1, f"Unexpected service targets: {svc_calls}"
    for svc, cp, _ in svc_calls:
        dll[cp:cp + 5] = b"\xb8\x01\x00\x00\x00"  # mov eax, 1
        applied.append(f"{svc}@rva0x{off2rva(cp):x}")

    # 2. magnify.exe / osk.exe -> replace InvokeExternalApplicationEx calls with mov eax, 1
    acc_calls = []
    for exe in ("magnify.exe", "osk.exe"):
        str_rva = find_u16_rva(exe)
        lea_sites = find_lea_rcx_sites(str_rva)
        assert len(lea_sites) == 1, f"{exe}: expected 1 lea rcx ref, got {len(lea_sites)}"
        lp = lea_sites[0]
        hit = None
        for cp in range(lp + 7, lp + 7 + 24):
            if dll[cp] == 0xE8 and dll[cp + 5:cp + 7] == b"\x85\xc0":
                disp = struct.unpack_from("<i", dll, cp + 1)[0]
                hit = (exe, cp, off2rva(cp) + 5 + disp)
                break
        assert hit is not None, f"Could not find InvokeExternalApplicationEx call for {exe}"
        acc_calls.append(hit)

    assert len({t for _, _, t in acc_calls}) == 1, f"Mismatched InvokeExternalApplicationEx targets: {acc_calls}"
    for exe, cp, _ in acc_calls:
        dll[cp:cp + 5] = b"\xb8\x01\x00\x00\x00"  # mov eax, 1
        applied.append(f"{exe}@rva0x{off2rva(cp):x}")

    # 3. Skip 0xeeaa ("One or more accessibility utilities failed to install or run.") even if earlier edi==0
    log_sig = bytes.fromhex("4533c941b8aaee000048895c2420418d51018d4a01e8")
    idx = dll.find(log_sig)
    assert idx >= 0 and dll.find(log_sig, idx + 1) < 0, "0xeeaa log block not uniquely found"
    assert dll[idx + 0x1a:idx + 0x22] == bytes.fromhex("488bbc2498000000"), "Unexpected epilogue at +0x1a"
    dll[idx:idx + 3] = b"\xeb\x18\x90"  # jmp +0x18 (lands on +0x1a epilogue); nop
    applied.append(f"skip_0xeeaa@rva0x{off2rva(idx):x}")

    return applied


def patch_syssetup(amd64_dir: str):
    path = os.path.join(amd64_dir, "SYSSETUP.DLL")
    if not os.path.exists(path):
        return
    dll = bytearray(open(path, "rb").read())
    # Bypass InstallProductCatalogs (pattern matches both vanilla SP2 .3959 and 5eraph .4226)
    ipc_sig = (
        b"\x4c\x8b\xdc\x48\x81\xec\x98\x00\x00\x00"
        b"\x49\x89\x5b\x08\x49\x89\x6b\x10\x49\x89\x7b\x20\x49\x8d"
    )
    ipc_off = _find_unique(dll, ipc_sig, "InstallProductCatalogs")
    dll[ipc_off:ipc_off + 6] = b"\xB8\x01\x00\x00\x00\xC3"
    # Bypass 0xE0000102 signature check on modified SYSSETUP.INF
    mov_off = _find_unique(dll, b"\xbf\x02\x01\x00\xe0", "0xE0000102 mov edi")
    jne_off = mov_off - 0x3D
    assert dll[jne_off:jne_off + 2] == b"\x75\x40", f"Unexpected 0xE0000102 branch bytes at 0x{jne_off:x}"
    dll[jne_off:jne_off + 2] = b"\xeb\x40"
    dll[mov_off:mov_off + 5] = b"\x31\xff\x90\x90\x90"
    fdv_notes = patch_syssetup_fdv_warnings(dll)
    recalc_pe_checksum(dll)
    open(path, "wb").write(dll)
    print(f"Patched SYSSETUP.DLL: InstallProductCatalogs@0x{ipc_off:x} + 0xE0000102@0x{mov_off:x} + {len(fdv_notes)} FDV warnings ({fdv_notes})")

if __name__ == "__main__":
    patch_setupapi("iso_build/AMD64")
    patch_wintrust("iso_build/AMD64")
    patch_syssetup("iso_build/AMD64")
