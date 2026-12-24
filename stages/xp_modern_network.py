#!/usr/bin/env python3
"""Clone/update, cross-compile, and stage r57zone/XPModernNetwork (TLS 1.3 schannel.dll)."""
from __future__ import annotations

import importlib.util
import os
import re
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

XPMN_REPO_URL = "https://github.com/r57zone/XPModernNetwork.git"
WOLFSSL_REPO_URL = "https://github.com/wolfSSL/wolfssl.git"
DEFAULT_WOLFSSL_REF = "v5.9.4-stable"

MACHINE_I386 = 0x014C
MACHINE_AMD64 = 0x8664

AMD64_CANDIDATES = ["schannel.dl_", "schannel.dll"]
WOW64_BASE_CANDIDATES = [
    "wschannl.dl_",
    "wschanne.dl_",
    "wschannel.dl_",
    "schannel.dl_",
    "wschannl.dll",
    "wschanne.dll",
    "wschannel.dll",
    "schannel.dll",
]


def pe_machine(path: Path) -> int | None:
    try:
        data = path.read_bytes()
        if len(data) < 0x40 or data[:2] != b"MZ":
            return None
        pe_off = struct.unpack_from("<I", data, 0x3C)[0]
        if pe_off + 6 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
            return None
        return struct.unpack_from("<H", data, pe_off + 4)[0]
    except OSError:
        return None


def verify_pe_arch(path: Path, expected: int, label: str) -> None:
    if not path.is_file():
        raise RuntimeError(f"[xp_modern_network] Missing expected output for {label}: {path}")
    got = pe_machine(path)
    if got != expected:
        got_s = f"0x{got:04x}" if got is not None else "non-PE"
        raise RuntimeError(
            f"[xp_modern_network] Wrong PE architecture for {label} ({path.name}): "
            f"expected 0x{expected:04x}, got {got_s}"
        )


def read_text_auto(path: Path) -> str:
    raw = path.read_bytes()
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace")
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig", errors="replace")
    if b"\x00" in raw[:256]:
        return raw.decode("utf-16le", errors="replace")
    return raw.decode("cp1252", errors="replace")


def check_toolchain(*, require_cab_tools: bool = True) -> None:
    required = [
        "git",
        "make",
        "x86_64-w64-mingw32-gcc",
        "x86_64-w64-mingw32-windres",
        "x86_64-w64-mingw32-strip",
        "i686-w64-mingw32-gcc",
        "i686-w64-mingw32-windres",
        "i686-w64-mingw32-strip",
    ]
    if require_cab_tools:
        required.extend(["gcab", "cabextract"])
    missing = [t for t in required if shutil.which(t) is None]
    if missing:
        raise RuntimeError(
            f"[xp_modern_network] Missing required tool(s): {', '.join(missing)}\n"
            "  On macOS: brew install mingw-w64 cabextract gcab"
        )


def git_head_short(repo: Path) -> str:
    res = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "--short", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    )
    return res.stdout.strip()


def sync_git_repo(
    url: str,
    dest: Path,
    *,
    ref: str | None = None,
    no_update: bool = False,
    label: str = "repo",
) -> str:
    if (dest / ".git").is_dir():
        if not no_update:
            if ref:
                print(f"[xp_modern_network] Updating {label} to ref '{ref}' ...")
                r = subprocess.run(
                    ["git", "-C", str(dest), "fetch", "--depth", "1", "origin", ref],
                    capture_output=True,
                    text=True,
                )
                if r.returncode == 0:
                    subprocess.run(["git", "-C", str(dest), "checkout", "-q", "FETCH_HEAD"], check=True)
                else:
                    subprocess.run(["git", "-C", str(dest), "fetch", "--depth", "1", "origin"], check=True)
                    subprocess.run(["git", "-C", str(dest), "checkout", "-q", ref], check=True)
            else:
                print(f"[xp_modern_network] Pulling latest {label} ...")
                r = subprocess.run(
                    ["git", "-C", str(dest), "pull", "--ff-only"],
                    capture_output=True,
                    text=True,
                )
                if r.returncode != 0:
                    raise RuntimeError(
                        f"[xp_modern_network] git pull --ff-only failed in {dest}:\n"
                        f"{r.stderr.strip() or r.stdout.strip()}\n"
                        "  Resolve local repo changes or pass --xpmn-no-update."
                    )
        else:
            print(f"[xp_modern_network] Reusing cached {label} (--xpmn-no-update).")
    else:
        if dest.exists() and any(dest.iterdir()):
            raise RuntimeError(
                f"[xp_modern_network] Expected git clone at {dest}, but directory is non-empty "
                "and not a git repo. Move or remove it before retrying."
            )
        dest.parent.mkdir(parents=True, exist_ok=True)
        if ref:
            print(f"[xp_modern_network] Cloning {label} ({ref}) ...")
            r = subprocess.run(
                ["git", "clone", "--depth", "1", "--branch", ref, url, str(dest)],
                capture_output=True,
                text=True,
            )
            if r.returncode != 0:
                subprocess.run(["git", "clone", url, str(dest)], check=True)
                subprocess.run(["git", "-C", str(dest), "checkout", "-q", ref], check=True)
        else:
            print(f"[xp_modern_network] Cloning {label} ...")
            subprocess.run(["git", "clone", "--depth", "1", url, str(dest)], check=True)

    sha = git_head_short(dest)
    print(f"  [xp_modern_network] {label} @ {sha}")
    return sha


def compile_xp_modern_network(
    xpmn_dir: Path,
    *,
    wolfssl_ref: str = DEFAULT_WOLFSSL_REF,
    no_update: bool = False,
    require_cab_tools: bool = True,
) -> dict[str, Path]:
    check_toolchain(require_cab_tools=require_cab_tools)
    xpmn_dir = xpmn_dir.resolve()
    xpmn_dir.mkdir(parents=True, exist_ok=True)
    if " " in str(xpmn_dir):
        raise RuntimeError(
            f"[xp_modern_network] Path contains spaces (GNU Make vpath limitation): {xpmn_dir}"
        )

    repo_dir = xpmn_dir / "repo"
    wolfssl_dir = xpmn_dir / "wolfssl"
    xpmn_sha = sync_git_repo(XPMN_REPO_URL, repo_dir, no_update=no_update, label="XPModernNetwork")
    wolf_sha = sync_git_repo(
        WOLFSSL_REPO_URL, wolfssl_dir, ref=wolfssl_ref, no_update=no_update, label="wolfSSL"
    )

    src_dir = repo_dir / "Source"
    if not (src_dir / "Makefile").is_file():
        raise RuntimeError(f"[xp_modern_network] Upstream Makefile not found at {src_dir / 'Makefile'}")

    x64_dll = src_dir / "build" / "x64" / "schannel.dll"
    x86_dll = src_dir / "build" / "x86" / "schannel.dll"
    clc_exe = src_dir / "build" / "x86" / "CreateLocalCertificate.exe"
    stamp_file = xpmn_dir / ".last_build_stamp"
    stamp = f"{xpmn_sha}:{wolf_sha}:{wolfssl_ref}:nominmax"

    outputs_ready = (
        x64_dll.is_file()
        and x86_dll.is_file()
        and clc_exe.is_file()
        and pe_machine(x64_dll) == MACHINE_AMD64
        and pe_machine(x86_dll) == MACHINE_I386
        and pe_machine(clc_exe) == MACHINE_I386
    )

    if outputs_ready and stamp_file.is_file() and stamp_file.read_text().strip() == stamp:
        print(f"[xp_modern_network] Build already up to date ({stamp}); reusing binaries.")
    else:
        jobs = str(max(1, os.cpu_count() or 4))
        for arch in ("x64", "x86"):
            subprocess.run(["make", "-C", str(src_dir), f"ARCH={arch}", "clean"], check=True)

        print(f"[xp_modern_network] Compiling x64 schannel.dll (-j{jobs}) ...")
        subprocess.run(
            ["make", "-C", str(src_dir), "ARCH=x64", "CC=x86_64-w64-mingw32-gcc -DNOMINMAX", f"WOLFSSL_DIR={wolfssl_dir}", f"-j{jobs}", "all"],
            check=True,
        )
        print(f"[xp_modern_network] Compiling x86 schannel.dll + CreateLocalCertificate.exe (-j{jobs}) ...")
        subprocess.run(
            ["make", "-C", str(src_dir), "ARCH=x86", "CC=i686-w64-mingw32-gcc -DNOMINMAX", f"WOLFSSL_DIR={wolfssl_dir}", f"-j{jobs}", "all", "tools"],
            check=True,
        )

        verify_pe_arch(x64_dll, MACHINE_AMD64, "x64 schannel.dll")
        verify_pe_arch(x86_dll, MACHINE_I386, "x86 schannel.dll")
        verify_pe_arch(clc_exe, MACHINE_I386, "CreateLocalCertificate.exe")
        stamp_file.write_text(stamp + "\n", encoding="utf-8")

    dist_dir = xpmn_dir / "dist"
    (dist_dir / "x64").mkdir(parents=True, exist_ok=True)
    (dist_dir / "x86").mkdir(parents=True, exist_ok=True)
    shutil.copy2(x64_dll, dist_dir / "x64" / "schannel.dll")
    shutil.copy2(x86_dll, dist_dir / "x86" / "schannel.dll")
    shutil.copy2(clc_exe, dist_dir / "CreateLocalCertificate.exe")

    print(
        "[xp_modern_network] Ready: "
        f"x64={x64_dll.stat().st_size:,}B, "
        f"x86={x86_dll.stat().st_size:,}B, "
        f"CreateLocalCertificate.exe={clc_exe.stat().st_size:,}B"
    )
    return {
        "x64_dll": dist_dir / "x64" / "schannel.dll",
        "x86_dll": dist_dir / "x86" / "schannel.dll",
        "clc_exe": dist_dir / "CreateLocalCertificate.exe",
    }


def parse_cab_single_filename(cab_path: Path) -> str:
    res = subprocess.run(["cabextract", "-l", str(cab_path)], capture_output=True, text=True, check=True)
    entries: list[str] = []
    for raw in res.stdout.splitlines():
        if "|" not in raw:
            continue
        if raw.strip().lower().startswith("file size") or raw.strip().startswith("-"):
            continue
        parts = raw.split("|", 2)
        if len(parts) == 3 and parts[2].strip():
            entries.append(parts[2].strip())
    if len(entries) != 1:
        raise RuntimeError(
            f"[xp_modern_network] Expected exactly 1 file inside {cab_path.name}, found {entries}"
        )
    return entries[0]


def find_txtsetup_schannel_candidates(txtsetup_path: Path) -> list[str]:
    if not txtsetup_path.is_file():
        return []
    found: list[str] = []
    for line in read_text_auto(txtsetup_path).splitlines():
        s = line.strip()
        if not s or s.startswith(";") or "=" not in s:
            continue
        if "schannel.dll" not in s.lower():
            continue
        key = s.split("=", 1)[0].strip().lower()
        if not key or key == "schannel.dll":
            continue
        stem, dot, ext = key.rpartition(".")
        if dot and len(ext) == 3:
            found.append(f"{stem}.{ext[:-1]}_")
        found.append(key)
    dedup: list[str] = []
    for n in found:
        if n not in dedup:
            dedup.append(n)
    return dedup


def find_staged_target(folder: Path, candidates: list[str]) -> Path | None:
    if not folder.is_dir():
        return None
    by_lower = {p.name.lower(): p for p in folder.iterdir() if p.is_file()}
    for name in candidates:
        hit = by_lower.get(name.lower())
        if hit is not None:
            return hit
    return None


def replace_staged_dll(
    target: Path,
    new_dll: Path,
    expected_machine: int,
    backup_dest: Path | None = None,
) -> str:
    if target.suffix.lower().endswith("_"):
        inner_name = parse_cab_single_filename(target)
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            subprocess.run(["cabextract", "-q", "-d", str(td_path), str(target)], check=True)
            extracted = next(
                (p for p in td_path.iterdir() if p.is_file() and p.name.lower() == inner_name.lower()),
                None,
            )
            if extracted is None:
                raise RuntimeError(f"[xp_modern_network] Extracted '{inner_name}' missing from {target.name}")
            verify_pe_arch(extracted, expected_machine, f"original {target.name}:{extracted.name}")
            if backup_dest is not None:
                backup_dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(extracted, backup_dest)
            shutil.copy2(new_dll, extracted)
            repacked = td_path / target.name
            subprocess.run(
                ["gcab", "-c", "-z", "-n", str(repacked), extracted.name],
                cwd=str(td_path),
                check=True,
            )
            subprocess.run(["cabextract", "-t", "-q", str(repacked)], check=True)
            verify_inner = parse_cab_single_filename(repacked)
            if verify_inner.lower() != extracted.name.lower():
                raise RuntimeError(
                    f"[xp_modern_network] Repacked CAB layout mismatch for {target.name}: {verify_inner}"
                )
            shutil.copy2(repacked, target)
        return f"{target.parent.name}/{target.name} (inner={inner_name}, {target.stat().st_size:,}B)"

    verify_pe_arch(target, expected_machine, f"original {target.name}")
    if backup_dest is not None:
        backup_dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(target, backup_dest)
    shutil.copy2(new_dll, target)
    return f"{target.parent.name}/{target.name} (uncompressed, {target.stat().st_size:,}B)"


def warn_shadowing_cabs(build_dir: Path) -> None:
    pat = re.compile(r"\|.*\b(w?schann\w*\.dll)\s*$", re.IGNORECASE)
    for sub in ("AMD64", "I386"):
        folder = build_dir / sub
        if not folder.is_dir():
            continue
        for cab in sorted(folder.iterdir()):
            if not cab.is_file():
                continue
            low = cab.name.lower()
            if not (low.endswith(".cab") and (low.startswith("sp") or low == "driver.cab")):
                continue
            r = subprocess.run(["cabextract", "-l", str(cab)], capture_output=True, text=True)
            if r.returncode != 0:
                continue
            hits = [m.group(1) for line in r.stdout.splitlines() if (m := pat.search(line))]
            if hits:
                print(
                    f"  [xp_modern_network] WARN shadowing copy in {sub}/{cab.name}: "
                    f"{', '.join(sorted(set(hits)))}"
                )


def _fallback_ensure_oempreinstall_yes(winnt_sif: Path) -> bool:
    txt = read_text_auto(winnt_sif)
    if re.search(r"(?im)^\s*OemPreinstall\s*=\s*Yes\s*$", txt):
        return False
    if re.search(r"(?im)^\s*OemPreinstall\s*=", txt):
        new_txt = re.sub(r"(?im)^(\s*OemPreinstall\s*=\s*).*$", r"\1Yes", txt, count=1)
    elif re.search(r"(?im)^\s*\[Unattended\]\s*$", txt):
        new_txt = re.sub(r"(?im)^(\s*\[Unattended\]\s*)$", r"\1\r\nOemPreinstall=Yes", txt, count=1)
    else:
        new_txt = txt.rstrip() + "\r\n\r\n[Unattended]\r\nOemPreinstall=Yes\r\n"
    winnt_sif.write_bytes(new_txt.replace("\r\n", "\n").replace("\n", "\r\n").encode("cp1252", errors="replace"))
    return True


def _fallback_ensure_guirunonce_cmd(winnt_sif: Path, cmd: str) -> str:
    txt = read_text_auto(winnt_sif)
    if cmd.lower() in txt.lower():
        return "already-present"
    m = re.search(r"(?im)^\s*\[GuiRunOnce\]\s*$", txt)
    entry = f'"{cmd}"'
    if m:
        insert_pos = m.end()
        new_txt = txt[:insert_pos] + "\r\n" + entry + txt[insert_pos:]
        status = "appended-to-existing"
    else:
        new_txt = txt.rstrip() + f"\r\n\r\n[GuiRunOnce]\r\n{entry}\r\n"
        status = "created-section"
    winnt_sif.write_bytes(new_txt.replace("\r\n", "\n").replace("\n", "\r\n").encode("cp1252", errors="replace"))
    return status


def stage_localca_bootstrap(build_dir: Path, clc_exe: Path) -> None:
    oem_xpmn = build_dir / "$OEM$" / "$$" / "System32" / "XPMN"
    oem_xpmn.mkdir(parents=True, exist_ok=True)
    shutil.copy2(clc_exe, oem_xpmn / "CreateLocalCertificate.exe")

    init_cmd = build_dir / "$OEM$" / "$$" / "System32" / "XPMNINIT.CMD"
    lines = [
        "@echo off",
        "setlocal",
        r'set "XPMN_DIR=%SystemRoot%\System32\XPMN"',
        r'if not exist "%XPMN_DIR%\CreateLocalCertificate.exe" exit /b 0',
        r'if exist "%SystemRoot%\System32\schannel-localca.bin" (',
        r'  if not exist "%SystemRoot%\SysWOW64" exit /b 0',
        r'  if exist "%SystemRoot%\SysWOW64\schannel-localca.bin" exit /b 0',
        r'  copy /y "%SystemRoot%\System32\schannel-localca.bin" "%SystemRoot%\SysWOW64\schannel-localca.bin" > NUL',
        "  exit /b 0",
        ")",
        r'pushd "%XPMN_DIR%"',
        r'CreateLocalCertificate.exe < NUL > "%XPMN_DIR%\init.log" 2>&1',
        'set "RC=%ERRORLEVEL%"',
        "popd",
        r'if exist "%XPMN_DIR%\schannel-localca.bin" (',
        r'  copy /y "%XPMN_DIR%\schannel-localca.bin" "%SystemRoot%\System32\schannel-localca.bin" > NUL',
        r'  if exist "%SystemRoot%\SysWOW64" (',
        r'    copy /y "%XPMN_DIR%\schannel-localca.bin" "%SystemRoot%\SysWOW64\schannel-localca.bin" > NUL',
        "  )",
        ")",
        "exit /b %RC%",
        "",
    ]
    init_cmd.write_bytes("\r\n".join(lines).encode("ascii"))

    winnt_sif = build_dir / "AMD64" / "WINNT.SIF"
    if not winnt_sif.is_file():
        print("  [xp_modern_network] WARN AMD64/WINNT.SIF not found; run XPMNINIT.CMD manually after first boot.")
        return

    cmd_str = r"cmd.exe /c %SystemRoot%\System32\XPMNINIT.CMD"
    harden_py = Path(__file__).resolve().parent / "harden_os.py"
    if harden_py.is_file():
        spec = importlib.util.spec_from_file_location("harden_os_helpers", harden_py)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        flipped_oem = mod.ensure_oempreinstall_yes(winnt_sif, False)
        gro_status = mod.ensure_guirunonce_cmd(winnt_sif, cmd_str, False)
    else:
        flipped_oem = _fallback_ensure_oempreinstall_yes(winnt_sif)
        gro_status = _fallback_ensure_guirunonce_cmd(winnt_sif, cmd_str)

    print(
        f"  [xp_modern_network] GuiRunOnce script: {init_cmd} "
        f"(OemPreinstall flipped={flipped_oem}, GuiRunOnce={gro_status})"
    )


def apply_xp_modern_network(
    build_dir: Path,
    xpmn_dir: Path,
    *,
    wolfssl_ref: str = DEFAULT_WOLFSSL_REF,
    no_update: bool = False,
) -> None:
    arts = compile_xp_modern_network(
        xpmn_dir,
        wolfssl_ref=wolfssl_ref,
        no_update=no_update,
        require_cab_tools=True,
    )

    amd64_dir = build_dir / "AMD64"
    i386_dir = build_dir / "I386"
    orig_dir = build_dir / "$OEM$" / "$$" / "System32" / "XPMN" / "orig"

    x64_target = find_staged_target(amd64_dir, AMD64_CANDIDATES)
    if x64_target is None:
        raise RuntimeError(
            f"[xp_modern_network] Could not find AMD64 schannel target ({', '.join(AMD64_CANDIDATES)}) in {amd64_dir}"
        )
    res64 = replace_staged_dll(
        x64_target,
        arts["x64_dll"],
        MACHINE_AMD64,
        backup_dest=orig_dir / "x64" / "schannel.dll",
    )
    print(f"  [xp_modern_network] Replaced 64-bit: {res64}")

    txtsetup_hits = find_txtsetup_schannel_candidates(amd64_dir / "TXTSETUP.SIF")
    wow_candidates = txtsetup_hits + [n for n in WOW64_BASE_CANDIDATES if n not in txtsetup_hits]
    x86_target = find_staged_target(i386_dir, wow_candidates)
    if x86_target is not None:
        res86 = replace_staged_dll(
            x86_target,
            arts["x86_dll"],
            MACHINE_I386,
            backup_dest=orig_dir / "x86" / "schannel.dll",
        )
        print(f"  [xp_modern_network] Replaced 32-bit WoW64: {res86}")
    else:
        print(
            f"  [xp_modern_network] WARN No WoW64 schannel target found in I386/ "
            f"(checked: {', '.join(wow_candidates)})."
        )

    warn_shadowing_cabs(build_dir)
    stage_localca_bootstrap(build_dir, arts["clc_exe"])
    print("[xp_modern_network] Complete (originals saved in $OEM$/$$/System32/XPMN/orig/).")


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser(description="Build/cache XPModernNetwork (TLS 1.3 schannel.dll).")
    ap.add_argument("--dir", default="XPModernNetwork", help="Cache directory (default: XPModernNetwork)")
    ap.add_argument("--wolfssl-ref", default=DEFAULT_WOLFSSL_REF, help="wolfSSL tag/branch/commit")
    ap.add_argument("--no-update", action="store_true", help="Reuse existing git clones without fetching/pulling")
    ap.add_argument("--compile-only", action="store_true", help="Clone/update and compile without touching an ISO")
    ns = ap.parse_args()
    if ns.compile_only:
        compile_xp_modern_network(
            Path(ns.dir),
            wolfssl_ref=ns.wolfssl_ref,
            no_update=ns.no_update,
            require_cab_tools=False,
        )
    else:
        ap.error("Pass --compile-only when running standalone, or use build.py --xp-modern-network.")
