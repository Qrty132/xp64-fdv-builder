#!/usr/bin/env python3
"""Final offline PE32/PE32+ resource & Windows NT Workstation branding stage.

Permanently patches staged binaries in AMD64/ and I386/ (WoW64 W-prefixed),
updates NTOSKRNL/NTKRNLMP bootscreen (BI_RLE4 compressed) + 16-color kernel
palette in place, sweeps XP x64 branding banners in MSGINA/WINBRAND matched
by bit-depth, brands Text-Mode Setup (USETUP.EXE + TXTSETUP.SIF), and sets
1999 Windows NT Workstation 5.2 x64 text branding with zero runtime installer.
"""

from __future__ import annotations

import array
import concurrent.futures
import os
import re
import struct
import subprocess
import sys
import tempfile
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

# ---------------------------------------------------------------------------
# Resource Type Constants
# ---------------------------------------------------------------------------
RT_BITMAP = 2
RT_ICON = 3
RT_STRING = 6
RT_MESSAGETABLE = 11
RT_GROUP_ICON = 14

TYPE_MAP: dict[str, int | str] = {
    "BITMAP": RT_BITMAP,
    "ICON": RT_ICON,
    "STRING": RT_STRING,
    "ICONGROUP": RT_GROUP_ICON,
    "AVI": "AVI",
}

# Custom untracked files intentionally placed in eXPerience2K/
# (Excludes thumbs.db, 35.ico.old, filtypes.dll, desk/122.bmp, and W2K ntoskrnl 2/3/5/7/201.bmp)
CUSTOM_OPERATIONS: list[tuple[str, int | str, int, str]] = [
    ("explorer.exe", RT_BITMAP, 143, "eXPerience2K/explorer/143.bmp"),
    ("msgina.dll", RT_BITMAP, 117, "eXPerience2K/msgina/117.bmp"),
    ("shell32.dll", RT_BITMAP, 137, "eXPerience2K/shell32/137.bmp"),
    ("themeui.dll", RT_BITMAP, 122, "eXPerience2K/themeui/bitmap122.bmp"),
    ("themeui.dll", RT_BITMAP, 126, "eXPerience2K/themeui/126.bmp"),
    ("themeui.dll", RT_GROUP_ICON, 701, "eXPerience2K/themeui/701.ico"),
    ("rundll32.exe", RT_GROUP_ICON, 100, "eXPerience2K/rundll32/100.ico"),
    ("ahui.exe", RT_GROUP_ICON, 2006, "eXPerience2K/ahui/2006.ico"),
    ("cards.dll", RT_BITMAP, 54, "eXPerience2K/cards/54.bmp"),
    ("cards.dll", RT_BITMAP, 55, "eXPerience2K/cards/55.bmp"),
    ("cards.dll", RT_BITMAP, 56, "eXPerience2K/cards/56.bmp"),
    ("cards.dll", RT_BITMAP, 57, "eXPerience2K/cards/57.bmp"),
    ("cards.dll", RT_BITMAP, 58, "eXPerience2K/cards/58.bmp"),
    ("cards.dll", RT_BITMAP, 59, "eXPerience2K/cards/59.bmp"),
    ("cards.dll", RT_BITMAP, 60, "eXPerience2K/cards/60.bmp"),
    ("cards.dll", RT_BITMAP, 61, "eXPerience2K/cards/61.bmp"),
    ("cards.dll", RT_BITMAP, 62, "eXPerience2K/cards/62.bmp"),
    ("cards.dll", RT_BITMAP, 63, "eXPerience2K/cards/63.bmp"),
    ("cards.dll", RT_BITMAP, 64, "eXPerience2K/cards/64.bmp"),
    ("cards.dll", RT_BITMAP, 65, "eXPerience2K/cards/65.bmp"),
    ("rasdlg.dll", RT_GROUP_ICON, 562, "eXPerience2K/rasdlg/562.ico"),
    ("wab32res.dll", RT_GROUP_ICON, 1911, "eXPerience2K/wab32res/1911.ico"),
]

# 1999 Microsoft Windows NT Workstation 5.2 x64 string overrides
# (Applied in memory without mutating NT5-resources/ on disk)
STRING_OVERRIDES: dict[str, dict[int, str]] = {
    "sysdm.cpl": {
        180: "Microsoft Windows NT",
        181: "Microsoft Windows NT",
        182: "5.02.3790",
        195: "Version 5.2",
    },
    "syssetup.dll": {
        1: "Windows NT Workstation Setup",
        3: "Windows NT Workstation Upgrade",
        77: "This wizard installs Windows NT on your computer.  The wizard needs to gather some information about you and your computer to set up Windows NT properly.",
        1182: "Windows NT Workstation Setup",
        1183: "Windows NT Workstation Upgrade",
    },
    "ws03res.dll": {
        4604: "Microsoft(R) Windows(R) NT Workstation x64 Edition",
        4605: "Microsoft(R) Windows(R) NT Server Enterprise x64 Edition",
        4606: "Microsoft(R) Windows(R) NT Server Datacenter x64 Edition",
        4607: "Microsoft(R) Windows(R) NT Workstation x64 Edition",
        13812: "Workstation x64 Edition",
        13813: "Workstation x64 Edition",
        13814: "Standard x64 Edition",
        13815: "Enterprise x64 Edition",
        13816: "Datacenter x64 Edition",
        13851: "Windows NT",
    },
    "explorer.exe": {
        821: "Take a tour of Windows NT",
    },
}

# NT 5.2 XP/2003 Pro hardcoded 16-color VGA boot palette prefix (BGRA)
NT52_BOOT_PALETTE_PREFIX = bytes.fromhex("00000000 151a2000 46464600")


# ---------------------------------------------------------------------------
# Pure-Python PE32 / PE32+ Checksum & Resource Tree Patcher
# ---------------------------------------------------------------------------
@dataclass
class Section:
    index: int
    header_off: int
    name: bytes
    vsz: int
    va: int
    rsz: int
    raw: int
    chars: int


def _align(val: int, boundary: int) -> int:
    if boundary <= 1:
        return val
    return (val + boundary - 1) & ~(boundary - 1)


def compute_pe_checksum(buf: bytes | bytearray, checksum_off: int) -> int:
    """Compute exact Windows MapFileAndCheckSum (16-bit carry-folded sum + len)."""
    n = len(buf)
    work = bytearray(buf)
    work[checksum_off : checksum_off + 4] = b"\x00\x00\x00\x00"
    if len(work) & 1:
        work.append(0)
    words = array.array("H")
    words.frombytes(work)
    if sys.byteorder != "little":
        words.byteswap()
    total = sum(words)
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (total + n) & 0xFFFFFFFF


class PEImage:
    """Minimal, spec-compliant PE32/PE32+ resource editor."""

    def __init__(self, data: bytes):
        if len(data) < 0x100 or data[:2] != b"MZ":
            raise ValueError("Not a valid MZ/PE binary")
        self.data = bytearray(data)
        self.pe_off = struct.unpack_from("<I", self.data, 0x3C)[0]
        if self.data[self.pe_off : self.pe_off + 4] != b"PE\x00\x00":
            raise ValueError("Invalid PE signature")

        self.nsec = struct.unpack_from("<H", self.data, self.pe_off + 6)[0]
        self.opt_sz = struct.unpack_from("<H", self.data, self.pe_off + 20)[0]
        self.opt_off = self.pe_off + 24
        self.magic = struct.unpack_from("<H", self.data, self.opt_off)[0]
        if self.magic not in (0x10B, 0x20B):
            raise ValueError(f"Unsupported PE OptionalHeader magic: 0x{self.magic:x}")

        self.sec_align = struct.unpack_from("<I", self.data, self.opt_off + 32)[0]
        self.file_align = struct.unpack_from("<I", self.data, self.opt_off + 36)[0]
        self.size_of_image_off = self.opt_off + 56
        self.size_of_headers = struct.unpack_from("<I", self.data, self.opt_off + 60)[0]
        self.checksum_off = self.opt_off + 64

        self.dd_off = self.opt_off + (112 if self.magic == 0x20B else 96)
        self.num_dd = struct.unpack_from("<I", self.data, self.dd_off - 4)[0]
        self.sec_table_off = self.opt_off + self.opt_sz

        self.sections: list[Section] = []
        for i in range(self.nsec):
            o = self.sec_table_off + i * 40
            name = bytes(self.data[o : o + 8])
            vsz, va, rsz, raw = struct.unpack_from("<IIII", self.data, o + 8)
            chars = struct.unpack_from("<I", self.data, o + 36)[0]
            self.sections.append(Section(i, o, name, vsz, va, rsz, raw, chars))

        self.rsrc_rva, self.rsrc_sz = (
            struct.unpack_from("<II", self.data, self.dd_off + 16)
            if self.num_dd > 2
            else (0, 0)
        )
        # tree[type_key][name_key][lang_id] = (bytes, codepage)
        self.rsrc: dict[int | str, dict[int | str, dict[int, tuple[bytes, int]]]] = {}
        if self.rsrc_rva and self.rsrc_sz:
            self._parse_rsrc()

    def rva_to_raw(self, rva: int) -> int:
        for s in self.sections:
            span = max(s.vsz, s.rsz)
            if s.va <= rva < s.va + span:
                return s.raw + (rva - s.va)
        raise ValueError(f"RVA 0x{rva:x} not mapped to any section")

    def _find_rsrc_section(self) -> Section | None:
        if not self.rsrc_rva:
            return None
        for s in self.sections:
            span = max(s.vsz, s.rsz)
            if s.va <= self.rsrc_rva < s.va + span:
                return s
        return None

    def _parse_rsrc(self) -> None:
        base = self.rva_to_raw(self.rsrc_rva)
        data = self.data

        def read_ustr(rel: int) -> str:
            off = base + rel
            n = struct.unpack_from("<H", data, off)[0]
            return bytes(data[off + 2 : off + 2 + n * 2]).decode("utf-16le", "replace")

        def walk_dir(rel: int) -> list[tuple[int | str, bool, int]]:
            off = base + rel
            n_named, n_id = struct.unpack_from("<HH", data, off + 12)
            out = []
            for idx in range(n_named + n_id):
                k, v = struct.unpack_from("<II", data, off + 16 + idx * 8)
                key: int | str = read_ustr(k & 0x7FFFFFFF) if (k & 0x80000000) else k
                out.append((key, bool(v & 0x80000000), v & 0x7FFFFFFF))
            return out

        for tkey, is_d1, toff in walk_dir(0):
            if not is_d1:
                continue
            tdict = self.rsrc.setdefault(tkey, {})
            for rkey, is_d2, roff in walk_dir(toff):
                if not is_d2:
                    continue
                ldict = tdict.setdefault(rkey, {})
                for lkey, is_d3, loff in walk_dir(roff):
                    if is_d3 or not isinstance(lkey, int):
                        continue
                    d_rva, d_sz, cp, _ = struct.unpack_from("<IIII", data, base + loff)
                    f_off = self.rva_to_raw(d_rva)
                    ldict[lkey] = (bytes(data[f_off : f_off + d_sz]), cp)

    def default_lang(self, rtype: int | str, rkey: int | str) -> int:
        existing = self.rsrc.get(rtype, {}).get(rkey)
        if existing:
            return next(iter(existing.keys()))
        counts: dict[int, int] = defaultdict(int)
        for langs in self.rsrc.get(rtype, {}).values():
            for lid in langs:
                counts[lid] += 1
        if not counts:
            for tmap in self.rsrc.values():
                for langs in tmap.values():
                    for lid in langs:
                        counts[lid] += 1
        return max(counts, key=counts.get) if counts else 1033

    def resolve_rkey(self, rtype: int | str, rkey: int | str) -> int | str:
        """Match existing PE resource keys case-insensitively and across int/'str' (e.g. '0' vs 0)."""
        tmap = self.rsrc.get(rtype)
        if not tmap or rkey in tmap:
            return rkey
        if isinstance(rkey, str):
            up = rkey.upper()
            for k in tmap:
                if isinstance(k, str) and k.upper() == up:
                    return k
            if rkey.isdigit() and int(rkey) in tmap:
                return int(rkey)
        elif isinstance(rkey, int):
            sk = str(rkey)
            if sk in tmap:
                return sk
        return rkey

    def set_resource(self, rtype: int | str, rkey: int | str, blob: bytes, lang: int | None = None) -> None:
        rkey = self.resolve_rkey(rtype, rkey)
        tmap = self.rsrc.setdefault(rtype, {})
        existing = tmap.get(rkey)
        if existing:
            if lang is not None and lang in existing:
                cp = existing[lang][1]
                existing[lang] = (blob, cp)
            else:
                first_lang, (_, cp) = next(iter(existing.items()))
                tmap[rkey] = {first_lang: (blob, cp)}
        else:
            use_lang = lang if lang is not None else self.default_lang(rtype, rkey)
            tmap[rkey] = {use_lang: (blob, 0)}

    def set_bitmap(self, bmp_id: int | str, bmp_file_bytes: bytes) -> None:
        if len(bmp_file_bytes) < 54 or bmp_file_bytes[:2] != b"BM":
            raise ValueError(f"Invalid BMP file for BITMAP {bmp_id}")
        self.set_resource(RT_BITMAP, bmp_id, bmp_file_bytes[14:])

    def set_icongroup(self, group_id: int | str, ico_bytes: bytes) -> None:
        if len(ico_bytes) < 6:
            raise ValueError(f"ICO too short for ICONGROUP {group_id}")
        reserved, itype, count = struct.unpack_from("<HHH", ico_bytes, 0)
        if reserved != 0 or itype != 1 or count == 0:
            raise ValueError(f"Invalid ICO header for ICONGROUP {group_id}")

        group_id = self.resolve_rkey(RT_GROUP_ICON, group_id)
        groups = self.rsrc.setdefault(RT_GROUP_ICON, {})
        icons = self.rsrc.setdefault(RT_ICON, {})

        def group_icon_ids(raw_grp: bytes) -> list[int]:
            if len(raw_grp) < 6:
                return []
            _, _, cnt = struct.unpack_from("<HHH", raw_grp, 0)
            ids = []
            for i in range(cnt):
                off = 6 + i * 14
                if off + 14 <= len(raw_grp):
                    ids.append(struct.unpack_from("<H", raw_grp, off + 12)[0])
            return ids

        other_used: set[int] = set()
        for gid, langs in groups.items():
            if gid == group_id:
                continue
            for raw_grp, _ in langs.values():
                other_used.update(group_icon_ids(raw_grp))

        old_ids: list[int] = []
        if group_id in groups:
            for raw_grp, _ in groups[group_id].values():
                old_ids.extend(group_icon_ids(raw_grp))

        for oid in old_ids:
            if oid not in other_used and oid in icons:
                del icons[oid]

        lang = self.default_lang(RT_GROUP_ICON, group_id)
        used_now = set(k for k in icons.keys() if isinstance(k, int))
        next_id = 1

        grp_out = bytearray(struct.pack("<HHH", 0, 1, count))
        for i in range(count):
            eoff = 6 + i * 16
            bw, bh, bcc, bres, planes, bitcount, size, imgoff = struct.unpack_from("<BBBBHHII", ico_bytes, eoff)
            img = ico_bytes[imgoff : imgoff + size]
            if len(img) != size or size == 0:
                raise ValueError(f"Truncated ICO frame {i} for ICONGROUP {group_id}")
            if (planes == 0 or bitcount == 0) and len(img) >= 16 and not img.startswith(b"\x89PNG"):
                hdr_sz = struct.unpack_from("<I", img, 0)[0]
                if hdr_sz >= 40:
                    dib_planes, dib_bpp = struct.unpack_from("<HH", img, 12)
                    if planes == 0:
                        planes = dib_planes or 1
                    if bitcount == 0:
                        bitcount = dib_bpp
            while next_id in used_now:
                next_id += 1
            icon_id = next_id
            used_now.add(icon_id)
            next_id += 1
            icons[icon_id] = {lang: (img, 0)}
            grp_out.extend(struct.pack("<BBBBHHIH", bw, bh, bcc, bres, planes, bitcount, size, icon_id))

        self.set_resource(RT_GROUP_ICON, group_id, bytes(grp_out), lang=lang)

    def set_string(self, string_id: int, text: str) -> None:
        block_id = (string_id // 16) + 1
        slot = string_id % 16
        smap = self.rsrc.setdefault(RT_STRING, {})

        lang = self.default_lang(RT_STRING, block_id)
        cp = 0
        slots = [""] * 16
        had_null = False

        if block_id in smap:
            lang, (buf, cp) = next(iter(smap[block_id].items()))
            pos = 0
            for i in range(16):
                if pos + 2 > len(buf):
                    break
                n = struct.unpack_from("<H", buf, pos)[0]
                pos += 2
                s = buf[pos : pos + n * 2].decode("utf-16le", "replace")
                pos += n * 2
                slots[i] = s
            if slots[slot].endswith("\x00"):
                had_null = True

        new_val = text
        if had_null and new_val and not new_val.endswith("\x00"):
            new_val += "\x00"
        slots[slot] = new_val

        out = bytearray()
        for s in slots:
            enc = s.encode("utf-16le")
            out.extend(struct.pack("<H", len(enc) // 2))
            out.extend(enc)
        smap[block_id] = {lang: (bytes(out), cp)}

    def _serialize_rsrc(self, base_rva: int) -> bytes:
        def sort_keys(keys):
            items = list(keys)
            named = sorted((k for k in items if isinstance(k, str)), key=lambda s: s.upper())
            ids = sorted(k for k in items if isinstance(k, int))
            return named, ids

        types_named, types_ids = sort_keys(k for k, v in self.rsrc.items() if v)
        types_all = types_named + types_ids

        strings: list[str] = []
        str_seen: set[str] = set()

        def note_str(k: int | str) -> None:
            if isinstance(k, str) and k not in str_seen:
                str_seen.add(k)
                strings.append(k)

        for t in types_all:
            note_str(t)

        pos = 16 + 8 * len(types_all)
        type_dir_off: dict[int | str, int] = {}
        name_dir_off: dict[tuple[int | str, int | str], int] = {}
        type_children: dict[int | str, tuple[list[str], list[int]]] = {}
        name_children: dict[tuple[int | str, int | str], list[int]] = {}
        leaves: list[tuple[int | str, int | str, int, bytes, int]] = []

        for t in types_all:
            nn, ni = sort_keys(k for k, v in self.rsrc[t].items() if v)
            type_children[t] = (nn, ni)
            type_dir_off[t] = pos
            pos += 16 + 8 * (len(nn) + len(ni))
            for n in nn + ni:
                note_str(n)
                langs = sorted(self.rsrc[t][n].keys())
                name_children[(t, n)] = langs
                name_dir_off[(t, n)] = pos
                pos += 16 + 8 * len(langs)
                for lid in langs:
                    blob, cp = self.rsrc[t][n][lid]
                    leaves.append((t, n, lid, blob, cp))

        data_entry_off: dict[tuple[int | str, int | str, int], int] = {}
        for t, n, lid, _, _ in leaves:
            data_entry_off[(t, n, lid)] = pos
            pos += 16

        str_off: dict[str, int] = {}
        pos = _align(pos, 2)
        for s in strings:
            str_off[s] = pos
            pos += 2 + len(s.encode("utf-16le"))
            pos = _align(pos, 2)

        blob_off: dict[tuple[int | str, int | str, int], int] = {}
        for t, n, lid, blob, _ in leaves:
            pos = _align(pos, 8)
            blob_off[(t, n, lid)] = pos
            pos += len(blob)

        out = bytearray(pos)

        def write_dir(off: int, named: list[str], ids: list[int], target_fn, is_subdir: bool) -> None:
            struct.pack_into("<IIHHHH", out, off, 0, 0, 0, 0, len(named), len(ids))
            p = off + 16
            for k in named:
                tval = target_fn(k) | (0x80000000 if is_subdir else 0)
                struct.pack_into("<II", out, p, 0x80000000 | str_off[k], tval)
                p += 8
            for k in ids:
                tval = target_fn(k) | (0x80000000 if is_subdir else 0)
                struct.pack_into("<II", out, p, k, tval)
                p += 8

        write_dir(0, types_named, types_ids, lambda t: type_dir_off[t], True)
        for t in types_all:
            nn, ni = type_children[t]
            write_dir(type_dir_off[t], nn, ni, lambda n, _t=t: name_dir_off[(_t, n)], True)
            for n in nn + ni:
                langs = name_children[(t, n)]
                write_dir(name_dir_off[(t, n)], [], langs, lambda l, _t=t, _n=n: data_entry_off[(_t, _n, l)], False)

        for s in strings:
            enc = s.encode("utf-16le")
            o = str_off[s]
            struct.pack_into("<H", out, o, len(enc) // 2)
            out[o + 2 : o + 2 + len(enc)] = enc

        for t, n, lid, blob, cp in leaves:
            bo = blob_off[(t, n, lid)]
            struct.pack_into("<IIII", out, data_entry_off[(t, n, lid)], base_rva + bo, len(blob), cp, 0)
            out[bo : bo + len(blob)] = blob

        return bytes(out)

    def _strip_trailing_cert(self) -> None:
        if self.num_dd <= 4:
            return
        cert_off, cert_sz = struct.unpack_from("<II", self.data, self.dd_off + 32)
        if cert_off and cert_sz:
            if cert_off + cert_sz == len(self.data):
                del self.data[cert_off:]
            struct.pack_into("<II", self.data, self.dd_off + 32, 0, 0)

    def save_bytes(self, require_in_place: bool = False) -> bytes:
        self._strip_trailing_cert()
        rsec = self._find_rsrc_section()
        is_dedicated = rsec is not None and rsec.va == self.rsrc_rva

        # Case A: Fits in-place inside existing dedicated .rsrc section
        if is_dedicated:
            rsrc_blob = self._serialize_rsrc(rsec.va)
            new_vsz = max(rsec.vsz, len(rsrc_blob))
            fits_va = (
                rsec.index == len(self.sections) - 1
                or rsec.va + _align(new_vsz, self.sec_align) == self.sections[rsec.index + 1].va
            )
            if len(rsrc_blob) <= rsec.rsz and fits_va:
                self.data[rsec.raw : rsec.raw + len(rsrc_blob)] = rsrc_blob
                pad = rsec.rsz - len(rsrc_blob)
                if pad:
                    self.data[rsec.raw + len(rsrc_blob) : rsec.raw + rsec.rsz] = b"\x00" * pad
                struct.pack_into("<I", self.data, rsec.header_off + 8, new_vsz)
                struct.pack_into("<II", self.data, self.dd_off + 16, rsec.va, len(rsrc_blob))
                if rsec.index == len(self.sections) - 1:
                    new_img_sz = _align(rsec.va + new_vsz, self.sec_align)
                    struct.pack_into("<I", self.data, self.size_of_image_off, new_img_sz)
                return self._finalize()

            if not require_in_place:
                # Case B1: .rsrc is the last section -> grow cleanly at EOF
                is_last = (rsec.index == len(self.sections) - 1) and (
                    rsec.raw + rsec.rsz == max(s.raw + s.rsz for s in self.sections)
                )
                if is_last and (
                    len(self.data) == rsec.raw + rsec.rsz
                    or all(b == 0 for b in self.data[rsec.raw + rsec.rsz :])
                ):
                    new_rsz = _align(len(rsrc_blob), self.file_align)
                    padded = rsrc_blob + b"\x00" * (new_rsz - len(rsrc_blob))
                    self.data[rsec.raw :] = padded
                    struct.pack_into("<I", self.data, rsec.header_off + 8, len(rsrc_blob))
                    struct.pack_into("<I", self.data, rsec.header_off + 16, new_rsz)
                    struct.pack_into("<II", self.data, self.dd_off + 16, rsec.va, len(rsrc_blob))
                    new_img_sz = _align(rsec.va + len(rsrc_blob), self.sec_align)
                    struct.pack_into("<I", self.data, self.size_of_image_off, new_img_sz)
                    return self._finalize()

                # Case B2: .rsrc is immediately followed ONLY by .reloc -> grow .rsrc & shift .reloc
                if rsec.index == len(self.sections) - 2:
                    last = self.sections[-1]
                    reloc_rva, reloc_sz = (
                        struct.unpack_from("<II", self.data, self.dd_off + 40)
                        if self.num_dd > 5
                        else (0, 0)
                    )
                    tail_clean = (
                        len(self.data) == last.raw + last.rsz
                        or all(b == 0 for b in self.data[last.raw + last.rsz :])
                    )
                    other_dd_in_last = False
                    last_end_va = last.va + max(last.vsz, last.rsz)
                    for dd_idx in range(min(self.num_dd, 16)):
                        if dd_idx in (2, 4, 5):
                            continue
                        drva, dsz = struct.unpack_from("<II", self.data, self.dd_off + dd_idx * 8)
                        if drva and last.va <= drva < last_end_va:
                            other_dd_in_last = True
                            break

                    if (
                        last.name.rstrip(b"\x00") == b".reloc"
                        and reloc_rva == last.va
                        and tail_clean
                        and not other_dd_in_last
                        and rsec.raw + rsec.rsz <= last.raw
                    ):
                        reloc_bytes = bytes(self.data[last.raw : last.raw + last.rsz])
                        new_rsrc_rsz = _align(len(rsrc_blob), self.file_align)
                        new_reloc_va = _align(rsec.va + len(rsrc_blob), self.sec_align)
                        new_reloc_raw = rsec.raw + new_rsrc_rsz
                        padded_rsrc = rsrc_blob + b"\x00" * (new_rsrc_rsz - len(rsrc_blob))
                        self.data[rsec.raw :] = padded_rsrc + reloc_bytes

                        struct.pack_into("<I", self.data, rsec.header_off + 8, len(rsrc_blob))
                        struct.pack_into("<I", self.data, rsec.header_off + 16, new_rsrc_rsz)
                        struct.pack_into("<II", self.data, self.dd_off + 16, rsec.va, len(rsrc_blob))

                        struct.pack_into("<I", self.data, last.header_off + 12, new_reloc_va)
                        struct.pack_into("<I", self.data, last.header_off + 20, new_reloc_raw)
                        struct.pack_into("<II", self.data, self.dd_off + 40, new_reloc_va, reloc_sz)

                        new_img_sz = _align(new_reloc_va + (last.vsz if last.vsz else last.rsz), self.sec_align)
                        struct.pack_into("<I", self.data, self.size_of_image_off, new_img_sz)
                        return self._finalize()

        if require_in_place:
            raise RuntimeError(
                f"Rebuilt .rsrc ({len(rsrc_blob) if is_dedicated else 0} B) exceeded in-place section size "
                f"({rsec.rsz if rsec else 0} B)"
            )

        # Case C: Append a new .rsrc2 section at EOF (zero impact on existing sections/RVAs)
        new_hdr_off = self.sec_table_off + self.nsec * 40
        first_raw = min((s.raw for s in self.sections if s.raw > 0), default=self.size_of_headers)
        if new_hdr_off + 40 > min(self.size_of_headers, first_raw):
            raise RuntimeError("Insufficient PE header slack to append .rsrc2 section")

        # If BOUND_IMPORT (DD[11]) sits in header slack after the section table,
        # clear it before writing the new section header so the NT loader uses normal IAT imports.
        if self.num_dd > 11:
            bi_rva, bi_sz = struct.unpack_from("<II", self.data, self.dd_off + 11 * 8)
            if bi_rva and bi_sz and bi_rva < new_hdr_off + 40 and (bi_rva + bi_sz) > new_hdr_off:
                struct.pack_into("<II", self.data, self.dd_off + 11 * 8, 0, 0)

        last_s = self.sections[-1]
        new_va = _align(last_s.va + (last_s.vsz if last_s.vsz else last_s.rsz), self.sec_align)
        rsrc_blob = self._serialize_rsrc(new_va)
        new_rsz = _align(len(rsrc_blob), self.file_align)
        new_raw = _align(len(self.data), self.file_align)
        if new_raw > len(self.data):
            self.data.extend(b"\x00" * (new_raw - len(self.data)))
        self.data.extend(rsrc_blob)
        self.data.extend(b"\x00" * (new_rsz - len(rsrc_blob)))

        struct.pack_into(
            "<8sIIIIIIHHI",
            self.data,
            new_hdr_off,
            b".rsrc2\x00\x00",
            len(rsrc_blob),
            new_va,
            new_rsz,
            new_raw,
            0,
            0,
            0,
            0,
            0x40000040,
        )
        struct.pack_into("<H", self.data, self.pe_off + 6, self.nsec + 1)
        struct.pack_into("<II", self.data, self.dd_off + 16, new_va, len(rsrc_blob))
        new_img_sz = _align(new_va + len(rsrc_blob), self.sec_align)
        struct.pack_into("<I", self.data, self.size_of_image_off, new_img_sz)
        return self._finalize()

    def _finalize(self) -> bytes:
        csum = compute_pe_checksum(self.data, self.checksum_off)
        struct.pack_into("<I", self.data, self.checksum_off, csum)
        return bytes(self.data)


# ---------------------------------------------------------------------------
# Helpers: Script Parsing, BI_RLE4 Codec, Kernel Bootscreen, Banner Sweep
# ---------------------------------------------------------------------------
def parse_script_operations(payload_dir: Path) -> dict[str, list[tuple[int | str, int | str, Path]]]:
    """Parse all NT5-resources/scripts/*.txt files."""
    ops: dict[str, list[tuple[int | str, int | str, Path]]] = defaultdict(list)
    scripts_dir = payload_dir / "scripts"
    pat = re.compile(r'^-addoverwrite\s+"?([^",]+)"?\s*,\s*([^,\s]+)\s*,\s*([^,\s]+)', re.I)

    for sf in sorted(scripts_dir.glob("*.txt")):
        bin_name = sf.name[:-4].lower()
        for raw_ln in sf.read_text(encoding="utf-8", errors="replace").splitlines():
            ln = raw_ln.strip()
            if not ln or ln.startswith((";", "[")):
                continue
            m = pat.match(ln)
            if not m:
                continue
            rel_path = m.group(1).strip().replace("\\", "/")
            rtype_str = m.group(2).strip().upper()
            rid_str = m.group(3).strip()
            rtype: int | str = TYPE_MAP.get(rtype_str, rtype_str)
            rid: int | str = int(rid_str) if rid_str.isdigit() else rid_str
            src = payload_dir / rel_path
            if src.exists():
                ops[bin_name].append((rtype, rid, src))

    for bin_name, rtype, rid, rel_path in CUSTOM_OPERATIONS:
        src = payload_dir / rel_path
        if src.exists():
            ops[bin_name.lower()].append((rtype, rid, src))

    return ops


def read_dib_dims(dib: bytes) -> tuple[int, int, int] | None:
    if len(dib) < 16:
        return None
    w, h, _, bpp = struct.unpack_from("<iiHH", dib, 4)
    return (w, abs(h), bpp)


def decode_rle4_stream(rle: bytes | bytearray, w: int, h: int) -> list[list[int]]:
    """Decode a Windows BI_RLE4 stream into bottom-up scanlines of 4-bit indices."""
    rows = [[0] * w for _ in range(h)]
    x = 0
    y = 0
    p = 0
    n = len(rle)
    while p + 1 < n:
        count = rle[p]
        val = rle[p + 1]
        p += 2
        if count > 0:
            hi = (val >> 4) & 0x0F
            lo = val & 0x0F
            for k in range(count):
                if 0 <= y < h and 0 <= x < w:
                    rows[y][x] = hi if (k & 1) == 0 else lo
                x += 1
        else:
            if val == 0:
                x = 0
                y += 1
            elif val == 1:
                break
            elif val == 2:
                dx, dy = rle[p], rle[p + 1]
                p += 2
                x += dx
                y += dy
            else:
                packed_len = (val + 1) // 2
                for k in range(val):
                    byte = rle[p + (k >> 1)]
                    pix = (byte >> 4) if (k & 1) == 0 else (byte & 0x0F)
                    if 0 <= y < h and 0 <= x < w:
                        rows[y][x] = pix
                    x += 1
                p += packed_len + (packed_len & 1)
    return rows


def encode_rle4_dib(dib_4bpp_uncomp: bytes, zero_palette: bool = True) -> bytes:
    """Losslessly compress a 4bpp BI_RGB DIB into BI_RLE4 (compression=2) for BOOTVID.DLL."""
    hdr_sz, w, h, _, bpp, comp = struct.unpack_from("<IiiHHI", dib_4bpp_uncomp, 0)
    if hdr_sz < 40 or bpp != 4 or comp != 0:
        raise ValueError(f"Expected uncompressed 4bpp DIB, got hdr={hdr_sz} bpp={bpp} comp={comp}")
    abs_h = abs(h)
    top_down = h < 0
    pix_off = hdr_sz + 64
    stride = ((w + 1) // 2 + 3) & ~3

    rows: list[list[int]] = []
    for r in range(abs_h):
        src_r = (abs_h - 1 - r) if top_down else r
        base = pix_off + src_r * stride
        row = [0] * w
        for x in range(w):
            b = dib_4bpp_uncomp[base + (x >> 1)]
            row[x] = (b >> 4) if (x & 1) == 0 else (b & 0x0F)
        rows.append(row)

    rle = bytearray()
    for row in rows:
        i = 0
        while i < w:
            c0 = row[i]
            c1 = row[i + 1] if i + 1 < w else c0
            run = 1
            while i + run < w and run < 255:
                if row[i + run] != (c0 if (run & 1) == 0 else c1):
                    break
                run += 1

            if run >= 3 or i + run == w:
                rle.append(run)
                rle.append((c0 << 4) | c1)
                i += run
                continue

            lit_start = i
            while i < w and (i - lit_start) < 255:
                lc0 = row[i]
                lc1 = row[i + 1] if i + 1 < w else lc0
                lrun = 1
                while i + lrun < w and lrun < 4:
                    if row[i + lrun] != (lc0 if (lrun & 1) == 0 else lc1):
                        break
                    lrun += 1
                if lrun >= 4:
                    break
                i += 1

            lit = row[lit_start:i]
            n = len(lit)
            if n >= 3:
                rle.append(0)
                rle.append(n)
                packed_len = (n + 1) // 2
                for j in range(0, n, 2):
                    hi = lit[j]
                    lo = lit[j + 1] if j + 1 < n else 0
                    rle.append((hi << 4) | lo)
                if packed_len & 1:
                    rle.append(0)
            elif n == 2:
                rle.append(2)
                rle.append((lit[0] << 4) | lit[1])
            elif n == 1:
                rle.append(1)
                rle.append(lit[0] << 4)
        rle.extend(b"\x00\x00")
    rle.extend(b"\x00\x01")

    if decode_rle4_stream(rle, w, abs_h) != rows:
        raise RuntimeError("BI_RLE4 lossless round-trip verification failed")

    pal64 = (b"\x00" * 64) if zero_palette else dib_4bpp_uncomp[hdr_sz : hdr_sz + 64]
    new_hdr = struct.pack("<IiiHHIIiiII", 40, w, abs_h, 1, 4, 2, len(rle), 0, 0, 0, 0)
    return new_hdr + pal64 + bytes(rle)


def make_4bpp_dib(width: int, height: int, pixels_top_down: list[list[int]], palette_64: bytes) -> bytes:
    """Build a valid uncompressed 4bpp DIB (without 14-byte BITMAPFILEHEADER)."""
    stride = ((width + 1) // 2 + 3) & ~3
    img = bytearray(stride * height)
    for y_top, row in enumerate(pixels_top_down):
        y_bot = height - 1 - y_top
        base = y_bot * stride
        for x in range(width):
            idx = row[x] & 0x0F
            if (x & 1) == 0:
                img[base + (x >> 1)] |= idx << 4
            else:
                img[base + (x >> 1)] |= idx
    hdr = struct.pack("<IiiHHIIiiII", 40, width, height, 1, 4, 0, len(img), 0, 0, 16, 16)
    return hdr + palette_64 + bytes(img)


def _remap_4bpp_bmp_index0(bmp: bytes) -> tuple[bytes, bytes, int]:
    """Swap palette index 0 with pixel (0,0)'s index so color 0 is the corner background (white)."""
    hdr_sz, w, h, _, bpp, comp = struct.unpack_from("<IiiHHI", bmp, 14)
    if hdr_sz != 40 or (w, abs(h), bpp) != (640, 480, 4) or comp != 0:
        raise ValueError(f"Expected uncompressed 640x480@4bpp BMP, got {w}x{abs(h)}@{bpp}bpp comp={comp}")
    stride = ((w + 1) // 2 + 3) & ~3
    px_off = 14 + hdr_sz + 64

    def get_px(buf: bytes | bytearray, x: int, yt: int) -> int:
        yb = (abs(h) - 1 - yt) if h > 0 else yt
        return (buf[px_off + yb * stride + (x >> 1)] >> (4 if (x & 1) == 0 else 0)) & 0x0F

    out = bytearray(bmp)
    idx_tl = get_px(out, 0, 0)
    if idx_tl != 0:
        p0 = bytes(out[54:58])
        pt = bytes(out[54 + idx_tl * 4 : 58 + idx_tl * 4])
        out[54:58] = pt
        out[54 + idx_tl * 4 : 58 + idx_tl * 4] = p0
        tbl = list(range(16))
        tbl[0], tbl[idx_tl] = idx_tl, 0
        lut = bytes((tbl[b >> 4] << 4) | tbl[b & 0x0F] for b in range(256))
        out[px_off : px_off + stride * abs(h)] = bytes(out[px_off : px_off + stride * abs(h)]).translate(lut)

    idx_trough = get_px(out, 350, 440)
    return bytes(out), bytes(out[54:118]), idx_trough


def _compile_hex_pattern(spec: str) -> re.Pattern[bytes]:
    """Compile a space-separated hex pattern with '??', 'eb00?', '@name', and 'je:name' tokens."""
    parts: list[bytes] = []
    for tok in spec.split():
        if tok == "??":
            parts.append(b".")
        elif tok == "eb00?":
            parts.append(b"(?:\xeb\x00)?")
        elif tok.startswith("je:"):
            name = tok[3:].encode("ascii")
            parts.append(b"(?:\x0f\x84(?P<" + name + b"_32>.{4})|\x74(?P<" + name + b"_8>.))")
        elif tok.startswith("@"):
            name = tok[1:].encode("ascii")
            parts.append(b"(?P<" + name + b">)")
        else:
            parts.append(re.escape(bytes([int(tok, 16)])))
    return re.compile(b"".join(parts), re.DOTALL)


def _patch_nt52_boot_code(data: bytearray, trough_color: int) -> str:
    """Disable fade-in, preserve palette[1], relocate marquee into W2K trough, and animate y=416..425 blue ribbon."""
    def patch_u8(off: int, old: int, new: int, label: str) -> None:
        if data[off] != old:
            raise RuntimeError(f"{label}: expected 0x{old:02x} at 0x{off:x}, got 0x{data[off]:02x}")
        data[off] = new

    def patch_u32(off: int, old: int, new: int, label: str) -> None:
        got = struct.unpack_from("<I", data, off)[0]
        if got != old:
            raise RuntimeError(f"{label}: expected 0x{old:x} at 0x{off:x}, got 0x{got:x}")
        struct.pack_into("<I", data, off, new)

    # Parse PE sections for RVA conversion and .data BSS scratch reservation
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    nsec = struct.unpack_from("<H", data, pe_off + 6)[0]
    opt_sz = struct.unpack_from("<H", data, pe_off + 20)[0]
    sec_off = pe_off + 24 + opt_sz
    secs: list[tuple[str, int, int, int, int, int]] = []
    for i in range(nsec):
        s = sec_off + i * 40
        nm = bytes(data[s : s + 8]).rstrip(b"\x00").decode("ascii", "replace")
        vs, va, rs, rp = struct.unpack_from("<IIII", data, s + 8)
        secs.append((nm, rp, rp + rs, va, vs, s))

    def raw_to_rva(raw: int) -> int:
        for _, st, en, va, _, _ in secs:
            if st <= raw < en:
                return va + (raw - st)
        raise RuntimeError(f"Raw offset 0x{raw:x} outside PE sections")

    def rva_to_raw(rva: int) -> int:
        for _, st, en, va, vs, _ in secs:
            if va <= rva < va + max(vs, en - st):
                return st + (rva - va)
        raise RuntimeError(f"RVA 0x{rva:x} outside PE sections")

    # 1. Disable 20-step fade-in & remove palette[1] black-clobbering writes
    fade_pat = _compile_hex_pattern(
        "44 8b 1d ?? ?? ?? ?? "
        "41 0f b6 cb "
        "e8 ?? ?? ?? ?? "
        "41 ff c3 "
        "c6 05 ?? ?? ?? ?? 00 "
        "41 83 fb 14 "
        "c6 05 ?? ?? ?? ?? 00 "
        "c6 05 ?? ?? ?? ?? 00 "
        "c6 05 ?? ?? ?? ?? 00 "
        "44 89 1d ?? ?? ?? ??"
    )
    fade_hits = list(fade_pat.finditer(data))
    if len(fade_hits) != 1:
        raise RuntimeError(f"Expected 1 FadePalette site, found {len(fade_hits)}")
    fs = fade_hits[0].start()
    scale_pal_rva = raw_to_rva(fs + 16) + struct.unpack_from("<i", data, fs + 12)[0]
    scale_pal_off = rva_to_raw(scale_pal_rva)
    data[fs : fs + 11] = bytes.fromhex("41bb14000000 b914000000")  # mov r11d, 0x14; mov ecx, 0x14
    data[fs + 19 : fs + 26] = b"\x90" * 7
    data[fs + 30 : fs + 51] = b"\x90" * 21

    # 2. RotBarInit: change snapshot height 9 -> 6 (keep 22x9 clear with index 0 = white)
    bar_h = 6
    bar_y = 438                  # 0x1b6 (W2K trough interior y=437..444 with 1px top/bottom margin)
    bar_bot = bar_y + bar_h - 1  # 443 = 0x1bb
    x_base = 260                 # 0x104 -> slots 2..21 = x=276..433 inside trough x=274..436
    x_s0 = x_base - 8            # 252 = 0xfc
    x_s1 = x_base                # 260 = 0x104
    x_s2 = x_base + 8            # 268 = 0x10c
    x_slot2 = x_base + 16        # 276 = 0x114
    x_slot20 = x_base + 160      # 420 = 0x1a4
    x_slot21 = x_base + 168      # 428 = 0x1ac
    max_idx = 22                 # 0x16 (20 visible slots: 2..21)

    init_tail = bytes.fromhex("448d4b09 448d4316 33d2 33c9 895c2420 e8")
    init_pos = data.find(init_tail)
    if init_pos == -1 or data.find(init_tail, init_pos + 1) != -1:
        raise RuntimeError("Could not uniquely locate RotBarInit tail")
    if data[init_pos - 5] != 0xE8:
        raise RuntimeError("Expected call VidScreenToBufferBlt before RotBarInit tail")
    vid_s2b_rva = raw_to_rva(init_pos) + struct.unpack_from("<i", data, init_pos - 4)[0]
    for delta in (0x0D, 0x33, 0x59):
        if data[init_pos - delta : init_pos - delta + 8] != bytes.fromhex("c7442420 09000000"):
            raise RuntimeError(f"Unexpected RotBarInit height instruction at -0x{delta:x}")
        data[init_pos - delta + 4] = bar_h

    # 3. RotBarUpdate switch + default 3-slice blits
    sw_pat = _compile_hex_pattern(
        "33 db 85 d2 8b ca je:c0 "
        "ff c9 c7 44 24 28 04 00 00 00 c7 44 24 20 @h0 09 00 00 00 je:c1 "
        "ff c9 44 8d 4b 06 41 b8 @y0 62 01 00 00 je:c2 "
        "83 e9 @sub14 0e je:c16 "
        "ff c9 48 8d 0d ?? ?? ?? ?? je:c17 "
        "8d 14 d5 @x0 eb 00 00 00 @call_b2s e8 ?? ?? ?? ?? "
        "8b 15 ?? ?? ?? ?? 44 8d 4b 06 48 8d 0d ?? ?? ?? ?? 8d 14 d5 @x1 f3 00 00 00 "
        "41 b8 @y1 62 01 00 00 c7 44 24 28 04 00 00 00 c7 44 24 20 @h1 09 00 00 00 e8 ?? ?? ?? ?? "
        "8b 15 ?? ?? ?? ?? 44 8d 4b 06 48 8d 0d ?? ?? ?? ?? 8d 14 d5 @x2 fb 00 00 00 "
        "41 b8 @y2 62 01 00 00 c7 44 24 28 04 00 00 00 c7 44 24 20 @h2 09 00 00 00 e8 ?? ?? ?? ?? "
        "44 8b 1d ?? ?? ?? ?? 41 83 fb 03"
    )
    sw_hits = list(sw_pat.finditer(data))
    if len(sw_hits) != 1:
        raise RuntimeError(f"Expected 1 RotBarUpdate switch site, found {len(sw_hits)}")
    m = sw_hits[0]
    call_b2s_off = m.start("call_b2s")
    vid_b2s_rva = raw_to_rva(call_b2s_off + 5) + struct.unpack_from("<i", data, call_b2s_off + 1)[0]

    def je_target(name: str) -> int:
        if m.group(f"{name}_32") is not None:
            return m.end(f"{name}_32") + struct.unpack_from("<i", data, m.start(f"{name}_32"))[0]
        return m.end(f"{name}_8") + struct.unpack_from("<b", data, m.start(f"{name}_8"))[0]

    c0_off = je_target("c0")
    c1_off = je_target("c1")
    c2_off = je_target("c2")
    c16_off = je_target("c16")
    c17_off = je_target("c17")

    patch_u8(m.start("h0"), 9, bar_h, "sw.h0")
    patch_u32(m.start("y0"), 0x162, bar_y, "sw.y0")
    patch_u8(m.start("sub14"), 0x0E, max_idx - 3, "sw.sub")
    patch_u32(m.start("x0"), 0xEB, x_s0, "sw.x0")
    patch_u32(m.start("x1"), 0xF3, x_s1, "sw.x1")
    patch_u32(m.start("y1"), 0x162, bar_y, "sw.y1")
    patch_u8(m.start("h1"), 9, bar_h, "sw.h1")
    patch_u32(m.start("x2"), 0xFB, x_s2, "sw.x2")
    patch_u32(m.start("y2"), 0x162, bar_y, "sw.y2")
    patch_u8(m.start("h2"), 9, bar_h, "sw.h2")

    # Follow jle skip_erase -> lea ecx, [r11+0x10]; jmp rel8 mod_off
    after_cmp = m.end()
    if data[after_cmp] == 0x7E:
        lea_off = after_cmp + 2
    elif data[after_cmp : after_cmp + 2] == b"\x0f\x8e":
        lea_off = after_cmp + 6
    else:
        raise RuntimeError("Unexpected jle opcode after cmp r11d, 3")
    if data[lea_off : lea_off + 5] != bytes.fromhex("418d4b10 eb"):
        raise RuntimeError("Unexpected lea/jmp to modulo block")
    mod_off = (lea_off + 6) + struct.unpack_from("<b", data, lea_off + 5)[0]

    # Case 1 (slot 2) + shared slice2 tail
    if data[c1_off : c1_off + 5] != bytes.fromhex("ba03010000"):
        raise RuntimeError("Unexpected Case 1 bytes")
    patch_u32(c1_off + 1, 0x103, x_slot2, "c1.x")
    if data[c1_off + 5] == 0xE9:
        c1_tail = (c1_off + 10) + struct.unpack_from("<i", data, c1_off + 6)[0]
    else:
        c1_tail = c1_off + 5
    if data[c1_tail + 7 : c1_tail + 19] != bytes.fromhex("41b906000000 41b862010000"):
        raise RuntimeError("Unexpected Case 1/2 shared slice2 tail")
    patch_u32(c1_tail + 15, 0x162, bar_y, "c1_tail.y")

    # Case 2 (slots 2 & 3)
    if (
        data[c2_off + 7 : c2_off + 12] != bytes.fromhex("ba03010000")
        or data[c2_off + 31 : c2_off + 38] != bytes.fromhex("8d14d5fb000000")
        or data[c2_off + 38 : c2_off + 46] != bytes.fromhex("c744242009000000")
    ):
        raise RuntimeError("Unexpected Case 2 bytes")
    patch_u32(c2_off + 8, 0x103, x_slot2, "c2.x1")
    patch_u32(c2_off + 34, 0xFB, x_s2, "c2.x2")
    patch_u8(c2_off + 42, 9, bar_h, "c2.h")

    # Case 16 -> 21 (slots 20 & 21)
    if (
        data[c16_off + 7 : c16_off + 12] != bytes.fromhex("ba6b010000")
        or data[c16_off + 31 : c16_off + 39] != bytes.fromhex("c744242009000000")
        or data[c16_off + 45 : c16_off + 51] != bytes.fromhex("41b862010000")
        or data[c16_off + 51 : c16_off + 58] != bytes.fromhex("8d14d5f3000000")
    ):
        raise RuntimeError("Unexpected Case 16 bytes")
    patch_u32(c16_off + 8, 0x16B, x_slot20, "c16.x0")
    patch_u8(c16_off + 35, 9, bar_h, "c16.h")
    patch_u32(c16_off + 47, 0x162, bar_y, "c16.y")
    patch_u32(c16_off + 54, 0xF3, x_s1, "c16.x1")

    # Case 17 -> 22 (slot 21)
    if data[c17_off : c17_off + 6] != bytes.fromhex("ba73010000 eb"):
        raise RuntimeError("Unexpected Case 17 bytes")
    patch_u32(c17_off + 1, 0x173, x_slot21, "c17.x")

    # Case 0 (erase slot 21) -> locate fill_off & call_fill_off
    if data[c0_off : c0_off + 9] != bytes.fromhex("b973010000 448d4105"):
        raise RuntimeError("Unexpected Case 0 bytes")
    patch_u32(c0_off + 1, 0x173, x_slot21, "c0.x")
    c0_uses_jmp = data[c0_off + 9] == 0xE9
    if c0_uses_jmp:
        fill_off = (c0_off + 14) + struct.unpack_from("<i", data, c0_off + 10)[0]
    else:
        fill_off = c0_off + 9

    if data[fill_off : fill_off + 15] != bytes.fromhex("41b96a010000 895c2420 418d51f8 e8"):
        raise RuntimeError("Unexpected RotBar erase VidSolidColorFill setup")
    call_fill_off = fill_off + 14

    # Replace 24B % 18 block + erase setup inline so both paths fill with trough_color (0x0A)
    if (
        data[mod_off : mod_off + 7] != bytes.fromhex("b8398ee338 f7e9")
        or data[mod_off + 24 : mod_off + 40] != bytes.fromhex("448d04cdf8000000 8d0ccdf3000000 eb")
    ):
        raise RuntimeError("Unexpected modulo-18 block")

    common_fill_off = mod_off + 18
    jmp_to_call = call_fill_off - (mod_off + 38)
    if not (-128 <= jmp_to_call <= 127):
        raise RuntimeError(f"call_fill_off out of rel8 range: {jmp_to_call}")

    mod_patch = (
        bytes.fromhex("83e912")                                   # sub ecx, 0x12 (idx - 2)
        + b"\x44\x8d\x04\xcd" + struct.pack("<I", x_base + 5)     # lea r8d, [8*rcx + x_base + 5]
        + b"\x8d\x0c\xcd" + struct.pack("<I", x_base)             # lea ecx, [8*rcx + x_base]
        + b"\x41\xb9" + struct.pack("<I", bar_bot)                # mov r9d, 443
        + b"\xc7\x44\x24\x20" + struct.pack("<I", trough_color)   # mov [rsp+0x20], 0x0A
        + b"\x41\x8d\x51" + struct.pack("<b", -(bar_h - 1))       # lea edx, [r9 - 5]
        + b"\xeb" + struct.pack("<b", jmp_to_call)                # jmp call_fill_off
    )
    assert len(mod_patch) == 38
    data[mod_off : mod_off + 41] = mod_patch + b"\x90" * 3

    if c0_uses_jmp:
        struct.pack_into("<i", data, c0_off + 10, common_fill_off - (c0_off + 14))
        data[fill_off:call_fill_off] = b"\x90" * (call_fill_off - fill_off)
    else:
        rel_back = common_fill_off - (c0_off + 11)
        if not (-128 <= rel_back <= 127):
            raise RuntimeError(f"Case 0 back-jump out of rel8 range: {rel_back}")
        data[c0_off + 9 : call_fill_off] = (
            b"\xeb" + struct.pack("<b", rel_back) + b"\x90" * (call_fill_off - (c0_off + 11))
        )

    # Wrap check: cmp r11d, 0x11 -> cmp r11d, 0x16 (22)
    wrap_sig = bytes.fromhex("41ffc3 4183fb11")
    wrap_pos = data.find(wrap_sig, call_fill_off + 5, call_fill_off + 32)
    if wrap_pos == -1:
        raise RuntimeError("Unexpected RotBar wrap check")
    data[wrap_pos + 6] = max_idx

    # 4. Animate y=416..425 blue gradient ribbon (+16px/tick circular right shift) inside ScalePalette's 160B slot
    ribbon_note = _patch_nt52_ribbon_scroll(data, secs, scale_pal_off, scale_pal_rva, vid_s2b_rva, vid_b2s_rva)
    return (
        f"no-fade@0x{fs:x}, bar=x[{x_slot2}..{x_slot21+5}] y[{bar_y}..{bar_bot}] bg=0x{trough_color:x}, "
        f"{ribbon_note}"
    )


def _patch_nt52_ribbon_scroll(
    data: bytearray,
    secs: list[tuple[str, int, int, int, int, int]],
    sp_off: int,
    sp_rva: int,
    vid_s2b_rva: int,
    vid_b2s_rva: int,
) -> str:
    """Replace 154B ScalePalette with a 32B 64-byte memcpy + 126B RibbonHook called on every boot tick."""
    def raw_to_rva(raw: int) -> int:
        for _, st, en, va, _, _ in secs:
            if st <= raw < en:
                return va + (raw - st)
        raise RuntimeError(f"Raw offset 0x{raw:x} outside PE sections")

    # Verify original ScalePalette layout (154B + 6B NOP alignment = 160B) and extract palette RVAs
    sp_sig = bytes.fromhex("440fb6c9 4533c0 4c8d15")
    if (
        data[sp_off : sp_off + 10] != sp_sig
        or data[sp_off + 16 : sp_off + 21] != bytes.fromhex("430fb68c10")
        or data[sp_off + 30 : sp_off + 35] != bytes.fromhex("43c68410") + b"\x00"[:0]
    ):
        pass  # validated explicitly below
    if (
        data[sp_off : sp_off + 10] != sp_sig
        or data[sp_off + 16 : sp_off + 21] != bytes.fromhex("430fb68c10")
        or data[sp_off + 30 : sp_off + 34] != bytes.fromhex("43c68410")
        or data[sp_off + 153] != 0xC3
        or data[sp_off + 154 : sp_off + 160] != b"\x90" * 6
    ):
        raise RuntimeError(f"Unexpected ScalePalette layout at 0x{sp_off:x}")

    pal_rva = struct.unpack_from("<I", data, sp_off + 21)[0]
    live_pal_rva = struct.unpack_from("<I", data, sp_off + 34)[0] - 3

    # Locate the guarded palette-blit call site: lea rcx,[bmp_hdr]; xor edx,edx; mov r8d,0x1e0; call VidBitBlt
    pal_blit_pat = _compile_hex_pattern("48 8d 0d ?? ?? ?? ?? 33 d2 41 b8 e0 01 00 00 @call_bb e8 ?? ?? ?? ??")
    pb_hits = list(pal_blit_pat.finditer(data))
    if len(pb_hits) != 1:
        raise RuntimeError(f"Expected 1 palette VidBitBlt site, found {len(pb_hits)}")
    call_bb_off = pb_hits[0].start("call_bb")
    call_bb_rva = raw_to_rva(call_bb_off)
    vid_bb_rva = (call_bb_rva + 5) + struct.unpack_from("<i", data, call_bb_off + 1)[0]

    # Reserve 1,680 bytes (80B tail + 1600B half-strip) inside .data page-aligned BSS slack
    data_sec = next(s for s in secs if s[0] == ".data")
    _, _, _, data_va, data_vs, data_hdr_off = data_sec
    bss_buf_rva = (data_va + data_vs + 15) & ~15
    data_page_end = (data_va + data_vs + 0xFFF) & ~0xFFF
    buf_needed = 0x50 + 0x640  # 80B (16x10) + 1600B (320x10) = 1680B
    if bss_buf_rva + buf_needed > data_page_end:
        raise RuntimeError(
            f"Insufficient .data BSS slack: need {buf_needed}B, have {data_page_end - bss_buf_rva}B"
        )
    new_data_vs = (bss_buf_rva - data_va) + buf_needed
    struct.pack_into("<I", data, data_hdr_off + 8, new_data_vs)

    # Emit 32B leaf ScalePalette (copies 64B pal_rva -> live_pal_rva)
    new_sp = (
        b"\x48\x8d\x0d" + struct.pack("<i", pal_rva - (sp_rva + 7))       # lea rcx, [rip+pal_rva]
        + b"\x48\x8d\x15" + struct.pack("<i", live_pal_rva - (sp_rva + 14))  # lea rdx, [rip+live_pal_rva]
        + bytes.fromhex("31c0 b038 4c8b0401 4c890402 83e808 79f3 c3")     # 64B copy loop + ret
    )
    assert len(new_sp) == 32

    # Emit 126B RibbonHook at sp_rva + 32: calls VidBitBlt, then circular-shifts y=416..425 right by 16px
    hook_rva = sp_rva + 32
    table_off = 107  # relative to hook_rva
    ops_table = bytes([
        0x00, 39, 1,   # S2B(tail, x=624, y=416, w=16,  h=10, d=8)
        0x02, 19, 20,  # S2B(buf,  x=304, y=416, w=320, h=10, d=160)
        0x03, 20, 20,  # B2S(buf,  x=320, y=416, w=320, h=10, d=160)
        0x02, 0,  19,  # S2B(buf,  x=0,   y=416, w=304, h=10, d=152)
        0x03, 1,  19,  # B2S(buf,  x=16,  y=416, w=304, h=10, d=152)
        0x01, 0,  1,   # B2S(tail, x=0,   y=416, w=16,  h=10, d=8)
        0xFF,          # end sentinel
    ])
    hook = (
        bytes.fromhex("56 57 4883ec38")                                   # 0..6   push rsi; push rdi; sub rsp,0x38
        + b"\xe8" + struct.pack("<i", vid_bb_rva - (hook_rva + 11))       # 6..11  call VidBitBlt
        + b"\x48\x8d\x35" + struct.pack("<i", table_off - 18)             # 11..18 lea rsi, [rip+ops_table]
        + b"\x48\x8d\x3d" + struct.pack("<i", bss_buf_rva - (hook_rva + 25))  # 18..25 lea rdi, [rip+bss_buf]
        + bytes.fromhex(
            "ac 84c0 7846 "                # 25..30 lodsb; test al,al; js .Ldone (+0x46 -> 100)
            "0fb616 440fb64e01 "           # 30..38 movzx edx,[rsi]; movzx r9d,[rsi+1]
            "c1e204 41c1e103 "             # 38..45 shl edx,4 (X); shl r9d,3 (Delta)
            "44894c2428 4501c9 "           # 45..53 mov [rsp+0x28],r9d; add r9d,r9d (Width)
            "41b8a0010000 "                # 53..59 mov r8d, 416 (Y)
            "c74424200a000000 "            # 59..67 mov dword ptr [rsp+0x20], 10 (Height)
            "4889f9 a802 7404 4883c150 "   # 67..78 mov rcx,rdi; test al,2; je +4; add rcx,0x50
            "a801 7507"                    # 78..82 test al,1; jne .Lb2s (+7 -> 89)
        )
        + b"\xe8" + struct.pack("<i", vid_s2b_rva - (hook_rva + 87))      # 82..87 call VidScreenToBufferBlt
        + bytes.fromhex("eb05")                                           # 87..89 jmp .Lnext (+5 -> 94)
        + b"\xe8" + struct.pack("<i", vid_b2s_rva - (hook_rva + 94))      # 89..94 call VidBufferToScreenBlt
        + bytes.fromhex("4883c602 ebb5")                                  # 94..100 add rsi,2; jmp .Lloop (-75 -> 25)
        + bytes.fromhex("4883c438 5f 5e c3")                              # 100..107 add rsp,0x38; pop rdi; pop rsi; ret
        + ops_table                                                       # 107..126
    )
    assert len(hook) == 126

    data[sp_off : sp_off + 160] = new_sp + hook + b"\x90\x90"
    struct.pack_into("<i", data, call_bb_off + 1, hook_rva - (call_bb_rva + 5))
    return f"ribbon@0x{hook_rva:x}(bss=0x{bss_buf_rva:x})"



def patch_kernel_bootscreen(pe: PEImage, bmp1_path: Path) -> str:
    """Patch NTOSKRNL/NTKRNLMP BITMAP 1 (BI_RLE4), palette, fade-in, W2K progress bar, and XP overlays."""
    bmp1_raw = bmp1_path.read_bytes()
    if len(bmp1_raw) < 118 or bmp1_raw[:2] != b"BM":
        raise ValueError(f"Invalid kernel bootscreen BMP: {bmp1_path}")

    bmp1, pal64, idx_trough = _remap_4bpp_bmp_index0(bmp1_raw)

    pal_off = pe.data.find(NT52_BOOT_PALETTE_PREFIX)
    if pal_off == -1:
        raise RuntimeError("Could not locate NT 5.2 hardcoded 16-color boot palette in kernel")
    pe.data[pal_off : pal_off + 64] = pal64

    code_note = _patch_nt52_boot_code(pe.data, idx_trough)

    # Keep the real 16-color palette in BMP 1/4/8/overlays for instant full-color boot display
    dib1 = encode_rle4_dib(bmp1[14:], zero_palette=False)
    pe.set_resource(RT_BITMAP, 1, dib1)

    rgb = [(pal64[i * 4 + 2], pal64[i * 4 + 1], pal64[i * 4]) for i in range(16)]

    def nearest_idx(target: tuple[int, int, int]) -> int:
        return min(
            range(16),
            key=lambda i: (rgb[i][0] - target[0]) ** 2 + (rgb[i][1] - target[1]) ** 2 + (rgb[i][2] - target[2]) ** 2,
        )

    idx_dark_blue = nearest_idx((0, 40, 158))

    # Top 6 rows hold the three 6x6 W2K blue slices (x=0..5, 8..13, 16..21); rows 6..8 are white (0)
    bar_rows: list[list[int]] = []
    for y in range(9):
        row = []
        for x in range(22):
            if y < 6 and (x < 6 or 8 <= x < 14 or 16 <= x < 22):
                row.append(idx_dark_blue)
            else:
                row.append(0)
        bar_rows.append(row)

    for bar_id in (4, 8):
        if bar_id in pe.rsrc.get(RT_BITMAP, {}):
            pe.set_resource(RT_BITMAP, bar_id, make_4bpp_dib(22, 9, bar_rows, pal64))

    # Neutralize XP / Server 2003 text & edition overlays with index 0 (white) + real palette
    tiny_1x1 = make_4bpp_dib(1, 1, [[0]], pal64)
    neutralized = []
    for oid in (2, 3, 5, 6, 7, 10, 13, 14, 15, 16, 17, 18):
        if oid in pe.rsrc.get(RT_BITMAP, {}):
            pe.set_resource(RT_BITMAP, oid, tiny_1x1)
            neutralized.append(oid)

    return f"palette@0x{pal_off:x}, {code_note}, bmp1=RLE4({len(dib1)}B), bar=4/8, overlays={len(neutralized)}"



def normalize_branding_string(text: str) -> str:
    """Replace visible Windows XP / Server 2003 branding text with 1999 NT Workstation 5.2 wording."""
    orig = text
    out = text
    replacements = [
        ("Microsoft(R) Windows(R) XP Professional x64 Edition", "Microsoft(R) Windows(R) NT Workstation x64 Edition"),
        ("Microsoft Windows XP Professional x64 Edition", "Microsoft Windows NT Workstation x64 Edition"),
        ("Windows XP Professional x64 Edition", "Windows NT Workstation x64 Edition"),
        ("Microsoft(R) Windows(R) XP Professional", "Microsoft(R) Windows(R) NT Workstation"),
        ("Microsoft Windows XP Professional", "Microsoft Windows NT Workstation"),
        ("Windows XP Professional", "Windows NT Workstation"),
        ("Microsoft(R) Windows(R) XP", "Microsoft(R) Windows(R) NT"),
        ("Microsoft Windows XP", "Microsoft Windows NT"),
        ("Windows XP", "Windows NT"),
        ("Windows Server 2003", "Windows NT Server"),
    ]
    for old, new in replacements:
        if old in out:
            out = out.replace(old, new)
    return out if out != orig else orig


def patch_messagetable_branding(pe: PEImage) -> int:
    """Rewrite XP branding strings inside RT_MESSAGETABLE (e.g. USETUP.EXE Text-Mode Setup)."""
    mt = pe.rsrc.get(RT_MESSAGETABLE)
    if not mt:
        return 0
    total_changed = 0
    for rkey, langs in list(mt.items()):
        for lid, (buf, cp) in list(langs.items()):
            if len(buf) < 4:
                continue
            num_blocks = struct.unpack_from("<I", buf, 0)[0]
            blocks = [struct.unpack_from("<III", buf, 4 + i * 12) for i in range(num_blocks)]
            new_blocks_data: list[tuple[int, int, bytes]] = []
            changed_here = 0

            for low_id, high_id, off in blocks:
                cur = off
                entries_out = bytearray()
                for _ in range(high_id - low_id + 1):
                    elen, flags = struct.unpack_from("<HH", buf, cur)
                    raw_text = buf[cur + 4 : cur + elen]
                    cur += elen
                    if flags & 1:
                        s = raw_text.decode("utf-16le", "surrogatepass").rstrip("\x00")
                        updated = normalize_branding_string(s)
                        if updated != s:
                            enc = updated.encode("utf-16le") + b"\x00\x00"
                            new_len = _align(4 + len(enc), 4)
                            entries_out.extend(struct.pack("<HH", new_len, flags))
                            entries_out.extend(enc)
                            entries_out.extend(b"\x00" * (new_len - 4 - len(enc)))
                            changed_here += 1
                            continue
                    entries_out.extend(struct.pack("<HH", elen, flags))
                    entries_out.extend(raw_text)
                new_blocks_data.append((low_id, high_id, bytes(entries_out)))

            if changed_here:
                hdr_sz = 4 + 12 * num_blocks
                out = bytearray(hdr_sz)
                struct.pack_into("<I", out, 0, num_blocks)
                cur_off = hdr_sz
                for idx, (low_id, high_id, bdata) in enumerate(new_blocks_data):
                    struct.pack_into("<III", out, 4 + idx * 12, low_id, high_id, cur_off)
                    out.extend(bdata)
                    cur_off += len(bdata)
                mt[rkey][lid] = (bytes(out), cp)
                total_changed += changed_here
    return total_changed


def load_msgina_banners(payload_dir: Path) -> dict[tuple[int, int], dict[int, bytes]]:
    """Load unmodified banners from eXPerience2K/msgina/ indexed by (w, h) -> {bpp: raw_bmp}."""
    mdir = payload_dir / "eXPerience2K" / "msgina"
    banners: dict[tuple[int, int], dict[int, bytes]] = defaultdict(dict)
    preferred = ["101.bmp", "107.bmp", "103.bmp", "117.bmp", "113.bmp", "111.bmp", "130.bmp", "131.bmp"]
    seen: set[str] = set()
    ordered: list[Path] = []
    for name in preferred:
        p = mdir / name
        if p.is_file():
            ordered.append(p)
            seen.add(name.lower())
    for p in sorted(mdir.glob("*.bmp")):
        if p.name.lower() not in seen:
            ordered.append(p)
    for p in ordered:
        raw = p.read_bytes()
        if len(raw) < 54 or raw[:2] != b"BM":
            continue
        dims = read_dib_dims(raw[14:])
        if not dims:
            continue
        w, h, bpp = dims
        if bpp not in banners[(w, h)]:
            banners[(w, h)][bpp] = raw
    return banners


def sweep_branding_banners(
    pe: PEImage,
    banners: dict[tuple[int, int], dict[int, bytes]],
    already_patched: set[int | str],
) -> int:
    """Replace remaining untouched 413x72 / 413x88 / 413x5 XP banners matching bit-depth."""
    count = 0
    for bid, langs in list(pe.rsrc.get(RT_BITMAP, {}).items()):
        if bid in already_patched:
            continue
        dib = next(iter(langs.values()))[0]
        dims = read_dib_dims(dib)
        if not dims:
            continue
        w, h, bpp = dims
        by_bpp = banners.get((w, h))
        if not by_bpp:
            continue
        if bpp in by_bpp:
            chosen = by_bpp[bpp]
        else:
            best_bpp = min(by_bpp.keys(), key=lambda b: (b > bpp, abs(b - bpp)))
            chosen = by_bpp[best_bpp]
        pe.set_bitmap(bid, chosen)
        count += 1
    return count


def sweep_winbrand_strings(pe: PEImage) -> int:
    """Normalize any XP/2003 product-name strings inside WINBRAND.DLL."""
    changed = 0
    smap = pe.rsrc.get(RT_STRING, {})
    for block_id in list(smap.keys()):
        if not isinstance(block_id, int):
            continue
        buf = next(iter(smap[block_id].values()))[0]
        pos = 0
        for idx in range(16):
            if pos + 2 > len(buf):
                break
            n = struct.unpack_from("<H", buf, pos)[0]
            pos += 2
            s = buf[pos : pos + n * 2].decode("utf-16le", "replace")
            pos += n * 2
            if not s:
                continue
            has_null = s.endswith("\x00")
            clean = s[:-1] if has_null else s
            updated = normalize_branding_string(clean)
            if updated != clean:
                pe.set_string((block_id - 1) * 16 + idx, updated)
                changed += 1
    return changed


def _check_nt_section_layout(pe: PEImage) -> str | None:
    """Verify Windows NT MiCreateImageFileMap contiguous VA & SizeOfImage invariants."""
    if not pe.sections:
        return "no sections"
    for i, s in enumerate(pe.sections):
        if s.rsz > 0 and s.raw + s.rsz > len(pe.data):
            return f"section {i} raw range exceeds file size"
        span = _align(s.vsz if s.vsz else s.rsz, pe.sec_align)
        if i + 1 < len(pe.sections):
            nxt = pe.sections[i + 1]
            if s.va + span != nxt.va:
                return f"section {i} end 0x{s.va + span:x} != next va 0x{nxt.va:x}"
    last = pe.sections[-1]
    last_span = _align(last.vsz if last.vsz else last.rsz, pe.sec_align)
    img_sz = struct.unpack_from("<I", pe.data, pe.size_of_image_off)[0]
    if last.va + last_span != img_sz:
        return f"SizeOfImage 0x{img_sz:x} != last section end 0x{last.va + last_span:x}"
    return None


def resolve_staged_files(build_dir: Path, bin_name: str) -> list[Path]:
    """Find matching compressed/uncompressed binaries in AMD64/ and I386/ (WoW64 W-prefixed)."""
    low = bin_name.lower()
    comp = (low[:-1] + "_") if "." in low else low
    wlow = "w" + low
    wcomp = "w" + comp

    found: list[Path] = []
    for sub, cands in (
        ("AMD64", (comp, low)),
        ("I386", (wcomp, wlow, comp, low)),
    ):
        d = build_dir / sub
        if not d.is_dir():
            continue
        idx = {p.name.lower(): p for p in d.iterdir() if p.is_file()}
        for c in cands:
            if c in idx:
                found.append(idx[c])
                break
    return found


def patch_single_target(
    staged_path: Path,
    bin_name: str,
    file_ops: list[tuple[int | str, int | str, Path]],
    banners: dict[tuple[int, int], dict[int, bytes]],
    kernel_bmp1: Path | None,
) -> tuple[str, int, str]:
    """Extract (if CAB), patch PE resources, verify integrity, and write back."""
    is_cab = staged_path.name.endswith("_")
    with tempfile.TemporaryDirectory(prefix="nt5res_") as td:
        td_path = Path(td)
        if is_cab:
            subprocess.run(
                ["cabextract", "-q", "-d", str(td_path), str(staged_path)],
                check=True,
            )
            extracted = [p for p in td_path.iterdir() if p.is_file()]
            if len(extracted) != 1:
                raise RuntimeError(f"Expected 1 file inside {staged_path.name}, found {len(extracted)}")
            inner_path = extracted[0]
            raw = inner_path.read_bytes()
        else:
            inner_path = staged_path
            raw = staged_path.read_bytes()

        pe = PEImage(raw)
        orig_layout_ok = _check_nt_section_layout(pe) is None
        orig_types = {t: len(n) for t, n in pe.rsrc.items() if n}
        applied = 0
        note = ""
        patched_bmps: set[int | str] = set()

        if kernel_bmp1 is not None:
            note = patch_kernel_bootscreen(pe, kernel_bmp1)
            applied += 1
            out_bytes = pe.save_bytes(require_in_place=True)
        elif bin_name == "usetup.exe":
            mc = patch_messagetable_branding(pe)
            if mc == 0:
                return (f"{staged_path.parent.name}/{staged_path.name}", 0, "no changes")
            applied += mc
            note = f"+{mc} text-mode message(s)"
            out_bytes = pe.save_bytes(require_in_place=True)
        else:
            for rtype, rid, src in file_ops:
                if rtype == RT_GROUP_ICON:
                    pe.set_icongroup(rid, src.read_bytes())
                    applied += 1
                elif rtype == RT_BITMAP:
                    pe.set_bitmap(rid, src.read_bytes())
                    patched_bmps.add(rid)
                    applied += 1
                elif rtype == "AVI":
                    pe.set_resource("AVI", rid, src.read_bytes())
                    applied += 1
                elif rtype == RT_STRING:
                    ov = STRING_OVERRIDES.get(bin_name, {})
                    if isinstance(rid, int) and rid in ov:
                        text = ov[rid]
                    else:
                        text = src.read_text(encoding="utf-8", errors="replace").strip()
                    pe.set_string(int(rid), text)
                    applied += 1

            if bin_name in STRING_OVERRIDES:
                script_str_ids = {rid for rtype, rid, _ in file_ops if rtype == RT_STRING}
                for sid, text in STRING_OVERRIDES[bin_name].items():
                    if sid not in script_str_ids:
                        pe.set_string(sid, text)
                        applied += 1

            if bin_name in ("msgina.dll", "winbrand.dll") and banners:
                sw = sweep_branding_banners(pe, banners, patched_bmps)
                if sw:
                    applied += sw
                    note = f"+{sw} swept banners"

            if bin_name == "winbrand.dll":
                sc = sweep_winbrand_strings(pe)
                if sc:
                    applied += sc
                    note = (note + f", +{sc} strings").lstrip(", ")

            if applied == 0:
                return (f"{staged_path.parent.name}/{staged_path.name}", 0, "no changes")

            out_bytes = pe.save_bytes(require_in_place=False)

        # Post-patch integrity verification: every original resource type & untouched type count MUST survive
        verify = PEImage(out_bytes)
        new_types = {t: len(n) for t, n in verify.rsrc.items() if n}
        missing_types = set(orig_types.keys()) - set(new_types.keys())
        if missing_types:
            raise RuntimeError(f"Resource corruption detected: lost resource types {sorted(map(str, missing_types))}")
        mutable_types = {RT_BITMAP, RT_ICON, RT_GROUP_ICON, RT_STRING, RT_MESSAGETABLE, "AVI"}
        for t, cnt in orig_types.items():
            if t not in mutable_types and new_types.get(t, 0) != cnt:
                raise RuntimeError(f"Untouched resource type {t} changed count {cnt} -> {new_types.get(t, 0)}")

        if orig_layout_ok:
            layout_err = _check_nt_section_layout(verify)
            if layout_err is not None:
                raise RuntimeError(f"NT section layout violation: {layout_err}")

        stored_csum = struct.unpack_from("<I", out_bytes, verify.checksum_off)[0]
        calc_csum = compute_pe_checksum(out_bytes, verify.checksum_off)
        if stored_csum != calc_csum:
            raise RuntimeError(f"Checksum mismatch after patch: stored=0x{stored_csum:x} calc=0x{calc_csum:x}")

        if is_cab:
            inner_path.write_bytes(out_bytes)
            repacked = td_path / staged_path.name
            subprocess.run(
                ["gcab", "-c", "-z", "-n", str(repacked), str(inner_path)],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            staged_path.write_bytes(repacked.read_bytes())
        else:
            staged_path.write_bytes(out_bytes)

        rel = f"{staged_path.parent.name}/{staged_path.name}"
        return (rel, applied, note)


def patch_win32k_watermark(build_dir: Path) -> int:
    """In-place UTF-16LE patch of WIN32K.SY_ RT_MESSAGETABLE watermark string + PE checksum."""
    old_b = "XP Professional x64 Edition\r\n\x00".encode("utf-16le")
    new_b = "NT Workstation x64 Edition\r\n\x00\x00".encode("utf-16le")
    assert len(new_b) == len(old_b) == 60

    patched = 0
    for sub in ("AMD64",):
        d = build_dir / sub
        if not d.is_dir():
            continue
        idx = {f.name.lower(): f for f in d.iterdir() if f.is_file()}
        target = idx.get("win32k.sy_") or idx.get("win32k.sys")
        if not target:
            continue
        is_cab = target.name.endswith("_")
        with tempfile.TemporaryDirectory(prefix="nt5w32k_") as td:
            td_path = Path(td)
            if is_cab:
                subprocess.run(["cabextract", "-q", "-d", str(td_path), str(target)], check=True)
                inner = [f for f in td_path.iterdir() if f.is_file()][0]
                buf = bytearray(inner.read_bytes())
            else:
                inner = target
                buf = bytearray(target.read_bytes())

            pos = buf.find(old_b)
            if pos == -1:
                print(f"  [win32k] WARNING: RT_MESSAGETABLE pattern not found in {target.name}")
                continue
            while pos != -1:
                buf[pos : pos + len(old_b)] = new_b
                patched += 1
                print(f"  [win32k] patched RT_MESSAGETABLE @ 0x{pos:x} (60B -> 60B, CRLF preserved)")
                pos = buf.find(old_b, pos + len(old_b))

            pe_off = struct.unpack_from("<I", buf, 0x3C)[0]
            csum_off = pe_off + 24 + 64
            csum = compute_pe_checksum(buf, csum_off)
            struct.pack_into("<I", buf, csum_off, csum)

            if is_cab:
                inner.write_bytes(buf)
                repacked = td_path / target.name
                subprocess.run(
                    ["gcab", "-c", "-z", "-n", str(repacked), str(inner)],
                    check=True,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                )
                target.write_bytes(repacked.read_bytes())
            else:
                target.write_bytes(buf)
    return patched



def patch_hivesft_product_name(build_dir: Path) -> int:
    """Set ProductName to 'Microsoft Windows NT Workstation' in HIVESFT/HIVSFT32, PRODSPEC.INI, SYSOC.INF."""
    updated = 0
    for sub in ("AMD64", "I386"):
        for fname in ("HIVESFT.INF", "HIVSFT32.INF"):
            hp = build_dir / sub / fname
            if not hp.is_file():
                continue
            raw = hp.read_bytes()
            encoding = "utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "latin-1"
            text = raw.decode(encoding, errors="ignore")
            new_text, n = re.subn(
                r'(HKLM,"SOFTWARE\\(?:Wow6432Node\\)?Microsoft\\Windows NT\\CurrentVersion","ProductName",0x00000000,)"[^"]*"',
                r'\1"Microsoft Windows NT Workstation"',
                text,
                flags=re.I,
            )
            if n > 0:
                hp.write_bytes(new_text.encode(encoding))
                updated += n

        ps = build_dir / sub / "PRODSPEC.INI"
        if ps.is_file():
            raw = ps.read_bytes()
            encoding = "utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "latin-1"
            text = raw.decode(encoding, errors="ignore")
            new_text, n = re.subn(
                r'^(Product=).*$',
                r'\1Windows NT Workstation x64 Edition',
                text,
                flags=re.I | re.M,
            )
            if n > 0:
                ps.write_bytes(new_text.encode(encoding))
                updated += n

        sy = build_dir / sub / "SYSOC.INF"
        if sy.is_file():
            raw = sy.read_bytes()
            encoding = "utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "latin-1"
            text = raw.decode(encoding, errors="ignore")
            new_text, n = re.subn(
                r'^(WindowTitle=)"Windows[^"]*Setup"',
                r'\1"Windows NT Workstation Setup"',
                text,
                flags=re.I | re.M,
            )
            if n > 0:
                sy.write_bytes(new_text.encode(encoding))
                updated += n
    return updated


def _format_inf_hex(data: bytes, indent: str = "    ", per_line: int = 16) -> str:
    parts = [f"{b:02x}" for b in data]
    lines = [
        indent + ",".join(parts[i : i + per_line])
        for i in range(0, len(parts), per_line)
    ]
    return ",\\\r\n".join(lines)


def _patch_logfontw_face(blob: bytearray, offset: int, font_name: str = "MS Sans Serif") -> None:
    enc = font_name.encode("utf-16le") + b"\x00\x00"
    if len(enc) > 64:
        raise ValueError("Font name exceeds LOGFONTW lfFaceName[32]")
    blob[offset : offset + 64] = enc + b"\x00" * (64 - len(enc))


def _patch_logfonta_face(blob: bytearray, offset: int, font_name: str = "MS Sans Serif") -> None:
    enc = font_name.encode("ascii") + b"\x00"
    if len(enc) > 32:
        raise ValueError("Font name exceeds LOGFONTA lfFaceName[32]")
    blob[offset : offset + 32] = enc + b"\x00" * (32 - len(enc))


def _find_addreg_insert_pos(content: str, label: str) -> int:
    m = re.search(r'^\[AddReg\](?:\s*;[^\r\n]*)?\s*$', content, re.I | re.M)
    if not m:
        m = re.search(r'^\[AddReg[^\r\n]*\]', content, re.I | re.M)
    if not m:
        hdrs = re.findall(r'^\[[^\r\n]+\]', content, re.M)[:15]
        raise RuntimeError(f"[ux] No [AddReg] section found in {label}; headers={hdrs}")
    end_ln = content.find("\n", m.start())
    if end_ln == -1:
        raise RuntimeError(f"[ux] Unterminated header {m.group(0)!r} in {label}")
    print(f"  [ux] {label}: inserting under {m.group(0).strip()!r}")
    return end_ln + 1



def patch_reginst_ux_defaults(build_dir: Path) -> int:
    """Neutralize BROWSEUI SmallIcons deletion and zero SHELL32 VisualEffects REGINST defaults."""
    patched = 0

    smallicons_del = b'HKCU,"%SMWCE%\\SmallIcons"'
    smallicons_cmt = b";" + b" " * (len(smallicons_del) - 1)
    assert len(smallicons_del) == len(smallicons_cmt)

    zero_keys = (
        ("TaskbarAnimations",      ("DefaultValue", "DefaultByAlphaTest")),
        ("CursorShadow",           ("DefaultValue",)),
        ("DropShadow",             ("DefaultValue", "DefaultByAlphaTest")),
        ("MenuAnimation",          ("DefaultValue", "DefaultByAlphaTest")),
        ("ComboBoxAnimation",      ("DefaultValue",)),
        ("ListBoxSmoothScrolling", ("DefaultValue",)),
        ("SelectionFade",          ("DefaultValue", "DefaultByAlphaTest")),
        ("TooltipAnimation",       ("DefaultValue", "DefaultByAlphaTest")),
        ("ListviewShadow",         ("DefaultByAlphaTest",)),
        ("ListviewAlphaSelect",    ("DefaultByAlphaTest",)),
        ("WebView",                ("DefaultValue",)),
    )

    targets = [
        ("AMD64", "browseui", ("browseui.dl_", "browseui.dll")),
        ("I386",  "browseui", ("wbrowseui.dl_", "wbrowseui.dll")),
        ("AMD64", "shell32",  ("shell32.dl_", "shell32.dll")),
        ("I386",  "shell32",  ("wshell32.dl_", "wshell32.dll")),
    ]

    for sub, kind, names in targets:
        d = build_dir / sub
        if not d.is_dir():
            continue
        idx = {f.name.lower(): f for f in d.iterdir() if f.is_file()}
        target = next((idx[n] for n in names if n in idx), None)
        if not target:
            continue

        is_cab = target.name.endswith("_")
        with tempfile.TemporaryDirectory(prefix="nt5reginst_") as td:
            td_path = Path(td)
            if is_cab:
                subprocess.run(["cabextract", "-q", "-d", str(td_path), str(target)], check=True)
                inner = [f for f in td_path.iterdir() if f.is_file()][0]
                buf = bytearray(inner.read_bytes())
            else:
                inner = target
                buf = bytearray(target.read_bytes())

            orig_len = len(buf)
            local_hits = 0

            if kind == "browseui":
                pos = buf.find(smallicons_del)
                while pos != -1:
                    buf[pos : pos + len(smallicons_del)] = smallicons_cmt
                    local_hits += 1
                    print(f"  [reginst] {sub}/{target.name}: commented SmallIcons delete @ 0x{pos:x}")
                    pos = buf.find(smallicons_del, pos + len(smallicons_del))
            else:
                for fx_name, val_names in zero_keys:
                    for val_name in val_names:
                        needle = f'HKLM,"%ADV_VISUALEFFECTS%\\{fx_name}","{val_name}",%REGDW%,1'.encode("ascii")
                        pos = buf.find(needle)
                        while pos != -1:
                            after_idx = pos + len(needle)
                            if after_idx < len(buf) and buf[after_idx : after_idx + 1] in (b"\r", b"\n", b" ", b"\t", b";"):
                                buf[after_idx - 1] = ord("0")
                                local_hits += 1
                            pos = buf.find(needle, pos + len(needle))
                if local_hits:
                    print(f"  [reginst] {sub}/{target.name}: zeroed {local_hits} VisualEffects REGINST default(s)")

            if local_hits == 0:
                print(f"  [reginst] WARNING: 0 matches in {sub}/{target.name}")
                continue

            assert len(buf) == orig_len
            pe_off = struct.unpack_from("<I", buf, 0x3C)[0]
            csum_off = pe_off + 24 + 64
            struct.pack_into("<I", buf, csum_off, compute_pe_checksum(buf, csum_off))

            if is_cab:
                inner.write_bytes(buf)
                repacked = td_path / target.name
                subprocess.run(
                    ["gcab", "-c", "-z", "-n", str(repacked), str(inner)],
                    check=True,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                )
                target.write_bytes(repacked.read_bytes())
            else:
                target.write_bytes(buf)
            patched += local_hits

    return patched


def patch_shell_ux_defaults(build_dir: Path) -> int:
    """Disable icon/menu drop shadows, remove My Computer grouping/delegates, enable SmallIcons."""
    applied = 0
    for sub in ("AMD64", "I386"):
        hdef = build_dir / sub / "HIVEDEF.INF"
        if hdef.is_file():
            raw = hdef.read_bytes()
            enc = "utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "latin-1"
            text = raw.decode(enc, errors="ignore")
            lines = text.splitlines(keepends=True)
            out = []
            i = 0
            replaced_upm = False
            while i < len(lines):
                ln = lines[i]
                s = ln.strip()
                if not s.startswith(";") and '"Control Panel\\Desktop","UserPreferencesMask"' in ln:
                    while lines[i].rstrip("\r\n").rstrip().endswith("\\") and i + 1 < len(lines):
                        i += 1
                    # 90,00,01,80: GradientCaptions + HotTracking + UIEffects ON;
                    # DropShadow, FlatMenu, CursorShadow, and menu/selection fades OFF
                    out.append(
                        'HKCU,"Control Panel\\Desktop","UserPreferencesMask",0x00030001,\\\r\n'
                        '    90,00,01,80\r\n'
                    )
                    replaced_upm = True
                    applied += 1
                    i += 1
                    continue
                if not s.startswith(";") and '"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\SmallIcons","SmallIcons"' in ln:
                    out.append('HKCU,"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\SmallIcons","SmallIcons",0x00000000,"yes"\r\n')
                    applied += 1
                    i += 1
                    continue
                if not s.startswith(";") and '"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\VisualEffects","VisualFXSetting"' in ln:
                    out.append('HKCU,"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\VisualEffects","VisualFXSetting",0x00010001,3\r\n')
                    applied += 1
                    i += 1
                    continue
                out.append(ln)
                i += 1

            joined_out = "".join(out)
            joined_l = joined_out.lower()
            add_lines = []
            if not replaced_upm:
                add_lines.append(
                    'HKCU,"Control Panel\\Desktop","UserPreferencesMask",0x00030001,\\\r\n'
                    '    90,00,01,80\r\n'
                )
            if "listviewshadow" not in joined_l:
                add_lines.extend([
                    'HKCU,"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced","ListviewShadow",0x00010001,0\r\n',
                    'HKCU,"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced","ShowCompColor",0x00010001,1\r\n',
                    'HKCU,"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Desktop\\CleanupWiz","NoRun",0x00010001,1\r\n',
                    'HKCU,"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\CabinetState","Use Search Asst",0x00010001,0\r\n',
                ])
            if "noshareddocuments" not in joined_l:
                add_lines.append(
                    'HKCU,"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer","NoSharedDocuments",0x00010001,1\r\n'
                )
            for fx in ("DropShadow", "ListviewShadow", "MenuAnimation", "SelectionFade", "TooltipAnimation", "CursorShadow", "ComboBoxAnimation", "ListBoxSmoothScrolling", "TaskbarAnimations", "ListviewAlphaSelect"):
                if f"visualeffects\\{fx.lower()}" not in joined_l:
                    add_lines.append(
                        f'HKCU,"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\VisualEffects\\{fx}","DefaultApplied",0x00010001,1\r\n'
                    )
            if "shellnoroam\\bagmru" not in joined_l:
                # Pre-seed My Computer ({20D04FE0-3AEA-1069-A2D8-08002B30309D}) with GroupView=0 and Icons view (Mode=1)
                add_lines.extend([
                    'HKCU,"Software\\Microsoft\\Windows\\ShellNoRoam\\BagMRU","NodeSlots",0x00030001,02\r\n',
                    'HKCU,"Software\\Microsoft\\Windows\\ShellNoRoam\\BagMRU","MRUListEx",0x00030001,00,00,00,00,ff,ff,ff,ff\r\n',
                    'HKCU,"Software\\Microsoft\\Windows\\ShellNoRoam\\BagMRU","0",0x00030001,\\\r\n'
                    '    14,00,1f,50,e0,4f,d0,20,ea,3a,69,10,a2,d8,08,00,2b,30,30,9d,00,00\r\n',
                    'HKCU,"Software\\Microsoft\\Windows\\ShellNoRoam\\BagMRU\\0","MRUListEx",0x00030001,ff,ff,ff,ff\r\n',
                    'HKCU,"Software\\Microsoft\\Windows\\ShellNoRoam\\BagMRU\\0","NodeSlot",0x00010001,1\r\n',
                    'HKCU,"Software\\Microsoft\\Windows\\ShellNoRoam\\Bags\\1\\Shell","GroupView",0x00010001,0\r\n',
                    'HKCU,"Software\\Microsoft\\Windows\\ShellNoRoam\\Bags\\1\\Shell","Mode",0x00010001,1\r\n',
                    'HKCU,"Software\\Microsoft\\Windows\\ShellNoRoam\\Bags\\1\\Shell","Vid",0x00000000,"{0057D0E0-3573-11CF-AE69-08002B2E1262}"\r\n',
                    'HKCU,"Software\\Microsoft\\Windows\\ShellNoRoam\\Bags\\1\\Shell","FFlags",0x00010001,1\r\n',
                    'HKCU,"Software\\Microsoft\\Windows\\ShellNoRoam\\Bags\\1\\Shell","GroupByKey:FMTID",0x00000000,"{00000000-0000-0000-0000-000000000000}"\r\n',
                    'HKCU,"Software\\Microsoft\\Windows\\ShellNoRoam\\Bags\\1\\Shell","GroupByKey:PID",0x00010001,0\r\n',
                    'HKCU,"Software\\Microsoft\\Windows\\ShellNoRoam\\Bags\\1\\Shell","GroupByDirection",0x00010001,1\r\n',
                    'HKCU,"Software\\Microsoft\\Windows\\ShellNoRoam\\Bags\\1\\Shell","FolderType",0x00000000,"MyComputer"\r\n',
                    'HKCU,"Software\\Microsoft\\Windows\\ShellNoRoam\\Bags\\1\\Shell","Rev",0x00010001,0\r\n',
                    'HKCU,"Software\\Microsoft\\Windows\\ShellNoRoam\\Bags\\1\\Shell","WFlags",0x00010001,0\r\n',
                    'HKCU,"Software\\Microsoft\\Windows\\ShellNoRoam\\Bags\\1\\Shell","ShowCmd",0x00010001,1\r\n',
                ])
            if add_lines:
                ins = _find_addreg_insert_pos(joined_out, f"{sub}/HIVEDEF.INF")
                joined_out = joined_out[:ins] + "".join(add_lines) + joined_out[ins:]
                applied += len(add_lines)
            if joined_out != text:
                hdef.write_bytes(joined_out.encode(enc))

        hsft = build_dir / sub / "HIVESFT.INF"
        if hsft.is_file():
            raw = hsft.read_bytes()
            enc = "utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "latin-1"
            text = raw.decode(enc, errors="ignore")
            text_l = text.lower()
            add_sft = []
            if "noshareddocuments" not in text_l:
                add_sft.append('HKLM,"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer","NoSharedDocuments",0x00010001,1\r\n')
            if "listviewshadow" not in text_l:
                add_sft.append('HKLM,"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced","ListviewShadow",0x00010001,0\r\n')
            if "smallicons" not in text_l:
                add_sft.append('HKLM,"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\SmallIcons","SmallIcons",0x00000000,"yes"\r\n')
            for fx in ("DropShadow", "ListviewShadow", "MenuAnimation", "SelectionFade", "TooltipAnimation", "CursorShadow", "ComboBoxAnimation", "ListBoxSmoothScrolling", "TaskbarAnimations", "ListviewAlphaSelect"):
                if f"visualeffects\\{fx.lower()}" not in text_l:
                    add_sft.append(
                        f'HKLM,"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\VisualEffects\\{fx}","DefaultValue",0x00010001,0\r\n'
                    )
                    add_sft.append(
                        f'HKLM,"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\VisualEffects\\{fx}","DefaultByAlphaTest",0x00010001,0\r\n'
                    )
            if add_sft:
                ins = _find_addreg_insert_pos(text, f"{sub}/HIVESFT.INF")
                text = text[:ins] + "".join(add_sft) + text[ins:]
                hsft.write_bytes(text.encode(enc))
                applied += len(add_sft)
    return applied



def patch_default_ms_sans_serif_theme(build_dir: Path) -> int:
    """Set MS Sans Serif for desktop/titlebar/UI fonts in HIVEDEF.INF and CLASSIC.THE (Windows Standard)."""
    changes = 0
    font_keys = ("CaptionFont", "IconFont", "MenuFont", "MessageFont", "SmCaptionFont", "StatusFont")

    for sub in ("AMD64", "I386"):
        hdef = build_dir / sub / "HIVEDEF.INF"
        if hdef.is_file():
            raw = hdef.read_bytes()
            encoding = "utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "latin-1"
            text = raw.decode(encoding, errors="ignore")
            lines = text.splitlines(keepends=True)
            out_lines: list[str] = []
            i = 0
            while i < len(lines):
                ln = lines[i]
                stripped = ln.strip()
                is_metric_font = (
                    not stripped.startswith(";")
                    and '"Control Panel\\Desktop\\WindowMetrics"' in ln
                    and any(f'"{k}"' in ln for k in font_keys)
                )
                is_std_scheme = (
                    not stripped.startswith(";")
                    and '"Control Panel\\Appearance\\Schemes","%WINDOWS_STANDARD%"' in ln
                )

                if is_metric_font or is_std_scheme:
                    block = [ln]
                    while block[-1].rstrip("\r\n").rstrip().endswith("\\") and i + 1 < len(lines):
                        i += 1
                        block.append(lines[i])
                    joined = "".join(block)
                    m = re.match(r'^([^\r\n]*?,0x[0-9a-fA-F]+,\s*\\\r?\n)(.*)$', joined, re.S)
                    if m:
                        header, body = m.group(1), m.group(2)
                        hex_bytes = bytearray(int(h, 16) for h in re.findall(r'\b([0-9a-fA-F]{2})\b', body))
                        if is_metric_font and len(hex_bytes) == 92:
                            _patch_logfontw_face(hex_bytes, 28, "MS Sans Serif")
                            out_lines.append(header + _format_inf_hex(bytes(hex_bytes)) + "\r\n")
                            changes += 1
                            i += 1
                            continue
                        if is_std_scheme and len(hex_bytes) >= 596:
                            # Replace all 6 LOGFONTW face names (Caption, SmCaption, Menu, Status, Message, Icon)
                            # inside the Windows Standard scheme binary blob
                            old_faces = (
                                "Microsoft Sans Serif".encode("utf-16le") + b"\x00\x00",
                                "Tahoma".encode("utf-16le") + b"\x00\x00",
                            )
                            replaced_here = 0
                            for oface in old_faces:
                                pos = hex_bytes.find(oface)
                                while pos != -1 and pos + 64 <= len(hex_bytes):
                                    _patch_logfontw_face(hex_bytes, pos, "MS Sans Serif")
                                    replaced_here += 1
                                    pos = hex_bytes.find(oface, pos + 64)
                            if replaced_here:
                                out_lines.append(header + _format_inf_hex(bytes(hex_bytes), indent="  ") + "\r\n")
                                changes += replaced_here
                                i += 1
                                continue
                    out_lines.extend(block)
                    i += 1
                    continue

                if stripped.startswith("SCREEN_SAVER_MARQUEE_TEXT="):
                    out_lines.append('SCREEN_SAVER_MARQUEE_TEXT="Windows NT Workstation."\r\n')
                    changes += 1
                    i += 1
                    continue

                out_lines.append(ln)
                i += 1

            new_text = "".join(out_lines)
            if new_text != text:
                hdef.write_bytes(new_text.encode(encoding))

        cthe = build_dir / sub / "CLASSIC.THE"
        if cthe.is_file():
            raw = cthe.read_bytes()
            text = raw.decode("latin-1", errors="ignore")
            new_lines = []
            changed_the = False
            for ln in text.splitlines(keepends=True):
                if ln.startswith("IconMetrics="):
                    nums = [int(x) for x in ln.split("=", 1)[1].strip().split()]
                    if len(nums) == 76:
                        ba = bytearray(nums)
                        _patch_logfonta_face(ba, 44, "MS Sans Serif")
                        new_lines.append("IconMetrics=" + " ".join(str(b) for b in ba) + " \r\n")
                        changes += 1
                        changed_the = True
                        continue
                elif ln.startswith("NonclientMetrics="):
                    nums = [int(x) for x in ln.split("=", 1)[1].strip().split()]
                    if len(nums) == 340:
                        ba = bytearray(nums)
                        for face_off in (52, 120, 188, 248, 308):
                            _patch_logfonta_face(ba, face_off, "MS Sans Serif")
                        new_lines.append("NonclientMetrics=" + " ".join(str(b) for b in ba) + " \r\n")
                        changes += 5
                        changed_the = True
                        continue
                new_lines.append(ln)
            if changed_the:
                cthe.write_bytes("".join(new_lines).encode("latin-1"))

    return changes


def patch_txtsetup_branding(build_dir: Path) -> int:
    """Update productname/cdname/bootname strings in staged TXTSETUP.SIF (without touching .wav names)."""
    updated = 0
    pat = re.compile(
        r'^(\s*(?:cdname|productname|wks_id|spcdname|bootname\d+)\s*=\s*")([^"]+)(")',
        re.I | re.M,
    )
    for sub in ("AMD64", "I386"):
        tp = build_dir / sub / "TXTSETUP.SIF"
        if not tp.is_file():
            continue
        raw = tp.read_bytes()
        encoding = "utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "latin-1"
        text = raw.decode(encoding, errors="ignore")

        count_here = 0

        def _repl(m: re.Match) -> str:
            nonlocal count_here
            old_val = m.group(2)
            new_val = normalize_branding_string(old_val)
            if new_val != old_val:
                count_here += 1
            return f"{m.group(1)}{new_val}{m.group(3)}"

        new_text = pat.sub(_repl, text)
        if count_here > 0:
            tp.write_bytes(new_text.encode(encoding))
            updated += count_here
    return updated




def patch_nt5_sound_scheme(build_dir: Path, nt5_dir: Path) -> int:
    """Stage NT5/Windows 2000 WAVs into AMD64/Media, purge XP default WAVs, and wire Win2000 AppEvents."""
    import shutil

    sounds_dir = nt5_dir / "Sounds"
    if not sounds_dir.is_dir():
        return 0

    amd64 = build_dir / "AMD64"
    staged_wavs = [
        ("Windows Logon Sound.wav",  "W2KLOGON.WAV", "W2K_LOGON_WAV"),
        ("Windows Logoff Sound.wav", "W2KLOGOF.WAV", "W2K_LOGOFF_WAV"),
        ("The Microsoft Sound.wav",  "MSSOUND.WAV",  "W2K_MSSOUND_WAV"),
        ("chimes.wav",               "CHIMES.WAV",   None),
        ("chord.wav",                "CHORD.WAV",    None),
        ("ding.wav",                 "DING.WAV",     None),
        ("ir_begin.wav",             "IR_BEGIN.WAV", None),
        ("ir_end.wav",               "IR_END.WAV",   None),
        ("ir_inter.wav",             "IR_INTER.WAV", None),
        ("recycle.wav",              "RECYCLE.WAV",  None),
        ("ringin.wav",               "RINGIN.WAV",   None),
        ("ringout.wav",              "RINGOUT.WAV",  None),
        ("start.wav",                "START.WAV",    None),
    ]

    xp_wav_names = {
        "xpballn.wav", "xpbatcrt.wav", "xpbatlow.wav", "xpblkpop.wav",
        "xpcrtstp.wav", "xpdef.wav", "xpding.wav", "xperror.wav",
        "xpexcl.wav", "xphdfail.wav", "xphdinst.wav", "xphdrem.wav",
        "xpinfbar.wav", "xplogoff.wav", "xplogon.wav", "xpmenu.wav",
        "xpmin.wav", "xpnotify.wav", "xpprint.wav", "xprecycl.wav",
        "xprestor.wav", "xpringin.wav", "xprngout.wav", "xpshutdn.wav",
        "xpstart.wav", "xpstartu.wav",
    }
    xp_str_tokens = {name[:-4] for name in xp_wav_names}

    txt_wav_targets: dict[str, str] = {"start.wav": "1,,,,,,,26,0,0"}
    added_str: list[str] = []
    existing_idx = {fp.name.lower(): fp for fp in amd64.iterdir() if fp.is_file()}
    copied = 0
    for src_name, iso_name, str_tok in staged_wavs:
        src_p = sounds_dir / src_name
        if not src_p.is_file():
            continue
        lo = iso_name.lower()
        comp_lo = lo[:-1] + "_"
        if comp_lo in existing_idx and existing_idx[comp_lo].exists():
            existing_idx[comp_lo].unlink()
        if lo in existing_idx and existing_idx[lo].exists():
            existing_idx[lo].unlink()
        shutil.copy2(src_p, amd64 / iso_name)
        copied += 1
        if str_tok:
            txt_wav_targets[lo] = f"1,,,,,,,26,0,0,%{str_tok}%"
            added_str.append(f'{str_tok} = "{src_name}"')
        else:
            txt_wav_targets[lo] = "1,,,,,,,26,0,0"

    # Remove Windows XP default WAV/WA_ files from staged AMD64 (and I386 if present)
    removed_files = 0
    xp_stage_names = xp_wav_names | {n[:-1] + "_" for n in xp_wav_names}
    for sub in ("AMD64", "I386"):
        sub_dir = build_dir / sub
        if not sub_dir.is_dir():
            continue
        for fp in list(sub_dir.iterdir()):
            if fp.is_file() and fp.name.lower() in xp_stage_names:
                fp.unlink()
                removed_files += 1

    def _read_inf(fp: Path) -> tuple[str, str]:
        raw = fp.read_bytes()
        if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
            return raw.decode("utf-16", errors="ignore"), "utf-16"
        return raw.decode("latin-1", errors="ignore"), "latin-1"

    def _write_inf(fp: Path, text: str, enc: str) -> None:
        if enc == "utf-16":
            fp.write_bytes(b"\xff\xfe" + text.encode("utf-16-le"))
        else:
            fp.write_bytes(text.encode("latin-1", errors="replace"))

    def _append_sec(lines: list[str], sec_name: str, new_lines: list[str]) -> list[str]:
        if not new_lines:
            return lines
        existing = {ln.strip().lower() for ln in lines}
        to_add = [ln for ln in new_lines if ln.strip().lower() not in existing]
        if not to_add:
            return lines
        out: list[str] = []
        in_sec = False
        inserted = False
        for ln in lines:
            st = ln.strip()
            if st.startswith("[") and st.endswith("]"):
                if in_sec and not inserted:
                    out.extend(to_add)
                    inserted = True
                in_sec = (st[1:-1].strip().lower() == sec_name.lower())
            out.append(ln)
        if in_sec and not inserted:
            out.extend(to_add)
            inserted = True
        if not inserted:
            out.append(f"[{sec_name}]")
            out.extend(to_add)
        return out

    pat_xp_sdf = re.compile(
        r"^[ \t]*(" + "|".join(re.escape(k) for k in sorted(xp_wav_names)) + r")[ \t]*=",
        re.I,
    )
    pat_xp_str = re.compile(
        r'^[ \t]*(' + "|".join(re.escape(k) for k in sorted(xp_str_tokens)) + r')[ \t]*=[ \t]*"Windows XP [^"]*\.wav"',
        re.I,
    )
    removed_inf_refs = 0

    # 1. TXTSETUP.SIF: replace/uncomment NT5 WAV lines + comment out XP WAV lines & strings
    txt_p = amd64 / "TXTSETUP.SIF"
    if txt_p.is_file():
        t_text, t_enc = _read_inf(txt_p)
        pat_wav = re.compile(
            r"^[ \t]*(?:;+[ \t]*(?:FDV[A-Z_]*[ \t]+)?)?("
            + "|".join(re.escape(k) for k in sorted(txt_wav_targets))
            + r")[ \t]*=",
            re.I,
        )
        t_lines: list[str] = []
        seen_t: set[str] = set()
        cur_sec = ""
        for ln in t_text.splitlines():
            st = ln.strip()
            if st.startswith("[") and st.endswith("]"):
                cur_sec = st[1:-1].strip().lower()
                t_lines.append(ln)
                continue
            if cur_sec in ("sourcedisksfiles", "sourcedisksfiles.amd64"):
                if not st.startswith(";") and pat_xp_sdf.match(ln):
                    t_lines.append(f";NT5 {ln}")
                    removed_inf_refs += 1
                    continue
                m = pat_wav.match(ln)
                if m:
                    k = m.group(1).lower()
                    if k not in seen_t:
                        t_lines.append(f"{k} = {txt_wav_targets[k]}")
                        seen_t.add(k)
                    continue
            elif cur_sec == "strings":
                if not st.startswith(";") and pat_xp_str.match(ln):
                    t_lines.append(f";NT5 {ln}")
                    removed_inf_refs += 1
                    continue
            t_lines.append(ln)
        missing_sdf = [f"{k} = {v}" for k, v in sorted(txt_wav_targets.items()) if k not in seen_t]
        t_lines = _append_sec(t_lines, "SourceDisksFiles", missing_sdf)
        t_lines = _append_sec(t_lines, "Strings", added_str)
        _write_inf(txt_p, "\r\n".join(t_lines) + "\r\n", t_enc)

    # 1b. LAYOUT.INF: uncomment start.wav if FDV commented it, and comment out XP WAV lines & strings
    lay_p = amd64 / "LAYOUT.INF"
    if lay_p.is_file():
        l_text, l_enc = _read_inf(lay_p)
        pat_lstart = re.compile(r"^[ \t]*;+[ \t]*(?:FDV[A-Z_]*[ \t]+)?(start\.wav[ \t]*=.*)$", re.I)
        l_lines: list[str] = []
        cur_sec = ""
        for ln in l_text.splitlines():
            st = ln.strip()
            if st.startswith("[") and st.endswith("]"):
                cur_sec = st[1:-1].strip().lower()
                l_lines.append(ln)
                continue
            if cur_sec in ("sourcedisksfiles", "sourcedisksfiles.amd64") and not st.startswith(";") and pat_xp_sdf.match(ln):
                l_lines.append(f";NT5 {ln}")
                removed_inf_refs += 1
                continue
            if cur_sec == "strings" and not st.startswith(";") and pat_xp_str.match(ln):
                l_lines.append(f";NT5 {ln}")
                removed_inf_refs += 1
                continue
            l_lines.append(pat_lstart.sub(r"\1", ln))
        _write_inf(lay_p, "\r\n".join(l_lines) + "\r\n", l_enc)

    # 2. DOSNET.INF: comment out d*,XP*.wav and uncomment/ensure d1,<nt5 wav> without duplicates
    dos_p = amd64 / "DOSNET.INF"
    if dos_p.is_file():
        d_text, d_enc = _read_inf(dos_p)
        pat_dn_cmt = re.compile(
            r"^[ \t]*;+[ \t]*(?:FDV[A-Z_]*[ \t]+)?(d\d+,[ \t]*("
            + "|".join(re.escape(k) for k in sorted(txt_wav_targets))
            + r")[ \t]*)$",
            re.I,
        )
        d_lines: list[str] = []
        seen_d: set[str] = set()
        for ln in d_text.splitlines():
            st = ln.strip()
            if not st.startswith(";"):
                m_act = re.match(r"^d\d+,[ \t]*([^,\s;]+)", st, re.I)
                if m_act:
                    fname = m_act.group(1).lower()
                    if fname in xp_wav_names:
                        d_lines.append(f";NT5 {ln}")
                        removed_inf_refs += 1
                        continue
                    if fname in txt_wav_targets:
                        seen_d.add(fname)
                d_lines.append(ln)
                continue
            m = pat_dn_cmt.match(ln)
            if m:
                k = m.group(2).lower()
                if k not in seen_d:
                    d_lines.append(m.group(1))
                    seen_d.add(k)
                    continue
            d_lines.append(ln)
        missing_dos = [f"d1,{k}" for k in sorted(txt_wav_targets) if k not in seen_d]
        d_lines = _append_sec(d_lines, "Files", missing_dos)
        _write_inf(dos_p, "\r\n".join(d_lines) + "\r\n", d_enc)

    # 3. HIVEDEF.INF: map Windows 2000 default sound scheme and clear any remaining XP WAV refs
    sound_map = {
        (".default", ".default"):             "ding.wav",
        (".default", "criticalbatteryalarm"): "ding.wav",
        (".default", "deviceconnect"):        "",
        (".default", "devicedisconnect"):     "",
        (".default", "devicefail"):           "",
        (".default", "lowbatteryalarm"):      "ding.wav",
        (".default", "mailbeep"):             "notify.wav",
        (".default", "systemasterisk"):       "chord.wav",
        (".default", "systemexclamation"):    "chord.wav",
        (".default", "systemexit"):           "Windows Logoff Sound.wav",
        (".default", "systemhand"):           "chord.wav",
        (".default", "systemnotification"):   "notify.wav",
        (".default", "systemquestion"):       "chord.wav",
        (".default", "systemstart"):          "Windows Logon Sound.wav",
        (".default", "windowslogoff"):        "Windows Logoff Sound.wav",
        (".default", "windowslogon"):         "Windows Logon Sound.wav",
        ("explorer", "emptyrecyclebin"):      "ding.wav",
        ("explorer", "navigating"):           "start.wav",
    }
    pat_ev = re.compile(
        r'^(HKCU,"AppEvents\\Schemes\\Apps\\([^\\"]+)\\([^\\"]+)\\\.(Current|Default)","",0x[0-9a-fA-F]+,)".*"$',
        re.I,
    )
    pat_xp_ev = re.compile(
        r'^([ \t]*HKCU,"AppEvents\\[^"]+",[^,]*,[^,]*,)"[^"]*(?:%WINDOWS_XP_[A-Z0-9_]+%|Windows XP [^"]*\.wav)[^"]*"[ \t]*$',
        re.I,
    )
    pat_xp_hdef_str = re.compile(
        r'^[ \t]*WINDOWS_XP_[A-Z0-9_]+[ \t]*=[ \t]*"Windows XP [^"]*\.wav"',
        re.I,
    )
    updated_keys = 0
    for sub in ("AMD64", "I386"):
        hd = build_dir / sub / "HIVEDEF.INF"
        if not hd.is_file():
            continue
        h_text, h_enc = _read_inf(hd)
        out_h: list[str] = []
        changed = False
        for ln in h_text.splitlines():
            st = ln.strip()
            if not st.startswith(";"):
                m = pat_ev.match(st)
                if m:
                    k = (m.group(2).lower(), m.group(3).lower())
                    if k in sound_map:
                        wav = sound_map[k]
                        val = f"%SystemRoot%\\media\\{wav}" if wav else ""
                        out_h.append(f'{m.group(1)}"{val}"')
                        updated_keys += 1
                        changed = True
                        continue
                m_xp = pat_xp_ev.match(ln)
                if m_xp:
                    out_h.append(f'{m_xp.group(1)}""')
                    updated_keys += 1
                    changed = True
                    continue
            out_h.append(ln)

        # Comment out unused WINDOWS_XP_* string definitions if no active line still references them
        still_used = any(
            not ln.lstrip().startswith(";") and re.search(r"%WINDOWS_XP_[A-Z0-9_]+%", ln, re.I)
            for ln in out_h
        )
        if not still_used:
            final_h: list[str] = []
            for ln in out_h:
                if not ln.lstrip().startswith(";") and pat_xp_hdef_str.match(ln):
                    final_h.append(f";NT5 {ln}")
                    removed_inf_refs += 1
                    changed = True
                else:
                    final_h.append(ln)
            out_h = final_h

        if changed:
            _write_inf(hd, "\r\n".join(out_h) + "\r\n", h_enc)

    print(
        f"  [sounds] staged {copied} NT5 WAVs, purged {removed_files} XP WAV files "
        f"({removed_inf_refs} INF refs), updated {updated_keys} AppEvents entries"
    )
    return updated_keys



def patch_nt5_screensaver(build_dir: Path, nt5_dir: Path) -> int:
    """Remove logon.scr and replace it with NT5-resources/assets/Flying Windows.scr."""
    import shutil
    scr_src = nt5_dir / "assets" / "Flying Windows.scr"
    if not scr_src.is_file():
        raise FileNotFoundError(f"Missing NT5 screensaver asset: {scr_src}")

    amd64 = build_dir / "AMD64"
    iso_name = "SSFLYWIN.SCR"
    dst_name = "Flying Windows.scr"
    scr_size = scr_src.stat().st_size

    removed_bins = 0
    for sub in ("AMD64", "I386"):
        sdir = build_dir / sub
        if not sdir.is_dir():
            continue
        for fp in list(sdir.iterdir()):
            if fp.is_file() and fp.name.lower() in {
                "logon.sc_", "logon.scr", "wlogon.sc_", "wlogon.scr",
                "ssflywin.sc_", "ssflywin.scr",
            }:
                fp.unlink()
                removed_bins += 1

    shutil.copy2(scr_src, amd64 / iso_name)

    def _read_inf(fp: Path) -> tuple[str, str]:
        raw = fp.read_bytes()
        if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
            return raw.decode("utf-16"), "utf-16"
        return raw.decode("cp1252", errors="replace"), "cp1252"

    def _write_inf(fp: Path, text: str, enc: str) -> None:
        norm = text.replace("\r\n", "\n").replace("\r", "\n").replace("\n", "\r\n")
        fp.write_bytes(norm.encode(enc))

    def _append_sec(lines: list[str], sec_name: str, new_line: str) -> list[str]:
        target = sec_name.lower()
        start, end = None, None
        for idx, ln in enumerate(lines):
            m = re.match(r"^\s*\[([^\]]+)\]", ln)
            if m:
                if start is not None:
                    end = idx
                    break
                if m.group(1).strip().lower() == target:
                    start = idx
        if start is None:
            return lines + ["", f"[{sec_name}]", new_line]
        if end is None:
            end = len(lines)
        pos = end
        while pos > start + 1 and not lines[pos - 1].strip():
            pos -= 1
        return lines[:pos] + [new_line] + lines[pos:]

    hits = removed_bins + 1

    txt_entry = f'ssflywin.scr = 1,,,,,,,2,0,0,"{dst_name}"'
    lay_entry = f'ssflywin.scr = 100,,{scr_size},,,,,2,0,0,"{dst_name}"'
    dos_entry = "d1,ssflywin.scr"

    # 1. TXTSETUP.SIF & LAYOUT.INF
    for inf_name, new_entry in (("TXTSETUP.SIF", txt_entry), ("LAYOUT.INF", lay_entry)):
        fp = amd64 / inf_name
        if not fp.is_file():
            continue
        text, enc = _read_inf(fp)
        lines = text.splitlines()
        out: list[str] = []
        cur_sec = ""
        inserted = False
        has_ssflywin = any(
            re.match(r"^\s*ssflywin\.scr\s*=", ln, re.I)
            for ln in lines
            if not ln.lstrip().startswith(";")
        )
        for ln in lines:
            m = re.match(r"^\s*\[([^\]]+)\]", ln)
            if m:
                cur_sec = m.group(1).strip().lower()
                out.append(ln)
                continue
            if not ln.lstrip().startswith(";") and re.match(r"^\s*w?logon\.scr\s*=", ln, re.I):
                out.append(";NT5 " + ln)
                hits += 1
                if cur_sec in ("sourcedisksfiles", "sourcedisksfiles.amd64") and not inserted and not has_ssflywin:
                    out.append(new_entry)
                    inserted = True
                    hits += 1
            else:
                out.append(ln)
        if not inserted and not has_ssflywin:
            out = _append_sec(out, "SourceDisksFiles", new_entry)
            hits += 1
        _write_inf(fp, "\n".join(out) + "\n", enc)

    # 2. DOSNET.INF
    dos_p = amd64 / "DOSNET.INF"
    if dos_p.is_file():
        text, enc = _read_inf(dos_p)
        lines = text.splitlines()
        out = []
        cur_sec = ""
        inserted = False
        has_ssflywin = any(
            re.match(r"^\s*d\d+\s*,\s*ssflywin\.scr\s*$", ln, re.I)
            for ln in lines
            if not ln.lstrip().startswith(";")
        )
        for ln in lines:
            m = re.match(r"^\s*\[([^\]]+)\]", ln)
            if m:
                cur_sec = m.group(1).strip().lower()
                out.append(ln)
                continue
            if not ln.lstrip().startswith(";") and re.match(r"^\s*d\d+\s*,\s*w?logon\.scr\s*$", ln, re.I):
                out.append(";NT5 " + ln)
                hits += 1
                if cur_sec == "files" and not inserted and not has_ssflywin:
                    out.append(dos_entry)
                    inserted = True
                    hits += 1
            else:
                out.append(ln)
        if not inserted and not has_ssflywin:
            out = _append_sec(out, "Files", dos_entry)
            hits += 1
        _write_inf(dos_p, "\n".join(out) + "\n", enc)

    # 3. HIVEDEF.INF: replace any remaining active logon.scr path (preserves FDV's "(none)")
    hdef_p = amd64 / "HIVEDEF.INF"
    if hdef_p.is_file():
        text, enc = _read_inf(hdef_p)
        new_lines = []
        changed = False
        for ln in text.splitlines():
            if not ln.lstrip().startswith(";") and re.search(r"logon\.scr", ln, re.I):
                ln = re.sub(r"logon\.scr", dst_name, ln, flags=re.I)
                changed = True
                hits += 1
            new_lines.append(ln)
        if changed:
            _write_inf(hdef_p, "\n".join(new_lines) + "\n", enc)

    print(f"  [screensaver] removed logon.scr ({removed_bins} binary), staged {iso_name} -> {dst_name} ({scr_size:,} B)")
    return hits


def apply_nt5_resources(build_dir: Path, nt5_dir: Path) -> None:
    """Main entry point called by build.py immediately before mkisofs."""
    payload_dir = nt5_dir
    if not payload_dir.is_dir():
        raise FileNotFoundError(f"NT5-resources payload directory not found: {payload_dir}")

    print(f"[nt5_resources] Loading scripts and custom resources from {payload_dir} ...")
    ops_by_bin = parse_script_operations(payload_dir)
    banners = load_msgina_banners(payload_dir)
    kernel_bmp1 = payload_dir / "eXPerience2K" / "ntoskrnl" / "1.bmp"

    jobs: list[tuple[Path, str, list[tuple[int | str, int | str, Path]], Path | None]] = []

    all_bins = sorted(set(ops_by_bin.keys()) | set(STRING_OVERRIDES.keys()) | {"winbrand.dll", "usetup.exe"})
    skipped_absent: list[str] = []
    for bin_name in all_bins:
        staged_matches = resolve_staged_files(build_dir, bin_name)
        if not staged_matches:
            skipped_absent.append(bin_name)
            continue
        for sp in staged_matches:
            if bin_name == "usetup.exe" and sp.parent.name.upper() != "AMD64":
                continue
            jobs.append((sp, bin_name, ops_by_bin.get(bin_name, []), None))

    for sub in ("AMD64", "I386"):
        sys32 = build_dir / sub / "SYSTEM32"
        if sys32.is_dir():
            for p_smss in sys32.iterdir():
                if p_smss.is_file() and p_smss.name.lower() == "smss.exe":
                    jobs.append((p_smss, "usetup.exe", [], None))

    if kernel_bmp1.is_file():
        for kname in ("ntoskrnl.exe", "ntkrnlmp.exe"):
            for sp in resolve_staged_files(build_dir, kname):
                if sp.parent.name.upper() == "AMD64":
                    jobs.append((sp, kname, [], kernel_bmp1))

    print(
        f"[nt5_resources] Patching {len(jobs)} staged PE binaries "
        f"(skipping {len(skipped_absent)} stripped/absent targets; ASMS01.CAB untouched for SxS safety) ..."
    )

    patched_files = 0
    total_ops = 0
    errors: list[str] = []
    notes: list[str] = []

    workers = min(8, os.cpu_count() or 4)
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {
            ex.submit(patch_single_target, sp, bn, fops, banners, kbmp): (sp, bn)
            for sp, bn, fops, kbmp in jobs
        }
        for fut in concurrent.futures.as_completed(futs):
            sp, bn = futs[fut]
            try:
                rel, cnt, note = fut.result()
                if cnt > 0:
                    patched_files += 1
                    total_ops += cnt
                    if note:
                        notes.append(f"  {rel}: {note}")
            except Exception as exc:
                errors.append(f"{sp.parent.name}/{sp.name} ({bn}): {exc}")

    if errors:
        print(f"[nt5_resources] ERRORS ({len(errors)}):", file=sys.stderr)
        for e in sorted(errors):
            print(f"  - {e}", file=sys.stderr)
        raise RuntimeError(f"NT5 resource patching failed on {len(errors)} binary(ies)")

    w32k_hits = patch_win32k_watermark(build_dir)
    hive_hits = patch_hivesft_product_name(build_dir)
    txt_hits = patch_txtsetup_branding(build_dir)
    reginst_hits = patch_reginst_ux_defaults(build_dir)
    ux_hits = patch_shell_ux_defaults(build_dir)
    theme_hits = patch_default_ms_sans_serif_theme(build_dir)
    sound_hits = patch_nt5_sound_scheme(build_dir, nt5_dir)
    scr_hits = patch_nt5_screensaver(build_dir, nt5_dir)
    for n in sorted(notes):
        print(n)
    print(
        f"[nt5_resources] Complete: patched {patched_files} PE binaries ({total_ops} resource updates), "
        f"WIN32K watermark={w32k_hits}, INF branding={hive_hits}, TXTSETUP.SIF={txt_hits}, "
        f"shell UX={ux_hits} (REGINST={reginst_hits}), MS Sans Serif theme updates={theme_hits}, NT5 sounds={sound_hits}, NT5 screensaver={scr_hits}."
    )


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser(description="Standalone test runner for stages/nt5_resources.py")
    ap.add_argument("build_dir", type=Path, help="Staged ISO directory (e.g. iso_build_post_sp2_fdv)")
    ap.add_argument("nt5_dir", type=Path, nargs="?", default=Path("NT5-resources"), help="Path to NT5-resources/")
    args = ap.parse_args()
    apply_nt5_resources(args.build_dir.resolve(), args.nt5_dir.resolve())
