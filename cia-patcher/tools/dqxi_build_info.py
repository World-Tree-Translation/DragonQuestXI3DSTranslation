#!/usr/bin/env python3
"""Which DQXI translation build is this file? Reads the build tag engraved in code.bin
(VA 0x79AF98, 104 bytes; format: dqxi-translation-kit dqxikit/formats/build_tag.py).

  python tools/dqxi_build_info.py FILE [--original CODE.BIN | ORIGINAL.CIA] [--json]

FILE may be:
  - a patched CIA (decrypted), or a single NCCH (.cxi/.app);
  - a code.bin (plain, or BLZ-compressed as stored in the ExeFS);
  - a LayerPatches package (.zip with patch.json and code.bps), a CIA patch (.dqxipatch),
    or a bare code.bps: these only carry a DIFF, so --original (the original Japanese
    code.bin, or the original decrypted CIA) is needed to rebuild the code.

Exit code: 0 tag found, 1 no tag (original game, or a build older than the tag),
2 unreadable file / damaged tag.

Requested by the maintainer on 2026-12-11 ("un programme externe qui me permettra de savoir quelle
version est le binaire"). Standalone: needs only dqxi_cia_patcher.py next to tools/."""
import argparse
import json
import os
import struct
import sys
import zipfile
import zlib

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import dqxi_cia_patcher as P  # noqa: E402

IMG_BASE = 0x100000
TAG_VA = 0x79AF98
TAG_LEN = 104
MAGIC = b"DQXIBLD1"
VARIANTS = {1: "layerfs", 2: "cia"}
_HEAD = struct.Struct("<8sBBBBI4sIII32s32sI")


class InfoError(Exception):
    pass


def decode(raw):
    """104 bytes -> dict, None if the slot is empty. Same rules as the kit's decoder."""
    if len(raw) != TAG_LEN:
        raise InfoError("tag area out of the file (code too short: not DQXI's code.bin?)")
    if not any(raw):
        return None
    if struct.unpack_from("<I", raw, _HEAD.size)[0] != zlib.crc32(raw[:_HEAD.size]):
        raise InfoError("build tag damaged (CRC mismatch)")
    (magic, fmt, var, flags, zero, build, lang, files, nbytes, csize, lsha, csha, zero2) = _HEAD.unpack_from(raw)
    if magic != MAGIC or fmt != 1:
        raise InfoError("build tag of an unknown format")
    if var not in VARIANTS or flags & ~3 or zero or zero2:
        raise InfoError("build tag: unexpected field")
    name = lang.rstrip(b"\0")
    if not name or b"\0" in name or not name.isalnum():
        raise InfoError("build tag: unreadable language")
    # flag bit 1: public numbering, build = major << 16 | minor ("v1", "v1.2"); else "b<build>"
    version = None
    if flags & 2:
        if build >> 16 == 0:
            raise InfoError("build tag: version 0")
        version = "v%d" % (build >> 16) + (".%d" % (build & 0xFFFF) if build & 0xFFFF else "")
    return {"lang": name.decode("ascii"), "build": build, "version": version,
            "label": version or "b%d" % build, "variant": VARIANTS[var], "test": bool(flags & 1),
            "romfs_files": files, "romfs_bytes": nbytes, "romfs_list_sha256": lsha.hex(),
            "code_ips_size": csize, "code_ips_sha256": csha.hex()}


def tag_of(code):
    off = TAG_VA - IMG_BASE
    return decode(bytes(code[off:off + TAG_LEN]))


def plain_code(data):
    """code.bin as stored: plain, or BLZ-compressed (ExeFS .code)."""
    off = TAG_VA - IMG_BASE
    if len(data) >= off + TAG_LEN:
        return data
    try:
        return P.code_decompress(data)
    except P.PatchError:
        raise InfoError("not a code.bin (too short, and not BLZ-compressed)") from None


def code_of_ncch(fh, base, size):
    n = P.Ncch(P.Region(fh, base, size))
    code = dict(n.exefs_files).get(".code")
    if code is None:
        raise InfoError("ExeFS without .code")
    return P.code_decompress(code) if n.code_compressed else code


def code_of_file(path):
    """Plain code from a CIA, an NCCH or a code.bin."""
    size = os.path.getsize(path)
    with open(path, "rb") as fh:
        head = fh.read(0x200)
        if head[0x100:0x104] == b"NCCH":
            return code_of_ncch(fh, 0, size)
        if head[0x100:0x104] == b"NCSD":
            raise InfoError("cartridge image (.3ds/.cci): build a CIA from it first (GodMode9)")
        if len(head) >= 4 and struct.unpack_from("<I", head, 0)[0] == 0x2020:
            cia = P.Cia(fh, size)
            c0 = cia.boot()
            if c0.encrypted:
                raise InfoError("encrypted CIA: decrypt it first")
            return code_of_ncch(fh, c0.offset, c0.size)
        fh.seek(0)
        return plain_code(fh.read())


def code_patch_of(path):
    """(kind, bps bytes) from a LayerPatches zip, a .dqxipatch or a bare .bps."""
    with open(path, "rb") as f:
        if f.read(4) == b"BPS1":
            return "code.bps", open(path, "rb").read()
    try:
        z = zipfile.ZipFile(path)
    except zipfile.BadZipFile:
        return None
    names = set(z.namelist())
    if "patch.json" in names:
        if "code.bps" not in names:
            raise InfoError("LayerPatches package without code.bps: no build tag to read")
        return "LayerPatches package", z.read("code.bps")
    if "manifest.json" in names:
        m = json.loads(z.read("manifest.json"))
        for e in m.get("files", []):
            if e.get("target") == "exefs/.code":
                return "CIA patch (.dqxipatch)", z.read(e["patch"])
        raise InfoError("CIA patch without a code patch")
    raise InfoError("zip that is neither a LayerPatches package nor a CIA patch")


def info(path, original=None):
    patch = code_patch_of(path)
    if patch:
        kind, bps = patch
        if not original:
            raise InfoError("%s: it only holds a diff; give the original code.bin or CIA with --original" % kind)
        try:
            code = P.bps_apply(code_of_file(original), bps)
        except P.PatchError as e:
            raise InfoError("the code patch does not apply to --original (%s)" % e) from None
    else:
        kind, code = "code", code_of_file(path)
    return kind, tag_of(code)


def main():
    ap = argparse.ArgumentParser(description="Read the build tag of a DQXI translation file.")
    ap.add_argument("file")
    ap.add_argument("--original", help="original Japanese code.bin or decrypted CIA (for packages and patches)")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    try:
        kind, t = info(a.file, a.original)
    except (InfoError, P.PatchError, OSError, ValueError) as e:
        print("error: %s" % e, file=sys.stderr)
        return 2
    if a.json:
        print(json.dumps({"file": a.file, "kind": kind, "tag": t}, indent=1))
    elif t is None:
        print("%s: no build tag (original game, or a build made before the tag existed)" % a.file)
    else:
        print("%s: %s %s, %s%s" % (a.file, t["lang"], t["label"], t["variant"], ", TEST build" if t["test"] else ""))
        print("  romfs: %d files, %d bytes, list %s" % (t["romfs_files"], t["romfs_bytes"], t["romfs_list_sha256"][:16]))
        print("  code.ips of the build: %d bytes, sha256 %s" % (t["code_ips_size"], t["code_ips_sha256"][:16]))
    return 0 if t else 1


if __name__ == "__main__":
    sys.exit(main())
