#!/usr/bin/env python3
"""DQXI 3DS English translation - CIA patcher.

Applies a .dqxipatch file to YOUR OWN decrypted CIA of the Japanese
"Dragon Quest XI" (3DS, title ID 0004000000199200) and writes a new CIA.

    python dqxi_cia_patcher.py GAME.cia dqxi-en-bNN.dqxipatch [--out OUT.cia] [--force]

The input file is never modified. Nothing is written unless every check
passes: the output is first written to "<out>.partial", re-read and verified,
and only then renamed.

Requirements: Python 3.10 or newer, standard library only. No keys, no
decryption: an encrypted CIA is refused, with the GodMode9 steps to decrypt it.
The produced CIA is NOT re-signed: installing it needs a console running
custom firmware that accepts invalid signatures (recent Luma3DS).

The patch file contains only differences (BPS deltas) and SHA-256 hashes,
never game data. Do not redistribute the CIA you produce.
"""
import argparse
import hashlib
import io
import json
import os
import struct
import sys
import time
import zipfile
import zlib
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

TOOL_VERSION = "1.0.0"
TITLE_ID = 0x0004000000199200
PATCH_FORMAT = "dqxi-cia-patch"
PATCH_FORMAT_VERSION = 2

# The anti-piracy screen of the CIA patch is part of the translated files
# themselves (code.bin and ui/title.pack, where the message is stored encrypted):
# it is in their deltas and checked by their result hashes like every other
# file. Format 2: no separate message entry any more.

MEDIA = 0x200
CHUNK = 8 << 20

# No key and no decryption here, on purpose: GodMode9 decrypts with the keys
# of the user's own console, and a console able to install the result
# (Luma3DS) can run GodMode9.
HOW_TO_DECRYPT = """
How to get a decrypted CIA of your game with GodMode9 (on your console, Luma3DS installed):
  - Game card: insert it, open GodMode9 (hold START while powering on), go to
    [C:] GAMECART, press A on the .3ds file > "NCSD image options..." >
    "Build CIA from file".
  - eShop / installed game: HOME button in GodMode9 > "Title manager" >
    "[A:] SD CARD" > Dragon Quest XI > "Build CIA (standard)".
  - Then press A on the new .cia (in sd:/gm9/out/) > "CIA image options..." >
    "Decrypt file (SD output)". If GodMode9 says it is already decrypted, keep it.
  Copy the decrypted .cia from sd:/gm9/out/ to your computer and run the patcher on it.
  Use the base game, not the update (title 0004000E00199200)."""


class PatchError(Exception):
    """Any refusal. The message is shown to the user as is."""


def _align(x, a):
    return (x + a - 1) // a * a


def _sha(data):
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------- BPS
# Decoder for BPS patches (byuu/Near), as strict as the one of LayerPatches
# (3ds-patch-tools, tools/bps.py and source/bps.c).

def _bps_varint(buf, pos, end):
    data, shift = 0, 1
    while pos < end:
        x = buf[pos]
        pos += 1
        data += (x & 0x7F) * shift
        if x & 0x80:
            return data, pos
        shift <<= 7
        data += shift
        if shift > (1 << 56):
            raise PatchError("BPS: integer too long")
    raise PatchError("BPS: truncated integer")


def bps_open(patch):
    """-> (source size, target size, metadata bytes, start of actions, end of actions)"""
    if len(patch) < 4 + 3 + 12 or patch[:4] != b"BPS1":
        raise PatchError("BPS: not a BPS patch")
    end = len(patch) - 12
    ss, p = _bps_varint(patch, 4, end)
    ts, p = _bps_varint(patch, p, end)
    ms, p = _bps_varint(patch, p, end)
    if ms > end - p:
        raise PatchError("BPS: metadata longer than the patch")
    return ss, ts, bytes(patch[p:p + ms]), p + ms, end


def bps_apply(source, patch):
    ss, ts, _, p, end = bps_open(patch)
    crc_s, crc_t, crc_p = struct.unpack("<III", patch[-12:])
    if zlib.crc32(patch[:-4]) != crc_p:
        raise PatchError("BPS: corrupted patch (patch CRC)")
    if len(source) != ss or zlib.crc32(source) != crc_s:
        raise PatchError("BPS: the original file is not the expected one")
    out = bytearray()
    src_rel = tgt_rel = 0
    while p < end:
        d, p = _bps_varint(patch, p, end)
        mode, length = d & 3, (d >> 2) + 1
        o = len(out)
        if length > ts - o:
            raise PatchError("BPS: action past the end of the target")
        if mode == 0:
            if o + length > len(source):
                raise PatchError("BPS: read past the end of the source")
            out += source[o:o + length]
        elif mode == 1:
            if length > end - p:
                raise PatchError("BPS: literal overflows the patch footer")
            out += patch[p:p + length]
            p += length
        else:
            d, p = _bps_varint(patch, p, end)
            delta = -(d >> 1) if d & 1 else d >> 1
            if mode == 2:
                src_rel += delta
                if src_rel < 0 or src_rel + length > len(source):
                    raise PatchError("BPS: copy outside the source")
                out += source[src_rel:src_rel + length]
                src_rel += length
            else:
                tgt_rel += delta
                if tgt_rel < 0 or tgt_rel >= o:
                    raise PatchError("BPS: copy outside the target")
                if tgt_rel + length <= o:
                    out += out[tgt_rel:tgt_rel + length]
                else:
                    period = o - tgt_rel
                    motif = bytes(out[tgt_rel:o])
                    out += (motif * (length // period + 1))[:length]
                tgt_rel += length
    if len(out) != ts:
        raise PatchError("BPS: target not fully described")
    if zlib.crc32(out) != crc_t:
        raise PatchError("BPS: wrong result (target CRC)")
    return bytes(out)


# ---------------------------------------------------------------- BLZ / PACA
# Backwards LZ of DQXI (code.bin and PACA archives). Exact copy of the
# translation kit's compressor (dqxikit/formats/blz.py) and of its C port in
# LayerPatches (source/blz.c): same tokens, same serialisation, so that the
# recompressed archive is byte-identical to the translation build.

def blz_decompress(comp, dec_len):
    n = len(comp)
    if n < 8:
        raise PatchError("BLZ: stream too short")
    out = bytearray(dec_len)
    enc_hdr = int.from_bytes(comp[n - 8:n - 4], "little")
    inc_len = int.from_bytes(comp[n - 4:n], "little")
    enc_len = enc_hdr & 0xFFFFFF
    hdr_len = enc_hdr >> 24
    raw = n - enc_len
    if raw < 0 or hdr_len > enc_len or n + inc_len != dec_len:
        raise PatchError("BLZ: bad footer")
    out[0:raw] = comp[0:raw]
    rp = n - hdr_len
    wp = n + inc_len
    try:
        while rp > raw:
            rp -= 1
            flags = comp[rp]
            for _ in range(8):
                if rp <= raw:
                    break
                if flags & 0x80 == 0:
                    rp -= 1
                    wp -= 1
                    out[wp] = comp[rp]
                else:
                    b_hi = comp[rp - 1]
                    b_lo = comp[rp - 2]
                    rp -= 2
                    length = (b_hi >> 4) + 3
                    disp = ((b_hi & 0xF) << 8 | b_lo) + 3
                    for _ in range(length):
                        wp -= 1
                        out[wp] = out[wp + disp]
                flags = (flags << 1) & 0xFF
    except IndexError:
        raise PatchError("BLZ: corrupted stream") from None
    if wp != raw:
        raise PatchError("BLZ: corrupted stream")
    return bytes(out)


def code_decompress(comp):
    """ExeFS .code compressed with BLZ -> plain code."""
    if len(comp) < 8:
        raise PatchError("code: too short")
    inc = int.from_bytes(comp[-4:], "little")
    return blz_decompress(comp, len(comp) + inc)


_MIN_M, _MAX_M, _MAX_D = 3, 18, 4098


def _blz_tokenize(data, max_tok):
    """dqxikit _tokenize, stopped after max_tok tokens (greedy: a prefix of
    the full tokenisation)."""
    M = len(data)
    R = data[::-1]
    head = {}
    prevpos = [-1] * M
    tokens = []
    r = 0
    while r < M and len(tokens) < max_tok:
        best_l, best_d = 0, 0
        if r + _MIN_M <= M:
            cand = head.get(R[r] | (R[r + 1] << 8) | (R[r + 2] << 16), -1)
            chain = 0
            while cand >= 0 and r - cand <= _MAX_D and chain < 128:
                d = r - cand
                if d >= _MIN_M:
                    l = 0
                    maxl = min(_MAX_M, M - r)
                    while l < maxl and R[r + l] == R[cand + l]:
                        l += 1
                    if l > best_l:
                        best_l, best_d = l, d
                        if l == _MAX_M:
                            break
                cand = prevpos[cand]
                chain += 1
        if best_l >= _MIN_M:
            end = r + best_l
            while r < end:
                if r + _MIN_M <= M:
                    k = R[r] | (R[r + 1] << 8) | (R[r + 2] << 16)
                    prevpos[r] = head.get(k, -1)
                    head[k] = r
                r += 1
            tokens.append((best_l, best_d))
        else:
            if r + _MIN_M <= M:
                k = R[r] | (R[r + 1] << 8) | (R[r + 2] << 16)
                prevpos[r] = head.get(k, -1)
                head[k] = r
            tokens.append((R[r],))
            r += 1
    return tokens


def _blz_serialize(tokens):
    mem = bytearray()
    for i in range(0, len(tokens), 8):
        flag = 0
        body = bytearray()
        for bit, tok in enumerate(tokens[i:i + 8]):
            if len(tok) == 2:
                flag |= (0x80 >> bit)
                l, d = tok
                body.append(((l - 3) << 4) | (((d - 3) >> 8) & 0xF))
                body.append((d - 3) & 0xFF)
            else:
                body.append(tok[0])
        mem.append(flag)
        mem += body
    return bytes(reversed(mem))


def _blz_inplace_ok(body, dec_len, expected):
    """Decode body IN PLACE, as the game does, and compare with expected."""
    comp = len(body)
    if comp > dec_len or comp < 8:
        return False
    buf = bytearray(dec_len)
    buf[0:comp] = body
    end = comp
    enc_hdr = int.from_bytes(buf[end - 8:end - 4], "little")
    inc = int.from_bytes(buf[end - 4:end], "little")
    enc_len = enc_hdr & 0xFFFFFF
    hdr_len = enc_hdr >> 24
    raw = end - enc_len
    rp = end - hdr_len
    wp = end + inc
    if wp != dec_len or raw < 0:
        return False
    while rp > raw:
        rp -= 1
        flags = buf[rp]
        for _ in range(8):
            if rp <= raw:
                break
            if flags & 0x80 == 0:
                rp -= 1
                wp -= 1
                if wp < 0 or rp < 0:
                    return False
                buf[wp] = buf[rp]
            else:
                b_hi = buf[rp - 1]
                b_lo = buf[rp - 2]
                rp -= 2
                length = (b_hi >> 4) + 3
                disp = ((b_hi & 0xF) << 8 | b_lo) + 3
                for _ in range(length):
                    wp -= 1
                    if wp < 0 or wp + disp >= dec_len:
                        return False
                    buf[wp] = buf[wp + disp]
            flags = (flags << 1) & 0xFF
    return wp == raw and bytes(buf[:dec_len]) == expected


def paca_decompress(raw):
    """PACA archive -> PACK bytes (same size field, magic "PACK")."""
    if len(raw) < 16 or raw[:4] != b"PACA":
        raise PatchError("PACA: not a PACA archive")
    dec = int.from_bytes(raw[4:8], "little")
    if dec < 8:
        raise PatchError("PACA: bad size")
    return b"PACK" + bytes(raw[4:8]) + blz_decompress(raw[8:], dec - 8)


def paca_compress_k(pack, k):
    """PACK -> PACA keeping the first k tokens compressed (the build's choice,
    stored in the patch). Verified by an in-place decode."""
    if len(pack) < 8 or pack[:4] not in (b"PACK", b"PACA"):
        raise PatchError("PACA: not a PACK archive")
    data = bytes(pack[8:])
    DEC = len(data)
    tokens = _blz_tokenize(data, k)
    if k > len(tokens):
        raise PatchError("PACA: token count out of range")
    covered = sum(1 if len(t) == 1 else t[0] for t in tokens)
    Rr = DEC - covered
    tr = _blz_serialize(tokens)
    enc_len = len(tr) + 8
    comp = Rr + enc_len
    if comp > DEC:
        raise PatchError("PACA: recompression does not fit")
    body = data[:Rr] + tr + struct.pack("<II", (8 << 24) | (enc_len & 0xFFFFFF), DEC - comp)
    if not _blz_inplace_ok(body, DEC, data):
        raise PatchError("PACA: recompressed stream is not safe to decode in place")
    return b"PACA" + struct.pack("<I", len(pack)) + body


def apply_delta(source, patch):
    """LayerPatches BPS entry: metadata may say that the patch applies to the
    decompressed PACA ("src": "paca") and that the result is recompressed
    ("dst": {"paca": k}), with the final size and CRC32."""
    _, _, meta, _, _ = bps_open(patch)
    x = {}
    if meta:
        try:
            x = json.loads(meta.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise PatchError("BPS: unreadable metadata") from None
        if not isinstance(x, dict) or set(x) - {"src", "dst", "size", "crc"}:
            raise PatchError("BPS: unknown metadata")
    src_paca = x.get("src") == "paca"
    if "src" in x and not src_paca:
        raise PatchError("BPS: unknown source transform")
    k = None
    if "dst" in x:
        dst = x["dst"]
        if not (isinstance(dst, dict) and set(dst) == {"paca"} and isinstance(dst["paca"], int)
                and dst["paca"] >= 0):
            raise PatchError("BPS: unknown target transform")
        k = dst["paca"]
    if (src_paca or k is not None) and not (isinstance(x.get("size"), int) and isinstance(x.get("crc"), int)):
        raise PatchError("BPS: a transform without final size and CRC")
    if src_paca:
        source = paca_decompress(source)
    out = bps_apply(source, patch)
    if k is not None:
        out = paca_compress_k(out, k)
    if "size" in x and (len(out) != x["size"] or zlib.crc32(out) != x["crc"]):
        raise PatchError("PACA: recompression gave a different file")
    return out


# ---------------------------------------------------------------- CIA / TMD

_SIG_SIZES = {0x10000: 0x200 + 0x3C, 0x10001: 0x100 + 0x3C, 0x10002: 0x3C + 0x40,
              0x10003: 0x200 + 0x3C, 0x10004: 0x100 + 0x3C, 0x10005: 0x3C + 0x40}


class Content:
    __slots__ = ("cid", "index", "ctype", "size", "hash", "offset")

    def __init__(self, rec):
        self.cid, self.index, self.ctype, self.size = struct.unpack(">IHHQ", rec[:16])
        self.hash = bytes(rec[16:48])
        self.offset = None

    @property
    def encrypted(self):
        return bool(self.ctype & 1)


class Cia:
    """Reader of a CIA file. Contents are not loaded."""

    def __init__(self, fh, size):
        self.fh = fh
        fh.seek(0)
        hdr = fh.read(0x2020)
        if len(hdr) < 0x2020:
            raise PatchError("not a CIA file (too short)")
        (self.header_size, self.type, self.version, self.cert_size, self.tik_size,
         self.tmd_size, self.meta_size, self.content_size) = struct.unpack_from("<IHHIIIIQ", hdr, 0)
        if self.header_size != 0x2020 or self.type != 0:
            raise PatchError("not a CIA file (bad header)")
        self.header = bytes(hdr)
        self.cert_off = _align(self.header_size, 64)
        self.tik_off = self.cert_off + _align(self.cert_size, 64)
        self.tmd_off = self.tik_off + _align(self.tik_size, 64)
        self.content_off = self.tmd_off + _align(self.tmd_size, 64)
        self.meta_off = self.content_off + _align(self.content_size, 64)
        end = self.meta_off + self.meta_size
        if end > size or self.tmd_size < 0x200:
            raise PatchError("not a CIA file (sections outside the file)")
        fh.seek(self.tmd_off)
        self.tmd = bytearray(fh.read(self.tmd_size))
        sig = struct.unpack_from(">I", self.tmd, 0)[0]
        if sig not in _SIG_SIZES:
            raise PatchError("CIA: unknown TMD signature type")
        self.th = 4 + _SIG_SIZES[sig]                    # TMD header offset
        th = self.th
        self.title_id = struct.unpack_from(">Q", self.tmd, th + 0x4C)[0]
        self.title_version = struct.unpack_from(">H", self.tmd, th + 0x9C)[0]
        count = struct.unpack_from(">H", self.tmd, th + 0x9E)[0]
        self.chunks_off = th + 0xC4 + 0x900
        if self.chunks_off + 0x30 * count > len(self.tmd):
            raise PatchError("CIA: truncated TMD")
        self.contents = [Content(self.tmd[self.chunks_off + 0x30 * i:self.chunks_off + 0x30 * (i + 1)])
                         for i in range(count)]
        off = self.content_off
        present = []
        for c in self.contents:
            if c.index >= 0x10000 or not (self.header[0x20 + c.index // 8] & (0x80 >> (c.index % 8))):
                continue
            off = _align(off, 64)
            c.offset = off
            off += c.size
            present.append(c)
        self.present = present
        if off - self.content_off > self.content_size or off > size:
            raise PatchError("CIA: contents outside the file")

    def boot(self):
        for c in self.present:
            if c.index == 0:
                return c
        raise PatchError("CIA: no content 0 (game)")

    def section(self, off, size):
        self.fh.seek(off)
        return self.fh.read(size)


def tmd_rehash(tmd, th, count):
    """Recompute the content info record hashes and the header hash."""
    chunks_off = th + 0xC4 + 0x900
    for i in range(64):
        rec = th + 0xC4 + 0x24 * i
        first, n = struct.unpack_from(">HH", tmd, rec)
        if n == 0:
            continue
        if first + n > count:
            raise PatchError("CIA: bad TMD content info record")
        tmd[rec + 4:rec + 0x24] = hashlib.sha256(
            bytes(tmd[chunks_off + 0x30 * first:chunks_off + 0x30 * (first + n)])).digest()
    tmd[th + 0xA4:th + 0xC4] = hashlib.sha256(bytes(tmd[th + 0xC4:th + 0xC4 + 0x900])).digest()


def tmd_check(tmd, th, count):
    copy = bytearray(tmd)
    tmd_rehash(copy, th, count)
    return copy == tmd


# ---------------------------------------------------------------- NCCH / ExeFS

class Region:
    """Read-only window into a file."""

    def __init__(self, fh, base, size):
        self.fh, self.base, self.size = fh, base, size

    def read(self, off, n):
        if off < 0 or n < 0 or off + n > self.size:
            raise PatchError("read outside of the content (truncated file?)")
        self.fh.seek(self.base + off)
        b = self.fh.read(n)
        if len(b) != n:
            raise PatchError("unexpected end of file")
        return b


class Ncch:
    def __init__(self, region):
        self.r = region
        h = region.read(0, 0x200)
        if h[0x100:0x104] != b"NCCH":
            raise PatchError("the game content is not readable: the CIA is encrypted."
                             + HOW_TO_DECRYPT)
        self.header = bytearray(h)
        self.flags = h[0x188:0x190]
        self.unit = MEDIA << self.flags[6]
        if not (self.flags[7] & 0x04):
            raise PatchError("the game content (NCCH) is encrypted." + HOW_TO_DECRYPT)
        u = self.unit
        self.program_id = struct.unpack_from("<Q", h, 0x118)[0]
        self.content_units = struct.unpack_from("<I", h, 0x104)[0]
        self.exh_size = struct.unpack_from("<I", h, 0x180)[0]
        self.plain = [x * u for x in struct.unpack_from("<II", h, 0x190)]
        self.logo = [x * u for x in struct.unpack_from("<II", h, 0x198)]
        self.exefs = [x * u for x in struct.unpack_from("<II", h, 0x1A0)]
        self.exefs_hash_units = struct.unpack_from("<I", h, 0x1A8)[0]
        self.romfs = [x * u for x in struct.unpack_from("<II", h, 0x1B0)]
        self.romfs_hash_units = struct.unpack_from("<I", h, 0x1B8)[0]
        if self.exh_size != 0x400:
            raise PatchError("NCCH: unexpected extended header size")
        self.exheader = bytearray(region.read(0x200, 0x800))
        if hashlib.sha256(self.exheader[:0x400]).digest() != bytes(h[0x160:0x180]):
            raise PatchError("NCCH: extended header hash mismatch (encrypted or damaged content)")
        if not self.exefs[1] or not self.romfs[1]:
            raise PatchError("NCCH: no ExeFS or no RomFS")
        eh = region.read(self.exefs[0], self.exefs_hash_units * u)
        if hashlib.sha256(eh).digest() != bytes(h[0x1C0:0x1E0]):
            raise PatchError("NCCH: ExeFS hash mismatch (encrypted or damaged content)")
        rh = region.read(self.romfs[0], self.romfs_hash_units * u)
        if hashlib.sha256(rh).digest() != bytes(h[0x1E0:0x200]):
            raise PatchError("NCCH: RomFS hash mismatch (encrypted or damaged content)")
        self.romfs_superblock = _sha(rh)
        self.exefs_files = exefs_parse(region, self.exefs[0])

    @property
    def code_compressed(self):
        return bool(self.exheader[0xD] & 1)


def exefs_parse(region, base):
    """-> list of (name, bytes), in header order. Hashes checked."""
    hdr = region.read(base, 0x200)
    files = []
    for i in range(10):
        name, off, size = struct.unpack_from("<8sII", hdr, i * 16)
        name = name.rstrip(b"\0").decode("ascii", "replace")
        if not name:
            continue
        data = region.read(base + 0x200 + off, size)
        want = hdr[0xC0 + 0x20 * (9 - i):0xC0 + 0x20 * (10 - i)]
        if hashlib.sha256(data).digest() != want:
            raise PatchError(f"ExeFS: hash mismatch for '{name}' (encrypted or damaged content)")
        files.append((name, data))
    return files


def exefs_build(files):
    if len(files) > 10:
        raise PatchError("ExeFS: too many files")
    hdr = bytearray(0x200)
    body = bytearray()
    for i, (name, data) in enumerate(files):
        nb = name.encode("ascii")
        if len(nb) > 8:
            raise PatchError("ExeFS: name too long")
        off = len(body)
        struct.pack_into("<8sII", hdr, i * 16, nb, off, len(data))
        hdr[0xC0 + 0x20 * (9 - i):0xC0 + 0x20 * (10 - i)] = hashlib.sha256(data).digest()
        body += data
        body += bytes(_align(len(body), MEDIA) - len(body))
    return bytes(hdr + body)


# ---------------------------------------------------------------- RomFS

_NONE = 0xFFFFFFFF


class RomfsFile:
    __slots__ = ("path", "meta_pos", "offset", "size")

    def __init__(self, path, meta_pos, offset, size):
        self.path, self.meta_pos, self.offset, self.size = path, meta_pos, offset, size


class Romfs:
    """RomFS (IVFC) of an NCCH: level 3 tables and file list."""

    def __init__(self, region, base):
        self.r, self.base = region, base
        h = region.read(base, 0x60)
        if h[:4] != b"IVFC" or struct.unpack_from("<I", h, 4)[0] != 0x10000:
            raise PatchError("RomFS: bad IVFC header")
        self.ivfc = bytearray(h)
        self.master_size = struct.unpack_from("<I", h, 8)[0]
        self.levels = [struct.unpack_from("<QQI", h, 0xC + 0x18 * i) for i in range(3)]
        bs = [1 << lv[2] for lv in self.levels]
        if any(b < 0x200 or b > 0x100000 for b in bs):
            raise PatchError("RomFS: bad block size")
        self.l3_off = _align(0x60 + self.master_size, bs[2])
        self.l3_size = self.levels[2][1]
        self.l1_off = _align(self.l3_off + self.l3_size, bs[0])
        self.l2_off = _align(self.l1_off + self.levels[0][1], bs[1])
        l3 = region.read(base + self.l3_off, 0x28)
        f = struct.unpack("<10I", l3)
        if f[0] != 0x28:
            raise PatchError("RomFS: bad level 3 header")
        self.l3hdr = f
        self.data_off = f[9]
        if self.data_off > self.l3_size:
            raise PatchError("RomFS: bad level 3 header")
        self.l3meta = bytearray(region.read(base + self.l3_off, self.data_off))
        self.files = self._walk()

    def _walk(self):
        m = self.l3meta
        dmeta, dsize = self.l3hdr[3], self.l3hdr[4]
        fmeta, fsize = self.l3hdr[7], self.l3hdr[8]
        files = []
        seen = set()

        def name_at(base, pos, size, head):
            if pos + head > size:
                raise PatchError("RomFS: bad table entry")
            nlen = struct.unpack_from("<I", m, base + pos + head - 4)[0]
            if pos + head + nlen > size or nlen % 2:
                raise PatchError("RomFS: bad table entry")
            return m[base + pos + head:base + pos + head + nlen].decode("utf-16-le")

        stack = [(0, "")]
        while stack:
            dpos, dpath = stack.pop()
            if dpos in seen or dpos + 0x18 > dsize:
                raise PatchError("RomFS: bad directory table")
            seen.add(dpos)
            _, _, child, fpos, _, _ = struct.unpack_from("<6I", m, dmeta + dpos)
            fcount = 0
            while fpos != _NONE:
                if fpos + 0x20 > fsize or fcount > 1 << 20:
                    raise PatchError("RomFS: bad file table")
                _, nxt, off, size, _, _ = struct.unpack_from("<IIQQII", m, fmeta + fpos)
                name = name_at(fmeta, fpos, fsize, 0x20)
                if off + size > self.l3_size - self.data_off:
                    raise PatchError("RomFS: file outside of level 3")
                files.append(RomfsFile(dpath + name, fmeta + fpos, off, size))
                fpos = nxt
                fcount += 1
            while child != _NONE:
                cname = name_at(dmeta, child, dsize, 0x18)
                stack.append((child, dpath + cname + "/"))
                child = struct.unpack_from("<I", m, dmeta + child + 4)[0]
        return files

    def read_file(self, f):
        return self.r.read(self.base + self.l3_off + self.data_off + f.offset, f.size)

    def verify(self, progress=None):
        """Check the whole IVFC hash tree (reads all of level 3)."""
        u = self.r
        bs = [1 << lv[2] for lv in self.levels]
        master = u.read(self.base + 0x60, self.master_size)
        l1 = u.read(self.base + self.l1_off, self.levels[0][1])
        l2 = u.read(self.base + self.l2_off, self.levels[1][1])
        if _hash_blocks(l1, bs[0]) != master:
            raise PatchError("RomFS: level 1 hash mismatch")
        if _hash_blocks(l2, bs[1]) != l1[:_align(len(l2), bs[1]) // bs[1] * 32]:
            raise PatchError("RomFS: level 2 hash mismatch")
        n3 = _align(self.l3_size, bs[2]) // bs[2]
        if len(l2) < n3 * 32:
            raise PatchError("RomFS: level 2 too short")
        step = max(1, CHUNK // bs[2])
        done = 0
        for i in range(0, n3, step):
            cnt = min(step, n3 - i)
            start = i * bs[2]
            n = min(cnt * bs[2], self.l3_size - start)
            data = u.read(self.base + self.l3_off + start, n)
            if _hash_blocks(data, bs[2]) != l2[i * 32:(i + cnt) * 32]:
                raise PatchError("RomFS: level 3 hash mismatch (damaged data)")
            done += n
            if progress:
                progress(done, self.l3_size)


def _hash_blocks(data, bs):
    out = bytearray()
    for i in range(0, len(data), bs):
        blk = data[i:i + bs]
        if len(blk) < bs:
            blk = bytes(blk) + bytes(bs - len(blk))
        out += hashlib.sha256(blk).digest()
    return bytes(out)


class _BlockHashWriter:
    """Writes level 3 and hashes it per block as it goes."""

    def __init__(self, out, bs):
        self.out, self.bs = out, bs
        self.pending = bytearray()
        self.hashes = bytearray()
        self.size = 0

    def write(self, data):
        self.out.write(data)
        self.size += len(data)
        self.pending += data
        if len(self.pending) >= self.bs:
            n = len(self.pending) // self.bs * self.bs
            mv = memoryview(self.pending)
            for i in range(0, n, self.bs):
                self.hashes += hashlib.sha256(mv[i:i + self.bs]).digest()
            mv.release()
            del self.pending[:n]

    def zeros(self, n):
        while n > 0:
            k = min(n, CHUNK)
            self.write(bytes(k))
            n -= k

    def finish(self):
        if self.pending:
            self.hashes += hashlib.sha256(bytes(self.pending) + bytes(self.bs - len(self.pending))).digest()
            self.pending = bytearray()
        return bytes(self.hashes)


def romfs_layout(romfs, sizes):
    """New level 3 file offsets. Files keep their order in the data area and
    the gaps the original had beyond 16-byte alignment. sizes: {path: size}."""
    order = sorted(romfs.files, key=lambda f: (f.offset, f.meta_pos))
    new = {}
    prev_orig = prev_new = 0
    for f in order:
        base_orig = _align(prev_orig, 16)
        gap = f.offset - base_orig
        if gap < 0:
            raise PatchError("RomFS: overlapping files in the original")
        off = _align(prev_new, 16) + gap
        size = sizes.get(f.path, f.size)
        new[f.path] = (off, size)
        prev_orig = max(prev_orig, f.offset + f.size)
        prev_new = max(prev_new, off + size)
    return order, new, prev_new


def romfs_write(out, romfs, replaced, log=None):
    """Write a new RomFS at the current position of `out`. replaced: {path:
    bytes}. Returns (romfs size, superblock hash, hash region units)."""
    start = out.tell()
    bs = [1 << lv[2] for lv in romfs.levels]
    sizes = {p: len(d) for p, d in replaced.items()}
    order, new, data_end = romfs_layout(romfs, sizes)
    meta = bytearray(romfs.l3meta)
    for f in romfs.files:
        off, size = new[f.path]
        struct.pack_into("<QQ", meta, f.meta_pos + 8, off, size)
    l3_size = romfs.data_off + data_end
    n3 = _align(l3_size, bs[2]) // bs[2]
    l2_size = n3 * 32
    n2 = _align(l2_size, bs[1]) // bs[1]
    l1_size = n2 * 32
    n1 = _align(l1_size, bs[0]) // bs[0]
    master_size = n1 * 32
    l3_off = _align(0x60 + master_size, bs[2])
    out.write(bytes(l3_off))                         # header + master hash: written last
    w = _BlockHashWriter(out, bs[2])
    w.write(bytes(meta))
    pos = 0
    total = len(order)
    for i, f in enumerate(order):
        off, size = new[f.path]
        w.zeros(off - pos)
        if f.path in replaced:
            w.write(replaced[f.path])
        else:
            src = romfs.base + romfs.l3_off + romfs.data_off + f.offset
            left, p = f.size, 0
            while left:
                n = min(left, CHUNK)
                w.write(romfs.r.read(src + p, n))
                p += n
                left -= n
        pos = off + size
        if log and (i + 1) % 2000 == 0:
            log(f"  RomFS: {i + 1}/{total} files written")
    if w.size != l3_size:
        raise PatchError("RomFS: internal error (level 3 size)")
    l2 = w.finish()
    l1 = _hash_blocks(l2, bs[1])
    master = _hash_blocks(l1, bs[0])
    out.write(bytes(_align(l3_off + l3_size, bs[0]) - (l3_off + l3_size)))
    l1_off = out.tell() - start
    out.write(l1)
    out.write(bytes(_align(l1_off + l1_size, bs[1]) - (l1_off + l1_size)))
    out.write(l2)
    end = out.tell() - start
    total_size = _align(end, 0x1000)
    out.write(bytes(total_size - end))
    hdr = bytearray(romfs.ivfc)
    struct.pack_into("<I", hdr, 8, master_size)
    lg2 = _align(l1_size, bs[1])
    lg3 = _align(lg2 + l2_size, bs[2])
    for i, (lo, sz) in enumerate(((0, l1_size), (lg2, l2_size), (lg3, l3_size))):
        struct.pack_into("<QQ", hdr, 0xC + 0x18 * i, lo, sz)
    hash_units = _align(0x60 + master_size, MEDIA) // MEDIA
    region = bytes(hdr) + master
    region += bytes(hash_units * MEDIA - len(region))
    cur = out.tell()
    out.seek(start)
    out.write(region[:l3_off] if len(region) > l3_off else region)
    out.seek(cur)
    return total_size, hashlib.sha256(region).digest(), hash_units


# ---------------------------------------------------------------- patch file

class PatchFile:
    def __init__(self, path):
        self.path = Path(path)
        try:
            self.zf = zipfile.ZipFile(self.path)
        except (OSError, zipfile.BadZipFile):
            raise PatchError(f"{self.path.name}: not a patch file (unreadable zip)") from None
        names = self.zf.namelist()
        if len(names) != len(set(names)):
            raise PatchError("patch file: duplicate entries")
        try:
            self.m = json.loads(self.zf.read("manifest.json").decode("utf-8"))
        except KeyError:
            raise PatchError("patch file: no manifest.json") from None
        except (UnicodeDecodeError, ValueError, zipfile.BadZipFile, zlib.error):
            raise PatchError("patch file: unreadable manifest.json") from None
        m = self.m
        if not isinstance(m, dict) or m.get("format") != PATCH_FORMAT:
            raise PatchError("patch file: not a DQXI CIA patch")
        if m.get("format_version") != PATCH_FORMAT_VERSION:
            raise PatchError("patch file: format version not supported by this patcher; "
                             "use the patcher released with this patch file")
        if m.get("title_id") != f"{TITLE_ID:016X}":
            raise PatchError("patch file: made for another game")
        for key in ("patch_version", "files", "exefs_source", "romfs_superblock_sha256"):
            if key not in m:
                raise PatchError(f"patch file: manifest without '{key}'")
        targets = set()
        for f in m["files"]:
            if not isinstance(f, dict) or not {"target", "patch", "patch_sha256", "source_sha256",
                                               "result_sha256", "result_size"} <= set(f):
                raise PatchError("patch file: bad file entry in manifest")
            t = f["target"]
            if t in targets or not (t.startswith("romfs/") or t in ("exefs/.code", "exefs/banner")):
                raise PatchError(f"patch file: bad target {t!r}")
            targets.add(t)
        if "message" in m:
            raise PatchError("patch file: format 1 message entry in a format 2 patch file")
        self.anti_piracy = bool(m.get("anti_piracy"))

    def entry(self, name, sha256):
        try:
            data = self.zf.read(name)
        except KeyError:
            raise PatchError(f"patch file: missing entry {name}") from None
        except (zipfile.BadZipFile, zlib.error):
            raise PatchError(f"patch file: damaged entry {name}") from None
        if _sha(data) != sha256:
            raise PatchError(f"patch file: entry {name} was modified or is damaged")
        return data


def check_sidecar(path, log):
    """<patch>.sha256 next to the patch file, if present, must match."""
    side = Path(str(path) + ".sha256")
    if not side.is_file():
        log(f"note: no {side.name} next to the patch file; compare its SHA-256 with the published one")
        return None
    want = side.read_text(encoding="utf-8", errors="replace").split()
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for b in iter(lambda: fh.read(CHUNK), b""):
            h.update(b)
    got = h.hexdigest()
    if not want or want[0].lower() != got:
        raise PatchError(f"patch file: SHA-256 differs from {side.name} (modified or damaged download)")
    return got


# ---------------------------------------------------------------- pipeline

def _job(args):
    """Worker: apply one delta. Module-level for multiprocessing."""
    target, source, patch = args
    try:
        return target, apply_delta(source, patch), None
    except PatchError as e:
        return target, None, str(e)


def _hash_range(fh, off, size):
    h = hashlib.sha256()
    fh.seek(off)
    left = size
    while left:
        b = fh.read(min(left, CHUNK))
        if not b:
            raise PatchError("unexpected end of file")
        h.update(b)
        left -= len(b)
    return h.digest()


def _copy_range(fin, fout, off, size):
    fin.seek(off)
    left = size
    while left:
        b = fin.read(min(left, CHUNK))
        if not b:
            raise PatchError("unexpected end of file")
        fout.write(b)
        left -= len(b)


def open_game(cia_path, log, check_content_hash=True):
    """Open and check an input CIA. -> (Cia, Ncch, Romfs, file handle)."""
    size = os.path.getsize(cia_path)
    fh = open(cia_path, "rb")
    try:
        head = fh.read(0x200)
        if head[0x100:0x104] == b"NCSD":
            raise PatchError("this is a cartridge image (.3ds/.cci), not a CIA. Build a CIA from it "
                             "with GodMode9 first." + HOW_TO_DECRYPT)
        if head[0x100:0x104] == b"NCCH":
            raise PatchError("this is a single NCCH (.cxi/.app), not a CIA." + HOW_TO_DECRYPT)
        cia = Cia(fh, size)
        if cia.title_id == TITLE_ID | 0x0000000E00000000:
            raise PatchError("this CIA is the UPDATE of Dragon Quest XI, not the game. "
                             "Use the base game (title ID 0004000000199200).")
        if cia.title_id != TITLE_ID:
            raise PatchError(f"this CIA is not the Japanese Dragon Quest XI (title ID {cia.title_id:016X}, "
                             f"expected {TITLE_ID:016X})")
        if not tmd_check(cia.tmd, cia.th, len(cia.contents)):
            raise PatchError("CIA: TMD hashes are inconsistent (damaged file)")
        c0 = cia.boot()
        if c0.encrypted:
            raise PatchError("this CIA is encrypted: decrypt it first." + HOW_TO_DECRYPT)
        ncch = Ncch(Region(fh, c0.offset, c0.size))
        if ncch.program_id != TITLE_ID:
            raise PatchError("the game content does not belong to Dragon Quest XI")
        if ncch.content_units * ncch.unit != c0.size:
            raise PatchError("CIA: game content size mismatch")
        if check_content_hash:
            log("Checking the game content hash (reads the whole game, about 2.7 GB)...")
            for c in cia.present:
                if c.encrypted:
                    continue
                if _hash_range(fh, c.offset, c.size) != c.hash:
                    raise PatchError(f"CIA: content {c.index} does not match its hash (damaged or "
                                     "incompletely decrypted file)")
        romfs = Romfs(Region(fh, c0.offset, c0.size), ncch.romfs[0])
        return cia, ncch, romfs, fh
    except BaseException:
        fh.close()
        raise


def check_sources(pf, cia, ncch, romfs):
    m = pf.m
    tv = m.get("title_versions")
    if tv is not None and cia.title_version not in tv:
        raise PatchError(f"this CIA has title version {cia.title_version}; the patch expects "
                         f"{', '.join(map(str, tv))} (base game, without update)")
    if ncch.romfs_superblock != m["romfs_superblock_sha256"]:
        raise PatchError("this game's RomFS is not the expected one (other version or modified game)")
    exe = dict(ncch.exefs_files)
    code = exe.get(".code")
    if code is None:
        raise PatchError("ExeFS: no .code")
    if ncch.code_compressed:
        code = code_decompress(code)
    exe_plain = dict(exe)
    exe_plain[".code"] = code
    for name, want in m["exefs_source"].items():
        if name not in exe_plain or _sha(exe_plain[name]) != want:
            raise PatchError(f"ExeFS '{name}' is not the expected one (other version or modified game)")
    return exe_plain


def run(cia_path, patch_path, out_path, force=False, jobs=None, log=print,
        verify=True):
    t0 = time.time()
    cia_path, patch_path, out_path = Path(cia_path), Path(patch_path), Path(out_path)
    if out_path.exists() and not force:
        raise PatchError(f"{out_path} already exists (use --force to replace it)")
    if out_path.resolve() == cia_path.resolve():
        raise PatchError("the output must not be the input file")
    log(f"DQXI CIA patcher {TOOL_VERSION}")
    log(f"[1/6] Reading the patch file {patch_path.name}")
    side = check_sidecar(patch_path, log)
    pf = PatchFile(patch_path)
    m = pf.m
    log(f"      translation {m['patch_version']}, {len(m['files'])} files"
        + (" (DEVELOPMENT patch: no anti-piracy screen)" if m.get("dev") else ""))

    log(f"[2/6] Checking the game {cia_path.name}")
    cia, ncch, romfs, fh = open_game(cia_path, log)
    try:
        exe_plain = check_sources(pf, cia, ncch, romfs)
        byp = {f.path: f for f in romfs.files}
        need = 0
        for c in cia.present:
            need += c.size
        free = _free_space(out_path.parent)
        if free is not None and free < need + (256 << 20):
            raise PatchError(f"not enough free space in {out_path.parent} ({free >> 20} MB free, "
                             f"about {need >> 20} MB needed)")

        log("[3/6] Applying the translation")
        jobs_in = []
        for f in m["files"]:
            t = f["target"]
            if t.startswith("romfs/"):
                rf = byp.get(t[len("romfs/"):])
                if rf is None:
                    raise PatchError(f"the game has no file {t}")
                src = romfs.read_file(rf)
            else:
                src = exe_plain.get(t[len("exefs/"):])
                if src is None:
                    raise PatchError(f"the game has no {t}")
            if _sha(src) != f["source_sha256"]:
                raise PatchError(f"{t}: the original file is not the expected one (other version or "
                                 "modified game)")
            patch = pf.entry(f["patch"], f["patch_sha256"])
            jobs_in.append((t, src, patch))
        results = {}
        workers = jobs if jobs is not None else min(8, os.cpu_count() or 1)
        done = 0
        if workers > 1 and len(jobs_in) > 1:
            jobs_in.sort(key=lambda j: -len(j[1]))
            with ProcessPoolExecutor(max_workers=workers) as pool:
                for t, data, err in pool.map(_job, jobs_in, chunksize=1):
                    if err:
                        raise PatchError(f"{t}: {err}")
                    results[t] = data
                    done += 1
                    if done % 100 == 0:
                        log(f"      {done}/{len(jobs_in)} files")
        else:
            for j in jobs_in:
                t, data, err = _job(j)
                if err:
                    raise PatchError(f"{t}: {err}")
                results[t] = data
        for f in m["files"]:
            d = results[f["target"]]
            if len(d) != f["result_size"] or _sha(d) != f["result_sha256"]:
                raise PatchError(f"{f['target']}: the patched file is not the expected one")
        log(f"      {len(results)} files patched and checked")

        log("[4/6] Building the new CIA")
        tmp = out_path.with_name(out_path.name + ".partial")
        try:
            write_cia(fh, cia, ncch, romfs, exe_plain, results, tmp, log)
            if verify:
                log("[5/6] Re-reading the new CIA to verify it")
                verify_output(tmp, pf, results, log)
            else:
                log("[5/6] Verification skipped")
            if out_path.exists() and not force:
                raise PatchError(f"{out_path} already exists (use --force to replace it)")
            os.replace(tmp, out_path)
        except BaseException:
            try:
                tmp.unlink()
            except OSError:
                pass
            raise
    finally:
        fh.close()
    log("[6/6] Done")
    h = hashlib.sha256()
    with open(out_path, "rb") as fo:
        for b in iter(lambda: fo.read(CHUNK), b""):
            h.update(b)
    summary = {
        "patch_version": m["patch_version"],
        "files": len(results),
        "output": str(out_path),
        "output_sha256": h.hexdigest(),
        "patch_sha256": side,
        "seconds": round(time.time() - t0, 1),
    }
    log("")
    log(f"Translation {m['patch_version']} applied: {len(results)} files.")
    log(f"Output: {out_path}")
    log(f"SHA-256: {summary['output_sha256']}")
    log("Install it on a console with custom firmware that accepts unsigned CIAs (Luma3DS).")
    log("Do not share this file: it contains the game.")
    return summary


def _free_space(path):
    try:
        import shutil
        return shutil.disk_usage(path).free
    except OSError:
        return None


def write_cia(fh, cia, ncch, romfs, exe_plain, results, tmp, log):
    c0 = cia.boot()
    files = []
    for name, data in ncch.exefs_files:
        if name == ".code":
            data = results.get("exefs/.code", exe_plain[".code"])
        elif name == "banner" and "exefs/banner" in results:
            data = results["exefs/banner"]
        files.append((name, data))
    exefs = exefs_build(files)
    replaced = {t[len("romfs/"):]: d for t, d in results.items() if t.startswith("romfs/")}
    exh = bytearray(ncch.exheader)
    exh[0xD] &= 0xFE                                 # .code is written uncompressed
    u = ncch.unit
    with open(tmp, "wb") as out:
        out.write(cia.header)                         # fixed below (content size)
        out.write(bytes(cia.cert_off - out.tell()))
        _copy_range(fh, out, cia.cert_off, cia.cert_size)
        out.write(bytes(cia.tik_off - out.tell()))
        _copy_range(fh, out, cia.tik_off, cia.tik_size)
        out.write(bytes(cia.tmd_off - out.tell()))
        out.write(bytes(cia.tmd_size))                # TMD written last
        out.write(bytes(cia.content_off - out.tell()))
        new_sizes = {}
        for c in cia.present:
            pad = _align(out.tell(), 64) - out.tell()
            out.write(bytes(pad))
            start = out.tell()
            if c is c0:
                log("      game content (NCCH)")
                hdr = bytearray(ncch.header)
                out.write(bytes(0x200))
                out.write(exh)
                lo = 0x200 + len(exh)
                for off, size in sorted((ncch.logo, ncch.plain)):
                    if size:
                        if off < lo:
                            raise PatchError("NCCH: unexpected layout")
                        out.write(bytes(off - lo))
                        _copy_range(fh, out, c.offset + off, size)
                        lo = off + size
                exefs_off = ncch.exefs[0]
                if exefs_off < lo:
                    raise PatchError("NCCH: unexpected layout")
                out.write(bytes(exefs_off - lo))
                out.write(exefs)
                romfs_off = _align(exefs_off + len(exefs), 0x1000)
                out.write(bytes(romfs_off - (exefs_off + len(exefs))))
                log("      RomFS")
                rsize, rhash, runits = romfs_write(out, romfs, replaced, log)
                total = romfs_off + rsize
                if total % u or rsize % u or romfs_off % u or exefs_off % u:
                    raise PatchError("NCCH: internal error (alignment)")
                struct.pack_into("<I", hdr, 0x104, total // u)
                hdr[0x160:0x180] = hashlib.sha256(bytes(exh[:0x400])).digest()
                struct.pack_into("<II", hdr, 0x1A0, exefs_off // u, len(exefs) // u)
                struct.pack_into("<I", hdr, 0x1A8, 0x200 // u if u <= 0x200 else 1)
                struct.pack_into("<II", hdr, 0x1B0, romfs_off // u, rsize // u)
                struct.pack_into("<I", hdr, 0x1B8, runits * MEDIA // u)
                hdr[0x1C0:0x1E0] = hashlib.sha256(exefs[:0x200]).digest()
                hdr[0x1E0:0x200] = rhash
                end = out.tell()
                out.seek(start)
                out.write(hdr)
                out.seek(end)
                new_sizes[c.index] = total
            else:
                _copy_range(fh, out, c.offset, c.size)
                new_sizes[c.index] = c.size
        content_end = out.tell()
        content_size = content_end - cia.content_off
        out.write(bytes(_align(content_end, 64) - content_end))
        if cia.meta_size:
            _copy_range(fh, out, cia.meta_off, cia.meta_size)
        out.flush()
    # content hashes (re-read what was written), TMD, CIA header
    log("      hashing the new content")
    tmd = bytearray(cia.tmd)
    with open(tmp, "r+b") as out:
        off = cia.content_off
        for i, c in enumerate(cia.contents):
            if c.offset is None:
                continue
            off = _align(off, 64)
            rec = cia.chunks_off + 0x30 * i
            if c is c0:
                digest = _hash_range(out, off, new_sizes[c.index])
                struct.pack_into(">HQ", tmd, rec + 6, c.ctype & ~1, new_sizes[c.index])
                tmd[rec + 16:rec + 48] = digest
            off += new_sizes[c.index]
        tmd_rehash(tmd, cia.th, len(cia.contents))
        hdr = bytearray(cia.header)
        struct.pack_into("<Q", hdr, 0x18, content_size)
        out.seek(0)
        out.write(hdr)
        out.seek(cia.tmd_off)
        out.write(tmd)
        out.flush()
        os.fsync(out.fileno())


def verify_output(path, pf, results, log):
    cia, ncch, romfs, fh = open_game(path, lambda s: None, check_content_hash=True)
    try:
        if ncch.code_compressed:
            raise PatchError("verify: .code still marked compressed")
        log("      RomFS hash tree")
        romfs.verify()
        byp = {f.path: f for f in romfs.files}
        exe = dict(ncch.exefs_files)
        for f in pf.m["files"]:
            t = f["target"]
            if t.startswith("romfs/"):
                rf = byp.get(t[len("romfs/"):])
                data = romfs.read_file(rf) if rf else None
            else:
                data = exe.get(t[len("exefs/"):])
            if data is None or _sha(data) != f["result_sha256"]:
                raise PatchError(f"verify: {t} is not the expected file in the new CIA")
        log(f"      {len(pf.m['files'])} files read back and checked")
    finally:
        fh.close()


def default_output(cia_path, patch_version):
    p = Path(cia_path)
    tag = patch_version.rsplit("-", 1)[-1] if "-" in patch_version else patch_version
    return p.with_name(f"{p.stem} (EN {tag}).cia")


def main(argv=None):
    if sys.version_info < (3, 10):
        sys.exit("error: Python 3.10 or newer is required")
    ap = argparse.ArgumentParser(
        description="Apply the DQXI English translation to your own decrypted Japanese CIA.")
    ap.add_argument("cia", help="your decrypted CIA of Dragon Quest XI (Japan, 0004000000199200)")
    ap.add_argument("patch", help="the .dqxipatch file")
    ap.add_argument("--out", help="output CIA (default: next to the input, with '(EN bNN)')")
    ap.add_argument("--force", action="store_true", help="replace the output file if it exists")
    ap.add_argument("--jobs", type=int, default=None, help="worker processes (default: up to 8)")
    a = ap.parse_args(argv)
    try:
        out = a.out
        if out is None:
            try:
                with zipfile.ZipFile(a.patch) as z:
                    pv = json.loads(z.read("manifest.json")).get("patch_version", "patched")
            except Exception:
                pv = "patched"
            out = default_output(a.cia, str(pv))
        run(a.cia, a.patch, out, force=a.force, jobs=a.jobs)
    except PatchError as e:
        sys.exit(f"\nerror: {e}\nNothing was written.")
    except KeyboardInterrupt:
        sys.exit("\ninterrupted: nothing was written.")
    except OSError as e:
        sys.exit(f"\nerror: {e}\nNothing was written.")


if __name__ == "__main__":
    main()
