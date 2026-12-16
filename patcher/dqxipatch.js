// DQXI 3DS CIA patcher, in the browser (and in Node 20+ for the tests).
//
// A line-by-line port of ../dqxi_cia_patcher.py: same checks, same refusals, same output. The
// Python patcher is the reference: tests/test_web.py patches the same game with both and requires
// byte-identical CIAs. Change one, change the other.
//
// Nothing here decrypts anything and no key is involved: the player gives a CIA that GodMode9
// decrypted on their own console. The game never leaves the player's machine.
//
// Inspired by the browser patcher of radiant-rodent/dq-xi-3ds-translation-tool (MIT): the output
// is a list of parts (slices of the player's file + new bytes), so a 2.7 GB game costs little
// memory; nothing of its code is copied.
//
//   const patch = await PatchFile.open(patchBlob);
//   const game = await openGame(ciaBlob, log);
//   const out = await run(ciaBlob, patchBlob, {log, progress});   // -> {blob, sha256, ...}

export const TOOL_VERSION = "1.0.0";
export const TITLE_ID = 0x0004000000199200n;
export const PATCH_FORMAT = "dqxi-cia-patch";
export const PATCH_FORMAT_VERSION = 2;

const MEDIA = 0x200;
const CHUNK = 8 << 20;

export const HOW_TO_DECRYPT = `
How to get a decrypted CIA of your game with GodMode9 (on your console, Luma3DS installed):
  - Game card: insert it, open GodMode9 (hold START while powering on), go to
    [C:] GAMECART, press A on the .3ds file > "NCSD image options..." >
    "Build CIA from file".
  - eShop / installed game: HOME button in GodMode9 > "Title manager" >
    "[A:] SD CARD" > Dragon Quest XI > "Build CIA (standard)".
  - Then press A on the new .cia (in sd:/gm9/out/) > "CIA image options..." >
    "Decrypt file (SD output)". If GodMode9 says it is already decrypted, keep it.
  Copy the decrypted .cia from sd:/gm9/out/ to your computer and run the patcher on it.
  Use the base game, not the update (title 0004000E00199200).`;

export class PatchError extends Error {}

const align = (x, a) => Math.ceil(x / a) * a;
const u32 = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
const u16 = (b, o) => b[o] | (b[o + 1] << 8);
const u64n = (b, o) => u32(b, o) + u32(b, o + 4) * 0x100000000;          // < 2^53 here
const be32 = (b, o) => ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;
const be16 = (b, o) => (b[o] << 8) | b[o + 1];
const be64big = (b, o) => (BigInt(be32(b, o)) << 32n) | BigInt(be32(b, o + 4));
const put32 = (b, o, v) => { b[o] = v; b[o + 1] = v >>> 8; b[o + 2] = v >>> 16; b[o + 3] = v >>> 24; };
const put64 = (b, o, v) => { put32(b, o, v % 0x100000000); put32(b, o + 4, Math.floor(v / 0x100000000)); };
const putbe16 = (b, o, v) => { b[o] = v >>> 8; b[o + 1] = v; };
const putbe64 = (b, o, v) => {
  const hi = Math.floor(v / 0x100000000), lo = v % 0x100000000;
  b[o] = hi >>> 24; b[o + 1] = hi >>> 16; b[o + 2] = hi >>> 8; b[o + 3] = hi;
  b[o + 4] = lo >>> 24; b[o + 5] = lo >>> 16; b[o + 6] = lo >>> 8; b[o + 7] = lo;
};
const ascii = (b) => String.fromCharCode(...b);
const eq = (a, b) => {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
};
const concat = (parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};
export const hex = (u8) => Array.from(u8, (x) => x.toString(16).padStart(2, "0")).join("");

// ---------------------------------------------------------------- SHA-256, CRC32

const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]);
const W = new Uint32Array(64);

function compress(h, b, p) {
  for (let i = 0; i < 16; i++, p += 4) W[i] = (b[p] << 24) | (b[p + 1] << 16) | (b[p + 2] << 8) | b[p + 3];
  for (let i = 16; i < 64; i++) {
    const x = W[i - 15], y = W[i - 2];
    const s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
    const s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
    W[i] = (W[i - 16] + s0 + W[i - 7] + s1) | 0;
  }
  let a = h[0], bb = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
  for (let i = 0; i < 64; i++) {
    const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
    const t1 = (hh + S1 + ((e & f) ^ (~e & g)) + K[i] + W[i]) | 0;
    const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
    const t2 = (S0 + ((a & bb) ^ (a & c) ^ (bb & c))) | 0;
    hh = g; g = f; f = e; e = (d + t1) | 0; d = c; c = bb; bb = a; a = (t1 + t2) | 0;
  }
  h[0] = (h[0] + a) | 0; h[1] = (h[1] + bb) | 0; h[2] = (h[2] + c) | 0; h[3] = (h[3] + d) | 0;
  h[4] = (h[4] + e) | 0; h[5] = (h[5] + f) | 0; h[6] = (h[6] + g) | 0; h[7] = (h[7] + hh) | 0;
}

const H0 = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];

export class Sha256 {
  constructor() { this.h = new Int32Array(H0); this.buf = new Uint8Array(64); this.n = 0; this.len = 0; }
  update(d) {
    let p = 0;
    this.len += d.length;
    if (this.n) {
      const k = Math.min(64 - this.n, d.length);
      this.buf.set(d.subarray(0, k), this.n);
      this.n += k; p = k;
      if (this.n < 64) return this;
      compress(this.h, this.buf, 0); this.n = 0;
    }
    for (; p + 64 <= d.length; p += 64) compress(this.h, d, p);
    if (p < d.length) { this.buf.set(d.subarray(p), 0); this.n = d.length - p; }
    return this;
  }
  digest() {
    const bits = this.len * 8;
    const pad = new Uint8Array((this.n < 56 ? 56 : 120) - this.n + 8);
    pad[0] = 0x80;
    const hi = Math.floor(bits / 0x100000000), lo = bits >>> 0;
    const L = pad.length;
    pad[L - 8] = hi >>> 24; pad[L - 7] = hi >>> 16; pad[L - 6] = hi >>> 8; pad[L - 5] = hi;
    pad[L - 4] = lo >>> 24; pad[L - 3] = lo >>> 16; pad[L - 2] = lo >>> 8; pad[L - 1] = lo;
    this.len -= L;                                     // the padding is not message length
    this.update(pad);
    const out = new Uint8Array(32);
    for (let i = 0; i < 8; i++) {
      const v = this.h[i];
      out[i * 4] = v >>> 24; out[i * 4 + 1] = v >>> 16; out[i * 4 + 2] = v >>> 8; out[i * 4 + 3] = v;
    }
    return out;
  }
}
export const sha256 = (d) => new Sha256().update(d).digest();
export const shaHex = (d) => hex(sha256(d));

const CRC = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  CRC[i] = c >>> 0;
}
export function crc32(d, c = 0) {
  c = ~c;
  for (let i = 0; i < d.length; i++) c = CRC[(c ^ d[i]) & 0xff] ^ (c >>> 8);
  return ~c >>> 0;
}

// ---------------------------------------------------------------- BPS

function bpsVarint(buf, pos, end) {
  let data = 0, shift = 1;
  while (pos < end) {
    const x = buf[pos++];
    data += (x & 0x7f) * shift;
    if (x & 0x80) return [data, pos];
    shift *= 128;
    data += shift;
    if (shift > 2 ** 49) throw new PatchError("BPS: integer too long");
  }
  throw new PatchError("BPS: truncated integer");
}

export function bpsOpen(patch) {
  if (patch.length < 4 + 3 + 12 || ascii(patch.subarray(0, 4)) !== "BPS1") throw new PatchError("BPS: not a BPS patch");
  const end = patch.length - 12;
  let ss, ts, ms, p;
  [ss, p] = bpsVarint(patch, 4, end);
  [ts, p] = bpsVarint(patch, p, end);
  [ms, p] = bpsVarint(patch, p, end);
  if (ms > end - p) throw new PatchError("BPS: metadata longer than the patch");
  return { ss, ts, meta: patch.subarray(p, p + ms), start: p + ms, end };
}

export function bpsApply(source, patch) {
  const { ss, ts, start, end } = bpsOpen(patch);
  let p = start;
  const crcS = u32(patch, patch.length - 12), crcT = u32(patch, patch.length - 8), crcP = u32(patch, patch.length - 4);
  if (crc32(patch.subarray(0, patch.length - 4)) !== crcP) throw new PatchError("BPS: corrupted patch (patch CRC)");
  if (source.length !== ss || crc32(source) !== crcS) throw new PatchError("BPS: the original file is not the expected one");
  const out = new Uint8Array(ts);
  let o = 0, srcRel = 0, tgtRel = 0;
  while (p < end) {
    let d;
    [d, p] = bpsVarint(patch, p, end);
    const mode = d % 4, length = Math.floor(d / 4) + 1;
    if (length > ts - o) throw new PatchError("BPS: action past the end of the target");
    if (mode === 0) {
      if (o + length > source.length) throw new PatchError("BPS: read past the end of the source");
      out.set(source.subarray(o, o + length), o);
    } else if (mode === 1) {
      if (length > end - p) throw new PatchError("BPS: literal overflows the patch footer");
      out.set(patch.subarray(p, p + length), o);
      p += length;
    } else {
      [d, p] = bpsVarint(patch, p, end);
      const delta = d % 2 ? -Math.floor(d / 2) : Math.floor(d / 2);
      if (mode === 2) {
        srcRel += delta;
        if (srcRel < 0 || srcRel + length > source.length) throw new PatchError("BPS: copy outside the source");
        out.set(source.subarray(srcRel, srcRel + length), o);
        srcRel += length;
      } else {
        tgtRel += delta;
        if (tgtRel < 0 || tgtRel >= o) throw new PatchError("BPS: copy outside the target");
        for (let i = 0; i < length; i++) out[o + i] = out[tgtRel + i];   // overlap = repetition
        tgtRel += length;
      }
    }
    o += length;
  }
  if (o !== ts) throw new PatchError("BPS: target not fully described");
  if (crc32(out) !== crcT) throw new PatchError("BPS: wrong result (target CRC)");
  return out;
}

// ---------------------------------------------------------------- BLZ / PACA
// Exact port of the kit's compressor (dqxikit/formats/blz.py) through dqxi_cia_patcher.py:
// same tokens, same serialisation, so that a recompressed archive is byte-identical.

export function blzDecompress(comp, decLen) {
  const n = comp.length;
  if (n < 8) throw new PatchError("BLZ: stream too short");
  const out = new Uint8Array(decLen);
  const encHdr = u32(comp, n - 8), incLen = u32(comp, n - 4);
  const encLen = encHdr & 0xffffff, hdrLen = encHdr >>> 24;
  const raw = n - encLen;
  if (raw < 0 || hdrLen > encLen || n + incLen !== decLen) throw new PatchError("BLZ: bad footer");
  out.set(comp.subarray(0, raw), 0);
  let rp = n - hdrLen, wp = n + incLen;
  const bad = () => { throw new PatchError("BLZ: corrupted stream"); };
  while (rp > raw) {
    rp--;
    let flags = comp[rp];
    for (let i = 0; i < 8; i++) {
      if (rp <= raw) break;
      if ((flags & 0x80) === 0) {
        rp--; wp--;
        if (rp < 0 || wp < 0) bad();
        out[wp] = comp[rp];
      } else {
        if (rp - 2 < 0) bad();
        const hi = comp[rp - 1], lo = comp[rp - 2];
        rp -= 2;
        const length = (hi >> 4) + 3, disp = (((hi & 0xf) << 8) | lo) + 3;
        for (let j = 0; j < length; j++) {
          wp--;
          if (wp < 0 || wp + disp >= decLen) bad();
          out[wp] = out[wp + disp];
        }
      }
      flags = (flags << 1) & 0xff;
    }
  }
  if (wp !== raw) bad();
  return out;
}

export function codeDecompress(comp) {
  if (comp.length < 8) throw new PatchError("code: too short");
  return blzDecompress(comp, comp.length + u32(comp, comp.length - 4));
}

const MIN_M = 3, MAX_M = 18, MAX_D = 4098;
let HEAD = null;                                      // 2^24 exact 3-byte keys, reused

function blzTokenize(data, maxTok) {
  const M = data.length;
  const R = new Uint8Array(M);
  for (let i = 0; i < M; i++) R[i] = data[M - 1 - i];
  if (!HEAD) HEAD = new Int32Array(1 << 24).fill(-1);
  const head = HEAD, touched = [];
  const prev = new Int32Array(M).fill(-1);
  const tl = [], tv = [];                             // length (0 = literal), value (byte or distance)
  let r = 0;
  const insert = (q) => {
    const k = R[q] | (R[q + 1] << 8) | (R[q + 2] << 16);
    if (head[k] < 0) touched.push(k);
    prev[q] = head[k];
    head[k] = q;
  };
  try {
    while (r < M && tl.length < maxTok) {
      let bestL = 0, bestD = 0;
      if (r + MIN_M <= M) {
        let cand = head[R[r] | (R[r + 1] << 8) | (R[r + 2] << 16)], chain = 0;
        while (cand >= 0 && r - cand <= MAX_D && chain < 128) {
          const d = r - cand;
          if (d >= MIN_M) {
            let l = 0;
            const maxl = Math.min(MAX_M, M - r);
            while (l < maxl && R[r + l] === R[cand + l]) l++;
            if (l > bestL) {
              bestL = l; bestD = d;
              if (l === MAX_M) break;
            }
          }
          cand = prev[cand];
          chain++;
        }
      }
      if (bestL >= MIN_M) {
        const end = r + bestL;
        while (r < end) {
          if (r + MIN_M <= M) insert(r);
          r++;
        }
        tl.push(bestL); tv.push(bestD);
      } else {
        if (r + MIN_M <= M) insert(r);
        tl.push(0); tv.push(R[r]);
        r++;
      }
    }
  } finally {
    for (const k of touched) head[k] = -1;
  }
  return { tl, tv };
}

function blzSerialize({ tl, tv }) {
  const mem = [];
  for (let i = 0; i < tl.length; i += 8) {
    let flag = 0;
    const body = [];
    for (let bit = 0; bit < 8 && i + bit < tl.length; bit++) {
      const l = tl[i + bit], v = tv[i + bit];
      if (l) {
        flag |= 0x80 >> bit;
        body.push(((l - 3) << 4) | (((v - 3) >> 8) & 0xf), (v - 3) & 0xff);
      } else body.push(v);
    }
    mem.push(flag, ...body);
  }
  return Uint8Array.from(mem.reverse());
}

function blzInplaceOk(body, decLen, expected) {
  const comp = body.length;
  if (comp > decLen || comp < 8) return false;
  const buf = new Uint8Array(decLen);
  buf.set(body, 0);
  const end = comp;
  const encHdr = u32(buf, end - 8), inc = u32(buf, end - 4);
  const encLen = encHdr & 0xffffff, hdrLen = encHdr >>> 24;
  const raw = end - encLen;
  let rp = end - hdrLen, wp = end + inc;
  if (wp !== decLen || raw < 0) return false;
  while (rp > raw) {
    rp--;
    let flags = buf[rp];
    for (let i = 0; i < 8; i++) {
      if (rp <= raw) break;
      if ((flags & 0x80) === 0) {
        rp--; wp--;
        if (wp < 0 || rp < 0) return false;
        buf[wp] = buf[rp];
      } else {
        const hi = buf[rp - 1], lo = buf[rp - 2];
        rp -= 2;
        const length = (hi >> 4) + 3, disp = (((hi & 0xf) << 8) | lo) + 3;
        for (let j = 0; j < length; j++) {
          wp--;
          if (wp < 0 || wp + disp >= decLen) return false;
          buf[wp] = buf[wp + disp];
        }
      }
      flags = (flags << 1) & 0xff;
    }
  }
  return wp === raw && eq(buf, expected);
}

export function pacaDecompress(raw) {
  if (raw.length < 16 || ascii(raw.subarray(0, 4)) !== "PACA") throw new PatchError("PACA: not a PACA archive");
  const dec = u32(raw, 4);
  if (dec < 8) throw new PatchError("PACA: bad size");
  return concat([new Uint8Array([0x50, 0x41, 0x43, 0x4b]), raw.subarray(4, 8), blzDecompress(raw.subarray(8), dec - 8)]);
}

export function pacaCompressK(pack, k) {
  const magic = ascii(pack.subarray(0, 4));
  if (pack.length < 8 || (magic !== "PACK" && magic !== "PACA")) throw new PatchError("PACA: not a PACK archive");
  const data = pack.subarray(8);
  const DEC = data.length;
  const toks = blzTokenize(data, k);
  if (k > toks.tl.length) throw new PatchError("PACA: token count out of range");
  let covered = 0;
  for (const l of toks.tl) covered += l || 1;
  const Rr = DEC - covered;
  const tr = blzSerialize(toks);
  const encLen = tr.length + 8;
  const comp = Rr + encLen;
  if (comp > DEC) throw new PatchError("PACA: recompression does not fit");
  const foot = new Uint8Array(8);
  put32(foot, 0, ((8 << 24) | (encLen & 0xffffff)) >>> 0);
  put32(foot, 4, DEC - comp);
  const body = concat([data.subarray(0, Rr), tr, foot]);
  if (!blzInplaceOk(body, DEC, data)) throw new PatchError("PACA: recompressed stream is not safe to decode in place");
  const head = new Uint8Array(8);
  head.set([0x50, 0x41, 0x43, 0x41]);
  put32(head, 4, pack.length);
  return concat([head, body]);
}

export function applyDelta(source, patch) {
  const { meta } = bpsOpen(patch);
  let x = {};
  if (meta.length) {
    try { x = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(meta)); }
    catch { throw new PatchError("BPS: unreadable metadata"); }
    if (!x || typeof x !== "object" || Array.isArray(x)
        || Object.keys(x).some((k) => !["src", "dst", "size", "crc"].includes(k)))
      throw new PatchError("BPS: unknown metadata");
  }
  const srcPaca = x.src === "paca";
  if ("src" in x && !srcPaca) throw new PatchError("BPS: unknown source transform");
  let k = null;
  if ("dst" in x) {
    const d = x.dst;
    if (!(d && typeof d === "object" && !Array.isArray(d) && Object.keys(d).length === 1 && "paca" in d
          && Number.isInteger(d.paca) && d.paca >= 0))
      throw new PatchError("BPS: unknown target transform");
    k = d.paca;
  }
  if ((srcPaca || k !== null) && !(Number.isInteger(x.size) && Number.isInteger(x.crc)))
    throw new PatchError("BPS: a transform without final size and CRC");
  if (srcPaca) source = pacaDecompress(source);
  let out = bpsApply(source, patch);
  if (k !== null) out = pacaCompressK(out, k);
  if ("size" in x && (out.length !== x.size || crc32(out) !== x.crc))
    throw new PatchError("PACA: recompression gave a different file");
  return out;
}

// ---------------------------------------------------------------- reading a Blob

export class Source {
  constructor(blob) { this.blob = blob; this.size = blob.size; }
  async read(off, n) {
    if (off < 0 || n < 0 || off + n > this.size) throw new PatchError("read outside of the file (truncated file?)");
    const b = new Uint8Array(await this.blob.slice(off, off + n).arrayBuffer());
    if (b.length !== n) throw new PatchError("unexpected end of file");
    return b;
  }
  async hashRange(off, size, progress) {
    const h = new Sha256();
    for (let p = 0; p < size; p += CHUNK) {
      h.update(await this.read(off + p, Math.min(CHUNK, size - p)));
      if (progress) progress(Math.min(size, p + CHUNK), size);
    }
    return h.digest();
  }
}

class Region {
  constructor(src, base, size) { this.src = src; this.base = base; this.size = size; }
  async read(off, n) {
    if (off < 0 || n < 0 || off + n > this.size) throw new PatchError("read outside of the content (truncated file?)");
    return this.src.read(this.base + off, n);
  }
}

// ---------------------------------------------------------------- CIA / TMD

const SIG_SIZES = { 0x10000: 0x200 + 0x3c, 0x10001: 0x100 + 0x3c, 0x10002: 0x3c + 0x40,
                    0x10003: 0x200 + 0x3c, 0x10004: 0x100 + 0x3c, 0x10005: 0x3c + 0x40 };

class Content {
  constructor(rec) {
    this.cid = be32(rec, 0); this.index = be16(rec, 4); this.ctype = be16(rec, 6);
    this.size = Number(be64big(rec, 8)); this.hash = rec.slice(16, 48); this.offset = null;
  }
  get encrypted() { return Boolean(this.ctype & 1); }
}

class Cia {
  static async open(src) {
    const c = new Cia();
    const hdr = await src.read(0, Math.min(0x2020, src.size));
    if (hdr.length < 0x2020) throw new PatchError("not a CIA file (too short)");
    c.header_size = u32(hdr, 0); c.type = u16(hdr, 4); c.version = u16(hdr, 6);
    c.cert_size = u32(hdr, 8); c.tik_size = u32(hdr, 12); c.tmd_size = u32(hdr, 16);
    c.meta_size = u32(hdr, 20); c.content_size = u64n(hdr, 24);
    if (c.header_size !== 0x2020 || c.type !== 0) throw new PatchError("not a CIA file (bad header)");
    c.header = hdr;
    c.cert_off = align(c.header_size, 64);
    c.tik_off = c.cert_off + align(c.cert_size, 64);
    c.tmd_off = c.tik_off + align(c.tik_size, 64);
    c.content_off = c.tmd_off + align(c.tmd_size, 64);
    c.meta_off = c.content_off + align(c.content_size, 64);
    if (c.meta_off + c.meta_size > src.size || c.tmd_size < 0x200) throw new PatchError("not a CIA file (sections outside the file)");
    c.tmd = await src.read(c.tmd_off, c.tmd_size);
    const sig = be32(c.tmd, 0);
    if (!(sig in SIG_SIZES)) throw new PatchError("CIA: unknown TMD signature type");
    c.th = 4 + SIG_SIZES[sig];
    const th = c.th;
    c.title_id = be64big(c.tmd, th + 0x4c);
    c.title_version = be16(c.tmd, th + 0x9c);
    const count = be16(c.tmd, th + 0x9e);
    c.chunks_off = th + 0xc4 + 0x900;
    if (c.chunks_off + 0x30 * count > c.tmd.length) throw new PatchError("CIA: truncated TMD");
    c.contents = [];
    for (let i = 0; i < count; i++) c.contents.push(new Content(c.tmd.subarray(c.chunks_off + 0x30 * i, c.chunks_off + 0x30 * (i + 1))));
    let off = c.content_off;
    c.present = [];
    for (const ct of c.contents) {
      if (ct.index >= 0x10000 || !(c.header[0x20 + (ct.index >> 3)] & (0x80 >> (ct.index % 8)))) continue;
      off = align(off, 64);
      ct.offset = off;
      off += ct.size;
      c.present.push(ct);
    }
    if (off - c.content_off > c.content_size || off > src.size) throw new PatchError("CIA: contents outside the file");
    return c;
  }
  boot() {
    const c = this.present.find((x) => x.index === 0);
    if (!c) throw new PatchError("CIA: no content 0 (game)");
    return c;
  }
}

function tmdRehash(tmd, th, count) {
  const chunks = th + 0xc4 + 0x900;
  for (let i = 0; i < 64; i++) {
    const rec = th + 0xc4 + 0x24 * i;
    const first = be16(tmd, rec), n = be16(tmd, rec + 2);
    if (n === 0) continue;
    if (first + n > count) throw new PatchError("CIA: bad TMD content info record");
    tmd.set(sha256(tmd.subarray(chunks + 0x30 * first, chunks + 0x30 * (first + n))), rec + 4);
  }
  tmd.set(sha256(tmd.subarray(th + 0xc4, th + 0xc4 + 0x900)), th + 0xa4);
}

function tmdCheck(tmd, th, count) {
  const copy = tmd.slice();
  tmdRehash(copy, th, count);
  return eq(copy, tmd);
}

// ---------------------------------------------------------------- NCCH / ExeFS

class Ncch {
  static async open(region) {
    const n = new Ncch();
    n.r = region;
    const h = await region.read(0, 0x200);
    if (ascii(h.subarray(0x100, 0x104)) !== "NCCH")
      throw new PatchError("the game content is not readable: the CIA is encrypted." + HOW_TO_DECRYPT);
    n.header = h.slice();
    n.flags = h.subarray(0x188, 0x190);
    n.unit = MEDIA << n.flags[6];
    if (!(n.flags[7] & 0x04)) throw new PatchError("the game content (NCCH) is encrypted." + HOW_TO_DECRYPT);
    const u = n.unit;
    n.program_id = (BigInt(u32(h, 0x11c)) << 32n) | BigInt(u32(h, 0x118));
    n.content_units = u32(h, 0x104);
    n.exh_size = u32(h, 0x180);
    const pair = (o) => [u32(h, o) * u, u32(h, o + 4) * u];
    n.plain = pair(0x190); n.logo = pair(0x198); n.exefs = pair(0x1a0); n.romfs = pair(0x1b0);
    n.exefs_hash_units = u32(h, 0x1a8);
    n.romfs_hash_units = u32(h, 0x1b8);
    if (n.exh_size !== 0x400) throw new PatchError("NCCH: unexpected extended header size");
    n.exheader = await region.read(0x200, 0x800);
    if (!eq(sha256(n.exheader.subarray(0, 0x400)), h.subarray(0x160, 0x180)))
      throw new PatchError("NCCH: extended header hash mismatch (encrypted or damaged content)");
    if (!n.exefs[1] || !n.romfs[1]) throw new PatchError("NCCH: no ExeFS or no RomFS");
    const eh = await region.read(n.exefs[0], n.exefs_hash_units * u);
    if (!eq(sha256(eh), h.subarray(0x1c0, 0x1e0)))
      throw new PatchError("NCCH: ExeFS hash mismatch (encrypted or damaged content)");
    const rh = await region.read(n.romfs[0], n.romfs_hash_units * u);
    if (!eq(sha256(rh), h.subarray(0x1e0, 0x200)))
      throw new PatchError("NCCH: RomFS hash mismatch (encrypted or damaged content)");
    n.romfs_superblock = shaHex(rh);
    n.exefs_files = await exefsParse(region, n.exefs[0]);
    return n;
  }
  get code_compressed() { return Boolean(this.exheader[0xd] & 1); }
}

async function exefsParse(region, base) {
  const hdr = await region.read(base, 0x200);
  const files = [];
  for (let i = 0; i < 10; i++) {
    let name = ascii(hdr.subarray(i * 16, i * 16 + 8));
    const z = name.indexOf("\0");
    name = (z >= 0 ? name.slice(0, z) : name);
    if (!name) continue;
    const off = u32(hdr, i * 16 + 8), size = u32(hdr, i * 16 + 12);
    const data = await region.read(base + 0x200 + off, size);
    if (!eq(sha256(data), hdr.subarray(0xc0 + 0x20 * (9 - i), 0xc0 + 0x20 * (10 - i))))
      throw new PatchError(`ExeFS: hash mismatch for '${name}' (encrypted or damaged content)`);
    files.push([name, data]);
  }
  return files;
}

function exefsBuild(files) {
  if (files.length > 10) throw new PatchError("ExeFS: too many files");
  const hdr = new Uint8Array(0x200);
  const body = [];
  let len = 0;
  files.forEach(([name, data], i) => {
    if (name.length > 8) throw new PatchError("ExeFS: name too long");
    for (let j = 0; j < name.length; j++) hdr[i * 16 + j] = name.charCodeAt(j);
    put32(hdr, i * 16 + 8, len);
    put32(hdr, i * 16 + 12, data.length);
    hdr.set(sha256(data), 0xc0 + 0x20 * (9 - i));
    body.push(data);
    len += data.length;
    const pad = align(len, MEDIA) - len;
    if (pad) { body.push(new Uint8Array(pad)); len += pad; }
  });
  return concat([hdr, ...body]);
}

// ---------------------------------------------------------------- RomFS

const NONE = 0xffffffff;

class Romfs {
  static async open(region, base) {
    const r = new Romfs();
    r.r = region; r.base = base;
    const h = await region.read(base, 0x60);
    if (ascii(h.subarray(0, 4)) !== "IVFC" || u32(h, 4) !== 0x10000) throw new PatchError("RomFS: bad IVFC header");
    r.ivfc = h.slice();
    r.master_size = u32(h, 8);
    r.levels = [0, 1, 2].map((i) => [u64n(h, 0xc + 0x18 * i), u64n(h, 0x14 + 0x18 * i), u32(h, 0x1c + 0x18 * i)]);
    const bs = r.levels.map((lv) => 2 ** lv[2]);
    if (bs.some((b) => b < 0x200 || b > 0x100000)) throw new PatchError("RomFS: bad block size");
    r.l3_off = align(0x60 + r.master_size, bs[2]);
    r.l3_size = r.levels[2][1];
    r.l1_off = align(r.l3_off + r.l3_size, bs[0]);
    r.l2_off = align(r.l1_off + r.levels[0][1], bs[1]);
    const l3 = await region.read(base + r.l3_off, 0x28);
    const f = Array.from({ length: 10 }, (_, i) => u32(l3, i * 4));
    if (f[0] !== 0x28) throw new PatchError("RomFS: bad level 3 header");
    r.l3hdr = f;
    r.data_off = f[9];
    if (r.data_off > r.l3_size) throw new PatchError("RomFS: bad level 3 header");
    r.l3meta = await region.read(base + r.l3_off, r.data_off);
    r.files = r.walk();
    return r;
  }

  walk() {
    const m = this.l3meta;
    const [dmeta, dsize, fmeta, fsize] = [this.l3hdr[3], this.l3hdr[4], this.l3hdr[7], this.l3hdr[8]];
    const files = [], seen = new Set();
    const dec = new TextDecoder("utf-16le");
    const nameAt = (base, pos, size, head) => {
      if (pos + head > size) throw new PatchError("RomFS: bad table entry");
      const nlen = u32(m, base + pos + head - 4);
      if (pos + head + nlen > size || nlen % 2) throw new PatchError("RomFS: bad table entry");
      return dec.decode(m.subarray(base + pos + head, base + pos + head + nlen));
    };
    const stack = [[0, ""]];
    while (stack.length) {
      const [dpos, dpath] = stack.pop();
      if (seen.has(dpos) || dpos + 0x18 > dsize) throw new PatchError("RomFS: bad directory table");
      seen.add(dpos);
      let child = u32(m, dmeta + dpos + 8), fpos = u32(m, dmeta + dpos + 12);
      let fcount = 0;
      while (fpos !== NONE) {
        if (fpos + 0x20 > fsize || fcount > 1 << 20) throw new PatchError("RomFS: bad file table");
        const e = fmeta + fpos;
        const nxt = u32(m, e + 4), off = u64n(m, e + 8), size = u64n(m, e + 16);
        const name = nameAt(fmeta, fpos, fsize, 0x20);
        if (off + size > this.l3_size - this.data_off) throw new PatchError("RomFS: file outside of level 3");
        files.push({ path: dpath + name, meta_pos: e, offset: off, size });
        fpos = nxt;
        fcount++;
      }
      while (child !== NONE) {
        const cname = nameAt(dmeta, child, dsize, 0x18);
        stack.push([child, dpath + cname + "/"]);
        child = u32(m, dmeta + child + 4);
      }
    }
    return files;
  }

  fileAt(f) { return this.r.base + this.base + this.l3_off + this.data_off + f.offset; }   // absolute
  readFile(f) { return this.r.read(this.base + this.l3_off + this.data_off + f.offset, f.size); }

  async verify(progress) {
    const bs = this.levels.map((lv) => 2 ** lv[2]);
    const master = await this.r.read(this.base + 0x60, this.master_size);
    const l1 = await this.r.read(this.base + this.l1_off, this.levels[0][1]);
    const l2 = await this.r.read(this.base + this.l2_off, this.levels[1][1]);
    if (!eq(hashBlocks(l1, bs[0]), master)) throw new PatchError("RomFS: level 1 hash mismatch");
    if (!eq(hashBlocks(l2, bs[1]), l1.subarray(0, align(l2.length, bs[1]) / bs[1] * 32)))
      throw new PatchError("RomFS: level 2 hash mismatch");
    const n3 = align(this.l3_size, bs[2]) / bs[2];
    if (l2.length < n3 * 32) throw new PatchError("RomFS: level 2 too short");
    const step = Math.max(1, Math.floor(CHUNK / bs[2]));
    for (let i = 0; i < n3; i += step) {
      const cnt = Math.min(step, n3 - i), start = i * bs[2];
      const n = Math.min(cnt * bs[2], this.l3_size - start);
      const data = await this.r.read(this.base + this.l3_off + start, n);
      if (!eq(hashBlocks(data, bs[2]), l2.subarray(i * 32, (i + cnt) * 32)))
        throw new PatchError("RomFS: level 3 hash mismatch (damaged data)");
      if (progress) progress(start + n, this.l3_size);
    }
  }
}

export function hashBlocks(data, bs) {
  const n = Math.ceil(data.length / bs);
  const out = new Uint8Array(n * 32);
  for (let i = 0; i < n; i++) {
    let blk = data.subarray(i * bs, (i + 1) * bs);
    if (blk.length < bs) { const z = new Uint8Array(bs); z.set(blk); blk = z; }
    out.set(sha256(blk), i * 32);
  }
  return out;
}

class BlockHasher {
  constructor(bs) { this.bs = bs; this.pending = new Uint8Array(bs); this.n = 0; this.hashes = []; this.size = 0; }
  update(d) {
    this.size += d.length;
    let p = 0;
    if (this.n) {
      const k = Math.min(this.bs - this.n, d.length);
      this.pending.set(d.subarray(0, k), this.n);
      this.n += k; p = k;
      if (this.n < this.bs) return;
      this.hashes.push(sha256(this.pending)); this.n = 0;
    }
    for (; p + this.bs <= d.length; p += this.bs) this.hashes.push(sha256(d.subarray(p, p + this.bs)));
    if (p < d.length) { this.pending.set(d.subarray(p), 0); this.n = d.length - p; }
  }
  finish() {
    if (this.n) { this.pending.fill(0, this.n); this.hashes.push(sha256(this.pending)); this.n = 0; }
    return concat(this.hashes);
  }
}

// ---------------------------------------------------------------- output: a list of parts

// A part is a Uint8Array (new bytes) or {off, size} (a slice of the input file, read lazily).
class Out {
  constructor(src) { this.src = src; this.parts = []; this.pos = 0; this.fenced = 0; }
  fence() { this.fenced = this.parts.length; }        // no merge across this point
  write(u8) { if (u8.length) { this.parts.push(u8); this.pos += u8.length; } return this.parts.length - 1; }
  zeros(n) { while (n > 0) { const k = Math.min(n, CHUNK); this.write(new Uint8Array(k)); n -= k; } }
  copy(off, size) {
    if (!size) return;
    const last = this.parts[this.parts.length - 1];
    if (last && this.parts.length - 1 >= this.fenced && !(last instanceof Uint8Array)
        && last.off + last.size === off && last.size + size <= 64 << 20) last.size += size;
    else this.parts.push({ off, size });
    this.pos += size;
  }
  placeholder(n) { const i = this.parts.length; this.parts.push(new Uint8Array(n)); this.pos += n; return i; }
  // stream the bytes of parts [from, to) in order
  async *bytes(from = 0, to = this.parts.length) {
    for (let i = from; i < to; i++) {
      const p = this.parts[i];
      if (p instanceof Uint8Array) yield p;
      else for (let q = 0; q < p.size; q += CHUNK) yield await this.src.read(p.off + q, Math.min(CHUNK, p.size - q));
    }
  }
  blob() { return new Blob(this.parts.map((p) => p instanceof Uint8Array ? p : this.src.blob.slice(p.off, p.off + p.size))); }
}

function romfsLayout(romfs, sizes) {
  const order = [...romfs.files].sort((a, b) => a.offset - b.offset || a.meta_pos - b.meta_pos);
  const neu = new Map();
  let prevOrig = 0, prevNew = 0;
  for (const f of order) {
    const gap = f.offset - align(prevOrig, 16);
    if (gap < 0) throw new PatchError("RomFS: overlapping files in the original");
    const off = align(prevNew, 16) + gap;
    const size = sizes.has(f.path) ? sizes.get(f.path) : f.size;
    neu.set(f.path, [off, size]);
    prevOrig = Math.max(prevOrig, f.offset + f.size);
    prevNew = Math.max(prevNew, off + size);
  }
  return { order, neu, dataEnd: prevNew };
}

async function romfsWrite(out, romfs, replaced, log, progress) {
  const start = out.pos;
  const bs = romfs.levels.map((lv) => 2 ** lv[2]);
  const sizes = new Map([...replaced].map(([p, d]) => [p, d.length]));
  const { order, neu, dataEnd } = romfsLayout(romfs, sizes);
  const meta = romfs.l3meta.slice();
  for (const f of romfs.files) {
    const [off, size] = neu.get(f.path);
    put64(meta, f.meta_pos + 8, off);
    put64(meta, f.meta_pos + 16, size);
  }
  const l3Size = romfs.data_off + dataEnd;
  const n3 = align(l3Size, bs[2]) / bs[2], l2Size = n3 * 32;
  const n2 = align(l2Size, bs[1]) / bs[1], l1Size = n2 * 32;
  const n1 = align(l1Size, bs[0]) / bs[0], masterSize = n1 * 32;
  const l3Off = align(0x60 + masterSize, bs[2]);
  const headIdx = out.placeholder(l3Off);                // header + master hash: filled last
  const l3From = out.parts.length;
  out.write(meta);
  let pos = 0;
  for (const f of order) {
    const [off, size] = neu.get(f.path);
    out.zeros(off - pos);
    if (replaced.has(f.path)) out.write(replaced.get(f.path));
    else out.copy(romfs.fileAt(f), f.size);
    pos = off + size;
  }
  if (out.pos - start - l3Off !== l3Size) throw new PatchError("RomFS: internal error (level 3 size)");
  log("      hashing the RomFS");
  const w = new BlockHasher(bs[2]);
  for await (const b of out.bytes(l3From)) { w.update(b); if (progress) progress(w.size, l3Size); }
  const l2 = w.finish();
  const l1 = hashBlocks(l2, bs[1]);
  const master = hashBlocks(l1, bs[0]);
  out.zeros(align(l3Off + l3Size, bs[0]) - (l3Off + l3Size));
  const l1Off = out.pos - start;
  out.write(l1);
  out.zeros(align(l1Off + l1Size, bs[1]) - (l1Off + l1Size));
  out.write(l2);
  const end = out.pos - start;
  const total = align(end, 0x1000);
  out.zeros(total - end);
  const hdr = romfs.ivfc.slice();
  put32(hdr, 8, masterSize);
  const lg2 = align(l1Size, bs[1]), lg3 = align(lg2 + l2Size, bs[2]);
  [[0, l1Size], [lg2, l2Size], [lg3, l3Size]].forEach(([lo, sz], i) => {
    put64(hdr, 0xc + 0x18 * i, lo);
    put64(hdr, 0x14 + 0x18 * i, sz);
  });
  const hashUnits = align(0x60 + masterSize, MEDIA) / MEDIA;
  const region = new Uint8Array(hashUnits * MEDIA);
  region.set(hdr, 0);
  region.set(master, hdr.length);
  const head = new Uint8Array(l3Off);
  head.set(region.length > l3Off ? region.subarray(0, l3Off) : region, 0);
  out.parts[headIdx] = head;
  return { size: total, hash: sha256(region), units: hashUnits };
}

// ---------------------------------------------------------------- patch file (zip)

async function inflateRaw(u8) {
  const s = new Blob([u8]).stream().pipeThrough(new DecompressionStream("deflate-raw"));
  return new Uint8Array(await new Response(s).arrayBuffer());
}

export class PatchFile {
  static async open(blob) {
    const pf = new PatchFile();
    const raw = new Uint8Array(await blob.arrayBuffer());
    pf.sha256 = shaHex(raw);
    const bad = () => { throw new PatchError("not a patch file (unreadable zip)"); };
    let e = -1;
    for (let i = raw.length - 22; i >= Math.max(0, raw.length - 22 - 0xffff); i--)
      if (u32(raw, i) === 0x06054b50) { e = i; break; }
    if (e < 0) bad();
    const count = u16(raw, e + 10), cdSize = u32(raw, e + 12), cdOff = u32(raw, e + 16);
    if (cdOff + cdSize > e || count === 0xffff || cdOff === 0xffffffff) bad();
    pf.entries = new Map();
    let p = cdOff;
    for (let i = 0; i < count; i++) {
      if (u32(raw, p) !== 0x02014b50) bad();
      const method = u16(raw, p + 10), crc = u32(raw, p + 16), csize = u32(raw, p + 20), usize = u32(raw, p + 24);
      const nlen = u16(raw, p + 28), xlen = u16(raw, p + 30), clen = u16(raw, p + 32), lho = u32(raw, p + 42);
      const name = new TextDecoder().decode(raw.subarray(p + 46, p + 46 + nlen));
      if (pf.entries.has(name)) throw new PatchError("patch file: duplicate entries");
      if (u32(raw, lho) !== 0x04034b50) bad();
      const dataOff = lho + 30 + u16(raw, lho + 26) + u16(raw, lho + 28);
      pf.entries.set(name, { method, crc, csize, usize, data: raw.subarray(dataOff, dataOff + csize) });
      p += 46 + nlen + xlen + clen;
    }
    let m;
    try { m = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(await pf.read("manifest.json"))); }
    catch (err) {
      if (err instanceof PatchError && /missing entry/.test(err.message)) throw new PatchError("patch file: no manifest.json");
      throw new PatchError("patch file: unreadable manifest.json");
    }
    pf.m = m;
    if (!m || typeof m !== "object" || m.format !== PATCH_FORMAT) throw new PatchError("patch file: not a DQXI CIA patch");
    if (m.format_version !== PATCH_FORMAT_VERSION)
      throw new PatchError("patch file: format version not supported by this patcher; use the patcher released with this patch file");
    if (m.title_id !== TITLE_ID.toString(16).toUpperCase().padStart(16, "0")) throw new PatchError("patch file: made for another game");
    for (const key of ["patch_version", "files", "exefs_source", "romfs_superblock_sha256"])
      if (!(key in m)) throw new PatchError(`patch file: manifest without '${key}'`);
    const targets = new Set();
    for (const f of m.files) {
      if (!f || typeof f !== "object"
          || !["target", "patch", "patch_sha256", "source_sha256", "result_sha256", "result_size"].every((k) => k in f))
        throw new PatchError("patch file: bad file entry in manifest");
      const t = f.target;
      if (targets.has(t) || !(t.startsWith("romfs/") || t === "exefs/.code" || t === "exefs/banner"))
        throw new PatchError(`patch file: bad target ${JSON.stringify(t)}`);
      targets.add(t);
    }
    if ("message" in m) throw new PatchError("patch file: format 1 message entry in a format 2 patch file");
    pf.anti_piracy = Boolean(m.anti_piracy);
    return pf;
  }

  async read(name) {
    const e = this.entries.get(name);
    if (!e) throw new PatchError(`patch file: missing entry ${name}`);
    let d;
    if (e.method === 0) d = e.data;
    else if (e.method === 8) {
      try { d = await inflateRaw(e.data); } catch { throw new PatchError(`patch file: damaged entry ${name}`); }
    } else throw new PatchError(`patch file: damaged entry ${name}`);
    if (d.length !== e.usize || crc32(d) !== e.crc) throw new PatchError(`patch file: damaged entry ${name}`);
    return d;
  }

  async entry(name, sha) {
    const d = await this.read(name);
    if (shaHex(d) !== sha) throw new PatchError(`patch file: entry ${name} was modified or is damaged`);
    return d;
  }
}

// ---------------------------------------------------------------- pipeline

// A stage made of n passes reported as one progress that only goes forward: pass k (0-based) of n
// covers [k/n, (k+1)/n). The values given to `progress` are millionths of the stage.
const pass = (progress, k, n) => progress && ((d, t) => progress(Math.round(1e6 * (k + (t ? Math.min(d, t) / t : 1))), 1e6 * n));

export async function openGame(blob, log, checkContentHash = true, progress) {
  const src = new Source(blob);
  const head = await src.read(0, Math.min(0x200, src.size));
  if (head.length >= 0x104 && ascii(head.subarray(0x100, 0x104)) === "NCSD")
    throw new PatchError("this is a cartridge image (.3ds/.cci), not a CIA. Build a CIA from it with GodMode9 first." + HOW_TO_DECRYPT);
  if (head.length >= 0x104 && ascii(head.subarray(0x100, 0x104)) === "NCCH")
    throw new PatchError("this is a single NCCH (.cxi/.app), not a CIA." + HOW_TO_DECRYPT);
  const cia = await Cia.open(src);
  const tid = (x) => x.toString(16).toUpperCase().padStart(16, "0");
  if (cia.title_id === (TITLE_ID | 0x0000000e00000000n))
    throw new PatchError("this CIA is the UPDATE of Dragon Quest XI, not the game. Use the base game (title ID 0004000000199200).");
  if (cia.title_id !== TITLE_ID)
    throw new PatchError(`this CIA is not the Japanese Dragon Quest XI (title ID ${tid(cia.title_id)}, expected ${tid(TITLE_ID)})`);
  if (!tmdCheck(cia.tmd, cia.th, cia.contents.length)) throw new PatchError("CIA: TMD hashes are inconsistent (damaged file)");
  const c0 = cia.boot();
  if (c0.encrypted) throw new PatchError("this CIA is encrypted: decrypt it first." + HOW_TO_DECRYPT);
  const ncch = await Ncch.open(new Region(src, c0.offset, c0.size));
  if (ncch.program_id !== TITLE_ID) throw new PatchError("the game content does not belong to Dragon Quest XI");
  if (ncch.content_units * ncch.unit !== c0.size) throw new PatchError("CIA: game content size mismatch");
  if (checkContentHash) {
    log("Checking the game content hash (reads the whole game, about 2.7 GB)...");
    // One progress over all the contents read (cumulative bytes), not one per content.
    const hashed = cia.present.filter((c) => !c.encrypted);
    const all = hashed.reduce((n, c) => n + c.size, 0);
    let base = 0;
    for (const c of hashed) {
      const p = progress && ((d) => progress(base + d, all));
      const ok = eq(await src.hashRange(c.offset, c.size, p), c.hash);
      base += c.size;
      if (!ok)
        throw new PatchError(`CIA: content ${c.index} does not match its hash (damaged or incompletely decrypted file)`);
    }
  }
  const romfs = await Romfs.open(new Region(src, c0.offset, c0.size), ncch.romfs[0]);
  return { src, cia, ncch, romfs };
}

function checkSources(pf, { cia, ncch }) {
  const m = pf.m;
  const tv = m.title_versions;
  if (tv !== undefined && tv !== null && !tv.includes(cia.title_version))
    throw new PatchError(`this CIA has title version ${cia.title_version}; the patch expects ${tv.join(", ")} (base game, without update)`);
  if (ncch.romfs_superblock !== m.romfs_superblock_sha256)
    throw new PatchError("this game's RomFS is not the expected one (other version or modified game)");
  const exe = new Map(ncch.exefs_files);
  let code = exe.get(".code");
  if (!code) throw new PatchError("ExeFS: no .code");
  if (ncch.code_compressed) code = codeDecompress(code);
  const plain = new Map(exe);
  plain.set(".code", code);
  for (const [name, want] of Object.entries(m.exefs_source))
    if (!plain.has(name) || shaHex(plain.get(name)) !== want)
      throw new PatchError(`ExeFS '${name}' is not the expected one (other version or modified game)`);
  return plain;
}

// The deltas: in order by default; a page may pass `applyAll` to spread them over workers.
async function applySequential(jobs, progress) {
  const out = new Map();
  let i = 0;
  for (const [t, src, patch] of jobs) {
    try { out.set(t, applyDelta(src, patch)); }
    catch (e) { throw new PatchError(`${t}: ${e.message}`); }
    if (progress && (++i % 16 === 0 || i === jobs.length)) progress(i, jobs.length);
  }
  return out;
}

async function buildCia(game, exePlain, results, log, progress) {
  const { src, cia, ncch, romfs } = game;
  const c0 = cia.boot();
  const files = ncch.exefs_files.map(([name, data]) => {
    if (name === ".code") return [name, results.get("exefs/.code") || exePlain.get(".code")];
    if (name === "banner" && results.has("exefs/banner")) return [name, results.get("exefs/banner")];
    return [name, data];
  });
  const exefs = exefsBuild(files);
  const replaced = new Map();
  for (const [t, d] of results) if (t.startsWith("romfs/")) replaced.set(t.slice(6), d);
  const exh = ncch.exheader.slice();
  exh[0xd] &= 0xfe;                                   // .code is written uncompressed
  const u = ncch.unit;
  const out = new Out(src);
  const ciaHdrIdx = out.placeholder(cia.header.length);
  out.zeros(cia.cert_off - out.pos);
  out.copy(cia.cert_off, cia.cert_size);
  out.zeros(cia.tik_off - out.pos);
  out.copy(cia.tik_off, cia.tik_size);
  out.zeros(cia.tmd_off - out.pos);
  const tmdIdx = out.placeholder(cia.tmd_size);       // TMD written last
  out.zeros(cia.content_off - out.pos);
  const newSizes = new Map();
  let c0Start = 0, c0From = 0, c0To = 0;
  for (const c of cia.present) {
    out.zeros(align(out.pos, 64) - out.pos);
    const start = out.pos;
    if (c === c0) {
      log("      game content (NCCH)");
      c0Start = start;
      c0From = out.parts.length;
      const hdr = ncch.header.slice();
      const hIdx = out.placeholder(0x200);
      out.write(exh);
      let lo = 0x200 + exh.length;
      for (const [off, size] of [ncch.logo, ncch.plain].sort((a, b) => a[0] - b[0] || a[1] - b[1])) {
        if (!size) continue;
        if (off < lo) throw new PatchError("NCCH: unexpected layout");
        out.zeros(off - lo);
        out.copy(c.offset + off, size);
        lo = off + size;
      }
      const exefsOff = ncch.exefs[0];
      if (exefsOff < lo) throw new PatchError("NCCH: unexpected layout");
      out.zeros(exefsOff - lo);
      out.write(exefs);
      const romfsOff = align(exefsOff + exefs.length, 0x1000);
      out.zeros(romfsOff - (exefsOff + exefs.length));
      log("      RomFS");
      const r = await romfsWrite(out, romfs, replaced, log, pass(progress, 0, 2));
      const total = romfsOff + r.size;
      if (total % u || r.size % u || romfsOff % u || exefsOff % u) throw new PatchError("NCCH: internal error (alignment)");
      put32(hdr, 0x104, total / u);
      hdr.set(sha256(exh.subarray(0, 0x400)), 0x160);
      put32(hdr, 0x1a0, exefsOff / u); put32(hdr, 0x1a4, exefs.length / u);
      put32(hdr, 0x1a8, u <= 0x200 ? 0x200 / u : 1);
      put32(hdr, 0x1b0, romfsOff / u); put32(hdr, 0x1b4, r.size / u);
      put32(hdr, 0x1b8, r.units * MEDIA / u);
      hdr.set(sha256(exefs.subarray(0, 0x200)), 0x1c0);
      hdr.set(r.hash, 0x1e0);
      out.parts[hIdx] = hdr;
      c0To = out.parts.length;
      out.fence();
      newSizes.set(c.index, total);
    } else {
      out.copy(c.offset, c.size);
      newSizes.set(c.index, c.size);
    }
  }
  const contentEnd = out.pos;
  const contentSize = contentEnd - cia.content_off;
  out.zeros(align(contentEnd, 64) - contentEnd);
  if (cia.meta_size) out.copy(cia.meta_off, cia.meta_size);
  log("      hashing the new content");
  const h = new Sha256();
  let done = 0;
  const p2 = pass(progress, 1, 2);
  for await (const b of out.bytes(c0From, c0To)) { h.update(b); done += b.length; if (p2) p2(done, newSizes.get(0)); }
  if (done !== newSizes.get(0) || c0Start + done !== c0Start + newSizes.get(0)) throw new PatchError("NCCH: internal error (size)");
  const tmd = cia.tmd.slice();
  cia.contents.forEach((c, i) => {
    if (c !== c0) return;
    const rec = cia.chunks_off + 0x30 * i;
    putbe16(tmd, rec + 6, c.ctype & ~1);
    putbe64(tmd, rec + 8, newSizes.get(c.index));
    tmd.set(h.digest(), rec + 16);
  });
  tmdRehash(tmd, cia.th, cia.contents.length);
  const hdr = cia.header.slice();
  put64(hdr, 0x18, contentSize);
  out.parts[ciaHdrIdx] = hdr;
  out.parts[tmdIdx] = tmd;
  return out;
}

export async function verifyOutput(blob, pf, log, progress) {
  const g = await openGame(blob, () => {}, true, pass(progress, 0, 2));
  if (g.ncch.code_compressed) throw new PatchError("verify: .code still marked compressed");
  log("      RomFS hash tree");
  await g.romfs.verify(pass(progress, 1, 2));
  const byp = new Map(g.romfs.files.map((f) => [f.path, f]));
  const exe = new Map(g.ncch.exefs_files);
  for (const f of pf.m.files) {
    const t = f.target;
    let data = null;
    if (t.startsWith("romfs/")) { const rf = byp.get(t.slice(6)); data = rf ? await g.romfs.readFile(rf) : null; }
    else data = exe.get(t.slice(6)) || null;
    if (!data || shaHex(data) !== f.result_sha256) throw new PatchError(`verify: ${t} is not the expected file in the new CIA`);
  }
  log(`      ${pf.m.files.length} files read back and checked`);
}

// -> {out (Out: parts), blob(), pf, files}. `applyAll(jobs, progress)` may run the deltas elsewhere.
export async function run(ciaBlob, patchBlob, { log = () => {}, progress = () => {}, applyAll = applySequential, verify = true } = {}) {
  log(`DQXI CIA patcher ${TOOL_VERSION} (web)`);
  log("[1/6] Reading the patch file");
  const pf = await PatchFile.open(patchBlob);
  const m = pf.m;
  log(`      translation ${m.patch_version}, ${m.files.length} files` + (m.dev ? " (DEVELOPMENT patch: no anti-piracy screen)" : ""));
  log(`      patch file SHA-256 ${pf.sha256}`);
  log("[2/6] Checking the game");
  const game = await openGame(ciaBlob, log, true, (d, t) => progress("Checking the game", d, t));
  const exePlain = checkSources(pf, game);
  const byp = new Map(game.romfs.files.map((f) => [f.path, f]));
  log("[3/6] Applying the translation");
  const jobs = [];
  for (const f of m.files) {
    const t = f.target;
    let src;
    if (t.startsWith("romfs/")) {
      const rf = byp.get(t.slice(6));
      if (!rf) throw new PatchError(`the game has no file ${t}`);
      src = await game.romfs.readFile(rf);
    } else {
      src = exePlain.get(t.slice(6));
      if (!src) throw new PatchError(`the game has no ${t}`);
    }
    if (shaHex(src) !== f.source_sha256) throw new PatchError(`${t}: the original file is not the expected one (other version or modified game)`);
    jobs.push([t, src, await pf.entry(f.patch, f.patch_sha256)]);
  }
  const results = await applyAll(jobs, (d, t) => progress("Applying the translation", d, t));
  for (const f of m.files) {
    const d = results.get(f.target);
    if (!d || d.length !== f.result_size || shaHex(d) !== f.result_sha256)
      throw new PatchError(`${f.target}: the patched file is not the expected one`);
  }
  log(`      ${results.size} files patched and checked`);
  log("[4/6] Building the new CIA");
  const out = await buildCia(game, exePlain, results, log, (d, t) => progress("Building the new CIA", d, t));
  const blob = out.blob();
  if (verify) {
    log("[5/6] Re-reading the new CIA to verify it");
    await verifyOutput(blob, pf, log, (d, t) => progress("Verifying", d, t));
  } else log("[5/6] Verification skipped");
  log("[6/6] Done");
  return { out, blob, pf, size: out.pos };
}
