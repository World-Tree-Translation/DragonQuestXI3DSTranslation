// Runs the whole patch in a worker, so that the page stays responsive. Module worker.
//
// in:  {cia: File, patch: File, handle?: FileSystemFileHandle, jobs: n}
// out: {log}, {progress: [stage, done, total]}, {done: {blob?, name, sha256, size}}, {error}
import { run, PatchError, Sha256, hex } from "./dqxipatch.js";

const log = (s) => self.postMessage({ log: s });
const progress = (stage, done, total) => self.postMessage({ progress: [stage, done, total] });

// The deltas on a pool of workers (the PACA recompression is the slow part); in order if this
// browser cannot start a worker from a worker.
function pool(n) {
  if (typeof Worker === "undefined" || n < 2) return undefined;
  return (jobs, prog) => new Promise((resolve, reject) => {
    log(`      ${Math.min(n, jobs.length)} workers`);
    const out = new Map();
    const order = jobs.map((j, i) => i).sort((a, b) => jobs[b][1].length - jobs[a][1].length);
    const workers = [];
    let next = 0, done = 0, failed = false;
    const stop = () => workers.forEach((w) => w.terminate());
    const feed = (w) => {
      if (next >= order.length) return;
      const i = order[next++];
      const [target, src, patch] = jobs[i];
      const s = src.slice().buffer, p = patch.slice().buffer;
      w.postMessage({ id: i, target, source: s, patch: p }, [s, p]);
    };
    for (let k = 0; k < Math.min(n, jobs.length); k++) {
      const w = new Worker(new URL("./delta-worker.js", import.meta.url), { type: "module" });
      w.onmessage = (e) => {
        if (failed) return;
        const { target, out: buf, error } = e.data;
        if (error) { failed = true; stop(); reject(new PatchError(`${target}: ${error}`)); return; }
        out.set(target, new Uint8Array(buf));
        done++;
        if (done % 16 === 0 || done === jobs.length) prog(done, jobs.length);
        if (done === jobs.length) { stop(); resolve(out); } else feed(w);
      };
      w.onerror = (e) => { if (!failed) { failed = true; stop(); reject(new Error(e.message || "worker error")); } };
      workers.push(w);
      feed(w);
    }
    if (!jobs.length) resolve(out);
  });
}

async function opfsOk() {
  try {
    if (!navigator.storage || !navigator.storage.getDirectory) return false;
    const root = await navigator.storage.getDirectory();
    const fh = await root.getFileHandle(".probe", { create: true });
    if (typeof fh.createSyncAccessHandle !== "function") return false;
    const a = await fh.createSyncAccessHandle();
    a.close();
    await root.removeEntry(".probe");
    return true;
  } catch { return false; }
}

self.onmessage = async (e) => {
  const { cia, patch, handle, jobs } = e.data;
  try {
    const r = await run(cia, patch, { log, progress, applyAll: pool(jobs) });
    const tag = String(r.pf.m.patch_version).split("-").pop();
    const name = cia.name.replace(/\.cia$/i, "") + ` (EN ${tag}).cia`;
    const h = new Sha256();
    let done = 0;
    if (handle) {
      log("Writing the file");
      const w = await handle.createWritable();
      for await (const b of r.out.bytes()) {
        h.update(b);
        await w.write(b);
        done += b.length;
        progress("Writing the file", done, r.size);
      }
      await w.close();
      self.postMessage({ done: { name: handle.name, sha256: hex(h.digest()), size: r.size } });
    } else if (await opfsOk()) {
      // Reading back the Blob of slices failed in Edge on the real game (NotReadableError): write a
      // real file in the page's private storage and offer that.
      log("Writing the file in the browser's storage");
      const root = await navigator.storage.getDirectory();
      for await (const [n] of root.entries()) if (/\.cia$/i.test(n)) await root.removeEntry(n).catch(() => {});
      const fh = await root.getFileHandle(name, { create: true });
      const acc = await fh.createSyncAccessHandle();
      try {
        acc.truncate(0);
        for await (const b of r.out.bytes()) {
          h.update(b);
          if (acc.write(b, { at: done }) !== b.length) throw new PatchError("the browser's storage is full");
          done += b.length;
          progress("Writing the file", done, r.size);
        }
        acc.flush();
      } finally { acc.close(); }
      const file = await fh.getFile();
      if (file.size !== r.size) throw new PatchError("the browser's storage is full");
      self.postMessage({ done: { blob: file, name, sha256: hex(h.digest()), size: r.size } });
    } else {
      log("Computing the SHA-256 of the result");
      for await (const b of r.out.bytes()) { h.update(b); done += b.length; progress("SHA-256 of the result", done, r.size); }
      self.postMessage({ done: { blob: r.blob, name, sha256: hex(h.digest()), size: r.size } });
    }
  } catch (err) {
    self.postMessage({ error: err instanceof PatchError ? err.message : `unexpected error: ${err && err.stack || err}` });
  }
};
