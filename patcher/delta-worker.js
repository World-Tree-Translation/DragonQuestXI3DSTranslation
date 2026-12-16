// Applies deltas for engine-worker.js (one job at a time). Module worker.
import { applyDelta } from "./dqxipatch.js";

self.onmessage = (e) => {
  const { id, target, source, patch } = e.data;
  try {
    const out = applyDelta(new Uint8Array(source), new Uint8Array(patch));
    self.postMessage({ id, target, out: out.buffer }, [out.buffer]);
  } catch (err) {
    self.postMessage({ id, target, error: String(err && err.message || err) });
  }
};
