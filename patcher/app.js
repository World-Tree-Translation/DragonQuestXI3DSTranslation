// Page of the web patcher: file choice, progress, saving. The work is done by engine-worker.js.
import { Sha256, hex } from "./dqxipatch.js";

const $ = (id) => document.getElementById(id);
const ciaIn = $("cia"), patchIn = $("patch"), go = $("go");
const canPick = typeof window.showSaveFilePicker === "function";
$("save-mode").textContent = canPick
  ? "You will choose where to save the new CIA."
  : "The new CIA will be offered as a download at the end.";

// The latest patch, published with the site (patches/latest.json, written by the site's GitHub
// Action from the latest release): downloaded and checked here, so the player only gives the CIA.
// Without it (local copy, older site, network error) the page asks for the file as before.
let latest = null;
const useLatest = () => latest && $("src-latest").checked;
const chosenPatch = () => (useLatest() ? latest : patchIn.files[0]);
const ready = () => {
  patchIn.disabled = !!useLatest();
  go.disabled = !(ciaIn.files[0] && chosenPatch());
};
ciaIn.onchange = ready;
patchIn.onchange = async () => {
  ready();
  const f = patchIn.files[0];
  $("patch-sha").textContent = "";
  if (!f) return;
  const h = new Sha256().update(new Uint8Array(await f.arrayBuffer()));
  $("patch-sha").textContent = `SHA-256: ${hex(h.digest())}`;
};

async function loadLatest() {
  let info;
  try {
    const r = await fetch(new URL("patches/latest.json", location.href), { cache: "no-cache" });
    if (!r.ok) return;                                  // no published patch: file choice only
    info = await r.json();
  } catch { return; }
  if (!info || !/^[\w.-]+\.dqxipatch$/.test(info.file || "") || !/^[0-9a-f]{64}$/.test(info.sha256 || "")) return;
  $("latest-box").hidden = false;
  $("latest-name").textContent = info.version || info.file;
  $("patch-label").textContent = "Your own patch file (.dqxipatch):";
  $("src-latest").onchange = $("src-file").onchange = ready;
  const state = $("latest-state");
  state.textContent = "Downloading...";
  try {
    const r = await fetch(new URL("patches/" + info.file, location.href), { cache: "no-cache" });
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    const buf = new Uint8Array(await r.arrayBuffer());
    const sha = hex(new Sha256().update(buf).digest());
    if (sha !== info.sha256) throw new Error("its SHA-256 is not the published one");
    latest = new File([buf], info.file);
    state.textContent = `${info.file}, ${(buf.length / 1048576).toFixed(1)} MB, SHA-256 ${sha}`;
    state.className = "small mono";
  } catch (e) {
    state.textContent = `Could not get it (${e.message}): choose a patch file below.`;
    state.className = "small bad";
    $("src-file").checked = true;
  }
  ready();
}

const log = (s) => { const l = $("log"); l.textContent += s + "\n"; l.scrollTop = l.scrollHeight; };
const mb = (n) => `${(n / 1048576).toFixed(0)} MB`;

// One bar for the whole run. The engine reports each stage from 0 to its own total; each stage has
// a share of the bar, about its share of the time (the game, 2.7 GB, is read once to check it,
// twice to build, twice to verify, once to save).
const STAGES = [
  { names: ["Checking the game"], weight: 1 },
  { names: ["Applying the translation"], weight: 1 },
  { names: ["Building the new CIA"], weight: 2 },
  { names: ["Verifying"], weight: 2 },
  { names: ["Writing the file", "SHA-256 of the result"], weight: 1 },
];
const WEIGHT = STAGES.reduce((n, s) => n + s.weight, 0);
const pageTitle = document.title;
const fmtTime = (s) => (s < 60 ? `${Math.max(1, Math.round(s / 5) * 5)} s` : `${Math.round(s / 60)} min`);
let run0 = 0, shown = 0;

function setBar(frac, state) {
  shown = Math.max(shown, Math.min(1, frac));
  const pct = Math.floor(100 * shown);
  $("bar").style.width = `${(100 * shown).toFixed(1)}%`;
  $("bar").className = state || "";
  $("pct").textContent = `${pct}%`;
  $("bar-box").setAttribute("aria-valuenow", String(pct));
  document.title = state === "failed" ? `Error - ${pageTitle}` : `${pct}% - ${pageTitle}`;
}

function setStage(k) {
  [...$("stages").children].forEach((li, i) => { li.className = i < k ? "past" : i === k ? "now" : ""; });
}

function onProgress(stage, done, total) {
  const k = STAGES.findIndex((s) => s.names.includes(stage));
  if (k < 0) return;
  setStage(k);
  const before = STAGES.slice(0, k).reduce((n, s) => n + s.weight, 0);
  const part = total ? Math.min(1, done / total) : 0;
  setBar((before + STAGES[k].weight * part) / WEIGHT);
  const el = (performance.now() - run0) / 1000;
  const left = shown > 0.03 && el > 10 ? `, about ${fmtTime(el * (1 - shown) / shown)} left` : "";
  const label = $("stages").children[k].textContent;
  $("stage").textContent = `Step ${k + 1} of ${STAGES.length}: ${label} (${Math.floor(100 * part)}%)${left}`;
}

go.onclick = async () => {
  const cia = ciaIn.files[0], patch = chosenPatch();
  let handle;
  if (canPick) {
    try {
      handle = await window.showSaveFilePicker({
        suggestedName: cia.name.replace(/\.cia$/i, "") + " (EN).cia",
        types: [{ description: "CIA", accept: { "application/octet-stream": [".cia"] } }],
      });
    } catch { return; }                                 // cancelled
  }
  go.disabled = ciaIn.disabled = patchIn.disabled = true;
  $("run").hidden = false;
  $("log").textContent = "";
  $("result").textContent = "";
  run0 = performance.now(); shown = 0;
  setBar(0); setStage(0);
  $("stage").textContent = "Starting...";
  const t0 = run0;
  const w = new Worker(new URL("./engine-worker.js", import.meta.url), { type: "module" });
  const jobs = Math.max(1, Math.min(8, (navigator.hardwareConcurrency || 2) - 1));
  w.onmessage = (e) => {
    const d = e.data;
    if (d.log !== undefined) log(d.log);
    if (d.progress) onProgress(...d.progress);
    if (d.done || d.error) {
      w.terminate();
      go.disabled = ciaIn.disabled = patchIn.disabled = false;
      ready();
    }
    if (d.error) {
      $("result").innerHTML = "";
      const p = document.createElement("span");
      p.className = "bad";
      p.textContent = `Error: ${d.error}\nNothing was written.`;
      $("result").append(p);
      setBar(shown, "failed");
      $("stage").textContent = "Stopped: see the error below.";
    }
    if (d.done) {
      const s = ((performance.now() - t0) / 1000).toFixed(0);
      setStage(STAGES.length);
      setBar(1, "done");
      $("stage").textContent = `Finished in ${fmtTime((performance.now() - t0) / 1000)}.`;
      const r = $("result");
      r.innerHTML = "";
      const ok = document.createElement("span");
      ok.className = "ok";
      ok.textContent = `Done in ${s} s: ${d.done.name} (${mb(d.done.size)}).`;
      r.append(ok, document.createElement("br"));
      const sha = document.createElement("span");
      sha.className = "mono small";
      sha.textContent = `SHA-256 ${d.done.sha256}`;
      r.append(sha);
      if (d.done.blob) {
        const a = document.createElement("a");
        a.className = "download";
        a.href = URL.createObjectURL(d.done.blob);
        a.download = d.done.name;
        a.textContent = `Save ${d.done.name}`;
        r.append(document.createElement("br"), a);
        a.click();
      }
      log("Install it with FBI on a 3DS with Luma3DS. Do not share this file: it contains the game.");
    }
  };
  w.onerror = (e) => log(`unexpected error: ${e.message}`);
  w.postMessage({ cia, patch, handle, jobs });
};

loadLatest();
