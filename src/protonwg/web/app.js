"use strict";
const $ = (id) => document.getElementById(id);
const API = ""; // same-origin (served via tailscale serve)

async function api(path, opts) {
  const r = await fetch(API + path, opts);
  if (!r.ok) {
    let detail = r.statusText;
    try { const j = await r.json(); detail = j.detail || detail; } catch (e) {}
    const err = new Error(typeof detail === "string" ? detail : JSON.stringify(detail));
    err.status = r.status;
    throw err;
  }
  return r.json();
}

function toast(msg) {
  const t = $("toast");
  t.textContent = msg;
  t.classList.add("show");
  clearTimeout(toast._t);
  toast._t = setTimeout(() => t.classList.remove("show"), 2600);
}

// Speed with a unit, switching to Gbps at/above 1000 Mbps so multi-gig links
// read cleanly (e.g. "1.50 Gbps" instead of "1500 Mbps").
function fmtSpeed(mbps) {
  if (mbps == null) return "—";
  return mbps >= 1000 ? (mbps / 1000).toFixed(2) + " Gbps" : Math.round(mbps) + " Mbps";
}

function ago(iso) {
  if (!iso) return "—";
  const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 90) return Math.round(s) + "s ago";
  if (s < 5400) return Math.round(s / 60) + "m ago";
  if (s < 172800) return Math.round(s / 3600) + "h ago";
  return Math.round(s / 86400) + "d ago";
}

// ---- status ---------------------------------------------------------------

async function loadStatus() {
  try {
    const s = await api("/status");
    $("ver").textContent = "v" + (s.version || "");
    const cur = s.current || {};
    const poolCur = (s.pool || []).find((p) => p.is_current) || {};
    const hs = cur.handshake_age_seconds;
    const hsPill = hs == null ? "" :
      `<span class="pill ${hs < 180 ? "good" : hs < 300 ? "warn" : "bad"}">handshake ${hs}s</span>`;
    const certDays = s.cert && s.cert.days_remaining != null ? s.cert.days_remaining : null;
    $("status-body").innerHTML = `
      <div class="exit-name">${cur.logical_name || "— not in pool —"}</div>
      <div class="exit-sub">${[cur.city, cur.endpoint_ip].filter(Boolean).join(" · ")}</div>
      <div style="margin-top:10px">
        <div class="row"><span class="k">Proton load</span><span class="v">${poolCur.load != null ? poolCur.load + "%" : "—"}</span></div>
        <div class="row"><span class="k">Score</span><span class="v">${poolCur.score != null ? poolCur.score.toFixed(2) : "—"}</span></div>
        <div class="row"><span class="k">Last handshake</span><span class="v">${hsPill || (hs != null ? hs + "s" : "—")}</span></div>
        <div class="row"><span class="k">Certificate</span><span class="v">${certDays != null ? certDays + " days left" : "—"}</span></div>
      </div>
      ${s.loads_error ? `<div class="muted" style="margin-top:8px">⚠︎ live loads: ${s.loads_error}</div>` : ""}`;
  } catch (e) {
    $("status-body").innerHTML = `<div class="pill bad">${e.message}</div>`;
  }
}

// ---- speed chart ----------------------------------------------------------

async function loadSpeed() {
  let tests;
  try { tests = await api("/speedtests?limit=30"); } catch (e) { return; }
  tests = (tests || []).slice().reverse(); // oldest → newest
  const svg = $("chart");
  const W = 320, H = 150, pad = 6;
  if (!tests.length) { svg.innerHTML = `<text x="160" y="78" fill="#8b98a5" font-size="12" text-anchor="middle">No speedtests yet — tap Test Speed</text>`; return; }
  const vals = tests.flatMap((t) => [t.down_mbit, t.up_mbit]).filter((v) => v != null);
  const max = Math.max(10, ...vals) * 1.1;
  const x = (i) => pad + (i * (W - 2 * pad)) / Math.max(1, tests.length - 1);
  const y = (v) => H - pad - ((v || 0) / max) * (H - 2 * pad);
  const line = (key, color) => {
    const pts = tests.map((t, i) => (t[key] == null ? null : `${x(i).toFixed(1)},${y(t[key]).toFixed(1)}`)).filter(Boolean).join(" ");
    return `<polyline fill="none" stroke="${color}" stroke-width="2" stroke-linejoin="round" stroke-linecap="round" points="${pts}"/>`;
  };
  const gridY = [0.25, 0.5, 0.75].map((f) => `<line x1="${pad}" x2="${W - pad}" y1="${(H * f).toFixed(0)}" y2="${(H * f).toFixed(0)}" stroke="#273340" stroke-width="1"/>`).join("");
  svg.innerHTML = gridY + line("down_mbit", "#4aa8ff") + line("up_mbit", "#3fb950") +
    `<text x="${pad}" y="12" fill="#8b98a5" font-size="10">${fmtSpeed(max)}</text>`;
  const last = tests[tests.length - 1];
  $("chart-latest").textContent = last ? `↓${fmtSpeed(last.down_mbit)} ↑${fmtSpeed(last.up_mbit)}` : "";
}

// ---- rotation history -----------------------------------------------------

async function loadHist() {
  let rot;
  try { rot = await api("/rotations?limit=25"); } catch (e) { return; }
  const ul = $("hist");
  if (!rot || !rot.length) { ul.innerHTML = `<li class="muted">No rotations recorded yet.</li>`; return; }
  ul.innerHTML = rot.map((r) => {
    const move = `${r.from_logical || "?"} → ${r.to_logical || "?"}`;
    const src = r.source === "manual" ? "manual" : (r.trigger || "auto");
    const bad = r.ok === false;
    return `<li>
      <span><span class="move" ${bad ? 'style="color:var(--bad)"' : ""}>${move}</span>
        <span class="src">${src}</span></span>
      <span class="when">${ago(r.ts)}</span></li>`;
  }).join("");
}

// ---- jobs -----------------------------------------------------------------

let polling = false;
function showProgress(kind) {
  $("progress").classList.add("active");
  $("prog-kind").textContent = kind;
  $("prog-bar").style.width = "0%";
  $("prog-msg").textContent = "starting…";
}
function hideProgress() { $("progress").classList.remove("active"); }

async function pollJob(id, onDone) {
  polling = true;
  setButtons(true);
  while (polling) {
    let j;
    try { j = await api("/jobs/" + id); } catch (e) { toast(e.message); break; }
    $("prog-bar").style.width = (j.progress || 0) + "%";
    $("prog-msg").textContent = j.message || j.state;
    if (j.state === "done" || j.state === "error") {
      setTimeout(hideProgress, 900);
      if (j.state === "error") toast("Failed: " + (j.error || "unknown"));
      else if (onDone) onDone(j);
      break;
    }
    await new Promise((r) => setTimeout(r, 800));
  }
  polling = false;
  setButtons(false);
}

function setButtons(disabled) {
  $("btn-rotate").disabled = disabled;
  $("btn-speedtest").disabled = disabled;
}

// ---- actions --------------------------------------------------------------

async function testSpeed() {
  showProgress("Speed test");
  try {
    const { job_id } = await api("/speedtest", { method: "POST" });
    await pollJob(job_id, (j) => {
      const r = j.result || {};
      toast(`↓${fmtSpeed(r.down_mbit)} ↑${fmtSpeed(r.up_mbit)}`);
      loadSpeed();
    });
  } catch (e) {
    hideProgress();
    toast(e.status === 409 ? "Busy — a job is already running" : e.message);
  }
}

let rotateArmed = false, rotateTimer = null;
function rotateClicked() {
  const btn = $("btn-rotate");
  if (!rotateArmed) {
    rotateArmed = true;
    btn.textContent = "Tap to confirm";
    btn.classList.add("primary");
    rotateTimer = setTimeout(() => { rotateArmed = false; btn.textContent = "Rotate"; btn.classList.remove("primary"); }, 3500);
    return;
  }
  clearTimeout(rotateTimer);
  rotateArmed = false;
  btn.textContent = "Rotate";
  btn.classList.remove("primary");
  doRotate();
}

async function doRotate() {
  showProgress("Rotate");
  try {
    const { job_id } = await api("/rotate", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
    await pollJob(job_id, (j) => {
      const r = j.result || {};
      toast(r.swapped ? `Now on ${r.to}` : `No change: ${r.reason || ""}`);
      loadStatus(); loadHist();
    });
  } catch (e) {
    hideProgress();
    if (e.status === 429) toast(e.message);        // cooldown
    else if (e.status === 409) toast("Busy — a job is already running");
    else toast(e.message);
  }
}

// ---- boot -----------------------------------------------------------------

function refreshAll() { loadStatus(); loadSpeed(); loadHist(); }
$("btn-speedtest").addEventListener("click", testSpeed);
$("btn-rotate").addEventListener("click", rotateClicked);
refreshAll();
setInterval(() => { if (!polling) loadStatus(); }, 10000);
