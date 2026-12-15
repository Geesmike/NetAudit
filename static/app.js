"use strict";

/* netaudit dashboard (terminal console).
 *
 * Everything comes from one cheap poll (/api/live) that only ships
 * devices/overview/events when the server's store revision changes, plus a
 * 1 s ticker that keeps every "12s ago" label honest. Nothing shown is ever
 * older than the last sweep, and every age is visible.
 */

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

const POLL_MS = 3000;
const DAY = 86400;
const SEV_RANK = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

const state = {
  rev: -1,
  status: null,
  devices: [],
  visible: [],
  overview: null,
  events: [],
  filter: "all",
  sort: "status",
  q: "",
  gateway: null,
  sel: -1,          // keyboard-selected row index in `visible`
};

/* ---------------------- helpers ---------------------- */

function escapeHtml(str) {
  return String(str ?? "").replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

function now() { return Date.now() / 1000; }

function ago(ts) {
  if (!ts) return "never";
  const s = Math.max(0, now() - ts);
  if (s < 10) return "just now";
  if (s < 60) return `${Math.floor(s)}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < DAY) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / DAY)}d ago`;
}

// A relative-time span the ticker keeps current.
function agoSpan(ts, prefix = "") {
  return `<span class="ago" data-ts="${ts || ""}" data-prefix="${escapeHtml(prefix)}">${escapeHtml(prefix + ago(ts))}</span>`;
}

function fmtTime(ts) { return ts ? new Date(ts * 1000).toLocaleString() : "unknown"; }

function clock(ts) {
  const d = new Date(ts * 1000);
  const hm = d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
  return now() - ts < DAY ? hm : d.toLocaleDateString([], { month: "short", day: "numeric" });
}

function post(url, body) {
  return fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body || {}),
  }).then((r) => r.json());
}

function pct(x) { return x === null || x === undefined ? "not enough data yet" : `${Math.round(x * 100)}%`; }
function plural(n, one, many) { return `${n} ${n === 1 ? one : many}`; }
function hasIssues(d) { return ["critical", "high", "medium"].includes(d.severity); }

/* ---------------------- live poll ---------------------- */

let pollTimer = null;

function poll() {
  clearTimeout(pollTimer);
  fetch("/api/live?rev=" + state.rev)
    .then((r) => r.json())
    .then((d) => {
      $("#conn-lost").classList.add("hidden");
      state.status = d.status;
      if (d.changed) {
        state.rev = d.rev;
        state.devices = d.devices || [];
        state.overview = d.overview;
        state.events = d.events || [];
        state.guard = d.guard || null;
        renderSummary();
        renderBoard();
        renderSecurity();
        renderActivity();
        if (modalKey) refreshModal();
      }
      renderLive();
    })
    .catch(() => $("#conn-lost").classList.remove("hidden"))
    .finally(() => { pollTimer = setTimeout(poll, document.hidden ? POLL_MS * 4 : POLL_MS); });
}

document.addEventListener("visibilitychange", () => { if (!document.hidden) poll(); });

function mmss(sec) { return `${Math.floor(sec / 60)}:${String(sec % 60).padStart(2, "0")}`; }

function renderLive() {
  const s = state.status;
  if (!s) return;
  const dot = $("#live-dot");
  dot.className = "live-dot";
  let text;
  if (s.sweeping) {
    dot.classList.add("busy");
    text = `sweeping: ${s.phase}…`;
  } else if (s.paused_until) {
    text = `paused until ${hm(s.paused_until)}` + (s.last_check ? `, last sweep ${ago(s.last_check)}` : "");
  } else if (s.running && s.hold) {
    text = (s.hold.until ? `waiting for scan hours, next ${hm(s.hold.until)}` : "no scan hours selected")
      + (s.last_check ? `, last sweep ${ago(s.last_check)}` : "");
  } else if (s.running) {
    dot.classList.add("on");
    const next = s.next_check ? Math.max(0, Math.round(s.next_check - now())) : null;
    text = `live, last sweep ${ago(s.last_check)}` + (next !== null ? `, next in ${mmss(next)}` : "");
  } else {
    text = "scanning when asked" + (s.last_check ? `, last sweep ${ago(s.last_check)}` : "");
  }
  if (s.last_error) text += ` [ERR] ${s.last_error}`;
  $("#live-text").textContent = text;
  $("#sweep-now").disabled = !!s.sweeping;
  $("#set-notify-hint").textContent = s.notify_available ? "" : "(notify-send isn't installed)";
  $("#set-state").textContent = "# alerts, background checks, phone";
  $("#status-right").textContent = `${s.target || ""}  sweeps ${s.checks}`;
  renderSchedule();
}

function sweepNow() {
  if ($("#sweep-now").disabled) return;
  $("#sweep-now").disabled = true;
  post("/api/sweep").then((d) => {
    if (d.error) alert(d.error);
    poll();
  });
}
$("#sweep-now").addEventListener("click", sweepNow);

// 1 s ticker: relative times and the countdown never go stale.
setInterval(() => {
  $$(".ago").forEach((el) => {
    const ts = parseFloat(el.dataset.ts);
    el.textContent = (el.dataset.prefix || "") + ago(ts || null);
  });
  renderLive();
}, 1000);
// Presence bars end at "now", so redraw them as time passes.
setInterval(() => { if (state.devices.length) renderBoard(); }, 60 * 1000);

/* ---------------------- hero summary ---------------------- */

function renderSummary() {
  const o = state.overview;
  if (!o) return;
  const el = $("#summary-line");
  if (!o.total) {
    el.textContent = state.status && state.status.sweeping
      ? "Scanning for devices on your network…"
      : "No devices found yet. Press s to scan.";
    return;
  }
  const bits = [`<span class="g">${o.online} up</span>` + (o.total > o.online ? `, ${o.total - o.online} away.` : ".")];
  if (o.new_24h) bits.push(`<span class="m">${plural(o.new_24h, "new device", "new devices")}</span> joined today.`);
  const serious = o.by_severity.critical + o.by_severity.high + o.by_severity.medium;
  if (serious) {
    bits.push(`<span class="${o.by_severity.critical ? "r" : "a"}">${plural(serious, "thing needs", "things need")} your attention.</span>`);
  } else if (o.ports_pending) {
    bits.push(`No problems so far; ${plural(o.ports_pending, "device is", "devices are")} still being checked.`);
  } else {
    bits.push(`<span class="g">No problems found.</span>`);
  }
  if (o.ignored) bits.push(`<span class="dim">${plural(o.ignored, "device", "devices")} ignored.</span>`);
  el.innerHTML = bits.join(" ");
}

/* ---------------------- scan control ---------------------- */
// When netaudit scans on its own: all day, during chosen hours, or only when
// asked. The hour bar is a 24-bit mask (bit h = hour h, local time), painted
// with the same block characters as the presence bars.

const sched = { live: true, useHours: false, mask: 0xFFFF80, interval: 120, loaded: false };
let hbPaint = null;          // {on} while dragging across the hour bar
let maskTimer = null;

function hm(ts) {
  const d = new Date(ts * 1000), p2 = (n) => String(n).padStart(2, "0");
  const today = new Date().toDateString() === d.toDateString();
  return `${today ? "" : d.toLocaleDateString(undefined, { weekday: "short" }) + " "}${p2(d.getHours())}:${p2(d.getMinutes())}`;
}
function every(sec) { return sec % 3600 === 0 ? (sec === 3600 ? "hour" : `${sec / 3600} h`) : `${Math.round(sec / 60)} min`; }
function hourOn(mask, h) { return ((mask >> h) & 1) === 1; }

// Runs of hours that are on, as [start, end) with end possibly past 24 when a
// run wraps midnight (22-06 is [22, 30]).
function hourRuns(mask) {
  const runs = [];
  let start = null;
  for (let h = 0; h <= 24; h++) {
    const on = h < 24 && hourOn(mask, h);
    if (on && start === null) start = h;
    if (!on && start !== null) { runs.push([start, h]); start = null; }
  }
  if (runs.length > 1 && runs[0][0] === 0 && runs[runs.length - 1][1] === 24) {
    const last = runs.pop();
    runs[0] = [last[0], runs[0][1] + 24];
  }
  return runs;
}
function runsText(mask, sep = "–", join = ", ") {
  const p2 = (n) => String(n).padStart(2, "0");
  return hourRuns(mask).map(([a, b]) => `${p2(a)}${sep}${p2(b > 24 ? b - 24 : b)}`).join(join);
}
function flag(sec) { return sec % 3600 === 0 ? `${sec / 3600}h` : `${Math.round(sec / 60)}m`; }

function schedMode() { return !sched.live ? "manual" : sched.useHours ? "hours" : "watch"; }

function renderSchedule() {
  if (!sched.loaded) return;
  const st = state.status || {};
  const mode = schedMode();
  const paused = st.paused_until;
  $$("#sc-modes button").forEach((b) => b.setAttribute("aria-checked", b.dataset.mode === mode ? "true" : "false"));
  $("#sc-every-wrap").classList.toggle("hidden", mode === "manual");
  $("#sc-pause").classList.toggle("hidden", mode === "manual" || !!paused);
  $("#sc-resume").classList.toggle("hidden", !paused);
  $("#hourbar").classList.toggle("hidden", mode !== "hours");
  if (document.activeElement !== $("#sc-interval")) selectValue("#sc-interval", sched.interval);

  $("#hourbar").classList.toggle("paused", !!paused);
  const full = sched.mask === 0xFFFFFF;
  $("#p-cmd").textContent = paused ? `watch --paused-until ${hm(paused)}`
    : mode === "manual" ? "scan --when-asked"
      : mode === "hours" ? `watch --every ${flag(sched.interval)} --hours ${full ? "00-24" : runsText(sched.mask, "-", ",") || "none"}`
        : `watch --every ${flag(sched.interval)}`;

  let line;
  if (paused) {
    line = `Paused until ${hm(paused)}. Nothing scans on its own until then; press s to scan anyway.`
      + (st.sweeping ? " The scan already running is finishing." : "");
  } else if (st.sweeping) line = `Scanning now: ${st.phase}…`;
  else if (mode === "manual") line = "Scans only when you press s. Background port checks wait too.";
  else if (mode === "hours" && !sched.mask) line = "No hours chosen, so nothing scans on its own. Click or drag across the hours below.";
  else {
    const when = mode === "hours" && !full ? `between ${runsText(sched.mask)}` : "day and night";
    const next = st.hold && st.hold.until ? `Next scan at ${hm(st.hold.until)}.`
      : st.next_check ? `Next in ${mmss(Math.max(0, Math.round(st.next_check - now())))}.` : "";
    line = `Scans every ${every(sched.interval)}, ${when}. ${next}`;
  }
  $("#sc-state").textContent = line;
  renderHourbar();
}

function renderHourbar() {
  if (schedMode() !== "hours") return;
  const cur = new Date().getHours();
  const cells = $("#hb-cells");
  if (cells.children.length !== 24) {
    cells.innerHTML = Array.from({ length: 24 }, (_, h) =>
      `<button type="button" class="hb-cell" data-h="${h}"></button>`).join("");
  }
  [...cells.children].forEach((b, h) => {
    const on = hourOn(sched.mask, h);
    b.textContent = on ? "██" : "░░";
    b.classList.toggle("on", on);
    b.classList.toggle("now", h === cur);
    b.setAttribute("aria-pressed", on ? "true" : "false");
    const p2 = (n) => String(n).padStart(2, "0");
    b.setAttribute("aria-label", `${p2(h)}:00 to ${p2(h + 1)}:00, ${on ? "scans" : "no scans"}${h === cur ? ", now" : ""}`);
    b.title = `${p2(h)}:00–${p2(h + 1)}:00 ${on ? "on" : "off"}`;
  });
}

function saveSchedule(changes, msg) {
  return post("/api/settings", changes).then((d) => {
    if (d.error) { $("#sc-state").textContent = "[ERR] " + d.error; return; }
    fillSettings(d);
    if (msg) $("#sc-state").textContent = msg;
    poll();
  });
}

function setMask(mask, save) {
  sched.mask = mask;
  renderSchedule();
  if (!save) return;
  clearTimeout(maskTimer);
  maskTimer = setTimeout(() => saveSchedule({ scan_hours: sched.mask }), 450);
}

function paintCell(cell) {
  const h = +cell.dataset.h;
  const bit = 1 << h;
  const mask = hbPaint.on ? (sched.mask | bit) : (sched.mask & ~bit);
  if (mask !== sched.mask) setMask(mask, false);
}

$("#sc-modes").addEventListener("click", (e) => {
  const b = e.target.closest("button[data-mode]");
  if (!b) return;
  const m = b.dataset.mode;
  const changes = m === "manual" ? { live: false } : { live: true, use_hours: m === "hours" };
  saveSchedule(changes);
});
$("#sc-modes").addEventListener("keydown", (e) => {
  if (!["ArrowLeft", "ArrowRight"].includes(e.key)) return;
  const btns = $$("#sc-modes button");
  const i = btns.indexOf(document.activeElement);
  const next = btns[(i + (e.key === "ArrowRight" ? 1 : btns.length - 1)) % btns.length];
  next.focus();
  next.click();
  e.preventDefault();
});
$("#sc-interval").addEventListener("change", (e) => saveSchedule({ interval: e.target.value }));
$("#sc-pause").addEventListener("click", (e) => {
  const b = e.target.closest("button[data-pause]");
  if (b) post("/api/pause", { minutes: +b.dataset.pause }).then(() => poll());
});
$("#sc-resume").addEventListener("click", () => post("/api/pause", { minutes: 0 }).then(() => poll()));

const cellsEl = $("#hb-cells");
cellsEl.addEventListener("pointerdown", (e) => {
  const cell = e.target.closest(".hb-cell");
  if (!cell || e.button !== 0) return;
  cell.releasePointerCapture?.(e.pointerId);   // let a touch drag move across cells
  hbPaint = { on: !hourOn(sched.mask, +cell.dataset.h) };
  paintCell(cell);
  e.preventDefault();
});
cellsEl.addEventListener("pointermove", (e) => {
  if (!hbPaint) return;
  const cell = document.elementFromPoint(e.clientX, e.clientY)?.closest(".hb-cell");
  if (cell) paintCell(cell);
});
window.addEventListener("pointerup", () => {
  if (!hbPaint) return;
  hbPaint = null;
  setMask(sched.mask, true);
});
cellsEl.addEventListener("click", (e) => {
  const cell = e.target.closest(".hb-cell");
  if (!cell || e.detail !== 0) return;          // pointer clicks were handled on pointerdown
  setMask(sched.mask ^ (1 << +cell.dataset.h), true);
});
cellsEl.addEventListener("keydown", (e) => {
  const cell = e.target.closest(".hb-cell");
  if (!cell || !["ArrowLeft", "ArrowRight"].includes(e.key)) return;
  const h = (+cell.dataset.h + (e.key === "ArrowRight" ? 1 : 23)) % 24;
  cellsEl.children[h].focus();
  e.preventDefault();
});
$(".hb-presets").addEventListener("click", (e) => {
  const b = e.target.closest("button[data-hours]");
  if (!b) return;
  const [a, z] = b.dataset.hours.split("-").map(Number);
  let mask = 0;
  for (let h = a; h < z; h++) mask |= 1 << h;
  setMask(mask, true);
});

/* ---------------------- hosts table ---------------------- */

function setFilter(f) {
  state.filter = f;
  state.sel = -1;
  $$("#dev-filters button").forEach((c) => {
    c.classList.toggle("on", c.dataset.f === f);
    c.setAttribute("aria-pressed", c.dataset.f === f ? "true" : "false");
  });
  renderBoard();
}

$$("#dev-filters button").forEach((c) => c.addEventListener("click", () => setFilter(c.dataset.f)));
$("#dev-sort").addEventListener("change", (e) => { state.sort = e.target.value; renderBoard(); });
$("#dev-q").addEventListener("input", (e) => { state.q = e.target.value.trim().toLowerCase(); state.sel = -1; renderBoard(); });

function matches(d) {
  const f = state.filter;
  if (f === "ignored") { if (!d.ignored) return false; } else if (d.ignored) return false;
  if (f === "online" && !d.online) return false;
  if (f === "offline" && d.online) return false;
  if (f === "new" && !d.is_new) return false;
  if (f === "issues" && !hasIssues(d)) return false;
  if (!state.q) return true;
  const hay = [d.name, d.ip, d.mac, d.vendor, d.model, d.hostname, d.type_label,
    d.notes, ...(d.services || [])].filter(Boolean).join(" ").toLowerCase();
  return hay.includes(state.q);
}

function ipNum(ip) {
  return (ip || "0.0.0.0").split(".").reduce((a, o) => a * 256 + (parseInt(o, 10) || 0), 0);
}

const SORTS = {
  status: (a, b) => (b.online - a.online) || (SEV_RANK[a.severity] - SEV_RANK[b.severity]) || ipNum(a.ip) - ipNum(b.ip),
  name: (a, b) => String(a.name).localeCompare(String(b.name)),
  ip: (a, b) => ipNum(a.ip) - ipNum(b.ip),
  seen: (a, b) => (b.last_seen || 0) - (a.last_seen || 0),
  type: (a, b) => String(a.type_label).localeCompare(String(b.type_label)) || ipNum(a.ip) - ipNum(b.ip),
};

// How many characters fit in the presence column (one char = one time slot).
let charW = 0;
function slotCount() {
  if (!charW) {
    const probe = document.createElement("span");
    probe.className = "ph";
    probe.style.position = "absolute";
    probe.style.visibility = "hidden";
    probe.textContent = "0".repeat(50);
    document.body.appendChild(probe);
    charW = probe.getBoundingClientRect().width / 50 || 8;
    probe.remove();
  }
  const col = $("#axis");
  const w = col && col.offsetParent ? col.getBoundingClientRect().width : 0;
  const width = w || ($("#dev-grid").getBoundingClientRect().width - 40);
  return Math.max(12, Math.min(96, Math.floor(width / charW)));
}

/* Presence as text: one char per slot across the last 24 h.
 *   █ online during the slot   · away   ░ before tracking started */
function presenceText(presence, firstSeen, slots) {
  const end = now(), start = end - DAY, step = DAY / slots;
  const tracked = Math.max(start, Math.min(firstSeen || end, (presence[0] || [end])[0]));
  let out = "", run = "", cls = "";
  const flush = () => { if (run) out += `<span class="${cls}">${run}</span>`; run = ""; };
  for (let i = 0; i < slots; i++) {
    const a = start + i * step, b = a + step;
    let c;
    if (b <= tracked) c = "un";
    else c = presence.some(([s, e]) => s < b && (e === null ? end : e) > a) ? "on" : "off";
    if (c !== cls) { flush(); cls = c; }
    run += c === "on" ? "█" : c === "off" ? "·" : "░";
  }
  flush();
  return out;
}

function renderAxis() {
  $("#axis").innerHTML = `<span>-24h</span><span>-18h</span><span>-12h</span><span>-6h</span><span class="now">now</span>`;
}

function riskCell(d) {
  if (hasIssues(d)) {
    const label = { critical: "CRIT", high: "HIGH", medium: "MED" }[d.severity];
    return `<span class="risk ${d.severity}">${label}</span>`;
  }
  if (d.ports_state === "never") return `<span class="risk" title="not checked yet">--</span>`;
  return `<span class="risk ok">ok</span>`;
}

function portsCell(d) {
  if (d.ports_state === "never") return `<span class="ports never" title="ports not checked yet; queued for a background check">?</span>`;
  const n = (d.open_ports || []).length;
  const cls = d.ports_state === "stale" ? "stale" : "";
  return `<span class="ports ${cls}" title="checked ${escapeHtml(fmtTime(d.ports_ts))}">${n}<span class="dim"> ${ago(d.ports_ts).replace(" ago", "")}</span></span>`;
}

function rowHtml(d, i, slots) {
  const kind = d.model || (d.vendor && d.name !== d.vendor ? d.vendor : d.type_label);
  const st = d.online
    ? `<span class="st up">● up</span>`
    : `<span class="st away" title="last seen ${escapeHtml(fmtTime(d.last_seen))}">○ ${ago(d.last_seen).replace(" ago", "")}</span>`;
  const label = `${d.name}, ${d.online ? "up" : "away"}${hasIssues(d) ? ", needs attention" : ""}`;
  return `<div class="hrow ${d.online ? "" : "off"} ${d.ignored ? "ign" : ""} ${i === state.sel ? "sel" : ""}" data-key="${escapeHtml(d.key)}" data-i="${i}"
      role="button" tabindex="0" aria-label="${escapeHtml(label)}">
    ${st}
    <span class="nm"><span class="n">${escapeHtml(d.name || d.ip)}</span>${d.is_new ? '<span class="new">[new]</span>' : ""}${d.quiet ? '<span class="q" title="joins and leaves muted">~</span>' : ""}<span class="k">${escapeHtml(kind || "")}</span></span>
    <span class="ip">${escapeHtml(d.ip)}</span>
    <span class="ph" title="last 24 h: █ online, · away, ░ before tracking">${presenceText(d.presence || [], d.first_seen, slots)}</span>
    ${portsCell(d)}
    ${riskCell(d)}
  </div>`;
}

function renderBoard() {
  const all = state.devices;
  const nIgn = all.filter((d) => d.ignored).length;
  const chip = $("#f-ignored");
  chip.classList.toggle("hidden", !nIgn);
  chip.textContent = `ignored ${nIgn}`;
  if (!nIgn && state.filter === "ignored") { setFilter("all"); return; }
  const list = all.filter(matches).sort(SORTS[state.sort] || SORTS.status);
  state.visible = list;
  if (state.sel >= list.length) state.sel = list.length - 1;
  renderAxis();
  const slots = slotCount();
  $("#dev-grid").innerHTML = list.map((d, i) => rowHtml(d, i, slots)).join("");
  const empty = $("#dev-empty");
  if (!all.length) {
    empty.textContent = state.status && state.status.sweeping
      ? "scanning for devices…"
      : "no devices yet. Press s to scan.";
  } else if (!list.length) {
    empty.textContent = state.q ? `no host matches "${state.q}".`
      : state.filter === "ignored" ? "nothing ignored." : "no hosts in this view right now.";
  }
  empty.classList.toggle("hidden", list.length > 0);
}

window.addEventListener("resize", () => { if (state.devices.length) renderBoard(); });

$("#dev-grid").addEventListener("click", (e) => {
  const row = e.target.closest(".hrow");
  if (row) { state.sel = +row.dataset.i; openDevice(row.dataset.key); }
});
$("#dev-grid").addEventListener("keydown", (e) => {
  const row = e.target.closest(".hrow");
  if (row && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); openDevice(row.dataset.key); }
});

function moveSel(delta) {
  const n = state.visible.length;
  if (!n) return;
  state.sel = state.sel < 0 ? 0 : Math.max(0, Math.min(n - 1, state.sel + delta));
  $$("#dev-grid .hrow").forEach((r) => r.classList.toggle("sel", +r.dataset.i === state.sel));
  const row = $(`#dev-grid .hrow[data-i="${state.sel}"]`);
  if (row) { row.focus({ preventScroll: true }); row.scrollIntoView({ block: "nearest" }); }
}

function deviceByEvent(e) {
  // Older events carry no key; fall back to whoever has that IP now.
  return state.devices.find((x) => (e.key ? x.key === e.key : x.ip === e.ip));
}

/* ---------------------- alerts ---------------------- */

function renderSecurity() {
  const o = state.overview;
  if (!o) return;
  const g = $("#sec-grade");
  g.textContent = o.grade;
  g.className = "grade grade-" + o.grade;
  g.title = `security grade ${o.grade}`;
  const pending = o.ports_pending ? `, ${o.ports_pending} still being checked` : "";
  $("#sec-sub").textContent = `score ${o.score}/100${pending}`;
  const list = $("#sec-list");
  if (!o.findings.length) {
    list.innerHTML = `<p class="empty-msg"><span style="color:var(--green)">[OK]</span> no risky services on the ${plural(o.ports_fresh, "device", "devices")} checked so far.</p>`;
    return;
  }
  const TAG = { critical: "[CRIT]", high: "[HIGH]", medium: "[MED]" };
  list.innerHTML = o.findings.map((f) => f.source === "guard" ? `
    <div class="alert guard-alert">
      <div><span class="tag ${f.severity}">${TAG[f.severity]}</span> <span class="t">${escapeHtml(f.title)}</span></div>
      <div class="w">lan attack watch · <b>${escapeHtml(f.ip || "")}</b></div>
      ${f.advice ? `<div class="adv">${escapeHtml(f.advice)}</div>` : ""}
      ${f.kind === "arp_spoof" ? "" : `<div class="adv-act"><button type="button" class="guard-accept">this is expected, trust it</button></div>`}
    </div>` : `
    <div class="alert" data-key="${escapeHtml(f.key)}" role="button" tabindex="0">
      <div><span class="tag ${f.severity}">${TAG[f.severity]}</span> <span class="t">${escapeHtml(f.title)}</span></div>
      <div class="w">on <b>${escapeHtml(f.name)}</b> ${escapeHtml(f.ip)}:${escapeHtml(f.port)}${f.online ? "" : " (away right now)"}</div>
      ${f.advice ? `<div class="adv">${escapeHtml(f.advice)}</div>` : ""}
    </div>`).join("");
}

/* ---------------------- log ---------------------- */

const EV_GROUPS = {
  presence: ["device_offline", "device_online"],
  identity: ["ip_change", "mac_change", "ip_conflict"],
  new_port: ["new_port", "closed_port"],
  internet: ["internet_down", "internet_up"],
  bluetooth: ["bt_new_device", "bt_crowd"],
  security: ["gateway_mac_change", "gateway_mac_restored", "arp_spoof", "mac_multi_ip",
             "dns_change", "ip_conflict", "mac_change", "audit_done"],
};

function eventParts(e, name) {
  const n = `<b>${escapeHtml(name)}</b>`;
  switch (e.type) {
    case "new_device": return ["+", "new", `${n} joined the network`];
    case "device_online": return ["↑", "up", `${n} came back`];
    case "device_offline": return ["↓", "down", `${n} left`];
    case "new_port": return ["!", "port", `${n} ${escapeHtml(e.detail || "opened a port")}`];
    case "ip_change": return ["~", "ident", `${n} moved <span class="d">${escapeHtml(e.detail || "")}</span>`];
    case "mac_change": return ["~", "ident", `${n} changed hardware address <span class="d">${escapeHtml(e.detail || "")}</span>`];
    case "closed_port": return ["-", "port", `${n} ${escapeHtml(e.detail || "closed a port")}`];
    case "ip_conflict": return ["!", "port", `${n} ${escapeHtml(e.detail || "took over an address")}`];
    case "bt_new_device": return ["+", "new", `${n} showed up nearby <span class="d">${escapeHtml(e.detail || "")}</span>`];
    case "bt_crowd": return ["!", "new", `<b>more phones nearby than usual</b> <span class="d">${escapeHtml(e.detail || "")}</span>`];
    case "internet_down": return ["↓", "down", `<b>internet</b> went down <span class="d">${escapeHtml(e.detail || "")}</span>`];
    case "internet_up": return ["↑", "up", `<b>internet</b> came back`];
    case "gateway_mac_change": return ["!!", "crit", `<b>router MAC changed</b> <span class="d">${escapeHtml(e.detail || "")}</span>`];
    case "gateway_mac_restored": return ["✓", "up", `<b>router MAC</b> is back to normal`];
    case "arp_spoof": return ["!!", "crit", `<b>router impersonation</b> <span class="d">${escapeHtml(e.detail || "")}</span>`];
    case "mac_multi_ip": return ["!", "port", `<b>shared MAC</b> ${escapeHtml(e.label || "")} <span class="d">${escapeHtml(e.detail || "")}</span>`];
    case "dns_change": return ["!", "port", `<b>DNS resolvers changed</b> <span class="d">${escapeHtml(e.detail || "")}</span>`];
    case "audit_done": return ["✓", "ident", `<b>scheduled audit</b> finished <span class="d">${escapeHtml(e.detail || "")}</span>`];
    default: return ["*", "", `${n} ${escapeHtml(e.detail || "changed")}`];
  }
}

const LOG_KEY = "netaudit.logFilter";
try { const v = localStorage.getItem(LOG_KEY); if (v && $(`#act-filter option[value="${v}"]`)) $("#act-filter").value = v; } catch (_) { /* private mode */ }
$("#act-filter").addEventListener("change", () => {
  try { localStorage.setItem(LOG_KEY, $("#act-filter").value); } catch (_) { /* private mode */ }
  renderActivity();
});

function renderActivity() {
  const f = $("#act-filter").value;
  const isPresence = (e) => EV_GROUPS.presence.includes(e.type);
  const evs = state.events.filter((e) => f === "all" || e.type === f
    || (f === "changes" ? !isPresence(e) : (EV_GROUPS[f] || []).includes(e.type)));
  const hidden = f === "changes" ? state.events.filter(isPresence).length : 0;
  const foot = hidden
    ? `<p class="log-foot">${plural(hidden, "join or leave", "joins and leaves")} hidden. <button type="button" class="linkbtn" data-show="presence">show them</button></p>`
    : "";
  const list = $("#act-list");
  if (!evs.length) {
    list.innerHTML = `<p class="empty-msg">${state.events.length
      ? "nothing like that yet."
      : "quiet so far. New devices, opened ports and security warnings appear here."}</p>` + foot;
    return;
  }
  list.innerHTML = evs.slice(0, 60).map((e) => {
    const d = deviceByEvent(e);
    const [sym, cls, msg] = eventParts(e, d ? d.name : (e.label || e.ip || "a device"));
    const ip = e.type === "ip_change" || e.type === "mac_change" || !e.ip ? "" : ` <span class="d">${escapeHtml(e.ip)}</span>`;
    return `<div class="line ${d ? "clickable" : ""}" ${d ? `data-key="${escapeHtml(d.key)}" role="button" tabindex="0"` : ""}>
      <span class="ts" title="${escapeHtml(fmtTime(e.ts))}">${clock(e.ts)}</span>
      <span class="sym ${cls}">[${sym}]</span>
      <span class="msg">${msg}${ip}</span>
      ${d && isPresence(e) && !d.quiet ? `<button type="button" class="ln-mute" data-mute="${escapeHtml(d.key)}" title="stop logging when ${escapeHtml(d.name)} comes and goes">mute</button>` : ""}
    </div>`;
  }).join("") + foot;
}

$("#act-list").addEventListener("click", (e) => {
  const mute = e.target.closest("[data-mute]");
  if (mute) {
    post(`/api/device/${encodeURIComponent(mute.dataset.mute)}/flags`, { quiet: true }).then(() => poll());
    return;
  }
  const show = e.target.closest("[data-show]");
  if (show) {
    $("#act-filter").value = show.dataset.show;
    $("#act-filter").dispatchEvent(new Event("change"));
  }
});

$("#sec-list").addEventListener("click", (e) => {
  if (!e.target.closest(".guard-accept")) return;
  e.stopPropagation();
  if (!confirm("Trust the router's current MAC and the shared MACs listed? Only do this if you know why they changed (new router, a VM host, a bridge).")) return;
  post("/api/guard/accept").then((d) => {
    if (d.error) alert(d.error);
    poll();
  });
});

["#sec-list", "#act-list"].forEach((sel) => {
  $(sel).addEventListener("click", (e) => {
    if (e.target.closest("button")) return;   // inline actions handle themselves
    const row = e.target.closest("[data-key]");
    if (row) openDevice(row.dataset.key);
  });
  $(sel).addEventListener("keydown", (e) => {
    const row = e.target.closest("[data-key]");
    if (row && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); openDevice(row.dataset.key); }
  });
});

/* ---------------------- network facts ---------------------- */

// Local facts first (instant), then the public IP/provider, which needs an
// internet lookup that can take a few seconds.
function loadNetinfo() {
  const set = (id, v) => { $(id).textContent = v || "unknown"; };
  fetch("/api/netinfo?public=0").then((r) => r.json()).then((n) => {
    $("#net-ssid").textContent = n.ssid || "your network";
    set("#net-ip", n.cidr || n.local_ip);
    set("#net-gw", n.gateway);
    set("#net-dns", (n.dns || []).join(", "));
    state.gateway = n.gateway;
  }).catch(() => {});
  fetch("/api/netinfo").then((r) => r.json()).then((n) => {
    set("#net-pub", n.public_ip);
    set("#net-isp", (n.isp || "").replace(/^AS\d+\s+/, ""));
  }).catch(() => {});
}

/* ---------------------- inspector (side pane) ---------------------- */

const TYPE_OPTIONS = [
  ["unknown", "unknown"], ["router", "router / mesh point"],
  ["phone", "phone / tablet"], ["computer", "computer"],
  ["laptop", "laptop"], ["tv", "tv / streaming stick"],
  ["speaker", "smart speaker"], ["printer", "printer"],
  ["nas", "network storage"], ["camera", "camera"],
  ["iot", "smart home device"], ["server", "server"],
];

const modal = $("#dev-modal");
let modalKey = null, modalIp = null, modalDirty = false, lastFocus = null;

$("#modal-close").addEventListener("click", closeModal);
$("#drawer-scrim").addEventListener("click", closeModal);
["#md-name", "#md-notes", "#md-type"].forEach((id) =>
  $(id).addEventListener("input", () => { modalDirty = true; }));

function closeModal() {
  if (!modalKey && modal.classList.contains("hidden")) return;
  modalKey = null;
  modal.classList.remove("open");
  const hide = () => modal.classList.add("hidden");
  if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) hide();
  else setTimeout(hide, 220);
  if (lastFocus) lastFocus.focus();
}

function openDevice(key) {
  modalDirty = false;
  lastFocus = document.activeElement;
  $("#md-scan-out").textContent = "";
  $("#md-ping-out").textContent = "";
  fetch("/api/device/" + encodeURIComponent(key)).then((r) => r.json()).then((d) => {
    if (d.error) { alert(d.error); return; }
    modalKey = d.key;
    renderModal(d, true);
    modal.classList.remove("hidden");
    requestAnimationFrame(() => {
      modal.classList.add("open");
      $("#modal-close").focus();
    });
    $(".drawer").scrollTop = 0;
  }).catch((err) => alert("couldn't load this device: " + err));
}

// Called on every store change while the inspector is open, so it never
// shows stale presence or ports. Leaves the editable fields alone once touched.
function refreshModal() {
  if (!modalKey) return;
  const key = modalKey;
  fetch("/api/device/" + encodeURIComponent(key)).then((r) => r.json()).then((d) => {
    if (modalKey !== key) return;
    if (d.error) { $("#md-status").textContent = "[ERR] this device was removed."; return; }
    renderModal(d, !modalDirty);
  }).catch(() => {});
}

function renderModal(d, fillInputs) {
  modalIp = d.ip;
  $("#md-icon").textContent = d.icon || "";
  if (fillInputs) {
    $("#md-name").value = d.name || "";
    $("#md-notes").value = d.notes || "";
    $("#md-type").innerHTML = TYPE_OPTIONS.map(
      ([k, lbl]) => `<option value="${k}" ${k === d.type ? "selected" : ""}>${lbl}</option>`
    ).join("");
  }
  $("#md-wake").disabled = !d.mac;
  $("#md-quiet").checked = !!d.quiet;
  $("#md-ignore").checked = !!d.ignored;

  $("#md-status").innerHTML = d.online
    ? `<span class="up">● up</span> <span class="dim">last answered ${agoSpan(d.last_seen)}</span>`
    : `<span class="away">○ away</span> <span class="dim">last seen ${agoSpan(d.last_seen)}</span>`;

  const sessions = (d.sessions || []).filter((s) => s[1] === null || s[1] > now() - DAY);
  slotCount();   // makes sure charW is measured
  const tlSlots = Math.max(24, Math.min(120, Math.floor(($("#md-timeline").clientWidth || 480) / charW)));
  $("#md-timeline").innerHTML = `<span class="ph">${presenceText(sessions, d.first_seen, tlSlots)}</span>
    <div class="ax"><span>-24h</span><span>-12h</span><span>now</span></div>`;

  const mac = d.mac ? d.mac + (d.randomized ? " (private, rotates)" : "") : "unknown";
  const facts = [
    ["ip", d.ip],
    ["mac", mac],
    ["maker", d.vendor || "unknown"],
    ["model", d.model],
    ["hostname", d.hostname],
    ["workgroup", d.workgroup],
    ["kind", d.type_label],
    ["first seen", fmtTime(d.first_seen)],
    ["uptime", `${pct(d.uptime_24h)} today, ${pct(d.uptime_7d)} this week`],
  ].filter(([, v]) => v);
  $("#md-facts").innerHTML = facts.map(([k, v]) => `<dt>${k}</dt><dd>${escapeHtml(v)}</dd>`).join("");

  $("#md-services").textContent = (d.services || []).length ? "advertises: " + d.services.join(", ") : "";

  renderPorts(d.ports_detail || [], d.ports_ts, d.ports_state);

  const evs = d.events || [];
  $("#md-events").innerHTML = evs.length
    ? "<h3># history</h3><div class=\"log\">" + evs.slice().reverse().map((e) => {
        const [sym, cls, msg] = eventParts(e, "it");
        const t = new Date(e.ts * 1000);
        const p2 = (n) => String(n).padStart(2, "0");
        const stamp = `${p2(t.getMonth() + 1)}-${p2(t.getDate())} ${p2(t.getHours())}:${p2(t.getMinutes())}`;
        return `<div class="line"><span class="ts" title="${escapeHtml(fmtTime(e.ts))}">${stamp}</span>
          <span class="sym ${cls}">[${sym}]</span><span class="msg">${msg}</span></div>`;
      }).join("") + "</div>"
    : "";
}

function findingsHtml(p) {
  return (p.findings || []).map((f) =>
    `<div class="finding sev-${f.severity}">
       <div class="f-title">${escapeHtml(f.title)}</div>
       <div class="f-advice">${escapeHtml(f.advice)}</div>
     </div>`).join("");
}

function scriptHtml(p) {
  if (!p.scripts || !p.scripts.length) return "";
  return `<div class="scriptouts">` + p.scripts.map((s) =>
    `<details class="scriptout"><summary>${escapeHtml(s.id)}</summary><pre>${escapeHtml((s.output || "").slice(0, 2000))}</pre></details>`
  ).join("") + `</div>`;
}

function cvesHtml(p) {
  if (!p.cves || !p.cves.length) return "";
  return `<div class="cves">` + p.cves.map((c) => {
    const sev = scoreSev(c.cvss);
    // KEV = confirmed exploited in the wild; EPSS = probability over next 30 days.
    const kev = c.kev
      ? `<span class="kev" title="${c.kev_ransomware ? "Used in ransomware campaigns" : "On CISA's Known Exploited Vulnerabilities list"}">KEV${c.kev_ransomware ? "+RANSOM" : ""}</span>`
      : "";
    const epss = (c.epss && c.epss >= 0.01)
      ? `<span class="epss" title="EPSS: ${(c.epss * 100).toFixed(1)}% chance of exploitation in 30 days">EPSS ${Math.round(c.epss * 100)}%</span>`
      : "";
    return `<span class="cve"><a href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(c.id)}" target="_blank" rel="noopener">${escapeHtml(c.id)}</a><span class="score sev sev-${sev}">${c.cvss ? Number(c.cvss).toFixed(1) : "?"}</span>${kev}${epss}</span>`;
  }).join("") + `</div>`;
}

function probeHtml(p) {
  const lines = [];
  if (p.http) {
    const bits = [p.http.server, p.http.title && `"${p.http.title}"`,
      p.http.realm && `login: ${p.http.realm}`, p.http.redirect && `→ ${p.http.redirect}`].filter(Boolean);
    if (bits.length) lines.push(`web: ${bits.join(" · ")}`);
  }
  if (p.tls) {
    const bits = [p.tls.subject, p.tls.issuer && !p.tls.self_signed && `by ${p.tls.issuer}`,
      p.tls.self_signed && "self-signed", p.tls.not_after && `expires ${p.tls.not_after.slice(0, 10)}`,
      p.tls.tls_version, ...(p.tls.sans || []).slice(0, 4)].filter(Boolean);
    if (bits.length) lines.push(`cert: ${bits.join(" · ")}`);
  }
  return lines.map((l) => `<div class="port-probe">${escapeHtml(l)}</div>`).join("");
}

function portRowHtml(p) {
  const ver = [p.product, p.version, p.extrainfo].filter(Boolean).join(" ");
  const sev = p.severity || "info";
  const ncve = (p.cves || []).length;
  return `<div class="port"><div class="port-head">
      <span class="port-num">${escapeHtml(p.port)}/${escapeHtml(p.protocol || "tcp")}</span>
      <span class="port-svc">${escapeHtml(p.service || "unknown")}</span>
      ${ver ? `<span class="port-ver">${escapeHtml(ver)}</span>` : ""}
      <span class="sev sev-${sev}">${escapeHtml(sev)}${ncve ? ` · ${ncve} cve` : ""}</span>
    </div>${probeHtml(p)}${findingsHtml(p)}${cvesHtml(p)}${scriptHtml(p)}</div>`;
}

function renderPorts(ports, ts, portsState) {
  let when;
  if (portsState === "never") when = "not checked yet: queued, or press c";
  else when = `checked ${agoSpan(ts)}` + (portsState === "stale" ? ` <span class="stale-text">[old, re-check queued]</span>` : "");
  const head = `<h3># open ports <span class="when">${when}</span></h3>`;
  if (!ports.length) {
    $("#md-ports").innerHTML = head + (portsState === "never" ? "" : `<p class="dim">none.</p>`);
    return;
  }
  $("#md-ports").innerHTML = head + ports.map(portRowHtml).join("");
}

function saveFlags(changes, msg) {
  const key = modalKey;
  $("#md-noise-msg").textContent = "saving…";
  post(`/api/device/${encodeURIComponent(key)}/flags`, changes).then((d) => {
    $("#md-noise-msg").textContent = d.error ? "[ERR] " + d.error : msg(d);
    poll();
  });
}
$("#md-quiet").addEventListener("change", (e) => saveFlags({ quiet: e.target.checked }, (d) =>
  d.quiet ? "[OK] muted. Its comings and goings no longer reach the log or alerts."
    : "[OK] unmuted."));
$("#md-ignore").addEventListener("change", (e) => saveFlags({ ignore: e.target.checked }, (d) =>
  d.ignore ? "[OK] ignored. Find it again under the ignored filter in hosts."
    : "[OK] no longer ignored."));

$("#md-save").addEventListener("click", () => {
  if (!modalKey) return;
  post("/api/device/" + encodeURIComponent(modalKey) + "/label", {
    name: $("#md-name").value,
    notes: $("#md-notes").value,
    type: $("#md-type").value,
  }).then(() => { modalDirty = false; closeModal(); poll(); });
});

function pingDevice() {
  if (!modalIp) return;
  $("#md-ping-out").textContent = `$ ping -c 3 ${modalIp} …`;
  fetch("/api/ping?ip=" + encodeURIComponent(modalIp)).then((r) => r.json()).then((p) => {
    if (!p.ok) { $("#md-ping-out").textContent = "[ERR] ping failed: " + (p.error || "unknown error"); return; }
    $("#md-ping-out").textContent = p.reachable
      ? `[OK] replied in ${p.avg_ms ?? "?"} ms avg, ${p.loss}% loss`
      : `[--] no reply (${p.loss}% loss). It may be asleep or ignore pings.`;
  });
}
$("#md-ping").addEventListener("click", pingDevice);

function wakeDevice() {
  if (!modalKey || $("#md-wake").disabled) return;
  post("/api/device/" + encodeURIComponent(modalKey) + "/wake").then((d) => {
    $("#md-ping-out").textContent = d.error
      ? "[ERR] couldn't send the wake packet: " + d.error
      : "[OK] wake-on-lan packet sent. If the device supports it, it shows up within a minute.";
  });
}
$("#md-wake").addEventListener("click", wakeDevice);

$("#md-forget").addEventListener("click", () => {
  if (!modalKey) return;
  const name = $("#md-name").value || modalIp;
  if (!confirm(`Forget ${name}? Its name, notes, port results and history are removed. If it's still on the network, it comes back as a new device.`)) return;
  fetch("/api/device/" + encodeURIComponent(modalKey), { method: "DELETE" })
    .then((r) => r.json()).then(() => { closeModal(); poll(); });
});

let devscanTimer = null;

function checkPorts() {
  if (!modalKey || $("#md-scan").disabled) return;
  const btn = $("#md-scan");
  btn.disabled = true;
  $("#md-scan-out").textContent = "starting…";
  post("/api/device/" + encodeURIComponent(modalKey) + "/scan", {
    profile: "standard", cve: true, scripts: $("#md-scripts").checked,
    prioritize: $("#md-prioritize").checked,
  }).then((d) => {
    if (d.error) { $("#md-scan-out").textContent = "[ERR] " + d.error; btn.disabled = false; return; }
    pollDevscan(modalKey);
  });
}
$("#md-scan").addEventListener("click", checkPorts);

function pollDevscan(key) {
  clearInterval(devscanTimer);
  devscanTimer = setInterval(() => {
    fetch("/api/device/" + encodeURIComponent(key) + "/scan").then((r) => r.json()).then((s) => {
      if (s.running) { $("#md-scan-out").textContent = `$ nmap -sV -Pn ${modalIp || ""} (top 1000 ports)…`; return; }
      clearInterval(devscanTimer);
      $("#md-scan").disabled = false;
      if (modalKey !== key) return;
      if (s.error) { $("#md-scan-out").textContent = "[ERR] " + s.error; return; }
      const r = s.result || {};
      // `--open` omits a host with nothing open, so 0 ports can also mean
      // the host never answered; the backend can't tell these apart.
      const n = (r.ports || []).length;
      $("#md-scan-out").textContent = n
        ? `[OK] ${plural(n, "open port", "open ports")} found.`
        : "[OK] no open ports (or the device didn't answer).";
      poll();   // store changed: table, summary and this pane refresh
    }).catch(() => { clearInterval(devscanTimer); $("#md-scan").disabled = false; });
  }, 1500);
}

/* ---------------------- keyboard ---------------------- */

const help = $("#help");
function toggleHelp(show) { help.classList.toggle("hidden", !show); }
help.addEventListener("click", (e) => { if (e.target === help) toggleHelp(false); });

document.addEventListener("keydown", (e) => {
  if (e.ctrlKey || e.metaKey || e.altKey) return;
  const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName);
  if (e.key === "Escape") {
    if (!help.classList.contains("hidden")) { toggleHelp(false); return; }
    if (modalKey) { closeModal(); return; }
    if (typing) e.target.blur();
    return;
  }
  if (typing) return;
  if (!help.classList.contains("hidden")) { toggleHelp(false); }
  if (modalKey) {
    if (e.key === "c") checkPorts();
    else if (e.key === "p") pingDevice();
    else if (e.key === "w") wakeDevice();
    else if (e.key === "m" || e.key === "i") {
      const box = $(e.key === "m" ? "#md-quiet" : "#md-ignore");
      box.checked = !box.checked;
      box.dispatchEvent(new Event("change"));
    }
    return;
  }
  const filters = ["all", "online", "offline", "new", "issues", "ignored"];
  switch (e.key) {
    case "/": e.preventDefault(); $("#dev-q").focus(); break;
    case "j": case "ArrowDown": if (e.key === "j" || e.target.closest(".hrow")) { e.preventDefault(); moveSel(1); } break;
    case "k": case "ArrowUp": if (e.key === "k" || e.target.closest(".hrow")) { e.preventDefault(); moveSel(-1); } break;
    case "Enter":
      // Focused rows/buttons handle Enter themselves.
      if (!e.target.closest("button, a, [role=button]") && state.sel >= 0 && state.visible[state.sel]) {
        openDevice(state.visible[state.sel].key);
      }
      break;
    case "s": sweepNow(); break;
    case "t": $("#st-run").click(); break;
    case "b": $("#bt-scan").click(); break;
    case "r": window.open("/report", "_blank", "noopener"); break;
    case "?": toggleHelp(true); break;
    default:
      if (/^[1-6]$/.test(e.key) && (e.key !== "6" || !$("#f-ignored").classList.contains("hidden"))) {
        setFilter(filters[+e.key - 1]);
      }
  }
});

/* ---------------------- full security scan ---------------------- */

let scanTimer = null;
let lastResult = null;
const statusEl = $("#status"), statusText = $("#status-text"), elapsedEl = $("#elapsed");
const summaryEl = $("#summary"), resultsEl = $("#results"), emptyEl = $("#empty");

$("#scan-form").addEventListener("submit", (e) => { e.preventDefault(); startScan($("#target").value); });
$("#scan-gw").addEventListener("click", () => {
  const gw = state.gateway ||
    $("#target").value.split("/")[0].split(".").slice(0, 3).join(".") + ".1";
  startScan(gw);
});
$("#print-btn").addEventListener("click", () => window.print());
$("#json-btn").addEventListener("click", downloadJson);

function startScan(target) {
  resetView();
  statusEl.classList.remove("hidden");
  statusText.textContent = "starting the scan…";
  $("#go").disabled = true;

  fetch("/api/scan", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      target: target,
      profile: $("#profile").value,
      cve: $("#cve").checked,
      prioritize: $("#prioritize").checked,
      scripts: $("#scripts").checked,
    }),
  })
    .then((r) => r.json().then((d) => ({ ok: r.ok, d })))
    .then(({ ok, d }) => {
      if (!ok) { showError(d.error || "the scan was refused."); return; }
      pollScan(d.scan_id);
    })
    .catch((err) => showError("couldn't start the scan: " + err));
}

function pollScan(id) {
  scanTimer = setInterval(() => {
    fetch("/api/scan/" + id)
      .then((r) => r.json())
      .then((d) => {
        elapsedEl.textContent = d.elapsed ? `${Math.round(d.elapsed)}s` : "";
        const labels = {
          queued: "waiting to start…",
          discovering: "finding devices and checking their services (nmap -sV)…",
          analysing: "looking for risks and known vulnerabilities…",
          done: "scan finished.",
          error: "the scan failed.",
        };
        statusText.textContent = labels[d.status] || d.status;

        if (d.status === "done") {
          clearInterval(scanTimer);
          $("#go").disabled = false;
          $("#spinner").style.display = "none";
          lastResult = d;
          render(d);
          loadHistory();
          poll();
        } else if (d.status === "error") {
          clearInterval(scanTimer);
          showError(d.error || "the scan failed.");
        }
      })
      .catch((err) => { clearInterval(scanTimer); showError("lost contact with netaudit: " + err); });
  }, 1500);
}

function resetView() {
  clearInterval(scanTimer);
  $("#spinner").style.display = "";
  summaryEl.classList.add("hidden");
  emptyEl.classList.add("hidden");
  resultsEl.innerHTML = "";
}

function showError(msg) {
  $("#go").disabled = false;
  $("#spinner").style.display = "none";
  statusEl.classList.remove("hidden");
  statusText.innerHTML = `<span style="color:var(--red)">[ERR] ${escapeHtml(msg)}</span>`;
}

function render(d) {
  const res = d.result;
  const s = res.summary;
  statusEl.classList.add("hidden");

  $("#s-hosts").textContent = s.hosts;
  $("#s-ports").textContent = s.open_ports;
  $("#s-cves").textContent = s.cves;
  $("#s-crit").textContent = s.by_severity.critical;
  $("#s-high").textContent = s.by_severity.high;
  $("#s-med").textContent = s.by_severity.medium;
  $("#scan-meta").textContent =
    `${d.meta.target}, ${d.meta.profile}, took ${Math.round(d.elapsed)}s, finished ${new Date().toLocaleString()}`;
  summaryEl.classList.remove("hidden");

  if (!res.hosts.length) { emptyEl.classList.remove("hidden"); return; }

  // Worst first.
  const hosts = [...res.hosts].sort((a, b) => SEV_RANK[a.severity] - SEV_RANK[b.severity]);
  hosts.forEach((h) => resultsEl.appendChild(renderHost(h)));
}

function renderHost(h) {
  const el = document.createElement("div");
  el.className = "host" + (h.severity === "info" ? " collapsed" : "");
  const name = h.name && h.name !== h.ip ? escapeHtml(h.name) : "";
  el.innerHTML = `
    <div class="host-head">
      <span class="host-ip">${escapeHtml(h.ip)}</span>
      <span class="host-meta">${name}</span>
      <span class="right">
        <span>${plural(h.open_count, "open port", "open ports")}</span>
        ${h.cve_count ? `<span>${h.cve_count} cve</span>` : ""}
        <span class="sev sev-${h.severity}">${escapeHtml(h.severity)}</span>
      </span>
    </div>
    <div class="ports-list"></div>`;
  el.querySelector(".host-head").addEventListener("click", () => el.classList.toggle("collapsed"));
  el.querySelector(".ports-list").innerHTML = h.ports.length
    ? h.ports.map(portRowHtml).join("")
    : `<p class="dim">no open ports.</p>`;
  return el;
}

function scoreSev(s) {
  if (s >= 9) return "critical";
  if (s >= 7) return "high";
  if (s >= 4) return "medium";
  if (s > 0) return "low";
  return "info";
}

function downloadJson() {
  if (!lastResult) return;
  const blob = new Blob([JSON.stringify(lastResult, null, 2)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `netaudit-${Date.now()}.json`;
  a.click();
  URL.revokeObjectURL(a.href);
}

/* ---------------------- scan history + diff ---------------------- */

$("#hist-refresh").addEventListener("click", loadHistory);
$("#hist-diff").addEventListener("click", () => {
  const b = $("#hist-base").value, h = $("#hist-head").value;
  if (!b || !h) { alert("Pick two scans to compare."); return; }
  if (b === h) { alert("Pick two different scans."); return; }
  fetch(`/api/diff/${encodeURIComponent(b)}/${encodeURIComponent(h)}`).then((r) => r.json()).then(renderDiff);
});

function loadHistory() {
  fetch("/api/history").then((r) => r.json()).then((d) => {
    const scans = d.scans || [];
    const list = $("#hist-list");
    const base = $("#hist-base"), head = $("#hist-head");
    if (!scans.length) {
      list.innerHTML = `<p class="dim">no full scans yet. Run one above to start a history.</p>`;
      base.innerHTML = head.innerHTML = "";
      return;
    }
    const opt = (s) => `<option value="${escapeHtml(s.scan_id)}">${escapeHtml(s.target || "?")}, ${escapeHtml(fmtTime(s.saved_at))}</option>`;
    base.innerHTML = scans.map(opt).join("");
    head.innerHTML = scans.map(opt).join("");
    // Default: base = second-newest, head = newest (most useful diff).
    head.selectedIndex = 0;
    base.selectedIndex = Math.min(1, scans.length - 1);

    list.innerHTML = scans.map((s) => {
      const sm = s.summary || {};
      const bs = sm.by_severity || {};
      const worst = bs.critical ? `<span class="sev sev-critical">${bs.critical} crit</span>`
        : bs.high ? `<span class="sev sev-high">${bs.high} high</span>` : "";
      return `<div class="hist-row">
        <span style="color:var(--bright)">${escapeHtml(s.target || "?")}</span>
        <span class="dim">${plural(sm.hosts || 0, "host", "hosts")}, ${plural(sm.open_ports || 0, "open port", "open ports")}</span>
        ${worst}
        <span class="when" title="${escapeHtml(fmtTime(s.saved_at))}">${agoSpan(s.saved_at)}</span>
      </div>`;
    }).join("");
  }).catch(() => {});
}

function renderDiff(d) {
  const out = $("#diff-out");
  out.classList.remove("hidden");
  if (d.error) { out.innerHTML = `<p class="dim">[ERR] ${escapeHtml(d.error)}</p>`; return; }
  if (!d.changed) {
    out.innerHTML = `<p class="diff-none">[OK] nothing changed between these two scans.</p>`;
    return;
  }
  let h = `<h3># diff</h3>`;
  if (d.new_hosts.length) {
    h += `<div class="diff-block"><span style="color:var(--magenta)">[+] new hosts</span> ` +
      d.new_hosts.map((x) => `${escapeHtml(x.ip)} (${x.ports.length ? "ports " + x.ports.join(", ") : "no open ports"})`).join("; ") + `</div>`;
  }
  if (d.gone_hosts.length) {
    h += `<div class="diff-block"><span class="dim">[-] gone</span> ${d.gone_hosts.map(escapeHtml).join(", ")}</div>`;
  }
  d.host_changes.forEach((hc) => {
    h += `<div class="diff-block"><span style="color:var(--bright)">${escapeHtml(hc.ip)}</span>`;
    if (hc.new_ports.length)
      h += `<div><span class="sev sev-high">opened</span> ` +
        hc.new_ports.map((p) => `${p.port} ${escapeHtml(p.service || "")}`).join(", ") + `</div>`;
    if (hc.closed_ports.length)
      h += `<div><span class="sev sev-low">closed</span> ` +
        hc.closed_ports.map((p) => `${p.port} ${escapeHtml(p.service || "")}`).join(", ") + `</div>`;
    if (hc.new_cves.length)
      h += `<div><span class="sev sev-high">new cves</span> ` +
        hc.new_cves.map((c) => `${escapeHtml(c.id)} (${c.cvss})`).join(", ") + `</div>`;
    h += `</div>`;
  });
  out.innerHTML = h;
}

/* ---------------------- internet speed ---------------------- */

let stTimer = null;

$("#st-run").addEventListener("click", () => {
  if ($("#st-run").disabled) return;
  post("/api/speedtest/start").then((d) => {
    if (d.error) { $("#st-status").textContent = "[ERR] " + d.error; return; }
    $("#st-run").disabled = true;
    pollSpeedtest();
  });
});

function pollSpeedtest() {
  clearInterval(stTimer);
  stTimer = setInterval(() => {
    fetch("/api/speedtest/status").then((r) => r.json()).then((s) => {
      if (s.running) {
        const labels = { starting: "starting…", latency: "measuring latency…",
          download: "testing download…", upload: "testing upload…" };
        $("#st-status").textContent = labels[s.phase] || "testing…";
      } else {
        clearInterval(stTimer);
        $("#st-run").disabled = false;
        $("#st-status").textContent = "";
        renderSpeedtest(s.result, s.history);
      }
    }).catch(() => { clearInterval(stTimer); $("#st-run").disabled = false; });
  }, 1000);
}

function renderSpeedtest(r, history) {
  if (r && r.error) $("#st-status").textContent = "[ERR] " + r.error;
  const ok = r && !r.error ? r : (history || []).slice(-1)[0];
  const fmt = (v) => (v === null || v === undefined ? "–" : Math.round(v));
  if (ok) {
    $("#st-down").textContent = fmt(ok.download_mbps);
    $("#st-up").textContent = fmt(ok.upload_mbps);
    $("#st-lat").textContent = fmt(ok.latency_ms);
    $("#st-jit").textContent = ok.jitter_ms ?? "–";
    $("#st-when").innerHTML = ok.ts ? `# tested ${agoSpan(ok.ts)} via ${escapeHtml(ok.server || "?")}` : "";
  } else {
    $("#st-when").textContent = "# not tested yet";
  }
  renderSpark(history || []);
}

// Download history as a text sparkline.
function renderSpark(hist) {
  const pts = hist.filter((h) => typeof h.download_mbps === "number").slice(-24);
  const wrap = $("#st-hist");
  if (pts.length < 2) { wrap.classList.add("hidden"); return; }
  wrap.classList.remove("hidden");
  const bars = "▁▂▃▄▅▆▇█";
  const vals = pts.map((p) => p.download_mbps);
  const min = Math.min(...vals), max = Math.max(...vals);
  $("#st-spark").textContent = vals.map((v) =>
    bars[max === min ? 4 : Math.round(((v - min) / (max - min)) * 7)]).join("");
  $("#st-spark").title = pts.map((p) => `${fmtTime(p.ts)}: ${p.download_mbps} Mbps`).join("\n");
  $("#st-hist-range").textContent = `${Math.round(min)}–${Math.round(max)} Mbps, last ${pts.length}`;
}

/* ---------------------- settings ---------------------- */

function loadSettings() {
  fetch("/api/settings").then((r) => r.json()).then(fillSettings).catch(() => {});
}

function selectValue(sel, v) {
  const el = $(sel);
  if (![...el.options].some((o) => o.value === String(v))) {
    el.insertAdjacentHTML("beforeend", `<option value="${escapeHtml(v)}">${escapeHtml(v)}</option>`);
  }
  el.value = String(v);
}

function fillSettings(d) {
  const s = d.settings;
  Object.assign(sched, { live: s.live, useHours: s.use_hours, mask: s.scan_hours,
    interval: s.interval, loaded: true });
  $("#set-alerts").checked = s.alerts;
  $("#set-al-new").checked = s.alert_new;
  $("#set-al-ports").checked = s.alert_ports;
  $("#set-al-security").checked = s.alert_security;
  $("#set-al-internet").checked = s.alert_internet;
  $("#set-al-presence").checked = s.alert_presence;
  $("#set-ports").checked = s.auto_ports;
  $("#set-target").value = s.target;
  $("#set-target").placeholder = `auto (${d.auto_target})`;
  selectValue("#set-port-hours", s.port_refresh_hours);
  selectValue("#set-forget", s.forget_randomized_days);
  $("#set-internet").checked = s.internet_watch;
  selectValue("#set-speed", s.speedtest_hours);
  $("#set-guard").checked = s.guard;
  selectValue("#set-audit", s.audit_hours);
  $("#set-audit-scripts").checked = s.audit_scripts;
  $("#set-webhook").value = s.webhook_url;
  const pl = d.push_last;
  $("#set-webhook-state").textContent = !s.webhook_url || !pl ? ""
    : pl.error ? `[ERR] last push ${ago(pl.ts)} failed: ${pl.error}`
      : `[OK] last push ${ago(pl.ts)} delivered ${plural(pl.count, "alert", "alerts")}`;
  $("#set-webhook-state").style.color = pl && pl.error ? "var(--red)" : "";
  renderSchedule();
}

$("#set-form").addEventListener("submit", (e) => {
  e.preventDefault();
  $("#set-msg").textContent = "saving…";
  post("/api/settings", {
    alerts: $("#set-alerts").checked,
    alert_new: $("#set-al-new").checked,
    alert_ports: $("#set-al-ports").checked,
    alert_security: $("#set-al-security").checked,
    alert_internet: $("#set-al-internet").checked,
    alert_presence: $("#set-al-presence").checked,
    auto_ports: $("#set-ports").checked,
    target: $("#set-target").value.trim(),
    port_refresh_hours: $("#set-port-hours").value,
    forget_randomized_days: $("#set-forget").value,
    internet_watch: $("#set-internet").checked,
    speedtest_hours: $("#set-speed").value,
    guard: $("#set-guard").checked,
    audit_hours: $("#set-audit").value,
    audit_scripts: $("#set-audit-scripts").checked,
    webhook_url: $("#set-webhook").value.trim(),
  }).then((d) => {
    if (d.error) { $("#set-msg").textContent = "[ERR] " + d.error; return; }
    fillSettings(d);
    $("#set-msg").textContent = "[OK] config saved.";
    poll();
  });
});

$("#settings-tool").addEventListener("toggle", (e) => { if (e.target.open) loadSettings(); });

$("#set-webhook-test").addEventListener("click", () => {
  const url = $("#set-webhook").value.trim();
  $("#set-msg").textContent = "sending a test alert…";
  post("/api/push/test", { url }).then((d) => {
    $("#set-msg").textContent = d.error ? "[ERR] " + d.error : "[OK] test alert sent. Check your phone.";
  });
});

$("#set-reset").addEventListener("click", () => {
  if (!confirm("Start a new baseline? Every device and all history are forgotten (names and notes you've saved are kept). The next sweep rebuilds the list without flagging anything as new.")) return;
  post("/api/baseline/reset").then((d) => {
    $("#set-msg").textContent = d.error ? "[ERR] " + d.error : "[OK] new baseline started. Sweeping now…";
    poll();
  });
});

/* ---------------------- network tools ---------------------- */

function runTool(label, url, format) {
  const out = $("#tool-out");
  out.classList.remove("hidden");
  out.textContent = `$ ${label} …`;
  fetch(url).then((r) => r.json()).then((d) => {
    out.textContent = `$ ${label}\n` + (d.error ? `[ERR] ${d.error}` : format(d));
  }).catch(() => { out.textContent = `$ ${label}\n[ERR] request failed`; });
}

function fmtInternet(d) {
  const c = d.check;
  const tag = c.state === "ok" ? "[OK]" : c.state === "degraded" ? "[WARN]" : "[ERR]";
  const lines = [`${tag} ${c.state === "ok" ? "online" : c.state}${c.cause ? ": " + c.cause : ""}`,
    `router   ${c.gateway || "?"} ${c.gateway_up === false ? "no ping reply" : c.gateway_up ? "answers" : "unknown"}`,
    `internet ${c.wan_ms === null ? "unreachable" : c.wan_ms + " ms to connect"}`,
    `dns      ${c.dns_ok ? "resolving" : "not resolving"}`];
  const outages = (d.log.outages || []).slice(-5).reverse();
  lines.push("", outages.length ? "recent outages:" : "no outages logged (turn on logging in config).");
  outages.forEach((o) => lines.push(`  ${fmtTime(o.start)} → ${o.end ? fmtTime(o.end) : "ongoing"}  ${o.cause || ""}`));
  return lines.join("\n");
}

function fmtRouter(d) {
  const lines = [`gateway ${d.gateway}`, `upnp    ${d.igd ? "port mapping enabled" : d.ssdp ? "answers, but no port mapping service" : "no answer"}`];
  if (d.external_ip) lines.push(`wan ip  ${d.external_ip}`);
  d.mappings.forEach((m) => lines.push(`forward ${m.external_port}/${m.protocol} → ${m.internal_ip}:${m.internal_port}  ${m.description || ""}`));
  d.findings.forEach((f) => lines.push(`[${f.severity.toUpperCase()}] ${f.title}`, `    ${f.advice}`));
  if (!d.findings.length) lines.push("[OK] nothing forwarded through UPnP.");
  return lines.join("\n");
}

function fmtDns(d) {
  return d.results.map((r) => `${r.server.padEnd(16)} ${r.ms === null ? "–" : r.ms + " ms"}  ${
    r.error ? "[ERR] " + r.error : r.answers.join(", ") || "no records"}`).join("\n");
}

function fmtTrace(d) {
  return d.hops.map((h) => `${String(h.hop).padStart(2)}  ${(h.ip || "*").padEnd(16)} ${h.ms === null ? "" : h.ms + " ms"}`).join("\n")
    + (d.partial ? "\n[--] timed out, showing the hops so far." : "");
}

const traceTo = (target, label) => runTool(`tracepath ${label}`, "/api/traceroute?target=" + encodeURIComponent(target), fmtTrace);

$("#tool-internet").addEventListener("click", () => runTool("check internet", "/api/internet", fmtInternet));
$("#tool-router").addEventListener("click", () => runTool("check router", "/api/router", fmtRouter));
$("#tool-trace-net").addEventListener("click", () => traceTo("internet", "internet"));
$("#tool-trace-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const t = $("#tool-trace").value.trim();
  traceTo(t, t);
});
$("#tool-dns-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const n = $("#tool-dns").value.trim();
  runTool(`dns ${n}`, "/api/dns?name=" + encodeURIComponent(n), fmtDns);
});

/* ---------------------- bluetooth ---------------------- */

let btData = null, btFilter = "all", btManual = false;

// -100 dBm (barely there) to -40 dBm (right beside the laptop) as a text bar.
function signalBar(rssi, width = 10) {
  const n = Math.max(0, Math.min(width, Math.round((rssi + 100) / 6)));
  return "█".repeat(n) + "░".repeat(width - n);
}

function btVisible(d) {
  return (d.devices || []).filter((x) =>
    btFilter === "all" || (btFilter === "now" && x.heard_now)
    || (btFilter === "stranger" && !x.wifi_mac && !x.mine) || (btFilter === "new" && x.is_new));
}

function btRowHtml(x, minRssi) {
  const close = x.heard_now && x.rssi >= minRssi;
  const st = x.heard_now ? `<span class="st up">● here</span>` : `<span class="st away">○ gone</span>`;
  const kind = [x.vendor, x.mine && "yours", x.wifi_mac && `on wifi as ${x.wifi_mac}`].filter(Boolean).join(" · ");
  return `<div class="bt-row ${x.heard_now ? "" : "off"}">
    ${st}
    <span class="nm"><span class="n">${escapeHtml(x.name || "unnamed device")}</span>${x.is_new ? '<span class="new">[new]</span>' : ""}<span class="k">${escapeHtml(kind)}</span></span>
    <span class="bt-signal ${close ? "close" : ""}" title="${escapeHtml(x.rssi)} dBm${close ? ", counts as close" : ""}">${signalBar(x.rssi)} <span class="d">${escapeHtml(x.rssi)}</span></span>
    <span class="c-addr d">${escapeHtml(x.address)}</span>
    <span class="c-seen d" title="${escapeHtml(fmtTime(x.last_seen))}">${agoSpan(x.last_seen)}</span>
  </div>`;
}

function renderBluetooth(d) {
  btData = d;
  [["#bt-watch", d.watch], ["#bt-constant", d.constant]].forEach(([sel, v]) => { $(sel).checked = !!v; });
  $("#bt-constant").disabled = !d.watch;
  if (document.activeElement !== $("#bt-rssi")) selectValue("#bt-rssi", d.min_rssi);

  const listening = d.watch && (d.constant || d.live);
  const label = d.scanning ? "listening…" : !d.watch ? "off" : d.constant ? "constant"
    : d.live ? "each sweep" : "paused";
  $("#bt-state").textContent = label;
  $("#bt-state").className = "bt-state " + (d.scanning || listening ? "up" : "dim");
  $("#bt-heard").textContent = (d.devices || []).filter((x) => x.heard_now).length;
  $("#bt-close").textContent = d.close_now ?? "–";
  const busy = d.close_usual !== null && d.close_usual !== undefined && d.close_now - d.close_usual >= 2;
  $("#bt-close").classList.toggle("warn", busy);
  $("#bt-usual").textContent = d.close_usual === null || d.close_usual === undefined ? "" : `usually ${d.close_usual}`;
  $("#bt-when").innerHTML = d.last_scan ? agoSpan(d.last_scan) : "never";
  $("#bt-scan").disabled = !!(btManual || d.constant || d.scanning);

  const msg = [];
  if (d.error || d.last_error) msg.push(`[ERR] ${d.error || d.last_error}`);
  if (d.watch && !d.constant && !d.live) msg.push("Paused: background watching is off in config. Turn on constantly to listen anyway.");
  if (d.learning_until) msg.push(`Learning what's normal until ${fmtTime(d.learning_until)}, so no alerts yet.`);
  if (!btManual) $("#bt-status").textContent = msg.join(" ");

  const rows = btVisible(d);
  $("#bt-list").innerHTML = rows.map((x) => btRowHtml(x, d.min_rssi)).join("");
  $("#bt-empty").classList.toggle("hidden", rows.length > 0);
  $("#bt-empty").textContent = (d.devices || []).length ? "nothing like that right now."
    : "nothing heard yet. Press listen now, or turn on background listening.";
}

function loadBluetooth() {
  return fetch("/api/bluetooth").then((r) => r.json()).then(renderBluetooth).catch(() => {});
}

function saveBluetooth(changes) {
  post("/api/settings", changes).then((d) => {
    if (d.error) $("#bt-status").textContent = "[ERR] " + d.error;
    return loadBluetooth();
  }).catch(() => { $("#bt-status").textContent = "[ERR] couldn't save that"; });
}

$("#bt-watch").addEventListener("change", (e) => saveBluetooth({ bluetooth_watch: e.target.checked }));
$("#bt-constant").addEventListener("change", (e) => saveBluetooth({ bluetooth_constant: e.target.checked }));
$("#bt-rssi").addEventListener("change", (e) => saveBluetooth({ bluetooth_min_rssi: e.target.value }));

$("#bt-filters").addEventListener("click", (e) => {
  const b = e.target.closest("button[data-f]");
  if (!b) return;
  btFilter = b.dataset.f;
  $("#bt-filters").querySelectorAll("button").forEach((x) => {
    x.classList.toggle("on", x === b);
    x.setAttribute("aria-pressed", x === b);
  });
  if (btData) renderBluetooth(btData);
});

$("#bt-scan").addEventListener("click", () => {
  if ($("#bt-scan").disabled) return;
  btManual = true;
  $("#bt-scan").disabled = true;
  $("#bt-status").textContent = "listening for 12 seconds…";
  post("/api/bluetooth/scan")
    .catch(() => null)
    .then((d) => {
      btManual = false;
      if (d) renderBluetooth(d);
      return loadBluetooth().then(() => { if (d && d.error) $("#bt-status").textContent = "[ERR] " + d.error; });
    });
});

setInterval(() => { if (!document.hidden) loadBluetooth(); }, 4000);
loadBluetooth();

/* ---------------------- boot ---------------------- */

poll();
loadNetinfo();
setInterval(loadNetinfo, 10 * 60 * 1000);
loadHistory();
loadSettings();
fetch("/api/speedtest/status").then((r) => r.json())
  .then((s) => renderSpeedtest(s.result, s.history)).catch(() => {});
