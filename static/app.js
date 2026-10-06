"use strict";

/* NetAudit dashboard.
 *
 * Everything on the page comes from one cheap poll (/api/live) that only
 * ships devices/overview/events when the server's store revision changes,
 * plus a 1 s ticker that keeps every "seen 12 s ago" label honest. Nothing
 * shown here is ever older than the last sweep, and every age is visible.
 */

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

const POLL_MS = 3000;
const SEV = ["critical", "high", "medium", "low", "info"];
const SEV_RANK = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

const state = {
  rev: -1,
  status: null,
  devices: [],
  overview: null,
  events: [],
  filter: "all",
  sort: "status",
  q: "",
  gateway: null,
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
  if (s < 60) return `${Math.floor(s)} s ago`;
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}

// A relative-time span the ticker keeps current.
function agoSpan(ts, prefix = "") {
  return `<span class="ago" data-ts="${ts || ""}" data-prefix="${escapeHtml(prefix)}">${escapeHtml(prefix + ago(ts))}</span>`;
}

function fmtTime(ts) { return ts ? new Date(ts * 1000).toLocaleString() : "—"; }

function post(url, body) {
  return fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body || {}),
  }).then((r) => r.json());
}

function pct(x) { return x === null || x === undefined ? "—" : `${Math.round(x * 100)}%`; }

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
        renderDevices();
        renderTiles();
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

function renderLive() {
  const s = state.status;
  if (!s) return;
  const dot = $("#live-dot");
  let text;
  dot.className = "live-dot";
  if (s.sweeping) {
    dot.classList.add("busy");
    text = `Scanning: ${s.phase}…`;
  } else if (s.running) {
    dot.classList.add("on");
    const next = s.next_check ? Math.max(0, Math.round(s.next_check - now())) : null;
    text = `Live · updated ${ago(s.last_check)}` +
      (next !== null ? ` · next in ${Math.floor(next / 60)}:${String(next % 60).padStart(2, "0")}` : "");
  } else {
    text = "Live monitoring off" + (s.last_check ? ` · last scan ${ago(s.last_check)}` : "");
  }
  if (s.last_error) text += ` · ⚠ ${s.last_error}`;
  $("#live-text").textContent = text;
  $("#sweep-now").disabled = !!s.sweeping;
  $("#sweep-now").textContent = s.sweeping ? "Scanning…" : "Scan now";
  $("#set-notify-hint").textContent = s.notify_available ? "" : "(notify-send not installed)";
  const st = $("#set-state");
  st.textContent = s.running ? "live" : "off";
  st.className = "pill " + (s.running ? "sev-low" : "count");
}

$("#sweep-now").addEventListener("click", () => {
  $("#sweep-now").disabled = true;
  post("/api/sweep").then((d) => {
    if (d.error) alert(d.error);
    poll();
  });
});

// 1 s ticker: relative times + the "next in" countdown never go stale.
setInterval(() => {
  $$(".ago").forEach((el) => {
    const ts = parseFloat(el.dataset.ts);
    el.textContent = (el.dataset.prefix || "") + ago(ts || null);
  });
  renderLive();
}, 1000);

/* ---------------------- tiles ---------------------- */

function renderTiles() {
  const o = state.overview;
  if (!o) return;
  $("#t-online").textContent = `${o.online} / ${o.total}`;
  $("#t-online-s").textContent = o.new_24h ? `${o.new_24h} new today` : "no new devices today";
  const g = $("#t-grade");
  g.textContent = o.grade;
  g.className = "tile-n grade-" + o.grade;
  const bs = o.by_severity;
  $("#t-grade-s").textContent = (bs.critical || bs.high || bs.medium)
    ? `${bs.critical} critical · ${bs.high} high · ${bs.medium} medium`
    : (o.ports_fresh ? "no issues found" : "checking devices…");
  $("#t-ports").textContent = o.open_ports;
  $("#t-ports-s").textContent = `${o.cves} CVE${o.cves === 1 ? "" : "s"} · ` +
    (o.ports_pending ? `${o.ports_pending} device${o.ports_pending === 1 ? "" : "s"} pending` : "all fresh");
}

$$(".tile").forEach((t) => t.addEventListener("click", () => {
  const go = t.dataset.go;
  if (go === "online" || go === "issues") {
    setFilter(go);
    $("#devices").scrollIntoView({ behavior: "smooth" });
  } else if (go === "security") {
    $("#security").scrollIntoView({ behavior: "smooth" });
  } else if (go === "speed") {
    $("#speedtest").scrollIntoView({ behavior: "smooth" });
  }
}));

/* ---------------------- devices ---------------------- */

function setFilter(f) {
  state.filter = f;
  $$("#dev-filters .chip").forEach((c) => c.classList.toggle("on", c.dataset.f === f));
  renderDevices();
}

$$("#dev-filters .chip").forEach((c) => c.addEventListener("click", () => setFilter(c.dataset.f)));
$("#dev-sort").addEventListener("change", (e) => { state.sort = e.target.value; renderDevices(); });
$("#dev-q").addEventListener("input", (e) => { state.q = e.target.value.trim().toLowerCase(); renderDevices(); });

function hasIssues(d) { return ["critical", "high", "medium"].includes(d.severity); }

function matches(d) {
  const f = state.filter;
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

function renderDevices() {
  const all = state.devices;
  const online = all.filter((d) => d.online).length;
  $("#dev-count").textContent = all.length ? `${online} online · ${all.length} known` : "";
  const list = all.filter(matches).sort(SORTS[state.sort] || SORTS.status);
  const grid = $("#dev-grid");
  grid.innerHTML = list.map(devCard).join("");
  const empty = $("#dev-empty");
  if (!all.length) {
    empty.textContent = state.status && state.status.sweeping
      ? "Finding devices on your network…"
      : "No devices yet. Press Scan now to find what's on your network.";
  } else if (!list.length) {
    empty.textContent = "No devices match this filter.";
  }
  empty.classList.toggle("hidden", list.length > 0);
}

function portsBadge(d) {
  const n = (d.open_ports || []).length;
  if (d.ports_state === "never") return `<span class="pill count dim" title="Ports not checked yet; the background scanner will get to it">ports pending</span>`;
  const label = n ? `${n} port${n === 1 ? "" : "s"}` : "no open ports";
  const title = `Checked ${ago(d.ports_ts)}`;
  return `<span class="pill count ${d.ports_state === "stale" ? "stale" : ""}" title="${escapeHtml(title)}">${label}${d.ports_state === "stale" ? " · old" : ""}</span>`;
}

function devCard(d) {
  const sub = [d.ip, d.model || (d.vendor && d.name !== d.vendor ? d.vendor : null)].filter(Boolean).join(" · ");
  const sev = hasIssues(d) ? `<span class="pill sev-${d.severity}">${d.severity}</span>` : "";
  const seen = d.online ? `<span class="muted small">online</span>` : `<span class="muted small">${agoSpan(d.last_seen, "seen ")}</span>`;
  return `<div class="dev-card ${d.online ? "" : "off"} ${hasIssues(d) ? "risk-" + d.severity : ""}"
      data-key="${escapeHtml(d.key)}" role="button" tabindex="0" aria-label="${escapeHtml(d.name)}">
    <span class="dev-ico">${d.icon || "❓"}</span>
    <div class="dev-body">
      <div class="dev-name"><span class="nm">${escapeHtml(d.name || d.ip)}</span>${d.is_new ? '<span class="new-badge">NEW</span>' : ""}</div>
      <div class="dev-sub">${escapeHtml(sub)}</div>
      <div class="dev-badges">
        <span class="dot ${d.online ? "on" : "off"}"></span>${seen}
        ${portsBadge(d)}${sev}
      </div>
    </div>
  </div>`;
}

$("#dev-grid").addEventListener("click", (e) => {
  const card = e.target.closest(".dev-card");
  if (card) openDevice(card.dataset.key);
});
$("#dev-grid").addEventListener("keydown", (e) => {
  const card = e.target.closest(".dev-card");
  if (card && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); openDevice(card.dataset.key); }
});

function devName(key, fallback, ip) {
  // Older events carry no key; fall back to whoever has that IP now.
  const d = state.devices.find((x) => (key ? x.key === key : x.ip === ip));
  return d ? d.name : fallback;
}

/* ---------------------- security ---------------------- */

function renderSecurity() {
  const o = state.overview;
  if (!o) return;
  const list = $("#sec-list");
  $("#sec-sub").innerHTML = `Grade <strong class="grade-${o.grade}">${o.grade}</strong> · score ${o.score}/100`;
  if (!o.findings.length) {
    list.innerHTML = `<p class="muted empty-msg">${o.ports_pending
      ? `✓ No issues on the ${o.ports_fresh} device${o.ports_fresh === 1 ? "" : "s"} checked so far. ${o.ports_pending} more queued for a background port check.`
      : "✓ No risky services found on any device."}</p>`;
    return;
  }
  list.innerHTML = o.findings.map((f) => `
    <div class="feed-row clickable" data-key="${escapeHtml(f.key)}">
      <span class="pill sev-${f.severity}">${f.severity}</span>
      <div class="feed-body">
        <div><strong>${escapeHtml(f.title)}</strong></div>
        <div class="muted small">${escapeHtml(f.name)} · ${escapeHtml(f.ip)}:${f.port}${f.service ? "/" + escapeHtml(f.service) : ""}${f.online ? "" : " · offline"}</div>
        ${f.advice ? `<div class="muted small">${escapeHtml(f.advice)}</div>` : ""}
      </div>
    </div>`).join("") +
    (o.ports_pending ? `<p class="muted small">${o.ports_pending} device(s) still queued for a port check.</p>` : "");
}

$("#sec-list").addEventListener("click", (e) => {
  const row = e.target.closest("[data-key]");
  if (row) openDevice(row.dataset.key);
});

/* ---------------------- activity ---------------------- */

const EV = {
  new_device: ["NEW", "sev-high", "new device joined"],
  new_port: ["PORT", "sev-high", ""],
  mac_change: ["MAC", "sev-high", ""],
  ip_change: ["IP", "sev-info", ""],
  device_offline: ["OFFLINE", "count", "went offline"],
  device_online: ["ONLINE", "sev-low", "back online"],
};
const EV_GROUPS = {
  presence: ["device_offline", "device_online"],
  identity: ["ip_change", "mac_change"],
};

$("#act-filter").addEventListener("change", renderActivity);

function renderActivity() {
  const f = $("#act-filter").value;
  const evs = state.events.filter((e) => f === "all" || e.type === f || (EV_GROUPS[f] || []).includes(e.type));
  const list = $("#act-list");
  if (!evs.length) {
    list.innerHTML = `<p class="muted empty-msg">${state.events.length
      ? "Nothing of this kind yet."
      : "No changes yet. New devices, devices going offline and new open ports will show up here."}</p>`;
    return;
  }
  list.innerHTML = evs.slice(0, 40).map((e) => {
    const [lbl, cls, dflt] = EV[e.type] || ["CHANGE", "count", ""];
    const name = devName(e.key, e.label || e.ip, e.ip);
    return `<div class="feed-row ${e.key ? "clickable" : ""}" ${e.key ? `data-key="${escapeHtml(e.key)}"` : ""}>
      <span class="pill ${cls}">${lbl}</span>
      <div class="feed-body">
        <div>${escapeHtml(name || "?")}</div>
        <div class="muted small">${escapeHtml(e.detail || dflt)}${e.ip && name !== e.ip ? " · " + escapeHtml(e.ip) : ""}</div>
      </div>
      <span class="muted small feed-when" title="${escapeHtml(fmtTime(e.ts))}">${agoSpan(e.ts)}</span>
    </div>`;
  }).join("");
}

$("#act-list").addEventListener("click", (e) => {
  const row = e.target.closest("[data-key]");
  if (row && state.devices.some((d) => d.key === row.dataset.key)) openDevice(row.dataset.key);
});

/* ---------------------- network info ---------------------- */

function loadNetinfo() {
  fetch("/api/netinfo").then((r) => r.json()).then((n) => {
    const set = (id, v) => { $(id).textContent = v || "—"; };
    set("#net-ssid", n.ssid);
    set("#net-ip", n.cidr || n.local_ip);
    set("#net-gw", n.gateway);
    set("#net-pub", n.public_ip);
    set("#net-isp", n.isp);
    set("#net-dns", (n.dns || []).join(", "));
    state.gateway = n.gateway;
  }).catch(() => {});
}

/* ---------------------- device modal ---------------------- */

const TYPE_OPTIONS = [
  ["unknown", "❓ Unknown"], ["router", "🌐 Router / Gateway"],
  ["phone", "📱 Phone / Mobile"], ["computer", "🖥️ Computer"],
  ["laptop", "💻 Laptop"], ["tv", "📺 TV / Streaming"],
  ["speaker", "🔊 Smart speaker"], ["printer", "🖨️ Printer"],
  ["nas", "💾 NAS / Storage"], ["camera", "📷 Camera"],
  ["iot", "🔌 Smart home / IoT"], ["server", "🖧 Server"],
];

const modal = $("#dev-modal");
let modalKey = null, modalIp = null, modalDirty = false, modalLast = null;

$("#modal-close").addEventListener("click", closeModal);
modal.addEventListener("click", (e) => { if (e.target === modal) closeModal(); });
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && !modal.classList.contains("hidden")) closeModal();
});
["#md-name", "#md-notes", "#md-type"].forEach((id) =>
  $(id).addEventListener("input", () => { modalDirty = true; }));

function closeModal() { modal.classList.add("hidden"); modalKey = null; modalLast = null; }

function openDevice(key) {
  modalDirty = false;
  $("#md-scan-out").textContent = "";
  $("#md-ping-out").textContent = "";
  fetch("/api/device/" + encodeURIComponent(key)).then((r) => r.json()).then((d) => {
    if (d.error) { alert(d.error); return; }
    modalKey = d.key;
    renderModal(d, true);
    modal.classList.remove("hidden");
  }).catch((err) => alert("Failed: " + err));
}

// Called on every store change while the modal is open, so it never shows
// stale presence/ports. Leaves the editable fields alone once touched.
function refreshModal() {
  if (!modalKey) return;
  const key = modalKey;
  fetch("/api/device/" + encodeURIComponent(key)).then((r) => r.json()).then((d) => {
    if (modalKey !== key) return;
    if (d.error) {
      $("#md-sub").textContent = "This device was removed.";
      return;
    }
    renderModal(d, !modalDirty);
  }).catch(() => {});
}

function renderModal(d, fillInputs) {
  modalIp = d.ip;
  modalLast = d;
  $("#md-icon").textContent = d.icon || "❓";
  if (fillInputs) {
    $("#md-name").value = d.name || "";
    $("#md-notes").value = d.notes || "";
    $("#md-type").innerHTML = TYPE_OPTIONS.map(
      ([k, lbl]) => `<option value="${k}" ${k === d.type ? "selected" : ""}>${lbl}</option>`
    ).join("");
  }
  const mac = d.mac ? `${d.mac}${d.randomized ? " (randomized)" : ""}` : "MAC unknown";
  $("#md-sub").textContent = `${d.ip} · ${mac}`;
  $("#md-wake").disabled = !d.mac;

  const status = d.online
    ? `🟢 Online · ${agoSpan(d.last_seen, "seen ")}`
    : `⚪ Offline · ${agoSpan(d.last_seen, "last seen ")}`;
  const facts = [
    ["Status", status],
    ["Manufacturer", escapeHtml(d.vendor || "Unknown")],
    ["Model", escapeHtml(d.model || "—")],
    ["Hostname", escapeHtml(d.hostname || "—")],
    ["First seen", escapeHtml(fmtTime(d.first_seen))],
    ["Uptime", `${pct(d.uptime_24h)} today · ${pct(d.uptime_7d)} this week`],
  ];
  $("#md-facts").innerHTML = facts.map(([k, v]) => `<div class="md-fact"><b>${k}</b>${v}</div>`).join("");

  $("#md-services").innerHTML = (d.services || []).length
    ? (d.services || []).map((s) => `<span class="pill count">${escapeHtml(s)}</span>`).join("")
    : "";

  $("#md-timeline").innerHTML = timelineHtml(d.sessions || []);
  renderPorts(d.ports_detail || [], d.ports_ts, d.ports_state);

  const evs = d.events || [];
  $("#md-events").innerHTML = evs.length
    ? "<h3>Recent activity</h3>" + evs.slice().reverse().map((e) => {
        const [lbl, cls, dflt] = EV[e.type] || ["CHANGE", "count", ""];
        return `<div class="feed-row"><span class="pill ${cls}">${lbl}</span>
          <div class="feed-body small">${escapeHtml(e.detail || dflt)}</div>
          <span class="muted small feed-when" title="${escapeHtml(fmtTime(e.ts))}">${agoSpan(e.ts)}</span></div>`;
      }).join("")
    : "";
}

function timelineHtml(sessions) {
  const end = now(), start = end - 86400;
  const segs = sessions
    .map(([a, b]) => [Math.max(a, start), b === null ? end : b])
    .filter(([a, b]) => b > start && b > a)
    .map(([a, b]) => {
      const left = ((a - start) / 86400) * 100;
      const width = Math.max(0.4, ((b - a) / 86400) * 100);
      return `<span class="tl-seg" style="left:${left.toFixed(2)}%;width:${width.toFixed(2)}%"></span>`;
    }).join("");
  // Presence history only exists since tracking began; say so instead of
  // implying the device was offline before that.
  const firstSeen = sessions.length ? sessions[0][0] : null;
  const since = firstSeen && firstSeen > start
    ? ` · tracked since ${new Date(firstSeen * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}`
    : "";
  const untracked = firstSeen && firstSeen > start
    ? `<span class="tl-untracked" style="width:${(((firstSeen - start) / 86400) * 100).toFixed(2)}%"></span>`
    : "";
  return `<div class="tl-head muted small"><span>Presence, last 24 h${since}</span></div>
    <div class="tl-bar" title="Green = online, striped = not tracked yet">${untracked}${segs}</div>
    <div class="tl-axis muted small"><span>24 h ago</span><span>12 h</span><span>now</span></div>`;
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
    return `<span class="cve">
      <a href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(c.id)}" target="_blank" rel="noopener">${escapeHtml(c.id)}</a>
      <span class="score" style="color:var(--${sev})">${c.cvss ? Number(c.cvss).toFixed(1) : "?"}</span>
    </span>`;
  }).join("") + `</div>`;
}

function renderPorts(ports, ts, portsState) {
  let when;
  if (portsState === "never") when = "not checked yet: queued for a background check, or press Scan ports";
  else when = `checked ${agoSpan(ts)}` + (portsState === "stale" ? ' · <span class="stale-text">old, will refresh soon</span>' : "");
  const head = `<h3>Open ports <span class="muted small">· ${when}</span></h3>`;
  if (!ports.length) {
    $("#md-ports").innerHTML = head + (portsState === "never" ? "" : `<p class="muted small">No open ports found.</p>`);
    return;
  }
  $("#md-ports").innerHTML = head + ports.map((p) => {
    const ver = [p.product, p.version].filter(Boolean).join(" ");
    const cves = (p.cves || []).length ? ` · ${p.cves.length} CVE` : "";
    return `<div class="port"><div class="port-head">
        <span class="port-num">${escapeHtml(p.port)}/${escapeHtml(p.protocol || "tcp")}</span>
        <span class="port-svc">${escapeHtml(p.service || "")}</span>
        <span class="port-ver">${escapeHtml(ver)}</span>
        <span class="pill sev-${p.severity || "info"}" style="margin-left:auto">${escapeHtml(p.severity || "info")}${cves}</span>
      </div>${findingsHtml(p)}${cvesHtml(p)}${scriptHtml(p)}</div>`;
  }).join("");
}

$("#md-save").addEventListener("click", () => {
  if (!modalKey) return;
  post("/api/device/" + encodeURIComponent(modalKey) + "/label", {
    name: $("#md-name").value,
    notes: $("#md-notes").value,
    type: $("#md-type").value,
  }).then(() => { modalDirty = false; closeModal(); poll(); });
});

$("#md-ping").addEventListener("click", () => {
  if (!modalIp) return;
  $("#md-ping-out").textContent = "pinging…";
  fetch("/api/ping?ip=" + encodeURIComponent(modalIp)).then((r) => r.json()).then((p) => {
    if (!p.ok) { $("#md-ping-out").textContent = "⚠ " + (p.error || "failed"); return; }
    $("#md-ping-out").textContent = p.reachable
      ? `🟢 ${p.avg_ms ?? "?"} ms avg · ${p.loss}% loss`
      : `🔴 no reply (${p.loss}% loss)`;
  });
});

$("#md-wake").addEventListener("click", () => {
  if (!modalKey) return;
  post("/api/device/" + encodeURIComponent(modalKey) + "/wake").then((d) => {
    $("#md-ping-out").textContent = d.error
      ? "⚠ " + d.error
      : "Wake-on-LAN packet sent. If the device supports it, it should come online within a minute.";
  });
});

$("#md-forget").addEventListener("click", () => {
  if (!modalKey) return;
  const name = $("#md-name").value || modalIp;
  if (!confirm(`Forget "${name}"? Its name, notes, port results and history are removed. If it's still on the network it will reappear as a new device.`)) return;
  fetch("/api/device/" + encodeURIComponent(modalKey), { method: "DELETE" })
    .then((r) => r.json()).then(() => { closeModal(); poll(); });
});

let devscanTimer = null;

$("#md-scan").addEventListener("click", () => {
  if (!modalKey) return;
  const btn = $("#md-scan");
  btn.disabled = true;
  $("#md-scan-out").textContent = "starting…";
  post("/api/device/" + encodeURIComponent(modalKey) + "/scan", {
    profile: "standard", cve: true, scripts: $("#md-scripts").checked,
  }).then((d) => {
    if (d.error) { $("#md-scan-out").textContent = "⚠ " + d.error; btn.disabled = false; return; }
    pollDevscan(modalKey);
  });
});

function pollDevscan(key) {
  clearInterval(devscanTimer);
  devscanTimer = setInterval(() => {
    fetch("/api/device/" + encodeURIComponent(key) + "/scan").then((r) => r.json()).then((s) => {
      if (s.running) { $("#md-scan-out").textContent = "scanning ports (top 1000)…"; return; }
      clearInterval(devscanTimer);
      $("#md-scan").disabled = false;
      if (modalKey !== key) return;
      if (s.error) { $("#md-scan-out").textContent = "⚠ " + s.error; return; }
      const r = s.result || {};
      // `--open` omits a host with nothing open, so 0 ports can also mean
      // the host never answered; the backend can't tell these apart.
      const n = (r.ports || []).length;
      $("#md-scan-out").textContent = n
        ? `found ${n} open port(s)`
        : "no open ports found (host may be offline or firewalled)";
      poll();   // store changed → grid, tiles and this modal refresh
    }).catch(() => { clearInterval(devscanTimer); $("#md-scan").disabled = false; });
  }, 1500);
}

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
  statusText.textContent = "Submitting scan…";
  $("#go").disabled = true;

  fetch("/api/scan", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      target: target,
      profile: $("#profile").value,
      cve: $("#cve").checked,
      scripts: $("#scripts").checked,
    }),
  })
    .then((r) => r.json().then((d) => ({ ok: r.ok, d })))
    .then(({ ok, d }) => {
      if (!ok) { showError(d.error || "Scan rejected."); return; }
      pollScan(d.scan_id);
    })
    .catch((err) => showError("Request failed: " + err));
}

function pollScan(id) {
  scanTimer = setInterval(() => {
    fetch("/api/scan/" + id)
      .then((r) => r.json())
      .then((d) => {
        elapsedEl.textContent = d.elapsed ? `(${d.elapsed}s)` : "";
        const labels = {
          queued: "Queued…",
          discovering: "Scanning hosts & services (nmap)…",
          analysing: "Analysing risks & looking up CVEs…",
          done: "Scan complete.",
          error: "Error.",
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
          showError(d.error || "Scan failed.");
        }
      })
      .catch((err) => { clearInterval(scanTimer); showError("Lost connection: " + err); });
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
  statusText.innerHTML = `<span style="color:var(--critical)">⚠ ${escapeHtml(msg)}</span>`;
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
    `${d.meta.target} · ${d.meta.profile} · ${d.elapsed}s · ${new Date().toLocaleString()}`;
  summaryEl.classList.remove("hidden");

  if (!res.hosts.length) { emptyEl.classList.remove("hidden"); return; }

  // Sort hosts by worst severity first.
  const hosts = [...res.hosts].sort((a, b) => SEV_RANK[a.severity] - SEV_RANK[b.severity]);
  hosts.forEach((h) => resultsEl.appendChild(renderHost(h)));
}

function renderHost(h) {
  const el = document.createElement("div");
  el.className = "host" + (h.severity === "info" ? " collapsed" : "");
  const name = h.name && h.name !== h.ip ? ` · ${escapeHtml(h.name)}` : "";
  const vendor = h.vendor && h.vendor !== h.name ? ` · ${escapeHtml(h.vendor)}` : "";

  el.innerHTML = `
    <div class="host-head">
      <span class="host-ip">${escapeHtml(h.ip)}</span>
      <span class="host-meta">${name}${vendor}</span>
      <span class="right">
        <span class="pill count">${h.open_count} open</span>
        ${h.cve_count ? `<span class="pill count">${h.cve_count} CVE</span>` : ""}
        <span class="pill sev-${h.severity}">${h.severity}</span>
      </span>
    </div>
    <div class="ports"></div>`;

  el.querySelector(".host-head").addEventListener("click", () => el.classList.toggle("collapsed"));
  const portsEl = el.querySelector(".ports");
  if (!h.ports.length) portsEl.innerHTML = `<p class="muted">No open ports detected.</p>`;
  h.ports.forEach((p) => portsEl.appendChild(renderPort(p)));
  return el;
}

function renderPort(p) {
  const el = document.createElement("div");
  el.className = "port";
  const ver = [p.product, p.version, p.extrainfo].filter(Boolean).join(" ");
  el.innerHTML = `
    <div class="port-head">
      <span class="port-num">${escapeHtml(p.port)}/${escapeHtml(p.protocol)}</span>
      <span class="port-svc">${escapeHtml(p.service || "unknown")}</span>
      ${ver ? `<span class="port-ver">${escapeHtml(ver)}</span>` : ""}
      <span class="pill sev-${p.severity}" style="margin-left:auto">${escapeHtml(p.severity)}</span>
    </div>${findingsHtml(p)}${cvesHtml(p)}${scriptHtml(p)}`;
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
      list.innerHTML = `<p class="muted">No saved scans yet. Run a full security scan above.</p>`;
      base.innerHTML = head.innerHTML = "";
      return;
    }
    const opt = (s) => `<option value="${escapeHtml(s.scan_id)}">${escapeHtml(s.target || "?")} · ${escapeHtml(fmtTime(s.saved_at))}</option>`;
    base.innerHTML = scans.map(opt).join("");
    head.innerHTML = scans.map(opt).join("");
    // Default: base = second-newest, head = newest (most useful diff).
    head.selectedIndex = 0;
    base.selectedIndex = Math.min(1, scans.length - 1);

    list.innerHTML = scans.map((s) => {
      const sm = s.summary || {};
      const bs = sm.by_severity || {};
      return `<div class="hist-row">
        <span class="dev-ip">${escapeHtml(s.target || "?")}</span>
        <span class="muted">${escapeHtml(s.profile || "")}</span>
        <span class="muted">${sm.hosts || 0} hosts · ${sm.open_ports || 0} ports · ${sm.cves || 0} CVE</span>
        ${bs.critical ? `<span class="pill sev-critical">${bs.critical}C</span>` : ""}
        ${bs.high ? `<span class="pill sev-high">${bs.high}H</span>` : ""}
        <span class="dev-first muted" title="${escapeHtml(fmtTime(s.saved_at))}">${agoSpan(s.saved_at)}</span>
      </div>`;
    }).join("");
  }).catch(() => {});
}

function renderDiff(d) {
  const out = $("#diff-out");
  out.classList.remove("hidden");
  if (d.error) { out.innerHTML = `<p class="muted">⚠ ${escapeHtml(d.error)}</p>`; return; }
  if (!d.changed) {
    out.innerHTML = `<p class="diff-none">✓ No changes between these two scans.</p>`;
    return;
  }
  let h = `<h3>Changes</h3>`;
  if (d.new_hosts.length) {
    h += `<div class="diff-block"><span class="pill sev-high">NEW HOSTS</span> ` +
      d.new_hosts.map((x) => `${escapeHtml(x.ip)} (ports ${x.ports.join(", ") || "none"})`).join("; ") + `</div>`;
  }
  if (d.gone_hosts.length) {
    h += `<div class="diff-block"><span class="pill sev-info">GONE</span> ${d.gone_hosts.map(escapeHtml).join(", ")}</div>`;
  }
  d.host_changes.forEach((hc) => {
    h += `<div class="diff-block"><strong>${escapeHtml(hc.ip)}</strong>`;
    if (hc.new_ports.length)
      h += `<div><span class="pill sev-high">OPENED</span> ` +
        hc.new_ports.map((p) => `${p.port}/${escapeHtml(p.service || "")}`).join(", ") + `</div>`;
    if (hc.closed_ports.length)
      h += `<div><span class="pill sev-low">CLOSED</span> ` +
        hc.closed_ports.map((p) => `${p.port}/${escapeHtml(p.service || "")}`).join(", ") + `</div>`;
    if (hc.new_cves.length)
      h += `<div><span class="pill sev-high">NEW CVE</span> ` +
        hc.new_cves.map((c) => `${escapeHtml(c.id)} (${c.cvss})`).join(", ") + `</div>`;
    h += `</div>`;
  });
  out.innerHTML = h;
}

/* ---------------------- internet speed ---------------------- */

let stTimer = null;

$("#st-run").addEventListener("click", () => {
  post("/api/speedtest/start").then((d) => {
    if (d.error) { $("#st-status").textContent = "⚠ " + d.error; return; }
    $("#st-run").disabled = true;
    pollSpeedtest();
  });
});

function pollSpeedtest() {
  clearInterval(stTimer);
  stTimer = setInterval(() => {
    fetch("/api/speedtest/status").then((r) => r.json()).then((s) => {
      if (s.running) {
        const labels = { starting: "Starting…", latency: "Measuring latency…",
          download: "Testing download…", upload: "Testing upload…" };
        $("#st-status").textContent = labels[s.phase] || "Testing…";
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
  if (r && r.error) { $("#st-status").textContent = "⚠ " + r.error; }
  const ok = r && !r.error ? r : (history || []).slice(-1)[0];
  if (ok) {
    const fmt = (v) => (v === null || v === undefined ? "—" : v);
    $("#st-down").textContent = fmt(ok.download_mbps);
    $("#st-up").textContent = fmt(ok.upload_mbps);
    $("#st-lat").textContent = fmt(ok.latency_ms);
    $("#st-jit").textContent = fmt(ok.jitter_ms);
    $("#st-when").innerHTML = ok.ts ? `last test ${agoSpan(ok.ts)} · ${escapeHtml(ok.server || "")}` : "";
    $("#t-speed").textContent = `${fmt(ok.download_mbps)} ↓`;
    $("#t-speed-s").innerHTML = `${fmt(ok.upload_mbps)} ↑ · ${fmt(ok.latency_ms)} ms · ${agoSpan(ok.ts)}`;
  } else {
    $("#t-speed").textContent = "–";
    $("#t-speed-s").textContent = "run a speed test";
  }
  renderSpark(history || []);
}

function renderSpark(hist) {
  const pts = hist.filter((h) => typeof h.download_mbps === "number");
  const wrap = $("#st-hist");
  if (pts.length < 2) { wrap.classList.add("hidden"); return; }
  wrap.classList.remove("hidden");
  const max = Math.max(...pts.map((p) => p.download_mbps)) || 1;
  const W = 300, H = 48, pad = 4;
  const xy = pts.map((p, i) => [
    pad + (i / (pts.length - 1)) * (W - 2 * pad),
    H - pad - (p.download_mbps / max) * (H - 2 * pad),
  ]);
  const line = xy.map(([x, y]) => `${x.toFixed(1)},${y.toFixed(1)}`).join(" ");
  const area = `${pad},${H - pad} ${line} ${(W - pad).toFixed(1)},${H - pad}`;
  $("#st-spark").innerHTML =
    `<polygon points="${area}" class="spark-area"/><polyline points="${line}" class="spark-line"/>` +
    xy.map(([x, y], i) => `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="2.2" class="spark-dot"><title>${pts[i].download_mbps} Mbps · ${fmtTime(pts[i].ts)}</title></circle>`).join("");
  const min = Math.min(...pts.map((p) => p.download_mbps));
  $("#st-hist-range").textContent = `${pts.length} tests · ${min}–${max} Mbps`;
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
  $("#set-live").checked = s.live;
  $("#set-alerts").checked = s.alerts;
  $("#set-ports").checked = s.auto_ports;
  $("#set-target").value = s.target;
  $("#set-target").placeholder = `auto (${d.auto_target})`;
  selectValue("#set-interval", s.interval);
  selectValue("#set-port-hours", s.port_refresh_hours);
  selectValue("#set-forget", s.forget_randomized_days);
}

$("#set-form").addEventListener("submit", (e) => {
  e.preventDefault();
  $("#set-msg").textContent = "Saving…";
  post("/api/settings", {
    live: $("#set-live").checked,
    alerts: $("#set-alerts").checked,
    auto_ports: $("#set-ports").checked,
    target: $("#set-target").value.trim(),
    interval: $("#set-interval").value,
    port_refresh_hours: $("#set-port-hours").value,
    forget_randomized_days: $("#set-forget").value,
  }).then((d) => {
    if (d.error) { $("#set-msg").textContent = "⚠ " + d.error; return; }
    fillSettings(d);
    $("#set-msg").textContent = "✓ Saved.";
    poll();
  });
});

$("#set-reset").addEventListener("click", () => {
  if (!confirm("Forget every known device and all activity? Names and notes you've saved are kept. The next scan rebuilds the device list silently.")) return;
  post("/api/baseline/reset").then((d) => {
    $("#set-msg").textContent = d.error ? "⚠ " + d.error : "✓ Baseline reset. Rescanning…";
    poll();
  });
});

/* ---------------------- boot ---------------------- */

poll();
loadNetinfo();
setInterval(loadNetinfo, 10 * 60 * 1000);
loadHistory();
loadSettings();
fetch("/api/speedtest/status").then((r) => r.json())
  .then((s) => renderSpeedtest(s.result, s.history)).catch(() => {});
