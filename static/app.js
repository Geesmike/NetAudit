"use strict";

const $ = (sel) => document.querySelector(sel);
let pollTimer = null;
let lastResult = null;

const form = $("#scan-form");
const statusEl = $("#status");
const statusText = $("#status-text");
const elapsedEl = $("#elapsed");
const summaryEl = $("#summary");
const resultsEl = $("#results");
const emptyEl = $("#empty");

const SEV = ["critical", "high", "medium", "low", "info"];

form.addEventListener("submit", (e) => { e.preventDefault(); startScan($("#target").value); });
$("#scan-gw").addEventListener("click", () => {
  const gw = $("#target").value.split("/")[0].split(".").slice(0, 3).join(".") + ".1";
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
      poll(d.scan_id);
    })
    .catch((err) => showError("Request failed: " + err));
}

function poll(id) {
  pollTimer = setInterval(() => {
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
          clearInterval(pollTimer);
          $("#go").disabled = false;
          $("#spinner").style.display = "none";
          lastResult = d;
          render(d);
          loadHistory();
          loadDevices();
        } else if (d.status === "error") {
          clearInterval(pollTimer);
          showError(d.error || "Scan failed.");
        }
      })
      .catch((err) => { clearInterval(pollTimer); showError("Lost connection: " + err); });
  }, 1500);
}

function resetView() {
  if (pollTimer) clearInterval(pollTimer);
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
  const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  const hosts = [...res.hosts].sort((a, b) => order[a.severity] - order[b.severity]);
  hosts.forEach((h) => resultsEl.appendChild(renderHost(h)));
}

function renderHost(h) {
  const el = document.createElement("div");
  el.className = "host" + (h.severity === "info" ? " collapsed" : "");
  const name = h.hostname ? ` · ${escapeHtml(h.hostname)}` : "";
  const vendor = h.vendor ? ` · ${escapeHtml(h.vendor)}` : "";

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

  const head = el.querySelector(".host-head");
  head.addEventListener("click", () => el.classList.toggle("collapsed"));

  const portsEl = el.querySelector(".ports");
  if (!h.ports.length) {
    portsEl.innerHTML = `<p class="muted">No open ports detected.</p>`;
  }
  h.ports.forEach((p) => portsEl.appendChild(renderPort(p)));
  return el;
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

function renderPort(p) {
  const el = document.createElement("div");
  el.className = "port";
  const ver = [p.product, p.version, p.extrainfo].filter(Boolean).join(" ");
  let html = `
    <div class="port-head">
      <span class="port-num">${p.port}/${p.protocol}</span>
      <span class="port-svc">${escapeHtml(p.service || "unknown")}</span>
      ${ver ? `<span class="port-ver">${escapeHtml(ver)}</span>` : ""}
      <span class="pill sev-${p.severity}" style="margin-left:auto">${p.severity}</span>
    </div>`;

  (p.findings || []).forEach((f) => {
    html += `<div class="finding sev-${f.severity}">
      <div class="f-title">${escapeHtml(f.title)}</div>
      <div class="f-advice">${escapeHtml(f.advice)}</div>
    </div>`;
  });

  if (p.cves && p.cves.length) {
    html += `<div class="cves">`;
    p.cves.forEach((c) => {
      const sev = scoreSev(c.cvss);
      html += `<span class="cve">
        <a href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(c.id)}" target="_blank" rel="noopener">${escapeHtml(c.id)}</a>
        <span class="score sev-${sev}" style="color:var(--${sev})">${c.cvss ? c.cvss.toFixed(1) : "?"}</span>
      </span>`;
    });
    html += `</div>`;
  }

  html += scriptHtml(p);
  el.innerHTML = html;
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

function escapeHtml(str) {
  return String(str ?? "").replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

/* ---------------------- Device monitor ---------------------- */

const monStart = $("#mon-start");
const monStop = $("#mon-stop");
const monReset = $("#mon-reset");

monStart.addEventListener("click", () => {
  const mins = parseFloat($("#mon-interval").value) || 5;
  post("/api/monitor/start", {
    target: $("#mon-target").value,
    interval: Math.round(mins * 60),
    scan_ports: $("#mon-scanports").checked,
  }).then((d) => {
    if (d.error) { alert(d.error); return; }
    refreshMonitor();
  });
});

monStop.addEventListener("click", () => {
  post("/api/monitor/stop", {}).then(refreshMonitor);
});

monReset.addEventListener("click", () => {
  if (!confirm("Forget all known devices? The next sweep will re-record the baseline silently.")) return;
  post("/api/monitor/reset", {}).then(refreshMonitor);
});

function post(url, body) {
  return fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  }).then((r) => r.json());
}

function refreshMonitor() {
  fetch("/api/monitor/status")
    .then((r) => r.json())
    .then(renderMonitor)
    .catch(() => {});
}

function renderMonitor(s) {
  const state = $("#mon-state");
  state.textContent = s.running ? "on" : "off";
  state.className = "pill " + (s.running ? "sev-low" : "sev-info");
  monStart.classList.toggle("hidden", s.running);
  monStop.classList.toggle("hidden", !s.running);

  let info = "";
  if (!s.notify_available) info += "⚠ notify-send not found — alerts disabled. ";
  if (s.running) {
    const last = s.last_check ? new Date(s.last_check * 1000).toLocaleTimeString() : "pending";
    info += `Watching ${s.target} every ${Math.round(s.interval / 60)} min` +
            (s.scan_ports ? " (deep)" : "") +
            ` · ${s.online_count}/${s.device_count} online · last check ${last} · ${s.checks} sweep(s)`;
  } else if (s.device_count) {
    info += `Stopped. ${s.device_count} device(s) in baseline.`;
  } else {
    info += "Not running.";
  }
  if (s.last_error) info += ` · ⚠ ${s.last_error}`;
  $("#mon-info").textContent = info;

  // Event log
  const evBox = $("#mon-events");
  const EV = {
    new_device: ["NEW", "sev-high"], new_port: ["PORT", "sev-high"],
    mac_change: ["MAC", "sev-high"], device_offline: ["OFFLINE", "sev-info"],
    device_online: ["ONLINE", "sev-low"],
  };
  if (s.events && s.events.length) {
    evBox.classList.remove("hidden");
    evBox.innerHTML = "<div class='ev-title muted'>Recent changes</div>" +
      s.events.map((e) => {
        const [lbl, cls] = EV[e.type] || ["CHANGE", "sev-info"];
        const when = new Date(e.ts * 1000).toLocaleString();
        return `<div class="ev">
          <span class="pill ${cls}">${lbl}</span>
          <span class="ev-label">${escapeHtml(e.label || e.ip)}</span>
          <span class="muted">${escapeHtml(e.detail || "")}</span>
          <span class="ev-when muted">${escapeHtml(when)}</span>
        </div>`;
      }).join("");
  } else {
    evBox.classList.add("hidden");
  }

  const box = $("#mon-devices");
  if (!s.devices || !s.devices.length) { box.classList.add("hidden"); return; }
  box.classList.remove("hidden");
  box.innerHTML = s.devices.map((d) => {
    const meta = [d.hostname, d.vendor, d.mac].filter(Boolean).join(" · ");
    const first = d.first_seen ? new Date(d.first_seen * 1000).toLocaleString() : "";
    const online = d.online !== false;
    const ports = (d.ports && d.ports.length) ? ` · ports ${d.ports.join(", ")}` : "";
    return `<div class="dev ${online ? "" : "dev-off"}">
      <span class="dot ${online ? "on" : "off"}"></span>
      <span class="dev-ip">${escapeHtml(d.ip)}</span>
      <span class="dev-meta">${escapeHtml((meta || "—") + ports)}</span>
      <span class="dev-first muted">first seen ${escapeHtml(first)}</span>
    </div>`;
  }).join("");
}

/* ---------------------- Scan history + diff ---------------------- */

$("#hist-refresh").addEventListener("click", loadHistory);
$("#hist-diff").addEventListener("click", () => {
  const b = $("#hist-base").value, h = $("#hist-head").value;
  if (!b || !h) { alert("Pick two scans to compare."); return; }
  if (b === h) { alert("Pick two different scans."); return; }
  fetch(`/api/diff/${b}/${h}`).then((r) => r.json()).then(renderDiff);
});

function loadHistory() {
  fetch("/api/history").then((r) => r.json()).then((d) => {
    const scans = d.scans || [];
    const list = $("#hist-list");
    const base = $("#hist-base"), head = $("#hist-head");
    if (!scans.length) {
      list.innerHTML = `<p class="muted">No saved scans yet. Run a scan above.</p>`;
      base.innerHTML = head.innerHTML = "";
      return;
    }
    const opt = (s) => {
      const when = s.saved_at ? new Date(s.saved_at * 1000).toLocaleString() : "?";
      return `<option value="${s.scan_id}">${escapeHtml(s.target || "?")} · ${when}</option>`;
    };
    base.innerHTML = scans.map(opt).join("");
    head.innerHTML = scans.map(opt).join("");
    // Default: base = second-newest, head = newest (most useful diff).
    head.selectedIndex = 0;
    base.selectedIndex = Math.min(1, scans.length - 1);

    list.innerHTML = scans.map((s) => {
      const when = s.saved_at ? new Date(s.saved_at * 1000).toLocaleString() : "?";
      const sm = s.summary || {};
      const bs = sm.by_severity || {};
      return `<div class="hist-row">
        <span class="dev-ip">${escapeHtml(s.target || "?")}</span>
        <span class="muted">${escapeHtml(s.profile || "")}</span>
        <span class="muted">${sm.hosts || 0} hosts · ${sm.open_ports || 0} ports · ${sm.cves || 0} CVE</span>
        ${bs.critical ? `<span class="pill sev-critical">${bs.critical}C</span>` : ""}
        ${bs.high ? `<span class="pill sev-high">${bs.high}H</span>` : ""}
        <span class="dev-first muted">${escapeHtml(when)}</span>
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

loadHistory();

/* ---------------------- Network panel + device grid (Fing-style) ---------------------- */

const TYPE_OPTIONS = [
  ["unknown", "❓ Unknown"], ["router", "🌐 Router / Gateway"],
  ["phone", "📱 Phone / Mobile"], ["computer", "🖥️ Computer"],
  ["laptop", "💻 Laptop"], ["tv", "📺 TV / Streaming"],
  ["speaker", "🔊 Smart speaker"], ["printer", "🖨️ Printer"],
  ["nas", "💾 NAS / Storage"], ["camera", "📷 Camera"],
  ["iot", "🔌 Smart home / IoT"], ["server", "🖧 Server"],
];

function loadNetinfo() {
  fetch("/api/netinfo").then((r) => r.json()).then((n) => {
    const set = (id, v) => { $(id).textContent = v || "—"; };
    set("#net-ssid", n.ssid);
    set("#net-ip", n.cidr || n.local_ip);
    set("#net-gw", n.gateway);
    set("#net-pub", n.public_ip);
    set("#net-isp", n.isp);
    set("#net-dns", (n.dns || []).join(", "));
  }).catch(() => {});
}

function loadDevices() {
  fetch("/api/devices").then((r) => r.json()).then((d) => {
    const devs = d.devices || [];
    const grid = $("#dev-grid");
    $("#dev-count").textContent = devs.length
      ? `${devs.filter((x) => x.online !== false).length} online · ${devs.length} total`
      : "";
    if (!devs.length) {
      grid.innerHTML = "";
      $("#dev-hint").classList.remove("hidden");
      return;
    }
    $("#dev-hint").classList.add("hidden");
    grid.innerHTML = devs.map(devCard).join("");
    grid.querySelectorAll(".dev-card").forEach((el) => {
      el.addEventListener("click", () => openDevice(el.dataset.key));
    });
  }).catch(() => {});
}

function devCard(d) {
  const online = d.online !== false;
  const sub = d.ip + (d.vendor && !d.custom_name && d.name !== d.vendor ? " · " + d.vendor : "");
  const nports = (d.open_ports || []).length;
  return `<div class="dev-card ${online ? "" : "off"}" data-key="${escapeHtml(d.key)}">
    <span class="dev-ico">${d.icon || "❓"}</span>
    <div class="dev-body">
      <div class="dev-name">${escapeHtml(d.name || d.ip)}</div>
      <div class="dev-sub">${escapeHtml(sub)}</div>
      <div class="dev-badges">
        <span class="dot ${online ? "on" : "off"}" title="${online ? "online" : "offline"}"></span>
        ${nports ? `<span class="pill count">${nports} ports</span>` : ""}
        <span class="pill count">${escapeHtml(d.type_label || "")}</span>
      </div>
    </div>
  </div>`;
}

const modal = $("#dev-modal");
let modalKey = null, modalIp = null;

$("#modal-close").addEventListener("click", closeModal);
modal.addEventListener("click", (e) => { if (e.target === modal) closeModal(); });
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && !modal.classList.contains("hidden")) closeModal();
});
function closeModal() { modal.classList.add("hidden"); modalKey = null; }

function openDevice(key) {
  fetch("/api/device/" + encodeURIComponent(key)).then((r) => r.json()).then((d) => {
    if (d.error) { alert(d.error); return; }
    modalKey = d.key; modalIp = d.ip;
    $("#md-icon").textContent = d.icon || "❓";
    $("#md-name").value = d.name || "";
    $("#md-sub").textContent = `${d.ip}${d.mac ? " · " + d.mac : ""}`;
    $("#md-notes").value = d.notes || "";
    $("#md-ping-out").textContent = "";

    $("#md-type").innerHTML = TYPE_OPTIONS.map(
      ([k, lbl]) => `<option value="${k}" ${k === d.type ? "selected" : ""}>${lbl}</option>`
    ).join("");

    const first = d.first_seen ? new Date(d.first_seen * 1000).toLocaleString() : "—";
    const last = d.last_seen ? new Date(d.last_seen * 1000).toLocaleString() : "—";
    $("#md-facts").innerHTML = `
      <div class="md-fact"><b>Manufacturer</b>${escapeHtml(d.vendor || "Unknown")}</div>
      <div class="md-fact"><b>Status</b>${d.online !== false ? "🟢 Online" : "⚪ Offline"}</div>
      <div class="md-fact"><b>First seen</b>${escapeHtml(first)}</div>
      <div class="md-fact"><b>Last seen</b>${escapeHtml(last)}</div>`;

    renderPorts(d.ports_detail || [], d.ports_scanned_ts);

    const evs = d.events || [];
    $("#md-events").innerHTML = evs.length
      ? "<h3 style='margin:12px 0 6px'>Recent activity</h3>" + evs.slice().reverse().map((e) =>
          `<div class="ev"><span class="muted">${new Date(e.ts * 1000).toLocaleString()}</span> — ${escapeHtml(e.type)} ${escapeHtml(e.detail || "")}</div>`
        ).join("")
      : "";

    modal.classList.remove("hidden");
  }).catch((err) => alert("Failed: " + err));
}

function renderPorts(ports, scannedTs) {
  const when = scannedTs
    ? ` <span class="muted" style="font-weight:400;font-size:12px">· scanned ${new Date(scannedTs * 1000).toLocaleString()}</span>`
    : "";
  $("#md-ports").innerHTML = ports.length
    ? `<h3 style='margin:6px 0'>Open ports${when}</h3>` + ports.map((p) => {
        const ver = [p.product, p.version].filter(Boolean).join(" ");
        const cves = (p.cves || []).length ? ` · ${p.cves.length} CVE` : "";
        return `<div class="port"><div class="port-head">
          <span class="port-num">${p.port}/${p.protocol}</span>
          <span class="port-svc">${escapeHtml(p.service || "")}</span>
          <span class="port-ver">${escapeHtml(ver)}</span>
          <span class="pill sev-${p.severity || "info"}" style="margin-left:auto">${p.severity || "info"}${cves}</span>
        </div>${findingsHtml(p)}${scriptHtml(p)}</div>`;
      }).join("")
    : `<p class='muted'>No open ports recorded${when}. Use <strong>Scan ports</strong> to check this device now.</p>`;
}

let devscanTimer = null;

$("#md-scan").addEventListener("click", () => {
  if (!modalKey) return;
  const btn = $("#md-scan");
  btn.disabled = true;
  $("#md-scan-out").textContent = "starting…";
  post("/api/device/" + encodeURIComponent(modalKey) + "/scan",
       { profile: "standard", cve: true, scripts: $("#md-scripts").checked })
    .then((d) => {
      if (d.error) { $("#md-scan-out").textContent = "⚠ " + d.error; btn.disabled = false; return; }
      pollDevscan(modalKey);
    });
});

function pollDevscan(key) {
  if (devscanTimer) clearInterval(devscanTimer);
  devscanTimer = setInterval(() => {
    fetch("/api/device/" + encodeURIComponent(key) + "/scan").then((r) => r.json()).then((s) => {
      if (s.running) {
        $("#md-scan-out").textContent = "scanning ports (top 1000)…";
        return;
      }
      clearInterval(devscanTimer);
      $("#md-scan").disabled = false;
      if (s.error) { $("#md-scan-out").textContent = "⚠ " + s.error; return; }
      const r = s.result || {};
      if (modalKey === key) {
        renderPorts(r.ports || [], r.ts ? r.ts : Date.now() / 1000);
        $("#md-scan-out").textContent = r.offline
          ? "host didn't respond"
          : `found ${(r.ports || []).length} open port(s)`;
      }
      loadDevices();  // refresh grid port counts
    }).catch(() => { clearInterval(devscanTimer); $("#md-scan").disabled = false; });
  }, 1500);
}

$("#md-save").addEventListener("click", () => {
  if (!modalKey) return;
  post("/api/device/" + encodeURIComponent(modalKey) + "/label", {
    name: $("#md-name").value,
    notes: $("#md-notes").value,
    type: $("#md-type").value,
  }).then(() => { closeModal(); loadDevices(); });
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

let discoverTimer = null;

$("#dev-rescan").addEventListener("click", () => {
  const btn = $("#dev-rescan");
  btn.disabled = true;
  $("#dev-count").textContent = "Discovering devices…";
  post("/api/discover", { target: $("#target").value }).then((d) => {
    if (d.error) { $("#dev-count").textContent = "⚠ " + d.error; btn.disabled = false; return; }
    pollDiscover();
  });
});

function pollDiscover() {
  if (discoverTimer) clearInterval(discoverTimer);
  discoverTimer = setInterval(() => {
    fetch("/api/discover/status").then((r) => r.json()).then((s) => {
      if (s.running) { $("#dev-count").textContent = "Discovering devices…"; return; }
      clearInterval(discoverTimer);
      $("#dev-rescan").disabled = false;
      if (s.error) { $("#dev-count").textContent = "⚠ " + s.error; return; }
      loadDevices();     // repaints grid + dev-count
      loadNetinfo();
    }).catch(() => { clearInterval(discoverTimer); $("#dev-rescan").disabled = false; });
  }, 1500);
}

loadNetinfo();
loadDevices();

/* ---------------------- Internet speed test ---------------------- */

let stTimer = null;

$("#st-run").addEventListener("click", () => {
  post("/api/speedtest/start", {}).then((d) => {
    if (d.error) { $("#st-status").textContent = "⚠ " + d.error; return; }
    $("#st-run").disabled = true;
    pollSpeedtest();
  });
});

function pollSpeedtest() {
  if (stTimer) clearInterval(stTimer);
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
        renderSpeedtest(s.result);
      }
    }).catch(() => { clearInterval(stTimer); $("#st-run").disabled = false; });
  }, 1000);
}

function renderSpeedtest(r) {
  if (!r) return;
  if (r.error) { $("#st-status").textContent = "⚠ " + r.error; return; }
  const fmt = (v) => (v === null || v === undefined ? "—" : v);
  $("#st-down").textContent = fmt(r.download_mbps);
  $("#st-up").textContent = fmt(r.upload_mbps);
  $("#st-lat").textContent = fmt(r.latency_ms);
  $("#st-jit").textContent = fmt(r.jitter_ms);
  $("#st-when").textContent = r.ts
    ? "last: " + new Date(r.ts * 1000).toLocaleString() + " · " + (r.server || "")
    : "";
}

// Show the last saved result on load (if any).
fetch("/api/speedtest/status").then((r) => r.json())
  .then((s) => { if (s.result) renderSpeedtest(s.result); }).catch(() => {});

// Poll monitor status every 5s and once on load.
refreshMonitor();
setInterval(refreshMonitor, 5000);
