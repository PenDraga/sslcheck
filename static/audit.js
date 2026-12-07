// TLS-Check – Audit-Protokoll: wer hat was wann geprüft (nur mit Login)
"use strict";

const $ = id => document.getElementById(id);
const esc = s => String(s ?? "").replace(/[&<>"']/g, c =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

let rows = [], days = 7, kind = "all", retention = 30;
const LIMITS = ["geo", "rl_ip", "rl_target", "rl_ports", "busy"];

// ---------------------------------------------------------------- Laden
async function load() {
  $("csv").href = `/api/audit?days=${days}&format=csv`;
  const res = await fetch(`/api/audit?days=${days}`, { credentials: "same-origin" });
  if (res.status === 401) { location.href = "/login?e=expired"; return; }
  const data = await res.json();
  rows = data.rows || [];
  retention = data.retention_days;
  render();
}

// ---------------------------------------------------------------- Darstellung
function resultTag(r) {
  const cls = { ok: "ok", cached: "i", blocked: "w", error: "p", bad: "p", locked: "p" }[r.result]
    || (LIMITS.includes(r.result) ? "w" : "i");
  const key = r.event === "login" && r.result === "ok" ? "audit.r.loginok" : "audit.r." + r.result;
  return `<span class="tag ${cls}">${esc(t(key))}</span>`;
}

function what(r) {
  if (r.event !== "check") return `<span class="dim">${esc(t("audit.e." + r.event))}</span>`;
  const target = r.host + (r.port && r.port !== 443 ? ":" + r.port : "");
  return `<span class="mono">${esc(target)}</span>` +
    (r.opts ? ` <span class="dim">· ${esc(r.opts)}</span>` : "");
}

function when(ts) {
  const d = new Date(ts);
  return isNaN(d) ? ts : d.toLocaleString(LANG === "en" ? "en-GB" : "de-CH",
    { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function visible() {
  const q = $("q").value.trim().toLowerCase();
  return rows.filter(r =>
    (kind === "all" || (kind === "check" && r.event === "check") ||
     (kind === "limit" && LIMITS.includes(r.result)) ||
     (kind === "login" && r.event !== "check")) &&
    (!q || [r.ip, r.cc, r.host, r.result, r.grade, r.user].some(v => String(v ?? "").toLowerCase().includes(q))));
}

function render() {
  $("retention").textContent = t("audit.lead").replace("{d}", retention);
  const checks = rows.filter(r => r.event === "check");
  const stat = (n, key) => `<div class="astat"><b>${n}</b><span>${esc(t(key))}</span></div>`;
  $("stats").innerHTML =
    stat(checks.length, "audit.s.checks") +
    stat(new Set(checks.map(r => r.ip)).size, "audit.s.ips") +
    stat(new Set(checks.map(r => r.host)).size, "audit.s.hosts") +
    stat(checks.filter(r => r.result === "cached").length, "audit.s.cached") +
    stat(checks.filter(r => LIMITS.includes(r.result)).length, "audit.s.limited") +
    stat(rows.filter(r => r.event === "login" && r.result !== "ok").length, "audit.s.badlogin");

  const list = visible();
  $("empty").classList.toggle("hide", list.length > 0);
  $("tab").innerHTML = !list.length ? "" :
    `<tr><th>${esc(t("audit.c.when"))}</th><th>${esc(t("audit.c.who"))}</th><th>${esc(t("audit.c.what"))}</th><th>${esc(t("audit.c.result"))}</th><th>${esc(t("audit.c.grade"))}</th></tr>` +
    list.map(r => `<tr>
      <td class="nowrap">${esc(when(r.ts))}</td>
      <td><span class="mono">${esc(r.ip)}</span>${"cc" in r ? ` <span class="cc">${esc(r.cc || t("audit.abroad"))}</span>` : ""}${r.user ? ` <span class="tag ${r.user === "login" ? "ok" : "i"}">${esc(t("audit.u." + r.user))}</span>` : ""}</td>
      <td>${what(r)}</td>
      <td>${resultTag(r)}${r.dur != null ? ` <span class="dim">${esc(r.dur)} s</span>` : ""}</td>
      <td><b>${esc(r.grade || "")}</b></td></tr>`).join("");
}

// ---------------------------------------------------------------- Bedienung
function segment(id, attr, set) {
  $(id).addEventListener("click", ev => {
    const b = ev.target.closest("button");
    if (!b) return;
    [...$(id).children].forEach(x => x.classList.toggle("on", x === b));
    set(b.dataset[attr]);
  });
}
segment("days", "days", v => { days = +v; load(); });
segment("kind", "kind", v => { kind = v; render(); });
$("q").addEventListener("input", render);
document.addEventListener("langchange", render);
load();
