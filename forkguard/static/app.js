// SPDX-License-Identifier: GPL-3.0-or-later
// forkguard dashboard: SVG ancestry tree, filters, inspector, live jobs. No dependencies.
"use strict";

const $ = (s) => document.querySelector(s);
const SVG = "http://www.w3.org/2000/svg";
const COL = 400, ROW = 52, R = 6;
const state = { root: null, graph: null, pos: new Map(), filter: "all", view: { x: 40, y: 40, k: 1 }, selected: null, lastFocus: null };

// DOM helpers: all GitHub-sourced text goes through textContent, never innerHTML.
function h(tag, attrs = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) if (v != null) k === "text" ? (el.textContent = v) : el.setAttribute(k, v);
  for (const c of kids.flat()) if (c != null) el.append(c);
  return el;
}
function s(tag, attrs = {}, parent) {
  const el = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs)) if (v != null) k === "text" ? (el.textContent = v) : el.setAttribute(k, v);
  if (parent) parent.append(el);
  return el;
}
async function api(path, opts) {
  const r = await fetch(path, opts);
  const body = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(body.error || `HTTP ${r.status}`);
  return body;
}
const pct = (x) => `${Math.round(x * 100)}%`;
const isHard = (n) => !n.root && n.type !== "fork";
const status = (n) => (n.root ? "up" : n.violation ? "bad" : n.type === "fork" ? "ok" : "warn");

// ---- data ----
async function loadRoots(prefer) {
  const { roots } = await api("/api/roots");
  const sel = $("#root");
  sel.replaceChildren(...roots.map((r) => h("option", { value: r, text: r })));
  const root = prefer && roots.includes(prefer) ? prefer : roots.includes(state.root) ? state.root : roots[0];
  $("#empty").hidden = roots.length > 0;
  if (root) { sel.value = root; await loadGraph(root); } else { render(); }
}
async function loadGraph(root) {
  state.root = root;
  state.graph = await api(`/api/graph?root=${encodeURIComponent(root)}`);
  layout();
  render();
  fit();
}

// Tidy horizontal tree: leaves take consecutive rows, parents sit at the mean of their children.
function layout() {
  const { nodes, edges } = state.graph;
  const kids = new Map(nodes.map((n) => [n.id, []]));
  const hasParent = new Set();
  for (const e of edges) if (!hasParent.has(e.target)) { kids.get(e.source)?.push(e.target); hasParent.add(e.target); }
  for (const list of kids.values()) list.sort();
  state.pos = new Map();
  let row = 0;
  const place = (id, depth) => {
    const c = kids.get(id) || [];
    const ys = c.map((k) => place(k, depth + 1));
    const y = ys.length ? (ys[0] + ys[ys.length - 1]) / 2 : row++ * ROW;
    state.pos.set(id, { x: depth * COL, y });
    return y;
  };
  place(state.graph.root, 0);
}

// ---- render ----
function render() {
  const edgesG = $("#edges"), nodesG = $("#nodes");
  edgesG.replaceChildren(); nodesG.replaceChildren();
  const g = state.graph;
  if (!g || !g.nodes.length) return counts();
  const byId = new Map(g.nodes.map((n) => [n.id, n])), widths = new Map();
  for (const n of g.nodes) {
    const p = state.pos.get(n.id);
    if (!p) continue;
    const label = `${n.id}${n.root ? ", upstream" : `, ${n.type}, ${n.score}% confidence${n.violation ? ", license violation" : ""}`}`;
    const grp = s("g", {
      class: `node${n.root ? " root" : ""}${visible(n) ? "" : " dim"}${state.selected === n.id ? " selected" : ""}`,
      transform: `translate(${p.x},${p.y})`, "data-id": n.id,
      tabindex: n.root ? null : "0", role: n.root ? null : "button", "aria-label": label,
    }, nodesG);
    s("rect", { class: "hit", x: -10, y: -14, width: 250, height: 30 }, grp);
    s("circle", { class: "ring", r: R + 3.5 }, grp);
    s("circle", { class: `dot dot-${status(n)}`, r: R }, grp);
    const name = n.id.length > 34 ? n.id.slice(0, 33) + "…" : n.id;
    s("text", { class: "name", x: R + 8, y: n.root ? 4 : 0, text: name }, grp);
    if (!n.root) {
      const bits = [n.type, `${n.score}%`, n.license || "no license", n.stars != null ? `★${n.stars}` : null];
      s("text", { class: "meta", x: R + 8, y: 13, text: bits.filter(Boolean).join(" · ") }, grp);
    }
    s("title", { text: n.description || n.id }, grp);
    widths.set(n.id, R + 8 + Math.max(...[...grp.querySelectorAll("text")].map((t) => t.getComputedTextLength())));
  }
  for (const e of g.edges) {
    const a = state.pos.get(e.source), b = state.pos.get(e.target), t = byId.get(e.target);
    if (!a || !b) continue;
    // Start past the parent's label so the edge never strikes through text.
    const x1 = a.x + (widths.get(e.source) || R) + 10, x2 = b.x - R - 4, mx = (x1 + x2) / 2;
    const inferred = e.type !== "fork";
    const grp = s("g", { class: visible(t) ? "" : "dim", "data-edge": e.target }, edgesG);
    s("path", { class: `edge${inferred ? " inferred" : ""}${t.violation ? " violation" : ""}`,
      d: `M${x1},${a.y} C${mx},${a.y} ${mx},${b.y} ${x2},${b.y}` }, grp);
    if (inferred) {
      const lbl = s("g", { class: "edge-label", transform: `translate(${x2 - 70},${b.y - 14})` }, grp);
      const text = `${e.score}% · ${e.type}`;
      const w = text.length * 6.4 + 10;
      s("rect", { x: -w / 2, y: -8, width: w, height: 16, rx: 3 }, lbl);
      s("text", { "text-anchor": "middle", y: 3.5, text }, lbl);
    }
  }
  applyView();
  counts();
}
function visible(n) {
  if (!n || n.root || state.filter === "all") return true;
  return state.filter === "hard" ? isHard(n) : n.violation;
}
function counts() {
  const ns = state.graph ? state.graph.nodes.filter((n) => !n.root) : [];
  const hard = ns.filter(isHard).length, viol = ns.filter((n) => n.violation).length;
  $("#c-all").textContent = ns.length;
  $("#c-hard").textContent = hard;
  $("#c-viol").textContent = viol;
  $("#summary").textContent = state.root ? `${state.root} · ${ns.length} derivatives · ${hard} unlinked · ${viol} violations` : "no data";
}

// ---- pan / zoom ----
const svgEl = $("#graph");
function applyView() { const { x, y, k } = state.view; $("#viewport").setAttribute("transform", `translate(${x},${y}) scale(${k})`); }
function zoomAt(px, py, factor) {
  const v = state.view, k = Math.min(3, Math.max(0.2, v.k * factor));
  v.x = px - (px - v.x) * (k / v.k); v.y = py - (py - v.y) * (k / v.k); v.k = k;
  applyView();
}
function fit() {
  const vp = $("#viewport");
  if (!state.graph || !state.graph.nodes.length) return;
  state.view = { x: 0, y: 0, k: 1 }; applyView();
  const b = vp.getBBox(), W = svgEl.clientWidth, H = svgEl.clientHeight, pad = 48;
  const k = Math.min(1.25, (W - pad * 2) / Math.max(b.width, 1), (H - pad * 2) / Math.max(b.height, 1));
  state.view = { k, x: (W - b.width * k) / 2 - b.x * k, y: (H - b.height * k) / 2 - b.y * k };
  applyView();
}
let drag = null;
svgEl.addEventListener("pointerdown", (e) => {
  if (e.target.closest(".node")) return;
  drag = { x: e.clientX - state.view.x, y: e.clientY - state.view.y };
  svgEl.setPointerCapture(e.pointerId); svgEl.classList.add("panning");
});
svgEl.addEventListener("pointermove", (e) => { if (drag) { state.view.x = e.clientX - drag.x; state.view.y = e.clientY - drag.y; applyView(); } });
svgEl.addEventListener("pointerup", () => { drag = null; svgEl.classList.remove("panning"); });
svgEl.addEventListener("wheel", (e) => {
  e.preventDefault();
  const r = svgEl.getBoundingClientRect();
  zoomAt(e.clientX - r.left, e.clientY - r.top, Math.exp(-e.deltaY * 0.0015));
}, { passive: false });
const center = () => [svgEl.clientWidth / 2, svgEl.clientHeight / 2];
$("#zoom-in").addEventListener("click", () => zoomAt(...center(), 1.25));
$("#zoom-out").addEventListener("click", () => zoomAt(...center(), 0.8));
$("#zoom-fit").addEventListener("click", fit);

// ---- selection / inspector ----
$("#nodes").addEventListener("click", (e) => { const n = e.target.closest(".node:not(.root)"); if (n) openInspector(n.dataset.id, n); });
$("#nodes").addEventListener("keydown", (e) => {
  const n = e.target.closest(".node:not(.root)");
  if (n && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); openInspector(n.dataset.id, n); }
});
document.addEventListener("keydown", (e) => { if (e.key === "Escape" && !$("#inspector").hidden) closeInspector(); });
$("#ins-close").addEventListener("click", closeInspector);

function closeInspector() {
  $("#inspector").hidden = true;
  const id = state.selected;
  state.selected = null;
  document.querySelectorAll(".node.selected").forEach((n) => n.classList.remove("selected"));
  // A re-render (filter, job reload) replaces node elements, so fall back to the node by id.
  const el = state.lastFocus?.isConnected ? state.lastFocus
    : [...document.querySelectorAll("#nodes .node")].find((n) => n.dataset.id === id);
  el?.focus();
}

async function openInspector(child, fromEl) {
  state.lastFocus = fromEl;
  state.selected = child;
  document.querySelectorAll(".node").forEach((n) => n.classList.toggle("selected", n.dataset.id === child));
  let d;
  try {
    d = await api(`/api/edge?root=${encodeURIComponent(state.root)}&child=${encodeURIComponent(child)}`);
  } catch (err) { return setJob(`inspector: ${err.message}`, true); }
  const ev = d.evidence, sc = ev.score || {}, errs = d.findings.filter((f) => f.severity === "error").length;
  const tagCls = d.violation ? "bad" : ev.type === "fork" ? "ok" : "warn";
  $("#ins-kicker").replaceChildren(
    h("span", { class: `tag ${tagCls}`, text: d.violation ? `${errs} violation${errs === 1 ? "" : "s"}` : "compliant" }),
    h("span", { class: "tag", text: ev.type }),
    h("span", { text: `parent ${d.parent}` }));
  $("#ins-title").replaceChildren(h("a", { href: `https://github.com/${d.child}`, target: "_blank", rel: "noopener noreferrer", text: d.child }));

  const bar = (label, v) => [h("span", { class: "label", text: label }),
    h("div", { class: "track" }, h("div", { class: "fill", style: null }, null)), h("span", { class: "val", text: pct(v || 0) })];
  const bars = h("div", { class: "bars" }, bar("Git graph", sc.graph), bar("Exact files", sc.exact), bar("Winnowing", sc.winnow), bar("Topology", sc.topology));
  bars.querySelectorAll(".fill").forEach((f, i) => { f.style.width = pct([sc.graph, sc.exact, sc.winnow, sc.topology][i] || 0); });

  const lic = ev.license || {};
  const sections = [
    h("section", {},
      h("h3", { text: "Ancestry confidence" }),
      h("div", { class: "big" }, String(d.score), h("small", { text: "/100" })),
      bars),
    h("section", {},
      h("h3", { text: "License" }),
      h("dl", { class: "kv" },
        h("dt", { text: "Upstream" }), h("dd", { text: lic.upstream || "none" }),
        h("dt", { text: "Fork" }), h("dd", { text: lic.fork || "none (missing)" })),
      licenseDiff(d.license_diff, lic)),
    h("section", {},
      h("h3", {}, "Findings", h("span", { class: "num", text: String(d.findings.length) })),
      d.findings.length
        ? h("ul", { class: "findings" }, d.findings.map((f) => h("li", {},
            h("i", { class: `dot ${f.severity === "error" ? "bad" : f.severity === "warning" ? "warn" : "info"}`, title: f.severity }),
            h("div", {}, h("span", { class: "kind", text: f.kind }), h("span", { class: "path", text: f.path })),
            h("div", { class: "detail", text: f.detail }))))
        : h("p", { class: "muted", text: "No license or attribution issues." })),
    h("section", {},
      h("h3", {}, "Matched files (SHA-256)", h("span", { class: "num", text: `${ev.matched.length} / ${ev.files?.upstream ?? "?"}` })),
      ev.matched.length
        ? h("table", { class: "files" },
            h("thead", {}, h("tr", {}, h("th", { text: "Upstream → fork path" }), h("th", { text: "sha256" }))),
            h("tbody", {}, ev.matched.map(([up, fk, sha]) => h("tr", {},
              h("td", { text: up === fk ? up : `${up} → ${fk}` }),
              h("td", { class: "sha", title: sha, text: sha.slice(0, 12) })))))
        : h("p", { class: "muted", text: "No byte-identical files; ancestry rests on normalized-token winnowing." })),
    noticeSection(d.notice),
  ];
  $("#ins-body").replaceChildren(...sections);
  $("#inspector").hidden = false;
  $("#ins-close").focus();
}

function licenseDiff(lines, lic) {
  if (!lic.fork_text) return h("p", { class: "muted", text: "No license file in the fork." });
  if (!lines.length) return h("p", { class: "muted", text: "License text identical to upstream." });
  return h("pre", { class: "diff", "aria-label": "License diff" }, lines.map((l) => h("span", {
    class: l.startsWith("@@") ? "hunk" : l.startsWith("+") && !l.startsWith("+++") ? "add" : l.startsWith("-") && !l.startsWith("---") ? "del" : null,
    text: l + "\n" })));
}

function noticeSection(text) {
  const ta = h("textarea", { class: "notice", readonly: "", id: "notice-text", "aria-label": "Compliance notice" });
  ta.value = text;
  const msg = h("span", { class: "muted", role: "status", "aria-live": "polite" });
  const btn = h("button", { type: "button", id: "copy-notice", text: "Copy notice" });
  btn.addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(ta.value); }
    catch { ta.select(); document.execCommand("copy"); }  // clipboard API needs a secure context in some browsers
    msg.textContent = "Copied to clipboard";
    setTimeout(() => (msg.textContent = ""), 2500);
  });
  return h("section", {}, h("h3", { text: "Compliance notice" }), ta, h("div", { class: "copy-row" }, btn, msg));
}

// ---- filters ----
document.querySelectorAll(".pill").forEach((b) => b.addEventListener("click", () => {
  state.filter = b.dataset.filter;
  document.querySelectorAll(".pill").forEach((p) => p.setAttribute("aria-pressed", String(p === b)));
  render();
}));
$("#root").addEventListener("change", (e) => { closeInspector(); loadGraph(e.target.value); });

// ---- jobs ----
function setJob(text, failed = false) { const j = $("#job"); j.textContent = text; j.classList.toggle("failed", failed); }
async function startJob(payload, form) {
  const btn = form.querySelector("button");
  btn.disabled = true;
  try {
    let job = await api("/api/jobs", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) });
    setJob(`${job.kind} #${job.id} running…`);
    while (job.status === "running") {
      await new Promise((r) => setTimeout(r, 1000));
      job = await api(`/api/jobs/${job.id}`);
      const last = job.log[job.log.length - 1];
      setJob(`${job.kind} #${job.id} ${job.status}${last ? ` · ${last.split("\n")[0]}` : ""}`, job.status === "failed");
    }
    if (job.status === "done") await loadRoots(payload.repo || payload.upstream);
  } catch (err) {
    setJob(err.message, true);
  } finally { btn.disabled = false; }
}
$("#scan-form").addEventListener("submit", (e) => { e.preventDefault(); startJob({ kind: "scan", repo: $("#scan-repo").value.trim() }, e.target); });
$("#trace-form").addEventListener("submit", (e) => {
  e.preventDefault();
  startJob({ kind: "trace", upstream: $("#trace-up").value.trim(), suspect: $("#trace-suspect").value.trim() }, e.target);
});

window.addEventListener("resize", () => { if (state.graph) fit(); });
loadRoots().catch((err) => setJob(err.message, true));
