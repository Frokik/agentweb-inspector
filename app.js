import { auditBundle } from "./lib/oaw-validator.mjs";
import { AgentWebRuntime } from "./runtime/agent-runtime.js";
import { createSiteActions } from "./site-actions.js";

const $ = (id) => document.getElementById(id);

const appState = {
  presets: {},
  activePreset: "self",
  activeReport: null,
  checkFilter: "all"
};

let runtime = null;

function showStatus(msg) {
  const el = $("statusBanner");
  el.textContent = msg;
  el.classList.remove("hidden");
  setTimeout(() => el.classList.add("hidden"), 5000);
}

function askVisitorConsent({ tool, description, args }) {
  return new Promise((resolve) => {
    $("consentDesc").textContent = `Agent wants to run "${tool}": ${description}`;
    $("consentArgs").textContent = JSON.stringify(args, null, 2);
    $("consentModal").classList.remove("hidden");

    const cleanup = (decision) => {
      $("consentModal").classList.add("hidden");
      $("consentAllowBtn").onclick = null;
      $("consentDenyBtn").onclick = null;
      resolve(decision);
    };
    $("consentAllowBtn").onclick = () => cleanup(true);
    $("consentDenyBtn").onclick = () => cleanup(false);
  });
}

function renderTopology(graph) {
  const svg = $("topologySvg");
  svg.innerHTML = "";
  const ns = "http://www.w3.org/2000/svg";
  const addEl = (tag, attrs, parent = svg) => {
    const el = document.createElementNS(ns, tag);
    for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, String(v));
    parent.appendChild(el);
    return el;
  };

  const groups = {
    front_man: graph.nodes.filter(n => n.kind === "front_man"),
    agent: graph.nodes.filter(n => n.kind === "agent"),
    website_tool: graph.nodes.filter(n => n.kind === "website_tool"),
    peer: graph.nodes.filter(n => n.kind === "peer" || n.kind === "missing_ref")
  };

  const positions = new Map();
  const cols = [
    { x: 95, items: groups.front_man },
    { x: 265, items: groups.agent },
    { x: 455, items: [...groups.website_tool, ...groups.peer] }
  ];

  for (const col of cols) {
    const count = col.items.length || 1;
    const step = 280 / (count + 1);
    col.items.forEach((node, idx) => {
      positions.set(node.id, { x: col.x, y: 15 + step * (idx + 1) });
    });
  }

  const cycleNodes = new Set(graph.cycles.flat());
  const orphanNodes = new Set(graph.orphans);

  // Draw edges
  for (const e of graph.edges) {
    const p1 = positions.get(e.from);
    const p2 = positions.get(e.to);
    if (!p1 || !p2) continue;
    const isErr = e.kind === "missing_ref" || (cycleNodes.has(e.from) && cycleNodes.has(e.to));
    addEl("line", {
      x1: p1.x, y1: p1.y, x2: p2.x, y2: p2.y,
      stroke: isErr ? "#ef4444" : "#3b4f7a",
      "stroke-width": isErr ? 2.2 : 1.4,
      "stroke-dasharray": e.kind === "peer" ? "4 3" : ""
    });
  }

  const colorMap = {
    front_man: "#6366f1",
    agent: "#10b981",
    website_tool: "#06b6d4",
    peer: "#f59e0b",
    missing_ref: "#ef4444"
  };

  // Draw nodes
  for (const node of graph.nodes) {
    const pos = positions.get(node.id);
    if (!pos) continue;
    const isBad = node.kind === "missing_ref" || cycleNodes.has(node.id) || orphanNodes.has(node.id);
    const fill = isBad ? "#ef4444" : (colorMap[node.kind] || "#64748b");

    addEl("circle", { cx: pos.x, cy: pos.y, r: node.kind === "front_man" ? 13 : 9, fill, stroke: "#0b1020", "stroke-width": 2 });
    const label = addEl("text", {
      x: pos.x, y: pos.y + 22, "text-anchor": "middle",
      fill: "#e6edf7", "font-size": "10", "font-family": "ui-monospace, monospace"
    });
    label.textContent = node.id.length > 26 ? node.id.slice(0, 24) + "…" : node.id;
  }

  $("graphMeta").textContent = `${graph.agentCount} agents • ${graph.edges.length} edges • ${graph.cycles.length} cycles • ${graph.orphans.length} orphans`;
}

function renderChecks(report) {
  const container = $("checksTable");
  container.innerHTML = "";
  const list = report.checks.filter(c => {
    if (appState.checkFilter === "failed") return !c.passed;
    if (appState.checkFilter === "passed") return c.passed;
    return true;
  });

  $("checkCount").textContent = `${report.passedCount}/${report.totalChecks} passed`;

  for (const c of list) {
    const row = document.createElement("div");
    row.className = `check-row ${c.passed ? "passed" : "failed"}`;
    row.innerHTML = `
      <div>${c.passed ? "✅" : "❌"}</div>
      <div class="mono">${c.id}</div>
      <div><span class="sev sev-${c.severity}">${c.severity}</span></div>
      <div>
        <div>${c.message} <span class="muted">(${c.weight} pts)</span></div>
        ${!c.passed && c.remediation ? `<div class="remediation">Fix: ${c.remediation}</div>` : ""}
      </div>
    `;
    container.appendChild(row);
  }
}

function renderReport(report) {
  $("targetBrand").textContent = report.brand;
  $("targetUrl").textContent = report.siteUrl;
  $("scoreNumber").textContent = `${report.score}/100 (${report.grade})`;

  const vp = $("verdictPill");
  vp.textContent = report.verdict;
  vp.className = `verdict-pill verdict-${report.verdict}`;

  const dims = $("dimensionsList");
  dims.innerHTML = "";
  for (const d of report.dimensions) {
    const pct = d.max > 0 ? Math.round((d.score / d.max) * 100) : 0;
    const row = document.createElement("div");
    row.className = "dim-row";
    row.innerHTML = `
      <div class="dim-meta"><span>${d.name}</span><span class="mono">${d.score}/${d.max} (${pct}%)</span></div>
      <div class="bar-track"><div class="bar-fill" style="width:${pct}%"></div></div>
    `;
    dims.appendChild(row);
  }

  renderTopology(report.graph);
  renderChecks(report);
}

function appendChat(role, text) {
  const el = document.createElement("div");
  el.className = `msg msg-${role}`;
  el.textContent = text;
  $("chatLog").appendChild(el);
  $("chatLog").scrollTop = $("chatLog").scrollHeight;
}

function appendTrace(step) {
  const el = document.createElement("div");
  el.className = "trace-item";
  const detail = step.to ? `-> ${step.to} (${step.reason})`
    : step.tool ? `tool: ${step.tool}`
    : step.message ? `"${step.message.slice(0, 60)}"`
    : step.provider ? `BYOK ${step.provider} / ${step.model}`
    : "";
  el.textContent = `[${step.agent}] ${step.type} ${detail}`;
  $("traceLog").appendChild(el);
  $("traceLog").scrollTop = $("traceLog").scrollHeight;
}

async function init() {
  const [selfManifest, selfNetwork, selfMcp, pizzaPreset, vulnPreset] = await Promise.all([
    fetch("./agent-manifest.json").then(r => r.json()),
    fetch("./agent_inspector.network.json").then(r => r.json()),
    fetch("./agent-mcp.json").then(r => r.json()),
    fetch("./presets/little-oven-pizza.json").then(r => r.json()),
    fetch("./presets/vulnerable-site.json").then(r => r.json())
  ]);

  appState.presets = {
    self: {
      siteUrl: window.location.origin,
      manifest: selfManifest,
      network: selfNetwork,
      agentMcp: selfMcp,
      corsOrigin: "*",
      hasWellKnown: true
    },
    little_oven_pizza: pizzaPreset,
    vulnerable_demo: vulnPreset
  };

  const actions = createSiteActions(appState, renderReport);
  runtime = new AgentWebRuntime({
    manifest: selfManifest,
    network: selfNetwork,
    actions,
    onConsent: askVisitorConsent,
    onTrace: appendTrace
  });

  // Restore saved BYOK settings from browser localStorage
  try {
    const saved = JSON.parse(localStorage.getItem("oaw_inspector_byok") || "null");
    if (saved) {
      $("providerSelect").value = saved.provider || "local";
      $("modelInput").value = saved.model || "alibaba/qwen3.8-flash";
      $("apiKeyInput").value = saved.apiKey || "";
      applyByokSettings();
    }
  } catch {}

  // Load initial self-audit
  await actions.website_load_preset({ preset: "self" });
  appendChat("bot", "Welcome to AgentWeb Inspector & Trust Verifier! I am trust_frontman running directly in your browser. Click a preset, paste any Open Agentic Website URL, or ask me to audit, compare, or export a Trust Badge.");

  // Wire preset buttons
  document.querySelectorAll("[data-preset]").forEach(btn => {
    btn.onclick = async () => {
      document.querySelectorAll("[data-preset]").forEach(b => b.classList.remove("active"));
      btn.classList.add("active");
      await actions.website_load_preset({ preset: btn.dataset.preset });
    };
  });

  // Wire check filter buttons
  document.querySelectorAll("[data-filter]").forEach(btn => {
    btn.onclick = () => {
      document.querySelectorAll("[data-filter]").forEach(b => b.classList.remove("active"));
      btn.classList.add("active");
      appState.checkFilter = btn.dataset.filter;
      if (appState.activeReport) renderChecks(appState.activeReport);
    };
  });

  // Wire live URL audit
  $("auditUrlBtn").onclick = async () => {
    const url = $("urlInput").value.trim();
    if (!url) return showStatus("Enter a valid http:// or https:// URL first.");
    const ok = await askVisitorConsent({
      tool: "website_audit_url",
      description: "Fetch remote agent-manifest.json and network.json over CORS.",
      args: { url }
    });
    if (!ok) return showStatus("Fetch cancelled by visitor.");
    const res = await actions.website_audit_url({ url });
    if (!res.ok) showStatus(res.reason);
    else showStatus(`Audited ${url} -> ${res.report.score}/100 (${res.report.verdict})`);
  };

  // Wire Paste JSON panel
  $("togglePasteBtn").onclick = () => $("pastePanel").classList.toggle("hidden");
  $("runPasteBtn").onclick = () => {
    try {
      const m = JSON.parse($("pasteManifest").value || "{}");
      const n = JSON.parse($("pasteNetwork").value || "{}");
      const report = auditBundle({ siteUrl: "pasted://custom-bundle", manifest: m, network: n, corsOrigin: "*", hasWellKnown: true });
      appState.activePreset = "custom_json";
      appState.activeReport = report;
      renderReport(report);
      showStatus(`Audited custom JSON -> ${report.score}/100 (${report.verdict})`);
    } catch (err) {
      showStatus(`Invalid JSON: ${err.message}`);
    }
  };

  // Wire export buttons
  $("copyBadgeBtn").onclick = async () => {
    if (!appState.activeReport) return;
    await navigator.clipboard?.writeText(JSON.stringify(appState.activeReport.badge, null, 2));
    showStatus("Copied Trust Attestation Badge JSON to clipboard!");
  };
  $("downloadMdBtn").onclick = () => {
    if (!appState.activeReport) return;
    const blob = new Blob([appState.activeReport.markdownReport], { type: "text/markdown" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `oaw-audit-${appState.activeReport.badge.network}.md`;
    a.click();
  };

  // Wire BYOK panel
  const providerUrls = {
    local: "local://deterministic",
    otari: "https://api.otari.ai/api/v1",
    openrouter: "https://openrouter.ai/api/v1",
    openai: "https://api.openai.com/v1",
    ollama: "http://localhost:11434/v1"
  };

  function applyByokSettings() {
    const provider = $("providerSelect").value;
    const model = $("modelInput").value.trim() || "alibaba/qwen3.8-flash";
    const apiKey = $("apiKeyInput").value.trim();
    runtime.configureLLM({ provider, baseUrl: providerUrls[provider], model, apiKey });
    $("byokStatus").textContent = provider === "local"
      ? "Mode: Local Deterministic (€0)"
      : `Mode: BYOK (${provider} / ${model})`;
    localStorage.setItem("oaw_inspector_byok", JSON.stringify({ provider, model, apiKey }));
  }

  $("toggleByokBtn").onclick = () => $("byokPanel").classList.toggle("hidden");
  $("saveByokBtn").onclick = () => {
    applyByokSettings();
    showStatus("Saved AI model settings in browser localStorage.");
  };

  // Wire chat
  async function handleChat(text) {
    if (!text.trim()) return;
    appendChat("user", text);
    const res = await runtime.send(text);
    appendChat("bot", res.reply);
  }

  $("chatForm").onsubmit = async (e) => {
    e.preventDefault();
    const val = $("chatInput").value;
    $("chatInput").value = "";
    await handleChat(val);
  };
  document.querySelectorAll(".query-chip").forEach(btn => {
    btn.onclick = () => handleChat(btn.textContent);
  });
}

init();
