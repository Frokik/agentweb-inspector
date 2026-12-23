/**
 * Registers website_* page actions shared between the UI and AgentWebRuntime.
 */
import { auditBundle, compareAudits } from "./lib/oaw-validator.mjs";

export function createSiteActions(appState, onReportUpdated) {
  async function loadPresetByName(presetName) {
    const key = presetName || "self";
    if (!appState.presets[key]) {
      return { ok: false, reason: `Unknown preset "${key}". Available: self, little_oven_pizza, vulnerable_demo.` };
    }
    const bundle = appState.presets[key];
    const report = auditBundle(bundle);
    appState.activePreset = key;
    appState.activeReport = report;
    if (typeof onReportUpdated === "function") onReportUpdated(report);
    return { ok: true, preset: key, report };
  }

  async function auditRemoteUrl(url) {
    const clean = String(url || "").trim().replace(/\/+$/, "");
    if (!/^https?:\/\//i.test(clean)) {
      return { ok: false, reason: "URL must start with http:// or https://" };
    }
    try {
      const mRes = await fetch(`${clean}/agent-manifest.json`);
      const wkRes = await fetch(`${clean}/.well-known/agent-manifest.json`).catch(() => null);
      const mcpRes = await fetch(`${clean}/agent-mcp.json`).catch(() => null);

      const manifest = mRes.ok ? await mRes.json() : (wkRes?.ok ? await wkRes.json() : null);
      if (!manifest) {
        return { ok: false, reason: `Could not fetch agent-manifest.json (HTTP ${mRes.status}).` };
      }

      let network = null;
      const hoconRel = manifest?.networks?.[0]?.hocon;
      if (hoconRel) {
        const netUrl = new URL(hoconRel, `${clean}/`).toString();
        const nRes = await fetch(netUrl).catch(() => null);
        if (nRes?.ok) network = await nRes.json();
      }

      const agentMcp = mcpRes?.ok ? await mcpRes.json() : null;
      const corsOrigin = mRes.headers.get("access-control-allow-origin") || "*";
      const report = auditBundle({
        siteUrl: clean,
        manifest,
        network,
        agentMcp,
        corsOrigin,
        hasWellKnown: Boolean(wkRes?.ok)
      });
      appState.activePreset = "custom_url";
      appState.activeReport = report;
      if (typeof onReportUpdated === "function") onReportUpdated(report);
      return { ok: true, report };
    } catch (err) {
      return { ok: false, reason: `Fetch failed (likely CORS blocked or unreachable): ${err?.message || err}` };
    }
  }

  return {
    website_get_inspector_state: async () => ({
      ok: true,
      activePreset: appState.activePreset,
      availablePresets: Object.keys(appState.presets),
      activeReport: appState.activeReport
    }),
    website_load_preset: async ({ preset }) => loadPresetByName(preset),
    website_audit_url: async ({ url }) => auditRemoteUrl(url),
    website_compare_presets: async ({ presetA = "self", presetB = "little_oven_pizza" }) => {
      const a = appState.presets[presetA];
      const b = appState.presets[presetB];
      if (!a || !b) return { ok: false, reason: "Invalid preset name for comparison." };
      const repA = auditBundle(a);
      const repB = auditBundle(b);
      return { ok: true, comparison: compareAudits(repA, repB) };
    },
    website_export_badge: async () => {
      if (!appState.activeReport) return { ok: false, reason: "No active audit report." };
      return {
        ok: true,
        badge: appState.activeReport.badge,
        markdownReport: appState.activeReport.markdownReport
      };
    }
  };
}
