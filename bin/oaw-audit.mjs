#!/usr/bin/env node
/**
 * oaw-audit CLI — Validate any local Open Agentic Website directory or live HTTPS URL.
 * Usage:
 *   node bin/oaw-audit.mjs <directory-or-url> [--json] [--min-score 80]
 */
import fs from "node:fs/promises";
import path from "node:path";
import { auditBundle } from "../lib/oaw-validator.mjs";

function parseArgs(argv) {
  const args = { target: ".", json: false, minScore: 0 };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--json") args.json = true;
    else if (a === "--min-score" && argv[i + 1]) {
      args.minScore = Number(argv[++i]) || 0;
    } else if (!a.startsWith("-")) {
      args.target = a;
    }
  }
  return args;
}

async function readJsonIfExists(filePath) {
  try {
    const raw = await fs.readFile(filePath, "utf8");
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

async function auditLocalDir(dirPath) {
  const absDir = path.resolve(dirPath);
  const manifest = await readJsonIfExists(path.join(absDir, "agent-manifest.json"));
  const wellKnown = await readJsonIfExists(path.join(absDir, ".well-known", "agent-manifest.json"));
  const agentMcp = await readJsonIfExists(path.join(absDir, "agent-mcp.json"));
  const hoconRel = manifest?.networks?.[0]?.hocon;
  const network = hoconRel ? await readJsonIfExists(path.resolve(absDir, hoconRel)) : null;

  return auditBundle({
    siteUrl: `file://${absDir}`,
    manifest,
    network,
    agentMcp,
    corsOrigin: "*",
    hasWellKnown: Boolean(wellKnown)
  });
}

async function fetchJsonSafe(url) {
  try {
    const res = await fetch(url);
    if (!res.ok) return { ok: false, data: null, cors: res.headers.get("access-control-allow-origin") };
    const data = await res.json();
    return { ok: true, data, cors: res.headers.get("access-control-allow-origin") };
  } catch {
    return { ok: false, data: null, cors: null };
  }
}

async function auditRemoteUrl(baseUrl) {
  const cleanBase = baseUrl.replace(/\/+$/, "");
  const [mRes, wkRes, mcpRes] = await Promise.all([
    fetchJsonSafe(`${cleanBase}/agent-manifest.json`),
    fetchJsonSafe(`${cleanBase}/.well-known/agent-manifest.json`),
    fetchJsonSafe(`${cleanBase}/agent-mcp.json`)
  ]);
  const manifest = mRes.data || wkRes.data;
  let network = null;
  const hoconRel = manifest?.networks?.[0]?.hocon;
  if (hoconRel) {
    const netUrl = new URL(hoconRel, `${cleanBase}/`).toString();
    const nRes = await fetchJsonSafe(netUrl);
    network = nRes.data;
  }
  return auditBundle({
    siteUrl: cleanBase,
    manifest,
    network,
    agentMcp: mcpRes.data,
    corsOrigin: mRes.cors || wkRes.cors || "",
    hasWellKnown: wkRes.ok
  });
}

const args = parseArgs(process.argv.slice(2));
const isUrl = /^https?:\/\//i.test(args.target);
const report = isUrl ? await auditRemoteUrl(args.target) : await auditLocalDir(args.target);

if (args.json) {
  console.log(JSON.stringify(report, null, 2));
} else {
  console.log(report.markdownReport);
}

if (report.score < args.minScore) {
  console.error(`\nFAILED: Trust score ${report.score} is below --min-score ${args.minScore}.`);
  process.exit(1);
}
