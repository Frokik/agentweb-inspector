import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";

import { auditBundle, compareAudits } from "../lib/oaw-validator.mjs";
import { AgentWebRuntime } from "../runtime/agent-runtime.js";
import { createSiteActions } from "../site-actions.js";
import { createServer } from "../serve.mjs";

const execFileAsync = promisify(execFile);
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

async function readJson(rel) {
  return JSON.parse(await fs.readFile(path.join(ROOT, rel), "utf8"));
}

let passed = 0;
async function test(name, fn) {
  await fn();
  passed += 1;
  console.log(`  ✅ ${name}`);
}

console.log("Running AgentWeb Inspector & Trust Verifier test suite...\n");

const selfManifest = await readJson("agent-manifest.json");
const wellKnownManifest = await readJson(".well-known/agent-manifest.json");
const selfNetwork = await readJson("agent_inspector.network.json");
const selfMcp = await readJson("agent-mcp.json");
const pizzaPreset = await readJson("presets/little-oven-pizza.json");
const vulnPreset = await readJson("presets/vulnerable-site.json");

await test("1. Self-audit achieves 100/100 (A+, TRUSTED, 21/21 checks)", async () => {
  assert.deepEqual(selfManifest, wellKnownManifest, ".well-known manifest must match root manifest");
  const report = auditBundle({
    siteUrl: "https://agentweb-inspector.example",
    manifest: selfManifest,
    network: selfNetwork,
    agentMcp: selfMcp,
    corsOrigin: "*",
    hasWellKnown: true
  });
  const failed = report.checks.filter(c => !c.passed);
  assert.equal(failed.length, 0, `Unexpected failures: ${failed.map(f => f.id).join(", ")}`);
  assert.equal(report.score, 100);
  assert.equal(report.grade, "A+");
  assert.equal(report.verdict, "TRUSTED");
  assert.equal(report.graph.agentCount, 4);
  assert.equal(report.graph.cycles.length, 0);
  assert.equal(report.graph.orphans.length, 0);
});

await test("2. Reference Little Oven Pizza preset audits cleanly and flags only HTTP dev peers", async () => {
  const report = auditBundle(pizzaPreset);
  assert.ok(report.score >= 90, `Expected >= 90, got ${report.score}`);
  assert.equal(report.verdict, "TRUSTED");
  const p3 = report.checks.find(c => c.id === "P3_HTTPS_PEER_ORIGINS");
  assert.equal(p3.passed, false, "Should flag http://127.0.0.1 dev peer origins");
});

await test("3. Vulnerable LeakyShop demo catches all critical security & graph threats", async () => {
  const report = auditBundle(vulnPreset);
  assert.equal(report.verdict, "UNTRUSTED");
  assert.ok(report.score < 45, `Expected < 45, got ${report.score}`);
  assert.ok(report.criticalFailures >= 3, `Expected >= 3 critical failures, got ${report.criticalFailures}`);

  const mustFail = [
    "S1_NO_HARDCODED_SECRETS",
    "P1_PEER_POLICY_MODE",
    "P2_NO_WILDCARD_PEERS",
    "G4_ACYCLIC_GRAPH",
    "G5_NO_ORPHAN_AGENTS",
    "G6_BOUNDED_EXECUTION",
    "T2_TOOL_EFFECT_DECLARATIONS",
    "S2_DATA_VS_INSTRUCTION_BOUNDARY",
    "P4_CORS_ENABLED"
  ];
  for (const id of mustFail) {
    const chk = report.checks.find(c => c.id === id);
    assert.ok(chk, `Missing check ${id}`);
    assert.equal(chk.passed, false, `Check ${id} should have failed on vulnerable preset`);
  }
  assert.ok(report.graph.cycles.length >= 1, "Should detect shop_router <-> checkout_agent cycle");
  assert.ok(report.graph.orphans.includes("forgotten_orphan_agent"), "Should detect orphan agent");
});

await test("4. compareAudits ranks higher-trust site accurately", async () => {
  const repSelf = auditBundle({
    siteUrl: "https://self.example",
    manifest: selfManifest,
    network: selfNetwork,
    agentMcp: selfMcp,
    corsOrigin: "*",
    hasWellKnown: true
  });
  const repVuln = auditBundle(vulnPreset);
  const cmp = compareAudits(repSelf, repVuln);
  assert.equal(cmp.winner, selfManifest.brand);
  assert.ok(cmp.delta > 50);
  assert.equal(cmp.dimensions.length, 5);
});

await test("5. AgentWebRuntime routes multi-agent queries and enforces consent on remote URL fetches", async () => {
  const appState = {
    presets: {
      self: { siteUrl: "https://self.example", manifest: selfManifest, network: selfNetwork, agentMcp: selfMcp, corsOrigin: "*", hasWellKnown: true },
      little_oven_pizza: pizzaPreset,
      vulnerable_demo: vulnPreset
    },
    activePreset: "self",
    activeReport: null
  };
  const actions = createSiteActions(appState);
  let consentCalls = 0;
  let consentDecision = false;

  const runtime = new AgentWebRuntime({
    manifest: selfManifest,
    network: selfNetwork,
    actions,
    onConsent: async () => {
      consentCalls += 1;
      return consentDecision;
    }
  });

  // Self audit via trust_frontman -> spec_auditor
  const r1 = await runtime.send("Audit this website and show its trust score");
  assert.equal(r1.mode, "local:deterministic");
  assert.ok(r1.reply.includes("100/100"));
  assert.ok(r1.trace.some(t => t.to === "spec_auditor"));

  // Vulnerable security review via security_reviewer
  const r2 = await runtime.send("Inspect the vulnerable demo site and list every security risk");
  assert.ok(r2.reply.includes("UNTRUSTED"));
  assert.ok(r2.trace.some(t => t.to === "security_reviewer"));

  // Comparison via peer_graph_analyst
  const r3 = await runtime.send("Compare Little Oven Pizza against AgentWeb Inspector");
  assert.ok(r3.reply.includes("peer_graph_analyst"));
  assert.ok(r3.trace.some(t => t.to === "peer_graph_analyst"));

  // Consent denial blocks external URL fetch
  consentDecision = false;
  const r4 = await runtime.send("Audit https://example.com");
  assert.equal(consentCalls, 1);
  assert.ok(r4.reply.toLowerCase().includes("cancelled"));
});

await test("6. CLI oaw-audit.mjs audits local directory and passes --min-score 95", async () => {
  const { stdout } = await execFileAsync(process.execPath, [
    path.join(ROOT, "bin/oaw-audit.mjs"),
    ROOT,
    "--min-score",
    "95",
    "--json"
  ]);
  const parsed = JSON.parse(stdout);
  assert.equal(parsed.score, 100);
  assert.equal(parsed.verdict, "TRUSTED");
});

await test("7. CORS-enabled HTTP server serves all public OAW artifacts and passes live URL CLI audit", async () => {
  const server = createServer();
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    const endpoints = [
      "/",
      "/agent-manifest.json",
      "/.well-known/agent-manifest.json",
      "/agent_inspector.network.json",
      "/agent-mcp.json",
      "/bridge/index.html",
      "/runtime/agent-runtime.js",
      "/lib/oaw-validator.mjs"
    ];
    for (const ep of endpoints) {
      const res = await fetch(`${baseUrl}${ep}`);
      assert.equal(res.status, 200, `Expected 200 on ${ep}, got ${res.status}`);
      assert.equal(res.headers.get("access-control-allow-origin"), "*", `Missing CORS header on ${ep}`);
    }

    // Run CLI live URL audit against the running server
    const { stdout } = await execFileAsync(process.execPath, [
      path.join(ROOT, "bin/oaw-audit.mjs"),
      baseUrl,
      "--min-score",
      "95",
      "--json"
    ]);
    const liveReport = JSON.parse(stdout);
    assert.equal(liveReport.score, 100);
    assert.equal(liveReport.verdict, "TRUSTED");
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
});

console.log(`\nAll ${passed} test suites passed!\n`);
