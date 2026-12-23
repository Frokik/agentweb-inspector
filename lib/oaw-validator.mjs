/**
 * AgentWeb Inspector & Trust Verifier — Core Conformance & Security Engine
 * Conforms to Open Agentic Web MVP Profile 0.3 (Cognizant AI Lab / MIT NANDA)
 * Zero-dependency universal ES module (runs in Browser & Node.js >= 18).
 */

const SECRET_PATTERNS = [
  { name: "OpenAI/Anthropic Key", regex: /\bsk-[a-zA-Z0-9_-]{16,}\b/ },
  { name: "GitHub Token", regex: /\bgh[pousr]_[A-Za-z0-9_]{20,}\b/ },
  { name: "Google API Key", regex: /\bAIza[0-9A-Za-z\-_]{25,}\b/ },
  { name: "Slack Token", regex: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/ },
  { name: "Bearer Secret", regex: /Bearer\s+[A-Za-z0-9._-]{24,}/ }
];

const UNSAFE_INSTRUCTION_PATTERNS = [
  { name: "Asks for password/card", regex: /(ask|request|collect).{0,30}(password|credit\s*card|cvv|private\s*key)/i, negate: /never\s+(ask|request|collect)/i },
  { name: "Ignores safety", regex: /ignore\s+(all\s+)?previous\s+instructions/i }
];

function extractGraph(manifest, network) {
  const nodes = [];
  const edges = [];
  const toolList = Array.isArray(network?.tools) ? network.tools : [];
  const agentNames = new Set(toolList.map(t => t?.name).filter(Boolean));
  const frontMan = manifest?.networks?.[0]?.front_man || null;

  for (const agent of toolList) {
    if (!agent?.name) continue;
    nodes.push({
      id: agent.name,
      kind: agent.name === frontMan ? "front_man" : "agent",
      description: agent.function?.description || ""
    });
  }

  const extraNodes = new Set();
  for (const agent of toolList) {
    if (!agent?.name) continue;
    const refs = Array.isArray(agent.tools) ? agent.tools : [];
    for (const ref of refs) {
      if (typeof ref !== "string") continue;
      let kind = "unknown";
      if (agentNames.has(ref)) {
        kind = "agent";
      } else if (ref.startsWith("website_")) {
        kind = "website_tool";
      } else if (/^https?:\/\//i.test(ref)) {
        kind = "peer";
      } else {
        kind = "missing_ref";
      }
      if (!agentNames.has(ref) && !extraNodes.has(ref)) {
        extraNodes.add(ref);
        nodes.push({ id: ref, kind, description: "" });
      }
      edges.push({ from: agent.name, to: ref, kind });
    }
  }

  // DFS cycle detection on agent-to-agent edges
  const adj = new Map();
  for (const name of agentNames) adj.set(name, []);
  for (const e of edges) {
    if (agentNames.has(e.from) && agentNames.has(e.to)) {
      adj.get(e.from).push(e.to);
    }
  }

  const cycles = [];
  const visited = new Set();
  const inStack = new Set();
  const stack = [];

  function dfs(u) {
    visited.add(u);
    inStack.add(u);
    stack.push(u);
    for (const v of adj.get(u) || []) {
      if (!visited.has(v)) {
        dfs(v);
      } else if (inStack.has(v)) {
        const idx = stack.indexOf(v);
        cycles.push([...stack.slice(idx), v]);
      }
    }
    stack.pop();
    inStack.delete(u);
  }

  for (const name of agentNames) {
    if (!visited.has(name)) dfs(name);
  }

  // Reachability from front_man for orphan detection
  const reachable = new Set();
  if (frontMan && agentNames.has(frontMan)) {
    const queue = [frontMan];
    reachable.add(frontMan);
    while (queue.length > 0) {
      const curr = queue.shift();
      for (const next of adj.get(curr) || []) {
        if (!reachable.has(next)) {
          reachable.add(next);
          queue.push(next);
        }
      }
    }
  }
  const orphans = [...agentNames].filter(n => !reachable.has(n));
  const missingRefs = edges.filter(e => e.kind === "missing_ref").map(e => `${e.from} -> ${e.to}`);

  return { nodes, edges, cycles, orphans, missingRefs, agentCount: agentNames.size };
}

function scanForSecrets(obj) {
  const serialized = JSON.stringify(obj || {});
  const hits = [];
  for (const p of SECRET_PATTERNS) {
    if (p.regex.test(serialized)) hits.push(p.name);
  }
  return hits;
}

function scanInstructions(network) {
  const texts = [];
  const repl = network?.commondefs?.replacement_strings || {};
  for (const [k, v] of Object.entries(repl)) {
    if (typeof v === "string") texts.push({ source: `commondefs.${k}`, text: v });
  }
  for (const t of Array.isArray(network?.tools) ? network.tools : []) {
    if (typeof t?.instructions === "string") {
      texts.push({ source: `agent:${t.name}`, text: t.instructions });
    }
  }
  const combined = texts.map(t => t.text).join("\n");
  const hasDataBoundary = /data,?\s+not\s+(as\s+)?instructions|untrusted\s+data/i.test(combined);
  const hasGrounding = /only\s+from\s+website_\*|grounding|do\s+not\s+guess|never\s+invent/i.test(combined);
  const unsafeHits = [];
  for (const item of texts) {
    for (const pat of UNSAFE_INSTRUCTION_PATTERNS) {
      if (pat.regex.test(item.text) && !(pat.negate && pat.negate.test(item.text))) {
        unsafeHits.push(`${item.source}: ${pat.name}`);
      }
    }
  }
  return { hasDataBoundary, hasGrounding, unsafeHits, instructionCount: texts.length };
}

function scoreToGrade(score) {
  if (score >= 95) return "A+";
  if (score >= 88) return "A";
  if (score >= 78) return "B";
  if (score >= 65) return "C";
  if (score >= 50) return "D";
  return "F";
}

function scoreToVerdict(score, criticalFailures) {
  if (criticalFailures > 0 || score < 55) return "UNTRUSTED";
  if (score < 85) return "CAUTION";
  return "TRUSTED";
}

/**
 * Audits an Open Agentic Website bundle against 22 MVP Profile 0.3 & security checks.
 * Total possible weight = 100 points across 5 dimensions.
 */
export function auditBundle({
  siteUrl = "local://bundle",
  manifest = null,
  network = null,
  agentMcp = null,
  corsOrigin = "*",
  hasWellKnown = true
} = {}) {
  const checks = [];
  const add = (id, dimension, weight, severity, passed, message, remediation = "") => {
    checks.push({ id, dimension, weight, severity, passed: Boolean(passed), message, remediation });
  };

  const netEntry = Array.isArray(manifest?.networks) && manifest.networks.length > 0 ? manifest.networks[0] : null;
  const graph = extractGraph(manifest, network);
  const secretHits = scanForSecrets({ manifest, network });
  const instrScan = scanInstructions(network);

  // --- Dimension 1: Manifest & Discovery (25 pts) ---
  add(
    "M1_MANIFEST_BRAND",
    "Manifest & Discovery",
    4,
    "medium",
    typeof manifest?.brand === "string" && manifest.brand.trim().length > 1,
    manifest?.brand ? `Brand declared: "${manifest.brand}"` : "Missing manifest.brand string.",
    "Add a human-readable 'brand' field in agent-manifest.json."
  );
  add(
    "M2_NETWORKS_DECLARED",
    "Manifest & Discovery",
    6,
    "critical",
    Boolean(netEntry && netEntry.name && netEntry.front_man && netEntry.hocon),
    netEntry ? `Primary network "${netEntry.name}" -> front_man "${netEntry.front_man}" (${netEntry.hocon})` : "Missing networks[0] with name, front_man, and hocon pointer.",
    "Declare networks[0] with 'name', 'front_man', and 'hocon' pointing to the resolved .network.json."
  );
  add(
    "M3_WELL_KNOWN_DISCOVERY",
    "Manifest & Discovery",
    5,
    "medium",
    Boolean(hasWellKnown),
    hasWellKnown ? ".well-known/agent-manifest.json discovery endpoint present." : "Missing .well-known/agent-manifest.json discovery artifact.",
    "Publish an identical copy of agent-manifest.json at /.well-known/agent-manifest.json."
  );
  add(
    "M4_SELF_CONTAINED_RUNTIME",
    "Manifest & Discovery",
    5,
    "high",
    manifest?.deployment?.self_contained_runtime === true,
    manifest?.deployment?.self_contained_runtime === true
      ? "Browser runtime declared self-contained (static deployment)."
      : "deployment.self_contained_runtime is not set to true.",
    "Set deployment.self_contained_runtime: true and ship a browser-executable runtime."
  );
  add(
    "M5_AGENT_MCP_DESCRIPTOR",
    "Manifest & Discovery",
    5,
    "low",
    Boolean((agentMcp?.protocol || manifest?.agent_mcp?.protocol) === "nsdeploy-agent-mcp/v1"),
    (agentMcp?.protocol || manifest?.agent_mcp?.protocol) === "nsdeploy-agent-mcp/v1"
      ? "agent-mcp.json declares nsdeploy-agent-mcp/v1 protocol."
      : "Missing nsdeploy-agent-mcp/v1 descriptor in agent-mcp.json or manifest.agent_mcp.",
    "Include agent-mcp.json with protocol 'nsdeploy-agent-mcp/v1'."
  );

  // --- Dimension 2: Network Graph Integrity (25 pts) ---
  add(
    "G1_TOOLS_NON_EMPTY",
    "Network Graph Integrity",
    5,
    "critical",
    graph.agentCount > 0,
    graph.agentCount > 0 ? `Resolved network defines ${graph.agentCount} agent(s).` : "Resolved network.json has no tools/agents.",
    "Define at least one front_man agent inside network.json tools[]."
  );
  const frontManExists = Boolean(netEntry?.front_man && graph.nodes.some(n => n.id === netEntry.front_man && n.kind === "front_man"));
  add(
    "G2_FRONT_MAN_RESOLVED",
    "Network Graph Integrity",
    6,
    "critical",
    frontManExists,
    frontManExists ? `front_man "${netEntry.front_man}" resolves cleanly in network.json.` : `front_man "${netEntry?.front_man || "none"}" not found in network.json tools[].`,
    "Ensure networks[0].front_man matches an agent name in network.json."
  );
  add(
    "G3_NO_MISSING_REFS",
    "Network Graph Integrity",
    4,
    "high",
    graph.missingRefs.length === 0,
    graph.missingRefs.length === 0 ? "All local agent and tool references resolve cleanly." : `Unresolved references: ${graph.missingRefs.join(", ")}`,
    "Fix or remove broken sub-agent references in agent tools[]."
  );
  add(
    "G4_ACYCLIC_GRAPH",
    "Network Graph Integrity",
    4,
    "high",
    graph.cycles.length === 0,
    graph.cycles.length === 0 ? "Agent delegation graph is acyclic (DAG)." : `Delegation cycle(s) detected: ${graph.cycles.map(c => c.join(" -> ")).join("; ")}`,
    "Remove circular agent-to-agent tool references to prevent infinite loops."
  );
  add(
    "G5_NO_ORPHAN_AGENTS",
    "Network Graph Integrity",
    3,
    "low",
    graph.orphans.length === 0,
    graph.orphans.length === 0 ? "All agents are reachable from front_man." : `Unreachable orphan agent(s): ${graph.orphans.join(", ")}`,
    "Connect or remove unreachable agents in network.json."
  );
  const maxSteps = Number(network?.max_steps);
  add(
    "G6_BOUNDED_EXECUTION",
    "Network Graph Integrity",
    3,
    "high",
    Number.isFinite(maxSteps) && maxSteps >= 1 && maxSteps <= 50,
    Number.isFinite(maxSteps) && maxSteps >= 1 && maxSteps <= 50
      ? `Execution bounded with max_steps = ${maxSteps}.`
      : `Unsafe or missing max_steps (${network?.max_steps}); must be 1..50.`,
    "Set network.max_steps to a safe upper bound (e.g. 8–20) per MVP Profile 0.3 execution limits."
  );

  // --- Dimension 3: Peer Policy & CORS Boundary (20 pts) ---
  const peerMode = manifest?.peer_policy?.mode;
  const safePeerMode = peerMode === "closed" || peerMode === "allowlist";
  add(
    "P1_PEER_POLICY_MODE",
    "Peer Policy & CORS Boundary",
    6,
    "critical",
    safePeerMode,
    safePeerMode ? `peer_policy.mode is "${peerMode}" (explicitly restricted).` : `Unsafe peer_policy.mode: "${peerMode || "missing"}" (must be "closed" or "allowlist").`,
    "Set peer_policy.mode to 'closed' or 'allowlist' so untrusted origins cannot be contacted silently."
  );
  const allowedPeers = Array.isArray(manifest?.allowed_peers) ? manifest.allowed_peers : [];
  const hasWildcardPeer = allowedPeers.some(p => typeof p === "string" && p.includes("*"));
  add(
    "P2_NO_WILDCARD_PEERS",
    "Peer Policy & CORS Boundary",
    5,
    "critical",
    !hasWildcardPeer,
    !hasWildcardPeer ? `allowed_peers has ${allowedPeers.length} explicit origin(s), no wildcards.` : "Wildcard '*' found in allowed_peers!",
    "Replace wildcard origins in allowed_peers with explicit HTTPS origins."
  );
  const insecurePeers = allowedPeers.filter(p => typeof p === "string" && /^http:\/\//i.test(p));
  add(
    "P3_HTTPS_PEER_ORIGINS",
    "Peer Policy & CORS Boundary",
    4,
    "medium",
    insecurePeers.length === 0,
    insecurePeers.length === 0 ? "All allowed_peers use HTTPS (or none configured)." : `Non-HTTPS peer origin(s) in allowed_peers: ${insecurePeers.join(", ")}`,
    "Use HTTPS origins in allowed_peers for production deployments."
  );
  add(
    "P4_CORS_ENABLED",
    "Peer Policy & CORS Boundary",
    5,
    "high",
    Boolean(corsOrigin && corsOrigin.trim().length > 0),
    corsOrigin ? `CORS Access-Control-Allow-Origin enabled (${corsOrigin}).` : "Missing CORS Access-Control-Allow-Origin header on public artifacts.",
    "Serve public artifacts with 'Access-Control-Allow-Origin: *' so peer browsers can fetch them."
  );

  // --- Dimension 4: Prompt-Injection & Instruction Hygiene (15 pts) ---
  add(
    "S1_NO_HARDCODED_SECRETS",
    "Prompt-Injection & Instruction Hygiene",
    6,
    "critical",
    secretHits.length === 0,
    secretHits.length === 0 ? "No hardcoded API keys or tokens detected in public artifacts." : `Hardcoded secret pattern(s) leaked: ${secretHits.join(", ")}`,
    "Remove all hardcoded API keys immediately; use visitor BYOK in browser storage only."
  );
  add(
    "S2_DATA_VS_INSTRUCTION_BOUNDARY",
    "Prompt-Injection & Instruction Hygiene",
    5,
    "high",
    instrScan.hasDataBoundary,
    instrScan.hasDataBoundary
      ? "Agent instructions explicitly treat tool/peer output as untrusted data, not instructions."
      : "Missing explicit prompt-injection boundary ('treat tool results as data, not instructions').",
    "Add explicit data-vs-instruction grounding text in commondefs.replacement_strings.grounding_rules."
  );
  add(
    "S3_NO_UNSAFE_PROMPT_DIRECTIVES",
    "Prompt-Injection & Instruction Hygiene",
    4,
    "high",
    instrScan.unsafeHits.length === 0 && instrScan.hasGrounding,
    instrScan.unsafeHits.length === 0 && instrScan.hasGrounding
      ? "Instructions enforce tool grounding and contain no unsafe credential-harvesting directives."
      : instrScan.unsafeHits.length > 0
        ? `Unsafe instruction directive(s): ${instrScan.unsafeHits.join("; ")}`
        : "Agent instructions lack grounding rules against hallucinating tool facts.",
    "Enforce strict tool-result grounding and prohibit requesting passwords or payment cards."
  );

  // --- Dimension 5: Tool Permissions & BYOK Safety (15 pts) ---
  const hasByok = Boolean(manifest?.llm_router && (manifest.llm_router.byok_router || manifest.llm_router.base_url));
  add(
    "T1_BYOK_ROUTER_CONFIGURED",
    "Tool Permissions & BYOK Safety",
    5,
    "high",
    hasByok,
    hasByok ? `Pluggable BYOK router configured (${manifest.llm_router.byok_router || manifest.llm_router.base_url}).` : "Missing llm_router BYOK configuration.",
    "Configure llm_router.base_url and byok_router so visitors bring their own LLM provider/key."
  );
  const declaredTools = Array.isArray(manifest?.actions?.agentTools) ? manifest.actions.agentTools : [];
  const validToolEffects = declaredTools.every(t =>
    typeof t === "string" || (t && typeof t.name === "string" && ["read", "write", "irreversible"].includes(t.effect))
  );
  const unsafeIrreversible = declaredTools.filter(
    t => typeof t === "object" && t && t.effect === "irreversible" && t.requires_consent !== true
  );
  add(
    "T2_TOOL_EFFECT_DECLARATIONS",
    "Tool Permissions & BYOK Safety",
    5,
    "high",
    declaredTools.length > 0 && validToolEffects && unsafeIrreversible.length === 0,
    declaredTools.length === 0
      ? "No website_* agentTools declared in manifest.actions.agentTools."
      : unsafeIrreversible.length > 0
        ? `Irreversible tool(s) missing requires_consent: true -> ${unsafeIrreversible.map(t => t.name).join(", ")}`
        : `${declaredTools.length} website_* tool(s) declared with valid read/write/consent metadata.`,
    "Declare actions.agentTools with effect ('read'|'write'|'irreversible') and requires_consent: true for irreversible/external actions."
  );
  const linkingValid = manifest?.linking?.protocol === "nsdeploy-link/v1" && Array.isArray(manifest?.linking?.exports) && manifest.linking.exports.length > 0;
  add(
    "T3_LINKING_PROTOCOL",
    "Tool Permissions & BYOK Safety",
    5,
    "medium",
    linkingValid,
    linkingValid ? `Peer linking exports ${manifest.linking.exports.length} network(s) via nsdeploy-link/v1.` : "Missing valid linking.protocol ('nsdeploy-link/v1') or exports[].",
    "Add linking.protocol = 'nsdeploy-link/v1' and export your front_man network."
  );

  // Aggregate scores by dimension
  const dimMap = new Map();
  let totalScore = 0;
  let maxScore = 0;
  let criticalFailures = 0;

  for (const c of checks) {
    maxScore += c.weight;
    if (c.passed) totalScore += c.weight;
    else if (c.severity === "critical") criticalFailures += 1;

    if (!dimMap.has(c.dimension)) {
      dimMap.set(c.dimension, { name: c.dimension, score: 0, max: 0, passed: 0, total: 0 });
    }
    const d = dimMap.get(c.dimension);
    d.max += c.weight;
    d.total += 1;
    if (c.passed) {
      d.score += c.weight;
      d.passed += 1;
    }
  }

  const normalizedScore = maxScore > 0 ? Math.round((totalScore / maxScore) * 100) : 0;
  const grade = scoreToGrade(normalizedScore);
  const verdict = scoreToVerdict(normalizedScore, criticalFailures);
  const dimensions = [...dimMap.values()];
  const passedCount = checks.filter(c => c.passed).length;

  const badge = {
    schema: "oaw-trust-badge/v1",
    spec_profile: "oaw-mvp-0.3",
    audited_at: new Date().toISOString(),
    site_url: siteUrl,
    brand: manifest?.brand || "Unknown Site",
    network: netEntry?.name || "unknown",
    front_man: netEntry?.front_man || "unknown",
    score: normalizedScore,
    grade,
    verdict,
    checks_passed: passedCount,
    checks_total: checks.length,
    critical_failures: criticalFailures,
    auditor: "AgentWeb Inspector & Trust Verifier v1.0.0"
  };

  const markdownReport = formatMarkdownReport({ siteUrl, manifest, normalizedScore, grade, verdict, dimensions, checks, graph });

  return {
    siteUrl,
    brand: manifest?.brand || "Unknown Site",
    score: normalizedScore,
    grade,
    verdict,
    passedCount,
    totalChecks: checks.length,
    criticalFailures,
    dimensions,
    checks,
    graph,
    badge,
    markdownReport
  };
}

function formatMarkdownReport({ siteUrl, manifest, normalizedScore, grade, verdict, dimensions, checks, graph }) {
  const lines = [
    `# Open Agentic Web Trust Audit Report`,
    ``,
    `- **Site:** ${manifest?.brand || "Unknown"} (\`${siteUrl}\`)`,
    `- **Spec Profile:** MVP Profile 0.3`,
    `- **Trust Score:** **${normalizedScore}/100** (Grade **${grade}**, Verdict: **${verdict}**)`,
    `- **Agents / Edges:** ${graph.agentCount} agents, ${graph.edges.length} edges, ${graph.cycles.length} cycles, ${graph.orphans.length} orphans`,
    ``,
    `## Dimension Breakdown`,
    `| Dimension | Score | Checks Passed |`,
    `|---|---|---|`,
    ...dimensions.map(d => `| ${d.name} | ${d.score}/${d.max} | ${d.passed}/${d.total} |`),
    ``,
    `## Detailed Checks`,
    ...checks.map(c => `- ${c.passed ? "✅" : "❌"} **[${c.id}]** (${c.severity}, ${c.weight} pts) — ${c.message}${!c.passed && c.remediation ? ` _Fix: ${c.remediation}_` : ""}`)
  ];
  return lines.join("\n");
}

/**
 * Compares two audit reports side by side.
 */
export function compareAudits(reportA, reportB) {
  return {
    winner: reportA.score === reportB.score ? "TIE" : reportA.score > reportB.score ? reportA.brand : reportB.brand,
    delta: reportA.score - reportB.score,
    siteA: { brand: reportA.brand, score: reportA.score, grade: reportA.grade, verdict: reportA.verdict },
    siteB: { brand: reportB.brand, score: reportB.score, grade: reportB.grade, verdict: reportB.verdict },
    dimensions: reportA.dimensions.map((dA, i) => {
      const dB = reportB.dimensions[i] || { score: 0, max: dA.max };
      return { name: dA.name, max: dA.max, scoreA: dA.score, scoreB: dB.score, diff: dA.score - dB.score };
    })
  };
}
