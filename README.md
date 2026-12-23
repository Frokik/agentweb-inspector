# AgentWeb Inspector & Trust Verifier

> **Open Agentic Web Challenge** submission — a conforming **Open Agentic Website** (MVP Profile 0.3) that audits, visualizes, and verifies the conformance and security of any Open Agentic Website directly in the browser or CI pipeline, with **zero server-side LLM cost**.

## Why It Matters

As developers publish the first wave of Open Agentic Websites (public `agent-manifest.json`, resolved Neuro SAN `*.network.json`, CORS endpoints, and peer links), two critical problems immediately emerge:

1. **Conformance Friction**: Broken `front_man` references, missing `.well-known` discovery files, missing CORS headers, or cyclic agent graphs silently break cross-site agent interoperability.
2. **Peer Trust & Security**: Before a visitor's browser loads and runs a remote peer site's agents, how do they verify the peer isn't leaking API keys, using `peer_policy: open`, skipping consent on destructive tools, or exposing prompt-injection surfaces?

**AgentWeb Inspector & Trust Verifier** solves both — and is itself a 100/100 conforming Open Agentic Website plus a zero-dependency open-source community library & CLI (`oaw-audit`).

## Architecture

```
agentweb-inspector/
├── agent-manifest.json              # Conforming MVP Profile 0.3 manifest
├── .well-known/agent-manifest.json  # Standard discovery endpoint
├── agent_inspector.network.json     # 4-agent Neuro SAN-compatible network graph
│                                    # (trust_frontman -> spec_auditor, security_reviewer, peer_graph_analyst)
├── agent-mcp.json                   # nsdeploy-agent-mcp/v1 descriptor
├── bridge/index.html                # Cross-origin nsdeploy-link/v1 postMessage peer bridge
├── runtime/agent-runtime.js         # Self-contained browser agent runtime (Local €0 + BYOK)
├── lib/oaw-validator.mjs            # Universal zero-dependency 21-check validator (Browser & Node)
├── bin/oaw-audit.mjs                # Reusable CLI for local dirs, live URLs & GitHub Actions CI
├── presets/                         # Built-in Little Oven Pizza & Vulnerable LeakyShop demos
├── index.html / app.js / styles.css # Interactive dashboard, SVG topology graph & agent chat
├── site-actions.js                  # website_* actions shared between UI and runtime
├── serve.mjs                        # Zero-dependency CORS-enabled static server
└── test/run-tests.mjs               # 7-suite end-to-end automated test runner
```

## Key Features

- **21 Concrete Checks Across 5 Weighted Dimensions (0–100 Trust Score)**:
  1. *Manifest & Discovery* (25 pts)
  2. *Network Graph Integrity* (25 pts — includes DFS cycle detection & orphan reachability)
  3. *Peer Policy & CORS Boundary* (20 pts)
  4. *Prompt-Injection & Instruction Hygiene* (15 pts — scans for leaked `sk-`/`ghp_`/`AIza` keys & missing data-vs-instruction boundaries)
  5. *Tool Permissions & BYOK Safety* (15 pts — verifies `read`/`write`/`irreversible` tool effects & consent flags)
- **Interactive SVG Agent Topology Graph**: Automatically lays out `front_man`, sub-agents, `website_*` tools, and peer origins, highlighting cycles, orphans, and unresolved links in red.
- **Self-Contained Browser Multi-Agent Runtime (Zero Host Cost)**:
  - Works **out-of-the-box with €0 / no API key** via the deterministic local multi-agent orchestrator.
  - Full **BYOK support** for **Mozilla Otari**, **OpenRouter**, **OpenAI**, and **local Ollama** — keys stay strictly in browser `localStorage` and are never sent to our host or audited peers.
  - Explicit **Visitor Consent Modal** before any remote URL fetch (`website_audit_url`).
- **Reusable Open-Source CLI & Library (`oaw-audit`)**: Run in CI/CD or locally to gate deployments on a minimum trust score.

## Quick Start (Zero Dependencies, Node >= 18)

```bash
# 1. Run the full automated test suite (7 suites, including live CORS HTTP + CLI audit)
npm test

# 2. Run the reusable CLI auditor on this site
npm run audit
# Or audit any live Open Agentic Website URL:
node bin/oaw-audit.mjs https://your-agentic-site.example --min-score 80

# 3. Start the CORS-enabled web app locally
npm start
# Open http://127.0.0.1:8084/ in your browser
```

## Free Static Deployment (€0)

Because the entire app is static HTML/CSS/ESM JavaScript/JSON with zero backend dependencies, deploy directly to **GitHub Pages**, **Cloudflare Pages**, or **Netlify** (with `Access-Control-Allow-Origin: *`).

## License

MIT — open source for the entire Open Agentic Web community.
