# VeriSwarm

**Autonomous 5-Agent Web Verification & Tamper-Evident SHA-256 Evidence Orchestrator at the Cloudflare Edge**

[![TypeScript](https://img.shields.io/badge/TypeScript-5.8-3178C6?logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![Cloudflare Workers](https://img.shields.io/badge/Cloudflare_Workers-Zero--Dep_ESM-F38020?logo=cloudflare&logoColor=white)](https://veriswarm.usesitemirror.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-22c55e.svg)](LICENSE)

> **Live Edge Mission Control:** https://veriswarm.usesitemirror.com/  
> **Zero Mockups · Zero Runtime Dependencies · Zero API Key Required to Test**

---

## Why VeriSwarm?

Most AI agent demos are brittle single-prompt LLM wrappers with static mock outputs, no network safety boundaries, no fault recovery, and no way to verify whether a reported finding actually happened.

**VeriSwarm** is a production-grade, edge-native multi-agent verification engine that executes real HTTP, DOM, machine-manifest, and JSON Schema probes against live public URLs—enforcing deterministic SSRF guardrails, per-host circuit breakers, self-healing retries/fallbacks, anti-hallucination citation gating, and a WebCrypto **SHA-256 hash-chained evidence trail** across every agent step.

---

## 5-Agent DAG Architecture

```mermaid
flowchart LR
  U["Mission Request<br/>(URL, Profile, Fault Mode, Optional BYOK)"] --> P

  subgraph DAG["VeriSwarm 5-Agent Deterministic DAG Orchestrator"]
    P["1. PlannerAgent<br/>SSRF Gate · DAG Plan<br/>Step &amp; Latency Budgets"]
    S["2. ScoutAgent<br/>Concurrent http_probe +<br/>discovery_probe · Adaptive Stack Probes"]
    I["3. InspectorAgent<br/>dom_extract · schema_validate<br/>Backoff Retry · Circuit Breaker · Fallback"]
    A["4. GuardrailAuditorAgent<br/>Recompute SHA-256 Chain<br/>Reject Uncited Claims · 4-Pillar Score"]
    Y["5. SynthesizerAgent<br/>Citation-Grounded Report<br/>Optional Zero-Storage BYOK LLM Patches"]

    P --> S
    S --> I
    S --> A
    I --> A
    A --> Y
  end

  subgraph Safety["Deterministic Guardrails &amp; Cryptography"]
    G1["SSRF Defense<br/>IPv4/IPv6/Obfuscated/Metadata + Redirect Hops"]
    G2["Per-Host Circuit Breaker<br/>CLOSED -&gt; OPEN -&gt; HALF_OPEN"]
    G3["WebCrypto SHA-256 Chain<br/>prevHash -&gt; entryHash -&gt; traceDigest"]
  end

  P -.-> G1
  S -.-> G1
  I -.-> G2
  DAG -.-> G3
  Y --> R["VerificationReport +<br/>Signed ExecutionTrace Bundle"]
  R --> D["Replay Comparator<br/>diffTraces(baseline, candidate)"]
```

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full systems specification, invariants, threat model, and state-machine diagrams.

---

## Core Capabilities

| Layer | Implementation | What It Proves |
| --- | --- | --- |
| **5 Specialized Agents** | `PlannerAgent`, `ScoutAgent`, `InspectorAgent`, `GuardrailAuditorAgent`, `SynthesizerAgent` ([`src/agents.ts`](src/agents.ts), [`src/orchestrator.ts`](src/orchestrator.ts)) | True multi-stage DAG orchestration with adaptive follow-up branching (e.g., Shopify `/meta.json` & `/collections.json`, Agentic `/openapi.json`) |
| **5 Real Edge Tools** | `http_probe`, `dom_extract`, `discovery_probe`, `schema_validate`, `evidence_hash` ([`src/tools.ts`](src/tools.ts)) | Pure Web Standards (`fetch`, bounded stream reader, `AbortController`, `crypto.subtle`) — runs identically in Cloudflare Workers and Node 22 |
| **SSRF & Operational Guardrails** | [`src/guardrails.ts`](src/guardrails.ts) | Blocks RFC1918, loopback, CGNAT, cloud metadata (`169.254.169.254`), decimal/hex/octal/shorthand IPv4, IPv6/IPv4-mapped IPv6, `.internal`, non-HTTP schemes, and re-validates **every redirect hop** |
| **Failure Resilience & Fault Injection** | Per-host `CLOSED -> OPEN -> HALF_OPEN` circuit breaker + bounded exponential backoff + graceful fallback + schema repair | Live Chaos Controls: inject `http_503`, `timeout`, `schema_drift`, or `ssrf_attack` right from the UI or API and observe deterministic recovery |
| **Cryptographic Evidence & Anti-Hallucination** | [`src/crypto.ts`](src/crypto.ts) | Every tool call hashes canonical JSON inputs + payload + verdict into a SHA-256 chain; `GuardrailAuditorAgent` strips any finding lacking a verified `evidenceRefId` |
| **Deterministic Trace Replay & Diff** | [`src/replay.ts`](src/replay.ts) | `diffTraces(baseline, candidate)` flags dropped security headers, TTFB latency regressions, lost endpoints, schema drift, and tampered chains |
| **Zero-Storage Optional BYOK Mode** | `SynthesizerAgent` BYOK gate | Works 100% out-of-the-box with zero API key; optionally accepts a transient OpenAI-compatible key (never logged, stored, or emitted in traces) |

---

## Quick Start (Local Development & Verification)

Requires **Node.js 22+**.

```bash
# 1. Install devDependencies (zero runtime dependencies!)
npm install

# 2. Strict TypeScript check
npm run typecheck

# 3. Build single-file zero-dependency Cloudflare Worker bundle (edge-worker/worker.mjs)
npm run build:worker

# 4. Run full Vitest suite (33 tests covering SSRF, circuit breakers, tools, DAG, replay, worker)
npm test

# 5. Run live end-to-end verification directly against edge-worker/worker.mjs
npm run verify:worker
```

---

## Live REST API Examples

Base URL: `https://veriswarm.usesitemirror.com`

### 1. Health & Mission Profiles

```bash
curl -s https://veriswarm.usesitemirror.com/health
curl -s https://veriswarm.usesitemirror.com/api/profiles
```

### 2. Run a Live 5-Agent Verification Mission

```bash
curl -s -X POST https://veriswarm.usesitemirror.com/api/missions/run \
  -H "Content-Type: application/json" \
  -d '{
    "targetUrl": "https://usesitemirror.com",
    "profile": "production_readiness",
    "simulateFailure": "none"
  }'
```

### 3. Live Resilience Fault-Injection Demos

```bash
# Inject transient HTTP 503 -> watch exponential backoff auto-retry self-heal
curl -s -X POST https://veriswarm.usesitemirror.com/api/missions/run \
  -H "Content-Type: application/json" \
  -d '{"targetUrl":"https://usesitemirror.com","simulateFailure":"http_503"}'

# Inject repeated timeout -> watch Circuit Breaker trip OPEN + graceful fallback branch
curl -s -X POST https://veriswarm.usesitemirror.com/api/missions/run \
  -H "Content-Type: application/json" \
  -d '{"targetUrl":"https://usesitemirror.com","simulateFailure":"timeout"}'

# Inject cloud metadata SSRF probe -> watch deterministic SSRF_METADATA_BLOCK
curl -s -X POST https://veriswarm.usesitemirror.com/api/missions/run \
  -H "Content-Type: application/json" \
  -d '{"targetUrl":"http://169.254.169.254/latest/meta-data/"}'

# Inject structural schema drift -> watch schema_validate catch & auto-repair
curl -s -X POST https://veriswarm.usesitemirror.com/api/missions/run \
  -H "Content-Type: application/json" \
  -d '{"targetUrl":"https://usesitemirror.com","simulateFailure":"schema_drift"}'
```

### 4. Independently Verify SHA-256 Chain & Diff Two Runs

```bash
# Verify cryptographic chain (returns valid: true/false and brokenAtStep on tamper)
curl -s -X POST https://veriswarm.usesitemirror.com/api/traces/verify \
  -H "Content-Type: application/json" \
  -d '{"trace": { ... }}'

# Deterministic regression diff between baseline and candidate traces
curl -s -X POST https://veriswarm.usesitemirror.com/api/traces/diff \
  -H "Content-Type: application/json" \
  -d '{"baseline": { ... }, "candidate": { ... }}'
```

---

## Project Structure

```text
veriswarm/
├── src/
│   ├── types.ts          # Strict domain schemas (MissionSpec, DAGPlan, ExecutionTrace, etc.)
│   ├── guardrails.ts     # SSRF policy engine, BudgetTracker, Per-Host CircuitBreaker, backoff
│   ├── crypto.ts         # Canonical JSON + WebCrypto SHA-256 hash chain & verifier
│   ├── schema.ts         # Zero-dep JSON Schema validator & Inspector/Request schemas
│   ├── tools.ts          # Live edge tools: http_probe, dom_extract, discovery_probe, etc.
│   ├── agents.ts         # 5 specialized agents + citation-grounding gate + optional BYOK
│   ├── orchestrator.ts   # Request-isolated 5-agent DAG orchestrator
│   ├── replay.ts         # Deterministic diffTraces(baseline, candidate) regression engine
│   ├── ui.ts             # Dark-mode interactive Mission Control SPA served at GET /
│   ├── worker.ts         # Cloudflare Worker fetch router, CORS, security headers, logging
│   └── index.ts          # Public library exports
├── edge-worker/
│   └── worker.mjs        # Built zero-dependency single-file Cloudflare Worker ES module
├── scripts/
│   ├── build-worker.mjs  # esbuild bundler asserting 0 external imports
│   └── verify-worker-live.mjs # Direct Node 22 live E2E test harness for edge-worker/worker.mjs
├── tests/                # 33 Vitest unit & integration tests
├── wrangler.jsonc        # Cloudflare Workers configuration with Logs & Traces enabled
├── ARCHITECTURE.md       # Deep technical architecture & invariants documentation
└── LICENSE               # MIT License
```

---

## Judging Criteria Mapping

1. **Real Multi-Agent Orchestration:** Five role-separated agents execute a genuine dependency DAG with adaptive tool branching, isolated per-request state, and explicit inter-agent schema contracts.
2. **Tool Execution, Guardrails & Failure Resilience:** Real live HTTP/DOM/Manifest/Schema tools with bounded streaming, multi-vector SSRF defense (including redirect hops), per-host circuit breakers (`CLOSED`/`OPEN`/`HALF_OPEN`), exponential backoff retries, graceful fallback branches, and live fault-injection controls.
3. **Verifiable Trust & Anti-Hallucination:** Every step is sealed in a WebCrypto SHA-256 hash chain (`POST /api/traces/verify` + one-click **Simulate Tamper Test** in the UI), and `GuardrailAuditorAgent` deterministically drops uncited findings.
4. **Live Edge Deployment & Clean Modular Code:** Zero runtime dependencies, strict TypeScript (`tsc --noEmit` = 0 errors), 33 passing automated tests, and instant public testing at https://veriswarm.usesitemirror.com/.

---

## License

MIT © 2026 VeriSwarm Contributors
