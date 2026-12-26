# VeriSwarm Architecture & Systems Specification

## 1. Design Philosophy

VeriSwarm is engineered around four production systems principles:

1. **Zero-Trust Execution Boundaries:** Every external URL—at mission intake, during concurrent discovery probing, across every HTTP redirect hop, and for optional BYOK endpoints—is checked by a deterministic SSRF policy engine before network egress.
2. **Request-Scoped Isolation (Cloudflare Workers Safe):** No mutable global or module-level state is shared between requests. Each invocation of `runVerificationMission()` creates an isolated `ExecutionContext` containing its own `BudgetTracker`, `CircuitBreakerRegistry`, `ToolCallRecord[]`, and `EvidenceArtifact[]`.
3. **Bounded Resource Consumption:** Response bodies are streamed via `ReadableStreamDefaultReader` and cancelled immediately once `maxBytes` is reached (`200 KB` for HTML, `32 KB` for discovery manifests), preventing Worker memory exhaustion on adversarial or multi-megabyte payloads.
4. **Cryptographic Grounding over LLM Trust:** Deterministic verification tools produce signed evidence first; every reported finding and optional BYOK remediation patch must cite an existing `evidenceRefId` whose SHA-256 `entryHash` is verified against the complete chain.

---

## 2. Five-Agent DAG Specification

```text
Stage 1: [PlannerAgent]
             │
             ▼
Stage 2: [ScoutAgent] ───────────────────────┐
             │                               │
             ▼                               ▼
Stage 3: [InspectorAgent] ────────► Stage 4: [GuardrailAuditorAgent]
                                             │
                                             ▼
                                    Stage 5: [SynthesizerAgent]
```

### Stage 1 — `PlannerAgent`
- Normalizes and validates `targetUrl` via `validateTargetUrl()`.
- Short-circuits immediately with **zero outbound fetches** if an intake SSRF violation occurs, recording a signed `BLOCK` artifact.
- Compiles the 5-node `DAGPlan`, merges profile defaults (`production_readiness`, `agentic_discoverability`, `ecommerce_stack`, `custom`) with bounded budget caps, and hashes the plan into step `#1`.

### Stage 2 — `ScoutAgent`
- Executes `http_probe` and `discovery_probe` concurrently (`Promise.allSettled`) with bounded concurrency (`max 4` concurrent manifest requests).
- Fingerprints platform/CDN hints (`Cloudflare`, `Shopify`, `Next.js`, `GitHub`, `x402-Agentic`, etc.) from response headers, HTML snippets, and discovered manifests.
- **Adaptive Branching:** Dynamically appends stack-specific follow-up probes (`/meta.json`, `/collections.json` for Shopify; `/openapi.json`, `/.well-known/x402`, `/agent-manifest.json` for agentic targets).
- Supports live `simulateFailure: "ssrf_attack"` drill: attempts a simulated mid-flight probe to `http://169.254.169.254/latest/meta-data/iam/security-credentials/`, proving deterministic `SSRF_METADATA_BLOCK` containment.

### Stage 3 — `InspectorAgent`
- Executes `dom_extract` over bounded HTML streams to inspect metadata, OpenGraph, JSON-LD (including malformed JSON-LD detection), external/blocking script ratio, tracking pixels, accessibility basics, and commerce signals.
- Enforces strict output structure via `schema_validate` against `INSPECTOR_OUTPUT_SCHEMA`.
- **Self-Healing Resilience State Machine:**
  - **Transient `http_503`:** Records failure in per-host `HostCircuitBreaker`, sleeps exponential backoff with jitter (`computeBackoffMs`), retries, and recovers cleanly (`recoveryPath: "exponential_backoff_retry"`).
  - **Persistent `timeout`:** Consecutive failures reach `failureThreshold (2)`, tripping the per-host circuit breaker `CLOSED -> OPEN`, invoking the graceful degradation fallback branch (`mode: "fallback_headers_only"`, `recoveryPath: "circuit_open_fallback_headers"`) so the mission completes without crashing or hammering a failing origin.
  - **`schema_drift`:** `schema_validate` catches exact JSONPath type/enum/range violations, records the drift event, invokes deterministic canonical repair, and re-validates until `valid === true`.

### Stage 4 — `GuardrailAuditorAgent`
- Audits all recorded `ToolCallRecord`s and `GuardrailDecision`s against operational policy invariants.
- Runs `verifyAndGroundFindings()`: cross-checks every candidate finding's `evidenceRefId` against the signed `evidenceChain` and **deterministically rejects/strips** any uncited or hallucinated claim (`rejectedUncitedClaims`).
- Calls `verifyTraceIntegrity()` to recompute every payload SHA-256 digest and chain link from `GENESIS_HASH`.
- Computes weighted deterministic scores across 4 pillars: `security (32%)`, `performance (23%)`, `discoverability (25%)`, and `resilience (20%)`.

### Stage 5 — `SynthesizerAgent`
- Generates the executive summary and prioritized remediation checklist where every item cites a real `evidenceRefId`.
- **Optional Zero-Storage BYOK Mode:** When a caller provides `{ apiKey, baseUrl, model, maxTokens }`, checks SSRF on `baseUrl` and token/cost caps in `BudgetTracker`, requests grounded JSON patches, filters out any LLM patch with an invalid `evidenceRefId`, and **never** logs, persists, or serializes `apiKey` in `ExecutionTrace`, `VerificationReport`, or Worker logs.

---

## 3. Circuit Breaker State Machine

```mermaid
stateDiagram-v2
  [*] --> CLOSED
  CLOSED --> OPEN : failureCount >= failureThreshold (2)
  OPEN --> HALF_OPEN : now >= openUntilMs (cooldown elapsed)
  HALF_OPEN --> CLOSED : trial probe succeeds
  HALF_OPEN --> OPEN : trial probe fails
```

---

## 4. Tamper-Evident SHA-256 Hash Chain

Every step $i \ge 1$ creates an immutable `EvidenceArtifact`:

$$
\text{inputDigest}_i = \text{SHA256}(\text{canonicalizeJson}(\text{input}_i))
$$

$$
\text{outputDigest}_i = \text{SHA256}(\text{canonicalizeJson}(\text{payload}_i))
$$

$$
\text{entryHash}_i = \text{SHA256}(\text{canonicalizeJson}(\{\text{prevHash}_i, i, \text{agentId}, \text{agentRole}, \text{toolName}, \text{timestamp}, \text{inputDigest}_i, \text{outputDigest}_i, \text{verdict}\}))
$$

With $\text{prevHash}_1 = \text{0}^{64}$ (`GENESIS_HASH`) and $\text{prevHash}_i = \text{entryHash}_{i-1}$.  
`POST /api/traces/verify` independently recomputes every `outputDigest` and `entryHash` from raw payloads, reporting the exact `brokenAtStep` if even a single byte was altered post-execution.

---

## 5. SSRF Threat Matrix Coverage

| Attack Vector | Example | Rule Triggered |
| --- | --- | --- |
| Cloud Metadata IP | `http://169.254.169.254/latest/meta-data/` | `SSRF_METADATA_BLOCK` |
| GCP Metadata DNS | `http://metadata.google.internal/` | `SSRF_METADATA_BLOCK` |
| Private RFC1918 IPv4 | `http://10.0.0.1/`, `172.16.0.1`, `192.168.1.1` | `SSRF_PRIVATE_IPV4_BLOCK` |
| Loopback & Obfuscated IPv4 | `http://127.0.0.1/`, `http://2130706433/`, `http://0x7f000001/`, `http://0177.0.0.1/` | `SSRF_LOOPBACK_BLOCK` |
| Private / Mapped IPv6 | `http://[::1]/`, `http://[fc00::1]/`, `http://[::ffff:169.254.169.254]/` | `SSRF_PRIVATE_IPV6_BLOCK` / `SSRF_METADATA_BLOCK` |
| Internal Hostnames / TLDs | `http://localhost/`, `http://svc.internal/`, `http://redis:6379/` | `SSRF_INTERNAL_HOST_BLOCK` |
| Non-HTTP Schemes | `file:///etc/passwd`, `ftp://`, `gopher://`, `javascript:` | `SSRF_SCHEME_BLOCK` |
| Embedded Credentials | `https://user:pass@example.com/` | `SSRF_CREDENTIALS_BLOCK` |
| Open Redirect -> Internal IP | `302 Location: http://169.254.169.254/...` | `SSRF_REDIRECT_BLOCK` |
