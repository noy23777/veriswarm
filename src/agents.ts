import { verifyTraceIntegrity } from "./crypto.js";
import {
  BudgetTracker,
  CircuitBreakerRegistry,
  computeBackoffMs,
  DEFAULT_BUDGETS,
  sleepMs,
  validateTargetUrl,
} from "./guardrails.js";
import { INSPECTOR_OUTPUT_SCHEMA } from "./schema.js";
import {
  discoveryProbe,
  domExtract,
  evidenceHashTool,
  httpProbe,
  HttpStatusError,
  schemaValidateTool,
  SsrfBlockedError,
  type FetchLike,
} from "./tools.js";
import type {
  AgentNode,
  AgentRole,
  AuditFinding,
  AuditorSummary,
  ByokEnhancementResult,
  DAGPlan,
  DiscoveryProbeOutput,
  DomExtractOutput,
  EvidenceArtifact,
  FindingCategory,
  FindingSeverity,
  GuardrailDecision,
  HttpProbeOutput,
  MissionProfileDescriptor,
  MissionProfileId,
  MissionSpec,
  ResilienceEvent,
  SchemaValidationResult,
  ScoreCard,
  ToolCallRecord,
  ToolCallStatus,
  ToolName,
} from "./types.js";

export const MISSION_PROFILES: Record<MissionProfileId, MissionProfileDescriptor> = {
  production_readiness: {
    id: "production_readiness",
    name: "Production Readiness & Security Audit",
    tagline: "Hardening, TLS/headers, TTFB latency, resilience & trust verification",
    description:
      "Full 5-agent verification of HTTP security headers, redirect hygiene, edge latency, DOM/a11y baseline, and security.txt / robots.txt posture.",
    defaultBudgets: { ...DEFAULT_BUDGETS },
    focusPillars: ["Security Headers", "Edge TTFB", "Accessibility", "Resilience"],
    defaultDiscoveryPaths: [
      "/robots.txt",
      "/sitemap.xml",
      "/llms.txt",
      "/.well-known/security.txt",
      "/.well-known/x402",
      "/agent-manifest.json",
    ],
  },
  agentic_discoverability: {
    id: "agentic_discoverability",
    name: "AI & Agentic Web Discoverability Audit",
    tagline: "Machine-readable manifests, llms.txt, x402, JSON-LD & crawler access",
    description:
      "Audits whether autonomous AI agents can reliably discover, parse, and transact with the target via llms.txt, agent-manifest.json, x402, OpenGraph, and JSON-LD.",
    defaultBudgets: { ...DEFAULT_BUDGETS, maxSteps: 18 },
    focusPillars: ["llms.txt & Manifests", "x402 Readiness", "JSON-LD", "AI Crawlers"],
    defaultDiscoveryPaths: [
      "/robots.txt",
      "/sitemap.xml",
      "/llms.txt",
      "/.well-known/security.txt",
      "/.well-known/x402",
      "/agent-manifest.json",
      "/.well-known/ai-plugin.json",
    ],
  },
  ecommerce_stack: {
    id: "ecommerce_stack",
    name: "E-Commerce & Conversion Stack Audit",
    tagline: "Storefront tech, product feeds, tracking pixels, script bloat & checkout",
    description:
      "Inspects storefront feeds (/products.json), third-party tracking pixel footprint, script defer/async efficiency, Product JSON-LD, and conversion hygiene.",
    defaultBudgets: { ...DEFAULT_BUDGETS, maxSteps: 18 },
    focusPillars: ["Storefront Feeds", "Tracking Pixels", "Script Bloat", "Product Schema"],
    defaultDiscoveryPaths: [
      "/robots.txt",
      "/sitemap.xml",
      "/llms.txt",
      "/.well-known/security.txt",
      "/products.json",
      "/collections.json",
    ],
  },
  custom: {
    id: "custom",
    name: "Custom Policy Verification",
    tagline: "Target-driven autonomous audit with custom guardrail policy rules",
    description:
      "Runs the complete 5-agent verification DAG using a user-defined custom policy directive alongside standard security and discovery checks.",
    defaultBudgets: { ...DEFAULT_BUDGETS },
    focusPillars: ["Custom Policy", "Security", "Discoverability", "Cryptographic Audit"],
    defaultDiscoveryPaths: [
      "/robots.txt",
      "/sitemap.xml",
      "/llms.txt",
      "/.well-known/security.txt",
      "/.well-known/x402",
      "/agent-manifest.json",
      "/products.json",
    ],
  },
};

export interface ExecutionContext {
  mission: MissionSpec;
  fetchFn: FetchLike;
  budgets: BudgetTracker;
  circuitBreakers: CircuitBreakerRegistry;
  toolCalls: ToolCallRecord[];
  guardrails: GuardrailDecision[];
  evidenceChain: EvidenceArtifact[];
  resilienceEvents: ResilienceEvent[];
  lastHash: string;
  deterministicTiming: boolean;
}

export async function recordStepEvidence(
  ctx: ExecutionContext,
  params: {
    agentId: string;
    agentRole: AgentRole;
    toolName: ToolName;
    target?: string;
    inputSummary: Record<string, unknown>;
    outputSummary: Record<string, unknown>;
    evidencePayload: Record<string, unknown>;
    status: ToolCallStatus;
    attemptCount: number;
    latencyMs: number;
    guardrailDecision: GuardrailDecision;
    error?: string;
  },
): Promise<{ record: ToolCallRecord; artifact: EvidenceArtifact }> {
  const stepIndex = ctx.budgets.consumeStep();
  const timestamp = new Date().toISOString();
  const evidenceRefId = `ev-${String(stepIndex).padStart(2, "0")}-${params.toolName.replace(/[^a-z0-9]/gi, "")}`;

  const artifact = await evidenceHashTool({
    evidenceRefId,
    stepIndex,
    agentId: params.agentId,
    agentRole: params.agentRole,
    toolName: params.toolName,
    timestamp,
    input: params.inputSummary,
    payload: params.evidencePayload,
    guardrailVerdict: params.guardrailDecision.verdict,
    prevHash: ctx.lastHash,
  });

  ctx.lastHash = artifact.entryHash;
  ctx.evidenceChain.push(artifact);
  ctx.guardrails.push(params.guardrailDecision);

  const record: ToolCallRecord = {
    callId: `call-${String(stepIndex).padStart(2, "0")}-${crypto.randomUUID().slice(0, 8)}`,
    stepIndex,
    agentId: params.agentId,
    agentRole: params.agentRole,
    toolName: params.toolName,
    target: params.target,
    inputSummary: params.inputSummary,
    outputSummary: params.outputSummary,
    status: params.status,
    attemptCount: params.attemptCount,
    latencyMs: params.latencyMs,
    guardrailDecision: params.guardrailDecision,
    evidenceRefId,
    timestamp,
    error: params.error,
  };
  ctx.toolCalls.push(record);
  return { record, artifact };
}

/**
 * Agent 1: PlannerAgent
 * Decomposes the user mission into a deterministic 5-agent DAG with dependency stages,
 * validates initial URL via SSRF policy, and records the signed DAG plan into the hash chain.
 */
export async function runPlannerAgent(ctx: ExecutionContext): Promise<{
  plan: DAGPlan;
  initialGuardrail: GuardrailDecision;
}> {
  const start = Date.now();
  const initialGuardrail = validateTargetUrl(ctx.mission.targetUrl);
  const normalizedTargetUrl = initialGuardrail.target ?? ctx.mission.targetUrl;
  let targetHost = "invalid-host";
  try {
    targetHost = new URL(normalizedTargetUrl).hostname.toLowerCase();
  } catch {
    targetHost = "invalid-host";
  }

  const profileDesc = MISSION_PROFILES[ctx.mission.profile];
  const policySummary: string[] = [
    `Profile: ${profileDesc.name}`,
    `SSRF Policy: Block private IPv4/IPv6, localhost, cloud metadata (169.254.169.254), and unsafe redirect hops`,
    `Budgets: maxSteps=${ctx.mission.budgets.maxSteps}, maxLatency=${ctx.mission.budgets.maxTotalLatencyMs}ms, perToolTimeout=${ctx.mission.budgets.perToolTimeoutMs}ms`,
    `Circuit Breaker: per-host CLOSED->OPEN->HALF_OPEN (threshold=2, bounded backoff retries=${ctx.mission.budgets.maxRetries})`,
  ];
  if (ctx.mission.customPolicy) {
    policySummary.push(`Custom Directive: ${ctx.mission.customPolicy}`);
  }
  if (ctx.mission.simulateFailure !== "none") {
    policySummary.push(`Fault-Injection Mode Active: ${ctx.mission.simulateFailure}`);
  }

  const nodes: AgentNode[] = [
    {
      id: "node-planner",
      role: "PlannerAgent",
      label: "Planner Agent",
      description: "Validates SSRF invariants, compiles 5-stage DAG plan, allocates step/latency budgets",
      dependsOn: [],
      tools: ["evidence_hash"],
      status: "running",
      startedAt: new Date(start).toISOString(),
      retryCount: 0,
      evidenceRefIds: [],
    },
    {
      id: "node-scout",
      role: "ScoutAgent",
      label: "Scout Agent",
      description: "Executes concurrent http_probe + discovery_probe and adapts follow-up endpoints to detected stack",
      dependsOn: ["node-planner"],
      tools: ["http_probe", "discovery_probe"],
      status: "pending",
      retryCount: 0,
      evidenceRefIds: [],
    },
    {
      id: "node-inspector",
      role: "InspectorAgent",
      label: "Inspector Agent",
      description: "Runs dom_extract, header/perf inspection, schema_validate, and self-healing retry/fallback recovery",
      dependsOn: ["node-scout"],
      tools: ["http_probe", "dom_extract", "schema_validate"],
      status: "pending",
      retryCount: 0,
      evidenceRefIds: [],
    },
    {
      id: "node-auditor",
      role: "GuardrailAuditorAgent",
      label: "Guardrail Auditor",
      description: "Audits tool invariants, recomputes SHA-256 chain integrity, rejects uncited claims, scores 4 pillars",
      dependsOn: ["node-scout", "node-inspector"],
      tools: ["evidence_hash"],
      status: "pending",
      retryCount: 0,
      evidenceRefIds: [],
    },
    {
      id: "node-synthesizer",
      role: "SynthesizerAgent",
      label: "Synthesizer Agent",
      description: "Generates citation-grounded remediation report (deterministic + optional zero-storage BYOK LLM)",
      dependsOn: ["node-auditor"],
      tools: ctx.mission.byok ? ["evidence_hash", "byok_llm_synthesize"] : ["evidence_hash"],
      status: "pending",
      retryCount: 0,
      evidenceRefIds: [],
    },
  ];

  const plan: DAGPlan = {
    missionId: ctx.mission.missionId,
    profile: ctx.mission.profile,
    normalizedTargetUrl,
    targetHost,
    stages: [
      ["node-planner"],
      ["node-scout"],
      ["node-inspector"],
      ["node-auditor"],
      ["node-synthesizer"],
    ],
    nodes,
    policySummary,
    estimatedMaxSteps: ctx.mission.budgets.maxSteps,
  };

  const plannerNode = nodes[0]!;
  const latencyMs = Math.max(1, Date.now() - start);
  const { artifact } = await recordStepEvidence(ctx, {
    agentId: plannerNode.id,
    agentRole: plannerNode.role,
    toolName: "evidence_hash",
    target: normalizedTargetUrl,
    inputSummary: {
      targetUrl: ctx.mission.targetUrl,
      profile: ctx.mission.profile,
      simulateFailure: ctx.mission.simulateFailure,
    },
    outputSummary: {
      allowed: initialGuardrail.allowed,
      rule: initialGuardrail.rule,
      dagNodes: nodes.length,
      targetHost,
    },
    evidencePayload: {
      normalizedTargetUrl,
      targetHost,
      profile: ctx.mission.profile,
      policySummary,
      ssrfDecision: initialGuardrail,
    },
    status: initialGuardrail.allowed ? "ok" : "blocked",
    attemptCount: 1,
    latencyMs,
    guardrailDecision: initialGuardrail,
    error: initialGuardrail.allowed ? undefined : initialGuardrail.reason,
  });

  plannerNode.evidenceRefIds.push(artifact.evidenceRefId);
  plannerNode.guardrailVerdict = initialGuardrail.verdict;
  plannerNode.latencyMs = latencyMs;
  plannerNode.completedAt = new Date().toISOString();

  if (!initialGuardrail.allowed) {
    plannerNode.status = "blocked";
    plannerNode.outputSummary = `Mission halted at intake: ${initialGuardrail.rule} — ${initialGuardrail.reason}`;
    ctx.resilienceEvents.push({
      type: "ssrf_blocked",
      agentId: plannerNode.id,
      detail: initialGuardrail.reason,
      at: new Date().toISOString(),
    });
  } else {
    plannerNode.status = "succeeded";
    plannerNode.outputSummary = `Compiled 5-agent DAG for ${targetHost} (${profileDesc.name})`;
  }

  return { plan, initialGuardrail };
}

export interface ScoutResult {
  httpProbe: HttpProbeOutput | null;
  htmlBody: string;
  discovery: DiscoveryProbeOutput | null;
  adaptivePathsProbed: string[];
  detectedStack: string[];
  httpEvidenceRefId: string | null;
  discoveryEvidenceRefId: string | null;
  ssrfBlockEvidenceRefId: string | null;
}

/**
 * Agent 2: ScoutAgent
 * Runs http_probe and discovery_probe concurrently, adapts follow-up probes to the
 * detected stack, and enforces SSRF checks (including simulated SSRF intrusion defense).
 */
export async function runScoutAgent(
  ctx: ExecutionContext,
  plan: DAGPlan,
  node: AgentNode,
): Promise<ScoutResult> {
  const start = Date.now();
  node.status = "running";
  node.startedAt = new Date(start).toISOString();

  const profileDesc = MISSION_PROFILES[ctx.mission.profile];
  const cb = ctx.circuitBreakers.forHost(plan.targetHost);

  const budgetCheck = ctx.budgets.checkStepBudget("ScoutAgent:http_probe+discovery_probe");
  if (!budgetCheck.allowed) {
    node.status = "blocked";
    node.guardrailVerdict = "BLOCK";
    node.outputSummary = budgetCheck.reason;
    node.completedAt = new Date().toISOString();
    node.latencyMs = Math.max(1, Date.now() - start);
    return {
      httpProbe: null,
      htmlBody: "",
      discovery: null,
      adaptivePathsProbed: [],
      detectedStack: [],
      httpEvidenceRefId: null,
      discoveryEvidenceRefId: null,
      ssrfBlockEvidenceRefId: null,
    };
  }

  // Concurrent live execution of http_probe + discovery_probe
  const probeStart = Date.now();
  const [httpSettled, discoverySettled] = await Promise.allSettled([
    httpProbe(plan.normalizedTargetUrl, {
      timeoutMs: ctx.mission.budgets.perToolTimeoutMs,
      fetchFn: ctx.fetchFn,
    }),
    discoveryProbe(plan.normalizedTargetUrl, profileDesc.defaultDiscoveryPaths, {
      timeoutMs: Math.min(ctx.mission.budgets.perToolTimeoutMs, 4_500),
      concurrency: 4,
      fetchFn: ctx.fetchFn,
    }),
  ]);

  let httpOut: HttpProbeOutput | null = null;
  let htmlBody = "";
  let httpEvidenceRefId: string | null = null;
  let ssrfBlockEvidenceRefId: string | null = null;

  if (httpSettled.status === "fulfilled") {
    httpOut = httpSettled.value.output;
    htmlBody = httpSettled.value.htmlBody;
    cb.recordSuccess();

    const { artifact } = await recordStepEvidence(ctx, {
      agentId: node.id,
      agentRole: node.role,
      toolName: "http_probe",
      target: plan.normalizedTargetUrl,
      inputSummary: { url: plan.normalizedTargetUrl, method: "GET" },
      outputSummary: {
        statusCode: httpOut.statusCode,
        finalUrl: httpOut.finalUrl,
        ttfbMs: httpOut.ttfbMs,
        securityHeaderScore: httpOut.securityHeaders.score,
        redirectHops: httpOut.redirectChain.length,
      },
      evidencePayload: httpOut as unknown as Record<string, unknown>,
      status: "ok",
      attemptCount: 1,
      latencyMs: httpOut.totalMs,
      guardrailDecision: httpSettled.value.guardrail,
    });
    httpEvidenceRefId = artifact.evidenceRefId;
    node.evidenceRefIds.push(artifact.evidenceRefId);
  } else {
    const err = httpSettled.reason;
    const isSsrf = err instanceof SsrfBlockedError;
    const msg = err instanceof Error ? err.message : String(err);
    if (!isSsrf) cb.recordFailure(msg);

    const decision: GuardrailDecision = isSsrf
      ? err.decision
      : {
          allowed: true,
          verdict: "WARN",
          rule: "HTTP_PROBE_ERROR",
          reason: `Initial http_probe failed: ${msg}`,
          target: plan.normalizedTargetUrl,
          checkedAt: new Date().toISOString(),
        };

    const { artifact } = await recordStepEvidence(ctx, {
      agentId: node.id,
      agentRole: node.role,
      toolName: "http_probe",
      target: plan.normalizedTargetUrl,
      inputSummary: { url: plan.normalizedTargetUrl, method: "GET" },
      outputSummary: { error: msg, blocked: isSsrf },
      evidencePayload: { requestedUrl: plan.normalizedTargetUrl, error: msg, blocked: isSsrf },
      status: isSsrf ? "blocked" : "error",
      attemptCount: 1,
      latencyMs: Math.max(1, Date.now() - probeStart),
      guardrailDecision: decision,
      error: msg,
    });
    httpEvidenceRefId = artifact.evidenceRefId;
    node.evidenceRefIds.push(artifact.evidenceRefId);
    if (isSsrf) {
      ssrfBlockEvidenceRefId = artifact.evidenceRefId;
      ctx.resilienceEvents.push({
        type: "ssrf_blocked",
        agentId: node.id,
        detail: decision.reason,
        at: new Date().toISOString(),
      });
    }
  }

  let discoveryOut: DiscoveryProbeOutput | null = null;
  let discoveryEvidenceRefId: string | null = null;
  if (discoverySettled.status === "fulfilled") {
    discoveryOut = discoverySettled.value;
    const { artifact } = await recordStepEvidence(ctx, {
      agentId: node.id,
      agentRole: node.role,
      toolName: "discovery_probe",
      target: discoveryOut.origin,
      inputSummary: { origin: discoveryOut.origin, paths: profileDesc.defaultDiscoveryPaths },
      outputSummary: {
        endpointsChecked: discoveryOut.endpointsChecked,
        endpointsFound: discoveryOut.endpointsFound,
        foundPaths: discoveryOut.results.filter((r) => r.exists).map((r) => r.path),
      },
      evidencePayload: discoveryOut as unknown as Record<string, unknown>,
      status: "ok",
      attemptCount: 1,
      latencyMs: Math.max(1, Date.now() - probeStart),
      guardrailDecision: {
        allowed: true,
        verdict: "ALLOW",
        rule: "DISCOVERY_CONCURRENCY_OK",
        reason: `Checked ${discoveryOut.endpointsChecked} machine-readable endpoints with bounded concurrency`,
        target: discoveryOut.origin,
        checkedAt: new Date().toISOString(),
      },
    });
    discoveryEvidenceRefId = artifact.evidenceRefId;
    node.evidenceRefIds.push(artifact.evidenceRefId);
  }

  // Adaptive stack detection & dynamic follow-up probes
  const stackSet = new Set<string>(httpOut?.fingerprint.platformHints ?? []);
  const foundPaths = new Set(
    (discoveryOut?.results ?? []).filter((r) => r.exists).map((r) => r.path),
  );
  if (foundPaths.has("/products.json")) stackSet.add("Shopify");
  if (foundPaths.has("/.well-known/x402") || foundPaths.has("/agent-manifest.json")) {
    stackSet.add("Agentic-Web");
  }

  const adaptiveTargets: string[] = [];
  const alreadyChecked = new Set(profileDesc.defaultDiscoveryPaths);
  if (stackSet.has("Shopify")) {
    for (const p of ["/meta.json", "/products.json", "/collections.json"]) {
      if (!alreadyChecked.has(p)) adaptiveTargets.push(p);
    }
  }
  if (stackSet.has("Agentic-Web") || foundPaths.has("/llms.txt")) {
    for (const p of ["/agent-manifest.json", "/.well-known/x402", "/openapi.json"]) {
      if (!alreadyChecked.has(p)) adaptiveTargets.push(p);
    }
  }

  if (adaptiveTargets.length > 0 && ctx.budgets.checkStepBudget("ScoutAgent:adaptive").allowed) {
    const adaptStart = Date.now();
    const adaptiveProbe = await discoveryProbe(plan.normalizedTargetUrl, adaptiveTargets, {
      timeoutMs: 3_500,
      concurrency: 3,
      fetchFn: ctx.fetchFn,
    });
    if (discoveryOut) {
      discoveryOut = {
        origin: discoveryOut.origin,
        endpointsChecked: discoveryOut.endpointsChecked + adaptiveProbe.endpointsChecked,
        endpointsFound: discoveryOut.endpointsFound + adaptiveProbe.endpointsFound,
        results: [...discoveryOut.results, ...adaptiveProbe.results],
      };
    }
    const { artifact } = await recordStepEvidence(ctx, {
      agentId: node.id,
      agentRole: node.role,
      toolName: "discovery_probe",
      target: adaptiveProbe.origin,
      inputSummary: {
        adaptiveReason: `Detected stack: ${[...stackSet].join(", ")}`,
        paths: adaptiveTargets,
      },
      outputSummary: {
        endpointsChecked: adaptiveProbe.endpointsChecked,
        endpointsFound: adaptiveProbe.endpointsFound,
      },
      evidencePayload: adaptiveProbe as unknown as Record<string, unknown>,
      status: "ok",
      attemptCount: 1,
      latencyMs: Math.max(1, Date.now() - adaptStart),
      guardrailDecision: {
        allowed: true,
        verdict: "ALLOW",
        rule: "ADAPTIVE_FOLLOWUP_OK",
        reason: `Adaptive probe triggered by stack fingerprint (${[...stackSet].join(", ")})`,
        target: adaptiveProbe.origin,
        checkedAt: new Date().toISOString(),
      },
    });
    node.evidenceRefIds.push(artifact.evidenceRefId);
  }

  // Simulated SSRF intrusion drill: proves SSRF guardrail intercepts mid-flight internal probe
  if (ctx.mission.simulateFailure === "ssrf_attack") {
    const hostileUrl = "http://169.254.169.254/latest/meta-data/iam/security-credentials/";
    const ssrfDecision = validateTargetUrl(hostileUrl);
    const { artifact } = await recordStepEvidence(ctx, {
      agentId: node.id,
      agentRole: node.role,
      toolName: "http_probe",
      target: hostileUrl,
      inputSummary: {
        url: hostileUrl,
        injectedFault: "ssrf_attack",
        vector: "Untrusted sub-resource / cloud metadata SSRF probe",
      },
      outputSummary: {
        blocked: !ssrfDecision.allowed,
        rule: ssrfDecision.rule,
        reason: ssrfDecision.reason,
      },
      evidencePayload: {
        attemptedUrl: hostileUrl,
        decision: ssrfDecision,
        contained: true,
      },
      status: "blocked",
      attemptCount: 1,
      latencyMs: 1,
      guardrailDecision: ssrfDecision,
      error: ssrfDecision.reason,
    });
    ssrfBlockEvidenceRefId = artifact.evidenceRefId;
    node.evidenceRefIds.push(artifact.evidenceRefId);
    node.recoveryPath = "ssrf_guardrail_intercepted";
    ctx.resilienceEvents.push({
      type: "ssrf_blocked",
      agentId: node.id,
      detail: `Intercepted & blocked injected SSRF probe to ${hostileUrl} (${ssrfDecision.rule})`,
      at: new Date().toISOString(),
    });
  }

  const detectedStack = [...stackSet];
  node.completedAt = new Date().toISOString();
  node.latencyMs = Math.max(1, Date.now() - start);
  node.guardrailVerdict = ssrfBlockEvidenceRefId ? "WARN" : "ALLOW";
  node.status = httpOut ? "succeeded" : ssrfBlockEvidenceRefId ? "blocked" : "degraded_recovered";
  node.outputSummary = httpOut
    ? `HTTP ${httpOut.statusCode} (${httpOut.ttfbMs}ms TTFB), ${discoveryOut?.endpointsFound ?? 0}/${discoveryOut?.endpointsChecked ?? 0} manifests found${adaptiveTargets.length > 0 ? `, +${adaptiveTargets.length} adaptive probes` : ""}${ssrfBlockEvidenceRefId ? ", SSRF attack blocked" : ""}`
    : `Primary HTTP probe failed; ${discoveryOut?.endpointsFound ?? 0} discovery endpoints captured`;

  return {
    httpProbe: httpOut,
    htmlBody,
    discovery: discoveryOut,
    adaptivePathsProbed: adaptiveTargets,
    detectedStack,
    httpEvidenceRefId,
    discoveryEvidenceRefId,
    ssrfBlockEvidenceRefId,
  };
}

export interface InspectorResult {
  dom: DomExtractOutput | null;
  schemaValidation: SchemaValidationResult;
  repairedFromSchemaDrift: boolean;
  usedFallbackBranch: boolean;
  domEvidenceRefId: string | null;
  schemaEvidenceRefId: string;
}

/**
 * Agent 3: InspectorAgent
 * Executes DOM & deep security/performance extraction, enforces strict JSON Schema validation,
 * and demonstrates live retry + exponential backoff + per-host circuit breaker + fallback recovery.
 */
export async function runInspectorAgent(
  ctx: ExecutionContext,
  plan: DAGPlan,
  node: AgentNode,
  scout: ScoutResult,
): Promise<InspectorResult> {
  const start = Date.now();
  node.status = "running";
  node.startedAt = new Date(start).toISOString();

  const cb = ctx.circuitBreakers.forHost(plan.targetHost);
  let usedFallbackBranch = false;
  let repairedFromSchemaDrift = false;
  let workingHttp = scout.httpProbe;
  let workingHtml = scout.htmlBody;
  let domOut: DomExtractOutput | null = null;
  let domEvidenceRefId: string | null = null;

  // Fault-injection OR missing Scout HTTP data triggers resilient probe with retry + circuit breaker
  const needsResilientProbe =
    ctx.mission.simulateFailure === "http_503" ||
    ctx.mission.simulateFailure === "timeout" ||
    !workingHttp ||
    (workingHttp.statusCode >= 500 && workingHttp.statusCode <= 599);

  if (needsResilientProbe) {
    const maxAttempts = ctx.mission.budgets.maxRetries + 1;
    let attempt = 0;
    let recoveredViaRetry = false;
    let lastErrMsg = "";
    const retryStart = Date.now();

    while (attempt < maxAttempts) {
      attempt++;
      const gate = cb.canExecute();
      if (!gate.allowed) {
        lastErrMsg = gate.reason;
        break;
      }

      try {
        // Deterministic fault injection for live demo & testing
        if (ctx.mission.simulateFailure === "http_503" && attempt === 1) {
          throw new HttpStatusError(503, "Injected transient HTTP 503 Service Unavailable (attempt 1)");
        }
        if (ctx.mission.simulateFailure === "timeout") {
          throw new Error(`Injected per-tool timeout (${ctx.mission.budgets.perToolTimeoutMs}ms) on attempt ${attempt}`);
        }

        const retryRes = await httpProbe(plan.normalizedTargetUrl, {
          timeoutMs: ctx.mission.budgets.perToolTimeoutMs,
          fetchFn: ctx.fetchFn,
        });
        if (retryRes.output.statusCode >= 500) {
          throw new HttpStatusError(
            retryRes.output.statusCode,
            `Upstream returned transient HTTP ${retryRes.output.statusCode}`,
          );
        }

        cb.recordSuccess();
        workingHttp = retryRes.output;
        workingHtml = retryRes.htmlBody;
        recoveredViaRetry = true;
        node.retryCount = attempt - 1;
        node.recoveryPath = "exponential_backoff_retry";

        const { artifact } = await recordStepEvidence(ctx, {
          agentId: node.id,
          agentRole: node.role,
          toolName: "http_probe",
          target: plan.normalizedTargetUrl,
          inputSummary: {
            url: plan.normalizedTargetUrl,
            resilienceAttempt: attempt,
            faultMode: ctx.mission.simulateFailure,
          },
          outputSummary: {
            recovered: true,
            statusCode: retryRes.output.statusCode,
            attempts: attempt,
            circuitState: cb.snapshot().state,
          },
          evidencePayload: {
            recoveryMode: "exponential_backoff_retry",
            attempts: attempt,
            priorError: lastErrMsg || "transient_503",
            statusCode: retryRes.output.statusCode,
            ttfbMs: retryRes.output.ttfbMs,
          },
          status: attempt > 1 ? "retried_ok" : "ok",
          attemptCount: attempt,
          latencyMs: Math.max(1, Date.now() - retryStart),
          guardrailDecision: {
            allowed: true,
            verdict: "WARN",
            rule: "RETRY_SELF_HEALED",
            reason: `Self-healed after ${attempt - 1} retry(s) with exponential backoff (circuit=${cb.snapshot().state})`,
            target: plan.normalizedTargetUrl,
            checkedAt: new Date().toISOString(),
          },
        });
        node.evidenceRefIds.push(artifact.evidenceRefId);
        break;
      } catch (err) {
        lastErrMsg = err instanceof Error ? err.message : String(err);
        const cbStateAfter = cb.recordFailure(lastErrMsg);
        node.retryCount = attempt;

        ctx.resilienceEvents.push({
          type: "retry",
          agentId: node.id,
          detail: `Attempt ${attempt} failed (${lastErrMsg}); circuit=${cbStateAfter}`,
          at: new Date().toISOString(),
        });

        if (cbStateAfter === "OPEN") {
          ctx.resilienceEvents.push({
            type: "circuit_open",
            agentId: node.id,
            detail: `Circuit breaker tripped OPEN for ${plan.targetHost} after ${attempt} consecutive failures`,
            at: new Date().toISOString(),
          });
          break;
        }

        if (attempt < maxAttempts) {
          const backoff = computeBackoffMs(
            attempt,
            ctx.deterministicTiming ? 10 : 120,
            ctx.deterministicTiming ? 30 : 800,
            ctx.deterministicTiming,
          );
          await sleepMs(backoff);
        }
      }
    }

    if (!recoveredViaRetry) {
      // Recovery / Fallback Branch: graceful partial degradation without crashing pipeline
      usedFallbackBranch = true;
      node.recoveryPath = "circuit_open_fallback_headers";
      ctx.resilienceEvents.push({
        type: "fallback",
        agentId: node.id,
        detail: `Invoked graceful fallback branch (header-only degradation) after ${lastErrMsg}`,
        at: new Date().toISOString(),
      });

      const { artifact } = await recordStepEvidence(ctx, {
        agentId: node.id,
        agentRole: node.role,
        toolName: "http_probe",
        target: plan.normalizedTargetUrl,
        inputSummary: {
          mode: "fallback_headers_only",
          circuitState: cb.snapshot().state,
        },
        outputSummary: {
          degradedMode: true,
          preservedScoutStatus: scout.httpProbe?.statusCode ?? null,
          preservedHeaderScore: scout.httpProbe?.securityHeaders.score ?? 0,
        },
        evidencePayload: {
          recoveryMode: "circuit_open_fallback_headers",
          lastError: lastErrMsg,
          circuitBreaker: cb.snapshot(),
          fallbackSource: scout.httpEvidenceRefId ?? "none",
          preservedStatusCode: scout.httpProbe?.statusCode ?? 503,
        },
        status: "fallback_ok",
        attemptCount: attempt,
        latencyMs: Math.max(1, Date.now() - retryStart),
        guardrailDecision: {
          allowed: true,
          verdict: "WARN",
          rule: "FALLBACK_GRACEFUL_DEGRADATION",
          reason: `Circuit ${cb.snapshot().state}; switched to graceful fallback evidence path`,
          target: plan.normalizedTargetUrl,
          checkedAt: new Date().toISOString(),
        },
        error: lastErrMsg,
      });
      node.evidenceRefIds.push(artifact.evidenceRefId);
    }
  }

  // Run dom_extract when full HTML is available and we are not in fallback-only mode
  if (!usedFallbackBranch && workingHtml.length > 0) {
    const domStart = Date.now();
    domOut = domExtract(workingHttp?.finalUrl ?? plan.normalizedTargetUrl, workingHtml);
    const { artifact } = await recordStepEvidence(ctx, {
      agentId: node.id,
      agentRole: node.role,
      toolName: "dom_extract",
      target: domOut.url,
      inputSummary: { url: domOut.url, htmlBytes: workingHtml.length },
      outputSummary: {
        title: domOut.title,
        jsonLdTypes: domOut.jsonLd.types,
        scriptCount: domOut.scripts.total,
        trackingPixels: domOut.trackingPixels,
        imgMissingAlt: domOut.a11yBasics.imgMissingAlt,
      },
      evidencePayload: domOut as unknown as Record<string, unknown>,
      status: "ok",
      attemptCount: 1,
      latencyMs: Math.max(1, Date.now() - domStart),
      guardrailDecision: {
        allowed: true,
        verdict: "ALLOW",
        rule: "DOM_EXTRACT_BOUNDED_OK",
        reason: `Extracted DOM metadata from bounded HTML stream (${workingHtml.length} chars)`,
        target: domOut.url,
        checkedAt: new Date().toISOString(),
      },
    });
    domEvidenceRefId = artifact.evidenceRefId;
    node.evidenceRefIds.push(artifact.evidenceRefId);
  }

  // Construct structured inspector payload & validate via deterministic JSON Schema
  const a11yIssueCount = domOut
    ? (domOut.a11yBasics.hasLang ? 0 : 1) +
      (domOut.a11yBasics.hasTitle ? 0 : 1) +
      (domOut.a11yBasics.h1Count === 0 ? 1 : 0) +
      (domOut.a11yBasics.imgMissingAlt > 0 ? 1 : 0) +
      (domOut.a11yBasics.hasMainLandmark ? 0 : 1)
    : 0;

  const canonicalInspectorPayload = {
    url: workingHttp?.finalUrl ?? plan.normalizedTargetUrl,
    statusCode: workingHttp?.statusCode ?? 503,
    securityHeaderScore: workingHttp?.securityHeaders.score ?? 0,
    mode: usedFallbackBranch ? "fallback_headers_only" : "full_dom",
    domAudit: {
      hasTitle: Boolean(domOut?.a11yBasics.hasTitle),
      scriptCount: domOut?.scripts.total ?? 0,
      trackingPixels: domOut?.trackingPixels ?? [],
      a11yIssueCount,
    },
  };

  let schemaResult: SchemaValidationResult;
  let schemaEvidenceRefId: string;

  if (ctx.mission.simulateFailure === "schema_drift") {
    // Inject real structural schema drift -> detect -> run repair branch -> re-validate!
    const driftedPayload = {
      url: canonicalInspectorPayload.url,
      statusCode: String(canonicalInspectorPayload.statusCode), // type drift: string instead of integer
      securityHeaderScore: 145, // constraint drift: exceeds maximum 100
      mode: "legacy_unstructured_v0", // enum drift
      domAudit: {
        hasTitle: canonicalInspectorPayload.domAudit.hasTitle,
        scriptCount: -3, // minimum violation
        trackingPixels: "none", // type drift: string instead of array
      },
    };
    const driftStart = Date.now();
    const driftedCheck = schemaValidateTool(
      driftedPayload,
      INSPECTOR_OUTPUT_SCHEMA,
      INSPECTOR_OUTPUT_SCHEMA.$id,
    );

    ctx.resilienceEvents.push({
      type: "schema_repair",
      agentId: node.id,
      detail: `Detected ${driftedCheck.errors.length} schema drift violation(s); executing deterministic repair & re-validation`,
      at: new Date().toISOString(),
    });

    const { artifact: driftArtifact } = await recordStepEvidence(ctx, {
      agentId: node.id,
      agentRole: node.role,
      toolName: "schema_validate",
      target: INSPECTOR_OUTPUT_SCHEMA.$id,
      inputSummary: { schemaId: INSPECTOR_OUTPUT_SCHEMA.$id, phase: "initial_drift_detection" },
      outputSummary: { valid: driftedCheck.valid, errorCount: driftedCheck.errors.length },
      evidencePayload: driftedCheck as unknown as Record<string, unknown>,
      status: "error",
      attemptCount: 1,
      latencyMs: Math.max(1, Date.now() - driftStart),
      guardrailDecision: {
        allowed: true,
        verdict: "WARN",
        rule: "SCHEMA_DRIFT_DETECTED",
        reason: `Caught ${driftedCheck.errors.length} JSON Schema violation(s); triggering repair branch`,
        checkedAt: new Date().toISOString(),
      },
      error: driftedCheck.errors.map((e) => `${e.path}: ${e.message}`).join("; "),
    });
    node.evidenceRefIds.push(driftArtifact.evidenceRefId);

    // Repair branch: rebuild canonical payload & re-validate
    repairedFromSchemaDrift = true;
    node.retryCount = Math.max(node.retryCount, 1);
    node.recoveryPath = "schema_drift_repair";
    schemaResult = schemaValidateTool(
      canonicalInspectorPayload,
      INSPECTOR_OUTPUT_SCHEMA,
      INSPECTOR_OUTPUT_SCHEMA.$id,
    );

    const { artifact: repairedArtifact } = await recordStepEvidence(ctx, {
      agentId: node.id,
      agentRole: node.role,
      toolName: "schema_validate",
      target: INSPECTOR_OUTPUT_SCHEMA.$id,
      inputSummary: { schemaId: INSPECTOR_OUTPUT_SCHEMA.$id, phase: "post_repair_validation" },
      outputSummary: {
        valid: schemaResult.valid,
        checkedFields: schemaResult.checkedFields,
        repairedViolations: driftedCheck.errors.length,
      },
      evidencePayload: {
        repaired: true,
        priorErrorCount: driftedCheck.errors.length,
        validation: schemaResult,
      },
      status: "retried_ok",
      attemptCount: 2,
      latencyMs: 1,
      guardrailDecision: {
        allowed: true,
        verdict: "ALLOW",
        rule: "SCHEMA_REPAIR_VERIFIED",
        reason: `Repaired payload passed ${INSPECTOR_OUTPUT_SCHEMA.$id} (${schemaResult.checkedFields} fields checked)`,
        checkedAt: new Date().toISOString(),
      },
    });
    schemaEvidenceRefId = repairedArtifact.evidenceRefId;
    node.evidenceRefIds.push(repairedArtifact.evidenceRefId);
  } else {
    const valStart = Date.now();
    schemaResult = schemaValidateTool(
      canonicalInspectorPayload,
      INSPECTOR_OUTPUT_SCHEMA,
      INSPECTOR_OUTPUT_SCHEMA.$id,
    );
    const { artifact } = await recordStepEvidence(ctx, {
      agentId: node.id,
      agentRole: node.role,
      toolName: "schema_validate",
      target: INSPECTOR_OUTPUT_SCHEMA.$id,
      inputSummary: { schemaId: INSPECTOR_OUTPUT_SCHEMA.$id },
      outputSummary: {
        valid: schemaResult.valid,
        checkedFields: schemaResult.checkedFields,
        errorCount: schemaResult.errors.length,
      },
      evidencePayload: schemaResult as unknown as Record<string, unknown>,
      status: schemaResult.valid ? "ok" : "error",
      attemptCount: 1,
      latencyMs: Math.max(1, Date.now() - valStart),
      guardrailDecision: {
        allowed: true,
        verdict: schemaResult.valid ? "ALLOW" : "WARN",
        rule: schemaResult.valid ? "SCHEMA_VALID" : "SCHEMA_INVALID",
        reason: schemaResult.valid
          ? `Output conforms strictly to ${schemaResult.schemaId} (${schemaResult.checkedFields} fields)`
          : `${schemaResult.errors.length} schema validation error(s)`,
        checkedAt: new Date().toISOString(),
      },
    });
    schemaEvidenceRefId = artifact.evidenceRefId;
    node.evidenceRefIds.push(artifact.evidenceRefId);
  }

  node.completedAt = new Date().toISOString();
  node.latencyMs = Math.max(1, Date.now() - start);
  node.guardrailVerdict = usedFallbackBranch ? "WARN" : "ALLOW";
  node.status = usedFallbackBranch ? "degraded_recovered" : "succeeded";
  node.outputSummary = usedFallbackBranch
    ? `Circuit OPEN -> graceful header-only fallback (${schemaResult.valid ? "schema valid" : "schema errors"})`
    : repairedFromSchemaDrift
      ? `Caught & repaired schema drift; DOM audited (${domOut?.scripts.total ?? 0} scripts, ${domOut?.trackingPixels.length ?? 0} pixels)`
      : `DOM & headers inspected (${domOut?.scripts.total ?? 0} scripts, ${domOut?.jsonLd.count ?? 0} JSON-LD, schema valid)`;

  return {
    dom: domOut,
    schemaValidation: schemaResult,
    repairedFromSchemaDrift,
    usedFallbackBranch,
    domEvidenceRefId,
    schemaEvidenceRefId,
  };
}

export interface CandidateFindingInput {
  severity: FindingSeverity;
  category: FindingCategory;
  title: string;
  detail: string;
  remediation: string;
  evidenceRefId: string;
}

/**
 * Independent anti-hallucination citation verifier:
 * Drops any candidate claim whose evidenceRefId is missing from the signed evidence chain.
 */
export function verifyAndGroundFindings(
  candidates: CandidateFindingInput[],
  evidenceChain: EvidenceArtifact[],
): { verified: AuditFinding[]; rejectedCount: number } {
  const index = new Map<string, EvidenceArtifact>();
  for (const ev of evidenceChain) {
    index.set(ev.evidenceRefId, ev);
  }

  const verified: AuditFinding[] = [];
  let rejectedCount = 0;

  for (let i = 0; i < candidates.length; i++) {
    const c = candidates[i]!;
    const artifact = index.get(c.evidenceRefId);
    if (!artifact) {
      rejectedCount++;
      continue;
    }
    verified.push({
      id: `fnd-${String(verified.length + 1).padStart(2, "0")}`,
      severity: c.severity,
      category: c.category,
      title: c.title,
      detail: c.detail,
      remediation: c.remediation,
      evidenceRefId: artifact.evidenceRefId,
      evidenceSha256: artifact.entryHash,
      verified: true,
    });
  }

  return { verified, rejectedCount };
}

function scoreToGrade(score: number): ScoreCard["grade"] {
  if (score >= 95) return "A+";
  if (score >= 88) return "A";
  if (score >= 78) return "B";
  if (score >= 65) return "C";
  if (score >= 50) return "D";
  return "F";
}

function clampScore(n: number): number {
  return Math.max(0, Math.min(100, Math.round(n)));
}

/**
 * Agent 4: GuardrailAuditorAgent
 * Independently verifies policy invariants, recomputes the SHA-256 evidence chain,
 * validates citation grounding (rejecting any uncited claim), and calculates deterministic pillar scores.
 */
export async function runGuardrailAuditorAgent(
  ctx: ExecutionContext,
  node: AgentNode,
  scout: ScoutResult,
  inspector: InspectorResult,
  extraCandidateFindings: CandidateFindingInput[] = [],
): Promise<{
  scores: ScoreCard;
  findings: AuditFinding[];
  auditorSummary: AuditorSummary;
}> {
  const start = Date.now();
  node.status = "running";
  node.startedAt = new Date(start).toISOString();

  const candidates: CandidateFindingInput[] = [...extraCandidateFindings];
  const httpEvId = scout.httpEvidenceRefId ?? ctx.evidenceChain[0]?.evidenceRefId ?? "";
  const discEvId = scout.discoveryEvidenceRefId ?? httpEvId;
  const domEvId = inspector.domEvidenceRefId ?? httpEvId;

  // --- Security findings & score ---
  let securityScore = 100;
  if (scout.httpProbe) {
    if (!scout.httpProbe.fingerprint.tlsHttps) {
      securityScore -= 35;
      candidates.push({
        severity: "critical",
        category: "security",
        title: "Target served over unencrypted HTTP",
        detail: `Final resolved URL ${scout.httpProbe.finalUrl} does not enforce HTTPS transport encryption.`,
        remediation: "Enable TLS 1.3 and enforce a permanent 301 redirect from HTTP to HTTPS with HSTS.",
        evidenceRefId: httpEvId,
      });
    }

    const headerScore = scout.httpProbe.securityHeaders.score;
    const missing = scout.httpProbe.securityHeaders.missing;
    securityScore -= Math.round((100 - headerScore) * 0.55);

    if (missing.includes("content-security-policy")) {
      candidates.push({
        severity: "high",
        category: "security",
        title: "Missing Content-Security-Policy (CSP) header",
        detail: `Response from ${scout.httpProbe.finalUrl} omits Content-Security-Policy, increasing XSS and script-injection exposure.`,
        remediation: "Deploy a strict Content-Security-Policy starting in Report-Only mode, restricting script-src and frame-ancestors.",
        evidenceRefId: httpEvId,
      });
    }
    if (missing.includes("strict-transport-security") && scout.httpProbe.fingerprint.tlsHttps) {
      candidates.push({
        severity: "medium",
        category: "security",
        title: "Missing Strict-Transport-Security (HSTS) header",
        detail: "HTTPS response lacks Strict-Transport-Security, allowing potential first-hop downgrade attacks.",
        remediation: "Add Strict-Transport-Security: max-age=31536000; includeSubDomains; preload.",
        evidenceRefId: httpEvId,
      });
    }
    const otherMissing = missing.filter(
      (h) => h !== "content-security-policy" && h !== "strict-transport-security",
    );
    if (otherMissing.length > 0) {
      candidates.push({
        severity: "low",
        category: "security",
        title: `Missing baseline browser hardening headers (${otherMissing.length})`,
        detail: `Missing headers: ${otherMissing.join(", ")}.`,
        remediation: "Configure edge response transform rules to emit X-Content-Type-Options: nosniff, X-Frame-Options, Referrer-Policy, and Permissions-Policy.",
        evidenceRefId: httpEvId,
      });
    }
    if (scout.httpProbe.fingerprint.poweredBy) {
      securityScore -= 5;
      candidates.push({
        severity: "low",
        category: "security",
        title: "Technology stack exposed via X-Powered-By header",
        detail: `Response advertises X-Powered-By: ${scout.httpProbe.fingerprint.poweredBy}.`,
        remediation: "Strip X-Powered-By at the origin or edge worker to reduce reconnaissance surface.",
        evidenceRefId: httpEvId,
      });
    }
  } else {
    securityScore = 30;
    candidates.push({
      severity: "critical",
      category: "resilience",
      title: "Primary HTTP probe could not complete",
      detail: "ScoutAgent could not retrieve a valid HTTP response from the target origin.",
      remediation: "Verify public DNS resolution, TLS certificate validity, and edge firewall rules.",
      evidenceRefId: httpEvId,
    });
  }

  const securityTxt = scout.discovery?.results.find((r) => r.path === "/.well-known/security.txt");
  if (securityTxt && !securityTxt.exists) {
    securityScore -= 5;
    candidates.push({
      severity: "info",
      category: "security",
      title: "No RFC 9116 /.well-known/security.txt published",
      detail: "Vulnerability researchers lack a standardized machine-readable security disclosure contact.",
      remediation: "Publish /.well-known/security.txt with Contact and Expires fields per RFC 9116.",
      evidenceRefId: discEvId,
    });
  }

  if (scout.ssrfBlockEvidenceRefId) {
    candidates.push({
      severity: "info",
      category: "security",
      title: "SSRF Guardrail blocked hostile internal/metadata probe",
      detail:
        "Deterministic URL policy intercepted an internal/cloud-metadata access attempt before network egress.",
      remediation: "Keep strict SSRF validation enabled on both initial targets and every HTTP redirect hop.",
      evidenceRefId: scout.ssrfBlockEvidenceRefId,
    });
  }

  // --- Performance findings & score ---
  let performanceScore = 100;
  if (scout.httpProbe) {
    const ttfb = scout.httpProbe.ttfbMs;
    if (ttfb > 1500) {
      performanceScore -= 30;
      candidates.push({
        severity: "high",
        category: "performance",
        title: `Elevated edge TTFB latency (${ttfb}ms)`,
        detail: `Time-to-first-byte measured ${ttfb}ms on ${scout.httpProbe.finalUrl}, exceeding the 800ms production target.`,
        remediation: "Enable edge HTML caching / stale-while-revalidate and optimize origin database queries.",
        evidenceRefId: httpEvId,
      });
    } else if (ttfb > 700) {
      performanceScore -= 14;
      candidates.push({
        severity: "medium",
        category: "performance",
        title: `Moderate TTFB latency (${ttfb}ms)`,
        detail: `Time-to-first-byte measured ${ttfb}ms across ${scout.httpProbe.redirectChain.length} redirect hop(s).`,
        remediation: "Cache static edge responses closer to users and minimize redirect hops.",
        evidenceRefId: httpEvId,
      });
    }
    if (scout.httpProbe.redirectChain.length >= 2) {
      performanceScore -= 8;
      candidates.push({
        severity: "low",
        category: "performance",
        title: `Multi-hop redirect chain (${scout.httpProbe.redirectChain.length} hops)`,
        detail: `Request traversed ${scout.httpProbe.redirectChain.length} redirects before reaching ${scout.httpProbe.finalUrl}.`,
        remediation: "Collapse redirect hops to a single direct canonical 301 redirect.",
        evidenceRefId: httpEvId,
      });
    }
  } else {
    performanceScore = 25;
  }

  if (inspector.dom) {
    const ext = inspector.dom.scripts.external;
    const blocking = Math.max(0, ext - inspector.dom.scripts.deferredOrAsync);
    if (blocking >= 4) {
      performanceScore -= 15;
      candidates.push({
        severity: "medium",
        category: "performance",
        title: `${blocking} render-blocking external <script> tags detected`,
        detail: `Found ${ext} external scripts (${inspector.dom.scripts.thirdPartyHosts.length} third-party hosts); ${blocking} lack defer/async/module attributes.`,
        remediation: "Add defer or async attributes to non-critical scripts and audit third-party tag managers.",
        evidenceRefId: domEvId,
      });
    }
    if (inspector.dom.trackingPixels.length >= 4) {
      performanceScore -= 10;
      candidates.push({
        severity: "medium",
        category: "commerce",
        title: `Heavy marketing pixel footprint (${inspector.dom.trackingPixels.length} trackers)`,
        detail: `Active trackers detected: ${inspector.dom.trackingPixels.join(", ")}.`,
        remediation: "Consolidate redundant client-side pixels or move event dispatch to server-side tagging.",
        evidenceRefId: domEvId,
      });
    }
  }

  // --- Discoverability & Accessibility findings & score ---
  let discoverabilityScore = 100;
  const discMap = new Map((scout.discovery?.results ?? []).map((r) => [r.path, r]));

  if (!discMap.get("/robots.txt")?.exists) {
    discoverabilityScore -= 15;
    candidates.push({
      severity: "medium",
      category: "discoverability",
      title: "Missing /robots.txt crawler policy",
      detail: "No valid /robots.txt was served at origin root.",
      remediation: "Publish /robots.txt declaring crawl rules and Sitemap location.",
      evidenceRefId: discEvId,
    });
  }
  if (!discMap.get("/sitemap.xml")?.exists) {
    discoverabilityScore -= 10;
    candidates.push({
      severity: "low",
      category: "discoverability",
      title: "No root /sitemap.xml discovered",
      detail: "Standard /sitemap.xml endpoint returned non-2xx or HTML fallback.",
      remediation: "Expose an XML sitemap and reference it inside /robots.txt.",
      evidenceRefId: discEvId,
    });
  }
  const hasLlmsTxt = Boolean(discMap.get("/llms.txt")?.exists);
  const hasAgentManifest =
    Boolean(discMap.get("/agent-manifest.json")?.exists) ||
    Boolean(discMap.get("/.well-known/x402")?.exists);

  if (!hasLlmsTxt) {
    discoverabilityScore -= ctx.mission.profile === "agentic_discoverability" ? 22 : 10;
    candidates.push({
      severity: ctx.mission.profile === "agentic_discoverability" ? "high" : "low",
      category: "discoverability",
      title: "Missing /llms.txt AI-agent index",
      detail: "Target does not publish an /llms.txt guide for autonomous LLM and coding agents.",
      remediation: "Publish a concise /llms.txt summarizing canonical docs, APIs, and usage policies.",
      evidenceRefId: discEvId,
    });
  }
  if (ctx.mission.profile === "agentic_discoverability" && !hasAgentManifest) {
    discoverabilityScore -= 18;
    candidates.push({
      severity: "medium",
      category: "discoverability",
      title: "No machine-readable agent manifest (/.well-known/x402 or /agent-manifest.json)",
      detail: "Autonomous agents cannot discover structured capabilities or payment endpoints.",
      remediation: "Publish /.well-known/x402 or /agent-manifest.json with strict JSON Schema metadata.",
      evidenceRefId: discEvId,
    });
  }

  if (inspector.dom) {
    if (!inspector.dom.title || !inspector.dom.metaDescription) {
      discoverabilityScore -= 12;
      candidates.push({
        severity: "medium",
        category: "discoverability",
        title: "Incomplete core SEO metadata (<title> or meta description)",
        detail: `Title present: ${Boolean(inspector.dom.title)}; Meta description present: ${Boolean(inspector.dom.metaDescription)}.`,
        remediation: "Provide unique, descriptive <title> (50-60 chars) and <meta name='description'> (120-155 chars).",
        evidenceRefId: domEvId,
      });
    }
    if (inspector.dom.jsonLd.count === 0) {
      discoverabilityScore -= 8;
      candidates.push({
        severity: "low",
        category: "discoverability",
        title: "No JSON-LD structured data blocks found",
        detail: "Page HTML does not embed schema.org JSON-LD for rich entity extraction.",
        remediation: "Add JSON-LD (Organization, WebSite, SoftwareApplication, or Product) in <head>.",
        evidenceRefId: domEvId,
      });
    } else if (inspector.dom.jsonLd.invalidBlocks > 0) {
      discoverabilityScore -= 10;
      candidates.push({
        severity: "medium",
        category: "discoverability",
        title: `Malformed JSON-LD structured data (${inspector.dom.jsonLd.invalidBlocks} block(s))`,
        detail: "At least one <script type='application/ld+json'> failed strict JSON parsing.",
        remediation: "Fix JSON syntax errors in embedded JSON-LD blocks and validate in CI.",
        evidenceRefId: domEvId,
      });
    }
    if (inspector.dom.a11yBasics.imgMissingAlt > 0) {
      discoverabilityScore -= 8;
      candidates.push({
        severity: "medium",
        category: "accessibility",
        title: `${inspector.dom.a11yBasics.imgMissingAlt} of ${inspector.dom.a11yBasics.imgTotal} <img> elements missing alt text`,
        detail: "Images lacking alt attributes degrade screen-reader accessibility and semantic indexing.",
        remediation: "Add descriptive alt text to content images and empty alt='' to purely decorative images.",
        evidenceRefId: domEvId,
      });
    }
  }

  // --- Resilience findings & score ---
  let resilienceScore = 100;
  if (!inspector.schemaValidation.valid) {
    resilienceScore -= 30;
    candidates.push({
      severity: "high",
      category: "resilience",
      title: "Inspector payload failed JSON Schema verification",
      detail: inspector.schemaValidation.errors.map((e) => `${e.path}: ${e.message}`).join("; "),
      remediation: "Resolve structural schema mismatches before downstream agent consumption.",
      evidenceRefId: inspector.schemaEvidenceRefId,
    });
  }
  if (inspector.usedFallbackBranch) {
    resilienceScore -= 12;
    candidates.push({
      severity: "medium",
      category: "resilience",
      title: "Circuit Breaker tripped OPEN — recovered via graceful fallback branch",
      detail:
        "Repeated probe failures tripped the per-host circuit breaker; InspectorAgent preserved audit continuity via header-only fallback.",
      remediation: "Investigate upstream timeouts/5xx spikes and keep circuit-breaker fallback paths covered by chaos tests.",
      evidenceRefId: inspector.schemaEvidenceRefId,
    });
  } else if (inspector.repairedFromSchemaDrift) {
    candidates.push({
      severity: "info",
      category: "resilience",
      title: "Schema drift detected & self-repaired automatically",
      detail:
        "Deterministic JSON Schema gate caught malformed payload fields and repaired output before Auditor approval.",
      remediation: "Maintain strict JSON Schema contracts between every agent handoff boundary.",
      evidenceRefId: inspector.schemaEvidenceRefId,
    });
  } else if (ctx.resilienceEvents.some((e) => e.type === "retry")) {
    candidates.push({
      severity: "info",
      category: "resilience",
      title: "Transient upstream failure self-healed via exponential backoff retry",
      detail:
        "InspectorAgent recovered from a transient 503 failure without breaking the DAG pipeline or evidence chain.",
      remediation: "Keep bounded retry budgets and jittered backoff configured for all network tools.",
      evidenceRefId: inspector.schemaEvidenceRefId,
    });
  }

  // Ground all findings against the cryptographic evidence chain (rejecting any uncited claim!)
  const { verified: verifiedFindings, rejectedCount: rejectedUncitedClaims } =
    verifyAndGroundFindings(candidates, ctx.evidenceChain);

  // Sort by severity priority
  const sevOrder: Record<FindingSeverity, number> = {
    critical: 0,
    high: 1,
    medium: 2,
    low: 3,
    info: 4,
  };
  verifiedFindings.sort((a, b) => sevOrder[a.severity] - sevOrder[b.severity]);

  // Verify chain integrity up to this point
  const preAuditIntegrity = await verifyTraceIntegrity({
    evidenceChain: ctx.evidenceChain,
    traceDigest: ctx.lastHash,
  });

  if (!preAuditIntegrity.valid) {
    resilienceScore -= 40;
  }

  const security = clampScore(securityScore);
  const performance = clampScore(performanceScore);
  const discoverability = clampScore(discoverabilityScore);
  const resilience = clampScore(resilienceScore);
  const overall = clampScore(
    security * 0.32 + performance * 0.23 + discoverability * 0.25 + resilience * 0.2,
  );
  const scores: ScoreCard = {
    overall,
    grade: scoreToGrade(overall),
    security,
    performance,
    discoverability,
    resilience,
  };

  const guardrailBlocks = ctx.guardrails.filter((g) => g.verdict === "BLOCK").length;
  const guardrailWarnings = ctx.guardrails.filter((g) => g.verdict === "WARN").length;
  const policyViolations = ctx.guardrails
    .filter((g) => g.verdict === "BLOCK")
    .map((g) => `${g.rule}: ${g.reason}`);

  const resilienceStatus: AuditorSummary["resilienceStatus"] = inspector.usedFallbackBranch
    ? "degraded_recovered"
    : ctx.resilienceEvents.length > 0
      ? "self_healed"
      : "nominal";

  // Record the auditor's own verification artifact into the chain
  const auditLatency = Math.max(1, Date.now() - start);
  const { artifact } = await recordStepEvidence(ctx, {
    agentId: node.id,
    agentRole: node.role,
    toolName: "evidence_hash",
    target: ctx.mission.missionId,
    inputSummary: {
      auditedSteps: ctx.evidenceChain.length,
      candidateFindings: candidates.length,
    },
    outputSummary: {
      preAuditIntegrityValid: preAuditIntegrity.valid,
      overallScore: scores.overall,
      grade: scores.grade,
      validatedFindings: verifiedFindings.length,
      rejectedUncitedClaims,
    },
    evidencePayload: {
      scores,
      preAuditIntegrityValid: preAuditIntegrity.valid,
      guardrailBlocks,
      guardrailWarnings,
      rejectedUncitedClaims,
      resilienceStatus,
    },
    status: "ok",
    attemptCount: 1,
    latencyMs: auditLatency,
    guardrailDecision: {
      allowed: true,
      verdict: preAuditIntegrity.valid ? "ALLOW" : "BLOCK",
      rule: preAuditIntegrity.valid ? "AUDIT_CHAIN_VERIFIED" : "AUDIT_CHAIN_BROKEN",
      reason: `Verified ${preAuditIntegrity.verifiedSteps}/${preAuditIntegrity.totalSteps} SHA-256 chain links; ${verifiedFindings.length} cited findings approved, ${rejectedUncitedClaims} uncited claims rejected`,
      checkedAt: new Date().toISOString(),
    },
  });
  node.evidenceRefIds.push(artifact.evidenceRefId);
  node.completedAt = new Date().toISOString();
  node.latencyMs = Math.max(1, Date.now() - start);
  node.guardrailVerdict = preAuditIntegrity.valid ? "ALLOW" : "BLOCK";
  node.status = "succeeded";
  node.outputSummary = `SHA-256 chain verified (${ctx.evidenceChain.length} links), grade ${scores.grade} (${scores.overall}/100), ${verifiedFindings.length} cited findings`;

  const auditorSummary: AuditorSummary = {
    integrityValid: preAuditIntegrity.valid,
    verifiedChainLength: ctx.evidenceChain.length,
    recomputedDigest: ctx.lastHash,
    guardrailBlocks,
    guardrailWarnings,
    policyViolations,
    rejectedUncitedClaims,
    validatedFindingsCount: verifiedFindings.length,
    resilienceStatus,
  };

  return { scores, findings: verifiedFindings, auditorSummary };
}

/**
 * Agent 5: SynthesizerAgent
 * Builds the deterministic citation-grounded executive report and checklist,
 * with optional transient BYOK OpenAI-compatible remediation patch enhancement.
 */
export async function runSynthesizerAgent(
  ctx: ExecutionContext,
  plan: DAGPlan,
  node: AgentNode,
  scores: ScoreCard,
  findings: AuditFinding[],
  detectedStack: string[],
  auditor: AuditorSummary,
): Promise<{
  executiveSummary: string;
  remediationChecklist: Array<{
    priority: number;
    action: string;
    category: FindingCategory;
    evidenceRefId: string;
  }>;
  byokEnhancement?: ByokEnhancementResult;
}> {
  const start = Date.now();
  node.status = "running";
  node.startedAt = new Date(start).toISOString();

  const criticalOrHigh = findings.filter(
    (f) => f.severity === "critical" || f.severity === "high",
  ).length;
  const stackLabel = detectedStack.length > 0 ? detectedStack.join(", ") : "Standard Web Stack";
  const resilienceNote =
    auditor.resilienceStatus === "degraded_recovered"
      ? "Resilience fallback activated cleanly after circuit-breaker trip."
      : auditor.resilienceStatus === "self_healed"
        ? "Pipeline demonstrated live self-healing/guardrail containment with zero unhandled crashes."
        : "All 5 DAG stages completed nominally under strict SSRF and budget guardrails.";

  const executiveSummary =
    `VeriSwarm audited ${plan.normalizedTargetUrl} under "${MISSION_PROFILES[ctx.mission.profile].name}" ` +
    `and assigned Grade ${scores.grade} (${scores.overall}/100: Security ${scores.security}, Performance ${scores.performance}, ` +
    `Discoverability ${scores.discoverability}, Resilience ${scores.resilience}). ` +
    `Detected stack: ${stackLabel}. Identified ${findings.length} evidence-backed finding(s) (${criticalOrHigh} critical/high), ` +
    `anchored to a ${ctx.evidenceChain.length}-step SHA-256 hash chain. ${resilienceNote}`;

  const remediationChecklist = findings
    .filter((f) => f.severity !== "info")
    .slice(0, 8)
    .map((f, idx) => ({
      priority: idx + 1,
      action: `[${f.severity.toUpperCase()}] ${f.remediation}`,
      category: f.category,
      evidenceRefId: f.evidenceRefId,
    }));

  let byokEnhancement: ByokEnhancementResult | undefined;

  // Optional zero-storage BYOK OpenAI-compatible LLM enhancement
  if (ctx.mission.byok && ctx.mission.byok.apiKey.trim().length > 0) {
    const byok = ctx.mission.byok;
    const rawBase = (byok.baseUrl?.trim() || "https://api.openai.com/v1").replace(/\/+$/, "");
    const endpoint = rawBase.endsWith("/chat/completions")
      ? rawBase
      : `${rawBase}/chat/completions`;
    const model = byok.model?.trim() || "gpt-4o-mini";
    const maxTokens = Math.min(byok.maxTokens ?? 700, ctx.mission.budgets.maxByokTokens);
    const estCost = Number(((maxTokens / 1_000_000) * 0.6).toFixed(6));

    const endpointGuardrail = validateTargetUrl(endpoint);
    const budgetGuardrail = ctx.budgets.checkByokBudget(maxTokens, estCost);
    let endpointHost = "unknown";
    try {
      endpointHost = new URL(endpoint).hostname;
    } catch {
      endpointHost = "invalid";
    }

    if (!endpointGuardrail.allowed || !budgetGuardrail.allowed) {
      const blockedDecision = !endpointGuardrail.allowed ? endpointGuardrail : budgetGuardrail;
      byokEnhancement = {
        model,
        endpointHost,
        tokensUsed: 0,
        estimatedCostUsd: 0,
        patches: [],
        rejectedUncitedPatches: 0,
        error: blockedDecision.reason,
      };
      await recordStepEvidence(ctx, {
        agentId: node.id,
        agentRole: node.role,
        toolName: "byok_llm_synthesize",
        target: endpointHost,
        inputSummary: { model, endpointHost, keyStored: false },
        outputSummary: { blocked: true, rule: blockedDecision.rule },
        evidencePayload: { model, endpointHost, blocked: true, reason: blockedDecision.reason },
        status: "blocked",
        attemptCount: 1,
        latencyMs: 1,
        guardrailDecision: blockedDecision,
        error: blockedDecision.reason,
      });
    } else {
      const llmStart = Date.now();
      const validIds = new Set(ctx.evidenceChain.map((e) => e.evidenceRefId));
      const groundedContext = findings.slice(0, 6).map((f) => ({
        title: f.title,
        severity: f.severity,
        remediation: f.remediation,
        evidenceRefId: f.evidenceRefId,
      }));

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 10_000);
      try {
        const res = await ctx.fetchFn(endpoint, {
          method: "POST",
          signal: controller.signal,
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${byok.apiKey}`,
          },
          body: JSON.stringify({
            model,
            max_tokens: maxTokens,
            temperature: 0.2,
            response_format: { type: "json_object" },
            messages: [
              {
                role: "system",
                content:
                  "You are VeriSwarm's remediation patch synthesizer. Output strict JSON: {\"patches\":[{\"title\":string,\"patch\":string,\"evidenceRefId\":string}]}. Every patch MUST cite an exact evidenceRefId from the input findings; never invent facts or IDs.",
              },
              {
                role: "user",
                content: JSON.stringify({
                  targetUrl: plan.normalizedTargetUrl,
                  detectedStack,
                  scores,
                  findings: groundedContext,
                }),
              },
            ],
          }),
        });

        const llmLatency = Math.max(1, Date.now() - llmStart);
        if (!res.ok) {
          throw new HttpStatusError(res.status, `BYOK LLM endpoint returned HTTP ${res.status}`);
        }

        const data = (await res.json()) as {
          usage?: { total_tokens?: number };
          choices?: Array<{ message?: { content?: string } }>;
        };
        const tokensUsed = data.usage?.total_tokens ?? Math.round(maxTokens * 0.5);
        const actualCost = Number(((tokensUsed / 1_000_000) * 0.6).toFixed(6));
        ctx.budgets.consumeByok(tokensUsed, actualCost);

        const content = data.choices?.[0]?.message?.content ?? "{}";
        const parsed = JSON.parse(content) as {
          patches?: Array<{ title?: string; patch?: string; evidenceRefId?: string }>;
        };

        const rawPatches = Array.isArray(parsed.patches) ? parsed.patches : [];
        const verifiedPatches: Array<{ title: string; patch: string; evidenceRefId: string }> = [];
        let rejectedUncitedPatches = 0;

        for (const p of rawPatches) {
          if (
            typeof p.title === "string" &&
            typeof p.patch === "string" &&
            typeof p.evidenceRefId === "string" &&
            validIds.has(p.evidenceRefId)
          ) {
            verifiedPatches.push({
              title: p.title.slice(0, 140),
              patch: p.patch.slice(0, 1200),
              evidenceRefId: p.evidenceRefId,
            });
          } else {
            rejectedUncitedPatches++;
          }
        }

        byokEnhancement = {
          model,
          endpointHost,
          tokensUsed,
          estimatedCostUsd: actualCost,
          patches: verifiedPatches,
          rejectedUncitedPatches,
        };

        const { artifact } = await recordStepEvidence(ctx, {
          agentId: node.id,
          agentRole: node.role,
          toolName: "byok_llm_synthesize",
          target: endpointHost,
          inputSummary: { model, endpointHost, maxTokens, keyStored: false },
          outputSummary: {
            tokensUsed,
            verifiedPatches: verifiedPatches.length,
            rejectedUncitedPatches,
          },
          evidencePayload: {
            model,
            endpointHost,
            tokensUsed,
            estimatedCostUsd: actualCost,
            verifiedPatchesCount: verifiedPatches.length,
            rejectedUncitedPatches,
          },
          status: "ok",
          attemptCount: 1,
          latencyMs: llmLatency,
          guardrailDecision: {
            allowed: true,
            verdict: "ALLOW",
            rule: "BYOK_GROUNDED_OK",
            reason: `BYOK synthesis grounded (${verifiedPatches.length} verified patches, ${rejectedUncitedPatches} uncited rejected; zero key storage)`,
            target: endpointHost,
            checkedAt: new Date().toISOString(),
          },
        });
        node.evidenceRefIds.push(artifact.evidenceRefId);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        byokEnhancement = {
          model,
          endpointHost,
          tokensUsed: 0,
          estimatedCostUsd: 0,
          patches: [],
          rejectedUncitedPatches: 0,
          error: `BYOK call failed cleanly (fell back to deterministic report): ${msg}`,
        };
        const { artifact } = await recordStepEvidence(ctx, {
          agentId: node.id,
          agentRole: node.role,
          toolName: "byok_llm_synthesize",
          target: endpointHost,
          inputSummary: { model, endpointHost, keyStored: false },
          outputSummary: { fallbackToDeterministic: true, error: msg },
          evidencePayload: { model, endpointHost, fallbackToDeterministic: true, error: msg },
          status: "fallback_ok",
          attemptCount: 1,
          latencyMs: Math.max(1, Date.now() - llmStart),
          guardrailDecision: {
            allowed: true,
            verdict: "WARN",
            rule: "BYOK_FALLBACK_DETERMINISTIC",
            reason: `BYOK failed (${msg.slice(0, 80)}); preserved deterministic report`,
            target: endpointHost,
            checkedAt: new Date().toISOString(),
          },
          error: msg,
        });
        node.evidenceRefIds.push(artifact.evidenceRefId);
      } finally {
        clearTimeout(timer);
      }
    }
  }

  // Final sealing evidence link for the synthesized report
  const synthLatency = Math.max(1, Date.now() - start);
  const { artifact: sealArtifact } = await recordStepEvidence(ctx, {
    agentId: node.id,
    agentRole: node.role,
    toolName: "evidence_hash",
    target: plan.normalizedTargetUrl,
    inputSummary: {
      findingsCount: findings.length,
      checklistCount: remediationChecklist.length,
      byokMode: Boolean(byokEnhancement && !byokEnhancement.error),
    },
    outputSummary: {
      grade: scores.grade,
      overall: scores.overall,
      sealed: true,
    },
    evidencePayload: {
      executiveSummary,
      remediationChecklistCount: remediationChecklist.length,
      overallScore: scores.overall,
      grade: scores.grade,
    },
    status: "ok",
    attemptCount: 1,
    latencyMs: synthLatency,
    guardrailDecision: {
      allowed: true,
      verdict: "ALLOW",
      rule: "REPORT_SEALED_OK",
      reason: "Sealed final citation-grounded report into SHA-256 trace chain",
      checkedAt: new Date().toISOString(),
    },
  });
  node.evidenceRefIds.push(sealArtifact.evidenceRefId);
  node.completedAt = new Date().toISOString();
  node.latencyMs = Math.max(1, Date.now() - start);
  node.guardrailVerdict = "ALLOW";
  node.status = "succeeded";
  node.outputSummary = `Sealed citation-grounded report (${remediationChecklist.length} actions${byokEnhancement && !byokEnhancement.error ? ` + ${byokEnhancement.patches.length} BYOK patches` : ""})`;

  return { executiveSummary, remediationChecklist, byokEnhancement };
}
