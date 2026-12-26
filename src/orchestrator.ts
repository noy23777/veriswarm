import {
  MISSION_PROFILES,
  runGuardrailAuditorAgent,
  runInspectorAgent,
  runPlannerAgent,
  runScoutAgent,
  runSynthesizerAgent,
  type CandidateFindingInput,
  type ExecutionContext,
} from "./agents.js";
import { GENESIS_HASH, verifyTraceIntegrity } from "./crypto.js";
import { BudgetTracker, CircuitBreakerRegistry, DEFAULT_BUDGETS } from "./guardrails.js";
import type { FetchLike } from "./tools.js";
import type {
  BudgetConfig,
  ExecutionTrace,
  FaultInjectionMode,
  MissionProfileId,
  MissionRequestInput,
  MissionSpec,
  VerificationReport,
} from "./types.js";

export interface OrchestratorRunOptions {
  fetchFn?: FetchLike;
  deterministicTiming?: boolean;
  /** Optional synthetic candidate findings for testing GuardrailAuditorAgent's anti-hallucination gate */
  injectCandidateFindings?: CandidateFindingInput[];
}

function resolveProfile(profile?: MissionProfileId): MissionProfileId {
  if (profile && profile in MISSION_PROFILES) {
    return profile;
  }
  return "production_readiness";
}

function resolveFaultMode(mode?: FaultInjectionMode): FaultInjectionMode {
  const valid: FaultInjectionMode[] = [
    "none",
    "http_503",
    "timeout",
    "schema_drift",
    "ssrf_attack",
  ];
  return mode && valid.includes(mode) ? mode : "none";
}

function mergeBudgets(
  profile: MissionProfileId,
  override?: Partial<BudgetConfig>,
): BudgetConfig {
  const base = MISSION_PROFILES[profile].defaultBudgets ?? DEFAULT_BUDGETS;
  return {
    maxSteps: Math.max(4, Math.min(30, override?.maxSteps ?? base.maxSteps)),
    maxTotalLatencyMs: Math.max(
      2_000,
      Math.min(45_000, override?.maxTotalLatencyMs ?? base.maxTotalLatencyMs),
    ),
    perToolTimeoutMs: Math.max(
      500,
      Math.min(15_000, override?.perToolTimeoutMs ?? base.perToolTimeoutMs),
    ),
    maxRetries: Math.max(0, Math.min(4, override?.maxRetries ?? base.maxRetries)),
    maxByokTokens: Math.max(100, Math.min(4_000, override?.maxByokTokens ?? base.maxByokTokens)),
    maxByokCostUsd: Math.max(0.001, Math.min(1.0, override?.maxByokCostUsd ?? base.maxByokCostUsd)),
  };
}

/**
 * VeriSwarm 5-Agent DAG Orchestrator.
 * Every invocation creates a completely isolated request-scoped ExecutionContext
 * (no global mutable state across Cloudflare Worker isolates).
 */
export async function runVerificationMission(
  input: MissionRequestInput,
  options: OrchestratorRunOptions = {},
): Promise<VerificationReport> {
  const startedAtMs = Date.now();
  const startedAt = new Date(startedAtMs).toISOString();
  const profile = resolveProfile(input.profile);
  const simulateFailure = resolveFaultMode(input.simulateFailure);
  const budgets = mergeBudgets(profile, input.budgets);

  const mission: MissionSpec = {
    missionId: `ms-${crypto.randomUUID().slice(0, 12)}`,
    targetUrl: String(input.targetUrl ?? "").trim(),
    profile,
    customPolicy: input.customPolicy?.trim() || undefined,
    simulateFailure,
    budgets,
    byok: input.byok?.apiKey ? input.byok : undefined,
    requestedAt: startedAt,
  };

  const ctx: ExecutionContext = {
    mission,
    fetchFn: options.fetchFn ?? fetch,
    budgets: new BudgetTracker(budgets),
    circuitBreakers: new CircuitBreakerRegistry(2, 15_000),
    toolCalls: [],
    guardrails: [],
    evidenceChain: [],
    resilienceEvents: [],
    lastHash: GENESIS_HASH,
    deterministicTiming: options.deterministicTiming ?? false,
  };

  // Stage 1: PlannerAgent
  const { plan, initialGuardrail } = await runPlannerAgent(ctx);

  const nodeById = new Map(plan.nodes.map((n) => [n.id, n]));
  const scoutNode = nodeById.get("node-scout")!;
  const inspectorNode = nodeById.get("node-inspector")!;
  const auditorNode = nodeById.get("node-auditor")!;
  const synthesizerNode = nodeById.get("node-synthesizer")!;

  // Short-circuit cleanly if PlannerAgent blocked the target URL (e.g. direct SSRF target)
  if (!initialGuardrail.allowed) {
    scoutNode.status = "skipped";
    scoutNode.outputSummary = "Skipped: Planner SSRF guardrail blocked target URL";
    inspectorNode.status = "skipped";
    inspectorNode.outputSummary = "Skipped: upstream target blocked";
    auditorNode.status = "succeeded";
    auditorNode.guardrailVerdict = "BLOCK";
    auditorNode.completedAt = new Date().toISOString();
    auditorNode.latencyMs = 1;
    auditorNode.outputSummary = `Confirmed policy block (${initialGuardrail.rule}); zero outbound egress executed`;
    synthesizerNode.status = "succeeded";
    synthesizerNode.guardrailVerdict = "BLOCK";
    synthesizerNode.completedAt = new Date().toISOString();
    synthesizerNode.latencyMs = 1;
    synthesizerNode.outputSummary = "Emitted blocked-mission security report";

    const completedAt = new Date().toISOString();
    const totalLatencyMs = Math.max(1, Date.now() - startedAtMs);
    const trace = buildExecutionTrace(ctx, plan, startedAt, completedAt, totalLatencyMs);
    const integrity = await verifyTraceIntegrity(trace);
    const ev0 = trace.evidenceChain[0]!;

    return {
      missionId: mission.missionId,
      targetUrl: mission.targetUrl,
      profile,
      generatedAt: completedAt,
      mode: "deterministic",
      scores: {
        overall: 0,
        grade: "F",
        security: 0,
        performance: 0,
        discoverability: 0,
        resilience: 100,
      },
      executiveSummary: `Mission blocked before network egress by VeriSwarm SSRF Guardrail (${initialGuardrail.rule}): ${initialGuardrail.reason}. Cryptographic audit trail recorded with zero private-network exposure.`,
      detectedStack: [],
      findings: [
        {
          id: "fnd-01",
          severity: "critical",
          category: "security",
          title: `Target URL blocked by SSRF policy (${initialGuardrail.rule})`,
          detail: initialGuardrail.reason,
          remediation:
            "Provide a public HTTP/HTTPS domain. Private IPv4/IPv6 ranges, localhost, internal TLDs, and cloud metadata IPs are strictly blocked.",
          evidenceRefId: ev0.evidenceRefId,
          evidenceSha256: ev0.entryHash,
          verified: true,
        },
      ],
      remediationChecklist: [
        {
          priority: 1,
          action: "Supply a publicly routable HTTPS URL to run a live verification mission.",
          category: "security",
          evidenceRefId: ev0.evidenceRefId,
        },
      ],
      auditor: {
        integrityValid: integrity.valid,
        verifiedChainLength: trace.evidenceChain.length,
        recomputedDigest: integrity.recomputedDigest,
        guardrailBlocks: 1,
        guardrailWarnings: 0,
        policyViolations: [`${initialGuardrail.rule}: ${initialGuardrail.reason}`],
        rejectedUncitedClaims: 0,
        validatedFindingsCount: 1,
        resilienceStatus: "blocked",
      },
      trace,
    };
  }

  // Stage 2: ScoutAgent
  const scoutResult = await runScoutAgent(ctx, plan, scoutNode);

  // Stage 3: InspectorAgent
  const inspectorResult = await runInspectorAgent(ctx, plan, inspectorNode, scoutResult);

  // Stage 4: GuardrailAuditorAgent
  const { scores, findings, auditorSummary } = await runGuardrailAuditorAgent(
    ctx,
    auditorNode,
    scoutResult,
    inspectorResult,
    options.injectCandidateFindings,
  );

  // Stage 5: SynthesizerAgent
  const { executiveSummary, remediationChecklist, byokEnhancement } = await runSynthesizerAgent(
    ctx,
    plan,
    synthesizerNode,
    scores,
    findings,
    scoutResult.detectedStack,
    auditorSummary,
  );

  const completedAt = new Date().toISOString();
  const totalLatencyMs = Math.max(1, Date.now() - startedAtMs);
  const trace = buildExecutionTrace(ctx, plan, startedAt, completedAt, totalLatencyMs);

  // Final independent cryptographic chain verification across all 5 agents including sealed report
  const finalIntegrity = await verifyTraceIntegrity(trace);
  const finalAuditor = {
    ...auditorSummary,
    integrityValid: finalIntegrity.valid,
    verifiedChainLength: finalIntegrity.verifiedSteps,
    recomputedDigest: finalIntegrity.recomputedDigest,
  };

  return {
    missionId: mission.missionId,
    targetUrl: plan.normalizedTargetUrl,
    profile,
    generatedAt: completedAt,
    mode:
      byokEnhancement && !byokEnhancement.error ? "deterministic+byok" : "deterministic",
    scores,
    executiveSummary,
    detectedStack: scoutResult.detectedStack,
    findings,
    remediationChecklist,
    auditor: finalAuditor,
    byokEnhancement,
    trace,
  };
}

function buildExecutionTrace(
  ctx: ExecutionContext,
  plan: ExecutionTrace["dag"],
  startedAt: string,
  completedAt: string,
  totalLatencyMs: number,
): ExecutionTrace {
  // Explicitly omit `byok` credentials so API keys are NEVER serialized into traces
  const sanitizedMission: ExecutionTrace["mission"] = {
    missionId: ctx.mission.missionId,
    targetUrl: ctx.mission.targetUrl,
    profile: ctx.mission.profile,
    customPolicy: ctx.mission.customPolicy,
    simulateFailure: ctx.mission.simulateFailure,
    budgets: ctx.mission.budgets,
    requestedAt: ctx.mission.requestedAt,
    byokEnabled: Boolean(ctx.mission.byok?.apiKey),
    byokModel: ctx.mission.byok?.apiKey
      ? ctx.mission.byok.model || "gpt-4o-mini"
      : undefined,
  };

  return {
    schemaVersion: "1.0.0",
    missionId: ctx.mission.missionId,
    mission: sanitizedMission,
    dag: plan,
    toolCalls: ctx.toolCalls,
    guardrails: ctx.guardrails,
    circuitBreakers: ctx.circuitBreakers.snapshots(),
    evidenceChain: ctx.evidenceChain,
    genesisHash: GENESIS_HASH,
    traceDigest: ctx.lastHash,
    budgetUsage: ctx.budgets.snapshot(),
    startedAt,
    completedAt,
    totalLatencyMs,
    resilienceEvents: ctx.resilienceEvents,
  };
}
