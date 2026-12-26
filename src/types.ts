export type MissionProfileId =
  | "production_readiness"
  | "agentic_discoverability"
  | "ecommerce_stack"
  | "custom";

export type FaultInjectionMode =
  | "none"
  | "http_503"
  | "timeout"
  | "schema_drift"
  | "ssrf_attack";

export interface ByokConfig {
  /** Transient user-provided API key. Never stored, logged, or returned in traces. */
  apiKey: string;
  baseUrl?: string;
  model?: string;
  maxTokens?: number;
  maxEstimatedCostUsd?: number;
}

export interface BudgetConfig {
  maxSteps: number;
  maxTotalLatencyMs: number;
  perToolTimeoutMs: number;
  maxRetries: number;
  maxByokTokens: number;
  maxByokCostUsd: number;
}

export interface MissionSpec {
  missionId: string;
  targetUrl: string;
  profile: MissionProfileId;
  customPolicy?: string;
  simulateFailure: FaultInjectionMode;
  budgets: BudgetConfig;
  byok?: ByokConfig;
  requestedAt: string;
}

export interface MissionRequestInput {
  targetUrl: string;
  profile?: MissionProfileId;
  customPolicy?: string;
  simulateFailure?: FaultInjectionMode;
  budgets?: Partial<BudgetConfig>;
  byok?: ByokConfig;
}

export type AgentRole =
  | "PlannerAgent"
  | "ScoutAgent"
  | "InspectorAgent"
  | "GuardrailAuditorAgent"
  | "SynthesizerAgent";

export type AgentNodeStatus =
  | "pending"
  | "running"
  | "succeeded"
  | "degraded_recovered"
  | "blocked"
  | "failed"
  | "skipped";

export type GuardrailVerdict = "ALLOW" | "WARN" | "BLOCK";

export interface AgentNode {
  id: string;
  role: AgentRole;
  label: string;
  description: string;
  dependsOn: string[];
  tools: ToolName[];
  status: AgentNodeStatus;
  startedAt?: string;
  completedAt?: string;
  latencyMs?: number;
  retryCount: number;
  recoveryPath?: string;
  outputSummary?: string;
  guardrailVerdict?: GuardrailVerdict;
  evidenceRefIds: string[];
}

export interface DAGPlan {
  missionId: string;
  profile: MissionProfileId;
  normalizedTargetUrl: string;
  targetHost: string;
  stages: string[][];
  nodes: AgentNode[];
  policySummary: string[];
  estimatedMaxSteps: number;
}

export interface GuardrailDecision {
  allowed: boolean;
  verdict: GuardrailVerdict;
  rule: string;
  reason: string;
  target?: string;
  checkedAt: string;
  metadata?: Record<string, unknown>;
}

export type CircuitState = "CLOSED" | "OPEN" | "HALF_OPEN";

export interface CircuitTransition {
  from: CircuitState;
  to: CircuitState;
  reason: string;
  at: string;
}

export interface CircuitBreakerState {
  host: string;
  state: CircuitState;
  failureCount: number;
  successCount: number;
  failureThreshold: number;
  openUntilMs: number | null;
  lastError?: string;
  transitions: CircuitTransition[];
}

export type ToolName =
  | "http_probe"
  | "dom_extract"
  | "discovery_probe"
  | "schema_validate"
  | "evidence_hash"
  | "byok_llm_synthesize";

export type ToolCallStatus =
  | "ok"
  | "retried_ok"
  | "fallback_ok"
  | "blocked"
  | "error";

export interface ToolCallRecord {
  callId: string;
  stepIndex: number;
  agentId: string;
  agentRole: AgentRole;
  toolName: ToolName;
  target?: string;
  inputSummary: Record<string, unknown>;
  outputSummary: Record<string, unknown>;
  status: ToolCallStatus;
  attemptCount: number;
  latencyMs: number;
  guardrailDecision: GuardrailDecision;
  evidenceRefId: string;
  timestamp: string;
  error?: string;
}

export interface EvidenceArtifact {
  evidenceRefId: string;
  stepIndex: number;
  agentId: string;
  agentRole: AgentRole;
  toolName: ToolName;
  timestamp: string;
  inputDigest: string;
  outputDigest: string;
  guardrailVerdict: GuardrailVerdict;
  prevHash: string;
  entryHash: string;
  payload: Record<string, unknown>;
}

export interface RedirectHop {
  from: string;
  to: string;
  status: number;
  latencyMs: number;
  ssrfVerdict: GuardrailVerdict;
}

export interface SecurityHeadersAudit {
  present: Record<string, string>;
  missing: string[];
  score: number;
}

export interface ServerFingerprint {
  server: string | null;
  poweredBy: string | null;
  cdn: string | null;
  cacheStatus: string | null;
  platformHints: string[];
  tlsHttps: boolean;
}

export interface HttpProbeOutput {
  requestedUrl: string;
  finalUrl: string;
  statusCode: number;
  ok: boolean;
  redirectChain: RedirectHop[];
  ttfbMs: number;
  totalMs: number;
  contentType: string;
  bodyBytes: number;
  truncated: boolean;
  securityHeaders: SecurityHeadersAudit;
  fingerprint: ServerFingerprint;
  rawHeaders: Record<string, string>;
  bodySnippet: string;
}

export interface DomExtractOutput {
  url: string;
  title: string | null;
  metaDescription: string | null;
  canonical: string | null;
  lang: string | null;
  viewport: string | null;
  openGraph: Record<string, string>;
  twitterCard: Record<string, string>;
  jsonLd: {
    count: number;
    types: string[];
    invalidBlocks: number;
  };
  scripts: {
    total: number;
    inline: number;
    external: number;
    deferredOrAsync: number;
    thirdPartyHosts: string[];
  };
  trackingPixels: string[];
  a11yBasics: {
    hasLang: boolean;
    hasTitle: boolean;
    h1Count: number;
    imgTotal: number;
    imgMissingAlt: number;
    hasMainLandmark: boolean;
    hasSkipLink: boolean;
  };
  commerceSignals: string[];
}

export interface DiscoveryEndpointResult {
  path: string;
  url: string;
  statusCode: number | null;
  exists: boolean;
  latencyMs: number;
  contentType: string | null;
  bodyBytes: number;
  summary: string;
  parsedMeta?: Record<string, unknown>;
  error?: string;
}

export interface DiscoveryProbeOutput {
  origin: string;
  endpointsChecked: number;
  endpointsFound: number;
  results: DiscoveryEndpointResult[];
}

export interface SchemaValidationError {
  path: string;
  keyword: string;
  message: string;
}

export interface SchemaValidationResult {
  valid: boolean;
  schemaId: string;
  checkedFields: number;
  errors: SchemaValidationError[];
}

export interface BudgetUsage {
  stepsUsed: number;
  maxSteps: number;
  elapsedMs: number;
  maxTotalLatencyMs: number;
  byokTokensUsed: number;
  maxByokTokens: number;
  byokEstimatedCostUsd: number;
  maxByokCostUsd: number;
}

export interface ResilienceEvent {
  type: "retry" | "fallback" | "circuit_open" | "schema_repair" | "ssrf_blocked";
  agentId: string;
  detail: string;
  at: string;
}

export interface ExecutionTrace {
  schemaVersion: "1.0.0";
  missionId: string;
  mission: Omit<MissionSpec, "byok"> & {
    byokEnabled: boolean;
    byokModel?: string;
  };
  dag: DAGPlan;
  toolCalls: ToolCallRecord[];
  guardrails: GuardrailDecision[];
  circuitBreakers: CircuitBreakerState[];
  evidenceChain: EvidenceArtifact[];
  genesisHash: string;
  traceDigest: string;
  budgetUsage: BudgetUsage;
  startedAt: string;
  completedAt: string;
  totalLatencyMs: number;
  resilienceEvents: ResilienceEvent[];
}

export type FindingSeverity = "critical" | "high" | "medium" | "low" | "info";
export type FindingCategory =
  | "security"
  | "performance"
  | "discoverability"
  | "resilience"
  | "accessibility"
  | "commerce";

export interface AuditFinding {
  id: string;
  severity: FindingSeverity;
  category: FindingCategory;
  title: string;
  detail: string;
  remediation: string;
  evidenceRefId: string;
  evidenceSha256: string;
  verified: boolean;
}

export interface ScoreCard {
  overall: number;
  grade: "A+" | "A" | "B" | "C" | "D" | "F";
  security: number;
  performance: number;
  discoverability: number;
  resilience: number;
}

export interface AuditorSummary {
  integrityValid: boolean;
  verifiedChainLength: number;
  recomputedDigest: string;
  guardrailBlocks: number;
  guardrailWarnings: number;
  policyViolations: string[];
  rejectedUncitedClaims: number;
  validatedFindingsCount: number;
  resilienceStatus: "nominal" | "self_healed" | "degraded_recovered" | "blocked";
}

export interface ByokEnhancementResult {
  model: string;
  endpointHost: string;
  tokensUsed: number;
  estimatedCostUsd: number;
  patches: Array<{
    title: string;
    patch: string;
    evidenceRefId: string;
  }>;
  rejectedUncitedPatches: number;
  error?: string;
}

export interface VerificationReport {
  missionId: string;
  targetUrl: string;
  profile: MissionProfileId;
  generatedAt: string;
  mode: "deterministic" | "deterministic+byok";
  scores: ScoreCard;
  executiveSummary: string;
  detectedStack: string[];
  findings: AuditFinding[];
  remediationChecklist: Array<{
    priority: number;
    action: string;
    category: FindingCategory;
    evidenceRefId: string;
  }>;
  auditor: AuditorSummary;
  byokEnhancement?: ByokEnhancementResult;
  trace: ExecutionTrace;
}

export interface IntegrityVerificationResult {
  valid: boolean;
  expectedDigest: string;
  recomputedDigest: string;
  verifiedSteps: number;
  totalSteps: number;
  brokenAtStep: number | null;
  errors: string[];
}

export interface TraceDiffReport {
  baselineMissionId: string;
  candidateMissionId: string;
  baselineTarget: string;
  candidateTarget: string;
  summary: "improved" | "regressed" | "unchanged" | "mixed";
  regressionCount: number;
  improvementCount: number;
  integrity: {
    baselineValid: boolean;
    candidateValid: boolean;
  };
  latencyDelta: {
    baselineTtfbMs: number | null;
    candidateTtfbMs: number | null;
    ttfbDeltaMs: number | null;
    baselineTotalMs: number;
    candidateTotalMs: number;
    totalDeltaMs: number;
    totalDeltaPct: number | null;
  };
  statusCodeChange: {
    baseline: number | null;
    candidate: number | null;
    changed: boolean;
  };
  securityHeaderDiff: {
    dropped: string[];
    added: string[];
    unchanged: string[];
  };
  discoveryEndpointDiff: {
    lost: string[];
    gained: string[];
    statusChanged: Array<{ path: string; from: number | null; to: number | null }>;
  };
  schemaDriftDiff: {
    baselineErrors: number;
    candidateErrors: number;
    delta: number;
  };
  resilienceDelta: {
    baselineEvents: number;
    candidateEvents: number;
    baselineBlocks: number;
    candidateBlocks: number;
  };
  regressions: Array<{
    severity: FindingSeverity;
    area: string;
    message: string;
  }>;
  improvements: Array<{
    area: string;
    message: string;
  }>;
}

export interface MissionProfileDescriptor {
  id: MissionProfileId;
  name: string;
  tagline: string;
  description: string;
  defaultBudgets: BudgetConfig;
  focusPillars: string[];
  defaultDiscoveryPaths: string[];
}
