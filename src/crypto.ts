import type {
  AgentRole,
  EvidenceArtifact,
  ExecutionTrace,
  GuardrailVerdict,
  IntegrityVerificationResult,
  ToolName,
} from "./types.js";

export const GENESIS_HASH =
  "0000000000000000000000000000000000000000000000000000000000000000";

const encoder = new TextEncoder();

/**
 * Deterministic canonical JSON serializer with lexicographically sorted keys.
 * Ensures identical hashes across Workers, Node, and browser runtimes.
 */
export function canonicalizeJson(value: unknown): string {
  if (value === null || value === undefined) {
    return "null";
  }
  if (typeof value === "boolean" || typeof value === "number") {
    return Number.isFinite(value as number) || typeof value === "boolean"
      ? JSON.stringify(value)
      : "null";
  }
  if (typeof value === "string") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeJson(item)).join(",")}]`;
  }
  if (typeof value === "object") {
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record)
      .filter((k) => record[k] !== undefined)
      .sort();
    const parts = keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJson(record[k])}`);
    return `{${parts.join(",")}}`;
  }
  return JSON.stringify(String(value));
}

export async function sha256Hex(input: string): Promise<string> {
  const bytes = encoder.encode(input);
  const digestBuffer = await crypto.subtle.digest("SHA-256", bytes);
  const view = new Uint8Array(digestBuffer);
  let hex = "";
  for (let i = 0; i < view.length; i++) {
    hex += view[i]!.toString(16).padStart(2, "0");
  }
  return hex;
}

export interface CreateEvidenceParams {
  evidenceRefId: string;
  stepIndex: number;
  agentId: string;
  agentRole: AgentRole;
  toolName: ToolName;
  timestamp: string;
  input: Record<string, unknown>;
  payload: Record<string, unknown>;
  guardrailVerdict: GuardrailVerdict;
  prevHash: string;
}

async function computeChainEntryHash(fields: {
  prevHash: string;
  stepIndex: number;
  agentId: string;
  agentRole: AgentRole;
  toolName: ToolName;
  timestamp: string;
  inputDigest: string;
  outputDigest: string;
  guardrailVerdict: GuardrailVerdict;
}): Promise<string> {
  return sha256Hex(canonicalizeJson(fields));
}

/**
 * Creates a tamper-evident EvidenceArtifact chained to the previous step's SHA-256 hash.
 */
export async function createEvidenceArtifact(
  params: CreateEvidenceParams,
): Promise<EvidenceArtifact> {
  const inputDigest = await sha256Hex(canonicalizeJson(params.input));
  const outputDigest = await sha256Hex(canonicalizeJson(params.payload));
  const entryHash = await computeChainEntryHash({
    prevHash: params.prevHash,
    stepIndex: params.stepIndex,
    agentId: params.agentId,
    agentRole: params.agentRole,
    toolName: params.toolName,
    timestamp: params.timestamp,
    inputDigest,
    outputDigest,
    guardrailVerdict: params.guardrailVerdict,
  });

  return {
    evidenceRefId: params.evidenceRefId,
    stepIndex: params.stepIndex,
    agentId: params.agentId,
    agentRole: params.agentRole,
    toolName: params.toolName,
    timestamp: params.timestamp,
    inputDigest,
    outputDigest,
    guardrailVerdict: params.guardrailVerdict,
    prevHash: params.prevHash,
    entryHash,
    payload: params.payload,
  };
}

/**
 * Independently recomputes every payload digest and SHA-256 link in an ExecutionTrace
 * to detect any post-hoc tampering, truncation, or re-ordering.
 */
export async function verifyTraceIntegrity(
  input: Pick<ExecutionTrace, "evidenceChain"> & {
    genesisHash?: string;
    traceDigest?: string;
  },
): Promise<IntegrityVerificationResult> {
  const chain = Array.isArray(input.evidenceChain) ? input.evidenceChain : [];
  const genesis = input.genesisHash ?? GENESIS_HASH;
  const expectedDigest = input.traceDigest ?? (chain.length > 0 ? chain[chain.length - 1]!.entryHash : genesis);
  const errors: string[] = [];

  if (genesis !== GENESIS_HASH) {
    errors.push(`Invalid genesisHash: expected ${GENESIS_HASH}, got ${genesis}`);
  }

  let runningPrev = genesis;
  let verifiedSteps = 0;
  let brokenAtStep: number | null = null;

  for (let i = 0; i < chain.length; i++) {
    const artifact = chain[i]!;
    if (artifact.prevHash !== runningPrev) {
      errors.push(
        `Step ${artifact.stepIndex} (${artifact.evidenceRefId}): prevHash mismatch (expected ${runningPrev.slice(0, 12)}..., got ${artifact.prevHash.slice(0, 12)}...)`,
      );
      if (brokenAtStep === null) brokenAtStep = artifact.stepIndex;
    }

    const recomputedOutputDigest = await sha256Hex(canonicalizeJson(artifact.payload));
    if (recomputedOutputDigest !== artifact.outputDigest) {
      errors.push(
        `Step ${artifact.stepIndex} (${artifact.evidenceRefId}): payload tampered — outputDigest mismatch`,
      );
      if (brokenAtStep === null) brokenAtStep = artifact.stepIndex;
    }

    const recomputedEntryHash = await computeChainEntryHash({
      prevHash: artifact.prevHash,
      stepIndex: artifact.stepIndex,
      agentId: artifact.agentId,
      agentRole: artifact.agentRole,
      toolName: artifact.toolName,
      timestamp: artifact.timestamp,
      inputDigest: artifact.inputDigest,
      outputDigest: recomputedOutputDigest,
      guardrailVerdict: artifact.guardrailVerdict,
    });

    if (recomputedEntryHash !== artifact.entryHash) {
      errors.push(
        `Step ${artifact.stepIndex} (${artifact.evidenceRefId}): entryHash mismatch (expected ${recomputedEntryHash.slice(0, 12)}..., got ${artifact.entryHash.slice(0, 12)}...)`,
      );
      if (brokenAtStep === null) brokenAtStep = artifact.stepIndex;
    } else if (
      artifact.prevHash === runningPrev &&
      recomputedOutputDigest === artifact.outputDigest
    ) {
      verifiedSteps++;
    }

    runningPrev = recomputedEntryHash;
  }

  const recomputedDigest = runningPrev;
  if (recomputedDigest !== expectedDigest) {
    errors.push(
      `Final traceDigest mismatch (expected ${expectedDigest.slice(0, 12)}..., recomputed ${recomputedDigest.slice(0, 12)}...)`,
    );
    if (brokenAtStep === null) brokenAtStep = chain.length > 0 ? chain[chain.length - 1]!.stepIndex : 0;
  }

  return {
    valid: errors.length === 0,
    expectedDigest,
    recomputedDigest,
    verifiedSteps,
    totalSteps: chain.length,
    brokenAtStep,
    errors,
  };
}
