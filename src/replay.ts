import { verifyTraceIntegrity } from "./crypto.js";
import type {
  DiscoveryProbeOutput,
  ExecutionTrace,
  FindingSeverity,
  HttpProbeOutput,
  SchemaValidationResult,
  TraceDiffReport,
  VerificationReport,
} from "./types.js";

function extractTrace(input: ExecutionTrace | VerificationReport): ExecutionTrace {
  if ("trace" in input && input.trace && Array.isArray(input.trace.evidenceChain)) {
    return input.trace;
  }
  return input as ExecutionTrace;
}

function getPrimaryHttpProbe(trace: ExecutionTrace): HttpProbeOutput | null {
  const art = trace.evidenceChain.find(
    (e) => e.toolName === "http_probe" && typeof e.payload["statusCode"] === "number" && "securityHeaders" in e.payload,
  );
  return art ? (art.payload as unknown as HttpProbeOutput) : null;
}

function getDiscoveryMap(trace: ExecutionTrace): Map<string, { exists: boolean; statusCode: number | null }> {
  const map = new Map<string, { exists: boolean; statusCode: number | null }>();
  for (const ev of trace.evidenceChain) {
    if (ev.toolName !== "discovery_probe") continue;
    const payload = ev.payload as unknown as Partial<DiscoveryProbeOutput>;
    if (!Array.isArray(payload.results)) continue;
    for (const r of payload.results) {
      map.set(r.path, { exists: r.exists, statusCode: r.statusCode });
    }
  }
  return map;
}

function getSchemaErrorCount(trace: ExecutionTrace): number {
  let total = 0;
  for (const ev of trace.evidenceChain) {
    if (ev.toolName !== "schema_validate") continue;
    const direct = ev.payload as unknown as Partial<SchemaValidationResult>;
    if (Array.isArray(direct.errors)) {
      total += direct.errors.length;
    } else if (
      ev.payload["validation"] &&
      typeof ev.payload["validation"] === "object" &&
      Array.isArray((ev.payload["validation"] as Partial<SchemaValidationResult>).errors)
    ) {
      total += (ev.payload["validation"] as SchemaValidationResult).errors.length;
    }
  }
  return total;
}

/**
 * Deterministic trace comparator (`diffTraces(traceA, traceB)`).
 * Flags regressions in latency, HTTP status, security headers, machine-readable endpoints,
 * schema drift, and cryptographic chain integrity between two verification runs.
 */
export async function diffTraces(
  baselineInput: ExecutionTrace | VerificationReport,
  candidateInput: ExecutionTrace | VerificationReport,
): Promise<TraceDiffReport> {
  const baseline = extractTrace(baselineInput);
  const candidate = extractTrace(candidateInput);

  const [baseIntegrity, candIntegrity] = await Promise.all([
    verifyTraceIntegrity(baseline),
    verifyTraceIntegrity(candidate),
  ]);

  const baseHttp = getPrimaryHttpProbe(baseline);
  const candHttp = getPrimaryHttpProbe(candidate);

  const regressions: Array<{ severity: FindingSeverity; area: string; message: string }> = [];
  const improvements: Array<{ area: string; message: string }> = [];

  if (!baseIntegrity.valid) {
    regressions.push({
      severity: "critical",
      area: "integrity",
      message: `Baseline trace cryptographic SHA-256 chain is INVALID (${baseIntegrity.errors[0] ?? "hash mismatch"})`,
    });
  }
  if (!candIntegrity.valid) {
    regressions.push({
      severity: "critical",
      area: "integrity",
      message: `Candidate trace cryptographic SHA-256 chain is INVALID (${candIntegrity.errors[0] ?? "hash mismatch"})`,
    });
  }

  // HTTP status regression/improvement
  const baseStatus = baseHttp?.statusCode ?? null;
  const candStatus = candHttp?.statusCode ?? null;
  const statusChanged = baseStatus !== candStatus;
  if (statusChanged) {
    const baseOk = baseStatus !== null && baseStatus >= 200 && baseStatus < 400;
    const candOk = candStatus !== null && candStatus >= 200 && candStatus < 400;
    if (baseOk && !candOk) {
      regressions.push({
        severity: "critical",
        area: "availability",
        message: `HTTP status regressed from ${baseStatus} to ${candStatus ?? "unreachable"}`,
      });
    } else if (!baseOk && candOk) {
      improvements.push({
        area: "availability",
        message: `HTTP status recovered from ${baseStatus ?? "unreachable"} to ${candStatus}`,
      });
    }
  }

  // Latency delta
  const baselineTtfbMs = baseHttp?.ttfbMs ?? null;
  const candidateTtfbMs = candHttp?.ttfbMs ?? null;
  const ttfbDeltaMs =
    baselineTtfbMs !== null && candidateTtfbMs !== null
      ? candidateTtfbMs - baselineTtfbMs
      : null;
  const totalDeltaMs = candidate.totalLatencyMs - baseline.totalLatencyMs;
  const totalDeltaPct =
    baseline.totalLatencyMs > 0
      ? Number(((totalDeltaMs / baseline.totalLatencyMs) * 100).toFixed(1))
      : null;

  if (ttfbDeltaMs !== null && ttfbDeltaMs >= 200) {
    regressions.push({
      severity: ttfbDeltaMs >= 500 ? "high" : "medium",
      area: "performance",
      message: `TTFB regressed by +${ttfbDeltaMs}ms (${baselineTtfbMs}ms -> ${candidateTtfbMs}ms)`,
    });
  } else if (ttfbDeltaMs !== null && ttfbDeltaMs <= -150) {
    improvements.push({
      area: "performance",
      message: `TTFB improved by ${Math.abs(ttfbDeltaMs)}ms (${baselineTtfbMs}ms -> ${candidateTtfbMs}ms)`,
    });
  }

  // Security headers diff
  const baseHeaders = new Set(Object.keys(baseHttp?.securityHeaders.present ?? {}));
  const candHeaders = new Set(Object.keys(candHttp?.securityHeaders.present ?? {}));
  const dropped = [...baseHeaders].filter((h) => !candHeaders.has(h)).sort();
  const added = [...candHeaders].filter((h) => !baseHeaders.has(h)).sort();
  const unchanged = [...baseHeaders].filter((h) => candHeaders.has(h)).sort();

  for (const h of dropped) {
    regressions.push({
      severity:
        h === "content-security-policy" || h === "strict-transport-security"
          ? "high"
          : "medium",
      area: "security_headers",
      message: `Security header dropped: "${h}" was present in baseline but missing in candidate`,
    });
  }
  for (const h of added) {
    improvements.push({
      area: "security_headers",
      message: `Security header added: "${h}"`,
    });
  }

  // Discovery endpoints diff
  const baseDisc = getDiscoveryMap(baseline);
  const candDisc = getDiscoveryMap(candidate);
  const allPaths = [...new Set([...baseDisc.keys(), ...candDisc.keys()])].sort();
  const lost: string[] = [];
  const gained: string[] = [];
  const statusChangedEndpoints: Array<{ path: string; from: number | null; to: number | null }> = [];

  for (const p of allPaths) {
    const b = baseDisc.get(p);
    const c = candDisc.get(p);
    if (b?.exists && !c?.exists) {
      lost.push(p);
      regressions.push({
        severity: "medium",
        area: "discoverability",
        message: `Machine-readable endpoint lost: ${p} (was HTTP ${b.statusCode}, now ${c?.statusCode ?? "absent"})`,
      });
    } else if (!b?.exists && c?.exists) {
      gained.push(p);
      improvements.push({
        area: "discoverability",
        message: `Machine-readable endpoint published: ${p} (HTTP ${c.statusCode})`,
      });
    }
    if (b && c && b.statusCode !== c.statusCode) {
      statusChangedEndpoints.push({ path: p, from: b.statusCode, to: c.statusCode });
    }
  }

  // Schema drift diff
  const baselineErrors = getSchemaErrorCount(baseline);
  const candidateErrors = getSchemaErrorCount(candidate);
  const schemaDelta = candidateErrors - baselineErrors;
  if (schemaDelta > 0) {
    regressions.push({
      severity: "high",
      area: "schema",
      message: `Schema drift increased by +${schemaDelta} error(s) (${baselineErrors} -> ${candidateErrors})`,
    });
  } else if (schemaDelta < 0) {
    improvements.push({
      area: "schema",
      message: `Schema validation errors decreased (${baselineErrors} -> ${candidateErrors})`,
    });
  }

  const baselineBlocks = baseline.guardrails.filter((g) => g.verdict === "BLOCK").length;
  const candidateBlocks = candidate.guardrails.filter((g) => g.verdict === "BLOCK").length;

  let summary: TraceDiffReport["summary"] = "unchanged";
  if (regressions.length > 0 && improvements.length > 0) summary = "mixed";
  else if (regressions.length > 0) summary = "regressed";
  else if (improvements.length > 0) summary = "improved";

  return {
    baselineMissionId: baseline.missionId,
    candidateMissionId: candidate.missionId,
    baselineTarget: baseline.dag.normalizedTargetUrl,
    candidateTarget: candidate.dag.normalizedTargetUrl,
    summary,
    regressionCount: regressions.length,
    improvementCount: improvements.length,
    integrity: {
      baselineValid: baseIntegrity.valid,
      candidateValid: candIntegrity.valid,
    },
    latencyDelta: {
      baselineTtfbMs,
      candidateTtfbMs,
      ttfbDeltaMs,
      baselineTotalMs: baseline.totalLatencyMs,
      candidateTotalMs: candidate.totalLatencyMs,
      totalDeltaMs,
      totalDeltaPct,
    },
    statusCodeChange: {
      baseline: baseStatus,
      candidate: candStatus,
      changed: statusChanged,
    },
    securityHeaderDiff: {
      dropped,
      added,
      unchanged,
    },
    discoveryEndpointDiff: {
      lost,
      gained,
      statusChanged: statusChangedEndpoints,
    },
    schemaDriftDiff: {
      baselineErrors,
      candidateErrors,
      delta: schemaDelta,
    },
    resilienceDelta: {
      baselineEvents: baseline.resilienceEvents.length,
      candidateEvents: candidate.resilienceEvents.length,
      baselineBlocks,
      candidateBlocks,
    },
    regressions,
    improvements,
  };
}
