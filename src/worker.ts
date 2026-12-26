import { MISSION_PROFILES } from "./agents.js";
import { verifyTraceIntegrity } from "./crypto.js";
import { runVerificationMission } from "./orchestrator.js";
import { diffTraces } from "./replay.js";
import { MISSION_REQUEST_SCHEMA, validateJsonSchema } from "./schema.js";
import type { FetchLike } from "./tools.js";
import type { ExecutionTrace, MissionRequestInput, VerificationReport } from "./types.js";
import { renderMissionControlHtml } from "./ui.js";

export interface WorkerEnv {
  ENVIRONMENT?: string;
}

export interface HandleRequestOptions {
  fetchFn?: FetchLike;
  deterministicTiming?: boolean;
}

const CORS_HEADERS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
};

const SECURITY_HEADERS: Record<string, string> = {
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "SAMEORIGIN",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
};

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...CORS_HEADERS,
      ...SECURITY_HEADERS,
    },
  });
}

function textResponse(body: string, contentType: string, status = 200): Response {
  return new Response(body, {
    status,
    headers: {
      "Content-Type": contentType,
      ...CORS_HEADERS,
      ...SECURITY_HEADERS,
    },
  });
}

async function parseJsonBody(request: Request): Promise<{ ok: true; data: unknown } | { ok: false; error: string }> {
  const raw = await request.text();
  if (raw.length > 2_000_000) {
    return { ok: false, error: "Request body exceeds 2MB safety cap" };
  }
  try {
    return { ok: true, data: JSON.parse(raw) as unknown };
  } catch {
    return { ok: false, error: "Invalid JSON payload" };
  }
}

export async function handleRequest(
  request: Request,
  _env?: WorkerEnv,
  options: HandleRequestOptions = {},
): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method.toUpperCase();

  if (method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }

  // Mission Control UI
  if (method === "GET" && path === "/") {
    return new Response(renderMissionControlHtml(), {
      status: 200,
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "public, max-age=60",
        "Content-Security-Policy":
          "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'self'",
        ...SECURITY_HEADERS,
      },
    });
  }

  // Self-discoverability endpoints (so VeriSwarm scores A+ when auditing itself!)
  if (method === "GET" && path === "/robots.txt") {
    return textResponse(
      "User-agent: *\nAllow: /\nSitemap: https://veriswarm.usesitemirror.com/sitemap.xml\n",
      "text/plain; charset=utf-8",
    );
  }
  if (method === "GET" && path === "/sitemap.xml") {
    return textResponse(
      `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://veriswarm.usesitemirror.com/</loc></url><url><loc>https://veriswarm.usesitemirror.com/api/profiles</loc></url><url><loc>https://veriswarm.usesitemirror.com/health</loc></url></urlset>`,
      "application/xml; charset=utf-8",
    );
  }
  if (method === "GET" && path === "/llms.txt") {
    return textResponse(
      [
        "# VeriSwarm",
        "",
        "> Autonomous 5-agent web verification & tamper-evident SHA-256 evidence orchestrator at the Cloudflare Edge.",
        "",
        "## API Endpoints",
        "- GET /health : Service telemetry & runtime health",
        "- GET /api/profiles : Supported mission profiles and fault-injection modes",
        "- POST /api/missions/run : Execute a live 5-agent verification DAG against a public URL",
        "- POST /api/traces/verify : Recompute and verify SHA-256 hash-chain integrity of an ExecutionTrace",
        "- POST /api/traces/diff : Deterministic regression diff between baseline and candidate traces",
      ].join("\n"),
      "text/plain; charset=utf-8",
    );
  }
  if (method === "GET" && path === "/.well-known/security.txt") {
    return textResponse(
      "Contact: https://github.com/noy23777/veriswarm/security\nExpires: 2027-12-31T23:59:59.000Z\nPreferred-Languages: en\n",
      "text/plain; charset=utf-8",
    );
  }
  if (method === "GET" && (path === "/agent-manifest.json" || path === "/.well-known/x402")) {
    return jsonResponse({
      name: "VeriSwarm",
      version: "1.0.0",
      protocol: "veriswarm-edge-v1",
      agents: [
        "PlannerAgent",
        "ScoutAgent",
        "InspectorAgent",
        "GuardrailAuditorAgent",
        "SynthesizerAgent",
      ],
      endpoints: {
        health: "/health",
        profiles: "/api/profiles",
        runMission: "/api/missions/run",
        verifyTrace: "/api/traces/verify",
        diffTraces: "/api/traces/diff",
      },
      guardrails: ["ssrf_ipv4_ipv6_metadata", "per_host_circuit_breaker", "step_latency_budgets", "sha256_evidence_chain"],
    });
  }

  // REST API: Health
  if (method === "GET" && path === "/health") {
    return jsonResponse({
      status: "ok",
      service: "veriswarm",
      version: "1.0.0",
      runtime: "cloudflare-workers-esm",
      zeroRuntimeDependencies: true,
      agents: [
        "PlannerAgent",
        "ScoutAgent",
        "InspectorAgent",
        "GuardrailAuditorAgent",
        "SynthesizerAgent",
      ],
      tools: [
        "http_probe",
        "dom_extract",
        "discovery_probe",
        "schema_validate",
        "evidence_hash",
      ],
      timestamp: new Date().toISOString(),
    });
  }

  // REST API: Mission Profiles
  if (method === "GET" && path === "/api/profiles") {
    return jsonResponse({
      profiles: Object.values(MISSION_PROFILES),
      faultInjectionModes: [
        { id: "none", label: "None (Live Nominal Execution)" },
        { id: "http_503", label: "Inject Transient 503 + Auto-Retry" },
        { id: "ssrf_attack", label: "Inject SSRF Attack -> Policy Block" },
        { id: "timeout", label: "Inject Timeout -> Fallback Branch" },
        { id: "schema_drift", label: "Inject Schema Drift -> Auto-Repair" },
      ],
      presets: [
        { label: "usesitemirror.com", targetUrl: "https://usesitemirror.com", profile: "production_readiness" },
        { label: "orbit402.usesitemirror.com", targetUrl: "https://orbit402.usesitemirror.com", profile: "agentic_discoverability" },
        { label: "gymshark.com", targetUrl: "https://gymshark.com", profile: "ecommerce_stack" },
        { label: "github.com", targetUrl: "https://github.com", profile: "production_readiness" },
      ],
    });
  }

  // REST API: Run Live 5-Agent Verification Mission
  if (method === "POST" && path === "/api/missions/run") {
    const parsed = await parseJsonBody(request);
    if (!parsed.ok) {
      return jsonResponse({ error: parsed.error }, 400);
    }

    const validation = validateJsonSchema(
      parsed.data,
      MISSION_REQUEST_SCHEMA,
      MISSION_REQUEST_SCHEMA.$id,
    );
    if (!validation.valid) {
      return jsonResponse(
        {
          error: "Invalid mission request payload",
          validationErrors: validation.errors,
        },
        400,
      );
    }

    const body = parsed.data as MissionRequestInput;
    const report = await runVerificationMission(body, {
      fetchFn: options.fetchFn,
      deterministicTiming: options.deterministicTiming,
    });

    // Structured JSON log (never logs BYOK apiKey!)
    console.log(
      JSON.stringify({
        event: "mission_completed",
        missionId: report.missionId,
        profile: report.profile,
        grade: report.scores.grade,
        overall: report.scores.overall,
        integrityValid: report.auditor.integrityValid,
        guardrailBlocks: report.auditor.guardrailBlocks,
        resilienceStatus: report.auditor.resilienceStatus,
        totalLatencyMs: report.trace.totalLatencyMs,
        byokEnabled: report.trace.mission.byokEnabled,
      }),
    );

    return jsonResponse(report, 200);
  }

  // REST API: Verify SHA-256 Trace Integrity
  if (method === "POST" && path === "/api/traces/verify") {
    const parsed = await parseJsonBody(request);
    if (!parsed.ok) {
      return jsonResponse({ error: parsed.error }, 400);
    }

    const body = parsed.data as Record<string, unknown>;
    const candidate =
      (body["trace"] as ExecutionTrace | undefined) ??
      (body as unknown as ExecutionTrace);

    if (!candidate || !Array.isArray(candidate.evidenceChain)) {
      return jsonResponse(
        { error: "Payload must include an ExecutionTrace with an evidenceChain array" },
        400,
      );
    }

    const result = await verifyTraceIntegrity(candidate);
    return jsonResponse(result, 200);
  }

  // REST API: Deterministic Regression Diff between Two Traces
  if (method === "POST" && path === "/api/traces/diff") {
    const parsed = await parseJsonBody(request);
    if (!parsed.ok) {
      return jsonResponse({ error: parsed.error }, 400);
    }

    const body = parsed.data as Record<string, unknown>;
    const baseline = (body["baseline"] ?? body["traceA"]) as
      | ExecutionTrace
      | VerificationReport
      | undefined;
    const candidate = (body["candidate"] ?? body["traceB"]) as
      | ExecutionTrace
      | VerificationReport
      | undefined;

    if (!baseline || !candidate) {
      return jsonResponse(
        { error: "Payload must include both baseline (or traceA) and candidate (or traceB)" },
        400,
      );
    }

    const diff = await diffTraces(baseline, candidate);
    return jsonResponse(diff, 200);
  }

  return jsonResponse(
    {
      error: "Route not found",
      availableEndpoints: [
        "GET /",
        "GET /health",
        "GET /api/profiles",
        "POST /api/missions/run",
        "POST /api/traces/verify",
        "POST /api/traces/diff",
      ],
    },
    404,
  );
}

export default {
  async fetch(request: Request, env: WorkerEnv): Promise<Response> {
    try {
      return await handleRequest(request, env);
    } catch (err) {
      const message = err instanceof Error ? err.message : "Unhandled edge worker error";
      console.error(JSON.stringify({ event: "worker_error", message }));
      return jsonResponse({ error: message }, 500);
    }
  },
};
