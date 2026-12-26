import { describe, expect, it } from "vitest";
import type { FetchLike } from "../src/tools.js";
import type { VerificationReport } from "../src/types.js";
import { handleRequest } from "../src/worker.js";

const mockUpstreamFetch: FetchLike = async (input) => {
  const path = new URL(String(input)).pathname;
  if (path === "/") {
    return new Response(
      '<!doctype html><html lang="en"><head><title>Worker Target</title><meta name="description" content="Edge tested"/></head><body><main><h1>Edge</h1></main></body></html>',
      {
        status: 200,
        headers: {
          "content-type": "text/html",
          "content-security-policy": "default-src 'self'",
          "strict-transport-security": "max-age=31536000",
          "x-content-type-options": "nosniff",
        },
      },
    );
  }
  if (path === "/robots.txt") {
    return new Response("User-agent: *\nAllow: /\n", {
      status: 200,
      headers: { "content-type": "text/plain" },
    });
  }
  return new Response("Not Found", { status: 404 });
};

describe("Cloudflare Worker HTTP Routes & API Integration", () => {
  it("serves Mission Control UI, self-discovery manifests, and CORS preflight", async () => {
    const uiRes = await handleRequest(new Request("https://veriswarm.usesitemirror.com/"));
    expect(uiRes.status).toBe(200);
    expect(uiRes.headers.get("content-type")).toContain("text/html");
    const html = await uiRes.text();
    expect(html).toContain("VeriSwarm Mission Control");
    expect(html).toContain("Verify Cryptographic Chain");

    const optRes = await handleRequest(
      new Request("https://veriswarm.usesitemirror.com/api/missions/run", { method: "OPTIONS" }),
    );
    expect(optRes.status).toBe(204);
    expect(optRes.headers.get("access-control-allow-origin")).toBe("*");

    const llmsRes = await handleRequest(new Request("https://veriswarm.usesitemirror.com/llms.txt"));
    expect(llmsRes.status).toBe(200);
    expect(await llmsRes.text()).toContain("# VeriSwarm");

    const manifestRes = await handleRequest(
      new Request("https://veriswarm.usesitemirror.com/agent-manifest.json"),
    );
    expect(manifestRes.status).toBe(200);
    const manifest = (await manifestRes.json()) as { agents: string[] };
    expect(manifest.agents).toHaveLength(5);
  });

  it("serves GET /health and GET /api/profiles", async () => {
    const hRes = await handleRequest(new Request("https://veriswarm.usesitemirror.com/health"));
    expect(hRes.status).toBe(200);
    const health = (await hRes.json()) as { status: string; zeroRuntimeDependencies: boolean; agents: string[] };
    expect(health.status).toBe("ok");
    expect(health.zeroRuntimeDependencies).toBe(true);
    expect(health.agents).toHaveLength(5);

    const pRes = await handleRequest(new Request("https://veriswarm.usesitemirror.com/api/profiles"));
    expect(pRes.status).toBe(200);
    const profiles = (await pRes.json()) as { profiles: unknown[]; faultInjectionModes: unknown[] };
    expect(profiles.profiles).toHaveLength(4);
    expect(profiles.faultInjectionModes).toHaveLength(5);
  });

  it("rejects malformed POST /api/missions/run requests with 400 and structured errors", async () => {
    const badJson = await handleRequest(
      new Request("https://veriswarm.usesitemirror.com/api/missions/run", {
        method: "POST",
        body: "{not json",
      }),
    );
    expect(badJson.status).toBe(400);

    const missingTarget = await handleRequest(
      new Request("https://veriswarm.usesitemirror.com/api/missions/run", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ profile: "production_readiness" }),
      }),
    );
    expect(missingTarget.status).toBe(400);
  });

  it("executes POST /api/missions/run, /api/traces/verify, and /api/traces/diff end-to-end", async () => {
    const runRes = await handleRequest(
      new Request("https://veriswarm.usesitemirror.com/api/missions/run", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          targetUrl: "https://worker-target.example.com",
          profile: "production_readiness",
          simulateFailure: "http_503",
        }),
      }),
      {},
      { fetchFn: mockUpstreamFetch, deterministicTiming: true },
    );
    expect(runRes.status).toBe(200);
    const report = (await runRes.json()) as VerificationReport;
    expect(report.auditor.integrityValid).toBe(true);

    // Verify valid trace
    const verifyRes = await handleRequest(
      new Request("https://veriswarm.usesitemirror.com/api/traces/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ trace: report.trace }),
      }),
    );
    expect(verifyRes.status).toBe(200);
    const verified = (await verifyRes.json()) as { valid: boolean; verifiedSteps: number };
    expect(verified.valid).toBe(true);
    expect(verified.verifiedSteps).toBe(report.trace.evidenceChain.length);

    // Verify tampered trace
    const tampered = structuredClone(report.trace);
    tampered.evidenceChain[0]!.payload["injected"] = "evil";
    const tamperRes = await handleRequest(
      new Request("https://veriswarm.usesitemirror.com/api/traces/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ trace: tampered }),
      }),
    );
    const tamperOut = (await tamperRes.json()) as { valid: boolean; brokenAtStep: number };
    expect(tamperOut.valid).toBe(false);
    expect(tamperOut.brokenAtStep).toBe(1);

    // Diff traces
    const diffRes = await handleRequest(
      new Request("https://veriswarm.usesitemirror.com/api/traces/diff", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ baseline: report.trace, candidate: report.trace }),
      }),
    );
    expect(diffRes.status).toBe(200);
    const diff = (await diffRes.json()) as { summary: string; regressionCount: number };
    expect(diff.summary).toBe("unchanged");
    expect(diff.regressionCount).toBe(0);
  });

  it("returns 404 for unknown routes", async () => {
    const res = await handleRequest(new Request("https://veriswarm.usesitemirror.com/nonexistent"));
    expect(res.status).toBe(404);
  });

  it("compiled zero-dependency edge-worker/worker.mjs runs directly in Node 22 and blocks SSRF", async () => {
    const mod = (await import("../edge-worker/worker.mjs")) as {
      default: { fetch: (req: Request, env: Record<string, unknown>) => Promise<Response> };
    };
    expect(typeof mod.default.fetch).toBe("function");

    const healthRes = await mod.default.fetch(
      new Request("https://veriswarm.usesitemirror.com/health"),
      {},
    );
    expect(healthRes.status).toBe(200);
    const health = (await healthRes.json()) as { service: string; zeroRuntimeDependencies: boolean };
    expect(health.service).toBe("veriswarm");
    expect(health.zeroRuntimeDependencies).toBe(true);

    const ssrfRes = await mod.default.fetch(
      new Request("https://veriswarm.usesitemirror.com/api/missions/run", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ targetUrl: "http://169.254.169.254/latest/meta-data/" }),
      }),
      {},
    );
    expect(ssrfRes.status).toBe(200);
    const report = (await ssrfRes.json()) as VerificationReport;
    expect(report.auditor.resilienceStatus).toBe("blocked");
    expect(report.auditor.guardrailBlocks).toBe(1);
    expect(report.auditor.integrityValid).toBe(true);
  });
});
