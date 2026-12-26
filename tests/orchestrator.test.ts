import { describe, expect, it } from "vitest";
import { verifyTraceIntegrity } from "../src/crypto.js";
import { runVerificationMission } from "../src/orchestrator.js";
import type { FetchLike } from "../src/tools.js";

function createMockSiteFetch(options: {
  shopify?: boolean;
  missingSecurityHeaders?: boolean;
  byokHandler?: (url: string, init?: RequestInit) => Response;
} = {}): { fetchFn: FetchLike; requestedPaths: string[] } {
  const requestedPaths: string[] = [];

  const fetchFn: FetchLike = async (input, init) => {
    const url = String(input);
    if (url.includes("openai.example.com") && options.byokHandler) {
      return options.byokHandler(url, init);
    }

    const parsed = new URL(url);
    requestedPaths.push(parsed.pathname);

    if (parsed.pathname === "/" || parsed.pathname === "") {
      const headers: Record<string, string> = {
        "content-type": "text/html; charset=utf-8",
        "cf-ray": "9000abc-LAX",
      };
      if (!options.missingSecurityHeaders) {
        headers["content-security-policy"] = "default-src 'self'";
        headers["strict-transport-security"] = "max-age=31536000; includeSubDomains";
        headers["x-frame-options"] = "DENY";
        headers["x-content-type-options"] = "nosniff";
        headers["referrer-policy"] = "strict-origin-when-cross-origin";
        headers["permissions-policy"] = "camera=()";
      }
      if (options.shopify) {
        headers["x-shopify-stage"] = "production";
      }

      const html = `<!doctype html><html lang="en"><head>
        <title>Demo Target Site</title>
        <meta name="description" content="Production web app" />
        <link rel="canonical" href="https://demo.example.com/" />
        <script type="application/ld+json">{"@context":"https://schema.org","@type":"WebSite","name":"Demo"}</script>
        ${options.shopify ? '<script src="https://cdn.shopify.com/theme.js" defer></script>' : ""}
      </head><body><main><h1>Demo</h1><img src="/logo.png" alt="Logo" /></main></body></html>`;

      return new Response(html, { status: 200, headers });
    }

    if (parsed.pathname === "/robots.txt") {
      return new Response("User-agent: *\nAllow: /\nSitemap: https://demo.example.com/sitemap.xml\n", {
        status: 200,
        headers: { "content-type": "text/plain" },
      });
    }
    if (parsed.pathname === "/sitemap.xml") {
      return new Response("<urlset><url><loc>https://demo.example.com/</loc></url></urlset>", {
        status: 200,
        headers: { "content-type": "application/xml" },
      });
    }
    if (parsed.pathname === "/llms.txt") {
      return new Response("# Demo Site\n> Agent documentation\n", {
        status: 200,
        headers: { "content-type": "text/plain" },
      });
    }
    if (parsed.pathname === "/.well-known/security.txt") {
      return new Response("Contact: mailto:sec@demo.example.com\nExpires: 2027-12-31T00:00:00Z\n", {
        status: 200,
        headers: { "content-type": "text/plain" },
      });
    }
    if (options.shopify && (parsed.pathname === "/products.json" || parsed.pathname === "/meta.json" || parsed.pathname === "/collections.json")) {
      return new Response(
        JSON.stringify(
          parsed.pathname === "/products.json"
            ? { products: [{ id: 101 }] }
            : parsed.pathname === "/collections.json"
              ? { collections: [{ id: 1 }] }
              : { name: "Demo Shop", currency: "USD" },
        ),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }

    return new Response("Not Found", { status: 404 });
  };

  return { fetchFn, requestedPaths };
}

describe("VeriSwarm 5-Agent DAG Orchestrator", () => {
  it("runs all 5 agents end-to-end with verified SHA-256 chain and 100% cited findings", async () => {
    const { fetchFn } = createMockSiteFetch();
    const report = await runVerificationMission(
      {
        targetUrl: "https://demo.example.com",
        profile: "production_readiness",
      },
      { fetchFn, deterministicTiming: true },
    );

    expect(report.trace.dag.nodes).toHaveLength(5);
    expect(report.trace.dag.nodes.every((n) => n.status === "succeeded")).toBe(true);
    expect(report.auditor.integrityValid).toBe(true);
    expect(report.scores.overall).toBeGreaterThanOrEqual(85);
    expect(report.findings.every((f) => f.verified && f.evidenceRefId && f.evidenceSha256.length === 64)).toBe(true);

    const independentVerify = await verifyTraceIntegrity(report.trace);
    expect(independentVerify.valid).toBe(true);
  });

  it("adapts ScoutAgent follow-up probes automatically when Shopify stack is fingerprinted", async () => {
    const { fetchFn, requestedPaths } = createMockSiteFetch({ shopify: true });
    const report = await runVerificationMission(
      {
        targetUrl: "https://store.example.com",
        profile: "production_readiness",
      },
      { fetchFn, deterministicTiming: true },
    );

    expect(report.detectedStack).toContain("Shopify");
    expect(requestedPaths).toContain("/meta.json");
    expect(requestedPaths).toContain("/collections.json");
    expect(report.auditor.integrityValid).toBe(true);
  });

  it("halts direct SSRF targets at PlannerAgent with zero outbound fetches", async () => {
    let fetchCalls = 0;
    const mockFetch: FetchLike = async () => {
      fetchCalls++;
      return new Response("should never execute");
    };

    const report = await runVerificationMission(
      { targetUrl: "http://127.0.0.1:8080/internal-admin" },
      { fetchFn: mockFetch },
    );

    expect(fetchCalls).toBe(0);
    expect(report.auditor.resilienceStatus).toBe("blocked");
    expect(report.auditor.guardrailBlocks).toBe(1);
    expect(report.auditor.integrityValid).toBe(true);
    expect(report.trace.dag.nodes[0]?.status).toBe("blocked");
    expect(report.trace.dag.nodes[1]?.status).toBe("skipped");
  });

  it("blocks simulated mid-flight SSRF metadata attack while keeping mission intact", async () => {
    const { fetchFn } = createMockSiteFetch();
    const report = await runVerificationMission(
      {
        targetUrl: "https://demo.example.com",
        simulateFailure: "ssrf_attack",
      },
      { fetchFn, deterministicTiming: true },
    );

    expect(report.auditor.guardrailBlocks).toBeGreaterThanOrEqual(1);
    expect(report.trace.resilienceEvents.some((e) => e.type === "ssrf_blocked")).toBe(true);
    expect(report.auditor.integrityValid).toBe(true);
  });

  it("self-heals injected transient HTTP 503 via exponential backoff retry", async () => {
    const { fetchFn } = createMockSiteFetch();
    const report = await runVerificationMission(
      {
        targetUrl: "https://demo.example.com",
        simulateFailure: "http_503",
      },
      { fetchFn, deterministicTiming: true },
    );

    const inspector = report.trace.dag.nodes.find((n) => n.id === "node-inspector");
    expect(inspector?.status).toBe("succeeded");
    expect(inspector?.retryCount).toBeGreaterThanOrEqual(1);
    expect(inspector?.recoveryPath).toBe("exponential_backoff_retry");
    expect(report.trace.resilienceEvents.some((e) => e.type === "retry")).toBe(true);
    expect(report.auditor.integrityValid).toBe(true);
  });

  it("trips per-host Circuit Breaker OPEN on repeated timeouts and recovers via graceful fallback branch", async () => {
    const { fetchFn } = createMockSiteFetch();
    const report = await runVerificationMission(
      {
        targetUrl: "https://demo.example.com",
        simulateFailure: "timeout",
      },
      { fetchFn, deterministicTiming: true },
    );

    const inspector = report.trace.dag.nodes.find((n) => n.id === "node-inspector");
    expect(inspector?.status).toBe("degraded_recovered");
    expect(inspector?.recoveryPath).toBe("circuit_open_fallback_headers");
    expect(report.auditor.resilienceStatus).toBe("degraded_recovered");
    expect(report.trace.circuitBreakers.some((cb) => cb.state === "OPEN")).toBe(true);
    expect(report.trace.resilienceEvents.some((e) => e.type === "circuit_open")).toBe(true);
    expect(report.trace.resilienceEvents.some((e) => e.type === "fallback")).toBe(true);
    expect(report.auditor.integrityValid).toBe(true);
  });

  it("catches injected schema drift via schema_validate and auto-repairs output", async () => {
    const { fetchFn } = createMockSiteFetch();
    const report = await runVerificationMission(
      {
        targetUrl: "https://demo.example.com",
        simulateFailure: "schema_drift",
      },
      { fetchFn, deterministicTiming: true },
    );

    const inspector = report.trace.dag.nodes.find((n) => n.id === "node-inspector");
    expect(inspector?.recoveryPath).toBe("schema_drift_repair");
    expect(report.trace.resilienceEvents.some((e) => e.type === "schema_repair")).toBe(true);
    expect(report.auditor.integrityValid).toBe(true);
  });

  it("GuardrailAuditorAgent rejects hallucinated/uncited findings lacking valid evidenceRefId", async () => {
    const { fetchFn } = createMockSiteFetch();
    const report = await runVerificationMission(
      { targetUrl: "https://demo.example.com" },
      {
        fetchFn,
        deterministicTiming: true,
        injectCandidateFindings: [
          {
            severity: "critical",
            category: "security",
            title: "Fabricated SQL Injection hallucination",
            detail: "Invented claim with fake citation",
            remediation: "None",
            evidenceRefId: "ev-99-nonexistent",
          },
        ],
      },
    );

    expect(report.auditor.rejectedUncitedClaims).toBe(1);
    expect(report.findings.some((f) => f.title.includes("Fabricated"))).toBe(false);
  });

  it("supports optional BYOK OpenAI-compatible mode with citation filtering and ZERO key leakage", async () => {
    const secretKey = "sk-test-super-secret-do-not-leak-999";
    let receivedAuth = "";

    const { fetchFn } = createMockSiteFetch({
      missingSecurityHeaders: true,
      byokHandler: (_url, init) => {
        const hdrs = init?.headers as Record<string, string> | undefined;
        receivedAuth = hdrs?.["Authorization"] ?? "";
        return new Response(
          JSON.stringify({
            usage: { total_tokens: 240 },
            choices: [
              {
                message: {
                  content: JSON.stringify({
                    patches: [
                      {
                        title: "Add Edge CSP Header",
                        patch: "headers.set('Content-Security-Policy', \"default-src 'self'\");",
                        evidenceRefId: "ev-02-httpprobe",
                      },
                      {
                        title: "Hallucinated Uncited Patch",
                        patch: "delete everything",
                        evidenceRefId: "ev-fake-id",
                      },
                    ],
                  }),
                },
              },
            ],
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      },
    });

    const report = await runVerificationMission(
      {
        targetUrl: "https://demo.example.com",
        byok: {
          apiKey: secretKey,
          baseUrl: "https://openai.example.com/v1",
          model: "gpt-4o-mini",
          maxTokens: 500,
        },
      },
      { fetchFn, deterministicTiming: true },
    );

    expect(receivedAuth).toBe(`Bearer ${secretKey}`);
    expect(report.mode).toBe("deterministic+byok");
    expect(report.byokEnhancement?.patches).toHaveLength(1);
    expect(report.byokEnhancement?.rejectedUncitedPatches).toBe(1);
    expect(report.trace.mission.byokEnabled).toBe(true);

    // Crucial zero-storage security invariant: secretKey must NEVER appear anywhere in serialized output!
    const serialized = JSON.stringify(report);
    expect(serialized).not.toContain(secretKey);
    expect(report.auditor.integrityValid).toBe(true);
  });
});
