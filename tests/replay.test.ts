import { describe, expect, it } from "vitest";
import { runVerificationMission } from "../src/orchestrator.js";
import { diffTraces } from "../src/replay.js";
import type { FetchLike } from "../src/tools.js";

function makeSiteFetch(opts: {
  status?: number;
  includeCsp?: boolean;
  includeHsts?: boolean;
  includeLlmsTxt?: boolean;
}): FetchLike {
  return async (input) => {
    const path = new URL(String(input)).pathname;
    if (path === "/") {
      const headers: Record<string, string> = {
        "content-type": "text/html",
        "x-content-type-options": "nosniff",
      };
      if (opts.includeCsp) headers["content-security-policy"] = "default-src 'self'";
      if (opts.includeHsts) headers["strict-transport-security"] = "max-age=31536000";
      return new Response("<html><head><title>App</title></head><body><h1>App</h1></body></html>", {
        status: opts.status ?? 200,
        headers,
      });
    }
    if (path === "/llms.txt" && opts.includeLlmsTxt) {
      return new Response("# App\n> Guide\n", {
        status: 200,
        headers: { "content-type": "text/plain" },
      });
    }
    return new Response("Not Found", { status: 404 });
  };
}

describe("Deterministic Replay & Trace Regression Diff", () => {
  it("flags dropped security headers, lost /llms.txt, and HTTP status regressions", async () => {
    const baseline = await runVerificationMission(
      { targetUrl: "https://app.example.com" },
      {
        fetchFn: makeSiteFetch({
          status: 200,
          includeCsp: true,
          includeHsts: true,
          includeLlmsTxt: true,
        }),
        deterministicTiming: true,
      },
    );

    const candidate = await runVerificationMission(
      { targetUrl: "https://app.example.com" },
      {
        fetchFn: makeSiteFetch({
          status: 502,
          includeCsp: false,
          includeHsts: false,
          includeLlmsTxt: false,
        }),
        deterministicTiming: true,
      },
    );

    const diff = await diffTraces(baseline, candidate);
    expect(diff.summary).toBe("regressed");
    expect(diff.integrity.baselineValid).toBe(true);
    expect(diff.integrity.candidateValid).toBe(true);
    expect(diff.securityHeaderDiff.dropped).toEqual([
      "content-security-policy",
      "strict-transport-security",
    ]);
    expect(diff.discoveryEndpointDiff.lost).toContain("/llms.txt");
    expect(diff.statusCodeChange.changed).toBe(true);
    expect(diff.regressionCount).toBeGreaterThanOrEqual(4);
  });

  it("detects improvements when security headers and endpoints are added", async () => {
    const baseline = await runVerificationMission(
      { targetUrl: "https://app.example.com" },
      {
        fetchFn: makeSiteFetch({ includeCsp: false, includeHsts: false, includeLlmsTxt: false }),
        deterministicTiming: true,
      },
    );
    const candidate = await runVerificationMission(
      { targetUrl: "https://app.example.com" },
      {
        fetchFn: makeSiteFetch({ includeCsp: true, includeHsts: true, includeLlmsTxt: true }),
        deterministicTiming: true,
      },
    );

    const diff = await diffTraces(baseline.trace, candidate.trace);
    expect(diff.summary).toBe("improved");
    expect(diff.securityHeaderDiff.added).toContain("content-security-policy");
    expect(diff.discoveryEndpointDiff.gained).toContain("/llms.txt");
    expect(diff.regressionCount).toBe(0);
  });

  it("flags tampered candidate traces as critical integrity regressions", async () => {
    const run = await runVerificationMission(
      { targetUrl: "https://app.example.com" },
      { fetchFn: makeSiteFetch({ includeCsp: true }), deterministicTiming: true },
    );

    const tampered = structuredClone(run.trace);
    tampered.evidenceChain[0]!.payload["tampered"] = true;

    const diff = await diffTraces(run.trace, tampered);
    expect(diff.integrity.baselineValid).toBe(true);
    expect(diff.integrity.candidateValid).toBe(false);
    expect(diff.regressions.some((r) => r.area === "integrity" && r.severity === "critical")).toBe(true);
  });
});
