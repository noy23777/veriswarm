import { describe, expect, it } from "vitest";
import { createEvidenceArtifact, GENESIS_HASH, verifyTraceIntegrity } from "../src/crypto.js";
import { INSPECTOR_OUTPUT_SCHEMA, validateJsonSchema } from "../src/schema.js";
import { discoveryProbe, domExtract, httpProbe, SsrfBlockedError, type FetchLike } from "../src/tools.js";

describe("Edge Verification Tools, JSON Schema & SHA-256 Chain", () => {
  it("httpProbe follows safe redirects, inspects security headers, and bounds large streams", async () => {
    const largeHtml = "<html><head><title>Hi</title></head><body>" + "A".repeat(20_000) + "</body></html>";
    const mockFetch: FetchLike = async (input) => {
      const url = String(input);
      if (url === "https://example.com/") {
        return new Response(null, {
          status: 301,
          headers: { Location: "https://www.example.com/" },
        });
      }
      return new Response(largeHtml, {
        status: 200,
        headers: {
          "content-type": "text/html; charset=utf-8",
          "content-security-policy": "default-src 'self'",
          "strict-transport-security": "max-age=31536000",
          "x-content-type-options": "nosniff",
          "x-frame-options": "DENY",
          "referrer-policy": "strict-origin-when-cross-origin",
          "permissions-policy": "camera=()",
          "cf-ray": "9123456789abcdef-SJC",
        },
      });
    };

    const res = await httpProbe("https://example.com/", {
      fetchFn: mockFetch,
      maxBytes: 4_096,
    });

    expect(res.output.finalUrl).toBe("https://www.example.com/");
    expect(res.output.redirectChain).toHaveLength(1);
    expect(res.output.securityHeaders.score).toBe(100);
    expect(res.output.fingerprint.cdn).toBe("Cloudflare");
    expect(res.output.truncated).toBe(true);
    expect(res.output.bodyBytes).toBeLessThanOrEqual(4_096);
  });

  it("httpProbe blocks SSRF redirect pointing to cloud metadata IP", async () => {
    const mockFetch: FetchLike = async () =>
      new Response(null, {
        status: 302,
        headers: { Location: "http://169.254.169.254/latest/meta-data/" },
      });

    await expect(
      httpProbe("https://evil-redirect.example.com/", { fetchFn: mockFetch }),
    ).rejects.toThrowError(SsrfBlockedError);
  });

  it("domExtract parses metadata, JSON-LD, scripts, tracking pixels, a11y, and commerce signals", () => {
    const sampleHtml = `
      <!doctype html>
      <html lang="en">
        <head>
          <title>Acme Storefront &amp; Co</title>
          <meta name="description" content="High performance storefront" />
          <link rel="canonical" href="https://shop.example.com/" />
          <meta property="og:title" content="Acme Store" />
          <meta name="twitter:card" content="summary_large_image" />
          <script type="application/ld+json">{"@context":"https://schema.org","@type":"Product","name":"Jacket"}</script>
          <script type="application/ld+json">{ invalid json here</script>
          <script src="https://cdn.shopify.com/s/files/app.js" defer></script>
          <script src="https://www.googletagmanager.com/gtm.js?id=GTM-123"></script>
          <script>fbq('init', '12345');</script>
        </head>
        <body>
          <a href="#main">Skip to main content</a>
          <main>
            <h1>Acme</h1>
            <img src="/a.png" alt="Product" />
            <img src="/b.png" />
          </main>
        </body>
      </html>
    `;

    const dom = domExtract("https://shop.example.com/", sampleHtml);
    expect(dom.title).toBe("Acme Storefront & Co");
    expect(dom.metaDescription).toBe("High performance storefront");
    expect(dom.canonical).toBe("https://shop.example.com/");
    expect(dom.openGraph["og:title"]).toBe("Acme Store");
    expect(dom.jsonLd.count).toBe(2);
    expect(dom.jsonLd.types).toContain("Product");
    expect(dom.jsonLd.invalidBlocks).toBe(1);
    expect(dom.scripts.external).toBe(2);
    expect(dom.scripts.deferredOrAsync).toBe(1);
    expect(dom.scripts.thirdPartyHosts).toContain("cdn.shopify.com");
    expect(dom.trackingPixels).toContain("Google Tag Manager");
    expect(dom.trackingPixels).toContain("Meta Pixel");
    expect(dom.a11yBasics.hasLang).toBe(true);
    expect(dom.a11yBasics.imgTotal).toBe(2);
    expect(dom.a11yBasics.imgMissingAlt).toBe(1);
    expect(dom.a11yBasics.hasMainLandmark).toBe(true);
    expect(dom.a11yBasics.hasSkipLink).toBe(true);
    expect(dom.commerceSignals).toContain("Shopify Storefront");
    expect(dom.commerceSignals).toContain("Product/Offer JSON-LD");
  });

  it("discoveryProbe parses machine-readable manifests and rejects HTML soft-404 fallbacks", async () => {
    const mockFetch: FetchLike = async (input) => {
      const path = new URL(String(input)).pathname;
      if (path === "/robots.txt") {
        return new Response("User-agent: GPTBot\nDisallow: /admin\nSitemap: https://example.com/sitemap.xml\n", {
          status: 200,
          headers: { "content-type": "text/plain" },
        });
      }
      if (path === "/llms.txt") {
        return new Response("# Example Docs\n> Agent guide\n", {
          status: 200,
          headers: { "content-type": "text/plain" },
        });
      }
      if (path === "/products.json") {
        return new Response(JSON.stringify({ products: [{ id: 1 }, { id: 2 }] }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (path === "/agent-manifest.json") {
        // Soft 200 HTML page pretending to exist
        return new Response("<html><body>Not found</body></html>", {
          status: 200,
          headers: { "content-type": "text/html" },
        });
      }
      return new Response("Not Found", { status: 404 });
    };

    const res = await discoveryProbe(
      "https://example.com/",
      ["/robots.txt", "/llms.txt", "/products.json", "/agent-manifest.json", "/.well-known/x402"],
      { fetchFn: mockFetch, concurrency: 3 },
    );

    expect(res.endpointsChecked).toBe(5);
    expect(res.endpointsFound).toBe(3);
    const robots = res.results.find((r) => r.path === "/robots.txt");
    expect(robots?.exists).toBe(true);
    expect(robots?.parsedMeta?.aiBotsMentioned).toContain("GPTBot");

    const softHtml = res.results.find((r) => r.path === "/agent-manifest.json");
    expect(softHtml?.exists).toBe(false);
  });

  it("validateJsonSchema validates conforming payloads and reports exact drift paths", () => {
    const good = validateJsonSchema(
      {
        url: "https://example.com/",
        statusCode: 200,
        securityHeaderScore: 85,
        mode: "full_dom",
        domAudit: {
          hasTitle: true,
          scriptCount: 3,
          trackingPixels: ["Google Analytics (GA4/gtag)"],
          a11yIssueCount: 0,
        },
      },
      INSPECTOR_OUTPUT_SCHEMA,
    );
    expect(good.valid).toBe(true);
    expect(good.errors).toHaveLength(0);

    const drifted = validateJsonSchema(
      {
        url: "not-a-url",
        statusCode: "200",
        securityHeaderScore: 150,
        mode: "bad_mode",
        domAudit: {
          hasTitle: true,
          scriptCount: -1,
          trackingPixels: "invalid",
        },
      },
      INSPECTOR_OUTPUT_SCHEMA,
    );
    expect(drifted.valid).toBe(false);
    expect(drifted.errors.length).toBeGreaterThanOrEqual(5);
    expect(drifted.errors.map((e) => e.path)).toContain("$.statusCode");
    expect(drifted.errors.map((e) => e.path)).toContain("$.domAudit.a11yIssueCount");
  });

  it("SHA-256 evidence hash chain verifies intact chains and pinpoints 1-byte tampering", async () => {
    const ev1 = await createEvidenceArtifact({
      evidenceRefId: "ev-01-plan",
      stepIndex: 1,
      agentId: "node-planner",
      agentRole: "PlannerAgent",
      toolName: "evidence_hash",
      timestamp: "2026-12-26T12:00:00.000Z",
      input: { targetUrl: "https://example.com" },
      payload: { targetHost: "example.com", ok: true },
      guardrailVerdict: "ALLOW",
      prevHash: GENESIS_HASH,
    });
    const ev2 = await createEvidenceArtifact({
      evidenceRefId: "ev-02-probe",
      stepIndex: 2,
      agentId: "node-scout",
      agentRole: "ScoutAgent",
      toolName: "http_probe",
      timestamp: "2026-12-26T12:00:01.000Z",
      input: { url: "https://example.com" },
      payload: { statusCode: 200, ttfbMs: 42 },
      guardrailVerdict: "ALLOW",
      prevHash: ev1.entryHash,
    });

    const validRes = await verifyTraceIntegrity({
      genesisHash: GENESIS_HASH,
      evidenceChain: [ev1, ev2],
      traceDigest: ev2.entryHash,
    });
    expect(validRes.valid).toBe(true);
    expect(validRes.verifiedSteps).toBe(2);

    // Tamper 1 field inside step 1 payload -> must detect at step 1
    const tamperedEv1 = { ...ev1, payload: { ...ev1.payload, ok: false } };
    const tamperRes = await verifyTraceIntegrity({
      genesisHash: GENESIS_HASH,
      evidenceChain: [tamperedEv1, ev2],
      traceDigest: ev2.entryHash,
    });
    expect(tamperRes.valid).toBe(false);
    expect(tamperRes.brokenAtStep).toBe(1);
    expect(tamperRes.errors.some((e) => e.includes("payload tampered"))).toBe(true);
  });
});
