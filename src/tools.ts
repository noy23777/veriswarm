import { createEvidenceArtifact } from "./crypto.js";
import { validateTargetUrl } from "./guardrails.js";
import { validateJsonSchema, type SimpleJsonSchema } from "./schema.js";
import type {
  AgentRole,
  DiscoveryEndpointResult,
  DiscoveryProbeOutput,
  DomExtractOutput,
  EvidenceArtifact,
  GuardrailDecision,
  GuardrailVerdict,
  HttpProbeOutput,
  RedirectHop,
  SchemaValidationResult,
  SecurityHeadersAudit,
  ServerFingerprint,
  ToolName,
} from "./types.js";

export type FetchLike = (
  input: string | URL | Request,
  init?: RequestInit,
) => Promise<Response>;

const USER_AGENT = "VeriSwarm-EdgeAuditor/1.0 (+https://veriswarm.usesitemirror.com)";

export const SECURITY_HEADER_KEYS = [
  "content-security-policy",
  "strict-transport-security",
  "x-frame-options",
  "x-content-type-options",
  "referrer-policy",
  "permissions-policy",
] as const;

export class SsrfBlockedError extends Error {
  constructor(public readonly decision: GuardrailDecision) {
    super(decision.reason);
    this.name = "SsrfBlockedError";
  }
}

export class HttpStatusError extends Error {
  constructor(
    public readonly statusCode: number,
    message: string,
  ) {
    super(message);
    this.name = "HttpStatusError";
  }
}

/**
 * Streams a Response body up to `maxBytes` and cancels the stream immediately
 * upon reaching the cap to avoid unbounded memory usage on Cloudflare Workers.
 */
export async function readBoundedBody(
  response: Response,
  maxBytes: number,
): Promise<{ text: string; bytes: number; truncated: boolean }> {
  const decoder = new TextDecoder("utf-8", { fatal: false });

  if (!response.body) {
    const raw = await response.text().catch(() => "");
    const encoded = new TextEncoder().encode(raw);
    if (encoded.byteLength <= maxBytes) {
      return { text: raw, bytes: encoded.byteLength, truncated: false };
    }
    return {
      text: decoder.decode(encoded.subarray(0, maxBytes)),
      bytes: maxBytes,
      truncated: true,
    };
  }

  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let truncated = false;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;

      if (total + value.byteLength > maxBytes) {
        const remaining = maxBytes - total;
        if (remaining > 0) {
          chunks.push(value.subarray(0, remaining));
          total += remaining;
        }
        truncated = true;
        await reader.cancel().catch(() => {});
        break;
      }
      chunks.push(value);
      total += value.byteLength;
    }
  } finally {
    reader.releaseLock();
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    merged.set(c, offset);
    offset += c.byteLength;
  }

  return {
    text: decoder.decode(merged),
    bytes: total,
    truncated,
  };
}

function auditSecurityHeaders(headers: Headers): SecurityHeadersAudit {
  const present: Record<string, string> = {};
  const missing: string[] = [];
  const weights: Record<string, number> = {
    "content-security-policy": 25,
    "strict-transport-security": 25,
    "x-content-type-options": 15,
    "x-frame-options": 15,
    "referrer-policy": 10,
    "permissions-policy": 10,
  };

  let score = 0;
  for (const key of SECURITY_HEADER_KEYS) {
    const val = headers.get(key);
    if (val && val.trim().length > 0) {
      present[key] = val.trim().slice(0, 260);
      score += weights[key] ?? 10;
    } else {
      missing.push(key);
    }
  }

  return { present, missing, score };
}

function detectFingerprint(
  finalUrl: string,
  headers: Headers,
  bodySnippet: string,
): ServerFingerprint {
  const server = headers.get("server");
  const poweredBy = headers.get("x-powered-by");
  const cfRay = headers.get("cf-ray");
  const vercelId = headers.get("x-vercel-id");
  const shopifyStage = headers.get("x-shopify-stage") ?? headers.get("x-shopid");
  const amzCf = headers.get("x-amz-cf-id");
  const fastly = headers.get("x-served-by")?.toLowerCase().includes("cache-")
    ? headers.get("x-served-by")
    : headers.get("fastly-restarts");
  const cacheStatus =
    headers.get("cf-cache-status") ??
    headers.get("x-cache") ??
    headers.get("x-vercel-cache") ??
    headers.get("age");

  let cdn: string | null = null;
  if (cfRay || server?.toLowerCase().includes("cloudflare")) cdn = "Cloudflare";
  else if (vercelId) cdn = "Vercel Edge";
  else if (amzCf) cdn = "AWS CloudFront";
  else if (fastly) cdn = "Fastly";
  else if (headers.get("x-github-request-id")) cdn = "GitHub / Fastly";

  const hints = new Set<string>();
  if (cdn) hints.add(cdn);
  if (shopifyStage || /cdn\.shopify\.com|Shopify\.theme/i.test(bodySnippet)) {
    hints.add("Shopify");
  }
  if (vercelId || /__NEXT_DATA__|_next\/static/i.test(bodySnippet)) {
    hints.add("Next.js");
  }
  if (headers.get("x-github-request-id") || /github\.com/i.test(finalUrl)) {
    hints.add("GitHub");
  }
  if (poweredBy) {
    hints.add(poweredBy.split(";")[0]!.trim());
  }
  if (headers.get("x-payment-required") || /x402/i.test(bodySnippet)) {
    hints.add("x402-Agentic");
  }
  if (server && !cdn) {
    hints.add(server.split("/")[0]!.trim());
  }

  return {
    server,
    poweredBy,
    cdn,
    cacheStatus,
    platformHints: [...hints],
    tlsHttps: finalUrl.startsWith("https://"),
  };
}

export interface HttpProbeOptions {
  timeoutMs?: number;
  maxRedirects?: number;
  maxBytes?: number;
  method?: "GET" | "HEAD";
  fetchFn?: FetchLike;
}

/**
 * Tool 1: http_probe
 * Live edge HTTP probe with manual redirect tracking + SSRF check on EVERY hop,
 * TTFB & total latency telemetry, security header inspection, and bounded body streaming.
 */
export async function httpProbe(
  targetUrl: string,
  options: HttpProbeOptions = {},
): Promise<{ output: HttpProbeOutput; htmlBody: string; guardrail: GuardrailDecision }> {
  const fetchFn = options.fetchFn ?? fetch;
  const timeoutMs = options.timeoutMs ?? 7_500;
  const maxRedirects = options.maxRedirects ?? 5;
  const maxBytes = options.maxBytes ?? 200_000;
  const method = options.method ?? "GET";

  const initialDecision = validateTargetUrl(targetUrl);
  if (!initialDecision.allowed) {
    throw new SsrfBlockedError(initialDecision);
  }

  let currentUrl = initialDecision.target ?? targetUrl;
  const redirectChain: RedirectHop[] = [];
  const overallStart = Date.now();
  let ttfbMs = 0;
  let finalResponse: Response | null = null;

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const hopStart = Date.now();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    let res: Response;
    try {
      res = await fetchFn(currentUrl, {
        method,
        redirect: "manual",
        signal: controller.signal,
        headers: {
          "User-Agent": USER_AGENT,
          Accept: "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
        },
      });
    } finally {
      clearTimeout(timer);
    }

    const hopLatency = Math.max(1, Date.now() - hopStart);
    const isRedirect =
      res.status >= 300 && res.status < 400 && Boolean(res.headers.get("location"));

    if (isRedirect && hop < maxRedirects) {
      // Cancel body stream of redirect response before following
      if (res.body) {
        await res.body.cancel().catch(() => {});
      }
      const location = res.headers.get("location")!;
      let resolvedNext: string;
      try {
        resolvedNext = new URL(location, currentUrl).href;
      } catch {
        throw new Error(`Malformed redirect Location header: "${location}"`);
      }

      const redirectDecision = validateTargetUrl(resolvedNext);
      redirectChain.push({
        from: currentUrl,
        to: resolvedNext,
        status: res.status,
        latencyMs: hopLatency,
        ssrfVerdict: redirectDecision.verdict,
      });

      if (!redirectDecision.allowed) {
        throw new SsrfBlockedError({
          ...redirectDecision,
          rule: "SSRF_REDIRECT_BLOCK",
          reason: `Redirect hop blocked (${currentUrl} -> ${resolvedNext}): ${redirectDecision.reason}`,
        });
      }
      currentUrl = redirectDecision.target ?? resolvedNext;
      continue;
    }

    ttfbMs = hopLatency;
    finalResponse = res;
    break;
  }

  if (!finalResponse) {
    throw new Error(`Exceeded maximum redirect hops (${maxRedirects}) for ${targetUrl}`);
  }

  let bodyText = "";
  let bodyBytes = 0;
  let truncated = false;
  if (method !== "HEAD") {
    const streamed = await readBoundedBody(finalResponse, maxBytes);
    bodyText = streamed.text;
    bodyBytes = streamed.bytes;
    truncated = streamed.truncated;
  } else if (finalResponse.body) {
    await finalResponse.body.cancel().catch(() => {});
  }

  const totalMs = Math.max(ttfbMs, Date.now() - overallStart);
  const contentType = finalResponse.headers.get("content-type") ?? "unknown";
  const securityHeaders = auditSecurityHeaders(finalResponse.headers);
  const fingerprint = detectFingerprint(currentUrl, finalResponse.headers, bodyText.slice(0, 6000));

  const rawHeaders: Record<string, string> = {};
  const interesting = [
    "server",
    "content-type",
    "cache-control",
    "cf-cache-status",
    "cf-ray",
    "x-powered-by",
    "x-vercel-id",
    "x-shopify-stage",
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
  ];
  for (const k of interesting) {
    const v = finalResponse.headers.get(k);
    if (v) rawHeaders[k] = v.slice(0, 260);
  }

  const output: HttpProbeOutput = {
    requestedUrl: targetUrl,
    finalUrl: currentUrl,
    statusCode: finalResponse.status,
    ok: finalResponse.status >= 200 && finalResponse.status < 400,
    redirectChain,
    ttfbMs,
    totalMs,
    contentType,
    bodyBytes,
    truncated,
    securityHeaders,
    fingerprint,
    rawHeaders,
    bodySnippet: bodyText.slice(0, 400).replace(/\s+/g, " ").trim(),
  };

  return { output, htmlBody: bodyText, guardrail: initialDecision };
}

function decodeHtmlEntities(input: string): string {
  return input
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&nbsp;/gi, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function parseTagAttrs(tag: string): Record<string, string> {
  const attrs: Record<string, string> = {};
  const attrRe = /([a-zA-Z0-9_:-]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
  let m: RegExpExecArray | null;
  while ((m = attrRe.exec(tag)) !== null) {
    const key = m[1]!.toLowerCase();
    const val = m[2] ?? m[3] ?? m[4] ?? "";
    attrs[key] = val;
  }
  return attrs;
}

/**
 * Tool 2: dom_extract
 * Zero-dependency deterministic HTML metadata, JSON-LD, script/pixel footprint,
 * accessibility, and commerce signal extractor.
 */
export function domExtract(url: string, html: string): DomExtractOutput {
  const safeHtml = html.slice(0, 220_000);
  let targetHost = "";
  try {
    targetHost = new URL(url).hostname.toLowerCase();
  } catch {
    targetHost = "";
  }

  const titleMatch = /<title\b[^>]*>([\s\S]*?)<\/title>/i.exec(safeHtml);
  const title = titleMatch ? decodeHtmlEntities(titleMatch[1]!).slice(0, 240) : null;

  const htmlTagMatch = /<html\b([^>]*)>/i.exec(safeHtml);
  const htmlAttrs = htmlTagMatch ? parseTagAttrs(htmlTagMatch[1]!) : {};
  const lang = htmlAttrs["lang"]?.trim() || null;

  let metaDescription: string | null = null;
  let viewport: string | null = null;
  const openGraph: Record<string, string> = {};
  const twitterCard: Record<string, string> = {};

  const metaRe = /<meta\b([^>]*)\/?>/gi;
  let metaMatch: RegExpExecArray | null;
  while ((metaMatch = metaRe.exec(safeHtml)) !== null) {
    const attrs = parseTagAttrs(metaMatch[1]!);
    const name = (attrs["name"] ?? "").toLowerCase();
    const prop = (attrs["property"] ?? "").toLowerCase();
    const content = attrs["content"] ? decodeHtmlEntities(attrs["content"]) : "";
    if (!content) continue;

    if (name === "description" && !metaDescription) {
      metaDescription = content.slice(0, 320);
    } else if (name === "viewport" && !viewport) {
      viewport = content.slice(0, 160);
    } else if (prop.startsWith("og:")) {
      openGraph[prop] = content.slice(0, 240);
    } else if (name.startsWith("twitter:") || prop.startsWith("twitter:")) {
      twitterCard[name || prop] = content.slice(0, 240);
    }
  }

  let canonical: string | null = null;
  const linkRe = /<link\b([^>]*)\/?>/gi;
  let linkMatch: RegExpExecArray | null;
  while ((linkMatch = linkRe.exec(safeHtml)) !== null) {
    const attrs = parseTagAttrs(linkMatch[1]!);
    if ((attrs["rel"] ?? "").toLowerCase().split(/\s+/).includes("canonical") && attrs["href"]) {
      canonical = attrs["href"].trim().slice(0, 320);
      break;
    }
  }

  // JSON-LD structured data extraction
  const jsonLdTypes = new Set<string>();
  let jsonLdCount = 0;
  let invalidJsonLd = 0;
  const jsonLdRe =
    /<script\b[^>]*type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi;
  let ldMatch: RegExpExecArray | null;
  while ((ldMatch = jsonLdRe.exec(safeHtml)) !== null) {
    jsonLdCount++;
    const raw = ldMatch[1]!.trim();
    if (!raw) continue;
    try {
      const parsed = JSON.parse(raw) as unknown;
      const collectTypes = (node: unknown): void => {
        if (!node || typeof node !== "object") return;
        if (Array.isArray(node)) {
          node.forEach(collectTypes);
          return;
        }
        const rec = node as Record<string, unknown>;
        if (typeof rec["@type"] === "string") jsonLdTypes.add(rec["@type"]);
        else if (Array.isArray(rec["@type"])) {
          for (const t of rec["@type"]) {
            if (typeof t === "string") jsonLdTypes.add(t);
          }
        }
        if (Array.isArray(rec["@graph"])) {
          rec["@graph"].forEach(collectTypes);
        }
      };
      collectTypes(parsed);
    } catch {
      invalidJsonLd++;
    }
  }

  // Script & third-party host analysis
  let scriptTotal = 0;
  let scriptInline = 0;
  let scriptExternal = 0;
  let deferredOrAsync = 0;
  const thirdPartyHosts = new Set<string>();

  const scriptRe = /<script\b([^>]*)>/gi;
  let scMatch: RegExpExecArray | null;
  while ((scMatch = scriptRe.exec(safeHtml)) !== null) {
    const attrs = parseTagAttrs(scMatch[1]!);
    if ((attrs["type"] ?? "").toLowerCase() === "application/ld+json") continue;
    scriptTotal++;
    const src = attrs["src"];
    if (src) {
      scriptExternal++;
      if ("defer" in attrs || "async" in attrs || (attrs["type"] ?? "").toLowerCase() === "module") {
        deferredOrAsync++;
      }
      try {
        const resolved = new URL(src, url);
        const h = resolved.hostname.toLowerCase();
        if (h && h !== targetHost && !h.endsWith(`.${targetHost}`)) {
          thirdPartyHosts.add(h);
        }
      } catch {
        // Ignore invalid relative script URI
      }
    } else {
      scriptInline++;
    }
  }

  // Tracking pixel & telemetry fingerprinting
  const pixelPatterns: Array<[string, RegExp]> = [
    ["Google Tag Manager", /googletagmanager\.com\/gtm\.js/i],
    ["Google Analytics (GA4/gtag)", /googletagmanager\.com\/gtag\/js|google-analytics\.com/i],
    ["Meta Pixel", /connect\.facebook\.net|fbq\s*\(/i],
    ["TikTok Pixel", /analytics\.tiktok\.com|ttq\.load/i],
    ["Hotjar", /static\.hotjar\.com/i],
    ["Microsoft Clarity", /clarity\.ms\/tag/i],
    ["Segment", /cdn\.segment\.com/i],
    ["PostHog", /posthog\.com|posthog\.init/i],
    ["Cloudflare Web Analytics", /static\.cloudflareinsights\.com/i],
    ["Klaviyo", /static\.klaviyo\.com/i],
    ["HubSpot", /js\.hs-scripts\.com/i],
  ];
  const trackingPixels: string[] = [];
  for (const [label, regex] of pixelPatterns) {
    if (regex.test(safeHtml)) trackingPixels.push(label);
  }

  // Accessibility basics
  const h1Matches = safeHtml.match(/<h1\b[^>]*>/gi);
  const h1Count = h1Matches ? h1Matches.length : 0;
  let imgTotal = 0;
  let imgMissingAlt = 0;
  const imgRe = /<img\b([^>]*)\/?>/gi;
  let imgMatch: RegExpExecArray | null;
  while ((imgMatch = imgRe.exec(safeHtml)) !== null) {
    imgTotal++;
    const attrs = parseTagAttrs(imgMatch[1]!);
    if (!("alt" in attrs)) {
      imgMissingAlt++;
    }
  }
  const hasMainLandmark = /<main\b|role=["']main["']/i.test(safeHtml);
  const hasSkipLink = /skip\s+to\s+(main|content)/i.test(safeHtml);

  // Commerce & monetization signals
  const commercePatterns: Array<[string, RegExp]> = [
    ["Shopify Storefront", /cdn\.shopify\.com|Shopify\.shop|myshopify\.com/i],
    ["Stripe Checkout/Elements", /js\.stripe\.com|checkout\.stripe\.com/i],
    ["WooCommerce", /woocommerce|wc-blocks/i],
    ["Shop Pay", /shop\.app|shopify-accelerated-checkout/i],
    ["PayPal SDK", /paypal\.com\/sdk/i],
    ["Klarna", /klarna\.com/i],
    ["x402 Machine Payments", /x402|payment-required|agent-manifest/i],
  ];
  const commerceSignals: string[] = [];
  for (const [label, regex] of commercePatterns) {
    if (regex.test(safeHtml)) commerceSignals.push(label);
  }
  if (jsonLdTypes.has("Product") || jsonLdTypes.has("Offer")) {
    commerceSignals.push("Product/Offer JSON-LD");
  }

  return {
    url,
    title,
    metaDescription,
    canonical,
    lang,
    viewport,
    openGraph,
    twitterCard,
    jsonLd: {
      count: jsonLdCount,
      types: [...jsonLdTypes],
      invalidBlocks: invalidJsonLd,
    },
    scripts: {
      total: scriptTotal,
      inline: scriptInline,
      external: scriptExternal,
      deferredOrAsync,
      thirdPartyHosts: [...thirdPartyHosts].slice(0, 25),
    },
    trackingPixels,
    a11yBasics: {
      hasLang: Boolean(lang),
      hasTitle: Boolean(title),
      h1Count,
      imgTotal,
      imgMissingAlt,
      hasMainLandmark,
      hasSkipLink,
    },
    commerceSignals,
  };
}

function summarizeDiscoveryBody(
  path: string,
  statusCode: number,
  contentType: string,
  text: string,
): { summary: string; parsedMeta?: Record<string, unknown> } {
  if (statusCode < 200 || statusCode >= 300) {
    return { summary: `HTTP ${statusCode} (not published)` };
  }

  const trimmed = text.trim();
  if (path === "/robots.txt") {
    const lines = trimmed.split(/\r?\n/).filter((l) => l.trim() && !l.trim().startsWith("#"));
    const disallows = lines.filter((l) => /^disallow:/i.test(l.trim())).length;
    const sitemaps = lines.filter((l) => /^sitemap:/i.test(l.trim())).length;
    const aiBots = ["GPTBot", "ClaudeBot", "PerplexityBot", "OAI-SearchBot", "Google-Extended"]
      .filter((b) => new RegExp(b, "i").test(trimmed));
    return {
      summary: `Valid robots.txt (${disallows} Disallow rules, ${sitemaps} Sitemap refs)`,
      parsedMeta: { disallows, sitemaps, aiBotsMentioned: aiBots },
    };
  }

  if (path === "/sitemap.xml") {
    const locCount = (trimmed.match(/<loc>/gi) ?? []).length;
    const isIndex = /<sitemapindex/i.test(trimmed);
    return {
      summary: `${isIndex ? "Sitemap index" : "XML sitemap"} (${locCount} <loc> entries sampled)`,
      parsedMeta: { isIndex, locCount },
    };
  }

  if (path === "/llms.txt") {
    const lines = trimmed.split(/\r?\n/).filter((l) => l.trim().length > 0);
    const heading = lines.find((l) => l.startsWith("#"))?.replace(/^#+\s*/, "").slice(0, 100);
    return {
      summary: `AI llms.txt published (${lines.length} non-empty lines${heading ? `, "${heading}"` : ""})`,
      parsedMeta: { lineCount: lines.length, heading: heading ?? null },
    };
  }

  if (path === "/.well-known/security.txt") {
    const hasContact = /^contact:/im.test(trimmed);
    const hasExpires = /^expires:/im.test(trimmed);
    return {
      summary: `security.txt found (Contact: ${hasContact ? "yes" : "no"}, Expires: ${hasExpires ? "yes" : "no"})`,
      parsedMeta: { hasContact, hasExpires },
    };
  }

  if (
    contentType.includes("json") ||
    path.endsWith(".json") ||
    path === "/.well-known/x402"
  ) {
    try {
      const parsed = JSON.parse(trimmed) as Record<string, unknown>;
      if (path === "/products.json" && Array.isArray(parsed["products"])) {
        return {
          summary: `Shopify products.json exposed (${parsed["products"].length} products sampled)`,
          parsedMeta: { productCount: parsed["products"].length },
        };
      }
      if (path === "/collections.json" && Array.isArray(parsed["collections"])) {
        return {
          summary: `Shopify collections.json exposed (${parsed["collections"].length} collections)`,
          parsedMeta: { collectionCount: parsed["collections"].length },
        };
      }
      const keys = Object.keys(parsed).slice(0, 8);
      return {
        summary: `Valid JSON manifest (${keys.length} top-level keys: ${keys.join(", ")})`,
        parsedMeta: { keys },
      };
    } catch {
      return { summary: `HTTP 200 returned non-JSON payload (${contentType})` };
    }
  }

  return {
    summary: `Published (${contentType}, ${trimmed.length} chars sampled)`,
  };
}

export interface DiscoveryProbeOptions {
  timeoutMs?: number;
  concurrency?: number;
  maxBytesPerEndpoint?: number;
  fetchFn?: FetchLike;
}

/**
 * Tool 3: discovery_probe
 * Probes well-known machine-readable endpoints concurrently with bounded concurrency
 * and per-URL SSRF checks.
 */
export async function discoveryProbe(
  originUrl: string,
  paths: string[],
  options: DiscoveryProbeOptions = {},
): Promise<DiscoveryProbeOutput> {
  const fetchFn = options.fetchFn ?? fetch;
  const timeoutMs = Math.min(options.timeoutMs ?? 4_500, 5_000);
  const concurrency = Math.max(1, Math.min(options.concurrency ?? 4, 6));
  const maxBytes = options.maxBytesPerEndpoint ?? 32_768;

  const origin = new URL(originUrl).origin;
  const uniquePaths = [...new Set(paths)];
  const results: DiscoveryEndpointResult[] = new Array(uniquePaths.length);
  let cursor = 0;

  async function worker(): Promise<void> {
    while (cursor < uniquePaths.length) {
      const idx = cursor++;
      const path = uniquePaths[idx]!;
      const fullUrl = new URL(path, origin).href;
      const decision = validateTargetUrl(fullUrl);
      if (!decision.allowed) {
        results[idx] = {
          path,
          url: fullUrl,
          statusCode: null,
          exists: false,
          latencyMs: 0,
          contentType: null,
          bodyBytes: 0,
          summary: `Blocked by SSRF policy: ${decision.rule}`,
          error: decision.reason,
        };
        continue;
      }

      const start = Date.now();
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);

      try {
        const res = await fetchFn(fullUrl, {
          method: "GET",
          redirect: "follow",
          signal: controller.signal,
          headers: {
            "User-Agent": USER_AGENT,
            Accept: "application/json,text/plain,application/xml;q=0.9,*/*;q=0.5",
          },
        });
        const ct = res.headers.get("content-type") ?? "";
        // Avoid parsing generic HTML 404 soft-pages as valid JSON/txt manifests
        const streamed = await readBoundedBody(res, maxBytes);
        const latencyMs = Math.max(1, Date.now() - start);
        const isHtmlSoftFallback =
          ct.toLowerCase().includes("text/html") &&
          (path.endsWith(".json") || path.endsWith(".txt") || path.endsWith(".xml") || path.includes("/.well-known/"));
        const exists = res.status >= 200 && res.status < 300 && !isHtmlSoftFallback;
        const { summary, parsedMeta } = isHtmlSoftFallback
          ? { summary: `HTTP ${res.status} returned HTML fallback page (not a machine manifest)` }
          : summarizeDiscoveryBody(path, res.status, ct, streamed.text);

        results[idx] = {
          path,
          url: fullUrl,
          statusCode: res.status,
          exists,
          latencyMs,
          contentType: ct || null,
          bodyBytes: streamed.bytes,
          summary,
          parsedMeta,
        };
      } catch (err) {
        const latencyMs = Math.max(1, Date.now() - start);
        const msg = err instanceof Error ? err.message : String(err);
        results[idx] = {
          path,
          url: fullUrl,
          statusCode: null,
          exists: false,
          latencyMs,
          contentType: null,
          bodyBytes: 0,
          summary: `Probe error: ${msg.slice(0, 90)}`,
          error: msg,
        };
      } finally {
        clearTimeout(timer);
      }
    }
  }

  await Promise.all(Array.from({ length: Math.min(concurrency, uniquePaths.length) }, () => worker()));

  return {
    origin,
    endpointsChecked: results.length,
    endpointsFound: results.filter((r) => r.exists).length,
    results,
  };
}

/**
 * Tool 4: schema_validate
 */
export function schemaValidateTool(
  data: unknown,
  schema: SimpleJsonSchema,
  schemaId?: string,
): SchemaValidationResult {
  return validateJsonSchema(data, schema, schemaId);
}

/**
 * Tool 5: evidence_hash
 */
export async function evidenceHashTool(params: {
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
}): Promise<EvidenceArtifact> {
  return createEvidenceArtifact(params);
}
