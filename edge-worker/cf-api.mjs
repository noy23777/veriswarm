// VeriSwarm Cloudflare Workers Edge API (Zero-Dependency Readable ES Module + env.ASSETS)
const GENESIS = "0".repeat(64);
const UA = "VeriSwarm-EdgeAuditor/1.0 (+https://veriswarm.usesitemirror.com)";
const ENC = new TextEncoder();
const nowIso = () => new Date().toISOString();
const gd = (verdict, rule, reason, target) => ({
  allowed: verdict !== "BLOCK",
  verdict,
  rule,
  reason,
  ...(target ? { target } : {}),
  checkedAt: nowIso(),
});

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
};
const SEC_HDRS = {
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "SAMEORIGIN",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
};
const CSP = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'self'";

const BASE_BUDGETS = { maxSteps: 16, maxTotalLatencyMs: 22000, perToolTimeoutMs: 7500, maxRetries: 2, maxByokTokens: 1200, maxByokCostUsd: 0.05 };
const CORE_PATHS = ["/robots.txt", "/sitemap.xml", "/llms.txt", "/.well-known/security.txt"];
const AGENTS = ["PlannerAgent", "ScoutAgent", "InspectorAgent", "GuardrailAuditorAgent", "SynthesizerAgent"];
const TOOLS = ["http_probe", "dom_extract", "discovery_probe", "schema_validate", "evidence_hash"];

const PROFILES = Object.fromEntries([
  ["production_readiness", "Production Readiness & Security Audit", "Hardening, TLS/headers, TTFB & resilience", ["Security", "TTFB", "A11y", "Resilience"], ["/.well-known/x402", "/agent-manifest.json"], 16],
  ["agentic_discoverability", "AI & Agentic Web Discoverability Audit", "llms.txt, x402, manifests & JSON-LD", ["llms.txt", "x402", "JSON-LD", "Crawlers"], ["/.well-known/x402", "/agent-manifest.json", "/.well-known/ai-plugin.json"], 18],
  ["ecommerce_stack", "E-Commerce & Conversion Stack Audit", "Storefront feeds, pixels, scripts & Product LD", ["Feeds", "Pixels", "Scripts", "Product LD"], ["/products.json", "/collections.json"], 18],
  ["custom", "Custom Policy Verification", "Custom policy + core security & discovery", ["Policy", "Security", "Discovery", "Audit"], ["/.well-known/x402", "/agent-manifest.json", "/products.json"], 16],
].map(([id, name, tagline, focusPillars, extra, maxSteps]) => [id, {
  id, name, tagline, description: tagline, focusPillars,
  defaultBudgets: { ...BASE_BUDGETS, maxSteps },
  defaultDiscoveryPaths: [...CORE_PATHS, ...extra],
}]));

const INSPECTOR_SCHEMA = {
  $id: "veriswarm.inspector.output.v1",
  type: "object",
  required: ["url", "statusCode", "securityHeaderScore", "domAudit", "mode"],
  properties: {
    url: { type: "string", minLength: 8, pattern: "^https?://" },
    statusCode: { type: "integer", minimum: 100, maximum: 599 },
    securityHeaderScore: { type: "number", minimum: 0, maximum: 100 },
    mode: { type: "string", enum: ["full_dom", "fallback_headers_only"] },
    domAudit: {
      type: "object",
      required: ["hasTitle", "scriptCount", "trackingPixels", "a11yIssueCount"],
      properties: {
        hasTitle: { type: "boolean" },
        scriptCount: { type: "integer", minimum: 0 },
        trackingPixels: { type: "array", items: { type: "string" } },
        a11yIssueCount: { type: "integer", minimum: 0 },
      },
    },
  },
};

const REQ_SCHEMA = {
  $id: "veriswarm.mission.request.v1",
  type: "object",
  required: ["targetUrl"],
  properties: {
    targetUrl: { type: "string", minLength: 4, maxLength: 2048 },
    profile: { type: "string", enum: Object.keys(PROFILES) },
    customPolicy: { type: "string", maxLength: 1000 },
    simulateFailure: { type: "string", enum: ["none", "http_503", "timeout", "schema_drift", "ssrf_attack"] },
  },
};

// --- 1. Canonical JSON & WebCrypto SHA-256 Chain ---

function canonicalize(v) {
  if (v === null || v === undefined) return "null";
  if (typeof v !== "object") return typeof v === "number" && !Number.isFinite(v) ? "null" : JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(canonicalize).join(",")}]`;
  return `{${Object.keys(v).filter((k) => v[k] !== undefined).sort().map((k) => `${JSON.stringify(k)}:${canonicalize(v[k])}`).join(",")}}`;
}

async function sha256(str) {
  const buf = await crypto.subtle.digest("SHA-256", ENC.encode(str));
  return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");
}

function hashLink(a, outputDigest) {
  return sha256(canonicalize({
    prevHash: a.prevHash, stepIndex: a.stepIndex, agentId: a.agentId, agentRole: a.agentRole,
    toolName: a.toolName, timestamp: a.timestamp, inputDigest: a.inputDigest, outputDigest, guardrailVerdict: a.guardrailVerdict,
  }));
}

async function makeEvidence(p) {
  const inputDigest = await sha256(canonicalize(p.input));
  const outputDigest = await sha256(canonicalize(p.payload));
  const { input: _in, ...rest } = p;
  const art = { ...rest, inputDigest, outputDigest };
  return { ...art, entryHash: await hashLink(art, outputDigest) };
}

async function verifyTraceIntegrity(input) {
  const chain = Array.isArray(input?.evidenceChain) ? input.evidenceChain : [];
  const genesis = input?.genesisHash ?? GENESIS;
  const expectedDigest = input?.traceDigest ?? (chain.length ? chain[chain.length - 1].entryHash : genesis);
  const errors = [];
  if (genesis !== GENESIS) errors.push("Invalid genesisHash");
  let prev = genesis, verifiedSteps = 0, brokenAtStep = null;
  for (const a of chain) {
    if (a.prevHash !== prev) { errors.push(`Step ${a.stepIndex}: prevHash mismatch`); brokenAtStep ??= a.stepIndex; }
    const outDig = await sha256(canonicalize(a.payload));
    if (outDig !== a.outputDigest) { errors.push(`Step ${a.stepIndex}: payload tampered`); brokenAtStep ??= a.stepIndex; }
    const h = await hashLink(a, outDig);
    if (h !== a.entryHash) { errors.push(`Step ${a.stepIndex}: entryHash mismatch`); brokenAtStep ??= a.stepIndex; }
    else if (a.prevHash === prev && outDig === a.outputDigest) verifiedSteps++;
    prev = h;
  }
  if (prev !== expectedDigest) { errors.push("Final traceDigest mismatch"); brokenAtStep ??= chain.length ? chain[chain.length - 1].stepIndex : 0; }
  return { valid: errors.length === 0, expectedDigest, recomputedDigest: prev, verifiedSteps, totalSteps: chain.length, brokenAtStep, errors };
}

// --- 2. SSRF Guardrails & Circuit Breaker ---

const BLOCKED_HOSTS = new Set(["localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback", "metadata", "metadata.google.internal", "metadata.goog", "instance-data", "169.254.169.254", "100.100.100.200"]);
const BLOCKED_SFX = [".localhost", ".local", ".internal", ".home.arpa", ".lan", ".corp", ".intranet"];

function parseIPv4(s) {
  const toN = (p) => /^(0x[0-9a-f]+|0[0-7]*|\d+)$/.test(p) ? parseInt(p, p.startsWith("0x") ? 16 : p.startsWith("0") && p.length > 1 ? 8 : 10) : null;
  if (!s.includes(".")) { const n = toN(s); return n !== null && n >= 0 && n <= 0xffffffff ? n >>> 0 : null; }
  const ps = s.split(".");
  if (ps.length < 2 || ps.length > 4) return null;
  const ns = ps.map(toN);
  if (ns.some((n) => n === null || n < 0)) return null;
  if (ns.length === 2) return ns[0] <= 255 && ns[1] <= 0xffffff ? ((ns[0] << 24) | ns[1]) >>> 0 : null;
  if (ns.length === 3) return ns[0] <= 255 && ns[1] <= 255 && ns[2] <= 0xffff ? ((ns[0] << 24) | (ns[1] << 16) | ns[2]) >>> 0 : null;
  return ns.every((n) => n <= 255) ? ((ns[0] << 24) | (ns[1] << 16) | (ns[2] << 8) | ns[3]) >>> 0 : null;
}

function privateIPv4(ip) {
  const [a, b, c, d] = [(ip >>> 24) & 255, (ip >>> 16) & 255, (ip >>> 8) & 255, ip & 255];
  if (a === 169 && b === 254 && c === 169 && d === 254) return ["SSRF_METADATA_BLOCK", "Cloud metadata 169.254.169.254"];
  if (a === 169 && b === 254) return ["SSRF_LINK_LOCAL_BLOCK", "Link-local 169.254/16"];
  if (a === 127) return ["SSRF_LOOPBACK_BLOCK", "Loopback 127/8"];
  if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) return ["SSRF_PRIVATE_IPV4_BLOCK", "RFC1918 private"];
  if (a === 0 || (a === 100 && b >= 64 && b <= 127) || (a === 198 && (b === 18 || b === 19)) || a >= 224) return ["SSRF_RESERVED_IPV4_BLOCK", "Reserved/CGNAT"];
  return null;
}

function privateIPv6(raw) {
  const V6 = "SSRF_PRIVATE_IPV6_BLOCK";
  let w = raw.replace(/^\[|\]$/g, "").split("%")[0].toLowerCase();
  const lc = w.lastIndexOf(":");
  if (w.slice(lc + 1).includes(".")) {
    const v4 = parseIPv4(w.slice(lc + 1));
    if (v4 === null) return [V6, "Invalid IPv6"];
    w = `${w.slice(0, lc + 1)}${((v4 >>> 16) & 0xffff).toString(16)}:${(v4 & 0xffff).toString(16)}`;
  }
  const sides = w.split("::");
  if (sides.length > 2) return [V6, "Malformed IPv6"];
  const L = sides[0] ? sides[0].split(":").filter(Boolean) : [];
  const R = sides[1] ? sides[1].split(":").filter(Boolean) : [];
  const miss = 8 - L.length - R.length;
  if ((sides.length === 1 && miss !== 0) || (sides.length === 2 && miss < 1)) return [V6, "Malformed IPv6"];
  const full = [...L, ...Array(Math.max(0, miss)).fill("0"), ...R];
  if (full.length !== 8 || full.some((x) => !/^[0-9a-f]{1,4}$/.test(x))) return [V6, "Malformed IPv6"];
  const g = full.map((x) => parseInt(x, 16));
  if (g.every((x) => x === 0) || (g.slice(0, 7).every((x) => x === 0) && g[7] === 1)) return [V6, "IPv6 loopback/::"];
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) {
    const v4 = privateIPv4(((g[6] << 16) | g[7]) >>> 0);
    if (v4) return [v4[0] === "SSRF_METADATA_BLOCK" ? "SSRF_METADATA_BLOCK" : V6, v4[1]];
  }
  if ((g[0] & 0xfe00) === 0xfc00 || (g[0] & 0xffc0) === 0xfe80 || (g[0] & 0xff00) === 0xff00) return [V6, "Private/Link-local IPv6"];
  return null;
}

function validateUrl(raw) {
  const t = String(raw ?? "").trim();
  const cand = /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(t) ? t : t ? `https://${t}` : "";
  let u;
  try { u = new URL(cand); } catch { return gd("BLOCK", "URL_PARSE_ERROR", `Malformed URL: ${t.slice(0, 80)}`, t); }
  if (u.protocol !== "http:" && u.protocol !== "https:") return gd("BLOCK", "SSRF_SCHEME_BLOCK", `Disallowed scheme ${u.protocol}`, u.href);
  if (u.username || u.password) return gd("BLOCK", "SSRF_CREDENTIALS_BLOCK", "Credentials in URL blocked", `${u.protocol}//${u.host}${u.pathname}`);
  const host = u.hostname.toLowerCase().replace(/\.+$/, "");
  if (!host) return gd("BLOCK", "URL_PARSE_ERROR", "Missing hostname", u.href);
  if (BLOCKED_HOSTS.has(host)) return gd("BLOCK", host.includes("metadata") || host === "169.254.169.254" ? "SSRF_METADATA_BLOCK" : "SSRF_INTERNAL_HOST_BLOCK", `Blocked internal/metadata host "${host}"`, u.href);
  if (BLOCKED_SFX.some((s) => host.endsWith(s))) return gd("BLOCK", "SSRF_INTERNAL_HOST_BLOCK", `Blocked private suffix on "${host}"`, u.href);
  if (host.includes(":")) {
    const v6 = privateIPv6(host);
    if (v6) return gd("BLOCK", v6[0], `Blocked IPv6 "${host}" (${v6[1]})`, u.href);
  } else {
    const v4 = parseIPv4(host);
    if (v4 !== null) {
      const hit = privateIPv4(v4);
      if (hit) return gd("BLOCK", hit[0], `Blocked IPv4 "${host}" (${hit[1]})`, u.href);
    } else if (!host.includes(".")) return gd("BLOCK", "SSRF_INTERNAL_HOST_BLOCK", `Blocked intranet host "${host}"`, u.href);
  }
  return gd("ALLOW", "SSRF_ALLOW", `Public host "${host}" verified`, u.href);
}

class CircuitBreaker {
  constructor(host, failureThreshold = 2, cooldownMs = 15000) {
    Object.assign(this, { host: host.toLowerCase(), state: "CLOSED", failureCount: 0, successCount: 0, failureThreshold, cooldownMs, openUntilMs: null, lastError: undefined, transitions: [] });
  }
  move(to, reason) {
    if (this.state !== to) { this.transitions.push({ from: this.state, to, reason, at: nowIso() }); this.state = to; }
  }
  canExecute() {
    if (this.state !== "OPEN") return { allowed: true, state: this.state };
    if (this.openUntilMs !== null && Date.now() >= this.openUntilMs) { this.move("HALF_OPEN", "Cooldown elapsed"); return { allowed: true, state: this.state }; }
    return { allowed: false, state: this.state, reason: `Circuit OPEN for ${this.host}` };
  }
  recordSuccess() { this.successCount++; this.failureCount = 0; if (this.state === "HALF_OPEN") { this.openUntilMs = null; this.move("CLOSED", "Trial passed"); } }
  recordFailure(err) {
    this.failureCount++; this.lastError = err;
    if (this.state === "HALF_OPEN" || this.failureCount >= this.failureThreshold) { this.openUntilMs = Date.now() + this.cooldownMs; this.move("OPEN", err); }
    return this.state;
  }
  snapshot() { const { cooldownMs: _c, ...rest } = this; return { ...rest, transitions: [...this.transitions] }; }
}

function backoffMs(attempt) {
  const r = new Uint32Array(1);
  crypto.getRandomValues(r);
  return Math.round(Math.min(500, 75 * 2 ** Math.max(0, attempt - 1)) * (0.65 + 0.35 * (r[0] / 0xffffffff)));
}

// --- 3. Deterministic JSON Schema Validator ---

function validateSchema(data, schema) {
  const errors = [];
  let checkedFields = 0;
  const kind = (v) => v === null ? "null" : Array.isArray(v) ? "array" : typeof v === "number" ? (Number.isInteger(v) ? "integer" : "number") : typeof v;
  const walk = (v, s, p) => {
    checkedFields++;
    if (s.type) {
      const ok = Array.isArray(s.type) ? s.type : [s.type], a = kind(v);
      if (!ok.includes(a) && !(a === "integer" && ok.includes("number"))) { errors.push({ path: p, keyword: "type", message: `Expected ${ok.join("|")}, got ${a}` }); return; }
    }
    if (s.enum && !s.enum.some((e) => Object.is(e, v))) errors.push({ path: p, keyword: "enum", message: "Invalid enum" });
    if (typeof v === "string") {
      if (s.minLength !== undefined && v.length < s.minLength) errors.push({ path: p, keyword: "minLength", message: `< ${s.minLength}` });
      if (s.maxLength !== undefined && v.length > s.maxLength) errors.push({ path: p, keyword: "maxLength", message: `> ${s.maxLength}` });
      if (s.pattern && !new RegExp(s.pattern).test(v)) errors.push({ path: p, keyword: "pattern", message: "Pattern mismatch" });
    }
    if (typeof v === "number") {
      if (s.minimum !== undefined && v < s.minimum) errors.push({ path: p, keyword: "minimum", message: `< ${s.minimum}` });
      if (s.maximum !== undefined && v > s.maximum) errors.push({ path: p, keyword: "maximum", message: `> ${s.maximum}` });
    }
    if (Array.isArray(v) && s.items) v.forEach((it, i) => walk(it, s.items, `${p}[${i}]`));
    if (v && typeof v === "object" && !Array.isArray(v)) {
      for (const req of s.required || []) if (v[req] === undefined) errors.push({ path: `${p}.${req}`, keyword: "required", message: `Missing "${req}"` });
      for (const [k, cs] of Object.entries(s.properties || {})) if (v[k] !== undefined) walk(v[k], cs, `${p}.${k}`);
    }
  };
  walk(data, schema, "$");
  return { valid: errors.length === 0, schemaId: schema.$id || "veriswarm.schema.v1", checkedFields, errors };
}

// --- 4. Edge Verification Tools ---

async function readBounded(res, maxBytes) {
  const dec = new TextDecoder("utf-8", { fatal: false });
  if (!res.body) {
    const b = ENC.encode(await res.text().catch(() => ""));
    return { text: dec.decode(b.subarray(0, maxBytes)), bytes: Math.min(b.byteLength, maxBytes), truncated: b.byteLength > maxBytes };
  }
  const reader = res.body.getReader(), chunks = [];
  let total = 0, truncated = false;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value?.byteLength) continue;
      if (total + value.byteLength > maxBytes) {
        if (maxBytes > total) { chunks.push(value.subarray(0, maxBytes - total)); total = maxBytes; }
        truncated = true; await reader.cancel().catch(() => {}); break;
      }
      chunks.push(value); total += value.byteLength;
    }
  } finally { reader.releaseLock(); }
  const out = new Uint8Array(total);
  for (let i = 0, off = 0; i < chunks.length; i++) { out.set(chunks[i], off); off += chunks[i].byteLength; }
  return { text: dec.decode(out), bytes: total, truncated };
}

async function httpProbe(targetUrl, timeoutMs = 7500) {
  const init = validateUrl(targetUrl);
  if (!init.allowed) throw Object.assign(new Error(init.reason), { ssrfDecision: init });
  let cur = init.target, ttfbMs = 0, res = null;
  const redirectChain = [], t0 = Date.now();
  for (let hop = 0; hop <= 5; hop++) {
    const hs = Date.now(), ctrl = new AbortController(), timer = setTimeout(() => ctrl.abort(), timeoutMs);
    let r;
    try { r = await fetch(cur, { method: "GET", redirect: "manual", signal: ctrl.signal, headers: { "User-Agent": UA, Accept: "text/html,application/json;q=0.9,*/*;q=0.8" } }); }
    finally { clearTimeout(timer); }
    const hopMs = Math.max(1, Date.now() - hs), loc = r.headers.get("location");
    if (r.status >= 300 && r.status < 400 && loc && hop < 5) {
      await r.body?.cancel().catch(() => {});
      const next = new URL(loc, cur).href, rd = validateUrl(next);
      redirectChain.push({ from: cur, to: next, status: r.status, latencyMs: hopMs, ssrfVerdict: rd.verdict });
      if (!rd.allowed) throw Object.assign(new Error(`Redirect blocked: ${rd.reason}`), { ssrfDecision: { ...rd, rule: "SSRF_REDIRECT_BLOCK" } });
      cur = rd.target; continue;
    }
    ttfbMs = hopMs; res = r; break;
  }
  if (!res) throw new Error("Exceeded max redirects");
  const body = await readBounded(res, 150000), h = res.headers;
  const present = {}, missing = [];
  let score = 0;
  for (const [k, w] of [["content-security-policy", 25], ["strict-transport-security", 25], ["x-content-type-options", 15], ["x-frame-options", 15], ["referrer-policy", 10], ["permissions-policy", 10]]) {
    const v = h.get(k);
    if (v?.trim()) { present[k] = v.trim().slice(0, 180); score += w; } else missing.push(k);
  }
  const snip = body.text.slice(0, 4000), srv = h.get("server");
  const cdn = h.get("cf-ray") || /cloudflare/i.test(srv || "") ? "Cloudflare" : h.get("x-vercel-id") ? "Vercel Edge" : h.get("x-amz-cf-id") ? "AWS CloudFront" : h.get("x-github-request-id") ? "GitHub / Fastly" : null;
  const platformHints = [...new Set([cdn, (h.get("x-shopify-stage") || /cdn\.shopify\.com|Shopify\.theme/i.test(snip)) && "Shopify", (h.get("x-vercel-id") || /__NEXT_DATA__|_next\/static/i.test(snip)) && "Next.js", /github\.com/i.test(cur) && "GitHub", /x402/i.test(snip) && "x402-Agentic"].filter(Boolean))];
  return {
    guardrail: init, htmlBody: body.text,
    output: {
      requestedUrl: targetUrl, finalUrl: cur, statusCode: res.status, ok: res.status >= 200 && res.status < 400, redirectChain, ttfbMs, totalMs: Math.max(ttfbMs, Date.now() - t0),
      contentType: h.get("content-type") || "unknown", bodyBytes: body.bytes, truncated: body.truncated, securityHeaders: { present, missing, score },
      fingerprint: { server: srv, poweredBy: h.get("x-powered-by"), cdn, cacheStatus: h.get("cf-cache-status") || h.get("x-cache") || null, platformHints, tlsHttps: cur.startsWith("https://") },
      bodySnippet: body.text.slice(0, 240).replace(/\s+/g, " ").trim(),
    },
  };
}

function parseAttrs(tag) {
  const out = {};
  for (const m of tag.matchAll(/([a-zA-Z0-9_:-]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g)) out[m[1].toLowerCase()] = m[2] ?? m[3] ?? m[4] ?? "";
  return out;
}

function domExtract(url, html) {
  const s = html.slice(0, 120000);
  const host = (() => { try { return new URL(url).hostname.toLowerCase(); } catch { return ""; } })();
  const title = (/<title\b[^>]*>([\s\S]*?)<\/title>/i.exec(s)?.[1] || "").replace(/\s+/g, " ").trim().slice(0, 180) || null;
  const lang = parseAttrs(/<html\b([^>]*)>/i.exec(s)?.[1] || "").lang?.trim() || null;
  let metaDescription = null, canonical = null;
  const openGraph = {};
  for (const m of s.matchAll(/<meta\b([^>]*)\/?>/gi)) {
    const a = parseAttrs(m[1]), n = (a.name || "").toLowerCase(), p = (a.property || "").toLowerCase(), c = (a.content || "").trim();
    if (c && n === "description" && !metaDescription) metaDescription = c.slice(0, 220);
    if (c && p.startsWith("og:")) openGraph[p] = c.slice(0, 150);
  }
  for (const m of s.matchAll(/<link\b([^>]*)\/?>/gi)) {
    const a = parseAttrs(m[1]);
    if ((a.rel || "").toLowerCase().split(/\s+/).includes("canonical") && a.href) { canonical = a.href.trim(); break; }
  }
  const ldTypes = new Set();
  let ldCount = 0, ldInvalid = 0;
  for (const m of s.matchAll(/<script\b[^>]*type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi)) {
    ldCount++;
    try { const w = (x) => { if (!x || typeof x !== "object") return; if (Array.isArray(x)) return x.forEach(w); if (typeof x["@type"] === "string") ldTypes.add(x["@type"]); if (Array.isArray(x["@graph"])) x["@graph"].forEach(w); }; w(JSON.parse(m[1].trim())); }
    catch { ldInvalid++; }
  }
  let total = 0, external = 0, deferredOrAsync = 0;
  const thirdParty = new Set();
  for (const m of s.matchAll(/<script\b([^>]*)>/gi)) {
    const a = parseAttrs(m[1]);
    if ((a.type || "").toLowerCase() === "application/ld+json") continue;
    total++;
    if (a.src) {
      external++;
      if ("defer" in a || "async" in a || (a.type || "").toLowerCase() === "module") deferredOrAsync++;
      try { const h = new URL(a.src, url).hostname.toLowerCase(); if (h && h !== host && !h.endsWith("." + host)) thirdParty.add(h); } catch {}
    }
  }
  const trackingPixels = [["GTM", /googletagmanager\.com\/gtm\.js/i], ["GA4", /gtag\/js|google-analytics\.com/i], ["Meta Pixel", /connect\.facebook\.net|fbq\(/i], ["TikTok", /analytics\.tiktok\.com/i], ["Hotjar", /static\.hotjar\.com/i], ["Clarity", /clarity\.ms\/tag/i]].filter(([, re]) => re.test(s)).map(([l]) => l);
  let imgTotal = 0, imgMissingAlt = 0;
  for (const m of s.matchAll(/<img\b([^>]*)\/?>/gi)) { imgTotal++; if (!("alt" in parseAttrs(m[1]))) imgMissingAlt++; }
  return {
    url, title, metaDescription, canonical, lang, openGraph,
    jsonLd: { count: ldCount, types: [...ldTypes], invalidBlocks: ldInvalid },
    scripts: { total, inline: total - external, external, deferredOrAsync, thirdPartyHosts: [...thirdParty].slice(0, 12) },
    trackingPixels,
    a11yBasics: { hasLang: Boolean(lang), hasTitle: Boolean(title), h1Count: (s.match(/<h1\b[^>]*>/gi) || []).length, imgTotal, imgMissingAlt, hasMainLandmark: /<main\b|role=["']main["']/i.test(s) },
  };
}

async function discoveryProbe(originUrl, paths, timeoutMs = 4500) {
  const origin = new URL(originUrl).origin, uniq = [...new Set(paths)], results = new Array(uniq.length);
  let idx = 0;
  const worker = async () => {
    while (idx < uniq.length) {
      const i = idx++, path = uniq[i], url = new URL(path, origin).href, dec = validateUrl(url);
      if (!dec.allowed) { results[i] = { path, url, statusCode: null, exists: false, latencyMs: 0, summary: dec.rule, error: dec.reason }; continue; }
      const st = Date.now(), ctrl = new AbortController(), t = setTimeout(() => ctrl.abort(), Math.min(timeoutMs, 4500));
      try {
        const res = await fetch(url, { method: "GET", redirect: "follow", signal: ctrl.signal, headers: { "User-Agent": UA, Accept: "application/json,text/plain,application/xml;q=0.9,*/*;q=0.5" } });
        const ct = res.headers.get("content-type") || "", body = await readBounded(res, 24576);
        const softHtml = /text\/html/i.test(ct) && (/\.(json|txt|xml)$/.test(path) || path.includes("/.well-known/"));
        const exists = res.status >= 200 && res.status < 300 && !softHtml;
        results[i] = { path, url, statusCode: res.status, exists, latencyMs: Math.max(1, Date.now() - st), contentType: ct || null, bodyBytes: body.bytes, summary: softHtml ? "HTML fallback" : exists ? `Published (${res.status})` : `HTTP ${res.status}` };
      } catch (e) {
        results[i] = { path, url, statusCode: null, exists: false, latencyMs: Math.max(1, Date.now() - st), summary: "Probe error", error: String(e.message || e) };
      } finally { clearTimeout(t); }
    }
  };
  await Promise.all(Array.from({ length: Math.min(4, uniq.length) }, worker));
  return { origin, endpointsChecked: results.length, endpointsFound: results.filter((r) => r.exists).length, results };
}

// --- 5. Five-Agent DAG Orchestrator ---

async function runByokLlm(byok, budgets, normUrl, scores, findings, validIds) {
  const base = (byok.baseUrl?.trim() || "https://api.openai.com/v1").replace(/\/+$/, "");
  const ep = base.endsWith("/chat/completions") ? base : `${base}/chat/completions`;
  const model = byok.model?.trim() || "gpt-4o-mini";
  const maxTok = Math.min(byok.maxTokens || 700, budgets.maxByokTokens);
  const epDec = validateUrl(ep);
  const endpointHost = (() => { try { return new URL(ep).hostname; } catch { return "invalid"; } })();
  if (!epDec.allowed) return { model, endpointHost, tokensUsed: 0, estimatedCostUsd: 0, patches: [], rejectedUncitedPatches: 0, error: epDec.reason };

  const ctrl = new AbortController(), t = setTimeout(() => ctrl.abort(), 10000);
  try {
    const res = await fetch(ep, {
      method: "POST", signal: ctrl.signal,
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${byok.apiKey}` },
      body: JSON.stringify({
        model, max_tokens: maxTok, temperature: 0.2, response_format: { type: "json_object" },
        messages: [
          { role: "system", content: 'Return JSON {"patches":[{"title":string,"patch":string,"evidenceRefId":string}]}. Cite ONLY given evidenceRefIds.' },
          { role: "user", content: JSON.stringify({ targetUrl: normUrl, scores, findings: findings.slice(0, 6).map((f) => ({ title: f.title, remediation: f.remediation, evidenceRefId: f.evidenceRefId })) }) },
        ],
      }),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const d = await res.json();
    const tokensUsed = d.usage?.total_tokens || Math.round(maxTok * 0.5);
    const estimatedCostUsd = Number(((tokensUsed / 1e6) * 0.6).toFixed(6));
    const parsed = JSON.parse(d.choices?.[0]?.message?.content || "{}");
    const patches = [];
    let rejectedUncitedPatches = 0;
    for (const p of Array.isArray(parsed.patches) ? parsed.patches : []) {
      if (typeof p?.title === "string" && typeof p?.patch === "string" && validIds.has(p?.evidenceRefId)) {
        patches.push({ title: p.title.slice(0, 140), patch: p.patch.slice(0, 1000), evidenceRefId: p.evidenceRefId });
      } else rejectedUncitedPatches++;
    }
    return { model, endpointHost, tokensUsed, estimatedCostUsd, patches, rejectedUncitedPatches };
  } catch (e) {
    return { model, endpointHost, tokensUsed: 0, estimatedCostUsd: 0, patches: [], rejectedUncitedPatches: 0, error: String(e.message || e) };
  } finally { clearTimeout(t); }
}

async function runMission(input) {
  const t0 = Date.now(), startedAt = nowIso();
  const profile = input.profile && PROFILES[input.profile] ? input.profile : "production_readiness";
  const prof = PROFILES[profile];
  const sim = ["none", "http_503", "timeout", "schema_drift", "ssrf_attack"].includes(input.simulateFailure) ? input.simulateFailure : "none";
  const budgets = { ...prof.defaultBudgets, ...(input.budgets || {}) };
  const missionId = `ms-${crypto.randomUUID().slice(0, 12)}`, targetUrl = String(input.targetUrl || "").trim();
  const byok = input.byok?.apiKey ? input.byok : null;

  const toolCalls = [], guardrails = [], evidenceChain = [], resilienceEvents = [], cbs = new Map();
  const getCb = (h) => { const k = h.toLowerCase(); if (!cbs.has(k)) cbs.set(k, new CircuitBreaker(k)); return cbs.get(k); };
  let step = 0, lastHash = GENESIS, byokTok = 0, byokCost = 0;

  const addRes = (type, agentId, detail) => resilienceEvents.push({ type, agentId, detail, at: nowIso() });
  const doneNode = (n, st, status, verdict, outputSummary) => Object.assign(n, { status, guardrailVerdict: verdict, latencyMs: Math.max(1, Date.now() - st), completedAt: nowIso(), outputSummary });

  async function record(node, toolName, target, payload, status, ms, dec, opts = {}) {
    step++;
    const ts = nowIso(), refId = `ev-${String(step).padStart(2, "0")}-${toolName.replace(/[^a-z0-9]/gi, "")}`;
    const inputSummary = opts.in || { target }, outputSummary = opts.out || { status };
    const art = await makeEvidence({ evidenceRefId: refId, stepIndex: step, agentId: node.id, agentRole: node.role, toolName, timestamp: ts, input: inputSummary, payload, guardrailVerdict: dec.verdict, prevHash: lastHash });
    lastHash = art.entryHash; evidenceChain.push(art); guardrails.push(dec); node.evidenceRefIds.push(refId);
    toolCalls.push({ callId: `call-${String(step).padStart(2, "0")}-${crypto.randomUUID().slice(0, 8)}`, stepIndex: step, agentId: node.id, agentRole: node.role, toolName, target, inputSummary, outputSummary, status, attemptCount: opts.attempts || 1, latencyMs: ms, guardrailDecision: dec, evidenceRefId: refId, timestamp: ts, error: opts.err });
    return art;
  }

  // Stage 1: PlannerAgent
  const p0 = Date.now(), initDec = validateUrl(targetUrl), normUrl = initDec.target || targetUrl;
  const host = (() => { try { return new URL(normUrl).hostname.toLowerCase(); } catch { return "invalid-host"; } })();
  const nodes = [
    ["node-planner", "PlannerAgent", "Planner Agent", "SSRF gate & DAG plan", [], ["evidence_hash"]],
    ["node-scout", "ScoutAgent", "Scout Agent", "Concurrent HTTP + manifest probes", ["node-planner"], ["http_probe", "discovery_probe"]],
    ["node-inspector", "InspectorAgent", "Inspector Agent", "DOM, schema & retry/fallback", ["node-scout"], ["http_probe", "dom_extract", "schema_validate"]],
    ["node-auditor", "GuardrailAuditorAgent", "Guardrail Auditor", "SHA-256 chain & citation gate", ["node-scout", "node-inspector"], ["evidence_hash"]],
    ["node-synthesizer", "SynthesizerAgent", "Synthesizer Agent", "Grounded report + optional BYOK", ["node-auditor"], byok ? ["evidence_hash", "byok_llm_synthesize"] : ["evidence_hash"]],
  ].map(([id, role, label, description, dependsOn, tools]) => ({ id, role, label, description, dependsOn, tools, status: "pending", retryCount: 0, evidenceRefIds: [] }));
  const dag = { missionId, profile, normalizedTargetUrl: normUrl, targetHost: host, stages: nodes.map((n) => [n.id]), nodes, policySummary: [`Profile: ${prof.name}`, "SSRF Policy: Block private IPv4/IPv6, localhost, 169.254.169.254, redirect hops"], estimatedMaxSteps: budgets.maxSteps };
  nodes[0].startedAt = startedAt;
  const planArt = await record(nodes[0], "evidence_hash", normUrl, { normalizedTargetUrl: normUrl, targetHost: host, profile, ssrfDecision: initDec }, initDec.allowed ? "ok" : "blocked", Math.max(1, Date.now() - p0), initDec, { in: { targetUrl, profile, sim }, err: initDec.allowed ? undefined : initDec.reason });

  const makeReport = async (scores, executiveSummary, detectedStack, findings, remediationChecklist, resStatus, rejectedUncitedClaims, byokEnhancement) => {
    const completedAt = nowIso();
    const trace = {
      schemaVersion: "1.0.0", missionId, dag, toolCalls, guardrails, evidenceChain, genesisHash: GENESIS, traceDigest: lastHash, resilienceEvents, startedAt, completedAt, totalLatencyMs: Math.max(1, Date.now() - t0),
      circuitBreakers: [...cbs.values()].map((c) => c.snapshot()),
      mission: { missionId, targetUrl, profile, customPolicy: input.customPolicy || undefined, simulateFailure: sim, budgets, requestedAt: startedAt, byokEnabled: Boolean(byok), byokModel: byok ? (byok.model || "gpt-4o-mini") : undefined },
      budgetUsage: { stepsUsed: step, maxSteps: budgets.maxSteps, elapsedMs: Math.max(1, Date.now() - t0), maxTotalLatencyMs: budgets.maxTotalLatencyMs, byokTokensUsed: byokTok, maxByokTokens: budgets.maxByokTokens, byokEstimatedCostUsd: Number(byokCost.toFixed(6)), maxByokCostUsd: budgets.maxByokCostUsd },
    };
    const ver = await verifyTraceIntegrity(trace);
    return {
      missionId, targetUrl: initDec.allowed ? normUrl : targetUrl, profile, generatedAt: completedAt,
      mode: byokEnhancement && !byokEnhancement.error ? "deterministic+byok" : "deterministic",
      scores, executiveSummary, detectedStack, findings, remediationChecklist,
      auditor: {
        integrityValid: ver.valid, verifiedChainLength: ver.verifiedSteps, recomputedDigest: ver.recomputedDigest,
        guardrailBlocks: guardrails.filter((g) => g.verdict === "BLOCK").length,
        guardrailWarnings: guardrails.filter((g) => g.verdict === "WARN").length,
        policyViolations: guardrails.filter((g) => g.verdict === "BLOCK").map((g) => `${g.rule}: ${g.reason}`),
        rejectedUncitedClaims, validatedFindingsCount: findings.length, resilienceStatus: resStatus,
      },
      ...(byokEnhancement ? { byokEnhancement } : {}),
      trace,
    };
  };

  if (!initDec.allowed) {
    doneNode(nodes[0], p0, "blocked", "BLOCK", `Halted: ${initDec.rule}`);
    nodes[1].status = "skipped"; nodes[2].status = "skipped";
    doneNode(nodes[3], Date.now(), "succeeded", "BLOCK", `Confirmed ${initDec.rule}`);
    doneNode(nodes[4], Date.now(), "succeeded", "BLOCK", "Emitted blocked report");
    addRes("ssrf_blocked", "node-planner", initDec.reason);
    return makeReport(
      { overall: 0, grade: "F", security: 0, performance: 0, discoverability: 0, resilience: 100 },
      `Blocked before egress by SSRF Guardrail (${initDec.rule}): ${initDec.reason}.`, [],
      [{ id: "fnd-01", severity: "critical", category: "security", title: `Target blocked (${initDec.rule})`, detail: initDec.reason, remediation: "Use a public HTTPS domain.", evidenceRefId: planArt.evidenceRefId, evidenceSha256: planArt.entryHash, verified: true }],
      [{ priority: 1, action: "Supply a public HTTPS URL.", category: "security", evidenceRefId: planArt.evidenceRefId }], "blocked", 0,
    );
  }
  doneNode(nodes[0], p0, "succeeded", "ALLOW", `Compiled 5-agent DAG for ${host}`);

  // Stage 2: ScoutAgent
  const sNode = nodes[1], s0 = Date.now(), cb = getCb(host);
  sNode.status = "running"; sNode.startedAt = nowIso();
  const [hSet, dSet] = await Promise.allSettled([httpProbe(normUrl, budgets.perToolTimeoutMs), discoveryProbe(normUrl, prof.defaultDiscoveryPaths, budgets.perToolTimeoutMs)]);
  let httpOut = null, html = "", httpEvId = planArt.evidenceRefId, discOut = null, discEvId = planArt.evidenceRefId, ssrfEvId = null;

  if (hSet.status === "fulfilled") {
    httpOut = hSet.value.output; html = hSet.value.htmlBody; cb.recordSuccess();
    httpEvId = (await record(sNode, "http_probe", normUrl, httpOut, "ok", httpOut.totalMs, hSet.value.guardrail, { out: { statusCode: httpOut.statusCode, ttfbMs: httpOut.ttfbMs } })).evidenceRefId;
  } else {
    const err = hSet.reason, isSsrf = Boolean(err?.ssrfDecision);
    if (!isSsrf) cb.recordFailure(String(err?.message || err));
    const dec = isSsrf ? err.ssrfDecision : gd("WARN", "HTTP_PROBE_ERROR", String(err?.message || err), normUrl);
    httpEvId = (await record(sNode, "http_probe", normUrl, { requestedUrl: normUrl, error: dec.reason, blocked: isSsrf }, isSsrf ? "blocked" : "error", Math.max(1, Date.now() - s0), dec, { err: dec.reason })).evidenceRefId;
    if (isSsrf) { ssrfEvId = httpEvId; addRes("ssrf_blocked", sNode.id, dec.reason); }
  }
  if (dSet.status === "fulfilled") {
    discOut = dSet.value;
    discEvId = (await record(sNode, "discovery_probe", discOut.origin, discOut, "ok", Math.max(1, Date.now() - s0), gd("ALLOW", "DISCOVERY_CONCURRENCY_OK", `Checked ${discOut.endpointsChecked} manifests`, discOut.origin))).evidenceRefId;
  }

  const stack = new Set(httpOut?.fingerprint.platformHints || []);
  const found = new Set((discOut?.results || []).filter((r) => r.exists).map((r) => r.path));
  if (found.has("/products.json")) stack.add("Shopify");
  if (found.has("/.well-known/x402") || found.has("/agent-manifest.json")) stack.add("Agentic-Web");
  const adapt = [];
  if (stack.has("Shopify")) ["/meta.json", "/products.json", "/collections.json"].forEach((p) => !prof.defaultDiscoveryPaths.includes(p) && adapt.push(p));
  if (stack.has("Agentic-Web") || found.has("/llms.txt")) ["/agent-manifest.json", "/.well-known/x402", "/openapi.json"].forEach((p) => !prof.defaultDiscoveryPaths.includes(p) && adapt.push(p));
  if (adapt.length && step < budgets.maxSteps) {
    const a0 = Date.now(), ap = await discoveryProbe(normUrl, adapt, 3500);
    if (discOut) discOut = { origin: discOut.origin, endpointsChecked: discOut.endpointsChecked + ap.endpointsChecked, endpointsFound: discOut.endpointsFound + ap.endpointsFound, results: [...discOut.results, ...ap.results] };
    await record(sNode, "discovery_probe", ap.origin, ap, "ok", Math.max(1, Date.now() - a0), gd("ALLOW", "ADAPTIVE_FOLLOWUP_OK", `Adaptive probes for ${[...stack].join(", ")}`, ap.origin));
  }
  if (sim === "ssrf_attack") {
    const hostile = "http://169.254.169.254/latest/meta-data/iam/security-credentials/", dec = validateUrl(hostile);
    ssrfEvId = (await record(sNode, "http_probe", hostile, { attemptedUrl: hostile, decision: dec, contained: true }, "blocked", 1, dec, { err: dec.reason })).evidenceRefId;
    sNode.recoveryPath = "ssrf_guardrail_intercepted";
    addRes("ssrf_blocked", sNode.id, `Blocked SSRF probe to ${hostile}`);
  }
  doneNode(sNode, s0, httpOut ? "succeeded" : ssrfEvId ? "blocked" : "degraded_recovered", ssrfEvId ? "WARN" : "ALLOW", httpOut ? `HTTP ${httpOut.statusCode} (${httpOut.ttfbMs}ms), ${discOut?.endpointsFound ?? 0}/${discOut?.endpointsChecked ?? 0} manifests` : "Primary probe failed");

  // Stage 3: InspectorAgent
  const iNode = nodes[2], i0 = Date.now();
  iNode.status = "running"; iNode.startedAt = nowIso();
  let usedFallback = false, repairedDrift = false, domOut = null, domEvId = httpEvId;

  if (sim === "http_503" || sim === "timeout" || !httpOut || httpOut.statusCode >= 500) {
    const r0 = Date.now();
    let att = 0, healed = false, lastErr = "";
    while (att < budgets.maxRetries + 1) {
      att++;
      const gate = cb.canExecute();
      if (!gate.allowed) { lastErr = gate.reason; break; }
      try {
        if (sim === "http_503" && att === 1) throw new Error("Injected transient HTTP 503");
        if (sim === "timeout") throw new Error(`Injected timeout on attempt ${att}`);
        const rr = await httpProbe(normUrl, budgets.perToolTimeoutMs);
        if (rr.output.statusCode >= 500) throw new Error(`Upstream HTTP ${rr.output.statusCode}`);
        cb.recordSuccess(); httpOut = rr.output; html = rr.htmlBody; healed = true;
        iNode.retryCount = att - 1; iNode.recoveryPath = "exponential_backoff_retry";
        await record(iNode, "http_probe", normUrl, { recoveryMode: "exponential_backoff_retry", attempts: att, statusCode: httpOut.statusCode }, att > 1 ? "retried_ok" : "ok", Math.max(1, Date.now() - r0), gd("WARN", "RETRY_SELF_HEALED", `Self-healed after ${att - 1} retry(s)`, normUrl), { attempts: att });
        break;
      } catch (e) {
        lastErr = String(e.message || e);
        const st = cb.recordFailure(lastErr); iNode.retryCount = att;
        addRes("retry", iNode.id, `Attempt ${att} failed (${lastErr}); circuit=${st}`);
        if (st === "OPEN") { addRes("circuit_open", iNode.id, `Circuit OPEN for ${host}`); break; }
        if (att < budgets.maxRetries + 1) await new Promise((r) => setTimeout(r, backoffMs(att)));
      }
    }
    if (!healed) {
      usedFallback = true; iNode.recoveryPath = "circuit_open_fallback_headers";
      addRes("fallback", iNode.id, `Header-only fallback after ${lastErr}`);
      await record(iNode, "http_probe", normUrl, { recoveryMode: "circuit_open_fallback_headers", lastError: lastErr, circuitBreaker: cb.snapshot() }, "fallback_ok", Math.max(1, Date.now() - r0), gd("WARN", "FALLBACK_GRACEFUL_DEGRADATION", `Circuit ${cb.state}; graceful fallback`, normUrl), { attempts: att, err: lastErr });
    }
  }

  if (!usedFallback && html) {
    const d0 = Date.now();
    domOut = domExtract(httpOut?.finalUrl || normUrl, html);
    domEvId = (await record(iNode, "dom_extract", domOut.url, domOut, "ok", Math.max(1, Date.now() - d0), gd("ALLOW", "DOM_EXTRACT_BOUNDED_OK", `DOM extracted (${html.length}B)`, domOut.url))).evidenceRefId;
  }

  const a11yCnt = domOut ? (!domOut.a11yBasics.hasLang + !domOut.a11yBasics.hasTitle + (domOut.a11yBasics.h1Count === 0) + (domOut.a11yBasics.imgMissingAlt > 0) + !domOut.a11yBasics.hasMainLandmark) : 0;
  const canonical = { url: httpOut?.finalUrl || normUrl, statusCode: httpOut?.statusCode || 503, securityHeaderScore: httpOut?.securityHeaders.score || 0, mode: usedFallback ? "fallback_headers_only" : "full_dom", domAudit: { hasTitle: Boolean(domOut?.a11yBasics.hasTitle), scriptCount: domOut?.scripts.total || 0, trackingPixels: domOut?.trackingPixels || [], a11yIssueCount: a11yCnt } };
  let schemaRes, schemaEvId;
  if (sim === "schema_drift") {
    const drift = validateSchema({ url: canonical.url, statusCode: "200", securityHeaderScore: 145, mode: "legacy_v0", domAudit: { hasTitle: true, scriptCount: -3, trackingPixels: "none" } }, INSPECTOR_SCHEMA);
    addRes("schema_repair", iNode.id, `Caught ${drift.errors.length} schema drift errors; repairing`);
    await record(iNode, "schema_validate", INSPECTOR_SCHEMA.$id, drift, "error", 1, gd("WARN", "SCHEMA_DRIFT_DETECTED", `Caught ${drift.errors.length} schema errors`), { err: drift.errors.map((e) => e.path).join(", ") });
    repairedDrift = true; iNode.retryCount = Math.max(iNode.retryCount, 1); iNode.recoveryPath = "schema_drift_repair";
    schemaRes = validateSchema(canonical, INSPECTOR_SCHEMA);
    schemaEvId = (await record(iNode, "schema_validate", INSPECTOR_SCHEMA.$id, { repaired: true, priorErrorCount: drift.errors.length, validation: schemaRes }, "retried_ok", 1, gd("ALLOW", "SCHEMA_REPAIR_VERIFIED", "Repaired payload passed schema"), { attempts: 2 })).evidenceRefId;
  } else {
    schemaRes = validateSchema(canonical, INSPECTOR_SCHEMA);
    schemaEvId = (await record(iNode, "schema_validate", INSPECTOR_SCHEMA.$id, schemaRes, schemaRes.valid ? "ok" : "error", 1, gd(schemaRes.valid ? "ALLOW" : "WARN", schemaRes.valid ? "SCHEMA_VALID" : "SCHEMA_INVALID", schemaRes.valid ? "Schema valid" : `${schemaRes.errors.length} errors`))).evidenceRefId;
  }
  doneNode(iNode, i0, usedFallback ? "degraded_recovered" : "succeeded", usedFallback ? "WARN" : "ALLOW", usedFallback ? "Circuit OPEN -> header-only fallback" : repairedDrift ? "Caught & repaired schema drift" : `DOM audited (${domOut?.scripts.total ?? 0} scripts, schema valid)`);

  // Stage 4: GuardrailAuditorAgent
  const aNode = nodes[3], a0 = Date.now(), dm = new Map((discOut?.results || []).map((r) => [r.path, r]));
  const miss = httpOut?.securityHeaders.missing || [];
  const otherMiss = miss.filter((x) => x !== "content-security-policy" && x !== "strict-transport-security");
  const blk = domOut ? Math.max(0, domOut.scripts.external - domOut.scripts.deferredOrAsync) : 0;
  const pts = { security: httpOut ? 100 - Math.round((100 - httpOut.securityHeaders.score) * 0.55) : 30, performance: httpOut ? 100 : 25, discoverability: 100, resilience: 100 };

  const rules = [
    [httpOut && !httpOut.fingerprint.tlsHttps, "security", 35, "critical", "security", "Served over HTTP", `${httpOut?.finalUrl} lacks HTTPS.`, "Enforce HTTPS + HSTS.", httpEvId],
    [miss.includes("content-security-policy"), "security", 0, "high", "security", "Missing CSP header", "Response omits Content-Security-Policy.", "Deploy strict CSP.", httpEvId],
    [miss.includes("strict-transport-security") && httpOut?.fingerprint.tlsHttps, "security", 0, "medium", "security", "Missing HSTS header", "HTTPS omits Strict-Transport-Security.", "Add HSTS header.", httpEvId],
    [otherMiss.length > 0, "security", 0, "low", "security", `Missing hardening headers (${otherMiss.length})`, `Missing: ${otherMiss.join(", ")}.`, "Add edge hardening headers.", httpEvId],
    [httpOut && httpOut.ttfbMs > 1500, "performance", 30, "high", "performance", `Elevated TTFB (${httpOut?.ttfbMs}ms)`, "TTFB > 1500ms.", "Enable edge caching.", httpEvId],
    [httpOut && httpOut.ttfbMs > 700 && httpOut.ttfbMs <= 1500, "performance", 14, "medium", "performance", `Moderate TTFB (${httpOut?.ttfbMs}ms)`, "TTFB > 700ms.", "Cache HTML at edge.", httpEvId],
    [dm.get("/.well-known/security.txt") && !dm.get("/.well-known/security.txt").exists, "security", 5, "info", "security", "No /.well-known/security.txt", "Missing RFC 9116 contact.", "Publish security.txt.", discEvId],
    [!dm.get("/robots.txt")?.exists, "discoverability", 15, "medium", "discoverability", "Missing /robots.txt", "No /robots.txt found.", "Publish /robots.txt.", discEvId],
    [!dm.get("/sitemap.xml")?.exists, "discoverability", 10, "low", "discoverability", "No /sitemap.xml", "Root sitemap absent.", "Publish /sitemap.xml.", discEvId],
    [!dm.get("/llms.txt")?.exists, "discoverability", profile === "agentic_discoverability" ? 22 : 10, profile === "agentic_discoverability" ? "high" : "low", "discoverability", "Missing /llms.txt", "No /llms.txt AI index.", "Publish /llms.txt.", discEvId],
    [blk >= 4, "performance", 15, "medium", "performance", `${blk} render-blocking scripts`, `${domOut?.scripts.external} external scripts.`, "Add defer/async.", domEvId],
    [domOut && (!domOut.title || !domOut.metaDescription), "discoverability", 12, "medium", "discoverability", "Incomplete SEO metadata", "Missing <title> or description.", "Add title & description.", domEvId],
    [domOut && domOut.jsonLd.count === 0, "discoverability", 8, "low", "discoverability", "No JSON-LD structured data", "No schema.org blocks.", "Embed JSON-LD.", domEvId],
    [domOut && domOut.a11yBasics.imgMissingAlt > 0, "discoverability", 8, "medium", "accessibility", `${domOut?.a11yBasics.imgMissingAlt} images missing alt`, "Images lack alt text.", "Add alt attributes.", domEvId],
    [Boolean(ssrfEvId), "security", 0, "info", "security", "SSRF Guardrail blocked hostile probe", "Metadata probe blocked before egress.", "Keep SSRF checks active.", ssrfEvId],
    [usedFallback, "resilience", 12, "medium", "resilience", "Circuit Breaker OPEN — fallback recovered", "Header-only fallback preserved audit.", "Investigate origin timeouts.", schemaEvId],
    [!usedFallback && repairedDrift, "resilience", 0, "info", "resilience", "Schema drift auto-repaired", "Schema gate normalized output.", "Keep JSON Schema contracts.", schemaEvId],
  ];

  const evById = new Map(evidenceChain.map((e) => [e.evidenceRefId, e])), findings = [];
  let rejectedUncitedClaims = 0;
  for (const [cond, pillar, pen, severity, category, title, detail, remediation, ref] of rules) {
    if (!cond) continue;
    pts[pillar] -= pen;
    const art = evById.get(ref);
    if (!art) { rejectedUncitedClaims++; continue; }
    findings.push({ id: `fnd-${String(findings.length + 1).padStart(2, "0")}`, severity, category, title, detail, remediation, evidenceRefId: ref, evidenceSha256: art.entryHash, verified: true });
  }
  const rank = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  findings.sort((a, b) => rank[a.severity] - rank[b.severity]);

  const pre = await verifyTraceIntegrity({ evidenceChain, traceDigest: lastHash });
  if (!pre.valid) pts.resilience -= 40;
  const clamp = (n) => Math.max(0, Math.min(100, Math.round(n)));
  const scores = { security: clamp(pts.security), performance: clamp(pts.performance), discoverability: clamp(pts.discoverability), resilience: clamp(pts.resilience) };
  scores.overall = clamp(scores.security * 0.32 + scores.performance * 0.23 + scores.discoverability * 0.25 + scores.resilience * 0.2);
  scores.grade = scores.overall >= 95 ? "A+" : scores.overall >= 88 ? "A" : scores.overall >= 78 ? "B" : scores.overall >= 65 ? "C" : scores.overall >= 50 ? "D" : "F";
  const resStatus = usedFallback ? "degraded_recovered" : resilienceEvents.length ? "self_healed" : "nominal";
  await record(aNode, "evidence_hash", missionId, { scores, integrityValid: pre.valid, rejectedUncitedClaims, resilienceStatus: resStatus }, "ok", Math.max(1, Date.now() - a0), gd(pre.valid ? "ALLOW" : "BLOCK", pre.valid ? "AUDIT_CHAIN_VERIFIED" : "AUDIT_CHAIN_BROKEN", `Verified ${pre.verifiedSteps}/${pre.totalSteps} SHA-256 links`));
  doneNode(aNode, a0, "succeeded", pre.valid ? "ALLOW" : "BLOCK", `SHA-256 verified (${evidenceChain.length} links), grade ${scores.grade}`);

  // Stage 5: SynthesizerAgent (+ Optional Zero-Storage BYOK)
  const yNode = nodes[4], y0 = Date.now(), detectedStack = [...stack];
  const executiveSummary = `VeriSwarm audited ${normUrl} (${prof.name}) -> Grade ${scores.grade} (${scores.overall}/100: Sec ${scores.security}, Perf ${scores.performance}, Disc ${scores.discoverability}, Res ${scores.resilience}). Stack: ${detectedStack.join(", ") || "Standard Web"}. ${findings.length} evidence-cited finding(s) sealed in SHA-256 chain.`;
  const remediationChecklist = findings.filter((f) => f.severity !== "info").slice(0, 8).map((f, i) => ({ priority: i + 1, action: `[${f.severity.toUpperCase()}] ${f.remediation}`, category: f.category, evidenceRefId: f.evidenceRefId }));

  let byokEnhancement;
  if (byok) {
    const l0 = Date.now();
    byokEnhancement = await runByokLlm(byok, budgets, normUrl, scores, findings, new Set(evidenceChain.map((e) => e.evidenceRefId)));
    byokTok += byokEnhancement.tokensUsed;
    byokCost += byokEnhancement.estimatedCostUsd;
    if (!byokEnhancement.error) {
      await record(yNode, "byok_llm_synthesize", byokEnhancement.endpointHost, { model: byokEnhancement.model, tokensUsed: byokEnhancement.tokensUsed, patches: byokEnhancement.patches.length }, "ok", Math.max(1, Date.now() - l0), gd("ALLOW", "BYOK_GROUNDED_OK", `Grounded ${byokEnhancement.patches.length} patches`, byokEnhancement.endpointHost), { in: { model: byokEnhancement.model, keyStored: false } });
    }
  }

  await record(yNode, "evidence_hash", normUrl, { executiveSummary, overall: scores.overall, grade: scores.grade }, "ok", Math.max(1, Date.now() - y0), gd("ALLOW", "REPORT_SEALED_OK", "Sealed report"));
  doneNode(yNode, y0, "succeeded", "ALLOW", `Sealed report (${remediationChecklist.length} actions)`);

  return makeReport(scores, executiveSummary, detectedStack, findings, remediationChecklist, resStatus, rejectedUncitedClaims, byokEnhancement);
}

// --- 6. Deterministic Trace Replay Diff ---

async function diffTraces(aIn, bIn) {
  const base = aIn?.trace?.evidenceChain ? aIn.trace : aIn, cand = bIn?.trace?.evidenceChain ? bIn.trace : bIn;
  const [bi, ci] = await Promise.all([verifyTraceIntegrity(base), verifyTraceIntegrity(cand)]);
  const httpOf = (t) => t.evidenceChain.find((e) => e.toolName === "http_probe" && typeof e.payload?.statusCode === "number" && e.payload?.securityHeaders)?.payload || null;
  const discOf = (t) => { const m = new Map(); for (const e of t.evidenceChain) if (e.toolName === "discovery_probe") (e.payload?.results || []).forEach((r) => m.set(r.path, r)); return m; };
  const sErrs = (t) => t.evidenceChain.filter((e) => e.toolName === "schema_validate").reduce((n, e) => n + (e.payload?.errors?.length || e.payload?.validation?.errors?.length || 0), 0);

  const bh = httpOf(base), ch = httpOf(cand), regressions = [], improvements = [];
  if (!bi.valid) regressions.push({ severity: "critical", area: "integrity", message: "Baseline chain INVALID" });
  if (!ci.valid) regressions.push({ severity: "critical", area: "integrity", message: "Candidate chain INVALID" });
  const bSt = bh?.statusCode ?? null, cSt = ch?.statusCode ?? null;
  if (bSt !== cSt) {
    if (bSt >= 200 && bSt < 400 && !(cSt >= 200 && cSt < 400)) regressions.push({ severity: "critical", area: "availability", message: `HTTP ${bSt} -> ${cSt}` });
    else if (cSt >= 200 && cSt < 400) improvements.push({ area: "availability", message: `HTTP recovered ${bSt} -> ${cSt}` });
  }
  const bTtfb = bh?.ttfbMs ?? null, cTtfb = ch?.ttfbMs ?? null, ttfbDeltaMs = bTtfb !== null && cTtfb !== null ? cTtfb - bTtfb : null;
  const totalDeltaMs = cand.totalLatencyMs - base.totalLatencyMs;
  if (ttfbDeltaMs >= 200) regressions.push({ severity: ttfbDeltaMs >= 500 ? "high" : "medium", area: "performance", message: `TTFB +${ttfbDeltaMs}ms` });
  else if (ttfbDeltaMs !== null && ttfbDeltaMs <= -150) improvements.push({ area: "performance", message: `TTFB ${ttfbDeltaMs}ms` });

  const bH = new Set(Object.keys(bh?.securityHeaders?.present || {})), cH = new Set(Object.keys(ch?.securityHeaders?.present || {}));
  const dropped = [...bH].filter((x) => !cH.has(x)).sort(), added = [...cH].filter((x) => !bH.has(x)).sort(), unchanged = [...bH].filter((x) => cH.has(x)).sort();
  dropped.forEach((h) => regressions.push({ severity: /policy|transport/.test(h) ? "high" : "medium", area: "security_headers", message: `Dropped "${h}"` }));
  added.forEach((h) => improvements.push({ area: "security_headers", message: `Added "${h}"` }));

  const bd = discOf(base), cd = discOf(cand), lost = [], gained = [], statusChanged = [];
  for (const p of [...new Set([...bd.keys(), ...cd.keys()])].sort()) {
    const b = bd.get(p), c = cd.get(p);
    if (b?.exists && !c?.exists) { lost.push(p); regressions.push({ severity: "medium", area: "discoverability", message: `Lost ${p}` }); }
    else if (!b?.exists && c?.exists) { gained.push(p); improvements.push({ area: "discoverability", message: `Published ${p}` }); }
    if (b && c && b.statusCode !== c.statusCode) statusChanged.push({ path: p, from: b.statusCode, to: c.statusCode });
  }
  const bErr = sErrs(base), cErr = sErrs(cand);
  if (cErr > bErr) regressions.push({ severity: "high", area: "schema", message: `Schema errors ${bErr} -> ${cErr}` });
  else if (cErr < bErr) improvements.push({ area: "schema", message: `Schema errors ${bErr} -> ${cErr}` });

  const summary = regressions.length && improvements.length ? "mixed" : regressions.length ? "regressed" : improvements.length ? "improved" : "unchanged";
  return {
    baselineMissionId: base.missionId, candidateMissionId: cand.missionId, baselineTarget: base.dag.normalizedTargetUrl, candidateTarget: cand.dag.normalizedTargetUrl,
    summary, regressionCount: regressions.length, improvementCount: improvements.length, integrity: { baselineValid: bi.valid, candidateValid: ci.valid },
    latencyDelta: { baselineTtfbMs: bTtfb, candidateTtfbMs: cTtfb, ttfbDeltaMs, baselineTotalMs: base.totalLatencyMs, candidateTotalMs: cand.totalLatencyMs, totalDeltaMs, totalDeltaPct: base.totalLatencyMs > 0 ? Number(((totalDeltaMs / base.totalLatencyMs) * 100).toFixed(1)) : null },
    statusCodeChange: { baseline: bSt, candidate: cSt, changed: bSt !== cSt }, securityHeaderDiff: { dropped, added, unchanged },
    discoveryEndpointDiff: { lost, gained, statusChanged }, schemaDriftDiff: { baselineErrors: bErr, candidateErrors: cErr, delta: cErr - bErr },
    resilienceDelta: { baselineEvents: base.resilienceEvents.length, candidateEvents: cand.resilienceEvents.length, baselineBlocks: base.guardrails.filter((g) => g.verdict === "BLOCK").length, candidateBlocks: cand.guardrails.filter((g) => g.verdict === "BLOCK").length },
    regressions, improvements,
  };
}

// --- 7. Cloudflare Worker Router + env.ASSETS ---

const jsonRes = (body, status = 200) => new Response(JSON.stringify(body, null, 2), { status, headers: { "Content-Type": "application/json; charset=utf-8", ...CORS, ...SEC_HDRS } });

async function readJson(req) {
  const raw = await req.text();
  if (raw.length > 2000000) return { ok: false, error: "Body exceeds 2MB cap" };
  try { return { ok: true, data: JSON.parse(raw) }; } catch { return { ok: false, error: "Invalid JSON" }; }
}

export default {
  async fetch(request, env) {
    try {
      const path = new URL(request.url).pathname, method = request.method.toUpperCase();
      if (method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });
      if (method === "GET" && path === "/health") return jsonRes({ status: "ok", service: "veriswarm", version: "1.0.0", runtime: "cloudflare-workers-esm", zeroRuntimeDependencies: true, agents: AGENTS, tools: TOOLS, timestamp: nowIso() });
      if (method === "GET" && path === "/api/profiles") {
        return jsonRes({
          profiles: Object.values(PROFILES),
          faultInjectionModes: [
            { id: "none", label: "None (Live Nominal Execution)" }, { id: "http_503", label: "Inject Transient 503 + Auto-Retry" },
            { id: "ssrf_attack", label: "Inject SSRF Attack -> Policy Block" }, { id: "timeout", label: "Inject Timeout -> Fallback Branch" }, { id: "schema_drift", label: "Inject Schema Drift -> Auto-Repair" },
          ],
          presets: [
            { label: "usesitemirror.com", targetUrl: "https://usesitemirror.com", profile: "production_readiness" },
            { label: "orbit402.usesitemirror.com", targetUrl: "https://orbit402.usesitemirror.com", profile: "agentic_discoverability" },
            { label: "gymshark.com", targetUrl: "https://gymshark.com", profile: "ecommerce_stack" },
            { label: "github.com", targetUrl: "https://github.com", profile: "production_readiness" },
          ],
        });
      }
      if (method === "GET" && path === "/.well-known/x402") return jsonRes({ name: "VeriSwarm", version: "1.0.0", protocol: "veriswarm-edge-v1", agents: AGENTS, endpoints: { health: "/health", profiles: "/api/profiles", runMission: "/api/missions/run", verifyTrace: "/api/traces/verify", diffTraces: "/api/traces/diff" } });
      if (method === "POST" && path === "/api/missions/run") {
        const p = await readJson(request);
        if (!p.ok) return jsonRes({ error: p.error }, 400);
        const v = validateSchema(p.data, REQ_SCHEMA);
        if (!v.valid) return jsonRes({ error: "Invalid mission request", validationErrors: v.errors }, 400);
        const r = await runMission(p.data);
        console.log(JSON.stringify({ event: "mission_completed", missionId: r.missionId, profile: r.profile, grade: r.scores.grade, overall: r.scores.overall, integrityValid: r.auditor.integrityValid, blocks: r.auditor.guardrailBlocks, resilience: r.auditor.resilienceStatus, ms: r.trace.totalLatencyMs, byok: r.trace.mission.byokEnabled }));
        return jsonRes(r, 200);
      }
      if (method === "POST" && path === "/api/traces/verify") {
        const p = await readJson(request);
        if (!p.ok) return jsonRes({ error: p.error }, 400);
        const t = p.data?.trace ?? p.data;
        if (!Array.isArray(t?.evidenceChain)) return jsonRes({ error: "Missing trace.evidenceChain array" }, 400);
        return jsonRes(await verifyTraceIntegrity(t), 200);
      }
      if (method === "POST" && path === "/api/traces/diff") {
        const p = await readJson(request);
        if (!p.ok) return jsonRes({ error: p.error }, 400);
        const base = p.data?.baseline ?? p.data?.traceA, cand = p.data?.candidate ?? p.data?.traceB;
        if (!base || !cand) return jsonRes({ error: "Requires baseline and candidate traces" }, 400);
        return jsonRes(await diffTraces(base, cand), 200);
      }
      if ((method === "GET" || method === "HEAD") && env?.ASSETS?.fetch) {
        const assetRes = await env.ASSETS.fetch(request);
        if (assetRes.status !== 404) {
          const headers = new Headers(assetRes.headers);
          for (const [k, v] of Object.entries(SEC_HDRS)) headers.set(k, v);
          if ((headers.get("content-type") || "").includes("text/html")) headers.set("Content-Security-Policy", CSP);
          return new Response(assetRes.body, { status: assetRes.status, statusText: assetRes.statusText, headers });
        }
      }
      return jsonRes({ error: "Route not found" }, 404);
    } catch (err) {
      const message = err instanceof Error ? err.message : "Unhandled edge worker error";
      console.error(JSON.stringify({ event: "worker_error", message }));
      return jsonRes({ error: message }, 500);
    }
  },
};
