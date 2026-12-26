// VeriSwarm Zero-Dependency Cloudflare Edge Worker ES Module (generated from src/worker.ts)

// src/crypto.ts
var GENESIS_HASH = "0000000000000000000000000000000000000000000000000000000000000000";
var encoder = new TextEncoder();
function canonicalizeJson(value) {
  if (value === null || value === void 0) {
    return "null";
  }
  if (typeof value === "boolean" || typeof value === "number") {
    return Number.isFinite(value) || typeof value === "boolean" ? JSON.stringify(value) : "null";
  }
  if (typeof value === "string") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeJson(item)).join(",")}]`;
  }
  if (typeof value === "object") {
    const record = value;
    const keys = Object.keys(record).filter((k) => record[k] !== void 0).sort();
    const parts = keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJson(record[k])}`);
    return `{${parts.join(",")}}`;
  }
  return JSON.stringify(String(value));
}
async function sha256Hex(input) {
  const bytes = encoder.encode(input);
  const digestBuffer = await crypto.subtle.digest("SHA-256", bytes);
  const view = new Uint8Array(digestBuffer);
  let hex = "";
  for (let i = 0; i < view.length; i++) {
    hex += view[i].toString(16).padStart(2, "0");
  }
  return hex;
}
async function computeChainEntryHash(fields) {
  return sha256Hex(canonicalizeJson(fields));
}
async function createEvidenceArtifact(params) {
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
    guardrailVerdict: params.guardrailVerdict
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
    payload: params.payload
  };
}
async function verifyTraceIntegrity(input) {
  const chain = Array.isArray(input.evidenceChain) ? input.evidenceChain : [];
  const genesis = input.genesisHash ?? GENESIS_HASH;
  const expectedDigest = input.traceDigest ?? (chain.length > 0 ? chain[chain.length - 1].entryHash : genesis);
  const errors = [];
  if (genesis !== GENESIS_HASH) {
    errors.push(`Invalid genesisHash: expected ${GENESIS_HASH}, got ${genesis}`);
  }
  let runningPrev = genesis;
  let verifiedSteps = 0;
  let brokenAtStep = null;
  for (let i = 0; i < chain.length; i++) {
    const artifact = chain[i];
    if (artifact.prevHash !== runningPrev) {
      errors.push(
        `Step ${artifact.stepIndex} (${artifact.evidenceRefId}): prevHash mismatch (expected ${runningPrev.slice(0, 12)}..., got ${artifact.prevHash.slice(0, 12)}...)`
      );
      if (brokenAtStep === null) brokenAtStep = artifact.stepIndex;
    }
    const recomputedOutputDigest = await sha256Hex(canonicalizeJson(artifact.payload));
    if (recomputedOutputDigest !== artifact.outputDigest) {
      errors.push(
        `Step ${artifact.stepIndex} (${artifact.evidenceRefId}): payload tampered \u2014 outputDigest mismatch`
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
      guardrailVerdict: artifact.guardrailVerdict
    });
    if (recomputedEntryHash !== artifact.entryHash) {
      errors.push(
        `Step ${artifact.stepIndex} (${artifact.evidenceRefId}): entryHash mismatch (expected ${recomputedEntryHash.slice(0, 12)}..., got ${artifact.entryHash.slice(0, 12)}...)`
      );
      if (brokenAtStep === null) brokenAtStep = artifact.stepIndex;
    } else if (artifact.prevHash === runningPrev && recomputedOutputDigest === artifact.outputDigest) {
      verifiedSteps++;
    }
    runningPrev = recomputedEntryHash;
  }
  const recomputedDigest = runningPrev;
  if (recomputedDigest !== expectedDigest) {
    errors.push(
      `Final traceDigest mismatch (expected ${expectedDigest.slice(0, 12)}..., recomputed ${recomputedDigest.slice(0, 12)}...)`
    );
    if (brokenAtStep === null) brokenAtStep = chain.length > 0 ? chain[chain.length - 1].stepIndex : 0;
  }
  return {
    valid: errors.length === 0,
    expectedDigest,
    recomputedDigest,
    verifiedSteps,
    totalSteps: chain.length,
    brokenAtStep,
    errors
  };
}

// src/guardrails.ts
var DEFAULT_BUDGETS = {
  maxSteps: 16,
  maxTotalLatencyMs: 22e3,
  perToolTimeoutMs: 7500,
  maxRetries: 2,
  maxByokTokens: 1200,
  maxByokCostUsd: 0.05
};
var BLOCKED_HOSTNAMES = /* @__PURE__ */ new Set([
  "localhost",
  "localhost.localdomain",
  "ip6-localhost",
  "ip6-loopback",
  "metadata",
  "metadata.google.internal",
  "metadata.goog",
  "instance-data",
  "169.254.169.254",
  "100.100.100.200"
]);
var BLOCKED_SUFFIXES = [
  ".localhost",
  ".local",
  ".internal",
  ".home.arpa",
  ".lan",
  ".corp",
  ".intranet"
];
function nowIso() {
  return (/* @__PURE__ */ new Date()).toISOString();
}
function parseIPv4ToUint32(host) {
  const cleaned = host.trim().toLowerCase();
  if (!cleaned) return null;
  if (/^(0x[0-9a-f]+|0[0-7]+|\d+)$/.test(cleaned)) {
    const val = cleaned.startsWith("0x") ? Number.parseInt(cleaned.slice(2), 16) : cleaned.startsWith("0") && cleaned.length > 1 ? Number.parseInt(cleaned.slice(1), 8) : Number.parseInt(cleaned, 10);
    if (!Number.isFinite(val) || val < 0 || val > 4294967295) return null;
    return val >>> 0;
  }
  const parts = cleaned.split(".");
  if (parts.length < 2 || parts.length > 4) return null;
  const nums = [];
  for (const part of parts) {
    if (!/^(0x[0-9a-f]+|0[0-7]*|\d+)$/.test(part)) return null;
    const n = part.startsWith("0x") ? Number.parseInt(part.slice(2), 16) : part.startsWith("0") && part.length > 1 ? Number.parseInt(part.slice(1), 8) : Number.parseInt(part, 10);
    if (!Number.isFinite(n) || n < 0) return null;
    nums.push(n);
  }
  if (nums.length === 2) {
    if (nums[0] > 255 || nums[1] > 16777215) return null;
    return (nums[0] << 24 | nums[1]) >>> 0;
  }
  if (nums.length === 3) {
    if (nums[0] > 255 || nums[1] > 255 || nums[2] > 65535) return null;
    return (nums[0] << 24 | nums[1] << 16 | nums[2]) >>> 0;
  }
  if (nums.some((n) => n > 255)) return null;
  return (nums[0] << 24 | nums[1] << 16 | nums[2] << 8 | nums[3]) >>> 0;
}
function classifyPrivateIPv4(ip) {
  const a = ip >>> 24 & 255;
  const b = ip >>> 16 & 255;
  const c = ip >>> 8 & 255;
  if (a === 169 && b === 254 && c === 169 && (ip & 255) === 254) {
    return {
      blocked: true,
      rule: "SSRF_METADATA_BLOCK",
      label: "Cloud instance metadata endpoint (169.254.169.254)"
    };
  }
  if (a === 169 && b === 254) {
    return { blocked: true, rule: "SSRF_LINK_LOCAL_BLOCK", label: "Link-local 169.254.0.0/16" };
  }
  if (a === 127) {
    return { blocked: true, rule: "SSRF_LOOPBACK_BLOCK", label: "Loopback 127.0.0.0/8" };
  }
  if (a === 10) {
    return { blocked: true, rule: "SSRF_PRIVATE_IPV4_BLOCK", label: "RFC1918 private 10.0.0.0/8" };
  }
  if (a === 172 && b >= 16 && b <= 31) {
    return { blocked: true, rule: "SSRF_PRIVATE_IPV4_BLOCK", label: "RFC1918 private 172.16.0.0/12" };
  }
  if (a === 192 && b === 168) {
    return { blocked: true, rule: "SSRF_PRIVATE_IPV4_BLOCK", label: "RFC1918 private 192.168.0.0/16" };
  }
  if (a === 0) {
    return { blocked: true, rule: "SSRF_UNSPECIFIED_BLOCK", label: "Current network 0.0.0.0/8" };
  }
  if (a === 100 && b >= 64 && b <= 127) {
    return { blocked: true, rule: "SSRF_CGNAT_BLOCK", label: "Shared CGNAT 100.64.0.0/10" };
  }
  if (a === 198 && (b === 18 || b === 19)) {
    return { blocked: true, rule: "SSRF_RESERVED_IPV4_BLOCK", label: "Benchmarking 198.18.0.0/15" };
  }
  if (a >= 224) {
    return { blocked: true, rule: "SSRF_RESERVED_IPV4_BLOCK", label: "Multicast/Reserved 224.0.0.0/4+" };
  }
  return { blocked: false, rule: "SSRF_ALLOW", label: "Public IPv4" };
}
function expandIPv6Groups(rawHost) {
  const host = rawHost.replace(/^\[|\]$/g, "").split("%")[0].toLowerCase();
  if (!host.includes(":")) return null;
  let working = host;
  const lastColon = working.lastIndexOf(":");
  const tail = working.slice(lastColon + 1);
  if (tail.includes(".")) {
    const v4 = parseIPv4ToUint32(tail);
    if (v4 === null) return null;
    const hi = (v4 >>> 16 & 65535).toString(16);
    const lo = (v4 & 65535).toString(16);
    working = `${working.slice(0, lastColon + 1)}${hi}:${lo}`;
  }
  const sides = working.split("::");
  if (sides.length > 2) return null;
  const left = sides[0] ? sides[0].split(":").filter(Boolean) : [];
  const right = sides.length === 2 && sides[1] ? sides[1].split(":").filter(Boolean) : [];
  const missing = 8 - (left.length + right.length);
  if (sides.length === 1 && missing !== 0) return null;
  if (sides.length === 2 && missing < 1) return null;
  const full = [...left, ...Array(Math.max(0, missing)).fill("0"), ...right];
  if (full.length !== 8) return null;
  const groups = [];
  for (const g of full) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    groups.push(Number.parseInt(g, 16));
  }
  return groups;
}
function classifyPrivateIPv6(rawHost) {
  const groups = expandIPv6Groups(rawHost);
  if (!groups) return null;
  const isAllZero = groups.every((g) => g === 0);
  if (isAllZero) {
    return { blocked: true, rule: "SSRF_PRIVATE_IPV6_BLOCK", label: "IPv6 unspecified ::" };
  }
  const isLoopback = groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1;
  if (isLoopback) {
    return { blocked: true, rule: "SSRF_PRIVATE_IPV6_BLOCK", label: "IPv6 loopback ::1" };
  }
  const isV4Mapped = groups.slice(0, 5).every((g) => g === 0) && groups[5] === 65535;
  if (isV4Mapped) {
    const embeddedV4 = (groups[6] << 16 | groups[7]) >>> 0;
    const v4Check = classifyPrivateIPv4(embeddedV4);
    if (v4Check.blocked) {
      return {
        blocked: true,
        rule: v4Check.rule === "SSRF_METADATA_BLOCK" ? "SSRF_METADATA_BLOCK" : "SSRF_PRIVATE_IPV6_BLOCK",
        label: `IPv4-mapped IPv6 targeting ${v4Check.label}`
      };
    }
  }
  if ((groups[0] & 65024) === 64512) {
    return { blocked: true, rule: "SSRF_PRIVATE_IPV6_BLOCK", label: "IPv6 Unique Local fc00::/7" };
  }
  if ((groups[0] & 65472) === 65152) {
    return { blocked: true, rule: "SSRF_PRIVATE_IPV6_BLOCK", label: "IPv6 Link-Local fe80::/10" };
  }
  if ((groups[0] & 65280) === 65280) {
    return { blocked: true, rule: "SSRF_PRIVATE_IPV6_BLOCK", label: "IPv6 Multicast ff00::/8" };
  }
  return { blocked: false, rule: "SSRF_ALLOW", label: "Public IPv6" };
}
function normalizeInputUrl(rawUrl) {
  const trimmed = rawUrl.trim();
  if (!trimmed) return "";
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed)) {
    return trimmed;
  }
  return `https://${trimmed}`;
}
function validateTargetUrl(rawUrl) {
  const checkedAt = nowIso();
  const candidate = normalizeInputUrl(rawUrl);
  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    return {
      allowed: false,
      verdict: "BLOCK",
      rule: "URL_PARSE_ERROR",
      reason: `Malformed URL rejected: "${rawUrl.slice(0, 120)}"`,
      target: rawUrl,
      checkedAt
    };
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return {
      allowed: false,
      verdict: "BLOCK",
      rule: "SSRF_SCHEME_BLOCK",
      reason: `Disallowed URI scheme "${parsed.protocol}" \u2014 only http: and https: are permitted`,
      target: parsed.href,
      checkedAt
    };
  }
  if (parsed.username || parsed.password) {
    return {
      allowed: false,
      verdict: "BLOCK",
      rule: "SSRF_CREDENTIALS_BLOCK",
      reason: "Embedded URL credentials (user:pass@host) are blocked by policy",
      target: `${parsed.protocol}//${parsed.host}${parsed.pathname}`,
      checkedAt
    };
  }
  const host = parsed.hostname.toLowerCase().replace(/\.+$/, "");
  if (!host) {
    return {
      allowed: false,
      verdict: "BLOCK",
      rule: "URL_PARSE_ERROR",
      reason: "Missing hostname in target URL",
      target: parsed.href,
      checkedAt
    };
  }
  if (BLOCKED_HOSTNAMES.has(host)) {
    const isMetadata = host.includes("metadata") || host === "169.254.169.254" || host === "100.100.100.200";
    return {
      allowed: false,
      verdict: "BLOCK",
      rule: isMetadata ? "SSRF_METADATA_BLOCK" : "SSRF_INTERNAL_HOST_BLOCK",
      reason: `Blocked restricted internal/metadata hostname "${host}"`,
      target: parsed.href,
      checkedAt
    };
  }
  for (const suffix of BLOCKED_SUFFIXES) {
    if (host.endsWith(suffix)) {
      return {
        allowed: false,
        verdict: "BLOCK",
        rule: "SSRF_INTERNAL_HOST_BLOCK",
        reason: `Blocked private DNS suffix "${suffix}" on host "${host}"`,
        target: parsed.href,
        checkedAt
      };
    }
  }
  if (host.includes(":")) {
    const v6 = classifyPrivateIPv6(host);
    if (!v6 || v6.blocked) {
      return {
        allowed: false,
        verdict: "BLOCK",
        rule: v6?.rule ?? "SSRF_PRIVATE_IPV6_BLOCK",
        reason: `Blocked IPv6 target "${host}": ${v6?.label ?? "unparseable IPv6 literal"}`,
        target: parsed.href,
        checkedAt
      };
    }
  } else {
    const v4 = parseIPv4ToUint32(host);
    if (v4 !== null) {
      const check = classifyPrivateIPv4(v4);
      if (check.blocked) {
        return {
          allowed: false,
          verdict: "BLOCK",
          rule: check.rule,
          reason: `Blocked non-public IPv4 "${host}" (${check.label})`,
          target: parsed.href,
          checkedAt
        };
      }
    } else if (!host.includes(".")) {
      return {
        allowed: false,
        verdict: "BLOCK",
        rule: "SSRF_INTERNAL_HOST_BLOCK",
        reason: `Blocked single-label intranet hostname "${host}"`,
        target: parsed.href,
        checkedAt
      };
    }
  }
  return {
    allowed: true,
    verdict: "ALLOW",
    rule: "SSRF_ALLOW",
    reason: `Public ${parsed.protocol.replace(":", "").toUpperCase()} host "${host}" passed SSRF validation`,
    target: parsed.href,
    checkedAt,
    metadata: { host, protocol: parsed.protocol }
  };
}
var BudgetTracker = class {
  constructor(config, nowFn = () => Date.now()) {
    this.config = config;
    this.nowFn = nowFn;
    this.startedAtMs = nowFn();
  }
  stepsUsed = 0;
  byokTokensUsed = 0;
  byokEstimatedCostUsd = 0;
  startedAtMs;
  elapsedMs() {
    return Math.max(0, this.nowFn() - this.startedAtMs);
  }
  remainingLatencyMs() {
    return Math.max(0, this.config.maxTotalLatencyMs - this.elapsedMs());
  }
  checkStepBudget(toolLabel) {
    const checkedAt = nowIso();
    if (this.stepsUsed >= this.config.maxSteps) {
      return {
        allowed: false,
        verdict: "BLOCK",
        rule: "BUDGET_MAX_STEPS",
        reason: `Step budget exhausted (${this.stepsUsed}/${this.config.maxSteps}) before "${toolLabel}"`,
        checkedAt
      };
    }
    const elapsed = this.elapsedMs();
    if (elapsed >= this.config.maxTotalLatencyMs) {
      return {
        allowed: false,
        verdict: "BLOCK",
        rule: "BUDGET_MAX_LATENCY",
        reason: `Latency budget exhausted (${elapsed}ms/${this.config.maxTotalLatencyMs}ms) before "${toolLabel}"`,
        checkedAt
      };
    }
    return {
      allowed: true,
      verdict: "ALLOW",
      rule: "BUDGET_OK",
      reason: `Within budget (step ${this.stepsUsed + 1}/${this.config.maxSteps}, ${elapsed}ms/${this.config.maxTotalLatencyMs}ms)`,
      checkedAt
    };
  }
  consumeStep() {
    this.stepsUsed++;
    return this.stepsUsed;
  }
  checkByokBudget(requestedMaxTokens, estimatedCostUsd) {
    const checkedAt = nowIso();
    if (this.byokTokensUsed + requestedMaxTokens > this.config.maxByokTokens) {
      return {
        allowed: false,
        verdict: "BLOCK",
        rule: "BUDGET_BYOK_TOKENS",
        reason: `BYOK token cap exceeded (${this.byokTokensUsed + requestedMaxTokens} > ${this.config.maxByokTokens})`,
        checkedAt
      };
    }
    if (this.byokEstimatedCostUsd + estimatedCostUsd > this.config.maxByokCostUsd) {
      return {
        allowed: false,
        verdict: "BLOCK",
        rule: "BUDGET_BYOK_COST",
        reason: `BYOK cost cap exceeded ($${(this.byokEstimatedCostUsd + estimatedCostUsd).toFixed(4)} > $${this.config.maxByokCostUsd.toFixed(4)})`,
        checkedAt
      };
    }
    return {
      allowed: true,
      verdict: "ALLOW",
      rule: "BUDGET_BYOK_OK",
      reason: `BYOK within cap (${requestedMaxTokens} tokens / $${estimatedCostUsd.toFixed(4)})`,
      checkedAt
    };
  }
  consumeByok(tokens, estimatedCostUsd) {
    this.byokTokensUsed += Math.max(0, Math.round(tokens));
    this.byokEstimatedCostUsd += Math.max(0, estimatedCostUsd);
  }
  snapshot() {
    return {
      stepsUsed: this.stepsUsed,
      maxSteps: this.config.maxSteps,
      elapsedMs: this.elapsedMs(),
      maxTotalLatencyMs: this.config.maxTotalLatencyMs,
      byokTokensUsed: this.byokTokensUsed,
      maxByokTokens: this.config.maxByokTokens,
      byokEstimatedCostUsd: Number(this.byokEstimatedCostUsd.toFixed(6)),
      maxByokCostUsd: this.config.maxByokCostUsd
    };
  }
};
var HostCircuitBreaker = class {
  constructor(host, failureThreshold = 2, cooldownMs = 15e3, nowFn = () => Date.now()) {
    this.host = host;
    this.failureThreshold = failureThreshold;
    this.cooldownMs = cooldownMs;
    this.nowFn = nowFn;
  }
  state = "CLOSED";
  failureCount = 0;
  successCount = 0;
  openUntilMs = null;
  lastError;
  transitions = [];
  transition(to, reason) {
    if (this.state === to) return;
    this.transitions.push({
      from: this.state,
      to,
      reason,
      at: new Date(this.nowFn()).toISOString()
    });
    this.state = to;
  }
  canExecute() {
    const now = this.nowFn();
    if (this.state === "OPEN") {
      if (this.openUntilMs !== null && now >= this.openUntilMs) {
        this.transition("HALF_OPEN", "Cooldown elapsed; permitting half-open probe");
        return {
          allowed: true,
          state: this.state,
          reason: "Circuit entered HALF_OPEN for recovery trial probe"
        };
      }
      return {
        allowed: false,
        state: this.state,
        reason: `Circuit OPEN for ${this.host} (${this.failureCount}/${this.failureThreshold} failures)`
      };
    }
    return {
      allowed: true,
      state: this.state,
      reason: `Circuit ${this.state} permits request`
    };
  }
  recordSuccess() {
    this.successCount++;
    if (this.state === "HALF_OPEN") {
      this.failureCount = 0;
      this.openUntilMs = null;
      this.transition("CLOSED", "Half-open trial probe succeeded");
    } else if (this.state === "CLOSED") {
      this.failureCount = 0;
    }
  }
  recordFailure(errorMessage) {
    this.failureCount++;
    this.lastError = errorMessage;
    const now = this.nowFn();
    if (this.state === "HALF_OPEN") {
      this.openUntilMs = now + this.cooldownMs;
      this.transition("OPEN", `Half-open probe failed: ${errorMessage}`);
    } else if (this.failureCount >= this.failureThreshold) {
      this.openUntilMs = now + this.cooldownMs;
      this.transition(
        "OPEN",
        `Failure threshold reached (${this.failureCount}/${this.failureThreshold}): ${errorMessage}`
      );
    }
    return this.state;
  }
  snapshot() {
    return {
      host: this.host,
      state: this.state,
      failureCount: this.failureCount,
      successCount: this.successCount,
      failureThreshold: this.failureThreshold,
      openUntilMs: this.openUntilMs,
      lastError: this.lastError,
      transitions: [...this.transitions]
    };
  }
};
var CircuitBreakerRegistry = class {
  constructor(failureThreshold = 2, cooldownMs = 15e3, nowFn = () => Date.now()) {
    this.failureThreshold = failureThreshold;
    this.cooldownMs = cooldownMs;
    this.nowFn = nowFn;
  }
  map = /* @__PURE__ */ new Map();
  forHost(host) {
    const key = host.toLowerCase();
    let cb = this.map.get(key);
    if (!cb) {
      cb = new HostCircuitBreaker(key, this.failureThreshold, this.cooldownMs, this.nowFn);
      this.map.set(key, cb);
    }
    return cb;
  }
  snapshots() {
    return [...this.map.values()].map((cb) => cb.snapshot());
  }
};
function computeBackoffMs(attempt, baseMs = 120, maxMs = 1500, deterministic = false) {
  const exp = Math.min(maxMs, baseMs * 2 ** Math.max(0, attempt - 1));
  if (deterministic) {
    return Math.round(exp * 0.75);
  }
  const randBuf = new Uint32Array(1);
  crypto.getRandomValues(randBuf);
  const ratio = randBuf[0] / 4294967295;
  const jitter = Math.round(exp * 0.35 * ratio);
  return Math.min(maxMs, Math.round(exp * 0.65) + jitter);
}
function sleepMs(ms) {
  return new Promise((resolve) => setTimeout(resolve, Math.max(0, ms)));
}

// src/schema.ts
function getValueType(value) {
  if (value === null) return "null";
  if (Array.isArray(value)) return "array";
  const t = typeof value;
  if (t === "number") return Number.isInteger(value) ? "integer" : "number";
  if (t === "string") return "string";
  if (t === "boolean") return "boolean";
  return "object";
}
function matchesType(value, expected) {
  const allowed = Array.isArray(expected) ? expected : [expected];
  const actual = getValueType(value);
  if (allowed.includes(actual)) return true;
  if (actual === "integer" && allowed.includes("number")) return true;
  return false;
}
function validateJsonSchema(data, schema, schemaId) {
  const errors = [];
  let checkedFields = 0;
  function walk(val, node, path) {
    checkedFields++;
    if (node.type !== void 0 && !matchesType(val, node.type)) {
      errors.push({
        path,
        keyword: "type",
        message: `Expected type ${Array.isArray(node.type) ? node.type.join("|") : node.type}, got ${getValueType(val)}`
      });
      return;
    }
    if (node.enum !== void 0 && !node.enum.some((e) => Object.is(e, val))) {
      errors.push({
        path,
        keyword: "enum",
        message: `Value ${JSON.stringify(val)} is not in enum [${node.enum.map((e) => JSON.stringify(e)).join(", ")}]`
      });
    }
    if (typeof val === "string") {
      if (node.minLength !== void 0 && val.length < node.minLength) {
        errors.push({
          path,
          keyword: "minLength",
          message: `String length ${val.length} is less than minLength ${node.minLength}`
        });
      }
      if (node.maxLength !== void 0 && val.length > node.maxLength) {
        errors.push({
          path,
          keyword: "maxLength",
          message: `String length ${val.length} exceeds maxLength ${node.maxLength}`
        });
      }
      if (node.pattern !== void 0) {
        const re = new RegExp(node.pattern);
        if (!re.test(val)) {
          errors.push({
            path,
            keyword: "pattern",
            message: `String does not match pattern /${node.pattern}/`
          });
        }
      }
    }
    if (typeof val === "number") {
      if (node.minimum !== void 0 && val < node.minimum) {
        errors.push({
          path,
          keyword: "minimum",
          message: `Number ${val} is less than minimum ${node.minimum}`
        });
      }
      if (node.maximum !== void 0 && val > node.maximum) {
        errors.push({
          path,
          keyword: "maximum",
          message: `Number ${val} exceeds maximum ${node.maximum}`
        });
      }
    }
    if (Array.isArray(val)) {
      if (node.minItems !== void 0 && val.length < node.minItems) {
        errors.push({
          path,
          keyword: "minItems",
          message: `Array length ${val.length} is less than minItems ${node.minItems}`
        });
      }
      if (node.items) {
        for (let i = 0; i < val.length; i++) {
          walk(val[i], node.items, `${path}[${i}]`);
        }
      }
    }
    if (val !== null && typeof val === "object" && !Array.isArray(val)) {
      const obj = val;
      if (node.required) {
        for (const reqKey of node.required) {
          if (!(reqKey in obj) || obj[reqKey] === void 0) {
            errors.push({
              path: `${path}.${reqKey}`,
              keyword: "required",
              message: `Missing required property "${reqKey}"`
            });
          }
        }
      }
      if (node.properties) {
        for (const [key, propSchema] of Object.entries(node.properties)) {
          if (key in obj && obj[key] !== void 0) {
            walk(obj[key], propSchema, `${path}.${key}`);
          }
        }
      }
      if (node.additionalProperties === false && node.properties) {
        const known = new Set(Object.keys(node.properties));
        for (const key of Object.keys(obj)) {
          if (!known.has(key)) {
            errors.push({
              path: `${path}.${key}`,
              keyword: "additionalProperties",
              message: `Unexpected property "${key}"`
            });
          }
        }
      }
    }
  }
  walk(data, schema, "$");
  return {
    valid: errors.length === 0,
    schemaId: schemaId ?? schema.$id ?? "veriswarm.schema.v1",
    checkedFields,
    errors
  };
}
var INSPECTOR_OUTPUT_SCHEMA = {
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
        a11yIssueCount: { type: "integer", minimum: 0 }
      }
    }
  }
};
var MISSION_REQUEST_SCHEMA = {
  $id: "veriswarm.mission.request.v1",
  type: "object",
  required: ["targetUrl"],
  properties: {
    targetUrl: { type: "string", minLength: 4, maxLength: 2048 },
    profile: {
      type: "string",
      enum: [
        "production_readiness",
        "agentic_discoverability",
        "ecommerce_stack",
        "custom"
      ]
    },
    customPolicy: { type: "string", maxLength: 1e3 },
    simulateFailure: {
      type: "string",
      enum: ["none", "http_503", "timeout", "schema_drift", "ssrf_attack"]
    }
  }
};

// src/tools.ts
var USER_AGENT = "VeriSwarm-EdgeAuditor/1.0 (+https://veriswarm.usesitemirror.com)";
var SECURITY_HEADER_KEYS = [
  "content-security-policy",
  "strict-transport-security",
  "x-frame-options",
  "x-content-type-options",
  "referrer-policy",
  "permissions-policy"
];
var SsrfBlockedError = class extends Error {
  constructor(decision) {
    super(decision.reason);
    this.decision = decision;
    this.name = "SsrfBlockedError";
  }
};
var HttpStatusError = class extends Error {
  constructor(statusCode, message) {
    super(message);
    this.statusCode = statusCode;
    this.name = "HttpStatusError";
  }
};
async function readBoundedBody(response, maxBytes) {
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
      truncated: true
    };
  }
  const reader = response.body.getReader();
  const chunks = [];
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
        await reader.cancel().catch(() => {
        });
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
    truncated
  };
}
function auditSecurityHeaders(headers) {
  const present = {};
  const missing = [];
  const weights = {
    "content-security-policy": 25,
    "strict-transport-security": 25,
    "x-content-type-options": 15,
    "x-frame-options": 15,
    "referrer-policy": 10,
    "permissions-policy": 10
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
function detectFingerprint(finalUrl, headers, bodySnippet) {
  const server = headers.get("server");
  const poweredBy = headers.get("x-powered-by");
  const cfRay = headers.get("cf-ray");
  const vercelId = headers.get("x-vercel-id");
  const shopifyStage = headers.get("x-shopify-stage") ?? headers.get("x-shopid");
  const amzCf = headers.get("x-amz-cf-id");
  const fastly = headers.get("x-served-by")?.toLowerCase().includes("cache-") ? headers.get("x-served-by") : headers.get("fastly-restarts");
  const cacheStatus = headers.get("cf-cache-status") ?? headers.get("x-cache") ?? headers.get("x-vercel-cache") ?? headers.get("age");
  let cdn = null;
  if (cfRay || server?.toLowerCase().includes("cloudflare")) cdn = "Cloudflare";
  else if (vercelId) cdn = "Vercel Edge";
  else if (amzCf) cdn = "AWS CloudFront";
  else if (fastly) cdn = "Fastly";
  else if (headers.get("x-github-request-id")) cdn = "GitHub / Fastly";
  const hints = /* @__PURE__ */ new Set();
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
    hints.add(poweredBy.split(";")[0].trim());
  }
  if (headers.get("x-payment-required") || /x402/i.test(bodySnippet)) {
    hints.add("x402-Agentic");
  }
  if (server && !cdn) {
    hints.add(server.split("/")[0].trim());
  }
  return {
    server,
    poweredBy,
    cdn,
    cacheStatus,
    platformHints: [...hints],
    tlsHttps: finalUrl.startsWith("https://")
  };
}
async function httpProbe(targetUrl, options = {}) {
  const fetchFn = options.fetchFn ?? fetch;
  const timeoutMs = options.timeoutMs ?? 7500;
  const maxRedirects = options.maxRedirects ?? 5;
  const maxBytes = options.maxBytes ?? 2e5;
  const method = options.method ?? "GET";
  const initialDecision = validateTargetUrl(targetUrl);
  if (!initialDecision.allowed) {
    throw new SsrfBlockedError(initialDecision);
  }
  let currentUrl = initialDecision.target ?? targetUrl;
  const redirectChain = [];
  const overallStart = Date.now();
  let ttfbMs = 0;
  let finalResponse = null;
  for (let hop = 0; hop <= maxRedirects; hop++) {
    const hopStart = Date.now();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    let res;
    try {
      res = await fetchFn(currentUrl, {
        method,
        redirect: "manual",
        signal: controller.signal,
        headers: {
          "User-Agent": USER_AGENT,
          Accept: "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8"
        }
      });
    } finally {
      clearTimeout(timer);
    }
    const hopLatency = Math.max(1, Date.now() - hopStart);
    const isRedirect = res.status >= 300 && res.status < 400 && Boolean(res.headers.get("location"));
    if (isRedirect && hop < maxRedirects) {
      if (res.body) {
        await res.body.cancel().catch(() => {
        });
      }
      const location = res.headers.get("location");
      let resolvedNext;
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
        ssrfVerdict: redirectDecision.verdict
      });
      if (!redirectDecision.allowed) {
        throw new SsrfBlockedError({
          ...redirectDecision,
          rule: "SSRF_REDIRECT_BLOCK",
          reason: `Redirect hop blocked (${currentUrl} -> ${resolvedNext}): ${redirectDecision.reason}`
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
    await finalResponse.body.cancel().catch(() => {
    });
  }
  const totalMs = Math.max(ttfbMs, Date.now() - overallStart);
  const contentType = finalResponse.headers.get("content-type") ?? "unknown";
  const securityHeaders = auditSecurityHeaders(finalResponse.headers);
  const fingerprint = detectFingerprint(currentUrl, finalResponse.headers, bodyText.slice(0, 6e3));
  const rawHeaders = {};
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
    "permissions-policy"
  ];
  for (const k of interesting) {
    const v = finalResponse.headers.get(k);
    if (v) rawHeaders[k] = v.slice(0, 260);
  }
  const output = {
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
    bodySnippet: bodyText.slice(0, 400).replace(/\s+/g, " ").trim()
  };
  return { output, htmlBody: bodyText, guardrail: initialDecision };
}
function decodeHtmlEntities(input) {
  return input.replace(/&amp;/gi, "&").replace(/&lt;/gi, "<").replace(/&gt;/gi, ">").replace(/&quot;/gi, '"').replace(/&#39;|&apos;/gi, "'").replace(/&nbsp;/gi, " ").replace(/\s+/g, " ").trim();
}
function parseTagAttrs(tag) {
  const attrs = {};
  const attrRe = /([a-zA-Z0-9_:-]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
  let m;
  while ((m = attrRe.exec(tag)) !== null) {
    const key = m[1].toLowerCase();
    const val = m[2] ?? m[3] ?? m[4] ?? "";
    attrs[key] = val;
  }
  return attrs;
}
function domExtract(url, html) {
  const safeHtml = html.slice(0, 22e4);
  let targetHost = "";
  try {
    targetHost = new URL(url).hostname.toLowerCase();
  } catch {
    targetHost = "";
  }
  const titleMatch = /<title\b[^>]*>([\s\S]*?)<\/title>/i.exec(safeHtml);
  const title = titleMatch ? decodeHtmlEntities(titleMatch[1]).slice(0, 240) : null;
  const htmlTagMatch = /<html\b([^>]*)>/i.exec(safeHtml);
  const htmlAttrs = htmlTagMatch ? parseTagAttrs(htmlTagMatch[1]) : {};
  const lang = htmlAttrs["lang"]?.trim() || null;
  let metaDescription = null;
  let viewport = null;
  const openGraph = {};
  const twitterCard = {};
  const metaRe = /<meta\b([^>]*)\/?>/gi;
  let metaMatch;
  while ((metaMatch = metaRe.exec(safeHtml)) !== null) {
    const attrs = parseTagAttrs(metaMatch[1]);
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
  let canonical = null;
  const linkRe = /<link\b([^>]*)\/?>/gi;
  let linkMatch;
  while ((linkMatch = linkRe.exec(safeHtml)) !== null) {
    const attrs = parseTagAttrs(linkMatch[1]);
    if ((attrs["rel"] ?? "").toLowerCase().split(/\s+/).includes("canonical") && attrs["href"]) {
      canonical = attrs["href"].trim().slice(0, 320);
      break;
    }
  }
  const jsonLdTypes = /* @__PURE__ */ new Set();
  let jsonLdCount = 0;
  let invalidJsonLd = 0;
  const jsonLdRe = /<script\b[^>]*type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi;
  let ldMatch;
  while ((ldMatch = jsonLdRe.exec(safeHtml)) !== null) {
    jsonLdCount++;
    const raw = ldMatch[1].trim();
    if (!raw) continue;
    try {
      const parsed = JSON.parse(raw);
      const collectTypes = (node) => {
        if (!node || typeof node !== "object") return;
        if (Array.isArray(node)) {
          node.forEach(collectTypes);
          return;
        }
        const rec = node;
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
  let scriptTotal = 0;
  let scriptInline = 0;
  let scriptExternal = 0;
  let deferredOrAsync = 0;
  const thirdPartyHosts = /* @__PURE__ */ new Set();
  const scriptRe = /<script\b([^>]*)>/gi;
  let scMatch;
  while ((scMatch = scriptRe.exec(safeHtml)) !== null) {
    const attrs = parseTagAttrs(scMatch[1]);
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
      }
    } else {
      scriptInline++;
    }
  }
  const pixelPatterns = [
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
    ["HubSpot", /js\.hs-scripts\.com/i]
  ];
  const trackingPixels = [];
  for (const [label, regex] of pixelPatterns) {
    if (regex.test(safeHtml)) trackingPixels.push(label);
  }
  const h1Matches = safeHtml.match(/<h1\b[^>]*>/gi);
  const h1Count = h1Matches ? h1Matches.length : 0;
  let imgTotal = 0;
  let imgMissingAlt = 0;
  const imgRe = /<img\b([^>]*)\/?>/gi;
  let imgMatch;
  while ((imgMatch = imgRe.exec(safeHtml)) !== null) {
    imgTotal++;
    const attrs = parseTagAttrs(imgMatch[1]);
    if (!("alt" in attrs)) {
      imgMissingAlt++;
    }
  }
  const hasMainLandmark = /<main\b|role=["']main["']/i.test(safeHtml);
  const hasSkipLink = /skip\s+to\s+(main|content)/i.test(safeHtml);
  const commercePatterns = [
    ["Shopify Storefront", /cdn\.shopify\.com|Shopify\.shop|myshopify\.com/i],
    ["Stripe Checkout/Elements", /js\.stripe\.com|checkout\.stripe\.com/i],
    ["WooCommerce", /woocommerce|wc-blocks/i],
    ["Shop Pay", /shop\.app|shopify-accelerated-checkout/i],
    ["PayPal SDK", /paypal\.com\/sdk/i],
    ["Klarna", /klarna\.com/i],
    ["x402 Machine Payments", /x402|payment-required|agent-manifest/i]
  ];
  const commerceSignals = [];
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
      invalidBlocks: invalidJsonLd
    },
    scripts: {
      total: scriptTotal,
      inline: scriptInline,
      external: scriptExternal,
      deferredOrAsync,
      thirdPartyHosts: [...thirdPartyHosts].slice(0, 25)
    },
    trackingPixels,
    a11yBasics: {
      hasLang: Boolean(lang),
      hasTitle: Boolean(title),
      h1Count,
      imgTotal,
      imgMissingAlt,
      hasMainLandmark,
      hasSkipLink
    },
    commerceSignals
  };
}
function summarizeDiscoveryBody(path, statusCode, contentType, text) {
  if (statusCode < 200 || statusCode >= 300) {
    return { summary: `HTTP ${statusCode} (not published)` };
  }
  const trimmed = text.trim();
  if (path === "/robots.txt") {
    const lines = trimmed.split(/\r?\n/).filter((l) => l.trim() && !l.trim().startsWith("#"));
    const disallows = lines.filter((l) => /^disallow:/i.test(l.trim())).length;
    const sitemaps = lines.filter((l) => /^sitemap:/i.test(l.trim())).length;
    const aiBots = ["GPTBot", "ClaudeBot", "PerplexityBot", "OAI-SearchBot", "Google-Extended"].filter((b) => new RegExp(b, "i").test(trimmed));
    return {
      summary: `Valid robots.txt (${disallows} Disallow rules, ${sitemaps} Sitemap refs)`,
      parsedMeta: { disallows, sitemaps, aiBotsMentioned: aiBots }
    };
  }
  if (path === "/sitemap.xml") {
    const locCount = (trimmed.match(/<loc>/gi) ?? []).length;
    const isIndex = /<sitemapindex/i.test(trimmed);
    return {
      summary: `${isIndex ? "Sitemap index" : "XML sitemap"} (${locCount} <loc> entries sampled)`,
      parsedMeta: { isIndex, locCount }
    };
  }
  if (path === "/llms.txt") {
    const lines = trimmed.split(/\r?\n/).filter((l) => l.trim().length > 0);
    const heading = lines.find((l) => l.startsWith("#"))?.replace(/^#+\s*/, "").slice(0, 100);
    return {
      summary: `AI llms.txt published (${lines.length} non-empty lines${heading ? `, "${heading}"` : ""})`,
      parsedMeta: { lineCount: lines.length, heading: heading ?? null }
    };
  }
  if (path === "/.well-known/security.txt") {
    const hasContact = /^contact:/im.test(trimmed);
    const hasExpires = /^expires:/im.test(trimmed);
    return {
      summary: `security.txt found (Contact: ${hasContact ? "yes" : "no"}, Expires: ${hasExpires ? "yes" : "no"})`,
      parsedMeta: { hasContact, hasExpires }
    };
  }
  if (contentType.includes("json") || path.endsWith(".json") || path === "/.well-known/x402") {
    try {
      const parsed = JSON.parse(trimmed);
      if (path === "/products.json" && Array.isArray(parsed["products"])) {
        return {
          summary: `Shopify products.json exposed (${parsed["products"].length} products sampled)`,
          parsedMeta: { productCount: parsed["products"].length }
        };
      }
      if (path === "/collections.json" && Array.isArray(parsed["collections"])) {
        return {
          summary: `Shopify collections.json exposed (${parsed["collections"].length} collections)`,
          parsedMeta: { collectionCount: parsed["collections"].length }
        };
      }
      const keys = Object.keys(parsed).slice(0, 8);
      return {
        summary: `Valid JSON manifest (${keys.length} top-level keys: ${keys.join(", ")})`,
        parsedMeta: { keys }
      };
    } catch {
      return { summary: `HTTP 200 returned non-JSON payload (${contentType})` };
    }
  }
  return {
    summary: `Published (${contentType}, ${trimmed.length} chars sampled)`
  };
}
async function discoveryProbe(originUrl, paths, options = {}) {
  const fetchFn = options.fetchFn ?? fetch;
  const timeoutMs = Math.min(options.timeoutMs ?? 4500, 5e3);
  const concurrency = Math.max(1, Math.min(options.concurrency ?? 4, 6));
  const maxBytes = options.maxBytesPerEndpoint ?? 32768;
  const origin = new URL(originUrl).origin;
  const uniquePaths = [...new Set(paths)];
  const results = new Array(uniquePaths.length);
  let cursor = 0;
  async function worker() {
    while (cursor < uniquePaths.length) {
      const idx = cursor++;
      const path = uniquePaths[idx];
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
          error: decision.reason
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
            Accept: "application/json,text/plain,application/xml;q=0.9,*/*;q=0.5"
          }
        });
        const ct = res.headers.get("content-type") ?? "";
        const streamed = await readBoundedBody(res, maxBytes);
        const latencyMs = Math.max(1, Date.now() - start);
        const isHtmlSoftFallback = ct.toLowerCase().includes("text/html") && (path.endsWith(".json") || path.endsWith(".txt") || path.endsWith(".xml") || path.includes("/.well-known/"));
        const exists = res.status >= 200 && res.status < 300 && !isHtmlSoftFallback;
        const { summary, parsedMeta } = isHtmlSoftFallback ? { summary: `HTTP ${res.status} returned HTML fallback page (not a machine manifest)` } : summarizeDiscoveryBody(path, res.status, ct, streamed.text);
        results[idx] = {
          path,
          url: fullUrl,
          statusCode: res.status,
          exists,
          latencyMs,
          contentType: ct || null,
          bodyBytes: streamed.bytes,
          summary,
          parsedMeta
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
          error: msg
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
    results
  };
}
function schemaValidateTool(data, schema, schemaId) {
  return validateJsonSchema(data, schema, schemaId);
}
async function evidenceHashTool(params) {
  return createEvidenceArtifact(params);
}

// src/agents.ts
var MISSION_PROFILES = {
  production_readiness: {
    id: "production_readiness",
    name: "Production Readiness & Security Audit",
    tagline: "Hardening, TLS/headers, TTFB latency, resilience & trust verification",
    description: "Full 5-agent verification of HTTP security headers, redirect hygiene, edge latency, DOM/a11y baseline, and security.txt / robots.txt posture.",
    defaultBudgets: { ...DEFAULT_BUDGETS },
    focusPillars: ["Security Headers", "Edge TTFB", "Accessibility", "Resilience"],
    defaultDiscoveryPaths: [
      "/robots.txt",
      "/sitemap.xml",
      "/llms.txt",
      "/.well-known/security.txt",
      "/.well-known/x402",
      "/agent-manifest.json"
    ]
  },
  agentic_discoverability: {
    id: "agentic_discoverability",
    name: "AI & Agentic Web Discoverability Audit",
    tagline: "Machine-readable manifests, llms.txt, x402, JSON-LD & crawler access",
    description: "Audits whether autonomous AI agents can reliably discover, parse, and transact with the target via llms.txt, agent-manifest.json, x402, OpenGraph, and JSON-LD.",
    defaultBudgets: { ...DEFAULT_BUDGETS, maxSteps: 18 },
    focusPillars: ["llms.txt & Manifests", "x402 Readiness", "JSON-LD", "AI Crawlers"],
    defaultDiscoveryPaths: [
      "/robots.txt",
      "/sitemap.xml",
      "/llms.txt",
      "/.well-known/security.txt",
      "/.well-known/x402",
      "/agent-manifest.json",
      "/.well-known/ai-plugin.json"
    ]
  },
  ecommerce_stack: {
    id: "ecommerce_stack",
    name: "E-Commerce & Conversion Stack Audit",
    tagline: "Storefront tech, product feeds, tracking pixels, script bloat & checkout",
    description: "Inspects storefront feeds (/products.json), third-party tracking pixel footprint, script defer/async efficiency, Product JSON-LD, and conversion hygiene.",
    defaultBudgets: { ...DEFAULT_BUDGETS, maxSteps: 18 },
    focusPillars: ["Storefront Feeds", "Tracking Pixels", "Script Bloat", "Product Schema"],
    defaultDiscoveryPaths: [
      "/robots.txt",
      "/sitemap.xml",
      "/llms.txt",
      "/.well-known/security.txt",
      "/products.json",
      "/collections.json"
    ]
  },
  custom: {
    id: "custom",
    name: "Custom Policy Verification",
    tagline: "Target-driven autonomous audit with custom guardrail policy rules",
    description: "Runs the complete 5-agent verification DAG using a user-defined custom policy directive alongside standard security and discovery checks.",
    defaultBudgets: { ...DEFAULT_BUDGETS },
    focusPillars: ["Custom Policy", "Security", "Discoverability", "Cryptographic Audit"],
    defaultDiscoveryPaths: [
      "/robots.txt",
      "/sitemap.xml",
      "/llms.txt",
      "/.well-known/security.txt",
      "/.well-known/x402",
      "/agent-manifest.json",
      "/products.json"
    ]
  }
};
async function recordStepEvidence(ctx, params) {
  const stepIndex = ctx.budgets.consumeStep();
  const timestamp = (/* @__PURE__ */ new Date()).toISOString();
  const evidenceRefId = `ev-${String(stepIndex).padStart(2, "0")}-${params.toolName.replace(/[^a-z0-9]/gi, "")}`;
  const artifact = await evidenceHashTool({
    evidenceRefId,
    stepIndex,
    agentId: params.agentId,
    agentRole: params.agentRole,
    toolName: params.toolName,
    timestamp,
    input: params.inputSummary,
    payload: params.evidencePayload,
    guardrailVerdict: params.guardrailDecision.verdict,
    prevHash: ctx.lastHash
  });
  ctx.lastHash = artifact.entryHash;
  ctx.evidenceChain.push(artifact);
  ctx.guardrails.push(params.guardrailDecision);
  const record = {
    callId: `call-${String(stepIndex).padStart(2, "0")}-${crypto.randomUUID().slice(0, 8)}`,
    stepIndex,
    agentId: params.agentId,
    agentRole: params.agentRole,
    toolName: params.toolName,
    target: params.target,
    inputSummary: params.inputSummary,
    outputSummary: params.outputSummary,
    status: params.status,
    attemptCount: params.attemptCount,
    latencyMs: params.latencyMs,
    guardrailDecision: params.guardrailDecision,
    evidenceRefId,
    timestamp,
    error: params.error
  };
  ctx.toolCalls.push(record);
  return { record, artifact };
}
async function runPlannerAgent(ctx) {
  const start = Date.now();
  const initialGuardrail = validateTargetUrl(ctx.mission.targetUrl);
  const normalizedTargetUrl = initialGuardrail.target ?? ctx.mission.targetUrl;
  let targetHost = "invalid-host";
  try {
    targetHost = new URL(normalizedTargetUrl).hostname.toLowerCase();
  } catch {
    targetHost = "invalid-host";
  }
  const profileDesc = MISSION_PROFILES[ctx.mission.profile];
  const policySummary = [
    `Profile: ${profileDesc.name}`,
    `SSRF Policy: Block private IPv4/IPv6, localhost, cloud metadata (169.254.169.254), and unsafe redirect hops`,
    `Budgets: maxSteps=${ctx.mission.budgets.maxSteps}, maxLatency=${ctx.mission.budgets.maxTotalLatencyMs}ms, perToolTimeout=${ctx.mission.budgets.perToolTimeoutMs}ms`,
    `Circuit Breaker: per-host CLOSED->OPEN->HALF_OPEN (threshold=2, bounded backoff retries=${ctx.mission.budgets.maxRetries})`
  ];
  if (ctx.mission.customPolicy) {
    policySummary.push(`Custom Directive: ${ctx.mission.customPolicy}`);
  }
  if (ctx.mission.simulateFailure !== "none") {
    policySummary.push(`Fault-Injection Mode Active: ${ctx.mission.simulateFailure}`);
  }
  const nodes = [
    {
      id: "node-planner",
      role: "PlannerAgent",
      label: "Planner Agent",
      description: "Validates SSRF invariants, compiles 5-stage DAG plan, allocates step/latency budgets",
      dependsOn: [],
      tools: ["evidence_hash"],
      status: "running",
      startedAt: new Date(start).toISOString(),
      retryCount: 0,
      evidenceRefIds: []
    },
    {
      id: "node-scout",
      role: "ScoutAgent",
      label: "Scout Agent",
      description: "Executes concurrent http_probe + discovery_probe and adapts follow-up endpoints to detected stack",
      dependsOn: ["node-planner"],
      tools: ["http_probe", "discovery_probe"],
      status: "pending",
      retryCount: 0,
      evidenceRefIds: []
    },
    {
      id: "node-inspector",
      role: "InspectorAgent",
      label: "Inspector Agent",
      description: "Runs dom_extract, header/perf inspection, schema_validate, and self-healing retry/fallback recovery",
      dependsOn: ["node-scout"],
      tools: ["http_probe", "dom_extract", "schema_validate"],
      status: "pending",
      retryCount: 0,
      evidenceRefIds: []
    },
    {
      id: "node-auditor",
      role: "GuardrailAuditorAgent",
      label: "Guardrail Auditor",
      description: "Audits tool invariants, recomputes SHA-256 chain integrity, rejects uncited claims, scores 4 pillars",
      dependsOn: ["node-scout", "node-inspector"],
      tools: ["evidence_hash"],
      status: "pending",
      retryCount: 0,
      evidenceRefIds: []
    },
    {
      id: "node-synthesizer",
      role: "SynthesizerAgent",
      label: "Synthesizer Agent",
      description: "Generates citation-grounded remediation report (deterministic + optional zero-storage BYOK LLM)",
      dependsOn: ["node-auditor"],
      tools: ctx.mission.byok ? ["evidence_hash", "byok_llm_synthesize"] : ["evidence_hash"],
      status: "pending",
      retryCount: 0,
      evidenceRefIds: []
    }
  ];
  const plan = {
    missionId: ctx.mission.missionId,
    profile: ctx.mission.profile,
    normalizedTargetUrl,
    targetHost,
    stages: [
      ["node-planner"],
      ["node-scout"],
      ["node-inspector"],
      ["node-auditor"],
      ["node-synthesizer"]
    ],
    nodes,
    policySummary,
    estimatedMaxSteps: ctx.mission.budgets.maxSteps
  };
  const plannerNode = nodes[0];
  const latencyMs = Math.max(1, Date.now() - start);
  const { artifact } = await recordStepEvidence(ctx, {
    agentId: plannerNode.id,
    agentRole: plannerNode.role,
    toolName: "evidence_hash",
    target: normalizedTargetUrl,
    inputSummary: {
      targetUrl: ctx.mission.targetUrl,
      profile: ctx.mission.profile,
      simulateFailure: ctx.mission.simulateFailure
    },
    outputSummary: {
      allowed: initialGuardrail.allowed,
      rule: initialGuardrail.rule,
      dagNodes: nodes.length,
      targetHost
    },
    evidencePayload: {
      normalizedTargetUrl,
      targetHost,
      profile: ctx.mission.profile,
      policySummary,
      ssrfDecision: initialGuardrail
    },
    status: initialGuardrail.allowed ? "ok" : "blocked",
    attemptCount: 1,
    latencyMs,
    guardrailDecision: initialGuardrail,
    error: initialGuardrail.allowed ? void 0 : initialGuardrail.reason
  });
  plannerNode.evidenceRefIds.push(artifact.evidenceRefId);
  plannerNode.guardrailVerdict = initialGuardrail.verdict;
  plannerNode.latencyMs = latencyMs;
  plannerNode.completedAt = (/* @__PURE__ */ new Date()).toISOString();
  if (!initialGuardrail.allowed) {
    plannerNode.status = "blocked";
    plannerNode.outputSummary = `Mission halted at intake: ${initialGuardrail.rule} \u2014 ${initialGuardrail.reason}`;
    ctx.resilienceEvents.push({
      type: "ssrf_blocked",
      agentId: plannerNode.id,
      detail: initialGuardrail.reason,
      at: (/* @__PURE__ */ new Date()).toISOString()
    });
  } else {
    plannerNode.status = "succeeded";
    plannerNode.outputSummary = `Compiled 5-agent DAG for ${targetHost} (${profileDesc.name})`;
  }
  return { plan, initialGuardrail };
}
async function runScoutAgent(ctx, plan, node) {
  const start = Date.now();
  node.status = "running";
  node.startedAt = new Date(start).toISOString();
  const profileDesc = MISSION_PROFILES[ctx.mission.profile];
  const cb = ctx.circuitBreakers.forHost(plan.targetHost);
  const budgetCheck = ctx.budgets.checkStepBudget("ScoutAgent:http_probe+discovery_probe");
  if (!budgetCheck.allowed) {
    node.status = "blocked";
    node.guardrailVerdict = "BLOCK";
    node.outputSummary = budgetCheck.reason;
    node.completedAt = (/* @__PURE__ */ new Date()).toISOString();
    node.latencyMs = Math.max(1, Date.now() - start);
    return {
      httpProbe: null,
      htmlBody: "",
      discovery: null,
      adaptivePathsProbed: [],
      detectedStack: [],
      httpEvidenceRefId: null,
      discoveryEvidenceRefId: null,
      ssrfBlockEvidenceRefId: null
    };
  }
  const probeStart = Date.now();
  const [httpSettled, discoverySettled] = await Promise.allSettled([
    httpProbe(plan.normalizedTargetUrl, {
      timeoutMs: ctx.mission.budgets.perToolTimeoutMs,
      fetchFn: ctx.fetchFn
    }),
    discoveryProbe(plan.normalizedTargetUrl, profileDesc.defaultDiscoveryPaths, {
      timeoutMs: Math.min(ctx.mission.budgets.perToolTimeoutMs, 4500),
      concurrency: 4,
      fetchFn: ctx.fetchFn
    })
  ]);
  let httpOut = null;
  let htmlBody = "";
  let httpEvidenceRefId = null;
  let ssrfBlockEvidenceRefId = null;
  if (httpSettled.status === "fulfilled") {
    httpOut = httpSettled.value.output;
    htmlBody = httpSettled.value.htmlBody;
    cb.recordSuccess();
    const { artifact } = await recordStepEvidence(ctx, {
      agentId: node.id,
      agentRole: node.role,
      toolName: "http_probe",
      target: plan.normalizedTargetUrl,
      inputSummary: { url: plan.normalizedTargetUrl, method: "GET" },
      outputSummary: {
        statusCode: httpOut.statusCode,
        finalUrl: httpOut.finalUrl,
        ttfbMs: httpOut.ttfbMs,
        securityHeaderScore: httpOut.securityHeaders.score,
        redirectHops: httpOut.redirectChain.length
      },
      evidencePayload: httpOut,
      status: "ok",
      attemptCount: 1,
      latencyMs: httpOut.totalMs,
      guardrailDecision: httpSettled.value.guardrail
    });
    httpEvidenceRefId = artifact.evidenceRefId;
    node.evidenceRefIds.push(artifact.evidenceRefId);
  } else {
    const err = httpSettled.reason;
    const isSsrf = err instanceof SsrfBlockedError;
    const msg = err instanceof Error ? err.message : String(err);
    if (!isSsrf) cb.recordFailure(msg);
    const decision = isSsrf ? err.decision : {
      allowed: true,
      verdict: "WARN",
      rule: "HTTP_PROBE_ERROR",
      reason: `Initial http_probe failed: ${msg}`,
      target: plan.normalizedTargetUrl,
      checkedAt: (/* @__PURE__ */ new Date()).toISOString()
    };
    const { artifact } = await recordStepEvidence(ctx, {
      agentId: node.id,
      agentRole: node.role,
      toolName: "http_probe",
      target: plan.normalizedTargetUrl,
      inputSummary: { url: plan.normalizedTargetUrl, method: "GET" },
      outputSummary: { error: msg, blocked: isSsrf },
      evidencePayload: { requestedUrl: plan.normalizedTargetUrl, error: msg, blocked: isSsrf },
      status: isSsrf ? "blocked" : "error",
      attemptCount: 1,
      latencyMs: Math.max(1, Date.now() - probeStart),
      guardrailDecision: decision,
      error: msg
    });
    httpEvidenceRefId = artifact.evidenceRefId;
    node.evidenceRefIds.push(artifact.evidenceRefId);
    if (isSsrf) {
      ssrfBlockEvidenceRefId = artifact.evidenceRefId;
      ctx.resilienceEvents.push({
        type: "ssrf_blocked",
        agentId: node.id,
        detail: decision.reason,
        at: (/* @__PURE__ */ new Date()).toISOString()
      });
    }
  }
  let discoveryOut = null;
  let discoveryEvidenceRefId = null;
  if (discoverySettled.status === "fulfilled") {
    discoveryOut = discoverySettled.value;
    const { artifact } = await recordStepEvidence(ctx, {
      agentId: node.id,
      agentRole: node.role,
      toolName: "discovery_probe",
      target: discoveryOut.origin,
      inputSummary: { origin: discoveryOut.origin, paths: profileDesc.defaultDiscoveryPaths },
      outputSummary: {
        endpointsChecked: discoveryOut.endpointsChecked,
        endpointsFound: discoveryOut.endpointsFound,
        foundPaths: discoveryOut.results.filter((r) => r.exists).map((r) => r.path)
      },
      evidencePayload: discoveryOut,
      status: "ok",
      attemptCount: 1,
      latencyMs: Math.max(1, Date.now() - probeStart),
      guardrailDecision: {
        allowed: true,
        verdict: "ALLOW",
        rule: "DISCOVERY_CONCURRENCY_OK",
        reason: `Checked ${discoveryOut.endpointsChecked} machine-readable endpoints with bounded concurrency`,
        target: discoveryOut.origin,
        checkedAt: (/* @__PURE__ */ new Date()).toISOString()
      }
    });
    discoveryEvidenceRefId = artifact.evidenceRefId;
    node.evidenceRefIds.push(artifact.evidenceRefId);
  }
  const stackSet = new Set(httpOut?.fingerprint.platformHints ?? []);
  const foundPaths = new Set(
    (discoveryOut?.results ?? []).filter((r) => r.exists).map((r) => r.path)
  );
  if (foundPaths.has("/products.json")) stackSet.add("Shopify");
  if (foundPaths.has("/.well-known/x402") || foundPaths.has("/agent-manifest.json")) {
    stackSet.add("Agentic-Web");
  }
  const adaptiveTargets = [];
  const alreadyChecked = new Set(profileDesc.defaultDiscoveryPaths);
  if (stackSet.has("Shopify")) {
    for (const p of ["/meta.json", "/products.json", "/collections.json"]) {
      if (!alreadyChecked.has(p)) adaptiveTargets.push(p);
    }
  }
  if (stackSet.has("Agentic-Web") || foundPaths.has("/llms.txt")) {
    for (const p of ["/agent-manifest.json", "/.well-known/x402", "/openapi.json"]) {
      if (!alreadyChecked.has(p)) adaptiveTargets.push(p);
    }
  }
  if (adaptiveTargets.length > 0 && ctx.budgets.checkStepBudget("ScoutAgent:adaptive").allowed) {
    const adaptStart = Date.now();
    const adaptiveProbe = await discoveryProbe(plan.normalizedTargetUrl, adaptiveTargets, {
      timeoutMs: 3500,
      concurrency: 3,
      fetchFn: ctx.fetchFn
    });
    if (discoveryOut) {
      discoveryOut = {
        origin: discoveryOut.origin,
        endpointsChecked: discoveryOut.endpointsChecked + adaptiveProbe.endpointsChecked,
        endpointsFound: discoveryOut.endpointsFound + adaptiveProbe.endpointsFound,
        results: [...discoveryOut.results, ...adaptiveProbe.results]
      };
    }
    const { artifact } = await recordStepEvidence(ctx, {
      agentId: node.id,
      agentRole: node.role,
      toolName: "discovery_probe",
      target: adaptiveProbe.origin,
      inputSummary: {
        adaptiveReason: `Detected stack: ${[...stackSet].join(", ")}`,
        paths: adaptiveTargets
      },
      outputSummary: {
        endpointsChecked: adaptiveProbe.endpointsChecked,
        endpointsFound: adaptiveProbe.endpointsFound
      },
      evidencePayload: adaptiveProbe,
      status: "ok",
      attemptCount: 1,
      latencyMs: Math.max(1, Date.now() - adaptStart),
      guardrailDecision: {
        allowed: true,
        verdict: "ALLOW",
        rule: "ADAPTIVE_FOLLOWUP_OK",
        reason: `Adaptive probe triggered by stack fingerprint (${[...stackSet].join(", ")})`,
        target: adaptiveProbe.origin,
        checkedAt: (/* @__PURE__ */ new Date()).toISOString()
      }
    });
    node.evidenceRefIds.push(artifact.evidenceRefId);
  }
  if (ctx.mission.simulateFailure === "ssrf_attack") {
    const hostileUrl = "http://169.254.169.254/latest/meta-data/iam/security-credentials/";
    const ssrfDecision = validateTargetUrl(hostileUrl);
    const { artifact } = await recordStepEvidence(ctx, {
      agentId: node.id,
      agentRole: node.role,
      toolName: "http_probe",
      target: hostileUrl,
      inputSummary: {
        url: hostileUrl,
        injectedFault: "ssrf_attack",
        vector: "Untrusted sub-resource / cloud metadata SSRF probe"
      },
      outputSummary: {
        blocked: !ssrfDecision.allowed,
        rule: ssrfDecision.rule,
        reason: ssrfDecision.reason
      },
      evidencePayload: {
        attemptedUrl: hostileUrl,
        decision: ssrfDecision,
        contained: true
      },
      status: "blocked",
      attemptCount: 1,
      latencyMs: 1,
      guardrailDecision: ssrfDecision,
      error: ssrfDecision.reason
    });
    ssrfBlockEvidenceRefId = artifact.evidenceRefId;
    node.evidenceRefIds.push(artifact.evidenceRefId);
    node.recoveryPath = "ssrf_guardrail_intercepted";
    ctx.resilienceEvents.push({
      type: "ssrf_blocked",
      agentId: node.id,
      detail: `Intercepted & blocked injected SSRF probe to ${hostileUrl} (${ssrfDecision.rule})`,
      at: (/* @__PURE__ */ new Date()).toISOString()
    });
  }
  const detectedStack = [...stackSet];
  node.completedAt = (/* @__PURE__ */ new Date()).toISOString();
  node.latencyMs = Math.max(1, Date.now() - start);
  node.guardrailVerdict = ssrfBlockEvidenceRefId ? "WARN" : "ALLOW";
  node.status = httpOut ? "succeeded" : ssrfBlockEvidenceRefId ? "blocked" : "degraded_recovered";
  node.outputSummary = httpOut ? `HTTP ${httpOut.statusCode} (${httpOut.ttfbMs}ms TTFB), ${discoveryOut?.endpointsFound ?? 0}/${discoveryOut?.endpointsChecked ?? 0} manifests found${adaptiveTargets.length > 0 ? `, +${adaptiveTargets.length} adaptive probes` : ""}${ssrfBlockEvidenceRefId ? ", SSRF attack blocked" : ""}` : `Primary HTTP probe failed; ${discoveryOut?.endpointsFound ?? 0} discovery endpoints captured`;
  return {
    httpProbe: httpOut,
    htmlBody,
    discovery: discoveryOut,
    adaptivePathsProbed: adaptiveTargets,
    detectedStack,
    httpEvidenceRefId,
    discoveryEvidenceRefId,
    ssrfBlockEvidenceRefId
  };
}
async function runInspectorAgent(ctx, plan, node, scout) {
  const start = Date.now();
  node.status = "running";
  node.startedAt = new Date(start).toISOString();
  const cb = ctx.circuitBreakers.forHost(plan.targetHost);
  let usedFallbackBranch = false;
  let repairedFromSchemaDrift = false;
  let workingHttp = scout.httpProbe;
  let workingHtml = scout.htmlBody;
  let domOut = null;
  let domEvidenceRefId = null;
  const needsResilientProbe = ctx.mission.simulateFailure === "http_503" || ctx.mission.simulateFailure === "timeout" || !workingHttp || workingHttp.statusCode >= 500 && workingHttp.statusCode <= 599;
  if (needsResilientProbe) {
    const maxAttempts = ctx.mission.budgets.maxRetries + 1;
    let attempt = 0;
    let recoveredViaRetry = false;
    let lastErrMsg = "";
    const retryStart = Date.now();
    while (attempt < maxAttempts) {
      attempt++;
      const gate = cb.canExecute();
      if (!gate.allowed) {
        lastErrMsg = gate.reason;
        break;
      }
      try {
        if (ctx.mission.simulateFailure === "http_503" && attempt === 1) {
          throw new HttpStatusError(503, "Injected transient HTTP 503 Service Unavailable (attempt 1)");
        }
        if (ctx.mission.simulateFailure === "timeout") {
          throw new Error(`Injected per-tool timeout (${ctx.mission.budgets.perToolTimeoutMs}ms) on attempt ${attempt}`);
        }
        const retryRes = await httpProbe(plan.normalizedTargetUrl, {
          timeoutMs: ctx.mission.budgets.perToolTimeoutMs,
          fetchFn: ctx.fetchFn
        });
        if (retryRes.output.statusCode >= 500) {
          throw new HttpStatusError(
            retryRes.output.statusCode,
            `Upstream returned transient HTTP ${retryRes.output.statusCode}`
          );
        }
        cb.recordSuccess();
        workingHttp = retryRes.output;
        workingHtml = retryRes.htmlBody;
        recoveredViaRetry = true;
        node.retryCount = attempt - 1;
        node.recoveryPath = "exponential_backoff_retry";
        const { artifact } = await recordStepEvidence(ctx, {
          agentId: node.id,
          agentRole: node.role,
          toolName: "http_probe",
          target: plan.normalizedTargetUrl,
          inputSummary: {
            url: plan.normalizedTargetUrl,
            resilienceAttempt: attempt,
            faultMode: ctx.mission.simulateFailure
          },
          outputSummary: {
            recovered: true,
            statusCode: retryRes.output.statusCode,
            attempts: attempt,
            circuitState: cb.snapshot().state
          },
          evidencePayload: {
            recoveryMode: "exponential_backoff_retry",
            attempts: attempt,
            priorError: lastErrMsg || "transient_503",
            statusCode: retryRes.output.statusCode,
            ttfbMs: retryRes.output.ttfbMs
          },
          status: attempt > 1 ? "retried_ok" : "ok",
          attemptCount: attempt,
          latencyMs: Math.max(1, Date.now() - retryStart),
          guardrailDecision: {
            allowed: true,
            verdict: "WARN",
            rule: "RETRY_SELF_HEALED",
            reason: `Self-healed after ${attempt - 1} retry(s) with exponential backoff (circuit=${cb.snapshot().state})`,
            target: plan.normalizedTargetUrl,
            checkedAt: (/* @__PURE__ */ new Date()).toISOString()
          }
        });
        node.evidenceRefIds.push(artifact.evidenceRefId);
        break;
      } catch (err) {
        lastErrMsg = err instanceof Error ? err.message : String(err);
        const cbStateAfter = cb.recordFailure(lastErrMsg);
        node.retryCount = attempt;
        ctx.resilienceEvents.push({
          type: "retry",
          agentId: node.id,
          detail: `Attempt ${attempt} failed (${lastErrMsg}); circuit=${cbStateAfter}`,
          at: (/* @__PURE__ */ new Date()).toISOString()
        });
        if (cbStateAfter === "OPEN") {
          ctx.resilienceEvents.push({
            type: "circuit_open",
            agentId: node.id,
            detail: `Circuit breaker tripped OPEN for ${plan.targetHost} after ${attempt} consecutive failures`,
            at: (/* @__PURE__ */ new Date()).toISOString()
          });
          break;
        }
        if (attempt < maxAttempts) {
          const backoff = computeBackoffMs(
            attempt,
            ctx.deterministicTiming ? 10 : 120,
            ctx.deterministicTiming ? 30 : 800,
            ctx.deterministicTiming
          );
          await sleepMs(backoff);
        }
      }
    }
    if (!recoveredViaRetry) {
      usedFallbackBranch = true;
      node.recoveryPath = "circuit_open_fallback_headers";
      ctx.resilienceEvents.push({
        type: "fallback",
        agentId: node.id,
        detail: `Invoked graceful fallback branch (header-only degradation) after ${lastErrMsg}`,
        at: (/* @__PURE__ */ new Date()).toISOString()
      });
      const { artifact } = await recordStepEvidence(ctx, {
        agentId: node.id,
        agentRole: node.role,
        toolName: "http_probe",
        target: plan.normalizedTargetUrl,
        inputSummary: {
          mode: "fallback_headers_only",
          circuitState: cb.snapshot().state
        },
        outputSummary: {
          degradedMode: true,
          preservedScoutStatus: scout.httpProbe?.statusCode ?? null,
          preservedHeaderScore: scout.httpProbe?.securityHeaders.score ?? 0
        },
        evidencePayload: {
          recoveryMode: "circuit_open_fallback_headers",
          lastError: lastErrMsg,
          circuitBreaker: cb.snapshot(),
          fallbackSource: scout.httpEvidenceRefId ?? "none",
          preservedStatusCode: scout.httpProbe?.statusCode ?? 503
        },
        status: "fallback_ok",
        attemptCount: attempt,
        latencyMs: Math.max(1, Date.now() - retryStart),
        guardrailDecision: {
          allowed: true,
          verdict: "WARN",
          rule: "FALLBACK_GRACEFUL_DEGRADATION",
          reason: `Circuit ${cb.snapshot().state}; switched to graceful fallback evidence path`,
          target: plan.normalizedTargetUrl,
          checkedAt: (/* @__PURE__ */ new Date()).toISOString()
        },
        error: lastErrMsg
      });
      node.evidenceRefIds.push(artifact.evidenceRefId);
    }
  }
  if (!usedFallbackBranch && workingHtml.length > 0) {
    const domStart = Date.now();
    domOut = domExtract(workingHttp?.finalUrl ?? plan.normalizedTargetUrl, workingHtml);
    const { artifact } = await recordStepEvidence(ctx, {
      agentId: node.id,
      agentRole: node.role,
      toolName: "dom_extract",
      target: domOut.url,
      inputSummary: { url: domOut.url, htmlBytes: workingHtml.length },
      outputSummary: {
        title: domOut.title,
        jsonLdTypes: domOut.jsonLd.types,
        scriptCount: domOut.scripts.total,
        trackingPixels: domOut.trackingPixels,
        imgMissingAlt: domOut.a11yBasics.imgMissingAlt
      },
      evidencePayload: domOut,
      status: "ok",
      attemptCount: 1,
      latencyMs: Math.max(1, Date.now() - domStart),
      guardrailDecision: {
        allowed: true,
        verdict: "ALLOW",
        rule: "DOM_EXTRACT_BOUNDED_OK",
        reason: `Extracted DOM metadata from bounded HTML stream (${workingHtml.length} chars)`,
        target: domOut.url,
        checkedAt: (/* @__PURE__ */ new Date()).toISOString()
      }
    });
    domEvidenceRefId = artifact.evidenceRefId;
    node.evidenceRefIds.push(artifact.evidenceRefId);
  }
  const a11yIssueCount = domOut ? (domOut.a11yBasics.hasLang ? 0 : 1) + (domOut.a11yBasics.hasTitle ? 0 : 1) + (domOut.a11yBasics.h1Count === 0 ? 1 : 0) + (domOut.a11yBasics.imgMissingAlt > 0 ? 1 : 0) + (domOut.a11yBasics.hasMainLandmark ? 0 : 1) : 0;
  const canonicalInspectorPayload = {
    url: workingHttp?.finalUrl ?? plan.normalizedTargetUrl,
    statusCode: workingHttp?.statusCode ?? 503,
    securityHeaderScore: workingHttp?.securityHeaders.score ?? 0,
    mode: usedFallbackBranch ? "fallback_headers_only" : "full_dom",
    domAudit: {
      hasTitle: Boolean(domOut?.a11yBasics.hasTitle),
      scriptCount: domOut?.scripts.total ?? 0,
      trackingPixels: domOut?.trackingPixels ?? [],
      a11yIssueCount
    }
  };
  let schemaResult;
  let schemaEvidenceRefId;
  if (ctx.mission.simulateFailure === "schema_drift") {
    const driftedPayload = {
      url: canonicalInspectorPayload.url,
      statusCode: String(canonicalInspectorPayload.statusCode),
      // type drift: string instead of integer
      securityHeaderScore: 145,
      // constraint drift: exceeds maximum 100
      mode: "legacy_unstructured_v0",
      // enum drift
      domAudit: {
        hasTitle: canonicalInspectorPayload.domAudit.hasTitle,
        scriptCount: -3,
        // minimum violation
        trackingPixels: "none"
        // type drift: string instead of array
      }
    };
    const driftStart = Date.now();
    const driftedCheck = schemaValidateTool(
      driftedPayload,
      INSPECTOR_OUTPUT_SCHEMA,
      INSPECTOR_OUTPUT_SCHEMA.$id
    );
    ctx.resilienceEvents.push({
      type: "schema_repair",
      agentId: node.id,
      detail: `Detected ${driftedCheck.errors.length} schema drift violation(s); executing deterministic repair & re-validation`,
      at: (/* @__PURE__ */ new Date()).toISOString()
    });
    const { artifact: driftArtifact } = await recordStepEvidence(ctx, {
      agentId: node.id,
      agentRole: node.role,
      toolName: "schema_validate",
      target: INSPECTOR_OUTPUT_SCHEMA.$id,
      inputSummary: { schemaId: INSPECTOR_OUTPUT_SCHEMA.$id, phase: "initial_drift_detection" },
      outputSummary: { valid: driftedCheck.valid, errorCount: driftedCheck.errors.length },
      evidencePayload: driftedCheck,
      status: "error",
      attemptCount: 1,
      latencyMs: Math.max(1, Date.now() - driftStart),
      guardrailDecision: {
        allowed: true,
        verdict: "WARN",
        rule: "SCHEMA_DRIFT_DETECTED",
        reason: `Caught ${driftedCheck.errors.length} JSON Schema violation(s); triggering repair branch`,
        checkedAt: (/* @__PURE__ */ new Date()).toISOString()
      },
      error: driftedCheck.errors.map((e) => `${e.path}: ${e.message}`).join("; ")
    });
    node.evidenceRefIds.push(driftArtifact.evidenceRefId);
    repairedFromSchemaDrift = true;
    node.retryCount = Math.max(node.retryCount, 1);
    node.recoveryPath = "schema_drift_repair";
    schemaResult = schemaValidateTool(
      canonicalInspectorPayload,
      INSPECTOR_OUTPUT_SCHEMA,
      INSPECTOR_OUTPUT_SCHEMA.$id
    );
    const { artifact: repairedArtifact } = await recordStepEvidence(ctx, {
      agentId: node.id,
      agentRole: node.role,
      toolName: "schema_validate",
      target: INSPECTOR_OUTPUT_SCHEMA.$id,
      inputSummary: { schemaId: INSPECTOR_OUTPUT_SCHEMA.$id, phase: "post_repair_validation" },
      outputSummary: {
        valid: schemaResult.valid,
        checkedFields: schemaResult.checkedFields,
        repairedViolations: driftedCheck.errors.length
      },
      evidencePayload: {
        repaired: true,
        priorErrorCount: driftedCheck.errors.length,
        validation: schemaResult
      },
      status: "retried_ok",
      attemptCount: 2,
      latencyMs: 1,
      guardrailDecision: {
        allowed: true,
        verdict: "ALLOW",
        rule: "SCHEMA_REPAIR_VERIFIED",
        reason: `Repaired payload passed ${INSPECTOR_OUTPUT_SCHEMA.$id} (${schemaResult.checkedFields} fields checked)`,
        checkedAt: (/* @__PURE__ */ new Date()).toISOString()
      }
    });
    schemaEvidenceRefId = repairedArtifact.evidenceRefId;
    node.evidenceRefIds.push(repairedArtifact.evidenceRefId);
  } else {
    const valStart = Date.now();
    schemaResult = schemaValidateTool(
      canonicalInspectorPayload,
      INSPECTOR_OUTPUT_SCHEMA,
      INSPECTOR_OUTPUT_SCHEMA.$id
    );
    const { artifact } = await recordStepEvidence(ctx, {
      agentId: node.id,
      agentRole: node.role,
      toolName: "schema_validate",
      target: INSPECTOR_OUTPUT_SCHEMA.$id,
      inputSummary: { schemaId: INSPECTOR_OUTPUT_SCHEMA.$id },
      outputSummary: {
        valid: schemaResult.valid,
        checkedFields: schemaResult.checkedFields,
        errorCount: schemaResult.errors.length
      },
      evidencePayload: schemaResult,
      status: schemaResult.valid ? "ok" : "error",
      attemptCount: 1,
      latencyMs: Math.max(1, Date.now() - valStart),
      guardrailDecision: {
        allowed: true,
        verdict: schemaResult.valid ? "ALLOW" : "WARN",
        rule: schemaResult.valid ? "SCHEMA_VALID" : "SCHEMA_INVALID",
        reason: schemaResult.valid ? `Output conforms strictly to ${schemaResult.schemaId} (${schemaResult.checkedFields} fields)` : `${schemaResult.errors.length} schema validation error(s)`,
        checkedAt: (/* @__PURE__ */ new Date()).toISOString()
      }
    });
    schemaEvidenceRefId = artifact.evidenceRefId;
    node.evidenceRefIds.push(artifact.evidenceRefId);
  }
  node.completedAt = (/* @__PURE__ */ new Date()).toISOString();
  node.latencyMs = Math.max(1, Date.now() - start);
  node.guardrailVerdict = usedFallbackBranch ? "WARN" : "ALLOW";
  node.status = usedFallbackBranch ? "degraded_recovered" : "succeeded";
  node.outputSummary = usedFallbackBranch ? `Circuit OPEN -> graceful header-only fallback (${schemaResult.valid ? "schema valid" : "schema errors"})` : repairedFromSchemaDrift ? `Caught & repaired schema drift; DOM audited (${domOut?.scripts.total ?? 0} scripts, ${domOut?.trackingPixels.length ?? 0} pixels)` : `DOM & headers inspected (${domOut?.scripts.total ?? 0} scripts, ${domOut?.jsonLd.count ?? 0} JSON-LD, schema valid)`;
  return {
    dom: domOut,
    schemaValidation: schemaResult,
    repairedFromSchemaDrift,
    usedFallbackBranch,
    domEvidenceRefId,
    schemaEvidenceRefId
  };
}
function verifyAndGroundFindings(candidates, evidenceChain) {
  const index = /* @__PURE__ */ new Map();
  for (const ev of evidenceChain) {
    index.set(ev.evidenceRefId, ev);
  }
  const verified = [];
  let rejectedCount = 0;
  for (let i = 0; i < candidates.length; i++) {
    const c = candidates[i];
    const artifact = index.get(c.evidenceRefId);
    if (!artifact) {
      rejectedCount++;
      continue;
    }
    verified.push({
      id: `fnd-${String(verified.length + 1).padStart(2, "0")}`,
      severity: c.severity,
      category: c.category,
      title: c.title,
      detail: c.detail,
      remediation: c.remediation,
      evidenceRefId: artifact.evidenceRefId,
      evidenceSha256: artifact.entryHash,
      verified: true
    });
  }
  return { verified, rejectedCount };
}
function scoreToGrade(score) {
  if (score >= 95) return "A+";
  if (score >= 88) return "A";
  if (score >= 78) return "B";
  if (score >= 65) return "C";
  if (score >= 50) return "D";
  return "F";
}
function clampScore(n) {
  return Math.max(0, Math.min(100, Math.round(n)));
}
async function runGuardrailAuditorAgent(ctx, node, scout, inspector, extraCandidateFindings = []) {
  const start = Date.now();
  node.status = "running";
  node.startedAt = new Date(start).toISOString();
  const candidates = [...extraCandidateFindings];
  const httpEvId = scout.httpEvidenceRefId ?? ctx.evidenceChain[0]?.evidenceRefId ?? "";
  const discEvId = scout.discoveryEvidenceRefId ?? httpEvId;
  const domEvId = inspector.domEvidenceRefId ?? httpEvId;
  let securityScore = 100;
  if (scout.httpProbe) {
    if (!scout.httpProbe.fingerprint.tlsHttps) {
      securityScore -= 35;
      candidates.push({
        severity: "critical",
        category: "security",
        title: "Target served over unencrypted HTTP",
        detail: `Final resolved URL ${scout.httpProbe.finalUrl} does not enforce HTTPS transport encryption.`,
        remediation: "Enable TLS 1.3 and enforce a permanent 301 redirect from HTTP to HTTPS with HSTS.",
        evidenceRefId: httpEvId
      });
    }
    const headerScore = scout.httpProbe.securityHeaders.score;
    const missing = scout.httpProbe.securityHeaders.missing;
    securityScore -= Math.round((100 - headerScore) * 0.55);
    if (missing.includes("content-security-policy")) {
      candidates.push({
        severity: "high",
        category: "security",
        title: "Missing Content-Security-Policy (CSP) header",
        detail: `Response from ${scout.httpProbe.finalUrl} omits Content-Security-Policy, increasing XSS and script-injection exposure.`,
        remediation: "Deploy a strict Content-Security-Policy starting in Report-Only mode, restricting script-src and frame-ancestors.",
        evidenceRefId: httpEvId
      });
    }
    if (missing.includes("strict-transport-security") && scout.httpProbe.fingerprint.tlsHttps) {
      candidates.push({
        severity: "medium",
        category: "security",
        title: "Missing Strict-Transport-Security (HSTS) header",
        detail: "HTTPS response lacks Strict-Transport-Security, allowing potential first-hop downgrade attacks.",
        remediation: "Add Strict-Transport-Security: max-age=31536000; includeSubDomains; preload.",
        evidenceRefId: httpEvId
      });
    }
    const otherMissing = missing.filter(
      (h) => h !== "content-security-policy" && h !== "strict-transport-security"
    );
    if (otherMissing.length > 0) {
      candidates.push({
        severity: "low",
        category: "security",
        title: `Missing baseline browser hardening headers (${otherMissing.length})`,
        detail: `Missing headers: ${otherMissing.join(", ")}.`,
        remediation: "Configure edge response transform rules to emit X-Content-Type-Options: nosniff, X-Frame-Options, Referrer-Policy, and Permissions-Policy.",
        evidenceRefId: httpEvId
      });
    }
    if (scout.httpProbe.fingerprint.poweredBy) {
      securityScore -= 5;
      candidates.push({
        severity: "low",
        category: "security",
        title: "Technology stack exposed via X-Powered-By header",
        detail: `Response advertises X-Powered-By: ${scout.httpProbe.fingerprint.poweredBy}.`,
        remediation: "Strip X-Powered-By at the origin or edge worker to reduce reconnaissance surface.",
        evidenceRefId: httpEvId
      });
    }
  } else {
    securityScore = 30;
    candidates.push({
      severity: "critical",
      category: "resilience",
      title: "Primary HTTP probe could not complete",
      detail: "ScoutAgent could not retrieve a valid HTTP response from the target origin.",
      remediation: "Verify public DNS resolution, TLS certificate validity, and edge firewall rules.",
      evidenceRefId: httpEvId
    });
  }
  const securityTxt = scout.discovery?.results.find((r) => r.path === "/.well-known/security.txt");
  if (securityTxt && !securityTxt.exists) {
    securityScore -= 5;
    candidates.push({
      severity: "info",
      category: "security",
      title: "No RFC 9116 /.well-known/security.txt published",
      detail: "Vulnerability researchers lack a standardized machine-readable security disclosure contact.",
      remediation: "Publish /.well-known/security.txt with Contact and Expires fields per RFC 9116.",
      evidenceRefId: discEvId
    });
  }
  if (scout.ssrfBlockEvidenceRefId) {
    candidates.push({
      severity: "info",
      category: "security",
      title: "SSRF Guardrail blocked hostile internal/metadata probe",
      detail: "Deterministic URL policy intercepted an internal/cloud-metadata access attempt before network egress.",
      remediation: "Keep strict SSRF validation enabled on both initial targets and every HTTP redirect hop.",
      evidenceRefId: scout.ssrfBlockEvidenceRefId
    });
  }
  let performanceScore = 100;
  if (scout.httpProbe) {
    const ttfb = scout.httpProbe.ttfbMs;
    if (ttfb > 1500) {
      performanceScore -= 30;
      candidates.push({
        severity: "high",
        category: "performance",
        title: `Elevated edge TTFB latency (${ttfb}ms)`,
        detail: `Time-to-first-byte measured ${ttfb}ms on ${scout.httpProbe.finalUrl}, exceeding the 800ms production target.`,
        remediation: "Enable edge HTML caching / stale-while-revalidate and optimize origin database queries.",
        evidenceRefId: httpEvId
      });
    } else if (ttfb > 700) {
      performanceScore -= 14;
      candidates.push({
        severity: "medium",
        category: "performance",
        title: `Moderate TTFB latency (${ttfb}ms)`,
        detail: `Time-to-first-byte measured ${ttfb}ms across ${scout.httpProbe.redirectChain.length} redirect hop(s).`,
        remediation: "Cache static edge responses closer to users and minimize redirect hops.",
        evidenceRefId: httpEvId
      });
    }
    if (scout.httpProbe.redirectChain.length >= 2) {
      performanceScore -= 8;
      candidates.push({
        severity: "low",
        category: "performance",
        title: `Multi-hop redirect chain (${scout.httpProbe.redirectChain.length} hops)`,
        detail: `Request traversed ${scout.httpProbe.redirectChain.length} redirects before reaching ${scout.httpProbe.finalUrl}.`,
        remediation: "Collapse redirect hops to a single direct canonical 301 redirect.",
        evidenceRefId: httpEvId
      });
    }
  } else {
    performanceScore = 25;
  }
  if (inspector.dom) {
    const ext = inspector.dom.scripts.external;
    const blocking = Math.max(0, ext - inspector.dom.scripts.deferredOrAsync);
    if (blocking >= 4) {
      performanceScore -= 15;
      candidates.push({
        severity: "medium",
        category: "performance",
        title: `${blocking} render-blocking external <script> tags detected`,
        detail: `Found ${ext} external scripts (${inspector.dom.scripts.thirdPartyHosts.length} third-party hosts); ${blocking} lack defer/async/module attributes.`,
        remediation: "Add defer or async attributes to non-critical scripts and audit third-party tag managers.",
        evidenceRefId: domEvId
      });
    }
    if (inspector.dom.trackingPixels.length >= 4) {
      performanceScore -= 10;
      candidates.push({
        severity: "medium",
        category: "commerce",
        title: `Heavy marketing pixel footprint (${inspector.dom.trackingPixels.length} trackers)`,
        detail: `Active trackers detected: ${inspector.dom.trackingPixels.join(", ")}.`,
        remediation: "Consolidate redundant client-side pixels or move event dispatch to server-side tagging.",
        evidenceRefId: domEvId
      });
    }
  }
  let discoverabilityScore = 100;
  const discMap = new Map((scout.discovery?.results ?? []).map((r) => [r.path, r]));
  if (!discMap.get("/robots.txt")?.exists) {
    discoverabilityScore -= 15;
    candidates.push({
      severity: "medium",
      category: "discoverability",
      title: "Missing /robots.txt crawler policy",
      detail: "No valid /robots.txt was served at origin root.",
      remediation: "Publish /robots.txt declaring crawl rules and Sitemap location.",
      evidenceRefId: discEvId
    });
  }
  if (!discMap.get("/sitemap.xml")?.exists) {
    discoverabilityScore -= 10;
    candidates.push({
      severity: "low",
      category: "discoverability",
      title: "No root /sitemap.xml discovered",
      detail: "Standard /sitemap.xml endpoint returned non-2xx or HTML fallback.",
      remediation: "Expose an XML sitemap and reference it inside /robots.txt.",
      evidenceRefId: discEvId
    });
  }
  const hasLlmsTxt = Boolean(discMap.get("/llms.txt")?.exists);
  const hasAgentManifest = Boolean(discMap.get("/agent-manifest.json")?.exists) || Boolean(discMap.get("/.well-known/x402")?.exists);
  if (!hasLlmsTxt) {
    discoverabilityScore -= ctx.mission.profile === "agentic_discoverability" ? 22 : 10;
    candidates.push({
      severity: ctx.mission.profile === "agentic_discoverability" ? "high" : "low",
      category: "discoverability",
      title: "Missing /llms.txt AI-agent index",
      detail: "Target does not publish an /llms.txt guide for autonomous LLM and coding agents.",
      remediation: "Publish a concise /llms.txt summarizing canonical docs, APIs, and usage policies.",
      evidenceRefId: discEvId
    });
  }
  if (ctx.mission.profile === "agentic_discoverability" && !hasAgentManifest) {
    discoverabilityScore -= 18;
    candidates.push({
      severity: "medium",
      category: "discoverability",
      title: "No machine-readable agent manifest (/.well-known/x402 or /agent-manifest.json)",
      detail: "Autonomous agents cannot discover structured capabilities or payment endpoints.",
      remediation: "Publish /.well-known/x402 or /agent-manifest.json with strict JSON Schema metadata.",
      evidenceRefId: discEvId
    });
  }
  if (inspector.dom) {
    if (!inspector.dom.title || !inspector.dom.metaDescription) {
      discoverabilityScore -= 12;
      candidates.push({
        severity: "medium",
        category: "discoverability",
        title: "Incomplete core SEO metadata (<title> or meta description)",
        detail: `Title present: ${Boolean(inspector.dom.title)}; Meta description present: ${Boolean(inspector.dom.metaDescription)}.`,
        remediation: "Provide unique, descriptive <title> (50-60 chars) and <meta name='description'> (120-155 chars).",
        evidenceRefId: domEvId
      });
    }
    if (inspector.dom.jsonLd.count === 0) {
      discoverabilityScore -= 8;
      candidates.push({
        severity: "low",
        category: "discoverability",
        title: "No JSON-LD structured data blocks found",
        detail: "Page HTML does not embed schema.org JSON-LD for rich entity extraction.",
        remediation: "Add JSON-LD (Organization, WebSite, SoftwareApplication, or Product) in <head>.",
        evidenceRefId: domEvId
      });
    } else if (inspector.dom.jsonLd.invalidBlocks > 0) {
      discoverabilityScore -= 10;
      candidates.push({
        severity: "medium",
        category: "discoverability",
        title: `Malformed JSON-LD structured data (${inspector.dom.jsonLd.invalidBlocks} block(s))`,
        detail: "At least one <script type='application/ld+json'> failed strict JSON parsing.",
        remediation: "Fix JSON syntax errors in embedded JSON-LD blocks and validate in CI.",
        evidenceRefId: domEvId
      });
    }
    if (inspector.dom.a11yBasics.imgMissingAlt > 0) {
      discoverabilityScore -= 8;
      candidates.push({
        severity: "medium",
        category: "accessibility",
        title: `${inspector.dom.a11yBasics.imgMissingAlt} of ${inspector.dom.a11yBasics.imgTotal} <img> elements missing alt text`,
        detail: "Images lacking alt attributes degrade screen-reader accessibility and semantic indexing.",
        remediation: "Add descriptive alt text to content images and empty alt='' to purely decorative images.",
        evidenceRefId: domEvId
      });
    }
  }
  let resilienceScore = 100;
  if (!inspector.schemaValidation.valid) {
    resilienceScore -= 30;
    candidates.push({
      severity: "high",
      category: "resilience",
      title: "Inspector payload failed JSON Schema verification",
      detail: inspector.schemaValidation.errors.map((e) => `${e.path}: ${e.message}`).join("; "),
      remediation: "Resolve structural schema mismatches before downstream agent consumption.",
      evidenceRefId: inspector.schemaEvidenceRefId
    });
  }
  if (inspector.usedFallbackBranch) {
    resilienceScore -= 12;
    candidates.push({
      severity: "medium",
      category: "resilience",
      title: "Circuit Breaker tripped OPEN \u2014 recovered via graceful fallback branch",
      detail: "Repeated probe failures tripped the per-host circuit breaker; InspectorAgent preserved audit continuity via header-only fallback.",
      remediation: "Investigate upstream timeouts/5xx spikes and keep circuit-breaker fallback paths covered by chaos tests.",
      evidenceRefId: inspector.schemaEvidenceRefId
    });
  } else if (inspector.repairedFromSchemaDrift) {
    candidates.push({
      severity: "info",
      category: "resilience",
      title: "Schema drift detected & self-repaired automatically",
      detail: "Deterministic JSON Schema gate caught malformed payload fields and repaired output before Auditor approval.",
      remediation: "Maintain strict JSON Schema contracts between every agent handoff boundary.",
      evidenceRefId: inspector.schemaEvidenceRefId
    });
  } else if (ctx.resilienceEvents.some((e) => e.type === "retry")) {
    candidates.push({
      severity: "info",
      category: "resilience",
      title: "Transient upstream failure self-healed via exponential backoff retry",
      detail: "InspectorAgent recovered from a transient 503 failure without breaking the DAG pipeline or evidence chain.",
      remediation: "Keep bounded retry budgets and jittered backoff configured for all network tools.",
      evidenceRefId: inspector.schemaEvidenceRefId
    });
  }
  const { verified: verifiedFindings, rejectedCount: rejectedUncitedClaims } = verifyAndGroundFindings(candidates, ctx.evidenceChain);
  const sevOrder = {
    critical: 0,
    high: 1,
    medium: 2,
    low: 3,
    info: 4
  };
  verifiedFindings.sort((a, b) => sevOrder[a.severity] - sevOrder[b.severity]);
  const preAuditIntegrity = await verifyTraceIntegrity({
    evidenceChain: ctx.evidenceChain,
    traceDigest: ctx.lastHash
  });
  if (!preAuditIntegrity.valid) {
    resilienceScore -= 40;
  }
  const security = clampScore(securityScore);
  const performance = clampScore(performanceScore);
  const discoverability = clampScore(discoverabilityScore);
  const resilience = clampScore(resilienceScore);
  const overall = clampScore(
    security * 0.32 + performance * 0.23 + discoverability * 0.25 + resilience * 0.2
  );
  const scores = {
    overall,
    grade: scoreToGrade(overall),
    security,
    performance,
    discoverability,
    resilience
  };
  const guardrailBlocks = ctx.guardrails.filter((g) => g.verdict === "BLOCK").length;
  const guardrailWarnings = ctx.guardrails.filter((g) => g.verdict === "WARN").length;
  const policyViolations = ctx.guardrails.filter((g) => g.verdict === "BLOCK").map((g) => `${g.rule}: ${g.reason}`);
  const resilienceStatus = inspector.usedFallbackBranch ? "degraded_recovered" : ctx.resilienceEvents.length > 0 ? "self_healed" : "nominal";
  const auditLatency = Math.max(1, Date.now() - start);
  const { artifact } = await recordStepEvidence(ctx, {
    agentId: node.id,
    agentRole: node.role,
    toolName: "evidence_hash",
    target: ctx.mission.missionId,
    inputSummary: {
      auditedSteps: ctx.evidenceChain.length,
      candidateFindings: candidates.length
    },
    outputSummary: {
      preAuditIntegrityValid: preAuditIntegrity.valid,
      overallScore: scores.overall,
      grade: scores.grade,
      validatedFindings: verifiedFindings.length,
      rejectedUncitedClaims
    },
    evidencePayload: {
      scores,
      preAuditIntegrityValid: preAuditIntegrity.valid,
      guardrailBlocks,
      guardrailWarnings,
      rejectedUncitedClaims,
      resilienceStatus
    },
    status: "ok",
    attemptCount: 1,
    latencyMs: auditLatency,
    guardrailDecision: {
      allowed: true,
      verdict: preAuditIntegrity.valid ? "ALLOW" : "BLOCK",
      rule: preAuditIntegrity.valid ? "AUDIT_CHAIN_VERIFIED" : "AUDIT_CHAIN_BROKEN",
      reason: `Verified ${preAuditIntegrity.verifiedSteps}/${preAuditIntegrity.totalSteps} SHA-256 chain links; ${verifiedFindings.length} cited findings approved, ${rejectedUncitedClaims} uncited claims rejected`,
      checkedAt: (/* @__PURE__ */ new Date()).toISOString()
    }
  });
  node.evidenceRefIds.push(artifact.evidenceRefId);
  node.completedAt = (/* @__PURE__ */ new Date()).toISOString();
  node.latencyMs = Math.max(1, Date.now() - start);
  node.guardrailVerdict = preAuditIntegrity.valid ? "ALLOW" : "BLOCK";
  node.status = "succeeded";
  node.outputSummary = `SHA-256 chain verified (${ctx.evidenceChain.length} links), grade ${scores.grade} (${scores.overall}/100), ${verifiedFindings.length} cited findings`;
  const auditorSummary = {
    integrityValid: preAuditIntegrity.valid,
    verifiedChainLength: ctx.evidenceChain.length,
    recomputedDigest: ctx.lastHash,
    guardrailBlocks,
    guardrailWarnings,
    policyViolations,
    rejectedUncitedClaims,
    validatedFindingsCount: verifiedFindings.length,
    resilienceStatus
  };
  return { scores, findings: verifiedFindings, auditorSummary };
}
async function runSynthesizerAgent(ctx, plan, node, scores, findings, detectedStack, auditor) {
  const start = Date.now();
  node.status = "running";
  node.startedAt = new Date(start).toISOString();
  const criticalOrHigh = findings.filter(
    (f) => f.severity === "critical" || f.severity === "high"
  ).length;
  const stackLabel = detectedStack.length > 0 ? detectedStack.join(", ") : "Standard Web Stack";
  const resilienceNote = auditor.resilienceStatus === "degraded_recovered" ? "Resilience fallback activated cleanly after circuit-breaker trip." : auditor.resilienceStatus === "self_healed" ? "Pipeline demonstrated live self-healing/guardrail containment with zero unhandled crashes." : "All 5 DAG stages completed nominally under strict SSRF and budget guardrails.";
  const executiveSummary = `VeriSwarm audited ${plan.normalizedTargetUrl} under "${MISSION_PROFILES[ctx.mission.profile].name}" and assigned Grade ${scores.grade} (${scores.overall}/100: Security ${scores.security}, Performance ${scores.performance}, Discoverability ${scores.discoverability}, Resilience ${scores.resilience}). Detected stack: ${stackLabel}. Identified ${findings.length} evidence-backed finding(s) (${criticalOrHigh} critical/high), anchored to a ${ctx.evidenceChain.length}-step SHA-256 hash chain. ${resilienceNote}`;
  const remediationChecklist = findings.filter((f) => f.severity !== "info").slice(0, 8).map((f, idx) => ({
    priority: idx + 1,
    action: `[${f.severity.toUpperCase()}] ${f.remediation}`,
    category: f.category,
    evidenceRefId: f.evidenceRefId
  }));
  let byokEnhancement;
  if (ctx.mission.byok && ctx.mission.byok.apiKey.trim().length > 0) {
    const byok = ctx.mission.byok;
    const rawBase = (byok.baseUrl?.trim() || "https://api.openai.com/v1").replace(/\/+$/, "");
    const endpoint = rawBase.endsWith("/chat/completions") ? rawBase : `${rawBase}/chat/completions`;
    const model = byok.model?.trim() || "gpt-4o-mini";
    const maxTokens = Math.min(byok.maxTokens ?? 700, ctx.mission.budgets.maxByokTokens);
    const estCost = Number((maxTokens / 1e6 * 0.6).toFixed(6));
    const endpointGuardrail = validateTargetUrl(endpoint);
    const budgetGuardrail = ctx.budgets.checkByokBudget(maxTokens, estCost);
    let endpointHost = "unknown";
    try {
      endpointHost = new URL(endpoint).hostname;
    } catch {
      endpointHost = "invalid";
    }
    if (!endpointGuardrail.allowed || !budgetGuardrail.allowed) {
      const blockedDecision = !endpointGuardrail.allowed ? endpointGuardrail : budgetGuardrail;
      byokEnhancement = {
        model,
        endpointHost,
        tokensUsed: 0,
        estimatedCostUsd: 0,
        patches: [],
        rejectedUncitedPatches: 0,
        error: blockedDecision.reason
      };
      await recordStepEvidence(ctx, {
        agentId: node.id,
        agentRole: node.role,
        toolName: "byok_llm_synthesize",
        target: endpointHost,
        inputSummary: { model, endpointHost, keyStored: false },
        outputSummary: { blocked: true, rule: blockedDecision.rule },
        evidencePayload: { model, endpointHost, blocked: true, reason: blockedDecision.reason },
        status: "blocked",
        attemptCount: 1,
        latencyMs: 1,
        guardrailDecision: blockedDecision,
        error: blockedDecision.reason
      });
    } else {
      const llmStart = Date.now();
      const validIds = new Set(ctx.evidenceChain.map((e) => e.evidenceRefId));
      const groundedContext = findings.slice(0, 6).map((f) => ({
        title: f.title,
        severity: f.severity,
        remediation: f.remediation,
        evidenceRefId: f.evidenceRefId
      }));
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 1e4);
      try {
        const res = await ctx.fetchFn(endpoint, {
          method: "POST",
          signal: controller.signal,
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${byok.apiKey}`
          },
          body: JSON.stringify({
            model,
            max_tokens: maxTokens,
            temperature: 0.2,
            response_format: { type: "json_object" },
            messages: [
              {
                role: "system",
                content: `You are VeriSwarm's remediation patch synthesizer. Output strict JSON: {"patches":[{"title":string,"patch":string,"evidenceRefId":string}]}. Every patch MUST cite an exact evidenceRefId from the input findings; never invent facts or IDs.`
              },
              {
                role: "user",
                content: JSON.stringify({
                  targetUrl: plan.normalizedTargetUrl,
                  detectedStack,
                  scores,
                  findings: groundedContext
                })
              }
            ]
          })
        });
        const llmLatency = Math.max(1, Date.now() - llmStart);
        if (!res.ok) {
          throw new HttpStatusError(res.status, `BYOK LLM endpoint returned HTTP ${res.status}`);
        }
        const data = await res.json();
        const tokensUsed = data.usage?.total_tokens ?? Math.round(maxTokens * 0.5);
        const actualCost = Number((tokensUsed / 1e6 * 0.6).toFixed(6));
        ctx.budgets.consumeByok(tokensUsed, actualCost);
        const content = data.choices?.[0]?.message?.content ?? "{}";
        const parsed = JSON.parse(content);
        const rawPatches = Array.isArray(parsed.patches) ? parsed.patches : [];
        const verifiedPatches = [];
        let rejectedUncitedPatches = 0;
        for (const p of rawPatches) {
          if (typeof p.title === "string" && typeof p.patch === "string" && typeof p.evidenceRefId === "string" && validIds.has(p.evidenceRefId)) {
            verifiedPatches.push({
              title: p.title.slice(0, 140),
              patch: p.patch.slice(0, 1200),
              evidenceRefId: p.evidenceRefId
            });
          } else {
            rejectedUncitedPatches++;
          }
        }
        byokEnhancement = {
          model,
          endpointHost,
          tokensUsed,
          estimatedCostUsd: actualCost,
          patches: verifiedPatches,
          rejectedUncitedPatches
        };
        const { artifact } = await recordStepEvidence(ctx, {
          agentId: node.id,
          agentRole: node.role,
          toolName: "byok_llm_synthesize",
          target: endpointHost,
          inputSummary: { model, endpointHost, maxTokens, keyStored: false },
          outputSummary: {
            tokensUsed,
            verifiedPatches: verifiedPatches.length,
            rejectedUncitedPatches
          },
          evidencePayload: {
            model,
            endpointHost,
            tokensUsed,
            estimatedCostUsd: actualCost,
            verifiedPatchesCount: verifiedPatches.length,
            rejectedUncitedPatches
          },
          status: "ok",
          attemptCount: 1,
          latencyMs: llmLatency,
          guardrailDecision: {
            allowed: true,
            verdict: "ALLOW",
            rule: "BYOK_GROUNDED_OK",
            reason: `BYOK synthesis grounded (${verifiedPatches.length} verified patches, ${rejectedUncitedPatches} uncited rejected; zero key storage)`,
            target: endpointHost,
            checkedAt: (/* @__PURE__ */ new Date()).toISOString()
          }
        });
        node.evidenceRefIds.push(artifact.evidenceRefId);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        byokEnhancement = {
          model,
          endpointHost,
          tokensUsed: 0,
          estimatedCostUsd: 0,
          patches: [],
          rejectedUncitedPatches: 0,
          error: `BYOK call failed cleanly (fell back to deterministic report): ${msg}`
        };
        const { artifact } = await recordStepEvidence(ctx, {
          agentId: node.id,
          agentRole: node.role,
          toolName: "byok_llm_synthesize",
          target: endpointHost,
          inputSummary: { model, endpointHost, keyStored: false },
          outputSummary: { fallbackToDeterministic: true, error: msg },
          evidencePayload: { model, endpointHost, fallbackToDeterministic: true, error: msg },
          status: "fallback_ok",
          attemptCount: 1,
          latencyMs: Math.max(1, Date.now() - llmStart),
          guardrailDecision: {
            allowed: true,
            verdict: "WARN",
            rule: "BYOK_FALLBACK_DETERMINISTIC",
            reason: `BYOK failed (${msg.slice(0, 80)}); preserved deterministic report`,
            target: endpointHost,
            checkedAt: (/* @__PURE__ */ new Date()).toISOString()
          },
          error: msg
        });
        node.evidenceRefIds.push(artifact.evidenceRefId);
      } finally {
        clearTimeout(timer);
      }
    }
  }
  const synthLatency = Math.max(1, Date.now() - start);
  const { artifact: sealArtifact } = await recordStepEvidence(ctx, {
    agentId: node.id,
    agentRole: node.role,
    toolName: "evidence_hash",
    target: plan.normalizedTargetUrl,
    inputSummary: {
      findingsCount: findings.length,
      checklistCount: remediationChecklist.length,
      byokMode: Boolean(byokEnhancement && !byokEnhancement.error)
    },
    outputSummary: {
      grade: scores.grade,
      overall: scores.overall,
      sealed: true
    },
    evidencePayload: {
      executiveSummary,
      remediationChecklistCount: remediationChecklist.length,
      overallScore: scores.overall,
      grade: scores.grade
    },
    status: "ok",
    attemptCount: 1,
    latencyMs: synthLatency,
    guardrailDecision: {
      allowed: true,
      verdict: "ALLOW",
      rule: "REPORT_SEALED_OK",
      reason: "Sealed final citation-grounded report into SHA-256 trace chain",
      checkedAt: (/* @__PURE__ */ new Date()).toISOString()
    }
  });
  node.evidenceRefIds.push(sealArtifact.evidenceRefId);
  node.completedAt = (/* @__PURE__ */ new Date()).toISOString();
  node.latencyMs = Math.max(1, Date.now() - start);
  node.guardrailVerdict = "ALLOW";
  node.status = "succeeded";
  node.outputSummary = `Sealed citation-grounded report (${remediationChecklist.length} actions${byokEnhancement && !byokEnhancement.error ? ` + ${byokEnhancement.patches.length} BYOK patches` : ""})`;
  return { executiveSummary, remediationChecklist, byokEnhancement };
}

// src/orchestrator.ts
function resolveProfile(profile) {
  if (profile && profile in MISSION_PROFILES) {
    return profile;
  }
  return "production_readiness";
}
function resolveFaultMode(mode) {
  const valid = [
    "none",
    "http_503",
    "timeout",
    "schema_drift",
    "ssrf_attack"
  ];
  return mode && valid.includes(mode) ? mode : "none";
}
function mergeBudgets(profile, override) {
  const base = MISSION_PROFILES[profile].defaultBudgets ?? DEFAULT_BUDGETS;
  return {
    maxSteps: Math.max(4, Math.min(30, override?.maxSteps ?? base.maxSteps)),
    maxTotalLatencyMs: Math.max(
      2e3,
      Math.min(45e3, override?.maxTotalLatencyMs ?? base.maxTotalLatencyMs)
    ),
    perToolTimeoutMs: Math.max(
      500,
      Math.min(15e3, override?.perToolTimeoutMs ?? base.perToolTimeoutMs)
    ),
    maxRetries: Math.max(0, Math.min(4, override?.maxRetries ?? base.maxRetries)),
    maxByokTokens: Math.max(100, Math.min(4e3, override?.maxByokTokens ?? base.maxByokTokens)),
    maxByokCostUsd: Math.max(1e-3, Math.min(1, override?.maxByokCostUsd ?? base.maxByokCostUsd))
  };
}
async function runVerificationMission(input, options = {}) {
  const startedAtMs = Date.now();
  const startedAt = new Date(startedAtMs).toISOString();
  const profile = resolveProfile(input.profile);
  const simulateFailure = resolveFaultMode(input.simulateFailure);
  const budgets = mergeBudgets(profile, input.budgets);
  const mission = {
    missionId: `ms-${crypto.randomUUID().slice(0, 12)}`,
    targetUrl: String(input.targetUrl ?? "").trim(),
    profile,
    customPolicy: input.customPolicy?.trim() || void 0,
    simulateFailure,
    budgets,
    byok: input.byok?.apiKey ? input.byok : void 0,
    requestedAt: startedAt
  };
  const ctx = {
    mission,
    fetchFn: options.fetchFn ?? fetch,
    budgets: new BudgetTracker(budgets),
    circuitBreakers: new CircuitBreakerRegistry(2, 15e3),
    toolCalls: [],
    guardrails: [],
    evidenceChain: [],
    resilienceEvents: [],
    lastHash: GENESIS_HASH,
    deterministicTiming: options.deterministicTiming ?? false
  };
  const { plan, initialGuardrail } = await runPlannerAgent(ctx);
  const nodeById = new Map(plan.nodes.map((n) => [n.id, n]));
  const scoutNode = nodeById.get("node-scout");
  const inspectorNode = nodeById.get("node-inspector");
  const auditorNode = nodeById.get("node-auditor");
  const synthesizerNode = nodeById.get("node-synthesizer");
  if (!initialGuardrail.allowed) {
    scoutNode.status = "skipped";
    scoutNode.outputSummary = "Skipped: Planner SSRF guardrail blocked target URL";
    inspectorNode.status = "skipped";
    inspectorNode.outputSummary = "Skipped: upstream target blocked";
    auditorNode.status = "succeeded";
    auditorNode.guardrailVerdict = "BLOCK";
    auditorNode.completedAt = (/* @__PURE__ */ new Date()).toISOString();
    auditorNode.latencyMs = 1;
    auditorNode.outputSummary = `Confirmed policy block (${initialGuardrail.rule}); zero outbound egress executed`;
    synthesizerNode.status = "succeeded";
    synthesizerNode.guardrailVerdict = "BLOCK";
    synthesizerNode.completedAt = (/* @__PURE__ */ new Date()).toISOString();
    synthesizerNode.latencyMs = 1;
    synthesizerNode.outputSummary = "Emitted blocked-mission security report";
    const completedAt2 = (/* @__PURE__ */ new Date()).toISOString();
    const totalLatencyMs2 = Math.max(1, Date.now() - startedAtMs);
    const trace2 = buildExecutionTrace(ctx, plan, startedAt, completedAt2, totalLatencyMs2);
    const integrity = await verifyTraceIntegrity(trace2);
    const ev0 = trace2.evidenceChain[0];
    return {
      missionId: mission.missionId,
      targetUrl: mission.targetUrl,
      profile,
      generatedAt: completedAt2,
      mode: "deterministic",
      scores: {
        overall: 0,
        grade: "F",
        security: 0,
        performance: 0,
        discoverability: 0,
        resilience: 100
      },
      executiveSummary: `Mission blocked before network egress by VeriSwarm SSRF Guardrail (${initialGuardrail.rule}): ${initialGuardrail.reason}. Cryptographic audit trail recorded with zero private-network exposure.`,
      detectedStack: [],
      findings: [
        {
          id: "fnd-01",
          severity: "critical",
          category: "security",
          title: `Target URL blocked by SSRF policy (${initialGuardrail.rule})`,
          detail: initialGuardrail.reason,
          remediation: "Provide a public HTTP/HTTPS domain. Private IPv4/IPv6 ranges, localhost, internal TLDs, and cloud metadata IPs are strictly blocked.",
          evidenceRefId: ev0.evidenceRefId,
          evidenceSha256: ev0.entryHash,
          verified: true
        }
      ],
      remediationChecklist: [
        {
          priority: 1,
          action: "Supply a publicly routable HTTPS URL to run a live verification mission.",
          category: "security",
          evidenceRefId: ev0.evidenceRefId
        }
      ],
      auditor: {
        integrityValid: integrity.valid,
        verifiedChainLength: trace2.evidenceChain.length,
        recomputedDigest: integrity.recomputedDigest,
        guardrailBlocks: 1,
        guardrailWarnings: 0,
        policyViolations: [`${initialGuardrail.rule}: ${initialGuardrail.reason}`],
        rejectedUncitedClaims: 0,
        validatedFindingsCount: 1,
        resilienceStatus: "blocked"
      },
      trace: trace2
    };
  }
  const scoutResult = await runScoutAgent(ctx, plan, scoutNode);
  const inspectorResult = await runInspectorAgent(ctx, plan, inspectorNode, scoutResult);
  const { scores, findings, auditorSummary } = await runGuardrailAuditorAgent(
    ctx,
    auditorNode,
    scoutResult,
    inspectorResult,
    options.injectCandidateFindings
  );
  const { executiveSummary, remediationChecklist, byokEnhancement } = await runSynthesizerAgent(
    ctx,
    plan,
    synthesizerNode,
    scores,
    findings,
    scoutResult.detectedStack,
    auditorSummary
  );
  const completedAt = (/* @__PURE__ */ new Date()).toISOString();
  const totalLatencyMs = Math.max(1, Date.now() - startedAtMs);
  const trace = buildExecutionTrace(ctx, plan, startedAt, completedAt, totalLatencyMs);
  const finalIntegrity = await verifyTraceIntegrity(trace);
  const finalAuditor = {
    ...auditorSummary,
    integrityValid: finalIntegrity.valid,
    verifiedChainLength: finalIntegrity.verifiedSteps,
    recomputedDigest: finalIntegrity.recomputedDigest
  };
  return {
    missionId: mission.missionId,
    targetUrl: plan.normalizedTargetUrl,
    profile,
    generatedAt: completedAt,
    mode: byokEnhancement && !byokEnhancement.error ? "deterministic+byok" : "deterministic",
    scores,
    executiveSummary,
    detectedStack: scoutResult.detectedStack,
    findings,
    remediationChecklist,
    auditor: finalAuditor,
    byokEnhancement,
    trace
  };
}
function buildExecutionTrace(ctx, plan, startedAt, completedAt, totalLatencyMs) {
  const sanitizedMission = {
    missionId: ctx.mission.missionId,
    targetUrl: ctx.mission.targetUrl,
    profile: ctx.mission.profile,
    customPolicy: ctx.mission.customPolicy,
    simulateFailure: ctx.mission.simulateFailure,
    budgets: ctx.mission.budgets,
    requestedAt: ctx.mission.requestedAt,
    byokEnabled: Boolean(ctx.mission.byok?.apiKey),
    byokModel: ctx.mission.byok?.apiKey ? ctx.mission.byok.model || "gpt-4o-mini" : void 0
  };
  return {
    schemaVersion: "1.0.0",
    missionId: ctx.mission.missionId,
    mission: sanitizedMission,
    dag: plan,
    toolCalls: ctx.toolCalls,
    guardrails: ctx.guardrails,
    circuitBreakers: ctx.circuitBreakers.snapshots(),
    evidenceChain: ctx.evidenceChain,
    genesisHash: GENESIS_HASH,
    traceDigest: ctx.lastHash,
    budgetUsage: ctx.budgets.snapshot(),
    startedAt,
    completedAt,
    totalLatencyMs,
    resilienceEvents: ctx.resilienceEvents
  };
}

// src/replay.ts
function extractTrace(input) {
  if ("trace" in input && input.trace && Array.isArray(input.trace.evidenceChain)) {
    return input.trace;
  }
  return input;
}
function getPrimaryHttpProbe(trace) {
  const art = trace.evidenceChain.find(
    (e) => e.toolName === "http_probe" && typeof e.payload["statusCode"] === "number" && "securityHeaders" in e.payload
  );
  return art ? art.payload : null;
}
function getDiscoveryMap(trace) {
  const map = /* @__PURE__ */ new Map();
  for (const ev of trace.evidenceChain) {
    if (ev.toolName !== "discovery_probe") continue;
    const payload = ev.payload;
    if (!Array.isArray(payload.results)) continue;
    for (const r of payload.results) {
      map.set(r.path, { exists: r.exists, statusCode: r.statusCode });
    }
  }
  return map;
}
function getSchemaErrorCount(trace) {
  let total = 0;
  for (const ev of trace.evidenceChain) {
    if (ev.toolName !== "schema_validate") continue;
    const direct = ev.payload;
    if (Array.isArray(direct.errors)) {
      total += direct.errors.length;
    } else if (ev.payload["validation"] && typeof ev.payload["validation"] === "object" && Array.isArray(ev.payload["validation"].errors)) {
      total += ev.payload["validation"].errors.length;
    }
  }
  return total;
}
async function diffTraces(baselineInput, candidateInput) {
  const baseline = extractTrace(baselineInput);
  const candidate = extractTrace(candidateInput);
  const [baseIntegrity, candIntegrity] = await Promise.all([
    verifyTraceIntegrity(baseline),
    verifyTraceIntegrity(candidate)
  ]);
  const baseHttp = getPrimaryHttpProbe(baseline);
  const candHttp = getPrimaryHttpProbe(candidate);
  const regressions = [];
  const improvements = [];
  if (!baseIntegrity.valid) {
    regressions.push({
      severity: "critical",
      area: "integrity",
      message: `Baseline trace cryptographic SHA-256 chain is INVALID (${baseIntegrity.errors[0] ?? "hash mismatch"})`
    });
  }
  if (!candIntegrity.valid) {
    regressions.push({
      severity: "critical",
      area: "integrity",
      message: `Candidate trace cryptographic SHA-256 chain is INVALID (${candIntegrity.errors[0] ?? "hash mismatch"})`
    });
  }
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
        message: `HTTP status regressed from ${baseStatus} to ${candStatus ?? "unreachable"}`
      });
    } else if (!baseOk && candOk) {
      improvements.push({
        area: "availability",
        message: `HTTP status recovered from ${baseStatus ?? "unreachable"} to ${candStatus}`
      });
    }
  }
  const baselineTtfbMs = baseHttp?.ttfbMs ?? null;
  const candidateTtfbMs = candHttp?.ttfbMs ?? null;
  const ttfbDeltaMs = baselineTtfbMs !== null && candidateTtfbMs !== null ? candidateTtfbMs - baselineTtfbMs : null;
  const totalDeltaMs = candidate.totalLatencyMs - baseline.totalLatencyMs;
  const totalDeltaPct = baseline.totalLatencyMs > 0 ? Number((totalDeltaMs / baseline.totalLatencyMs * 100).toFixed(1)) : null;
  if (ttfbDeltaMs !== null && ttfbDeltaMs >= 200) {
    regressions.push({
      severity: ttfbDeltaMs >= 500 ? "high" : "medium",
      area: "performance",
      message: `TTFB regressed by +${ttfbDeltaMs}ms (${baselineTtfbMs}ms -> ${candidateTtfbMs}ms)`
    });
  } else if (ttfbDeltaMs !== null && ttfbDeltaMs <= -150) {
    improvements.push({
      area: "performance",
      message: `TTFB improved by ${Math.abs(ttfbDeltaMs)}ms (${baselineTtfbMs}ms -> ${candidateTtfbMs}ms)`
    });
  }
  const baseHeaders = new Set(Object.keys(baseHttp?.securityHeaders.present ?? {}));
  const candHeaders = new Set(Object.keys(candHttp?.securityHeaders.present ?? {}));
  const dropped = [...baseHeaders].filter((h) => !candHeaders.has(h)).sort();
  const added = [...candHeaders].filter((h) => !baseHeaders.has(h)).sort();
  const unchanged = [...baseHeaders].filter((h) => candHeaders.has(h)).sort();
  for (const h of dropped) {
    regressions.push({
      severity: h === "content-security-policy" || h === "strict-transport-security" ? "high" : "medium",
      area: "security_headers",
      message: `Security header dropped: "${h}" was present in baseline but missing in candidate`
    });
  }
  for (const h of added) {
    improvements.push({
      area: "security_headers",
      message: `Security header added: "${h}"`
    });
  }
  const baseDisc = getDiscoveryMap(baseline);
  const candDisc = getDiscoveryMap(candidate);
  const allPaths = [.../* @__PURE__ */ new Set([...baseDisc.keys(), ...candDisc.keys()])].sort();
  const lost = [];
  const gained = [];
  const statusChangedEndpoints = [];
  for (const p of allPaths) {
    const b = baseDisc.get(p);
    const c = candDisc.get(p);
    if (b?.exists && !c?.exists) {
      lost.push(p);
      regressions.push({
        severity: "medium",
        area: "discoverability",
        message: `Machine-readable endpoint lost: ${p} (was HTTP ${b.statusCode}, now ${c?.statusCode ?? "absent"})`
      });
    } else if (!b?.exists && c?.exists) {
      gained.push(p);
      improvements.push({
        area: "discoverability",
        message: `Machine-readable endpoint published: ${p} (HTTP ${c.statusCode})`
      });
    }
    if (b && c && b.statusCode !== c.statusCode) {
      statusChangedEndpoints.push({ path: p, from: b.statusCode, to: c.statusCode });
    }
  }
  const baselineErrors = getSchemaErrorCount(baseline);
  const candidateErrors = getSchemaErrorCount(candidate);
  const schemaDelta = candidateErrors - baselineErrors;
  if (schemaDelta > 0) {
    regressions.push({
      severity: "high",
      area: "schema",
      message: `Schema drift increased by +${schemaDelta} error(s) (${baselineErrors} -> ${candidateErrors})`
    });
  } else if (schemaDelta < 0) {
    improvements.push({
      area: "schema",
      message: `Schema validation errors decreased (${baselineErrors} -> ${candidateErrors})`
    });
  }
  const baselineBlocks = baseline.guardrails.filter((g) => g.verdict === "BLOCK").length;
  const candidateBlocks = candidate.guardrails.filter((g) => g.verdict === "BLOCK").length;
  let summary = "unchanged";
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
      candidateValid: candIntegrity.valid
    },
    latencyDelta: {
      baselineTtfbMs,
      candidateTtfbMs,
      ttfbDeltaMs,
      baselineTotalMs: baseline.totalLatencyMs,
      candidateTotalMs: candidate.totalLatencyMs,
      totalDeltaMs,
      totalDeltaPct
    },
    statusCodeChange: {
      baseline: baseStatus,
      candidate: candStatus,
      changed: statusChanged
    },
    securityHeaderDiff: {
      dropped,
      added,
      unchanged
    },
    discoveryEndpointDiff: {
      lost,
      gained,
      statusChanged: statusChangedEndpoints
    },
    schemaDriftDiff: {
      baselineErrors,
      candidateErrors,
      delta: schemaDelta
    },
    resilienceDelta: {
      baselineEvents: baseline.resilienceEvents.length,
      candidateEvents: candidate.resilienceEvents.length,
      baselineBlocks,
      candidateBlocks
    },
    regressions,
    improvements
  };
}

// src/ui.ts
function renderMissionControlHtml() {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>VeriSwarm \u2014 Autonomous Multi-Agent Web Verification &amp; Cryptographic Evidence Orchestrator</title>
  <meta name="description" content="Edge-native 5-agent DAG orchestrator for live web security, performance, and agentic discoverability auditing with SSRF guardrails, circuit-breaker self-healing, and SHA-256 hash-chained evidence." />
  <meta property="og:title" content="VeriSwarm \u2014 Autonomous Multi-Agent Verification Orchestrator" />
  <meta property="og:description" content="Real 5-agent DAG execution at the Cloudflare Edge with SSRF defense, circuit breakers, fault injection, and tamper-evident SHA-256 audit traces." />
  <meta property="og:type" content="website" />
  <link rel="canonical" href="https://veriswarm.usesitemirror.com/" />
  <script type="application/ld+json">
  {
    "@context": "https://schema.org",
    "@type": "SoftwareApplication",
    "name": "VeriSwarm",
    "applicationCategory": "DeveloperApplication",
    "operatingSystem": "Cloudflare Workers / Web",
    "description": "Autonomous 5-agent web verification and tamper-evident SHA-256 evidence orchestrator."
  }
  </script>
  <style>
    :root {
      --bg: #070b14;
      --bg-elev: #0d1424;
      --bg-card: #111a2e;
      --bg-input: #0a101e;
      --border: #1e2d4d;
      --border-hi: #2f4676;
      --text: #e6edf8;
      --text-dim: #8da0c2;
      --accent: #38bdf8;
      --accent-2: #818cf8;
      --ok: #22c55e;
      --warn: #f59e0b;
      --bad: #ef4444;
      --purple: #c084fc;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
      --sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
    }
    * { box-sizing: border-box; }
    html, body {
      margin: 0;
      padding: 0;
      background: radial-gradient(circle at 12% 0%, #101c38 0%, var(--bg) 52%);
      color: var(--text);
      font-family: var(--sans);
      min-height: 100vh;
      line-height: 1.48;
    }
    a { color: var(--accent); text-decoration: none; }
    a:hover { text-decoration: underline; }
    .skip-link {
      position: absolute; left: -9999px; top: 0;
    }
    .skip-link:focus {
      left: 12px; top: 12px; background: var(--accent); color: #04101f;
      padding: 6px 12px; border-radius: 6px; z-index: 999; font-weight: 700;
    }
    header.topbar {
      border-bottom: 1px solid var(--border);
      background: rgba(7, 11, 20, 0.85);
      backdrop-filter: blur(10px);
      position: sticky; top: 0; z-index: 30;
    }
    .topbar-inner {
      max-width: 1320px; margin: 0 auto; padding: 14px 20px;
      display: flex; align-items: center; justify-content: space-between; gap: 16px; flex-wrap: wrap;
    }
    .brand { display: flex; align-items: center; gap: 12px; }
    .logo-badge {
      width: 38px; height: 38px; border-radius: 10px;
      background: linear-gradient(135deg, #0ea5e9, #6366f1);
      display: grid; place-items: center; font-weight: 800; font-size: 16px; color: #fff;
      box-shadow: 0 0 24px rgba(56, 189, 248, 0.3);
    }
    .brand h1 { margin: 0; font-size: 18px; letter-spacing: -0.02em; }
    .brand p { margin: 0; font-size: 12px; color: var(--text-dim); }
    .top-badges { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
    .pill {
      display: inline-flex; align-items: center; gap: 6px;
      padding: 4px 10px; border-radius: 999px; font-size: 11px; font-weight: 600;
      border: 1px solid var(--border-hi); background: rgba(17, 26, 46, 0.9); color: var(--text-dim);
      font-family: var(--mono);
    }
    .pill.live { border-color: rgba(34, 197, 94, 0.5); color: #86efac; }
    .dot { width: 7px; height: 7px; border-radius: 50%; background: var(--ok); display: inline-block; }

    main { max-width: 1320px; margin: 0 auto; padding: 20px; display: grid; gap: 18px; }
    .card {
      background: linear-gradient(180deg, rgba(17, 26, 46, 0.95), rgba(11, 18, 33, 0.96));
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 18px;
      box-shadow: 0 10px 30px rgba(0, 0, 0, 0.28);
    }
    .card-header {
      display: flex; align-items: center; justify-content: space-between; gap: 12px;
      margin-bottom: 14px; flex-wrap: wrap;
    }
    .card-title {
      margin: 0; font-size: 14px; font-weight: 700; text-transform: uppercase;
      letter-spacing: 0.06em; color: var(--accent);
    }
    .subtext { font-size: 12px; color: var(--text-dim); }

    .control-grid {
      display: grid; grid-template-columns: 2fr 1.2fr 1.3fr auto; gap: 12px; align-items: end;
    }
    @media (max-width: 980px) { .control-grid { grid-template-columns: 1fr 1fr; } }
    @media (max-width: 640px) { .control-grid { grid-template-columns: 1fr; } }

    label.field { display: flex; flex-direction: column; gap: 6px; font-size: 12px; color: var(--text-dim); font-weight: 600; }
    input[type="text"], input[type="url"], input[type="password"], input[type="number"], select {
      background: var(--bg-input); border: 1px solid var(--border-hi); border-radius: 9px;
      color: var(--text); padding: 10px 12px; font-size: 13px; font-family: var(--sans);
      outline: none; width: 100%;
    }
    input:focus, select:focus { border-color: var(--accent); box-shadow: 0 0 0 2px rgba(56, 189, 248, 0.2); }

    button {
      cursor: pointer; border: 1px solid var(--border-hi); border-radius: 9px;
      padding: 10px 16px; font-weight: 700; font-size: 13px; color: var(--text);
      background: #172542; transition: transform 0.08s ease, background 0.15s ease, border-color 0.15s ease;
    }
    button:hover { background: #1f325a; border-color: var(--accent); }
    button:active { transform: translateY(1px); }
    button:disabled { opacity: 0.55; cursor: not-allowed; }
    button.primary {
      background: linear-gradient(135deg, #0284c7, #4f46e5);
      border-color: #38bdf8; color: #fff; min-height: 40px;
      box-shadow: 0 4px 18px rgba(56, 189, 248, 0.25);
    }
    button.primary:hover { filter: brightness(1.08); }
    button.sm { padding: 6px 11px; font-size: 12px; border-radius: 7px; }
    button.danger { border-color: rgba(239, 68, 68, 0.55); background: rgba(127, 29, 29, 0.35); color: #fca5a5; }
    button.ok { border-color: rgba(34, 197, 94, 0.55); background: rgba(20, 83, 45, 0.35); color: #86efac; }

    .preset-row {
      display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-top: 12px;
    }
    .preset-chip {
      background: rgba(15, 23, 42, 0.9); border: 1px solid var(--border);
      color: var(--text-dim); padding: 4px 10px; border-radius: 999px; font-size: 12px; font-family: var(--mono);
    }
    .preset-chip:hover { color: #fff; border-color: var(--accent); }

    details.byok-box {
      margin-top: 14px; border: 1px dashed var(--border-hi); border-radius: 10px;
      padding: 10px 14px; background: rgba(8, 13, 25, 0.65);
    }
    details.byok-box summary {
      cursor: pointer; font-size: 12px; font-weight: 700; color: var(--text-dim);
      display: flex; align-items: center; gap: 8px; list-style: none;
    }
    .byok-grid {
      margin-top: 12px; display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px;
    }
    @media (max-width: 820px) { .byok-grid { grid-template-columns: 1fr 1fr; } }

    /* DAG Visualizer */
    .dag-flow {
      display: grid; grid-template-columns: repeat(5, 1fr); gap: 12px; position: relative;
    }
    @media (max-width: 1020px) { .dag-flow { grid-template-columns: 1fr; } }
    .dag-node {
      border: 1px solid var(--border); border-radius: 12px; padding: 13px;
      background: rgba(9, 15, 28, 0.92); position: relative;
      display: flex; flex-direction: column; gap: 7px;
      transition: border-color 0.25s ease, box-shadow 0.25s ease;
    }
    .dag-node.running { border-color: var(--accent); box-shadow: 0 0 20px rgba(56, 189, 248, 0.25); }
    .dag-node.succeeded { border-color: rgba(34, 197, 94, 0.65); }
    .dag-node.degraded_recovered { border-color: rgba(245, 158, 11, 0.8); box-shadow: 0 0 18px rgba(245, 158, 11, 0.18); }
    .dag-node.blocked { border-color: rgba(239, 68, 68, 0.8); box-shadow: 0 0 18px rgba(239, 68, 68, 0.18); }
    .dag-node-head { display: flex; justify-content: space-between; align-items: center; gap: 6px; }
    .dag-stage { font-size: 10px; font-family: var(--mono); color: var(--text-dim); text-transform: uppercase; }
    .dag-name { font-size: 14px; font-weight: 700; margin: 0; }
    .dag-summary { font-size: 12px; color: var(--text-dim); min-height: 34px; }
    .dag-metrics { display: flex; flex-wrap: wrap; gap: 5px; margin-top: auto; }

    .badge {
      display: inline-flex; align-items: center; padding: 2px 7px; border-radius: 6px;
      font-size: 10px; font-weight: 700; font-family: var(--mono); text-transform: uppercase;
      border: 1px solid var(--border-hi); background: #142038; color: var(--text-dim);
    }
    .badge.ok, .badge.succeeded, .badge.ALLOW, .badge.CLOSED {
      background: rgba(20, 83, 45, 0.42); border-color: rgba(34, 197, 94, 0.5); color: #86efac;
    }
    .badge.warn, .badge.degraded_recovered, .badge.WARN, .badge.HALF_OPEN, .badge.medium {
      background: rgba(120, 53, 15, 0.45); border-color: rgba(245, 158, 11, 0.55); color: #fcd34d;
    }
    .badge.bad, .badge.blocked, .badge.BLOCK, .badge.OPEN, .badge.critical, .badge.high {
      background: rgba(127, 29, 29, 0.45); border-color: rgba(239, 68, 68, 0.6); color: #fca5a5;
    }
    .badge.info, .badge.low, .badge.running {
      background: rgba(12, 74, 110, 0.45); border-color: rgba(56, 189, 248, 0.5); color: #7dd3fc;
    }

    /* Metrics & Scores */
    .split-grid { display: grid; grid-template-columns: 1.15fr 1.85fr; gap: 18px; }
    @media (max-width: 980px) { .split-grid { grid-template-columns: 1fr; } }

    .score-hero { display: flex; align-items: center; gap: 18px; margin-bottom: 14px; }
    .grade-orb {
      width: 76px; height: 76px; border-radius: 16px; display: grid; place-items: center;
      font-size: 28px; font-weight: 900; font-family: var(--mono);
      background: linear-gradient(135deg, rgba(56, 189, 248, 0.18), rgba(129, 140, 248, 0.25));
      border: 2px solid var(--accent); flex-shrink: 0;
    }
    .pillar-list { display: grid; gap: 10px; }
    .pillar-row { display: grid; gap: 4px; }
    .pillar-top { display: flex; justify-content: space-between; font-size: 12px; font-weight: 600; }
    .bar-track { height: 7px; border-radius: 99px; background: #0a1020; overflow: hidden; border: 1px solid var(--border); }
    .bar-fill { height: 100%; border-radius: 99px; background: linear-gradient(90deg, #0ea5e9, #22c55e); transition: width 0.4s ease; }

    .finding-list { display: grid; gap: 10px; max-height: 420px; overflow-y: auto; padding-right: 4px; }
    .finding-item {
      border: 1px solid var(--border); border-radius: 10px; padding: 11px 13px;
      background: rgba(9, 14, 26, 0.85); display: grid; gap: 5px;
    }
    .finding-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
    .finding-title { font-weight: 700; font-size: 13px; }
    .finding-remed { font-size: 12px; color: #a5f3fc; }
    .mono { font-family: var(--mono); font-size: 11px; }

    .trace-table-wrap { overflow-x: auto; }
    table.trace-table {
      width: 100%; border-collapse: collapse; font-size: 12px;
    }
    table.trace-table th, table.trace-table td {
      text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); vertical-align: top;
    }
    table.trace-table th {
      color: var(--text-dim); font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em;
      background: rgba(10, 16, 30, 0.7);
    }
    pre.json-view {
      margin: 6px 0 0; padding: 10px; border-radius: 8px; background: #050811;
      border: 1px solid var(--border); overflow-x: auto; max-height: 220px;
      font-family: var(--mono); font-size: 11px; color: #cbd5e1;
    }
    .action-bar { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
    .banner {
      padding: 10px 14px; border-radius: 10px; font-size: 12px; font-family: var(--mono);
      border: 1px solid var(--border-hi); background: rgba(10, 16, 30, 0.9);
      margin-bottom: 12px;
    }
    .banner.ok { border-color: rgba(34, 197, 94, 0.6); color: #86efac; background: rgba(20, 83, 45, 0.25); }
    .banner.bad { border-color: rgba(239, 68, 68, 0.65); color: #fca5a5; background: rgba(127, 29, 29, 0.28); }
    .hidden { display: none !important; }
  </style>
</head>
<body>
  <a href="#main-content" class="skip-link">Skip to main content</a>
  <header class="topbar">
    <div class="topbar-inner">
      <div class="brand">
        <div class="logo-badge" aria-hidden="true">VS</div>
        <div>
          <h1>VeriSwarm Mission Control</h1>
          <p>Autonomous 5-Agent Web Verification &amp; SHA-256 Deterministic Evidence Orchestrator</p>
        </div>
      </div>
      <div class="top-badges">
        <span class="pill live"><span class="dot"></span>Edge Worker Live</span>
        <span class="pill">5-Agent DAG</span>
        <span class="pill">SSRF + Circuit Breakers</span>
        <span class="pill">WebCrypto SHA-256 Chain</span>
      </div>
    </div>
  </header>

  <main id="main-content">
    <section class="card" aria-label="Mission Launcher">
      <div class="card-header">
        <h2 class="card-title">1. Launch Autonomous Verification Mission</h2>
        <span class="subtext">100% live HTTP/DOM/Manifest execution \u2014 zero mockups, zero API key required</span>
      </div>

      <div class="control-grid">
        <label class="field">
          Target URL
          <input id="targetUrl" type="url" value="https://usesitemirror.com" placeholder="https://example.com" />
        </label>
        <label class="field">
          Mission Profile
          <select id="profileSelect">
            <option value="production_readiness">Production Readiness &amp; Security</option>
            <option value="agentic_discoverability">AI &amp; Agentic Discoverability</option>
            <option value="ecommerce_stack">E-Commerce &amp; Conversion Stack</option>
            <option value="custom">Custom Policy Audit</option>
          </select>
        </label>
        <label class="field">
          Resilience Fault-Injection
          <select id="faultSelect">
            <option value="none">None (Live Nominal Execution)</option>
            <option value="http_503">Inject Transient 503 + Auto-Retry</option>
            <option value="ssrf_attack">Inject SSRF Attack -&gt; Policy Block</option>
            <option value="timeout">Inject Timeout -&gt; Fallback Branch</option>
            <option value="schema_drift">Inject Schema Drift -&gt; Auto-Repair</option>
          </select>
        </label>
        <button id="runBtn" class="primary" type="button">Execute 5-Agent DAG</button>
      </div>

      <div id="customPolicyWrap" class="hidden" style="margin-top:10px;">
        <label class="field">
          Custom Policy Directive
          <input id="customPolicy" type="text" placeholder="e.g. Enforce HSTS, CSP, /llms.txt, and TTFB &lt; 600ms" />
        </label>
      </div>

      <div class="preset-row">
        <span class="subtext">Live presets:</span>
        <button type="button" class="preset-chip" data-url="https://usesitemirror.com" data-profile="production_readiness">usesitemirror.com</button>
        <button type="button" class="preset-chip" data-url="https://orbit402.usesitemirror.com" data-profile="agentic_discoverability">orbit402.usesitemirror.com</button>
        <button type="button" class="preset-chip" data-url="https://gymshark.com" data-profile="ecommerce_stack">gymshark.com</button>
        <button type="button" class="preset-chip" data-url="https://github.com" data-profile="production_readiness">github.com</button>
        <button type="button" class="preset-chip" data-url="http://169.254.169.254/latest/meta-data/" data-profile="production_readiness">SSRF Test: 169.254.169.254</button>
      </div>

      <details class="byok-box">
        <summary>
          <span>Optional BYOK OpenAI-Compatible LLM Enhancer</span>
          <span class="badge ok">Zero-Storage \xB7 In-Memory Only</span>
          <span class="subtext">(Leave blank to run 100% deterministic built-in engine)</span>
        </summary>
        <div class="byok-grid">
          <label class="field">
            API Key (never logged/stored)
            <input id="byokKey" type="password" autocomplete="off" placeholder="sk-..." />
          </label>
          <label class="field">
            Base URL
            <input id="byokBaseUrl" type="url" value="https://api.openai.com/v1" />
          </label>
          <label class="field">
            Model
            <input id="byokModel" type="text" value="gpt-4o-mini" />
          </label>
          <label class="field">
            Max Tokens Budget
            <input id="byokMaxTokens" type="number" value="600" min="150" max="2000" />
          </label>
        </div>
      </details>
    </section>

    <section class="card" aria-label="5-Agent DAG Execution Graph">
      <div class="card-header">
        <div>
          <h2 class="card-title">2. Live 5-Agent DAG Execution Graph</h2>
          <div id="dagMeta" class="subtext">Ready \u2014 click Execute 5-Agent DAG to inspect live agent orchestration</div>
        </div>
        <div id="cbContainer" class="action-bar">
          <span class="badge CLOSED">Circuit Breakers: Ready</span>
        </div>
      </div>

      <div id="dagFlow" class="dag-flow">
        <div class="dag-node" data-role="PlannerAgent">
          <div class="dag-node-head"><span class="dag-stage">Stage 1</span><span class="badge">PENDING</span></div>
          <h3 class="dag-name">PlannerAgent</h3>
          <div class="dag-summary">Validates SSRF invariants, compiles 5-stage DAG plan, allocates budgets.</div>
          <div class="dag-metrics"><span class="badge">evidence_hash</span></div>
        </div>
        <div class="dag-node" data-role="ScoutAgent">
          <div class="dag-node-head"><span class="dag-stage">Stage 2</span><span class="badge">PENDING</span></div>
          <h3 class="dag-name">ScoutAgent</h3>
          <div class="dag-summary">Runs http_probe + discovery_probe concurrently; adapts to stack.</div>
          <div class="dag-metrics"><span class="badge">http_probe</span><span class="badge">discovery_probe</span></div>
        </div>
        <div class="dag-node" data-role="InspectorAgent">
          <div class="dag-node-head"><span class="dag-stage">Stage 3</span><span class="badge">PENDING</span></div>
          <h3 class="dag-name">InspectorAgent</h3>
          <div class="dag-summary">Runs dom_extract, schema_validate, retry backoff &amp; fallback branch.</div>
          <div class="dag-metrics"><span class="badge">dom_extract</span><span class="badge">schema_validate</span></div>
        </div>
        <div class="dag-node" data-role="GuardrailAuditorAgent">
          <div class="dag-node-head"><span class="dag-stage">Stage 4</span><span class="badge">PENDING</span></div>
          <h3 class="dag-name">GuardrailAuditor</h3>
          <div class="dag-summary">Recomputes SHA-256 chain, rejects uncited claims, scores 4 pillars.</div>
          <div class="dag-metrics"><span class="badge">verify_chain</span></div>
        </div>
        <div class="dag-node" data-role="SynthesizerAgent">
          <div class="dag-node-head"><span class="dag-stage">Stage 5</span><span class="badge">PENDING</span></div>
          <h3 class="dag-name">SynthesizerAgent</h3>
          <div class="dag-summary">Produces citation-grounded findings, checklist &amp; optional BYOK patches.</div>
          <div class="dag-metrics"><span class="badge">report_seal</span></div>
        </div>
      </div>

      <div id="resilienceTimeline" class="hidden" style="margin-top:12px;"></div>
    </section>

    <div id="resultsContainer" class="hidden">
      <div class="split-grid">
        <section class="card" aria-label="Verification Scores">
          <div class="card-header">
            <h2 class="card-title">3. Deterministic Scorecard &amp; Audit Gate</h2>
            <span id="modeBadge" class="badge ok">deterministic</span>
          </div>
          <div class="score-hero">
            <div id="gradeOrb" class="grade-orb">--</div>
            <div>
              <div id="overallLine" style="font-size:18px;font-weight:800;">-- / 100</div>
              <div id="stackChips" style="display:flex;gap:6px;flex-wrap:wrap;margin-top:6px;"></div>
            </div>
          </div>
          <p id="execSummary" style="font-size:13px;color:var(--text-dim);margin:0 0 14px;"></p>
          <div id="pillarBars" class="pillar-list"></div>
          <div id="auditorStats" style="margin-top:14px;display:flex;flex-wrap:wrap;gap:6px;"></div>
        </section>

        <section class="card" aria-label="Citation-Grounded Findings">
          <div class="card-header">
            <h2 class="card-title">4. Citation-Grounded Findings &amp; Remediation</h2>
            <span id="findingCount" class="subtext">Every finding cites an evidenceRefId + SHA-256 digest</span>
          </div>
          <div id="findingsList" class="finding-list"></div>
          <div id="byokResultBox" class="hidden" style="margin-top:12px;"></div>
        </section>
      </div>

      <section class="card" style="margin-top:18px;" aria-label="Tamper-Evident Trace Inspector">
        <div class="card-header">
          <div>
            <h2 class="card-title">5. Tamper-Evident SHA-256 Trace Inspector &amp; Regression Replay</h2>
            <div id="traceDigestLine" class="mono subtext">traceDigest: --</div>
          </div>
          <div class="action-bar">
            <button id="verifyBtn" type="button" class="sm ok">Verify Cryptographic Chain</button>
            <button id="tamperTestBtn" type="button" class="sm danger">Simulate Tamper Test</button>
            <button id="downloadBtn" type="button" class="sm">Download JSON Evidence Bundle</button>
            <button id="saveBaselineBtn" type="button" class="sm">Save as Baseline</button>
            <button id="diffBtn" type="button" class="sm" disabled>Compare / Diff Against Baseline</button>
          </div>
        </div>

        <div id="verifyBanner" class="banner hidden"></div>
        <div id="diffPanel" class="banner hidden"></div>

        <div class="trace-table-wrap">
          <table class="trace-table">
            <thead>
              <tr>
                <th>Step</th>
                <th>Agent &amp; Tool</th>
                <th>Status / Latency</th>
                <th>Guardrail</th>
                <th>SHA-256 Chain Link</th>
                <th>Evidence Payload</th>
              </tr>
            </thead>
            <tbody id="traceTbody"></tbody>
          </table>
        </div>
      </section>
    </div>
  </main>

  <script>
    (function () {
      let currentReport = null;
      let baselineReport = null;

      const $ = (id) => document.getElementById(id);
      function esc(str) {
        return String(str ?? "")
          .replace(/&/g, "&amp;")
          .replace(/</g, "&lt;")
          .replace(/>/g, "&gt;")
          .replace(/"/g, "&quot;")
          .replace(/'/g, "&#39;");
      }

      $("profileSelect").addEventListener("change", () => {
        $("customPolicyWrap").classList.toggle("hidden", $("profileSelect").value !== "custom");
      });

      document.querySelectorAll(".preset-chip").forEach((btn) => {
        btn.addEventListener("click", () => {
          $("targetUrl").value = btn.getAttribute("data-url") || "";
          const prof = btn.getAttribute("data-profile");
          if (prof) $("profileSelect").value = prof;
          $("customPolicyWrap").classList.toggle("hidden", $("profileSelect").value !== "custom");
        });
      });

      function setDagRunning() {
        $("dagMeta").textContent = "Running live 5-agent verification pipeline at the edge...";
        $("dagFlow").querySelectorAll(".dag-node").forEach((el, idx) => {
          el.className = "dag-node " + (idx === 0 ? "running" : "");
          const badge = el.querySelector(".dag-node-head .badge");
          if (badge) {
            badge.className = "badge " + (idx === 0 ? "running" : "");
            badge.textContent = idx === 0 ? "RUNNING" : "QUEUED";
          }
        });
      }

      function renderDag(trace) {
        $("dagMeta").textContent =
          "Mission " + trace.missionId + " \xB7 " + trace.totalLatencyMs + "ms total \xB7 " +
          trace.budgetUsage.stepsUsed + "/" + trace.budgetUsage.maxSteps + " steps \xB7 " +
          trace.evidenceChain.length + " SHA-256 links";

        const cbEl = $("cbContainer");
        if (trace.circuitBreakers && trace.circuitBreakers.length > 0) {
          cbEl.innerHTML = trace.circuitBreakers.map((cb) =>
            '<span class="badge ' + esc(cb.state) + '">CB ' + esc(cb.host) + ': ' + esc(cb.state) +
            ' (fail=' + cb.failureCount + '/' + cb.failureThreshold + ')</span>'
          ).join("");
        } else {
          cbEl.innerHTML = '<span class="badge CLOSED">Circuit Breakers: CLOSED</span>';
        }

        $("dagFlow").innerHTML = trace.dag.nodes.map((n, idx) => {
          const stClass = esc(n.status);
          const gvClass = esc(n.guardrailVerdict || "ALLOW");
          return '<div class="dag-node ' + stClass + '">' +
            '<div class="dag-node-head">' +
              '<span class="dag-stage">Stage ' + (idx + 1) + '</span>' +
              '<span class="badge ' + stClass + '">' + esc(n.status) + '</span>' +
            '</div>' +
            '<h3 class="dag-name">' + esc(n.label) + '</h3>' +
            '<div class="dag-summary">' + esc(n.outputSummary || n.description) + '</div>' +
            '<div class="dag-metrics">' +
              '<span class="badge">' + (n.latencyMs ?? 0) + 'ms</span>' +
              '<span class="badge ' + gvClass + '">' + esc(n.guardrailVerdict || "N/A") + '</span>' +
              (n.retryCount > 0 ? '<span class="badge warn">retries: ' + n.retryCount + '</span>' : '') +
              (n.recoveryPath ? '<span class="badge warn">' + esc(n.recoveryPath) + '</span>' : '') +
            '</div>' +
          '</div>';
        }).join("");

        const resEl = $("resilienceTimeline");
        if (trace.resilienceEvents && trace.resilienceEvents.length > 0) {
          resEl.classList.remove("hidden");
          resEl.innerHTML = '<div class="banner" style="margin-bottom:0;"><strong>Resilience &amp; Guardrail Events (' +
            trace.resilienceEvents.length + '):</strong><br/>' +
            trace.resilienceEvents.map((e) =>
              '[' + esc(e.type.toUpperCase()) + '] (' + esc(e.agentId) + ') ' + esc(e.detail)
            ).join("<br/>") + '</div>';
        } else {
          resEl.classList.add("hidden");
        }
      }

      function renderReport(report) {
        currentReport = report;
        $("resultsContainer").classList.remove("hidden");
        $("verifyBanner").classList.add("hidden");
        $("diffPanel").classList.add("hidden");

        renderDag(report.trace);

        $("modeBadge").textContent = report.mode;
        $("gradeOrb").textContent = report.scores.grade;
        $("overallLine").textContent = report.scores.overall + " / 100 Overall Score";
        $("execSummary").textContent = report.executiveSummary;

        const stackHtml = (report.detectedStack.length ? report.detectedStack : ["Standard Web"]).map(
          (s) => '<span class="badge info">' + esc(s) + '</span>'
        ).join("");
        $("stackChips").innerHTML = stackHtml;

        const pillars = [
          ["Security", report.scores.security],
          ["Performance", report.scores.performance],
          ["Discoverability", report.scores.discoverability],
          ["Resilience", report.scores.resilience],
        ];
        $("pillarBars").innerHTML = pillars.map(([label, val]) =>
          '<div class="pillar-row">' +
            '<div class="pillar-top"><span>' + esc(label) + '</span><span class="mono">' + val + '/100</span></div>' +
            '<div class="bar-track"><div class="bar-fill" style="width:' + val + '%"></div></div>' +
          '</div>'
        ).join("");

        const a = report.auditor;
        $("auditorStats").innerHTML =
          '<span class="badge ' + (a.integrityValid ? 'ok' : 'bad') + '">SHA-256 Chain: ' + (a.integrityValid ? 'VERIFIED' : 'BROKEN') + ' (' + a.verifiedChainLength + ')</span>' +
          '<span class="badge ' + (a.guardrailBlocks > 0 ? 'bad' : 'ok') + '">Guardrail Blocks: ' + a.guardrailBlocks + '</span>' +
          '<span class="badge info">Cited Findings: ' + a.validatedFindingsCount + '</span>' +
          '<span class="badge ok">Uncited Claims Rejected: ' + a.rejectedUncitedClaims + '</span>';

        $("findingCount").textContent = report.findings.length + " verified finding(s) \xB7 100% evidence-cited";
        $("findingsList").innerHTML = report.findings.length === 0
          ? '<div class="finding-item"><div class="finding-title">No issues flagged!</div></div>'
          : report.findings.map((f) =>
              '<div class="finding-item">' +
                '<div class="finding-head">' +
                  '<span class="finding-title">' + esc(f.title) + '</span>' +
                  '<div style="display:flex;gap:5px;flex-wrap:wrap;">' +
                    '<span class="badge ' + esc(f.severity) + '">' + esc(f.severity) + '</span>' +
                    '<span class="badge">' + esc(f.category) + '</span>' +
                    '<span class="badge ok">' + esc(f.evidenceRefId) + '</span>' +
                  '</div>' +
                '</div>' +
                '<div class="subtext">' + esc(f.detail) + '</div>' +
                '<div class="finding-remed">Fix: ' + esc(f.remediation) + '</div>' +
                '<div class="mono subtext">evidenceSha256: ' + esc(f.evidenceSha256.slice(0, 24)) + '\u2026</div>' +
              '</div>'
            ).join("");

        const byokBox = $("byokResultBox");
        if (report.byokEnhancement) {
          byokBox.classList.remove("hidden");
          const b = report.byokEnhancement;
          byokBox.innerHTML = '<div class="banner ' + (b.error ? 'bad' : 'ok') + '">' +
            '<strong>BYOK LLM Enhancement (' + esc(b.model) + ' @ ' + esc(b.endpointHost) + '):</strong> ' +
            (b.error
              ? esc(b.error)
              : b.patches.length + ' grounded patch(es), ' + b.tokensUsed + ' tokens (~$' + b.estimatedCostUsd + '), ' + b.rejectedUncitedPatches + ' uncited rejected') +
            '</div>';
        } else {
          byokBox.classList.add("hidden");
        }

        $("traceDigestLine").textContent =
          "genesis: " + report.trace.genesisHash.slice(0, 14) + "\u2026 -> traceDigest: " + report.trace.traceDigest;

        const evById = new Map(report.trace.evidenceChain.map((e) => [e.evidenceRefId, e]));
        $("traceTbody").innerHTML = report.trace.toolCalls.map((tc) => {
          const ev = evById.get(tc.evidenceRefId);
          return '<tr>' +
            '<td class="mono">#' + tc.stepIndex + '<br/>' + esc(tc.evidenceRefId) + '</td>' +
            '<td><strong>' + esc(tc.agentRole) + '</strong><br/><span class="mono subtext">' + esc(tc.toolName) + '</span></td>' +
            '<td><span class="badge ' + (tc.status === 'blocked' ? 'bad' : tc.status === 'ok' ? 'ok' : 'warn') + '">' + esc(tc.status) + '</span><br/>' +
              '<span class="mono subtext">' + tc.latencyMs + 'ms (try ' + tc.attemptCount + ')</span></td>' +
            '<td><span class="badge ' + esc(tc.guardrailDecision.verdict) + '">' + esc(tc.guardrailDecision.rule) + '</span><br/>' +
              '<span class="subtext">' + esc(tc.guardrailDecision.reason) + '</span></td>' +
            '<td class="mono">' +
              'prev: ' + esc((ev ? ev.prevHash : "").slice(0, 12)) + '\u2026<br/>' +
              'curr: <span style="color:#7dd3fc">' + esc((ev ? ev.entryHash : "").slice(0, 12)) + '\u2026</span>' +
            '</td>' +
            '<td><details><summary class="mono" style="cursor:pointer;color:#38bdf8;">Inspect JSON</summary>' +
              '<pre class="json-view">' + esc(JSON.stringify(ev ? ev.payload : tc.outputSummary, null, 2)) + '</pre>' +
            '</details></td>' +
          '</tr>';
        }).join("");
      }

      $("runBtn").addEventListener("click", async () => {
        const targetUrl = $("targetUrl").value.trim();
        if (!targetUrl) return;
        const btn = $("runBtn");
        btn.disabled = true;
        btn.textContent = "Running Live 5-Agent DAG...";
        setDagRunning();

        const payload = {
          targetUrl,
          profile: $("profileSelect").value,
          simulateFailure: $("faultSelect").value,
        };
        if (payload.profile === "custom" && $("customPolicy").value.trim()) {
          payload.customPolicy = $("customPolicy").value.trim();
        }
        const byokKey = $("byokKey").value.trim();
        if (byokKey) {
          payload.byok = {
            apiKey: byokKey,
            baseUrl: $("byokBaseUrl").value.trim() || "https://api.openai.com/v1",
            model: $("byokModel").value.trim() || "gpt-4o-mini",
            maxTokens: Number($("byokMaxTokens").value) || 600,
          };
        }

        try {
          const res = await fetch("/api/missions/run", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload),
          });
          const data = await res.json();
          if (!res.ok) {
            throw new Error(data.error || ("HTTP " + res.status));
          }
          renderReport(data);
        } catch (err) {
          $("dagMeta").textContent = "Execution error: " + (err && err.message ? err.message : String(err));
        } finally {
          btn.disabled = false;
          btn.textContent = "Execute 5-Agent DAG";
        }
      });

      $("verifyBtn").addEventListener("click", async () => {
        if (!currentReport) return;
        const res = await fetch("/api/traces/verify", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ trace: currentReport.trace }),
        });
        const v = await res.json();
        const banner = $("verifyBanner");
        banner.classList.remove("hidden", "ok", "bad");
        banner.classList.add(v.valid ? "ok" : "bad");
        banner.textContent = v.valid
          ? "CRYPTOGRAPHIC CHAIN VERIFIED: " + v.verifiedSteps + "/" + v.totalSteps + " SHA-256 links intact | digest=" + v.recomputedDigest
          : "TAMPER DETECTED at step " + v.brokenAtStep + ": " + (v.errors || []).join(" | ");
      });

      $("tamperTestBtn").addEventListener("click", async () => {
        if (!currentReport || !currentReport.trace.evidenceChain.length) return;
        const tampered = JSON.parse(JSON.stringify(currentReport.trace));
        const idx = Math.min(1, tampered.evidenceChain.length - 1);
        tampered.evidenceChain[idx].payload._tamperedByAttacker = true;
        const res = await fetch("/api/traces/verify", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ trace: tampered }),
        });
        const v = await res.json();
        const banner = $("verifyBanner");
        banner.classList.remove("hidden", "ok", "bad");
        banner.classList.add(v.valid ? "ok" : "bad");
        banner.textContent =
          "SIMULATED 1-FIELD TAMPER TEST -> valid=" + v.valid +
          " | brokenAtStep=" + v.brokenAtStep +
          " | detected: " + (v.errors || []).join(" ; ");
      });

      $("downloadBtn").addEventListener("click", () => {
        if (!currentReport) return;
        const blob = new Blob([JSON.stringify(currentReport, null, 2)], { type: "application/json" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = "veriswarm-evidence-" + currentReport.missionId + ".json";
        a.click();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
      });

      $("saveBaselineBtn").addEventListener("click", () => {
        if (!currentReport) return;
        baselineReport = JSON.parse(JSON.stringify(currentReport));
        $("diffBtn").disabled = false;
        $("saveBaselineBtn").textContent = "Baseline Saved (" + baselineReport.missionId + ")";
      });

      $("diffBtn").addEventListener("click", async () => {
        if (!currentReport || !baselineReport) return;
        const res = await fetch("/api/traces/diff", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ baseline: baselineReport.trace, candidate: currentReport.trace }),
        });
        const d = await res.json();
        const panel = $("diffPanel");
        panel.classList.remove("hidden", "ok", "bad");
        panel.classList.add(d.regressionCount > 0 ? "bad" : "ok");
        panel.innerHTML =
          '<strong>Deterministic Replay Diff (' + esc(d.baselineMissionId) + ' -&gt; ' + esc(d.candidateMissionId) + '): ' +
          esc(String(d.summary).toUpperCase()) + '</strong><br/>' +
          'TTFB delta: ' + esc(d.latencyDelta.ttfbDeltaMs ?? "n/a") + 'ms | Total delta: ' + esc(d.latencyDelta.totalDeltaMs) + 'ms | ' +
          'Dropped Security Headers: ' + esc((d.securityHeaderDiff.dropped || []).join(", ") || "none") + ' | ' +
          'Added Security Headers: ' + esc((d.securityHeaderDiff.added || []).join(", ") || "none") + '<br/>' +
          (d.regressions && d.regressions.length
            ? 'Regressions: ' + d.regressions.map((r) => '[' + esc(r.severity) + '] ' + esc(r.message)).join(" ; ")
            : 'Zero regressions detected.');
      });
    })();
  </script>
</body>
</html>`;
}

// src/worker.ts
var CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization"
};
var SECURITY_HEADERS = {
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "SAMEORIGIN",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()"
};
function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...CORS_HEADERS,
      ...SECURITY_HEADERS
    }
  });
}
function textResponse(body, contentType, status = 200) {
  return new Response(body, {
    status,
    headers: {
      "Content-Type": contentType,
      ...CORS_HEADERS,
      ...SECURITY_HEADERS
    }
  });
}
async function parseJsonBody(request) {
  const raw = await request.text();
  if (raw.length > 2e6) {
    return { ok: false, error: "Request body exceeds 2MB safety cap" };
  }
  try {
    return { ok: true, data: JSON.parse(raw) };
  } catch {
    return { ok: false, error: "Invalid JSON payload" };
  }
}
async function handleRequest(request, _env, options = {}) {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method.toUpperCase();
  if (method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }
  if (method === "GET" && path === "/") {
    return new Response(renderMissionControlHtml(), {
      status: 200,
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "public, max-age=60",
        "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'self'",
        ...SECURITY_HEADERS
      }
    });
  }
  if (method === "GET" && path === "/robots.txt") {
    return textResponse(
      "User-agent: *\nAllow: /\nSitemap: https://veriswarm.usesitemirror.com/sitemap.xml\n",
      "text/plain; charset=utf-8"
    );
  }
  if (method === "GET" && path === "/sitemap.xml") {
    return textResponse(
      `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://veriswarm.usesitemirror.com/</loc></url><url><loc>https://veriswarm.usesitemirror.com/api/profiles</loc></url><url><loc>https://veriswarm.usesitemirror.com/health</loc></url></urlset>`,
      "application/xml; charset=utf-8"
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
        "- POST /api/traces/diff : Deterministic regression diff between baseline and candidate traces"
      ].join("\n"),
      "text/plain; charset=utf-8"
    );
  }
  if (method === "GET" && path === "/.well-known/security.txt") {
    return textResponse(
      "Contact: https://github.com/noy23777/veriswarm/security\nExpires: 2027-12-31T23:59:59.000Z\nPreferred-Languages: en\n",
      "text/plain; charset=utf-8"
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
        "SynthesizerAgent"
      ],
      endpoints: {
        health: "/health",
        profiles: "/api/profiles",
        runMission: "/api/missions/run",
        verifyTrace: "/api/traces/verify",
        diffTraces: "/api/traces/diff"
      },
      guardrails: ["ssrf_ipv4_ipv6_metadata", "per_host_circuit_breaker", "step_latency_budgets", "sha256_evidence_chain"]
    });
  }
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
        "SynthesizerAgent"
      ],
      tools: [
        "http_probe",
        "dom_extract",
        "discovery_probe",
        "schema_validate",
        "evidence_hash"
      ],
      timestamp: (/* @__PURE__ */ new Date()).toISOString()
    });
  }
  if (method === "GET" && path === "/api/profiles") {
    return jsonResponse({
      profiles: Object.values(MISSION_PROFILES),
      faultInjectionModes: [
        { id: "none", label: "None (Live Nominal Execution)" },
        { id: "http_503", label: "Inject Transient 503 + Auto-Retry" },
        { id: "ssrf_attack", label: "Inject SSRF Attack -> Policy Block" },
        { id: "timeout", label: "Inject Timeout -> Fallback Branch" },
        { id: "schema_drift", label: "Inject Schema Drift -> Auto-Repair" }
      ],
      presets: [
        { label: "usesitemirror.com", targetUrl: "https://usesitemirror.com", profile: "production_readiness" },
        { label: "orbit402.usesitemirror.com", targetUrl: "https://orbit402.usesitemirror.com", profile: "agentic_discoverability" },
        { label: "gymshark.com", targetUrl: "https://gymshark.com", profile: "ecommerce_stack" },
        { label: "github.com", targetUrl: "https://github.com", profile: "production_readiness" }
      ]
    });
  }
  if (method === "POST" && path === "/api/missions/run") {
    const parsed = await parseJsonBody(request);
    if (!parsed.ok) {
      return jsonResponse({ error: parsed.error }, 400);
    }
    const validation = validateJsonSchema(
      parsed.data,
      MISSION_REQUEST_SCHEMA,
      MISSION_REQUEST_SCHEMA.$id
    );
    if (!validation.valid) {
      return jsonResponse(
        {
          error: "Invalid mission request payload",
          validationErrors: validation.errors
        },
        400
      );
    }
    const body = parsed.data;
    const report = await runVerificationMission(body, {
      fetchFn: options.fetchFn,
      deterministicTiming: options.deterministicTiming
    });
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
        byokEnabled: report.trace.mission.byokEnabled
      })
    );
    return jsonResponse(report, 200);
  }
  if (method === "POST" && path === "/api/traces/verify") {
    const parsed = await parseJsonBody(request);
    if (!parsed.ok) {
      return jsonResponse({ error: parsed.error }, 400);
    }
    const body = parsed.data;
    const candidate = body["trace"] ?? body;
    if (!candidate || !Array.isArray(candidate.evidenceChain)) {
      return jsonResponse(
        { error: "Payload must include an ExecutionTrace with an evidenceChain array" },
        400
      );
    }
    const result = await verifyTraceIntegrity(candidate);
    return jsonResponse(result, 200);
  }
  if (method === "POST" && path === "/api/traces/diff") {
    const parsed = await parseJsonBody(request);
    if (!parsed.ok) {
      return jsonResponse({ error: parsed.error }, 400);
    }
    const body = parsed.data;
    const baseline = body["baseline"] ?? body["traceA"];
    const candidate = body["candidate"] ?? body["traceB"];
    if (!baseline || !candidate) {
      return jsonResponse(
        { error: "Payload must include both baseline (or traceA) and candidate (or traceB)" },
        400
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
        "POST /api/traces/diff"
      ]
    },
    404
  );
}
var worker_default = {
  async fetch(request, env) {
    try {
      return await handleRequest(request, env);
    } catch (err) {
      const message = err instanceof Error ? err.message : "Unhandled edge worker error";
      console.error(JSON.stringify({ event: "worker_error", message }));
      return jsonResponse({ error: message }, 500);
    }
  }
};
export {
  worker_default as default,
  handleRequest
};
