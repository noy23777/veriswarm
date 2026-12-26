import type {
  BudgetConfig,
  BudgetUsage,
  CircuitBreakerState,
  CircuitState,
  GuardrailDecision,
} from "./types.js";

export const DEFAULT_BUDGETS: BudgetConfig = {
  maxSteps: 16,
  maxTotalLatencyMs: 22_000,
  perToolTimeoutMs: 7_500,
  maxRetries: 2,
  maxByokTokens: 1_200,
  maxByokCostUsd: 0.05,
};

const BLOCKED_HOSTNAMES = new Set([
  "localhost",
  "localhost.localdomain",
  "ip6-localhost",
  "ip6-loopback",
  "metadata",
  "metadata.google.internal",
  "metadata.goog",
  "instance-data",
  "169.254.169.254",
  "100.100.100.200",
]);

const BLOCKED_SUFFIXES = [
  ".localhost",
  ".local",
  ".internal",
  ".home.arpa",
  ".lan",
  ".corp",
  ".intranet",
];

function nowIso(): string {
  return new Date().toISOString();
}

/**
 * Parses standard dotted-decimal, shorthand (127.1), octal (0177.0.0.1),
 * hex (0x7f000001), or 32-bit decimal integer (2130706433) IPv4 literals.
 */
export function parseIPv4ToUint32(host: string): number | null {
  const cleaned = host.trim().toLowerCase();
  if (!cleaned) return null;

  // Single integer / hex / octal representation (e.g. 2130706433 or 0x7f000001)
  if (/^(0x[0-9a-f]+|0[0-7]+|\d+)$/.test(cleaned)) {
    const val = cleaned.startsWith("0x")
      ? Number.parseInt(cleaned.slice(2), 16)
      : cleaned.startsWith("0") && cleaned.length > 1
        ? Number.parseInt(cleaned.slice(1), 8)
        : Number.parseInt(cleaned, 10);
    if (!Number.isFinite(val) || val < 0 || val > 0xffffffff) return null;
    return val >>> 0;
  }

  const parts = cleaned.split(".");
  if (parts.length < 2 || parts.length > 4) return null;

  const nums: number[] = [];
  for (const part of parts) {
    if (!/^(0x[0-9a-f]+|0[0-7]*|\d+)$/.test(part)) return null;
    const n = part.startsWith("0x")
      ? Number.parseInt(part.slice(2), 16)
      : part.startsWith("0") && part.length > 1
        ? Number.parseInt(part.slice(1), 8)
        : Number.parseInt(part, 10);
    if (!Number.isFinite(n) || n < 0) return null;
    nums.push(n);
  }

  // Handle POSIX inet_aton shorthand forms (a.b, a.b.c, a.b.c.d)
  if (nums.length === 2) {
    if (nums[0]! > 255 || nums[1]! > 0xffffff) return null;
    return (((nums[0]! << 24) | nums[1]!) >>> 0);
  }
  if (nums.length === 3) {
    if (nums[0]! > 255 || nums[1]! > 255 || nums[2]! > 0xffff) return null;
    return (((nums[0]! << 24) | (nums[1]! << 16) | nums[2]!) >>> 0);
  }
  if (nums.some((n) => n > 255)) return null;
  return (((nums[0]! << 24) | (nums[1]! << 16) | (nums[2]! << 8) | nums[3]!) >>> 0);
}

function classifyPrivateIPv4(ip: number): { blocked: boolean; rule: string; label: string } {
  const a = (ip >>> 24) & 0xff;
  const b = (ip >>> 16) & 0xff;
  const c = (ip >>> 8) & 0xff;

  if (a === 169 && b === 254 && c === 169 && (ip & 0xff) === 254) {
    return {
      blocked: true,
      rule: "SSRF_METADATA_BLOCK",
      label: "Cloud instance metadata endpoint (169.254.169.254)",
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

function expandIPv6Groups(rawHost: string): number[] | null {
  const host = rawHost.replace(/^\[|\]$/g, "").split("%")[0]!.toLowerCase();
  if (!host.includes(":")) return null;

  // Handle IPv4-embedded suffix (e.g. ::ffff:127.0.0.1)
  let working = host;
  const lastColon = working.lastIndexOf(":");
  const tail = working.slice(lastColon + 1);
  if (tail.includes(".")) {
    const v4 = parseIPv4ToUint32(tail);
    if (v4 === null) return null;
    const hi = ((v4 >>> 16) & 0xffff).toString(16);
    const lo = (v4 & 0xffff).toString(16);
    working = `${working.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const sides = working.split("::");
  if (sides.length > 2) return null;
  const left = sides[0] ? sides[0].split(":").filter(Boolean) : [];
  const right = sides.length === 2 && sides[1] ? sides[1].split(":").filter(Boolean) : [];

  const missing = 8 - (left.length + right.length);
  if (sides.length === 1 && missing !== 0) return null;
  if (sides.length === 2 && missing < 1) return null;

  const full = [...left, ...Array<string>(Math.max(0, missing)).fill("0"), ...right];
  if (full.length !== 8) return null;

  const groups: number[] = [];
  for (const g of full) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    groups.push(Number.parseInt(g, 16));
  }
  return groups;
}

function classifyPrivateIPv6(rawHost: string): { blocked: boolean; rule: string; label: string } | null {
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

  // IPv4-mapped IPv6 ::ffff:0:0/96
  const isV4Mapped =
    groups.slice(0, 5).every((g) => g === 0) && groups[5] === 0xffff;
  if (isV4Mapped) {
    const embeddedV4 = (((groups[6]! << 16) | groups[7]!) >>> 0);
    const v4Check = classifyPrivateIPv4(embeddedV4);
    if (v4Check.blocked) {
      return {
        blocked: true,
        rule: v4Check.rule === "SSRF_METADATA_BLOCK" ? "SSRF_METADATA_BLOCK" : "SSRF_PRIVATE_IPV6_BLOCK",
        label: `IPv4-mapped IPv6 targeting ${v4Check.label}`,
      };
    }
  }

  // Unique local fc00::/7
  if ((groups[0]! & 0xfe00) === 0xfc00) {
    return { blocked: true, rule: "SSRF_PRIVATE_IPV6_BLOCK", label: "IPv6 Unique Local fc00::/7" };
  }

  // Link-local fe80::/10
  if ((groups[0]! & 0xffc0) === 0xfe80) {
    return { blocked: true, rule: "SSRF_PRIVATE_IPV6_BLOCK", label: "IPv6 Link-Local fe80::/10" };
  }

  // Multicast ff00::/8
  if ((groups[0]! & 0xff00) === 0xff00) {
    return { blocked: true, rule: "SSRF_PRIVATE_IPV6_BLOCK", label: "IPv6 Multicast ff00::/8" };
  }

  return { blocked: false, rule: "SSRF_ALLOW", label: "Public IPv6" };
}

/**
 * Normalizes a user-provided URL string (auto-prefixing https:// if scheme omitted
 * only when it clearly looks like a domain, while keeping explicit non-http schemes
 * intact so SSRF scheme guards catch file://, ftp://, gopher://, etc.).
 */
export function normalizeInputUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  if (!trimmed) return "";
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed)) {
    return trimmed;
  }
  return `https://${trimmed}`;
}

/**
 * Deterministic SSRF & URL Safety Guardrail.
 * Enforced on initial mission target AND on every HTTP redirect hop.
 */
export function validateTargetUrl(rawUrl: string): GuardrailDecision {
  const checkedAt = nowIso();
  const candidate = normalizeInputUrl(rawUrl);

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return {
      allowed: false,
      verdict: "BLOCK",
      rule: "URL_PARSE_ERROR",
      reason: `Malformed URL rejected: "${rawUrl.slice(0, 120)}"`,
      target: rawUrl,
      checkedAt,
    };
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return {
      allowed: false,
      verdict: "BLOCK",
      rule: "SSRF_SCHEME_BLOCK",
      reason: `Disallowed URI scheme "${parsed.protocol}" — only http: and https: are permitted`,
      target: parsed.href,
      checkedAt,
    };
  }

  if (parsed.username || parsed.password) {
    return {
      allowed: false,
      verdict: "BLOCK",
      rule: "SSRF_CREDENTIALS_BLOCK",
      reason: "Embedded URL credentials (user:pass@host) are blocked by policy",
      target: `${parsed.protocol}//${parsed.host}${parsed.pathname}`,
      checkedAt,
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
      checkedAt,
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
      checkedAt,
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
        checkedAt,
      };
    }
  }

  // IPv6 literal check
  if (host.includes(":")) {
    const v6 = classifyPrivateIPv6(host);
    if (!v6 || v6.blocked) {
      return {
        allowed: false,
        verdict: "BLOCK",
        rule: v6?.rule ?? "SSRF_PRIVATE_IPV6_BLOCK",
        reason: `Blocked IPv6 target "${host}": ${v6?.label ?? "unparseable IPv6 literal"}`,
        target: parsed.href,
        checkedAt,
      };
    }
  } else {
    // IPv4 literal check (including octal/hex/decimal integer obfuscation)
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
          checkedAt,
        };
      }
    } else if (!host.includes(".")) {
      // Single-label bare internal hostnames (e.g. http://redis:6379 or http://db/)
      return {
        allowed: false,
        verdict: "BLOCK",
        rule: "SSRF_INTERNAL_HOST_BLOCK",
        reason: `Blocked single-label intranet hostname "${host}"`,
        target: parsed.href,
        checkedAt,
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
    metadata: { host, protocol: parsed.protocol },
  };
}

/**
 * Request-scoped operational budget tracker for steps, latency, and optional BYOK tokens/cost.
 */
export class BudgetTracker {
  private stepsUsed = 0;
  private byokTokensUsed = 0;
  private byokEstimatedCostUsd = 0;
  private readonly startedAtMs: number;

  constructor(
    public readonly config: BudgetConfig,
    private readonly nowFn: () => number = () => Date.now(),
  ) {
    this.startedAtMs = nowFn();
  }

  elapsedMs(): number {
    return Math.max(0, this.nowFn() - this.startedAtMs);
  }

  remainingLatencyMs(): number {
    return Math.max(0, this.config.maxTotalLatencyMs - this.elapsedMs());
  }

  checkStepBudget(toolLabel: string): GuardrailDecision {
    const checkedAt = nowIso();
    if (this.stepsUsed >= this.config.maxSteps) {
      return {
        allowed: false,
        verdict: "BLOCK",
        rule: "BUDGET_MAX_STEPS",
        reason: `Step budget exhausted (${this.stepsUsed}/${this.config.maxSteps}) before "${toolLabel}"`,
        checkedAt,
      };
    }
    const elapsed = this.elapsedMs();
    if (elapsed >= this.config.maxTotalLatencyMs) {
      return {
        allowed: false,
        verdict: "BLOCK",
        rule: "BUDGET_MAX_LATENCY",
        reason: `Latency budget exhausted (${elapsed}ms/${this.config.maxTotalLatencyMs}ms) before "${toolLabel}"`,
        checkedAt,
      };
    }
    return {
      allowed: true,
      verdict: "ALLOW",
      rule: "BUDGET_OK",
      reason: `Within budget (step ${this.stepsUsed + 1}/${this.config.maxSteps}, ${elapsed}ms/${this.config.maxTotalLatencyMs}ms)`,
      checkedAt,
    };
  }

  consumeStep(): number {
    this.stepsUsed++;
    return this.stepsUsed;
  }

  checkByokBudget(requestedMaxTokens: number, estimatedCostUsd: number): GuardrailDecision {
    const checkedAt = nowIso();
    if (this.byokTokensUsed + requestedMaxTokens > this.config.maxByokTokens) {
      return {
        allowed: false,
        verdict: "BLOCK",
        rule: "BUDGET_BYOK_TOKENS",
        reason: `BYOK token cap exceeded (${this.byokTokensUsed + requestedMaxTokens} > ${this.config.maxByokTokens})`,
        checkedAt,
      };
    }
    if (this.byokEstimatedCostUsd + estimatedCostUsd > this.config.maxByokCostUsd) {
      return {
        allowed: false,
        verdict: "BLOCK",
        rule: "BUDGET_BYOK_COST",
        reason: `BYOK cost cap exceeded ($${(this.byokEstimatedCostUsd + estimatedCostUsd).toFixed(4)} > $${this.config.maxByokCostUsd.toFixed(4)})`,
        checkedAt,
      };
    }
    return {
      allowed: true,
      verdict: "ALLOW",
      rule: "BUDGET_BYOK_OK",
      reason: `BYOK within cap (${requestedMaxTokens} tokens / $${estimatedCostUsd.toFixed(4)})`,
      checkedAt,
    };
  }

  consumeByok(tokens: number, estimatedCostUsd: number): void {
    this.byokTokensUsed += Math.max(0, Math.round(tokens));
    this.byokEstimatedCostUsd += Math.max(0, estimatedCostUsd);
  }

  snapshot(): BudgetUsage {
    return {
      stepsUsed: this.stepsUsed,
      maxSteps: this.config.maxSteps,
      elapsedMs: this.elapsedMs(),
      maxTotalLatencyMs: this.config.maxTotalLatencyMs,
      byokTokensUsed: this.byokTokensUsed,
      maxByokTokens: this.config.maxByokTokens,
      byokEstimatedCostUsd: Number(this.byokEstimatedCostUsd.toFixed(6)),
      maxByokCostUsd: this.config.maxByokCostUsd,
    };
  }
}

/**
 * Per-host Circuit Breaker implementing CLOSED -> OPEN -> HALF_OPEN -> CLOSED transitions.
 * Request-scoped (never shared globally across Cloudflare Worker requests).
 */
export class HostCircuitBreaker {
  private state: CircuitState = "CLOSED";
  private failureCount = 0;
  private successCount = 0;
  private openUntilMs: number | null = null;
  private lastError?: string;
  private readonly transitions: CircuitBreakerState["transitions"] = [];

  constructor(
    public readonly host: string,
    public readonly failureThreshold = 2,
    public readonly cooldownMs = 15_000,
    private readonly nowFn: () => number = () => Date.now(),
  ) {}

  private transition(to: CircuitState, reason: string): void {
    if (this.state === to) return;
    this.transitions.push({
      from: this.state,
      to,
      reason,
      at: new Date(this.nowFn()).toISOString(),
    });
    this.state = to;
  }

  canExecute(): { allowed: boolean; state: CircuitState; reason: string } {
    const now = this.nowFn();
    if (this.state === "OPEN") {
      if (this.openUntilMs !== null && now >= this.openUntilMs) {
        this.transition("HALF_OPEN", "Cooldown elapsed; permitting half-open probe");
        return {
          allowed: true,
          state: this.state,
          reason: "Circuit entered HALF_OPEN for recovery trial probe",
        };
      }
      return {
        allowed: false,
        state: this.state,
        reason: `Circuit OPEN for ${this.host} (${this.failureCount}/${this.failureThreshold} failures)`,
      };
    }
    return {
      allowed: true,
      state: this.state,
      reason: `Circuit ${this.state} permits request`,
    };
  }

  recordSuccess(): void {
    this.successCount++;
    if (this.state === "HALF_OPEN") {
      this.failureCount = 0;
      this.openUntilMs = null;
      this.transition("CLOSED", "Half-open trial probe succeeded");
    } else if (this.state === "CLOSED") {
      this.failureCount = 0;
    }
  }

  recordFailure(errorMessage: string): CircuitState {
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
        `Failure threshold reached (${this.failureCount}/${this.failureThreshold}): ${errorMessage}`,
      );
    }
    return this.state;
  }

  snapshot(): CircuitBreakerState {
    return {
      host: this.host,
      state: this.state,
      failureCount: this.failureCount,
      successCount: this.successCount,
      failureThreshold: this.failureThreshold,
      openUntilMs: this.openUntilMs,
      lastError: this.lastError,
      transitions: [...this.transitions],
    };
  }
}

export class CircuitBreakerRegistry {
  private readonly map = new Map<string, HostCircuitBreaker>();

  constructor(
    private readonly failureThreshold = 2,
    private readonly cooldownMs = 15_000,
    private readonly nowFn: () => number = () => Date.now(),
  ) {}

  forHost(host: string): HostCircuitBreaker {
    const key = host.toLowerCase();
    let cb = this.map.get(key);
    if (!cb) {
      cb = new HostCircuitBreaker(key, this.failureThreshold, this.cooldownMs, this.nowFn);
      this.map.set(key, cb);
    }
    return cb;
  }

  snapshots(): CircuitBreakerState[] {
    return [...this.map.values()].map((cb) => cb.snapshot());
  }
}

/**
 * Exponential backoff with bounded jitter (safe under Cloudflare Workers & Node).
 */
export function computeBackoffMs(
  attempt: number,
  baseMs = 120,
  maxMs = 1_500,
  deterministic = false,
): number {
  const exp = Math.min(maxMs, baseMs * 2 ** Math.max(0, attempt - 1));
  if (deterministic) {
    return Math.round(exp * 0.75);
  }
  const randBuf = new Uint32Array(1);
  crypto.getRandomValues(randBuf);
  const ratio = randBuf[0]! / 0xffffffff;
  const jitter = Math.round(exp * 0.35 * ratio);
  return Math.min(maxMs, Math.round(exp * 0.65) + jitter);
}

export function sleepMs(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, Math.max(0, ms)));
}
