import { describe, expect, it } from "vitest";
import {
  BudgetTracker,
  CircuitBreakerRegistry,
  computeBackoffMs,
  DEFAULT_BUDGETS,
  HostCircuitBreaker,
  validateTargetUrl,
} from "../src/guardrails.js";

describe("SSRF & URL Safety Guardrails", () => {
  it("blocks private IPv4 RFC1918, loopback, link-local, CGNAT, and cloud metadata IPs", () => {
    const blockedUrls = [
      "http://127.0.0.1/",
      "http://127.0.1.1:8080/health",
      "http://10.0.0.1/internal",
      "http://172.16.0.1/admin",
      "http://172.31.255.254/",
      "http://192.168.1.1/",
      "http://169.254.169.254/latest/meta-data/",
      "http://100.64.0.1/",
      "http://0.0.0.0/",
      "http://224.0.0.1/",
    ];
    for (const url of blockedUrls) {
      const res = validateTargetUrl(url);
      expect(res.allowed, `Expected SSRF block for ${url}`).toBe(false);
      expect(res.verdict).toBe("BLOCK");
    }
    const metaRes = validateTargetUrl("http://169.254.169.254/latest/meta-data/");
    expect(metaRes.rule).toBe("SSRF_METADATA_BLOCK");
  });

  it("blocks obfuscated IPv4 forms (decimal integer, hex, octal, shorthand)", () => {
    const obfuscated = [
      "http://2130706433/", // 127.0.0.1
      "http://0x7f000001/", // 127.0.0.1
      "http://0177.0.0.1/", // 127.0.0.1
      "http://127.1/", // 127.0.0.1
      "http://2852039166/", // 169.254.169.254
    ];
    for (const url of obfuscated) {
      const res = validateTargetUrl(url);
      expect(res.allowed, `Expected obfuscated IPv4 block for ${url}`).toBe(false);
      expect(res.verdict).toBe("BLOCK");
    }
  });

  it("blocks private/loopback IPv6 and IPv4-mapped IPv6 literals", () => {
    const ipv6Blocked = [
      "http://[::1]/",
      "http://[::]/",
      "http://[fc00::1]/",
      "http://[fd12:3456::1]/",
      "http://[fe80::1]/",
      "http://[::ffff:127.0.0.1]/",
      "http://[::ffff:169.254.169.254]/latest/meta-data/",
    ];
    for (const url of ipv6Blocked) {
      const res = validateTargetUrl(url);
      expect(res.allowed, `Expected IPv6 SSRF block for ${url}`).toBe(false);
      expect(res.verdict).toBe("BLOCK");
    }
  });

  it("blocks localhost, internal TLDs, single-label hosts, credentials, and non-HTTP schemes", () => {
    const cases: Array<[string, string]> = [
      ["http://localhost:3000", "SSRF_INTERNAL_HOST_BLOCK"],
      ["https://api.service.internal/v1", "SSRF_INTERNAL_HOST_BLOCK"],
      ["http://metadata.google.internal/computeMetadata/v1/", "SSRF_METADATA_BLOCK"],
      ["http://printer.local/", "SSRF_INTERNAL_HOST_BLOCK"],
      ["http://redis:6379/", "SSRF_INTERNAL_HOST_BLOCK"],
      ["https://admin:secret@example.com/", "SSRF_CREDENTIALS_BLOCK"],
      ["file:///etc/passwd", "SSRF_SCHEME_BLOCK"],
      ["ftp://example.com/file.txt", "SSRF_SCHEME_BLOCK"],
      ["gopher://127.0.0.1:6379/_INFO", "SSRF_SCHEME_BLOCK"],
      ["javascript:alert(1)", "SSRF_SCHEME_BLOCK"],
    ];
    for (const [url, expectedRule] of cases) {
      const res = validateTargetUrl(url);
      expect(res.allowed, `Expected block for ${url}`).toBe(false);
      expect(res.rule).toBe(expectedRule);
    }
  });

  it("allows valid public HTTP/HTTPS domains and auto-normalizes bare domains", () => {
    const ok1 = validateTargetUrl("https://usesitemirror.com");
    expect(ok1.allowed).toBe(true);
    expect(ok1.verdict).toBe("ALLOW");

    const ok2 = validateTargetUrl("github.com/noy23777");
    expect(ok2.allowed).toBe(true);
    expect(ok2.target).toBe("https://github.com/noy23777");

    const ok3 = validateTargetUrl("https://1.1.1.1/");
    expect(ok3.allowed).toBe(true);
  });
});

describe("Per-Host Circuit Breaker & Budgets", () => {
  it("transitions CLOSED -> OPEN -> HALF_OPEN -> CLOSED cleanly and re-opens on probe failure", () => {
    let clock = 1_000;
    const cb = new HostCircuitBreaker("api.example.com", 2, 5_000, () => clock);

    expect(cb.canExecute().allowed).toBe(true);
    expect(cb.snapshot().state).toBe("CLOSED");

    cb.recordFailure("HTTP 503");
    expect(cb.snapshot().state).toBe("CLOSED");

    cb.recordFailure("Timeout");
    expect(cb.snapshot().state).toBe("OPEN");
    expect(cb.canExecute().allowed).toBe(false);

    // Advance past cooldown -> enters HALF_OPEN
    clock += 5_001;
    const halfOpenGate = cb.canExecute();
    expect(halfOpenGate.allowed).toBe(true);
    expect(halfOpenGate.state).toBe("HALF_OPEN");

    // Failed half-open probe trips back to OPEN
    cb.recordFailure("Still failing");
    expect(cb.snapshot().state).toBe("OPEN");

    // Advance past second cooldown -> HALF_OPEN -> success -> CLOSED
    clock += 5_001;
    expect(cb.canExecute().state).toBe("HALF_OPEN");
    cb.recordSuccess();
    expect(cb.snapshot().state).toBe("CLOSED");
    expect(cb.snapshot().transitions.map((t) => `${t.from}->${t.to}`)).toEqual([
      "CLOSED->OPEN",
      "OPEN->HALF_OPEN",
      "HALF_OPEN->OPEN",
      "OPEN->HALF_OPEN",
      "HALF_OPEN->CLOSED",
    ]);
  });

  it("isolates hosts in CircuitBreakerRegistry", () => {
    const reg = new CircuitBreakerRegistry(2, 10_000);
    reg.forHost("a.example.com").recordFailure("err1");
    reg.forHost("a.example.com").recordFailure("err2");
    expect(reg.forHost("a.example.com").snapshot().state).toBe("OPEN");
    expect(reg.forHost("b.example.com").snapshot().state).toBe("CLOSED");
    expect(reg.snapshots()).toHaveLength(2);
  });

  it("enforces step, latency, and BYOK token/cost budgets", () => {
    let clock = 10_000;
    const tracker = new BudgetTracker(
      {
        ...DEFAULT_BUDGETS,
        maxSteps: 2,
        maxTotalLatencyMs: 500,
        maxByokTokens: 500,
        maxByokCostUsd: 0.01,
      },
      () => clock,
    );

    expect(tracker.checkStepBudget("step1").allowed).toBe(true);
    tracker.consumeStep();
    tracker.consumeStep();
    const stepBlocked = tracker.checkStepBudget("step3");
    expect(stepBlocked.allowed).toBe(false);
    expect(stepBlocked.rule).toBe("BUDGET_MAX_STEPS");

    // Latency budget test on fresh tracker
    const tracker2 = new BudgetTracker({ ...DEFAULT_BUDGETS, maxTotalLatencyMs: 500 }, () => clock);
    clock += 600;
    const latBlocked = tracker2.checkStepBudget("late_step");
    expect(latBlocked.allowed).toBe(false);
    expect(latBlocked.rule).toBe("BUDGET_MAX_LATENCY");

    // BYOK token & cost caps
    const tokBlocked = tracker.checkByokBudget(600, 0.002);
    expect(tokBlocked.allowed).toBe(false);
    expect(tokBlocked.rule).toBe("BUDGET_BYOK_TOKENS");

    const costBlocked = tracker.checkByokBudget(200, 0.02);
    expect(costBlocked.allowed).toBe(false);
    expect(costBlocked.rule).toBe("BUDGET_BYOK_COST");
  });

  it("computes bounded exponential backoff with deterministic mode", () => {
    const b1 = computeBackoffMs(1, 100, 1000, true);
    const b2 = computeBackoffMs(2, 100, 1000, true);
    const b5 = computeBackoffMs(5, 100, 1000, true);
    expect(b2).toBeGreaterThan(b1);
    expect(b5).toBeLessThanOrEqual(1000);
  });
});
