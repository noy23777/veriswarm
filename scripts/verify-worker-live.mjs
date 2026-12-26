import assert from "node:assert/strict";
import workerModule from "../edge-worker/worker.mjs";

async function invoke(method, path, body) {
  const req = new Request(`https://veriswarm.usesitemirror.com${path}`, {
    method,
    headers: body ? { "Content-Type": "application/json" } : undefined,
    body: body ? JSON.stringify(body) : undefined,
  });
  const res = await workerModule.fetch(req, {});
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = null;
  }
  return { status: res.status, headers: res.headers, text, json };
}

async function main() {
  console.log("=== VeriSwarm edge-worker/worker.mjs Live Verification ===\n");

  // 1. Health & Profiles & UI
  const health = await invoke("GET", "/health");
  assert.equal(health.status, 200);
  assert.equal(health.json.service, "veriswarm");
  assert.equal(health.json.agents.length, 5);
  console.log(`[PASS] GET /health -> 200 (${health.json.agents.length} agents, zeroRuntimeDependencies=${health.json.zeroRuntimeDependencies})`);

  const profiles = await invoke("GET", "/api/profiles");
  assert.equal(profiles.status, 200);
  assert.equal(profiles.json.profiles.length, 4);
  console.log(`[PASS] GET /api/profiles -> 200 (${profiles.json.profiles.length} profiles)`);

  const ui = await invoke("GET", "/");
  assert.equal(ui.status, 200);
  assert.ok(ui.text.includes("VeriSwarm Mission Control"));
  console.log(`[PASS] GET / -> 200 HTML (${Buffer.byteLength(ui.text, "utf8")} bytes)`);

  // 2. Direct SSRF Attack Block at Intake
  const ssrfDirect = await invoke("POST", "/api/missions/run", {
    targetUrl: "http://169.254.169.254/latest/meta-data/",
    profile: "production_readiness",
  });
  assert.equal(ssrfDirect.status, 200);
  assert.equal(ssrfDirect.json.auditor.resilienceStatus, "blocked");
  assert.equal(ssrfDirect.json.auditor.guardrailBlocks, 1);
  assert.equal(ssrfDirect.json.auditor.integrityValid, true);
  console.log(`[PASS] POST /api/missions/run (SSRF 169.254.169.254) -> BLOCKED cleanly (${ssrfDirect.json.auditor.policyViolations[0]})`);

  // 3. Live Real-World Target Audit (usesitemirror.com)
  const liveRun = await invoke("POST", "/api/missions/run", {
    targetUrl: "https://usesitemirror.com",
    profile: "production_readiness",
  });
  assert.equal(liveRun.status, 200);
  assert.equal(liveRun.json.auditor.integrityValid, true);
  assert.equal(liveRun.json.trace.dag.nodes.length, 5);
  console.log(
    `[PASS] LIVE Audit https://usesitemirror.com -> Grade ${liveRun.json.scores.grade} (${liveRun.json.scores.overall}/100), ` +
    `${liveRun.json.trace.evidenceChain.length} SHA-256 steps, ${liveRun.json.trace.totalLatencyMs}ms, digest=${liveRun.json.trace.traceDigest.slice(0, 16)}...`,
  );

  // 4. Live Fault-Injection: HTTP 503 Self-Healing Retry
  const retryRun = await invoke("POST", "/api/missions/run", {
    targetUrl: "https://usesitemirror.com",
    profile: "production_readiness",
    simulateFailure: "http_503",
  });
  assert.equal(retryRun.status, 200);
  assert.equal(retryRun.json.auditor.integrityValid, true);
  const inspectorRetry = retryRun.json.trace.dag.nodes.find((n) => n.id === "node-inspector");
  assert.equal(inspectorRetry.recoveryPath, "exponential_backoff_retry");
  assert.ok(inspectorRetry.retryCount >= 1);
  console.log(`[PASS] Fault-Injection http_503 -> self-healed via ${inspectorRetry.recoveryPath} (retries=${inspectorRetry.retryCount})`);

  // 5. Live Fault-Injection: Timeout -> Circuit Breaker OPEN + Graceful Fallback
  const timeoutRun = await invoke("POST", "/api/missions/run", {
    targetUrl: "https://usesitemirror.com",
    profile: "production_readiness",
    simulateFailure: "timeout",
  });
  assert.equal(timeoutRun.status, 200);
  assert.equal(timeoutRun.json.auditor.resilienceStatus, "degraded_recovered");
  const cbOpen = timeoutRun.json.trace.circuitBreakers.some((cb) => cb.state === "OPEN");
  assert.equal(cbOpen, true);
  console.log(`[PASS] Fault-Injection timeout -> Circuit Breaker OPEN + fallback_headers_only recovery`);

  // 6. Live Fault-Injection: Schema Drift -> Auto-Repair
  const driftRun = await invoke("POST", "/api/missions/run", {
    targetUrl: "https://usesitemirror.com",
    profile: "production_readiness",
    simulateFailure: "schema_drift",
  });
  assert.equal(driftRun.status, 200);
  const inspectorDrift = driftRun.json.trace.dag.nodes.find((n) => n.id === "node-inspector");
  assert.equal(inspectorDrift.recoveryPath, "schema_drift_repair");
  console.log(`[PASS] Fault-Injection schema_drift -> detected & repaired via ${inspectorDrift.recoveryPath}`);

  // 6b. Live Fault-Injection: Mid-Flight SSRF Attack -> Policy Block
  const ssrfMidRun = await invoke("POST", "/api/missions/run", {
    targetUrl: "https://usesitemirror.com",
    profile: "production_readiness",
    simulateFailure: "ssrf_attack",
  });
  assert.equal(ssrfMidRun.status, 200);
  assert.equal(ssrfMidRun.json.auditor.integrityValid, true);
  assert.ok(ssrfMidRun.json.auditor.guardrailBlocks >= 1);
  console.log(`[PASS] Fault-Injection ssrf_attack -> mid-flight metadata probe blocked (blocks=${ssrfMidRun.json.auditor.guardrailBlocks})`);

  // 7. Trace Integrity Verify (Valid + Tampered)
  const verified = await invoke("POST", "/api/traces/verify", { trace: liveRun.json.trace });
  assert.equal(verified.status, 200);
  assert.equal(verified.json.valid, true);
  console.log(`[PASS] POST /api/traces/verify (intact) -> valid=true (${verified.json.verifiedSteps}/${verified.json.totalSteps})`);

  const tamperedTrace = JSON.parse(JSON.stringify(liveRun.json.trace));
  tamperedTrace.evidenceChain[1].payload.tampered = true;
  const tamperedRes = await invoke("POST", "/api/traces/verify", { trace: tamperedTrace });
  assert.equal(tamperedRes.status, 200);
  assert.equal(tamperedRes.json.valid, false);
  assert.equal(tamperedRes.json.brokenAtStep, 2);
  console.log(`[PASS] POST /api/traces/verify (tampered) -> valid=false, caught at step ${tamperedRes.json.brokenAtStep}`);

  // 8. Trace Diff
  const diffRes = await invoke("POST", "/api/traces/diff", {
    baseline: liveRun.json.trace,
    candidate: driftRun.json.trace,
  });
  assert.equal(diffRes.status, 200);
  assert.equal(diffRes.json.integrity.baselineValid, true);
  assert.equal(diffRes.json.integrity.candidateValid, true);
  console.log(`[PASS] POST /api/traces/diff -> summary=${diffRes.json.summary}, regressions=${diffRes.json.regressionCount}`);

  console.log("\n=== ALL LIVE WORKER CHECKS PASSED ===");
}

main().catch((err) => {
  console.error("[VERIFY FAILED]", err);
  process.exit(1);
});
