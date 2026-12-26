export function renderMissionControlHtml(): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>VeriSwarm — Autonomous Multi-Agent Web Verification &amp; Cryptographic Evidence Orchestrator</title>
  <meta name="description" content="Edge-native 5-agent DAG orchestrator for live web security, performance, and agentic discoverability auditing with SSRF guardrails, circuit-breaker self-healing, and SHA-256 hash-chained evidence." />
  <meta property="og:title" content="VeriSwarm — Autonomous Multi-Agent Verification Orchestrator" />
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
        <span class="subtext">100% live HTTP/DOM/Manifest execution — zero mockups, zero API key required</span>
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
          <span class="badge ok">Zero-Storage · In-Memory Only</span>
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
          <div id="dagMeta" class="subtext">Ready — click Execute 5-Agent DAG to inspect live agent orchestration</div>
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
          "Mission " + trace.missionId + " · " + trace.totalLatencyMs + "ms total · " +
          trace.budgetUsage.stepsUsed + "/" + trace.budgetUsage.maxSteps + " steps · " +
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

        $("findingCount").textContent = report.findings.length + " verified finding(s) · 100% evidence-cited";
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
                '<div class="mono subtext">evidenceSha256: ' + esc(f.evidenceSha256.slice(0, 24)) + '…</div>' +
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
          "genesis: " + report.trace.genesisHash.slice(0, 14) + "… -> traceDigest: " + report.trace.traceDigest;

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
              'prev: ' + esc((ev ? ev.prevHash : "").slice(0, 12)) + '…<br/>' +
              'curr: <span style="color:#7dd3fc">' + esc((ev ? ev.entryHash : "").slice(0, 12)) + '…</span>' +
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
