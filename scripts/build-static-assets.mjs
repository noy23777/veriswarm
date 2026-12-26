import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import workerModule from "../edge-worker/worker.mjs";

const ROUTES = [
  { route: "/", outPath: "public/index.html" },
  { route: "/robots.txt", outPath: "public/robots.txt" },
  { route: "/sitemap.xml", outPath: "public/sitemap.xml" },
  { route: "/llms.txt", outPath: "public/llms.txt" },
  { route: "/.well-known/security.txt", outPath: "public/.well-known/security.txt" },
  { route: "/agent-manifest.json", outPath: "public/agent-manifest.json" },
];

async function main() {
  for (const { route, outPath } of ROUTES) {
    const res = await workerModule.fetch(
      new Request(`https://veriswarm.usesitemirror.com${route}`),
      {},
    );
    if (!res.ok) {
      throw new Error(`Failed to render static route ${route}: HTTP ${res.status}`);
    }
    const content = await res.text();
    mkdirSync(dirname(outPath), { recursive: true });
    writeFileSync(outPath, content, "utf8");
    const size = Buffer.byteLength(content, "utf8");
    console.log(`[build-static-assets] Wrote ${join(outPath)} (${size} bytes)`);
  }
}

main().catch((err) => {
  console.error("[build-static-assets] FAILED:", err);
  process.exit(1);
});
