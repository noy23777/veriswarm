import { build } from "esbuild";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync } from "node:fs";
import { dirname } from "node:path";

const OUTFILE = "edge-worker/worker.mjs";

async function main() {
  mkdirSync(dirname(OUTFILE), { recursive: true });

  const result = await build({
    entryPoints: ["src/worker.ts"],
    bundle: true,
    format: "esm",
    platform: "neutral",
    target: "es2022",
    mainFields: ["module", "main"],
    outfile: OUTFILE,
    minify: false,
    sourcemap: false,
    banner: {
      js: "// VeriSwarm Zero-Dependency Cloudflare Edge Worker ES Module (generated from src/worker.ts)",
    },
  });

  const code = readFileSync(OUTFILE, "utf8");
  const byteLen = Buffer.byteLength(code, "utf8");
  const sha256 = createHash("sha256").update(code, "utf8").digest("hex");

  // Enforce strict zero-external-import invariant
  const externalImports = [...code.matchAll(/^\s*import\s+.*from\s+["']([^"']+)["']/gm)].map(
    (m) => m[1],
  );
  if (externalImports.length > 0) {
    throw new Error(
      `Zero-dependency invariant violated! Found external imports: ${externalImports.join(", ")}`,
    );
  }

  console.log(`[build-worker] Built ${OUTFILE}`);
  console.log(`[build-worker] Size: ${byteLen} bytes (${(byteLen / 1024).toFixed(2)} KB)`);
  console.log(`[build-worker] SHA-256: ${sha256}`);
  console.log(`[build-worker] External imports: 0 (100% Web Standards zero-dep ESM)`);

  if (result.warnings.length > 0) {
    console.warn("[build-worker] Warnings:", result.warnings);
  }
}

main().catch((err) => {
  console.error("[build-worker] FAILED:", err);
  process.exit(1);
});
