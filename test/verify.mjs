import assert from "node:assert/strict";
import http from "node:http";
import { spawnSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  auditSqlMigration,
  auditSqlQuery,
  generateSqlFixtures,
  getSampleMigrationAudit,
  getSampleQueryAudit,
  normalizeAndSplitSql,
  validateMigrationInput,
  validateQueryInput,
} from "../src/sqlEngine.js";
import { handleMcpRequest, MCP_TOOLS } from "../src/mcp.js";
import { routeRequest } from "../src/router.js";
import {
  buildSampleZipBuffer,
  buildZipBuffer,
  evaluateTransferReceipt,
  signKitToken,
  verifyKitToken,
} from "../src/txVerifier.js";
import { SQLGUARD_GUIDES } from "../src/config.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, "..");

// 1. Deterministic SQL firewall engine across all 5 calibrated fixtures
const fixturesRes = generateSqlFixtures({ scenario: "all" });
assert.equal(fixturesRes.count, 5);
for (const fx of fixturesRes.fixtures) {
  assert.equal(fx.actualVerdict, fx.expectedVerdict, `Fixture ${fx.scenario} verdict mismatch`);
}

// Comment stripping and string literal preservation
const split = normalizeAndSplitSql("/* hide */ SELECT 'a;b' AS s; -- comment\nDELETE FROM orders");
assert.equal(split.statements.length, 2);
assert.equal(split.strippedComments, 2);

const sampleDrop = getSampleQueryAudit("drop_truncate_unbounded_delete");
assert.equal(sampleDrop.verdict, "BLOCK");
assert.equal(sampleDrop.claudeCodeHook.hookSpecificOutput.permissionDecision, "deny");
assert.ok(sampleDrop.findings.some((f) => f.ruleId === "UNBOUNDED_DELETE_NO_WHERE"));
assert.ok(sampleDrop.findings.some((f) => f.ruleId === "DESTRUCTIVE_DROP_OR_TRUNCATE"));

const sampleCopy = getSampleQueryAudit("copy_program_sqli_exfil");
assert.equal(sampleCopy.verdict, "BLOCK");
assert.ok(sampleCopy.findings.some((f) => f.ruleId === "PG_RCE_COPY_PROGRAM"));

const sampleRls = getSampleQueryAudit("supabase_rls_using_true");
assert.equal(sampleRls.verdict, "BLOCK");
assert.ok(sampleRls.findings.some((f) => f.ruleId === "RLS_DISABLED_OR_BYPASSED"));

const sampleSafe = getSampleQueryAudit("safe_parameterized_select");
assert.equal(sampleSafe.verdict, "ALLOW");
assert.equal(sampleSafe.riskScore, 0);
assert.equal(sampleSafe.claudeCodeHook.hookSpecificOutput.permissionDecision, "allow");

const sampleMig = getSampleMigrationAudit();
assert.equal(sampleMig.verdict, "ASK_HUMAN");
assert.ok(sampleMig.findings.some((f) => f.ruleId === "MIGRATION_NON_CONCURRENT_INDEX"));

const blockMig = auditSqlMigration({
  content: "CREATE INDEX idx_a ON public.a (b); ALTER TABLE public.a ALTER COLUMN c TYPE bigint;",
});
assert.equal(blockMig.verdict, "BLOCK");
assert.ok(blockMig.findings.some((f) => f.ruleId === "MISSING_LOCK_STATEMENT_TIMEOUT"));

const singleNonConcMig = auditSqlMigration({
  content: "SET lock_timeout = '2s'; SET statement_timeout = '15s'; CREATE INDEX idx_a ON public.a (b);",
});
assert.equal(singleNonConcMig.verdict, "ASK_HUMAN");
assert.equal(singleNonConcMig.claudeCodeHook.hookSpecificOutput.permissionDecision, "ask");

// 2. Input validation checks
assert.equal(validateQueryInput({ sql: "" }).ok, false);
assert.equal(validateMigrationInput({ content: "" }).ok, false);
assert.equal(validateQueryInput({ sample: true }).ok, true);

// 3. ZIP & 5-chain USDC/USDT verifier
const fullZip = buildZipBuffer();
assert.equal(fullZip.subarray(0, 2).toString("utf8"), "PK");
const sampleZip = buildSampleZipBuffer();
assert.equal(sampleZip.subarray(0, 2).toString("utf8"), "PK");

const tok = signKitToken({ txHash: "0x" + "e".repeat(64), chain: "base", symbol: "USDC", amountUsd: 19 });
assert.equal(verifyKitToken(tok).valid, true);

const baseOk = evaluateTransferReceipt({
  chainKey: "base",
  receipt: {
    status: "0x1",
    logs: [
      {
        address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        topics: [
          "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
          "0x0000000000000000000000001111111111111111111111111111111111111111",
          "0x000000000000000000000000240c74a953fc04fe8cd713c68b53e94d9b449f8c",
        ],
        data: "0x" + (19_000_000n).toString(16),
      },
    ],
  },
});
assert.equal(baseOk.ok, true);
assert.equal(baseOk.amountUsd, 19);

// 4. MCP Tools & Read-Only Annotations
const mcpList = await handleMcpRequest({ jsonrpc: "2.0", id: 1, method: "tools/list" });
assert.equal(mcpList.result.tools.length, MCP_TOOLS.length);
for (const tool of mcpList.result.tools) {
  assert.equal(tool.annotations.readOnlyHint, true);
  assert.equal(tool.inputSchema.additionalProperties, false);
}
const mcpCall = await handleMcpRequest({
  jsonrpc: "2.0",
  id: 2,
  method: "tools/call",
  params: { name: "audit_sql_query", arguments: { sample: true } },
});
assert.ok(mcpCall.result.content[0].text.includes("UNBOUNDED_DELETE_NO_WHERE"));

// 5. HTTP Router end-to-end checks
const server = http.createServer((req, res) => routeRequest(req, res));
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const port = server.address().port;
const base = `http://127.0.0.1:${port}`;

try {
  for (const p of [
    "/",
    "/icon.svg",
    "/robots.txt",
    "/sitemap.xml",
    "/llms.txt",
    "/.well-known/x402.json",
    "/.well-known/mcp.json",
    "/openapi.json",
    "/api/health",
    "/api/sample/query",
    "/api/sample/migration",
    "/api/sample/fixtures",
    "/api/kit-manifest",
    "/api/sample-kit",
    "/report?scenario=drop_truncate_unbounded_delete",
    "/badge.svg?scenario=drop_truncate_unbounded_delete",
    `/guides/${SQLGUARD_GUIDES[0].slug}`,
  ]) {
    const r = await fetch(`${base}${p}`);
    assert.equal(r.status, 200, `Expected 200 for ${p}, got ${r.status}`);
    const rh = await fetch(`${base}${p}`, { method: "HEAD" });
    assert.equal(rh.status, 200, `Expected HEAD 200 for ${p}, got ${rh.status}`);
  }

  for (const paidPath of ["/api/sql/audit-query", "/api/sql/audit-migration", "/api/sql/fixtures"]) {
    const r = await fetch(`${base}${paidPath}`, { method: paidPath.endsWith("fixtures") ? "GET" : "POST" });
    assert.equal(r.status, 402, `Expected 402 on ${paidPath}`);
    assert.ok(r.headers.get("payment-required"), `Missing PAYMENT-REQUIRED on ${paidPath}`);
  }

  const dlRes = await fetch(`${base}/api/download-kit?token=${encodeURIComponent(tok)}`);
  assert.equal(dlRes.status, 200);
  const dlBuf = Buffer.from(await dlRes.arrayBuffer());
  assert.equal(dlBuf.subarray(0, 2).toString("utf8"), "PK");

  // 6. CLI stdio MCP + sample audit check
  const cliStdio = spawnSync("node", ["bin/cli.mjs", "--stdio"], {
    cwd: ROOT_DIR,
    input: JSON.stringify({ jsonrpc: "2.0", id: 9, method: "tools/list" }) + "\n",
    encoding: "utf8",
  });
  assert.equal(cliStdio.status, 0);
  assert.ok(cliStdio.stdout.includes("audit_sql_query"));

  const cliSample = spawnSync("node", ["bin/cli.mjs", "--audit", "--sample"], {
    cwd: ROOT_DIR,
    encoding: "utf8",
  });
  assert.equal(cliSample.status, 0);
  assert.ok(cliSample.stdout.includes("drop_truncate_unbounded_delete"));

  console.log("ALL SQLGUARD X402 TESTS PASSED");
} finally {
  server.close();
}
