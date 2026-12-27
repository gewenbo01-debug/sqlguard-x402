#!/usr/bin/env node
import fs from "node:fs";
import readline from "node:readline";
import {
  auditSqlMigration,
  auditSqlQuery,
  generateSqlFixtures,
  getSampleMigrationAudit,
  getSampleQueryAudit,
} from "../src/sqlEngine.js";
import { handleMcpRequest } from "../src/mcp.js";

const args = process.argv.slice(2);

function getArg(flag, fallback = null) {
  const idx = args.indexOf(flag);
  if (idx !== -1 && args[idx + 1] && !args[idx + 1].startsWith("--")) return args[idx + 1];
  return fallback;
}

if (args.includes("--stdio")) {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const rpc = JSON.parse(trimmed);
      const reply = await handleMcpRequest(rpc);
      if (reply !== null) process.stdout.write(`${JSON.stringify(reply)}\n`);
    } catch (err) {
      process.stdout.write(
        `${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: err.message } })}\n`
      );
    }
  });
} else if (args.includes("--audit")) {
  const target = getArg("--audit");
  if (args.includes("--sample") || !target) {
    console.log(JSON.stringify(getSampleQueryAudit(getArg("--scenario", "drop_truncate_unbounded_delete")), null, 2));
  } else {
    const sql = fs.existsSync(target) ? fs.readFileSync(target, "utf8") : target;
    const out = auditSqlQuery({ sql, agent: getArg("--agent", "cli") });
    console.log(JSON.stringify(out, null, 2));
    if (out.verdict === "BLOCK") process.exitCode = 1;
  }
} else if (args.includes("--migration")) {
  const targetFile = getArg("--migration");
  if (args.includes("--sample") || !targetFile) {
    console.log(JSON.stringify(getSampleMigrationAudit(), null, 2));
  } else {
    const out = auditSqlMigration({
      content: fs.readFileSync(targetFile, "utf8"),
      filename: targetFile,
    });
    console.log(JSON.stringify(out, null, 2));
    if (out.verdict === "BLOCK") process.exitCode = 1;
  }
} else if (args.includes("--fixtures")) {
  console.log(JSON.stringify(generateSqlFixtures({ scenario: getArg("--fixtures", "all") }), null, 2));
} else {
  console.log(`SQLGuard x402 CLI (https://sqlguard.psyverse.fun)
Usage:
  sqlguard-x402 --stdio
  sqlguard-x402 --audit "<sql>" [--agent claude-code]
  sqlguard-x402 --audit --sample [--scenario drop_truncate_unbounded_delete]
  sqlguard-x402 --migration <file.sql>
  sqlguard-x402 --fixtures [all|drop_truncate_unbounded_delete|...]`);
}
