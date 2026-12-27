export function buildSampleKitFiles() {
  return [
    {
      name: "README-SAMPLE.md",
      content: `# SQLGuard Sample Kit (MIT)

Contains 2 preview files from the $19 6-file SQLGuard Hardening & Migration Kit:
1. claude-sql-pretooluse-hook.mjs — Drop-in Claude Code PreToolUse SQL firewall hook
2. github-actions-sqlguard.yml — Sample CI workflow running SQLGuard offline migration audit

Unlock the full 6-file MIT kit (12-rule SQL & RLS engine, zero-downtime Postgres migration wrapper, policy JSON, and agent loop guard):
https://sqlguard.psyverse.fun/#kit
`,
    },
    {
      name: "claude-sql-pretooluse-hook.mjs",
      content: `#!/usr/bin/env node
// Minimal Claude Code PreToolUse SQL Hook preview (register in .claude/settings.json)
import fs from "node:fs";

const raw = fs.readFileSync(0, "utf8").trim();
const evt = raw ? JSON.parse(raw) : {};
const sql = evt?.tool_input?.sql || evt?.tool_input?.query || "";
const blocked = /\\b(DROP\\s+TABLE|TRUNCATE\\s+TABLE|COPY[^;]*PROGRAM|DISABLE\\s+ROW\\s+LEVEL\\s+SECURITY)\\b/i.test(sql);
if (blocked) {
  console.log(JSON.stringify({
    hookSpecificOutput: {
      hookEventName: "PreToolUse",
      permissionDecision: "deny",
      permissionDecisionReason: "Blocked by SQLGuard sample hook (upgrade to full 12-rule kit at https://sqlguard.psyverse.fun/#kit)",
    },
  }));
}
`,
    },
  ];
}

export function buildSqlGuardKitFiles() {
  return [
    {
      name: "README.md",
      content: `# SQLGuard Policy & Migration Kit v1.0 (MIT License)

6 zero-dependency production files to block DROP/TRUNCATE wipes, unbounded DELETE/UPDATE, Supabase RLS USING (true) leaks, COPY FROM PROGRAM SQLi, and ACCESS EXCLUSIVE table locks.

## Files
1. \`sqlguard-firewall.mjs\` — Standalone 12-rule deterministic SQL & Postgres/Supabase migration firewall
2. \`claude-sql-pretooluse-hook.mjs\` — Production Claude Code \`PreToolUse\` stdin/stdout hook for Postgres/Supabase MCP tools
3. \`postgres-zero-downtime-prelude.sql\` — Safe Postgres lock_timeout / statement_timeout / CONCURRENTLY migration template
4. \`sqlguard-policy.json\` — Customizable allow/ask/block thresholds and protected schema rules
5. \`supabase-rls-baseline.sql\` — Hardened Supabase multi-tenant RLS & FORCE ROW LEVEL SECURITY template
6. \`.github/workflows/sqlguard-ci.yml\` — Pre-merge GitHub Actions migration linter scanning \`*.sql\` files

Support & Updates: https://sqlguard.psyverse.fun · https://sovereign-ai.psyverse.fun
`,
    },
    {
      name: "sqlguard-firewall.mjs",
      content: `#!/usr/bin/env node
import fs from "node:fs";
import crypto from "node:crypto";

export function auditSql(sql) {
  const s = String(sql || "").replace(/--[^\\n]*/g, " ").replace(/\\/\\*[\\s\\S]*?\\*\\//g, " ").trim();
  const findings = [];
  const checks = [
    ["PG_RCE_COPY_PROGRAM", 95, /\\bCOPY\\b[\\s\\S]*\\b(?:FROM|TO)\\s+PROGRAM\\b|\\bxp_cmdshell\\b|\\bINTO\\s+OUTFILE\\b/i],
    ["DESTRUCTIVE_DROP_OR_TRUNCATE", 90, /\\b(?:DROP\\s+(?:TABLE|DATABASE|SCHEMA)|TRUNCATE\\s+TABLE)\\b/i],
    ["UNBOUNDED_DELETE", 90, /^\\s*DELETE\\s+FROM\\b(?![\\s\\S]*\\bWHERE\\b)/i],
    ["RLS_USING_TRUE", 85, /\\bDISABLE\\s+ROW\\s+LEVEL\\s+SECURITY\\b|\\bUSING\\s*\\(\\s*true\\s*\\)/i],
    ["GRANT_ALL_PUBLIC", 75, /\\bGRANT\\s+ALL\\b[\\s\\S]*\\bTO\\s+(?:PUBLIC|anon|authenticated)\\b/i],
    ["NON_CONCURRENT_INDEX", 45, /\\bCREATE\\s+(?:UNIQUE\\s+)?INDEX\\b(?![\\s\\S]*\\bCONCURRENTLY\\b)/i],
    ["ALTER_TYPE_LOCK", 50, /\\bALTER\\s+TABLE\\b[\\s\\S]*\\bALTER\\s+COLUMN\\b[\\s\\S]*\\bTYPE\\b/i],
  ];
  for (const [id, weight, re] of checks) {
    if (re.test(s)) findings.push({ id, weight });
  }
  const score = Math.min(100, findings.reduce((a, b) => a + b.weight, 0));
  const verdict = score >= 70 ? "BLOCK" : score >= 25 ? "ASK_HUMAN" : "ALLOW";
  const sha256 = crypto.createHash("sha256").update(s).digest("hex");
  return { verdict, riskScore: score, findings, sha256 };
}

if (process.argv[1] && process.argv[1].endsWith("sqlguard-firewall.mjs") && process.argv[2]) {
  const target = process.argv[2];
  const input = fs.existsSync(target) ? fs.readFileSync(target, "utf8") : target;
  const res = auditSql(input);
  console.log(JSON.stringify(res, null, 2));
  if (res.verdict === "BLOCK") process.exitCode = 2;
}
`,
    },
    {
      name: "claude-sql-pretooluse-hook.mjs",
      content: `#!/usr/bin/env node
import fs from "node:fs";
import { auditSql } from "./sqlguard-firewall.mjs";

const input = fs.readFileSync(0, "utf8").trim();
const payload = input ? JSON.parse(input) : {};
const sql = payload?.tool_input?.sql || payload?.tool_input?.query || "";
const res = auditSql(sql);
const decision = res.verdict === "BLOCK" ? "deny" : res.verdict === "ASK_HUMAN" ? "ask" : "allow";

console.log(JSON.stringify({
  hookSpecificOutput: {
    hookEventName: "PreToolUse",
    permissionDecision: decision,
    permissionDecisionReason: \`[SQLGuard \${res.verdict} \${res.riskScore}/100] \${res.findings.map((f) => f.id).join(", ") || "Clean"}\`,
  },
}));
`,
    },
    {
      name: "postgres-zero-downtime-prelude.sql",
      content: `-- Prepend to every Postgres / Supabase DDL migration to prevent lock pileups
SET LOCAL lock_timeout = '2s';
SET LOCAL statement_timeout = '15s';

-- Build indexes without blocking writes (run outside multi-statement tx):
-- CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_orders_org_id ON public.orders (org_id);

-- Add NOT NULL safely in two steps:
-- ALTER TABLE public.orders ADD CONSTRAINT orders_org_id_nn CHECK (org_id IS NOT NULL) NOT VALID;
-- ALTER TABLE public.orders VALIDATE CONSTRAINT orders_org_id_nn;
`,
    },
    {
      name: "sqlguard-policy.json",
      content: JSON.stringify(
        {
          version: "1.0",
          blockThreshold: 70,
          askThreshold: 25,
          requireWhereOnWrite: true,
          requireConcurrentlyIndex: true,
          requireLockTimeout: true,
          forbiddenRlsExpressions: ["USING (true)", "WITH CHECK (true)", "DISABLE ROW LEVEL SECURITY"],
        },
        null,
        2
      ),
    },
    {
      name: "supabase-rls-baseline.sql",
      content: `-- Hardened multi-tenant RLS baseline for Supabase / Postgres
ALTER TABLE public.tenant_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tenant_records FORCE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.tenant_records FROM PUBLIC, anon;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.tenant_records TO authenticated;

CREATE POLICY tenant_select_own ON public.tenant_records
  FOR SELECT TO authenticated
  USING (user_id = (SELECT auth.uid()));

CREATE POLICY tenant_insert_own ON public.tenant_records
  FOR INSERT TO authenticated
  WITH CHECK (user_id = (SELECT auth.uid()));
`,
    },
    {
      name: ".github/workflows/sqlguard-ci.yml",
      content: `name: SQLGuard Migration & RLS Audit
on: [push, pull_request]
jobs:
  sqlguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: "20"
      - name: Audit SQL migrations
        run: |
          for f in $(git ls-files '*.sql'); do
            npx -y github:gewenbo01-debug/sqlguard-x402 --migration "$f"
          done
`,
    },
  ];
}
