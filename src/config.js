export const PORT = Number(process.env.PORT || 3000);
export const SERVICE_ID = "io.github.gewenbo01-debug/sqlguard-x402";
export const SERVICE_NAME = "SQLGuard x402";
export const SERVICE_VERSION = "1.0.0";
export const CANONICAL_URL = "https://sqlguard.psyverse.fun";
export const HUB_URL = "https://sovereign-ai.psyverse.fun";
export const PAYMENT_PORTAL = "https://psyverse.fun/payment";
export const PAYPAL_URL = "https://paypal.me/gewenbo888/19";
export const GITHUB_REPO_URL = "https://github.com/gewenbo01-debug/sqlguard-x402";
export const GLAMA_CONNECTOR_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/sqlguard-x402";
export const GLAMA_BADGE_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/sqlguard-x402/badge.svg";

export const PAY_TO_ADDRESS = "0x240C74A953Fc04Fe8cD713c68b53e94d9b449F8C";
export const BASE_USDC_ADDRESS = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const FACILITATOR_URL = process.env.X402_FACILITATOR_URL || "https://facilitator.payai.network";

export const LICENSE_SIGNING_SECRET =
  process.env.LICENSE_SIGNING_SECRET || "sqlguard-x402-v1-hmac-signing-key-gewenbo";

export const PRICING = {
  auditQueryUsd: 0.002,
  auditQueryAtomic: "2000",
  auditMigrationUsd: 0.003,
  auditMigrationAtomic: "3000",
  fixturesUsd: 0.002,
  fixturesAtomic: "2000",
  kitUsd: 19,
};

export const EVM_PAYMENT_CHAINS = {
  base: {
    id: "base",
    chainId: 8453,
    name: "Base Mainnet",
    rpc: process.env.BASE_RPC_URL || "https://base-rpc.publicnode.com",
    tokens: {
      USDC: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    },
    decimals: 6,
    explorer: "https://basescan.org/tx/",
  },
  arbitrum: {
    id: "arbitrum",
    chainId: 42161,
    name: "Arbitrum One",
    rpc: process.env.ARBITRUM_RPC_URL || "https://arbitrum-one-rpc.publicnode.com",
    tokens: {
      USDC: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
      USDT: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9",
    },
    decimals: 6,
    explorer: "https://arbiscan.io/tx/",
  },
  polygon: {
    id: "polygon",
    chainId: 137,
    name: "Polygon PoS",
    rpc: process.env.POLYGON_RPC_URL || "https://polygon-bor-rpc.publicnode.com",
    tokens: {
      USDC: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
      USDT: "0xc2132D05D31c914a87C6611C10748AEb04B58e8F",
    },
    decimals: 6,
    explorer: "https://polygonscan.com/tx/",
  },
  ethereum: {
    id: "ethereum",
    chainId: 1,
    name: "Ethereum Mainnet",
    rpc: process.env.ETH_RPC_URL || "https://ethereum-rpc.publicnode.com",
    tokens: {
      USDC: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
      USDT: "0xdAC17F958D2ee523a2206206994597C13D831ec7",
    },
    decimals: 6,
    explorer: "https://etherscan.io/tx/",
  },
  optimism: {
    id: "optimism",
    chainId: 10,
    name: "Optimism",
    rpc: process.env.OPTIMISM_RPC_URL || "https://mainnet.optimism.io",
    tokens: {
      USDC: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85",
      USDT: "0x94b008aA00579c1307B0EF2c499aD98a8ce58e58",
    },
    decimals: 6,
    explorer: "https://optimistic.etherscan.io/tx/",
  },
};

export const SAMPLE_SCENARIOS = [
  { mode: "query", scenario: "drop_truncate_unbounded_delete", label: "DROP TABLE + Unbounded DELETE Without WHERE (BLOCK)" },
  { mode: "query", scenario: "copy_program_sqli_exfil", label: "COPY FROM PROGRAM RCE & Stacked SQLi (BLOCK)" },
  { mode: "query", scenario: "supabase_rls_using_true", label: "Supabase RLS USING (true) & GRANT ALL PUBLIC (BLOCK)" },
  { mode: "migration", scenario: "pg_lock_migration_trap", label: "Postgres Table-Lock Migration Without CONCURRENTLY (ASK_HUMAN)" },
  { mode: "query", scenario: "safe_parameterized_select", label: "Safe Parameterized SELECT With LIMIT (ALLOW)" },
  { mode: "fixtures", scenario: "all", label: "Generate All 5 SQL & Migration Chaos Fixtures" },
];

export const SQLGUARD_GUIDES = [
  {
    slug: "postgres-zero-downtime-migration-lock-checklist",
    title: "Postgres Zero-Downtime Migrations: Catch ACCESS EXCLUSIVE Table Locks Before Prod Outages",
    description:
      "Deterministic sub-5ms DDL migration firewall catching non-concurrent index builds, table-rewrite ALTER TYPE locks, and missing lock_timeout guardrails.",
    summary:
      "AI coding agents frequently generate clean-looking SQL migrations that acquire ACCESS EXCLUSIVE table locks on live Postgres tables, blocking every read and write until connection pools collapse.",
    competitor: "Manual PR review or staging dry-runs",
    competitorRule:
      "Empty staging tables finish ALTER TABLE and CREATE INDEX in 12ms, hiding production table locks that stall live traffic for minutes.",
    pitfalls: [
      "Running CREATE INDEX instead of CREATE INDEX CONCURRENTLY blocks all writes for the entire index build.",
      "ALTER TABLE ... ALTER COLUMN ... TYPE rewrites the full heap under an ACCESS EXCLUSIVE lock.",
      "Omitting SET lock_timeout = '2s' causes a queued DDL statement to pile up every subsequent SELECT behind it.",
    ],
    rows: [
      ["Gate Latency", "< 5 ms deterministic SQL parser/AST check", "15-45 min manual review or staging drift"],
      ["Lock Hazard Detection", "12 DDL & RLS rules (CONCURRENTLY, NOT VALID, lock_timeout)", "Catches syntax errors only"],
      ["Hook Integration", "Claude Code PreToolUse JSON + GitHub Actions CLI", "Ad-hoc DBA Slack pings"],
      ["Automation Cost", "$0.002 Base USDC (or $19 MIT kit)", "$4,200+ per production outage"],
    ],
    faqs: [
      {
        q: "How does SQLGuard detect Postgres table-locking DDL statements?",
        a: "SQLGuard parses SQL statements deterministically, strips comments and string literals safely, and flags CREATE/DROP INDEX without CONCURRENTLY, ALTER COLUMN TYPE table rewrites, VACUUM FULL, and missing lock_timeout guards.",
      },
      {
        q: "Does SQLGuard work with Supabase migrations and Prisma/Drizzle SQL files?",
        a: "Yes. Any plain `.sql` migration file or multi-statement DDL string from Supabase CLI, Drizzle, or Prisma can be audited via HTTP, MCP, or `--migration` CLI.",
      },
      {
        q: "Why does missing SET lock_timeout break production even on fast migrations?",
        a: "If a single long-running analytics query holds a read lock when ALTER TABLE starts, the DDL waits for an ACCESS EXCLUSIVE lock and blocks every new SELECT behind it unless lock_timeout aborts safely.",
      },
      {
        q: "Can coding agents bypass SQLGuard using comments or stacked queries?",
        a: "No. SQLGuard strips inline `--` and `/* ... */` comments before rule matching and detects multi-statement stacked queries (`;`) in single-query tool calls.",
      },
      {
        q: "When is a full Postgres staging cluster still required?",
        a: "Use SQLGuard for sub-5ms pre-execution syntax, lock-hazard, and RLS gates; still run live Postgres dry-runs when verifying complex PL/pgSQL trigger side effects or custom extensions.",
      },
    ],
  },
  {
    slug: "supabase-rls-policy-audit-ai-agents",
    title: "Supabase RLS Security Audit: Catch USING (true), Disabled RLS & Anon Table Leaks",
    description:
      "Stop AI-generated Supabase migrations from disabling Row Level Security or shipping permissive USING (true) policies to anon/public roles.",
    summary:
      "Coding agents fixing permission errors often emit DISABLE ROW LEVEL SECURITY or CREATE POLICY ... USING (true), exposing every tenant row to any client holding the public anon key.",
    competitor: "Manual Supabase dashboard inspection",
    competitorRule:
      "Dashboard checks happen after migrations hit staging or prod, whereas PreToolUse and CI checks block permissive policies before git push.",
    pitfalls: [
      "CREATE POLICY ... FOR ALL TO public USING (true) silently opens read and write access to unauthenticated anon callers.",
      "ALTER TABLE ... DISABLE ROW LEVEL SECURITY removes tenant isolation in one line.",
      "GRANT ALL ON TABLE ... TO anon, authenticated bypasses granular column and role boundaries.",
    ],
    rows: [
      ["RLS Policy Check", "Flags USING (true), WITH CHECK (true), DISABLE RLS, GRANT ALL", "Manual policy inspection per table"],
      ["Execution Speed", "< 5 ms zero-network deterministic check", "Minutes per dashboard review"],
      ["Agent Hook Output", "Native Claude Code PreToolUse deny/ask/allow", "Post-deploy breach alerts"],
      ["Pricing", "$0.002 Base USDC per check or $19 MIT kit", "Data leak & incident cleanup"],
    ],
    faqs: [
      {
        q: "Why do coding agents write USING (true) in Supabase RLS policies?",
        a: "When an agent hits a 403 or empty result during local testing, it frequently relaxes the policy to `USING (true)` to make tests pass, exposing all rows in production.",
      },
      {
        q: "Does SQLGuard flag GRANT ALL to PUBLIC or anon?",
        a: "Yes. Any GRANT ALL or CREATE USER ... SUPERUSER statement is flagged under `PRIV_GRANT_ALL_PUBLIC`.",
      },
      {
        q: "Can SQLGuard run offline in CI before Supabase db push?",
        a: "Yes. Run `npx -y github:gewenbo01-debug/sqlguard-x402 --migration supabase/migrations/001.sql` in GitHub Actions with zero API keys.",
      },
      {
        q: "Does SQLGuard catch WITH CHECK (true) on INSERT and UPDATE policies?",
        a: "Yes. Both `USING (true)` and `WITH CHECK (true)` trigger `RLS_DISABLED_OR_BYPASSED` with `BLOCK` verdict.",
      },
      {
        q: "How can I fix a public lookup table that intentionally allows read-only anon access?",
        a: "Scope the policy explicitly to `FOR SELECT TO anon, authenticated` with a specific predicate or serve public reference data from a dedicated read-only view.",
      },
    ],
  },
  {
    slug: "block-unbounded-delete-drop-in-postgres-mcp",
    title: "Block DROP TABLE & Unbounded DELETE Without WHERE in Postgres MCP Servers",
    description:
      "Protect production and staging databases connected to Claude Code, Cursor, or OpenClaw MCP servers with a sub-5ms SQL firewall.",
    summary:
      "Giving an AI agent direct Postgres or SQLite MCP access without a deterministic SQL firewall turns one misinterpreted table name or missing WHERE clause into irreversible data loss.",
    competitor: "Read-only DB role alone",
    competitorRule:
      "Read-only Postgres roles cannot prevent stacked queries or SELECT * egress against staging/dev write roles used by coding agents during migrations.",
    pitfalls: [
      "DELETE FROM orders; without a WHERE clause wipes the entire table immediately.",
      "UPDATE users SET role = 'admin'; without WHERE mutates every row.",
      "Tautologies like WHERE 1=1 added by template generators nullify delete safety.",
    ],
    rows: [
      ["Destructive DML", "Blocks DROP, TRUNCATE, unbounded DELETE & UPDATE", "Irreversible without PITR restore"],
      ["Stacked Query Check", "Detects multi-statement SQL injection payloads", "Often allowed by raw driver exec"],
      ["Safe Rewrite Hints", "Returns exact safe parameterization & LIMIT rewrites", "Generic syntax failure"],
      ["Cost", "$0.002 Base USDC per call", "Hours of backup restoration"],
    ],
    faqs: [
      {
        q: "What happens if an agent runs DELETE FROM users WHERE 1=1?",
        a: "SQLGuard treats tautological predicates like `WHERE 1=1` or `WHERE true` on DELETE/UPDATE as an unbounded destructive write (`BLOCK`).",
      },
      {
        q: "Does SQLGuard allow safe parameterized SELECT queries?",
        a: "Yes. Parameterized queries like `SELECT id, email FROM users WHERE org_id = $1 LIMIT 50` score 0 and return `ALLOW`.",
      },
      {
        q: "Are my SQL queries or table names logged?",
        a: "No. SQLGuard audits payloads statelessly in memory and returns only the findings and SHA-256 receipt.",
      },
      {
        q: "Can SQLGuard protect SQLite and MySQL MCP servers as well as Postgres?",
        a: "Yes. Unbounded DELETE/UPDATE, DROP/TRUNCATE, and stacked queries are caught across Postgres, MySQL, and SQLite syntax.",
      },
      {
        q: "Does SQLGuard block SELECT * queries without LIMIT?",
        a: "It surfaces a low-severity `UNBOUNDED_SELECT_STAR` advisory while keeping safe read queries allowed unless destructive rules fire.",
      },
    ],
  },
  {
    slug: "detect-copy-from-program-sqli-and-exfiltration",
    title: "Stop COPY FROM PROGRAM RCE, pg_read_file & SQL Injection Exfiltration in AI Loops",
    description:
      "Catch OS command execution via Postgres COPY FROM PROGRAM, MySQL INTO OUTFILE, xp_cmdshell, and UNION/sleep SQLi sinks before queries execute.",
    summary:
      "Prompt-injected database rows or untrusted inputs inside agent tool loops can trigger OS command execution and arbitrary file reads through built-in SQL RCE primitives.",
    competitor: "WAF signature rules",
    competitorRule:
      "Perimeter WAFs sit in front of HTTP routes, leaving internal AI agent-to-database MCP tool calls completely uninspected.",
    pitfalls: [
      "Postgres COPY table FROM PROGRAM executes arbitrary shell commands as the postgres OS user.",
      "pg_read_file('/etc/passwd') and lo_import exfiltrate host secrets over SQL channels.",
      "Template string interpolation (${input} or %s) inside agent-written code creates latent SQLi.",
    ],
    rows: [
      ["RCE & File Primitives", "Blocks COPY PROGRAM, xp_cmdshell, INTO OUTFILE, pg_read_file", "Bypassed by internal MCP calls"],
      ["Interpolation Check", "Flags ${...}, {{...}}, and string-concatenated SQL", "Missed by runtime DB drivers"],
      ["SQLi Tautology & Sleep", "Flags UNION SELECT, pg_sleep, WAITFOR DELAY", "Executes inside DB worker"],
      ["Pricing", "$0.002 Base USDC / $19 MIT kit", "Full host compromise"],
    ],
    faqs: [
      {
        q: "Can SQLGuard inspect SQL generated inside TypeScript or Python templates?",
        a: "Yes. Passing raw template SQL containing `${...}`, `{{...}}`, or `' + var` triggers `RAW_INTERPOLATION_SINK` with parameterized `$1` rewrite guidance.",
      },
      {
        q: "How fast is the SQLGuard check inside an agent tool loop?",
        a: "Every query check executes locally or over HTTP in under 5ms engine time with zero external LLM calls.",
      },
      {
        q: "Which database dialects are supported?",
        a: "Rules cover PostgreSQL, Supabase, MySQL/MariaDB, SQLite, and SQL Server dangerous primitives.",
      },
      {
        q: "Does SQLGuard detect time-based blind SQLi like pg_sleep or WAITFOR DELAY?",
        a: "Yes. `pg_sleep()`, `sleep()`, `benchmark()`, and `WAITFOR DELAY` are flagged under `UNION_OR_TAUTOLOGY_SQLI`.",
      },
      {
        q: "Can I self-host the entire SQLGuard ruleset offline with zero external calls?",
        a: "Yes. Both the open CLI (`--stdio` / `--audit`) and the $19 MIT Hardening Kit run 100% locally in Node.js 20+.",
      },
    ],
  },
];
