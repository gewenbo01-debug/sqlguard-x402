import { CANONICAL_URL, PRICING, SERVICE_ID, SERVICE_NAME, SERVICE_VERSION } from "./config.js";
import {
  auditSqlMigration,
  auditSqlQuery,
  generateSqlFixtures,
  getSampleMigrationAudit,
  getSampleQueryAudit,
  validateMigrationInput,
  validateQueryInput,
} from "./sqlEngine.js";
import { buildPaymentRequiredBody, extractPaymentHeader, verifyAndSettleX402 } from "./x402.js";

const TOOL_LIST = [
  {
    name: "audit_sql_query",
    description:
      "Deterministic pre-exec SQL firewall: detects DROP/TRUNCATE wipes, unbounded DELETE/UPDATE without WHERE, COPY FROM PROGRAM RCE, stacked SQLi & Supabase RLS bypasses, and emits Claude Code PreToolUse hook JSON.",
    annotations: {
      title: "Coding-Agent SQL Query Firewall",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        sql: { type: "string", maxLength: 32768, description: "Raw SQL query string to audit before database execution" },
        dialect: { type: "string", description: "SQL dialect label (postgres, mysql, sqlite)" },
        agent: { type: "string", description: "Optional agent name (claude-code, codex-cli, cursor)" },
        sample: { type: "boolean", description: "Return calibrated DROP + unbounded DELETE sample audit" },
      },
    },
  },
  {
    name: "audit_sql_migration",
    description:
      "Audit Postgres/Supabase DDL migration scripts for ACCESS EXCLUSIVE table locks (non-concurrent CREATE/DROP INDEX, ALTER COLUMN TYPE), missing lock_timeout guards, and permissive RLS policies.",
    annotations: {
      title: "Zero-Downtime SQL Migration & RLS Auditor",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        content: { type: "string", maxLength: 65536, description: "Multi-statement SQL migration script" },
        filename: { type: "string", description: "Optional migration filename label" },
        dialect: { type: "string", description: "SQL dialect label (default postgres)" },
        sample: { type: "boolean", description: "Return calibrated Postgres table-lock migration audit sample" },
      },
    },
  },
  {
    name: "generate_sql_fixtures",
    description:
      "Generate deterministic regression test fixtures for coding-agent SQL firewalls (unbounded DELETE, COPY PROGRAM SQLi, Supabase RLS USING (true), lock-heavy DDL migration, safe SELECT).",
    annotations: {
      title: "SQL Firewall Chaos Fixtures",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        scenario: {
          type: "string",
          enum: [
            "all",
            "drop_truncate_unbounded_delete",
            "copy_program_sqli_exfil",
            "supabase_rls_using_true",
            "pg_lock_migration_trap",
            "safe_parameterized_select",
          ],
          description: "Fixture scenario to generate (default all)",
        },
      },
    },
  },
  {
    name: "get_sqlguard_health",
    description: "Check SQLGuard x402 service health, Base USDC treasury address, and deterministic rule engine status.",
    annotations: {
      title: "SQLGuard Service Health",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {},
    },
  },
];

export const MCP_TOOLS = TOOL_LIST;

function jsonRpcResult(id, result) {
  return { jsonrpc: "2.0", id: id ?? null, result };
}

function jsonRpcError(id, code, message) {
  return { jsonrpc: "2.0", id: id ?? null, error: { code, message } };
}

async function runWithOptionalX402({ headers, baseUrl, pathname, amountAtomic, description, runner }) {
  const paymentPayload = extractPaymentHeader(headers);
  if (paymentPayload) {
    const resourceUrl = `${baseUrl}${pathname}`;
    const settled = await verifyAndSettleX402({ paymentPayload, amountAtomic, resourceUrl, description });
    if (!settled.ok) {
      return {
        isError: true,
        content: [{ type: "text", text: JSON.stringify(buildPaymentRequiredBody({ amountAtomic, resourceUrl, description })) }],
      };
    }
  }
  const out = await runner();
  return { content: [{ type: "text", text: JSON.stringify(out, null, 2) }] };
}

export async function handleMcpRequest(rpc, { baseUrl = CANONICAL_URL, headers = {} } = {}) {
  if (!rpc || typeof rpc !== "object") return jsonRpcError(null, -32600, "Invalid JSON-RPC request");
  const { id, method, params } = rpc;

  if (method === "notifications/initialized" || method === "notifications/cancelled") {
    return null;
  }

  if (method === "initialize") {
    return jsonRpcResult(id, {
      protocolVersion: "2024-11-05",
      capabilities: { tools: {} },
      serverInfo: { name: SERVICE_ID, title: SERVICE_NAME, version: SERVICE_VERSION },
    });
  }

  if (method === "ping") {
    return jsonRpcResult(id, {});
  }

  if (method === "tools/list") {
    return jsonRpcResult(id, { tools: TOOL_LIST });
  }

  if (method === "tools/call") {
    const name = params?.name;
    const args = params?.arguments || {};

    if (name === "get_sqlguard_health") {
      return jsonRpcResult(id, {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                ok: true,
                service: SERVICE_ID,
                version: SERVICE_VERSION,
                canonicalUrl: CANONICAL_URL,
                tools: TOOL_LIST.length,
              },
              null,
              2
            ),
          },
        ],
      });
    }

    if (name === "generate_sql_fixtures") {
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/sql/fixtures",
        amountAtomic: PRICING.fixturesAtomic,
        description: "Calibrated coding-agent SQL firewall test fixtures",
        runner: async () => generateSqlFixtures({ scenario: args.scenario || "all" }),
      });
      return jsonRpcResult(id, res);
    }

    if (name === "audit_sql_migration") {
      if (args.sample || !args.content) {
        return jsonRpcResult(id, {
          content: [{ type: "text", text: JSON.stringify(getSampleMigrationAudit(), null, 2) }],
        });
      }
      const v = validateMigrationInput(args);
      if (!v.ok) {
        return jsonRpcResult(id, { isError: true, content: [{ type: "text", text: v.error }] });
      }
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/sql/audit-migration",
        amountAtomic: PRICING.auditMigrationAtomic,
        description: "Postgres/Supabase DDL migration & RLS audit",
        runner: async () => auditSqlMigration(args),
      });
      return jsonRpcResult(id, res);
    }

    if (name === "audit_sql_query") {
      if (args.sample || !args.sql) {
        return jsonRpcResult(id, {
          content: [{ type: "text", text: JSON.stringify(getSampleQueryAudit("drop_truncate_unbounded_delete"), null, 2) }],
        });
      }
      const v = validateQueryInput(args);
      if (!v.ok) {
        return jsonRpcResult(id, { isError: true, content: [{ type: "text", text: v.error }] });
      }
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/sql/audit-query",
        amountAtomic: PRICING.auditQueryAtomic,
        description: "Pre-exec SQL query firewall & Claude Code PreToolUse hook",
        runner: async () => auditSqlQuery(args),
      });
      return jsonRpcResult(id, res);
    }

    return jsonRpcError(id, -32601, `Unknown tool: ${name}`);
  }

  return jsonRpcError(id, -32601, `Method not found: ${method}`);
}
