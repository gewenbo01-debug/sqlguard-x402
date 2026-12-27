import {
  BASE_USDC_ADDRESS,
  CANONICAL_URL,
  GITHUB_REPO_URL,
  HUB_URL,
  PAYMENT_PORTAL,
  PAY_TO_ADDRESS,
  PRICING,
  SERVICE_ID,
  SERVICE_NAME,
  SERVICE_VERSION,
  SQLGUARD_GUIDES,
} from "./config.js";
import { generateSqlFixtures, getSampleMigrationAudit, getSampleQueryAudit } from "./sqlEngine.js";

function buildAccept(amountAtomic, description, resourceUrl) {
  return [
    {
      scheme: "exact",
      network: "eip155:8453",
      amount: String(amountAtomic),
      asset: BASE_USDC_ADDRESS,
      payTo: PAY_TO_ADDRESS,
      maxTimeoutSeconds: 120,
      extra: {
        name: "USD Coin",
        version: "2",
        resource: resourceUrl,
        description,
      },
    },
  ];
}

export function buildX402Catalog(baseUrl = CANONICAL_URL) {
  const endpoints = [
    {
      method: "POST",
      url: `${baseUrl}/api/sql/audit-query`,
      pricing: "$0.002 USDC (Base)",
      description:
        "Deterministic pre-exec SQL firewall: blocks DROP/TRUNCATE, unbounded DELETE/UPDATE, COPY FROM PROGRAM RCE, stacked SQLi & emits Claude Code PreToolUse JSON ($0.002 Base USDC)",
      accepts: buildAccept(
        PRICING.auditQueryAtomic,
        "Pre-exec SQL query firewall & Claude Code PreToolUse hook ($0.002 Base USDC)",
        `${baseUrl}/api/sql/audit-query`
      ),
    },
    {
      method: "POST",
      url: `${baseUrl}/api/sql/audit-migration`,
      pricing: "$0.003 USDC (Base)",
      description:
        "Postgres & Supabase DDL migration lock-hazard and RLS security audit (CONCURRENTLY, ALTER TYPE locks, USING (true), lock_timeout) ($0.003 Base USDC)",
      accepts: buildAccept(
        PRICING.auditMigrationAtomic,
        "Postgres/Supabase zero-downtime migration & RLS audit ($0.003 Base USDC)",
        `${baseUrl}/api/sql/audit-migration`
      ),
    },
    {
      method: "GET",
      url: `${baseUrl}/api/sql/fixtures`,
      pricing: "$0.002 USDC (Base)",
      description:
        "Generate 5 calibrated coding-agent SQL & migration chaos fixtures (unbounded DELETE, COPY PROGRAM SQLi, Supabase RLS USING (true), table lock migration, safe SELECT) ($0.002 Base USDC)",
      accepts: buildAccept(
        PRICING.fixturesAtomic,
        "Calibrated coding-agent SQL & migration firewall test fixtures ($0.002 Base USDC)",
        `${baseUrl}/api/sql/fixtures`
      ),
    },
  ];

  return {
    version: "x402/2",
    x402Version: 2,
    service: `${SERVICE_NAME} — Deterministic Coding-Agent SQL, Migration & Supabase RLS Firewall`,
    payTo: PAY_TO_ADDRESS,
    network: "eip155:8453",
    sampleUrl: `${baseUrl}/api/sample/query`,
    resources: [
      `${baseUrl}/api/sql/audit-query`,
      `${baseUrl}/api/sql/audit-migration`,
      `${baseUrl}/api/sql/fixtures`,
    ],
    accepts: endpoints[0].accepts,
    endpoints,
    discovery: {
      mcp: `${baseUrl}/mcp`,
      mcpManifest: `${baseUrl}/.well-known/mcp.json`,
      openapi: `${baseUrl}/openapi.json`,
      llms: `${baseUrl}/llms.txt`,
    },
    hub: HUB_URL,
  };
}

export function buildMcpManifest(baseUrl = CANONICAL_URL) {
  return {
    name: SERVICE_ID,
    displayName: SERVICE_NAME,
    version: SERVICE_VERSION,
    description:
      "Pre-execution SQL firewall, Postgres zero-downtime migration lock detector, Supabase RLS auditor, and Claude Code PreToolUse gate.",
    url: baseUrl,
    remotes: [{ type: "streamable-http", url: `${baseUrl}/mcp` }],
    x402: {
      network: "eip155:8453",
      asset: BASE_USDC_ADDRESS,
      payTo: PAY_TO_ADDRESS,
      endpoints: [
        { path: "/api/sql/audit-query", method: "POST", priceUsd: "0.002", amountAtomic: PRICING.auditQueryAtomic },
        { path: "/api/sql/audit-migration", method: "POST", priceUsd: "0.003", amountAtomic: PRICING.auditMigrationAtomic },
        { path: "/api/sql/fixtures", method: "GET", priceUsd: "0.002", amountAtomic: PRICING.fixturesAtomic },
      ],
    },
    repository: GITHUB_REPO_URL,
  };
}

export function buildOpenApiSpec(baseUrl = CANONICAL_URL) {
  const sampleQuery = getSampleQueryAudit("drop_truncate_unbounded_delete");
  const sampleMigration = getSampleMigrationAudit();
  const sampleFixtures = generateSqlFixtures({ scenario: "all" });

  return {
    openapi: "3.1.0",
    info: {
      title: SERVICE_NAME,
      version: SERVICE_VERSION,
      description:
        "Deterministic coding-agent SQL firewall, Postgres/Supabase migration lock & RLS auditor, and Claude Code PreToolUse hook via x402 ($0.002) & MCP.",
      contact: { name: "Psyverse", url: PAYMENT_PORTAL },
      "x-guidance": `1. Test FREE /api/health, /api/sample/query, /api/sample/migration, /api/sample/fixtures, or /mcp first. 2. Paid x402 routes require EIP-3009 Base USDC to ${PAY_TO_ADDRESS} via PAYMENT-SIGNATURE ($0.002-$0.003). 3. Self-host the $19 SQLGuard Policy & Migration Kit via POST /api/verify-tx.`,
    },
    servers: [{ url: baseUrl }],
    paths: {
      "/api/health": {
        get: {
          operationId: "getHealth",
          summary: "Service health and endpoint pricing",
          security: [],
          responses: { "200": { description: "Healthy service status JSON" } },
        },
      },
      "/api/sample/query": {
        get: {
          operationId: "getSampleQueryAudit",
          summary: "Calibrated offline SQL query firewall audit sample",
          security: [],
          responses: {
            "200": { description: "Sample SQL firewall audit JSON", content: { "application/json": { example: sampleQuery } } },
          },
        },
      },
      "/api/sample/migration": {
        get: {
          operationId: "getSampleMigrationAudit",
          summary: "Calibrated offline Postgres DDL migration lock audit sample",
          security: [],
          responses: {
            "200": { description: "Sample migration audit JSON", content: { "application/json": { example: sampleMigration } } },
          },
        },
      },
      "/api/sample/fixtures": {
        get: {
          operationId: "getSampleFixtures",
          summary: "Calibrated coding-agent SQL & migration chaos fixtures",
          security: [],
          responses: {
            "200": { description: "Fixtures JSON", content: { "application/json": { example: sampleFixtures } } },
          },
        },
      },
      "/api/sql/audit-query": {
        post: {
          operationId: "auditSqlQuery",
          summary: "Paid x402 endpoint ($0.002 Base USDC) to audit a coding-agent SQL query",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: "USDC" } }],
            price: { mode: "fixed", amount: "0.002", currency: "USD" },
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    sql: { type: "string", description: "SQL statement(s) to audit" },
                    dialect: { type: "string", default: "postgres" },
                    agent: { type: "string", default: "claude-code" },
                    sample: { type: "boolean" },
                  },
                },
                example: { sql: "DELETE FROM users;", dialect: "postgres", agent: "claude-code" },
              },
            },
          },
          responses: {
            "200": { description: "SQL query audit JSON", content: { "application/json": { example: sampleQuery } } },
            "402": { description: "Payment Required (x402 Base USDC)" },
          },
        },
      },
      "/api/sql/audit-migration": {
        post: {
          operationId: "auditSqlMigration",
          summary: "Paid x402 endpoint ($0.003 Base USDC) to audit a Postgres/Supabase DDL & RLS migration",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: "USDC" } }],
            price: { mode: "fixed", amount: "0.003", currency: "USD" },
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    content: { type: "string", description: "SQL DDL migration content" },
                    filename: { type: "string" },
                    dialect: { type: "string", default: "postgres" },
                    sample: { type: "boolean" },
                  },
                },
                example: { content: "CREATE INDEX idx_orders_user ON orders(user_id);", dialect: "postgres" },
              },
            },
          },
          responses: {
            "200": { description: "Migration audit JSON", content: { "application/json": { example: sampleMigration } } },
            "402": { description: "Payment Required (x402 Base USDC)" },
          },
        },
      },
      "/api/sql/fixtures": {
        get: {
          operationId: "getSqlFixtures",
          summary: "Paid x402 endpoint ($0.002 Base USDC) returning 5 coding-agent SQL chaos fixtures",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: "USDC" } }],
            price: { mode: "fixed", amount: "0.002", currency: "USD" },
          },
          parameters: [
            { name: "scenario", in: "query", required: false, schema: { type: "string", default: "all" } },
          ],
          responses: {
            "200": { description: "SQL fixtures JSON", content: { "application/json": { example: sampleFixtures } } },
            "402": { description: "Payment Required (x402 Base USDC)" },
          },
        },
      },
    },
  };
}

export function buildLlmsTxt(baseUrl = CANONICAL_URL) {
  return `# ${SERVICE_NAME}
> Deterministic coding-agent SQL firewall, Postgres zero-downtime migration lock detector, Supabase RLS auditor & Claude Code PreToolUse hook via x402 ($0.002 Base USDC), Streamable HTTP MCP, and zero-network CLI.

## Free Endpoints & Discovery
- Landing & Interactive Firewall: ${baseUrl}/
- MCP Endpoint (Streamable HTTP, 4 read-only tools): ${baseUrl}/mcp
- Free Sample Query Audit: ${baseUrl}/api/sample/query
- Free Sample Migration Audit: ${baseUrl}/api/sample/migration
- Free Sample Kit (2-file ZIP): ${baseUrl}/api/sample-kit
- OpenAPI 3.1 Spec: ${baseUrl}/openapi.json
- x402 Catalog: ${baseUrl}/.well-known/x402.json

## Paid x402 Endpoints (Base Mainnet USDC -> ${PAY_TO_ADDRESS})
- POST ${baseUrl}/api/sql/audit-query ($0.002 USDC)
- POST ${baseUrl}/api/sql/audit-migration ($0.003 USDC)
- GET ${baseUrl}/api/sql/fixtures ($0.002 USDC)

## Guides
${SQLGUARD_GUIDES.map((g) => `- ${g.title}: ${baseUrl}/guides/${g.slug}`).join("\n")}

## Self-Hosted MIT Kit & Bundle
- $19 7-File Policy & Migration Kit (5-chain USDC/USDT + PayPal): ${baseUrl}/#kit
- All-Tools Bundle ($59): ${HUB_URL}
`;
}
