# SQLGuard x402 · Deterministic SQL, Migration & Supabase RLS Firewall

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-gewenbo01-debug-sqlguard-x402-1ce643ae/badge.svg)](https://www.tensorblock.co/mcp/servers/github-gewenbo01-debug-sqlguard-x402-1ce643ae)

Sub-5ms deterministic SQL query firewall, Postgres zero-downtime migration lock detector, Supabase RLS policy auditor, and Claude Code `PreToolUse` gate over x402 (`$0.002` Base USDC), Streamable HTTP MCP, and zero-network CLI.

## Links

- **Live:** [sqlguard.psyverse.fun](https://sqlguard.psyverse.fun)
- **MCP Endpoint:** `https://sqlguard.psyverse.fun/mcp`
- **All-Tools Bundle ($59):** [sovereign-ai.psyverse.fun](https://sovereign-ai.psyverse.fun)
- **Payment Portal:** [psyverse.fun/payment](https://psyverse.fun/payment)
- **GitHub:** [github.com/gewenbo01-debug/sqlguard-x402](https://github.com/gewenbo01-debug/sqlguard-x402)

## Quick Start (Zero-Network CLI & Local MCP)

```bash
npx -y github:gewenbo01-debug/sqlguard-x402 --audit --sample
npx -y github:gewenbo01-debug/sqlguard-x402 --stdio
```

## Paid x402 Endpoints (Base USDC -> `0x240C74A953Fc04Fe8cD713c68b53e94d9b449F8C`)

- `POST /api/sql/audit-query` (`$0.002 USDC`) — Single or multi-statement SQL firewall & `PreToolUse` hook output
- `POST /api/sql/audit-migration` (`$0.003 USDC`) — Zero-downtime Postgres/Supabase DDL & RLS migration audit
- `GET /api/sql/fixtures` (`$0.002 USDC`) — 5 calibrated SQL incident regression fixtures
