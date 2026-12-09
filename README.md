# Limesis: Deterministic Security Policy and Billing Firewall for MCP

Author: **NAHIAN AKHTAR** · Systems Design, Protocol, ML and Applied AI Engineer (New York, USA) · [subvenyx.com](https://subvenyx.com/)

Zero dependency Python 3.12 reverse proxy and security gateway for Model Context Protocol (`MCP 2025-11-25`) Streamable HTTP servers. Limesis combines inbound prompt injection and SSRF blocking, outbound secret and PII redaction, atomic micro credit HTTP 402 metering with Stripe and Polar HMAC webhooks, and a tamper evident SHA 256 SQLite WAL audit ledger.

## Core Architecture

1. **Exact Rational Rate Limiter**: Integer milli token sliding bucket preventing burst abuse with zero floating point drift and exact `Retry-After` response headers.
2. **Inbound and Outbound Policy Firewall**: Blocks prompt overrides, cloud metadata SSRF (`169.254.169.254`), loopback pivots, shell chaining, and path traversal before tool execution, then redacts API keys, bearer tokens, SSNs, and emails from tool outputs.
3. **Concurrent Micro Credit Metering**: Executes atomic `BEGIN IMMEDIATE` deductions inside SQLite WAL across concurrent threads with zero double spend. Exhausted tenants receive HTTP 402 with an `X-Payment-Required` quote header.
4. **Idempotent Stripe and Polar Webhooks**: Verifies `X-Stripe-Signature` and `X-Polar-Signature` via constant time HMAC SHA 256 and records every `event_id` in SQLite so replayed webhooks never duplicate credits.
5. **SHA 256 Compliance Audit Chain**: Chains every allowed, denied, rate limited, or metered decision with `prev_hash` and `entry_hash`, verified offline via `GET /audit/verify` or `--verify-chain`.

## Quickstart

```bash
PYTHONPATH=src python3 -m mcp_firewall.server --port 8091
ruff check .
mypy --strict src
pytest -q
```

## License

Apache License, Version 2.0. Copyright (c) 2026 Nahian Akhtar, Subvenyx Systems International.
