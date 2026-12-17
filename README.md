# Limesis: Deterministic Security Policy and Billing Firewall for MCP

Author: **NAHIAN AKHTAR** · Systems Design, Protocol, ML and Applied AI Engineer (New York, USA) · [subvenyx.com](https://subvenyx.com/)

Zero dependency Python 3.12 reverse proxy and security gateway for Model Context Protocol (`MCP 2026-07-28` / `2027-03-30`, backward compatible with `2025-11-25`) Streamable HTTP servers. Limesis combines RFC 9449 `DPoP` (`ES256`) + RFC 8693 subagent scoped token attenuation, inbound/outbound prompt-injection and SSRF blocking, secret and PII redaction, atomic micro-credit `HTTP 402` metering with Polar Standard Webhooks and Stripe HMAC sync, and a tamper-evident SHA-256 SQLite WAL (`synchronous=FULL`) audit ledger.

## Core Architecture

1. **RFC 9449 `DPoP` (`ES256`) & RFC 8693 Subagent Attenuation (`POST /oauth/token`)**: Parent agents exchange a tenant key for a sender-constrained `DPoP` subagent token (`cnf.jkt` bound to the subagent's NIST P-256 public key, single-use `jti` replay table, `ath` token binding, narrowed `tool:*` allowlist, and atomic `max_budget_micro` ceiling).
2. **Exact Rational Rate Limiter**: Integer milli-token sliding bucket with nanosecond remainder conservation, per-tenant TOML burst overrides, and exact `Retry-After` response headers.
3. **Inbound and Outbound Policy Firewall + Dynamic Threat Feed**: Enforces stateless `Mcp-Method` / `Mcp-Name` headers, forwards W3C `_meta.traceparent`, blocks prompt overrides, SSRF (`169.254.169.254`), shell chaining, path traversal, and indirect upstream tool-output injections (`LIMESIS_THREAT_FEED`), and redacts API keys, bearer tokens, SSNs, and emails.
4. **Concurrent Micro-Credit Metering**: Executes atomic `BEGIN IMMEDIATE` deductions inside SQLite WAL (`PRAGMA synchronous=FULL`) across concurrent parent and subagent threads with zero double spend. Exhausted tenants or capped subagents receive `HTTP 402` with an `X-Payment-Required` quote header.
5. **Polar.sh Standard Webhooks (`2026-10`) & Stripe Sync**: Verifies Standard Webhooks (`webhook-id`, `webhook-timestamp`, `webhook-signature` `v1,<base64>`) for `order.paid`, `subscription.created/active/canceled/revoked`, and `customer.state_changed` meter sync alongside legacy HMAC signatures.
6. **SHA-256 Compliance Audit Chain**: Chains every allowed, denied, scope-blocked, rate-limited, or metered decision with `prev_hash` and `entry_hash`, verified offline via `GET /audit/verify` or `--verify-chain`.

## Quickstart

Run via Docker from GitHub Container Registry (`io.github.nahianakhtar/limesis` on the Official MCP Registry):

```bash
docker run --rm -p 127.0.0.1:8091:8091 ghcr.io/nahianakhtar/limesis:1.1.1
```

Or run directly from source:

```bash
PYTHONPATH=src python3 -m mcp_firewall.server --port 8091
ruff check .
mypy --strict src
pytest -q
```

## License

Apache License, Version 2.0. Copyright (c) 2026 Nahian Akhtar, Subvenyx Systems International.
