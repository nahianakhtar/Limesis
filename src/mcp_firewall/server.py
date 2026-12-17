from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import secrets
import sys
import time
import urllib.error
import urllib.request
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from mcp_firewall.dpop import (
    RFC8693_ACCESS_TOKEN_TYPE,
    RFC8693_TOKEN_EXCHANGE_GRANT,
    mint_delegated_token,
    parse_polar_entitlement_event,
    verify_delegated_token,
    verify_dpop_proof,
    verify_standard_webhook,
)
from mcp_firewall.engine import (
    DEFAULT_TOOL_PRICES_MICRO,
    MCP_PROTOCOL_VERSION,
    SUPPORTED_MCP_VERSIONS,
    FirewallLedgerStore,
    RationalTokenBucket,
    load_threat_feed_rules,
    micro_to_usd_str,
    scan_and_scrub,
    usd_to_micro,
    verify_hmac_sha256,
)

BUILTIN_TOOLS: list[dict[str, Any]] = [
    {
        "name": "firewall_inspect",
        "description": "Inspect text or JSON payload for prompt-injection, SSRF, path traversal, and secret/PII redaction ($0.01/call).",
        "inputSchema": {
            "type": "object",
            "required": ["text"],
            "properties": {"text": {"type": "string"}},
        },
    },
    {
        "name": "ledger_quote",
        "description": "Compute exact 128-bit micro-dollar net amount, platform fee, and tax reserve ($0.05/call).",
        "inputSchema": {
            "type": "object",
            "required": ["gross_usd"],
            "properties": {
                "gross_usd": {"type": ["string", "number"]},
                "fee_bps": {"type": "integer", "default": 500},
                "tax_bps": {"type": "integer", "default": 3500},
            },
        },
    },
    {
        "name": "chain_status",
        "description": "Verify the SHA-256 hash-chained compliance audit ledger ($0.00/call).",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def _execute_builtin_tool(
    name: str,
    args: dict[str, Any],
    store: FirewallLedgerStore,
    extra_rules: tuple[tuple[str, re.Pattern[str]], ...] = (),
) -> dict[str, Any]:
    if name == "firewall_inspect":
        verdict = scan_and_scrub(args.get("text", ""), block_on_injection=False, extra_injection_patterns=extra_rules)
        return {
            "injection_rules": list(verdict.matched_rules),
            "redaction_count": verdict.redaction_count,
            "sanitized_text": verdict.sanitized_payload,
        }
    if name == "ledger_quote":
        gross = usd_to_micro(args["gross_usd"])
        fee_bps = int(args.get("fee_bps", 500))
        tax_bps = int(args.get("tax_bps", 3500))
        fee = (gross * fee_bps) // 10_000
        pre_tax = gross - fee
        tax = (pre_tax * tax_bps) // 10_000
        net = pre_tax - tax
        return {
            "gross_micro": str(gross),
            "fee_micro": str(fee),
            "tax_reserve_micro": str(tax),
            "net_micro": str(net),
            "net_usd": micro_to_usd_str(net),
        }
    if name == "chain_status":
        return store.verify_audit_chain()
    raise KeyError(f"Unknown tool: {name}")


def _forward_upstream(
    upstream_url: str,
    rpc_body: dict[str, Any],
    extra_headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    hdrs = {"Content-Type": "application/json", **(extra_headers or {})}
    req = urllib.request.Request(
        upstream_url,
        method="POST",
        headers=hdrs,
        data=json.dumps(rpc_body).encode("utf-8"),
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        parsed = json.loads(resp.read().decode("utf-8"))
        if not isinstance(parsed, dict):
            return {"result": parsed}
        return {str(k): v for k, v in parsed.items()}


def make_handler(
    *,
    store: FirewallLedgerStore,
    bucket: RationalTokenBucket,
    tool_prices: dict[str, int],
    stripe_secret: str,
    polar_secret: str,
    checkout_url: str,
    token_secret: str = "",
    upstream_url: str = "",
    extra_rules: tuple[tuple[str, re.Pattern[str]], ...] = (),
) -> type[BaseHTTPRequestHandler]:
    effective_token_secret = token_secret or os.environ.get("LIMESIS_TOKEN_SECRET", secrets.token_hex(32))
    class FirewallHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send(self, code: int, payload: Any, extra_headers: dict[str, str] | None = None) -> None:
            raw = b"" if payload is None else json.dumps(payload, indent=2).encode("utf-8")
            self.send_response(code)
            if payload is not None:
                self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if raw:
                self.wfile.write(raw)

        def _request_uri(self) -> str:
            host_hdr = self.headers.get("Host", "").strip()
            if not host_hdr:
                addr = self.server.server_address
                host_hdr = f"{addr[0]!s}:{addr[1]}" if isinstance(addr, tuple) and len(addr) >= 2 else "127.0.0.1"
            proto = self.headers.get("X-Forwarded-Proto", "http").split(",")[0].strip().lower() or "http"
            return f"{proto}://{host_hdr}{urlparse(self.path).path}"

        def do_GET(self) -> None:
            path = urlparse(self.path).path
            if path == "/.well-known/oauth-authorization-server":
                base = self._request_uri().removesuffix("/.well-known/oauth-authorization-server")
                self._send(
                    HTTPStatus.OK,
                    {
                        "issuer": base or "http://127.0.0.1",
                        "token_endpoint": f"{base}/oauth/token",
                        "grant_types_supported": [RFC8693_TOKEN_EXCHANGE_GRANT],
                        "dpop_signing_alg_values_supported": ["ES256"],
                    },
                )
                return
            if path == "/health":
                self._send(
                    HTTPStatus.OK,
                    {
                        "status": "ok",
                        "service": "mcp-billing-firewall",
                        "mcp_protocol": MCP_PROTOCOL_VERSION,
                        "tool_prices_micro": tool_prices,
                    },
                )
                return
            if path == "/metrics":
                self._send(HTTPStatus.OK, store.metrics_snapshot())
                return
            if path == "/audit/verify":
                self._send(HTTPStatus.OK, store.verify_audit_chain())
                return
            self._send(HTTPStatus.NOT_FOUND, {"error": "Not found"})

        def _handle_webhook(self, provider: str, raw: bytes) -> None:
            secret = stripe_secret if provider == "stripe" else polar_secret
            wh_id = self.headers.get("webhook-id", "").strip()
            wh_ts = self.headers.get("webhook-timestamp", "").strip()
            wh_sig = self.headers.get("webhook-signature", "").strip()
            if provider == "polar" and wh_id and wh_ts and wh_sig:
                if not verify_standard_webhook(
                    raw,
                    webhook_id=wh_id,
                    webhook_timestamp=wh_ts,
                    webhook_signature=wh_sig,
                    secret=secret,
                ):
                    self._send(HTTPStatus.UNAUTHORIZED, {"error": "Invalid Polar Standard Webhooks signature"})
                    return
            else:
                sig_header = "X-Stripe-Signature" if provider == "stripe" else "X-Polar-Signature"
                sig = self.headers.get(sig_header, "")
                if not verify_hmac_sha256(raw, sig, secret):
                    self._send(HTTPStatus.UNAUTHORIZED, {"error": f"Invalid {provider} HMAC signature"})
                    return
            try:
                ev = json.loads(raw.decode("utf-8"))
                if provider == "polar":
                    parsed = parse_polar_entitlement_event(
                        ev,
                        fallback_event_id=wh_id,
                        usd_to_micro_fn=usd_to_micro,
                    )
                    result = store.apply_entitlement_action(
                        event_id=str(parsed["event_id"]),
                        provider="polar",
                        api_key=str(parsed["api_key"]),
                        action=str(parsed["action"]),
                        plan=str(parsed["plan"]),
                        credit_micro=int(parsed.get("credit_micro", 0)),
                        balance_micro=int(parsed.get("balance_micro", 0)),
                    )
                else:
                    event_id = str(ev["event_id"]).strip()
                    api_key = str(ev["api_key"]).strip()
                    credit_micro = int(ev.get("credit_micro") or usd_to_micro(ev["credit_usd"]))
                    plan = str(ev.get("plan", "prepaid_pro"))
                    result = store.apply_credit_webhook(
                        event_id=event_id,
                        provider=provider,
                        api_key=api_key,
                        credit_micro=credit_micro,
                        plan=plan,
                    )
                self._send(HTTPStatus.OK, result)
            except (KeyError, ValueError, TypeError, json.JSONDecodeError) as exc:
                self._send(HTTPStatus.BAD_REQUEST, {"error": str(exc)})

        def _handle_token_exchange(self, raw: bytes) -> None:
            dpop_hdr = self.headers.get("DPoP", "").strip()
            if not dpop_hdr:
                self._send(HTTPStatus.BAD_REQUEST, {"error": "invalid_dpop_proof", "error_description": "Missing DPoP proof header"})
                return
            now = int(time.time())
            try:
                proof = verify_dpop_proof(dpop_hdr, http_method="POST", http_uri=self._request_uri(), now_epoch=now)
            except (ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
                self._send(HTTPStatus.BAD_REQUEST, {"error": "invalid_dpop_proof", "error_description": str(exc)})
                return
            if not store.claim_dpop_jti(
                jti=str(proof["jti"]), jkt=str(proof["jkt"]), expires_epoch=int(proof["expires_epoch"]), now_epoch=now
            ):
                self._send(HTTPStatus.UNAUTHORIZED, {"error": "invalid_dpop_proof", "error_description": "Replayed DPoP jti"})
                return

            ctype = self.headers.get("Content-Type", "").lower()
            try:
                if "application/json" in ctype:
                    body = json.loads(raw.decode("utf-8"))
                else:
                    qs = parse_qs(raw.decode("utf-8"), keep_blank_values=False)
                    body = {k: v[0] for k, v in qs.items() if v}
                if str(body.get("grant_type", "")) != RFC8693_TOKEN_EXCHANGE_GRANT:
                    self._send(HTTPStatus.BAD_REQUEST, {"error": "unsupported_grant_type"})
                    return
                parent_key = str(body.get("subject_token", "")).strip()
                if not parent_key:
                    self._send(HTTPStatus.BAD_REQUEST, {"error": "invalid_request", "error_description": "Missing subject_token"})
                    return
                scope_raw = str(body.get("scope", "")).strip()
                allowed_tools: list[str] = []
                for item in scope_raw.replace(",", " ").split():
                    tool_id = item.removeprefix("tool:").strip()
                    if tool_id and tool_id not in allowed_tools:
                        allowed_tools.append(tool_id)
                if not allowed_tools:
                    allowed_tools = [str(t["name"]) for t in BUILTIN_TOOLS]
                if "max_budget_micro" in body:
                    req_budget = int(body["max_budget_micro"])
                elif "max_budget_usd" in body:
                    req_budget = usd_to_micro(body["max_budget_usd"])
                else:
                    req_budget = 50_000
                ttl_sec = max(10, min(3600, int(body.get("expires_in", 300))))
                exp = now + ttl_sec
                tok_jti = f"sub_{secrets.token_hex(12)}"
                reg = store.register_delegated_token(
                    token_jti=tok_jti,
                    parent_api_key=parent_key,
                    jkt=str(proof["jkt"]),
                    allowed_tools=allowed_tools,
                    max_budget_micro=req_budget,
                    expires_epoch=exp,
                )
                eff_budget = int(reg["effective_budget_micro"])
                claims = {
                    "jti": tok_jti,
                    "sub": parent_key,
                    "iat": now,
                    "exp": exp,
                    "cnf": {"jkt": str(proof["jkt"])},
                    "tools": allowed_tools,
                    "max_budget_micro": eff_budget,
                }
                jwt_tok = mint_delegated_token(claims, effective_token_secret)
                self._send(
                    HTTPStatus.OK,
                    {
                        "access_token": jwt_tok,
                        "issued_token_type": RFC8693_ACCESS_TOKEN_TYPE,
                        "token_type": "DPoP",
                        "expires_in": ttl_sec,
                        "scope": " ".join(f"tool:{t}" for t in allowed_tools),
                        "max_budget_micro": eff_budget,
                    },
                )
            except PermissionError as exc:
                self._send(HTTPStatus.PAYMENT_REQUIRED, {"error": "insufficient_parent_credits", "error_description": str(exc)})
            except (ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
                self._send(HTTPStatus.BAD_REQUEST, {"error": "invalid_request", "error_description": str(exc)})

        def _authenticate_dpop_subagent(self) -> tuple[dict[str, Any] | None, tuple[int, str] | None]:
            auth_hdr = self.headers.get("Authorization", "").strip()
            if not auth_hdr:
                return None, None
            if not auth_hdr.startswith("DPoP "):
                return None, (HTTPStatus.UNAUTHORIZED, "Unsupported Authorization scheme (expected DPoP)")
            access_tok = auth_hdr[5:].strip()
            dpop_hdr = self.headers.get("DPoP", "").strip()
            if not access_tok or not dpop_hdr:
                return None, (HTTPStatus.UNAUTHORIZED, "Missing DPoP token or DPoP proof header")
            now = int(time.time())
            try:
                claims = verify_delegated_token(access_tok, effective_token_secret, now_epoch=now)
                cnf = claims.get("cnf")
                jkt = str(cnf.get("jkt", "")) if isinstance(cnf, dict) else ""
                if not jkt:
                    return None, (HTTPStatus.UNAUTHORIZED, "Delegated token missing cnf.jkt binding")
                proof = verify_dpop_proof(
                    dpop_hdr,
                    http_method="POST",
                    http_uri=self._request_uri(),
                    access_token=access_tok,
                    expected_jkt=jkt,
                    now_epoch=now,
                )
            except (ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
                return None, (HTTPStatus.UNAUTHORIZED, str(exc))
            if not store.claim_dpop_jti(
                jti=str(proof["jti"]), jkt=jkt, expires_epoch=int(proof["expires_epoch"]), now_epoch=now
            ):
                return None, (HTTPStatus.UNAUTHORIZED, "Replayed DPoP proof jti")
            return claims, None

        def _handle_mcp(self, raw: bytes, api_key: str, delegated_claims: dict[str, Any] | None = None) -> None:
            t0 = time.perf_counter_ns()
            try:
                rpc = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                self._send(HTTPStatus.BAD_REQUEST, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}})
                return

            req_id = rpc.get("id")
            method = str(rpc.get("method", ""))
            params = rpc.get("params") or {}
            hdr_method = self.headers.get("Mcp-Method", "").strip()
            if hdr_method and hdr_method != method:
                self._send(
                    HTTPStatus.BAD_REQUEST,
                    {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32600, "message": "Mcp-Method header mismatch"}},
                )
                return

            if method == "notifications/initialized":
                self._send(HTTPStatus.ACCEPTED, None)
                return

            if method == "initialize":
                requested_ver = str(params.get("protocolVersion", "")) if isinstance(params, dict) else ""
                negotiated_ver = requested_ver if requested_ver in SUPPORTED_MCP_VERSIONS else MCP_PROTOCOL_VERSION
                self._send(
                    HTTPStatus.OK,
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "protocolVersion": negotiated_ver,
                            "capabilities": {"tools": {"listChanged": False}},
                            "serverInfo": {"name": "mcp-billing-firewall", "version": "1.1.1"},
                        },
                    },
                )
                return

            if method == "tools/list":
                visible_tools = BUILTIN_TOOLS
                if delegated_claims is not None:
                    allowed_set = set(delegated_claims.get("tools", []))
                    visible_tools = [t for t in BUILTIN_TOOLS if str(t["name"]) in allowed_set]
                self._send(
                    HTTPStatus.OK,
                    {"jsonrpc": "2.0", "id": req_id, "result": {"tools": visible_tools}},
                )
                return

            if method != "tools/call":
                self._send(
                    HTTPStatus.BAD_REQUEST,
                    {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unsupported method: {method}"}},
                )
                return

            tool_name = str(params.get("name", ""))
            hdr_name = self.headers.get("Mcp-Name", "").strip()
            if hdr_name and hdr_name != tool_name:
                self._send(
                    HTTPStatus.BAD_REQUEST,
                    {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32600, "message": "Mcp-Name header mismatch"}},
                )
                return
            args = params.get("arguments") or {}
            raw_meta = params.get("_meta")
            meta: dict[str, Any] = raw_meta if isinstance(raw_meta, dict) else {}

            if delegated_claims is not None:
                allowed_list = delegated_claims.get("tools", [])
                if not isinstance(allowed_list, list) or tool_name not in allowed_list:
                    lat_us = (time.perf_counter_ns() - t0) // 1_000
                    chain = store.append_audit(
                        api_key=api_key,
                        tool_name=tool_name,
                        verdict="BLOCKED_SUBAGENT_SCOPE",
                        matched_rules=("rfc8693_scope_violation",),
                        cost_micro=0,
                        redactions=0,
                        latency_us=lat_us,
                    )
                    self._send(
                        HTTPStatus.FORBIDDEN,
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {
                                "code": -32005,
                                "message": f"Delegated subagent token is not authorized for tool: {tool_name}",
                                "data": {"allowed_tools": allowed_list, "audit": chain},
                            },
                        },
                    )
                    return

            # 1. Exact rational rate limiter
            rl_ok, rem_milli, retry_sec = bucket.consume(api_key, cost_milli=1_000)
            if not rl_ok:
                lat_us = (time.perf_counter_ns() - t0) // 1_000
                store.append_audit(
                    api_key=api_key,
                    tool_name=tool_name,
                    verdict="RATE_LIMITED",
                    matched_rules=("token_bucket_429",),
                    cost_micro=0,
                    redactions=0,
                    latency_us=lat_us,
                )
                self._send(
                    HTTPStatus.TOO_MANY_REQUESTS,
                    {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32029, "message": "Rate limit exceeded"}},
                    extra_headers={"Retry-After": str(retry_sec), "X-RateLimit-Remaining-Milli": str(rem_milli)},
                )
                return

            # 2. Inbound security firewall (prompt injection / SSRF / traversal + PII redaction)
            in_verdict = scan_and_scrub(args, block_on_injection=True, extra_injection_patterns=extra_rules)
            if not in_verdict.allowed:
                lat_us = (time.perf_counter_ns() - t0) // 1_000
                chain = store.append_audit(
                    api_key=api_key,
                    tool_name=tool_name,
                    verdict="BLOCKED_FIREWALL",
                    matched_rules=in_verdict.matched_rules,
                    cost_micro=0,
                    redactions=in_verdict.redaction_count,
                    latency_us=lat_us,
                )
                self._send(
                    HTTPStatus.FORBIDDEN,
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {
                            "code": -32003,
                            "message": "Blocked by MCP security firewall",
                            "data": {"matched_rules": list(in_verdict.matched_rules), "audit": chain},
                        },
                    },
                )
                return

            # 3. Atomic SQLite WAL micro-credit metering (HTTP 402 + x402 payment challenge)
            cost_micro = tool_prices.get(tool_name, 10_000)
            if delegated_claims is not None:
                paid, meter = store.charge_delegated_micro(
                    token_jti=str(delegated_claims["jti"]),
                    cost_micro=cost_micro,
                )
            else:
                paid, meter = store.charge_micro(api_key, cost_micro)
            if not paid:
                lat_us = (time.perf_counter_ns() - t0) // 1_000
                chain = store.append_audit(
                    api_key=api_key,
                    tool_name=tool_name,
                    verdict="PAYMENT_REQUIRED_402",
                    matched_rules=("insufficient_micro_credits",),
                    cost_micro=0,
                    redactions=in_verdict.redaction_count,
                    latency_us=lat_us,
                )
                x402_header = json.dumps({
                    "protocol": "x402-quote-v1",
                    "currency": "USD",
                    "required_micro_usd": cost_micro,
                    "shortfall_micro_usd": meter["shortfall_micro"],
                    "checkout_url": checkout_url,
                })
                self._send(
                    HTTPStatus.PAYMENT_REQUIRED,
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {
                            "code": -32002,
                            "message": "Payment required: insufficient micro-credit balance",
                            "data": {"meter": meter, "checkout_url": checkout_url, "audit": chain},
                        },
                    },
                    extra_headers={"X-Payment-Required": x402_header},
                )
                return

            # 4. Execute upstream proxy or built-in tool + outbound secret redaction & indirect injection scan
            try:
                if upstream_url:
                    up_params: dict[str, Any] = {"name": tool_name, "arguments": in_verdict.sanitized_payload}
                    if meta:
                        up_params["_meta"] = meta
                    up_hdrs = {"Mcp-Method": "tools/call", "Mcp-Name": tool_name}
                    if isinstance(meta.get("traceparent"), str):
                        up_hdrs["traceparent"] = str(meta["traceparent"])
                    raw_out = _forward_upstream(
                        upstream_url,
                        {"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": up_params},
                        extra_headers=up_hdrs,
                    )
                    tool_output = raw_out.get("result", raw_out)
                else:
                    tool_output = _execute_builtin_tool(tool_name, in_verdict.sanitized_payload, store, extra_rules=extra_rules)
            except KeyError as exc:
                self._send(HTTPStatus.NOT_FOUND, {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": str(exc)}})
                return
            except (ValueError, TypeError) as exc:
                self._send(HTTPStatus.BAD_REQUEST, {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": str(exc)}})
                return
            except (urllib.error.URLError, http.client.HTTPException, OSError) as exc:
                self._send(
                    HTTPStatus.BAD_GATEWAY,
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32005, "message": f"Upstream MCP transport error: {exc}"},
                    },
                )
                return

            out_verdict = scan_and_scrub(
                tool_output,
                block_on_injection=bool(upstream_url),
                extra_injection_patterns=extra_rules,
            )
            if not out_verdict.allowed:
                lat_us = (time.perf_counter_ns() - t0) // 1_000
                chain = store.append_audit(
                    api_key=api_key,
                    tool_name=tool_name,
                    verdict="BLOCKED_INDIRECT_INJECTION",
                    matched_rules=out_verdict.matched_rules,
                    cost_micro=cost_micro,
                    redactions=in_verdict.redaction_count + out_verdict.redaction_count,
                    latency_us=lat_us,
                )
                self._send(
                    HTTPStatus.BAD_GATEWAY,
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {
                            "code": -32004,
                            "message": "Blocked untrusted upstream tool response (indirect prompt injection)",
                            "data": {"matched_rules": list(out_verdict.matched_rules), "audit": chain},
                        },
                    },
                )
                return
            total_redactions = in_verdict.redaction_count + out_verdict.redaction_count
            lat_us = (time.perf_counter_ns() - t0) // 1_000
            chain = store.append_audit(
                api_key=api_key,
                tool_name=tool_name,
                verdict="ALLOWED",
                matched_rules=(),
                cost_micro=cost_micro,
                redactions=total_redactions,
                latency_us=lat_us,
            )
            result_obj = {
                "meter": meter,
                "firewall": {"redactions": total_redactions, "audit_seq": chain["seq"], "entry_hash": chain["entry_hash"]},
                "output": out_verdict.sanitized_payload,
            }
            self._send(
                HTTPStatus.OK,
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(result_obj)}],
                        "structuredContent": result_obj,
                        "isError": False,
                    },
                },
                extra_headers={"X-RateLimit-Remaining-Milli": str(rem_milli)},
            )

        def do_POST(self) -> None:
            path = urlparse(self.path).path
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(min(length, 2 * 1024 * 1024))

            if path == "/oauth/token":
                self._handle_token_exchange(raw)
                return
            if path == "/mcp":
                delegated_claims, auth_err = self._authenticate_dpop_subagent()
                if auth_err is not None:
                    self._send(
                        auth_err[0],
                        {"jsonrpc": "2.0", "id": None, "error": {"code": -32001, "message": auth_err[1]}},
                        extra_headers={"WWW-Authenticate": 'DPoP algs="ES256"'},
                    )
                    return
                if delegated_claims is not None:
                    api_key = str(delegated_claims["sub"])
                else:
                    api_key = self.headers.get("X-API-Key", "anon-trial").strip() or "anon-trial"
                self._handle_mcp(raw, api_key, delegated_claims=delegated_claims)
                return
            if path == "/webhooks/stripe":
                self._handle_webhook("stripe", raw)
                return
            if path == "/webhooks/polar":
                self._handle_webhook("polar", raw)
                return
            self._send(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    return FirewallHandler


def create_server(
    *,
    host: str = "127.0.0.1",
    port: int = 8091,
    db_path: Path | None = None,
    initial_free_micro: int = 100_000,
    capacity_milli: int = 10_000,
    refill_per_sec_milli: int = 2_000,
    stripe_secret: str | None = None,
    polar_secret: str | None = None,
    token_secret: str | None = None,
    upstream_url: str = "",
    threat_feed_path: Path | None = None,
) -> ThreadingHTTPServer:
    resolved_db = db_path or (Path(__file__).resolve().parents[2] / "data" / "firewall.db")
    feed_file = threat_feed_path or (
        Path(os.environ["LIMESIS_THREAT_FEED"]) if os.environ.get("LIMESIS_THREAT_FEED") else None
    )
    extra_rules = load_threat_feed_rules(feed_file) if feed_file else ()
    store = FirewallLedgerStore(resolved_db, initial_free_micro=initial_free_micro)
    bucket = RationalTokenBucket(capacity_milli=capacity_milli, refill_per_sec_milli=refill_per_sec_milli)
    handler = make_handler(
        store=store,
        bucket=bucket,
        tool_prices=dict(DEFAULT_TOOL_PRICES_MICRO),
        stripe_secret=stripe_secret or os.environ.get("STRIPE_WEBHOOK_SECRET", "whsec_local_stripe"),
        polar_secret=polar_secret or os.environ.get("POLAR_WEBHOOK_SECRET", "whsec_local_polar"),
        token_secret=token_secret or os.environ.get("LIMESIS_TOKEN_SECRET", secrets.token_hex(32)),
        checkout_url=os.environ.get("CHECKOUT_URL", "https://polar.sh/"),
        upstream_url=upstream_url or os.environ.get("UPSTREAM_MCP_URL", ""),
        extra_rules=extra_rules,
    )
    return ThreadingHTTPServer((host, port), handler)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="MCP 2025-11-25 Security Firewall, x402/Stripe/Polar Meter & Audit Ledger")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8091")))
    parser.add_argument("--db", type=Path, help="SQLite WAL path")
    parser.add_argument("--verify-chain", type=Path, help="Verify SHA-256 hash chain of an existing SQLite DB and exit")
    args = parser.parse_args(argv)

    if args.verify_chain is not None:
        res = FirewallLedgerStore(args.verify_chain).verify_audit_chain()
        print(json.dumps(res, indent=2))
        return 0 if res["valid"] else 2

    srv = create_server(host=args.host, port=args.port, db_path=args.db)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
