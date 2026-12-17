from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import secrets
import time
from typing import Any
from urllib.parse import urlsplit, urlunsplit

# NIST P-256 (secp256r1) curve constants per FIPS 186-5 / RFC 7518 ES256
_P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_P256_A = _P256_P - 3
_P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_P256_G: tuple[int, int] = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)

RFC8693_TOKEN_EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange"
RFC8693_ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"


def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_decode(segment: str) -> bytes:
    if not segment or any(ch.isspace() for ch in segment):
        raise ValueError("Invalid base64url segment")
    pad = "=" * ((4 - (len(segment) % 4)) % 4)
    return base64.urlsafe_b64decode((segment + pad).encode("ascii"))


def _p256_on_curve(x: int, y: int) -> bool:
    return 0 < x < _P256_P and 0 < y < _P256_P and (y * y - (x * x * x + _P256_A * x + _P256_B)) % _P256_P == 0


def _p256_add(p1: tuple[int, int] | None, p2: tuple[int, int] | None) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % _P256_P == 0:
            return None
        slope = (3 * x1 * x1 + _P256_A) * pow(2 * y1, -1, _P256_P) % _P256_P
    else:
        slope = (y2 - y1) * pow(x2 - x1, -1, _P256_P) % _P256_P
    x3 = (slope * slope - x1 - x2) % _P256_P
    y3 = (slope * (x1 - x3) - y1) % _P256_P
    return (x3, y3)


def _p256_mul(scalar: int, pt: tuple[int, int]) -> tuple[int, int] | None:
    res: tuple[int, int] | None = None
    addend: tuple[int, int] | None = pt
    k = scalar
    while k > 0:
        if k & 1:
            res = _p256_add(res, addend)
        addend = _p256_add(addend, addend)
        k >>= 1
    return res


def generate_es256_keypair() -> tuple[int, dict[str, str]]:
    """Generate a NIST P-256 private scalar and RFC 7517 public EC JWK."""
    priv = secrets.randbelow(_P256_N - 1) + 1
    pub = _p256_mul(priv, _P256_G)
    if pub is None:
        raise RuntimeError("Invalid P-256 scalar")
    jwk = {
        "kty": "EC",
        "crv": "P-256",
        "x": b64url_encode(pub[0].to_bytes(32, "big")),
        "y": b64url_encode(pub[1].to_bytes(32, "big")),
    }
    return priv, jwk


def sign_es256_jws(header: dict[str, Any], payload: dict[str, Any], private_scalar: int) -> str:
    """Create a deterministic RFC 7515 / RFC 7518 ES256 (R||S 64-byte) signed JWT."""
    hdr_b64 = b64url_encode(json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    pay_b64 = b64url_encode(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{hdr_b64}.{pay_b64}".encode("ascii")
    z = int.from_bytes(hashlib.sha256(signing_input).digest(), "big")
    while True:
        k = secrets.randbelow(_P256_N - 1) + 1
        pt = _p256_mul(k, _P256_G)
        if pt is None:
            continue
        r = pt[0] % _P256_N
        if r == 0:
            continue
        s = (pow(k, -1, _P256_N) * (z + r * private_scalar)) % _P256_N
        if s != 0:
            break
    sig_raw = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return f"{hdr_b64}.{pay_b64}.{b64url_encode(sig_raw)}"


def es256_verify_raw(signing_input: bytes, sig_bytes: bytes, qx: int, qy: int) -> bool:
    """Verify an RFC 7518 ES256 64-byte R||S signature on NIST P-256."""
    if len(sig_bytes) != 64:
        return False
    r = int.from_bytes(sig_bytes[:32], "big")
    s = int.from_bytes(sig_bytes[32:], "big")
    if not (1 <= r < _P256_N and 1 <= s < _P256_N and _p256_on_curve(qx, qy)):
        return False
    z = int.from_bytes(hashlib.sha256(signing_input).digest(), "big")
    w = pow(s, -1, _P256_N)
    u1 = (z * w) % _P256_N
    u2 = (r * w) % _P256_N
    pt = _p256_add(_p256_mul(u1, _P256_G), _p256_mul(u2, (qx, qy)))
    return pt is not None and (pt[0] % _P256_N) == r


def compute_jwk_thumbprint(jwk: dict[str, Any]) -> str:
    """Compute RFC 7638 JWK SHA-256 thumbprint for an EC P-256 public key."""
    if jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
        raise ValueError("DPoP JWK must be EC P-256")
    if any(secret_field in jwk for secret_field in ("d", "p", "q", "dp", "dq", "qi", "k")):
        raise ValueError("DPoP JWK header must not expose private key material")
    x_str = str(jwk.get("x", ""))
    y_str = str(jwk.get("y", ""))
    x_bytes = b64url_decode(x_str)
    y_bytes = b64url_decode(y_str)
    if len(x_bytes) != 32 or len(y_bytes) != 32:
        raise ValueError("Invalid P-256 coordinate length")
    if not _p256_on_curve(int.from_bytes(x_bytes, "big"), int.from_bytes(y_bytes, "big")):
        raise ValueError("P-256 JWK point is not on curve")
    canonical = json.dumps({"crv": "P-256", "kty": "EC", "x": x_str, "y": y_str}, sort_keys=True, separators=(",", ":"))
    return b64url_encode(hashlib.sha256(canonical.encode("utf-8")).digest())


def normalize_htu(uri: str) -> str:
    """Normalize HTTP URI per RFC 9449 §4.2 (strip query string and fragment)."""
    parts = urlsplit(uri.strip())
    if not parts.scheme or not parts.netloc:
        raise ValueError("Invalid DPoP htu URI")
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path or "/", "", ""))


def verify_dpop_proof(
    proof_jwt: str,
    *,
    http_method: str,
    http_uri: str,
    access_token: str | None = None,
    expected_jkt: str | None = None,
    now_epoch: int | None = None,
    max_skew_sec: int = 60,
) -> dict[str, Any]:
    """Validate an RFC 9449 DPoP proof JWT and return `{jkt, jti, iat}`."""
    parts = proof_jwt.strip().split(".")
    if len(parts) != 3:
        raise ValueError("Malformed DPoP JWT")
    hdr_b64, pay_b64, sig_b64 = parts
    header = json.loads(b64url_decode(hdr_b64).decode("utf-8"))
    payload = json.loads(b64url_decode(pay_b64).decode("utf-8"))
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise TypeError("DPoP JWT segments must be JSON objects")
    if header.get("typ") != "dpop+jwt":
        raise ValueError("DPoP header typ must equal dpop+jwt")
    if header.get("alg") != "ES256":
        raise ValueError("DPoP header alg must equal asymmetric ES256")
    jwk = header.get("jwk")
    if not isinstance(jwk, dict):
        raise TypeError("DPoP header missing public jwk")
    jkt = compute_jwk_thumbprint(jwk)
    if expected_jkt and not hmac.compare_digest(jkt, expected_jkt):
        raise ValueError("DPoP JWK thumbprint mismatch with cnf.jkt")

    qx = int.from_bytes(b64url_decode(str(jwk["x"])), "big")
    qy = int.from_bytes(b64url_decode(str(jwk["y"])), "big")
    sig_bytes = b64url_decode(sig_b64)
    if not es256_verify_raw(f"{hdr_b64}.{pay_b64}".encode("ascii"), sig_bytes, qx, qy):
        raise ValueError("DPoP ES256 signature verification failed")

    jti = str(payload.get("jti", "")).strip()
    htm = str(payload.get("htm", "")).strip().upper()
    htu = str(payload.get("htu", "")).strip()
    iat_raw = payload.get("iat")
    if not jti or len(jti) > 256 or not isinstance(iat_raw, int) or isinstance(iat_raw, bool):
        raise ValueError("DPoP missing valid jti or integer iat")
    if htm != http_method.upper():
        raise ValueError("DPoP htm mismatch")
    if normalize_htu(htu) != normalize_htu(http_uri):
        raise ValueError("DPoP htu mismatch")

    now = int(time.time()) if now_epoch is None else int(now_epoch)
    if abs(now - iat_raw) > max_skew_sec:
        raise ValueError("DPoP proof iat outside skew window")

    if access_token is not None:
        ath = str(payload.get("ath", "")).strip()
        expected_ath = b64url_encode(hashlib.sha256(access_token.encode("ascii")).digest())
        if not ath or not hmac.compare_digest(ath, expected_ath):
            raise ValueError("DPoP ath claim mismatch with access token")

    return {"jkt": jkt, "jti": jti, "iat": iat_raw, "expires_epoch": iat_raw + max_skew_sec * 2}


def mint_delegated_token(claims: dict[str, Any], signing_secret: str) -> str:
    """Issue an HMAC-SHA256 gateway-signed RFC 8693 attenuated subagent JWT."""
    header = {"alg": "HS256", "typ": "at+jwt"}
    hdr_b64 = b64url_encode(json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    pay_b64 = b64url_encode(json.dumps(claims, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    mac = hmac.new(signing_secret.encode("utf-8"), f"{hdr_b64}.{pay_b64}".encode("ascii"), hashlib.sha256).digest()
    return f"{hdr_b64}.{pay_b64}.{b64url_encode(mac)}"


def verify_delegated_token(token: str, signing_secret: str, *, now_epoch: int | None = None) -> dict[str, Any]:
    """Verify a gateway-signed RFC 8693 subagent token and its expiry."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError("Malformed delegated access token")
    hdr_b64, pay_b64, sig_b64 = parts
    header = json.loads(b64url_decode(hdr_b64).decode("utf-8"))
    if not isinstance(header, dict) or header.get("alg") != "HS256" or header.get("typ") != "at+jwt":
        raise ValueError("Invalid delegated token header")
    expected_mac = hmac.new(
        signing_secret.encode("utf-8"), f"{hdr_b64}.{pay_b64}".encode("ascii"), hashlib.sha256
    ).digest()
    if not hmac.compare_digest(b64url_decode(sig_b64), expected_mac):
        raise ValueError("Invalid delegated token signature")
    claims = json.loads(b64url_decode(pay_b64).decode("utf-8"))
    if not isinstance(claims, dict):
        raise TypeError("Invalid delegated token claims")
    now = int(time.time()) if now_epoch is None else int(now_epoch)
    exp = int(claims.get("exp", 0))
    if now >= exp:
        raise ValueError("Delegated token expired")
    return claims


def verify_standard_webhook(
    raw_body: bytes,
    *,
    webhook_id: str,
    webhook_timestamp: str,
    webhook_signature: str,
    secret: str,
    now_epoch: int | None = None,
    tolerance_sec: int = 300,
) -> bool:
    """Verify Polar.sh Standard Webhooks (`v1,<base64>` over `{id}.{ts}.{body}`).

    Supports both `whsec_<base64>` Standard Webhooks keys and Polar raw UTF-8 dashboard secrets.
    """
    if not webhook_id or not webhook_timestamp or not webhook_signature or not secret:
        return False
    try:
        ts_int = int(webhook_timestamp.strip())
    except ValueError:
        return False
    now = int(time.time()) if now_epoch is None else int(now_epoch)
    if abs(now - ts_int) > tolerance_sec:
        return False

    signed_payload = f"{webhook_id.strip()}.{ts_int}.".encode() + raw_body
    candidate_keys: list[bytes] = [secret.encode()]
    if secret.startswith("whsec_"):
        raw_b64 = secret.removeprefix("whsec_")
        try:
            pad = "=" * ((4 - (len(raw_b64) % 4)) % 4)
            candidate_keys.insert(0, base64.b64decode((raw_b64 + pad).encode("ascii"), validate=True))
        except (binascii.Error, UnicodeEncodeError):
            candidate_keys = [secret.encode()]

    sigs: list[str] = []
    for token in webhook_signature.strip().split():
        if token.startswith("v1,"):
            sigs.append(token[3:])

    if not sigs:
        return False

    for key in candidate_keys:
        expected_b64 = base64.b64encode(hmac.new(key, signed_payload, hashlib.sha256).digest()).decode("ascii")
        for candidate_sig in sigs:
            if hmac.compare_digest(expected_b64, candidate_sig):
                return True
    return False


def parse_polar_entitlement_event(
    payload: dict[str, Any],
    *,
    fallback_event_id: str = "",
    usd_to_micro_fn: Any,
) -> dict[str, Any]:
    """Normalize legacy flat webhook payloads and Polar 2026-10 Standard Webhook events."""
    if "api_key" in payload and ("credit_micro" in payload or "credit_usd" in payload):
        ev_id = str(payload.get("event_id") or fallback_event_id).strip()
        if not ev_id:
            raise ValueError("Missing event_id")
        c_micro = int(payload.get("credit_micro") or usd_to_micro_fn(payload["credit_usd"]))
        return {
            "event_id": ev_id,
            "api_key": str(payload["api_key"]).strip(),
            "credit_micro": c_micro,
            "plan": str(payload.get("plan", "prepaid_pro")),
            "action": "credit",
        }

    ev_type = str(payload.get("type", "")).strip()
    data = payload.get("data")
    if not isinstance(data, dict):
        raise TypeError("Invalid Polar webhook payload: missing data object")
    ev_id = (fallback_event_id or str(payload.get("id") or data.get("id") or "")).strip()
    if not ev_id:
        raise ValueError("Missing Polar webhook event ID")

    raw_meta = data.get("metadata")
    meta: dict[str, Any] = raw_meta if isinstance(raw_meta, dict) else {}
    raw_cust = data.get("customer")
    cust: dict[str, Any] = raw_cust if isinstance(raw_cust, dict) else {}
    raw_cust_meta = cust.get("metadata")
    cust_meta: dict[str, Any] = raw_cust_meta if isinstance(raw_cust_meta, dict) else {}
    api_key = str(
        meta.get("api_key")
        or cust_meta.get("api_key")
        or cust.get("external_id")
        or data.get("external_customer_id")
        or ""
    ).strip()
    if not api_key:
        raise ValueError("Polar event missing tenant api_key in metadata or customer.external_id")

    if ev_type in ("subscription.canceled", "subscription.revoked", "order.refunded"):
        return {
            "event_id": ev_id,
            "api_key": api_key,
            "credit_micro": 0,
            "plan": "revoked",
            "action": "revoke",
        }

    if ev_type in ("order.paid", "subscription.created", "subscription.active", "benefit_grant.created"):
        if "credit_micro" in meta:
            credit_micro = int(meta["credit_micro"])
        elif "credit_usd" in meta:
            credit_micro = int(usd_to_micro_fn(meta["credit_usd"]))
        elif "amount" in data and isinstance(data["amount"], (int, float)):
            # Polar order.paid `amount` is integer cents (e.g. 2900 = $29.00 -> 29,000,000 micro-USD)
            credit_micro = int(data["amount"]) * 10_000
        else:
            raise ValueError(f"Polar {ev_type} missing credit_micro, credit_usd, or cents amount")
        plan = str(meta.get("plan") or "polar_pro")
        return {
            "event_id": ev_id,
            "api_key": api_key,
            "credit_micro": credit_micro,
            "plan": plan,
            "action": "credit",
        }

    if ev_type == "customer.state_changed":
        # Sync exact meter_credit balance snapshot when present
        meters = data.get("active_meters") if isinstance(data.get("active_meters"), list) else []
        if meters and isinstance(meters[0], dict) and "balance" in meters[0]:
            # 1 meter unit = $0.01 (10,000 micro-USD) by default unless micro_per_unit is specified
            unit_micro = int(meta.get("micro_per_unit", 10_000))
            bal_micro = max(0, int(meters[0]["balance"]) * unit_micro)
            return {
                "event_id": ev_id,
                "api_key": api_key,
                "balance_micro": bal_micro,
                "plan": str(meta.get("plan") or "polar_metered"),
                "action": "set_balance",
            }
        subs = data.get("active_subscriptions") if isinstance(data.get("active_subscriptions"), list) else []
        if not subs:
            return {"event_id": ev_id, "api_key": api_key, "credit_micro": 0, "plan": "revoked", "action": "revoke"}

    raise ValueError(f"Unsupported Polar webhook event type: {ev_type!r}")
