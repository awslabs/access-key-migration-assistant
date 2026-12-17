# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Verify Amazon Cognito ID tokens inside the API function .

Without this check, the API function would trust the user, group and `sub` claims that API Gateway's Cognito authorizer puts in
the event. Anyone allowed to call the function directly (lambda:InvokeFunction) could put any claims there, acting
as any user and skipping MFA and the second-person rule. The function now checks the token itself: the RS256
signature against the user pool's published keys (JWKS), the issuer, the app client (aud), token_use=id and the
expiry. Only claims from a token that passes are used.

Standard library only: the Lambda bundle has no third-party packages. The JWKS is fetched over HTTPS from the
Cognito endpoint and cached in the execution environment.
"""
import base64
import hashlib
import hmac
import json
import time
import urllib.request

# DER prefix of a SHA-256 DigestInfo (RFC 8017, section 9.2, note 1).
_SHA256_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")
JWKS_CACHE_SECONDS = 3600
JWKS_REFRESH_MIN_SECONDS = 60  # an unknown key ID triggers at most one refetch a minute
CLOCK_SKEW_SECONDS = 60
_cache = {}  # jwks url -> {"at": epoch, "keys": {kid: (n, e)}}


class TokenError(Exception):
    """The token is missing, malformed, expired, or not issued by this user pool for this app client."""


class TokenExpiredError(TokenError):
    """A valid token whose expiry time has passed. Raised only for that case, so callers can tell an expired
    sign-in (normal: the API Gateway authorizer's cached result can outlive the token) from a refused one by the
    exception type, not by its message."""


def _b64url(s):
    if not isinstance(s, str):
        raise TokenError("token part is not text")
    try:
        return base64.urlsafe_b64decode((s + "=" * (-len(s) % 4)).encode("ascii"))
    except (ValueError, UnicodeEncodeError) as e:
        raise TokenError("token part is not base64url") from e


def _b64url_int(s):
    return int.from_bytes(_b64url(s), "big")


def rsa_sha256_verify(message, signature, n, e):
    """RSASSA-PKCS1-v1_5 with SHA-256 (RFC 8017, section 8.2.2), which is what RS256 means."""
    k = (n.bit_length() + 7) // 8
    if k < 256 or len(signature) != k:  # 2048-bit keys or larger only
        return False
    s = int.from_bytes(signature, "big")
    if s >= n:
        return False
    em = pow(s, e, n).to_bytes(k, "big")
    t = _SHA256_DIGEST_INFO + hashlib.sha256(message).digest()
    expected = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    return hmac.compare_digest(em, expected)


def issuer_for(user_pool_id):
    region = user_pool_id.split("_", 1)[0]
    return f"https://cognito-idp.{region}.amazonaws.com/{user_pool_id}"


def _fetch_jwks(url, timeout=3):
    if not url.startswith("https://cognito-idp."):
        raise TokenError("unexpected JWKS location")
    with urllib.request.urlopen(url, timeout=timeout) as r:  # noqa: S310 (https only, checked above)
        return json.loads(r.read().decode("utf-8"))


def _parse_jwks(doc):
    keys = {}
    for k in (doc or {}).get("keys", []) or []:
        if k.get("kty") == "RSA" and k.get("kid") and k.get("n") and k.get("e") and k.get("use", "sig") == "sig":
            keys[k["kid"]] = (_b64url_int(k["n"]), _b64url_int(k["e"]))
    return keys


def _key_for(kid, url, fetch, now):
    entry = _cache.get(url)
    if not entry or now - entry["at"] > JWKS_CACHE_SECONDS or (
            kid not in entry["keys"] and now - entry["at"] > JWKS_REFRESH_MIN_SECONDS):
        try:
            entry = {"at": now, "keys": _parse_jwks(fetch(url))}
        except TokenError:
            raise
        except Exception as e:  # noqa: BLE001 - network or JSON errors: refuse the request, never skip the check
            raise TokenError(f"could not load the user pool's signing keys: {type(e).__name__}") from e
        _cache[url] = entry
    key = entry["keys"].get(kid)
    if not key:
        raise TokenError("token signed with an unknown key")
    return key


def verify_id_token(token, user_pool_id, client_id, now=None, fetch=None):
    """Return the claims of a valid Cognito ID token for this pool and app client, or raise TokenError."""
    if not user_pool_id or not client_id:
        raise TokenError("token verification is not configured (user pool or app client missing)")
    if not token or not isinstance(token, str) or token.count(".") != 2 or len(token) > 16384:
        raise TokenError("missing or malformed token")
    now = time.time() if now is None else now
    head_b64, body_b64, sig_b64 = token.split(".")
    try:
        header = json.loads(_b64url(head_b64))
        claims = json.loads(_b64url(body_b64))
    except ValueError as e:
        raise TokenError("token is not JSON") from e
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise TokenError("token is not a JSON object")
    if header.get("alg") != "RS256" or not header.get("kid"):
        raise TokenError("unsupported token algorithm")
    iss = issuer_for(user_pool_id)
    n, e = _key_for(header["kid"], f"{iss}/.well-known/jwks.json", fetch or _fetch_jwks, now)
    if not rsa_sha256_verify(f"{head_b64}.{body_b64}".encode("ascii"), _b64url(sig_b64), n, e):
        raise TokenError("token signature is not valid")
    if claims.get("iss") != iss:
        raise TokenError("token was not issued by this user pool")
    if claims.get("token_use") != "id":
        raise TokenError("an ID token is required")
    if claims.get("aud") != client_id:
        raise TokenError("token was issued to another app client")
    exp = claims.get("exp")
    if not isinstance(exp, (int, float)):
        raise TokenError("token has no expiry time")
    if exp < now - CLOCK_SKEW_SECONDS:
        raise TokenExpiredError("token has expired")
    iat = claims.get("iat")
    if isinstance(iat, (int, float)) and iat > now + CLOCK_SKEW_SECONDS:
        raise TokenError("token is not valid yet")
    if not claims.get("sub"):
        raise TokenError("token has no user ID")
    return claims


def bearer_token(headers):
    """The token from the Authorization header ("Bearer <token>" or the bare token, as API Gateway accepts)."""
    h = {str(k).lower(): v for k, v in (headers or {}).items()}
    value = (h.get("authorization") or "").strip()
    return value[7:].strip() if value[:7].lower() == "bearer " else value
