# # Tool: Luna-6 GPT
#
# AI Contribution: 100%
#


from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import html
import json
import os
import secrets
import threading
import time
import urllib.error
import urllib.request
from collections import defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass
from functools import lru_cache

import jwt
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from jwt import PyJWKClient
from jwt.exceptions import PyJWKClientConnectionError

ALLOWED_ALGORITHMS = ("RS256", "ES256")
PASSWORD_SCRYPT_N = 2**14
PASSWORD_SCRYPT_R = 8
PASSWORD_SCRYPT_P = 1
PASSWORD_SCRYPT_BYTES = 32


class InvalidTokenError(Exception):
    pass


class SecurityConfigurationError(Exception):
    pass


class TokenIssuerUnavailableError(Exception):
    pass


@dataclass(frozen=True)
class Identity:
    sub: str
    roles: frozenset[str]


@lru_cache(maxsize=4)
def _jwks_client(uri: str) -> PyJWKClient:
    return PyJWKClient(uri, cache_keys=True)


def verify_access_token(token: str) -> Identity:
    jwks_uri = os.getenv("JWT_JWK_SET_URI")
    issuer = os.getenv("JWT_ISSUER")
    audience = os.getenv("JWT_AUDIENCE")
    if not jwks_uri or not issuer or not audience:
        raise SecurityConfigurationError("JWT verification is not configured")

    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError as exc:
        raise InvalidTokenError from exc

    if header.get("alg") not in ALLOWED_ALGORITHMS or not header.get("kid"):
        raise InvalidTokenError

    try:
        signing_key = _jwks_client(jwks_uri).get_signing_key_from_jwt(token)
        claims = jwt.decode(
            token,
            signing_key.key,
            algorithms=list(ALLOWED_ALGORITHMS),
            issuer=issuer,
            audience=audience,
            options={"require": ["exp", "iss", "aud", "sub"]},
            leeway=0,
        )
    except PyJWKClientConnectionError as exc:
        raise SecurityConfigurationError("JWT key service is unavailable") from exc
    except (jwt.PyJWTError, ValueError, TypeError) as exc:
        raise InvalidTokenError from exc

    sub = claims.get("sub")
    roles = claims.get("roles")
    if (
        not isinstance(sub, str)
        or not sub
        or len(sub) > 128
        or not isinstance(roles, list)
        or not roles
        or len(roles) > 16
        or any(
            not isinstance(role, str) or not role or len(role) > 64 for role in roles
        )
    ):
        raise InvalidTokenError
    return Identity(sub=sub, roles=frozenset(roles))


def encrypt_feedback(value: str) -> str:
    configured_key = os.getenv("FIELD_ENCRYPTION_KEY", "")
    if configured_key.startswith("base64:"):
        configured_key = configured_key.removeprefix("base64:")
    try:
        key = base64.b64decode(configured_key, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise SecurityConfigurationError(
            "FIELD_ENCRYPTION_KEY must be base64-encoded 32-byte key material"
        ) from exc
    if len(key) != 32:
        raise SecurityConfigurationError(
            "FIELD_ENCRYPTION_KEY must be base64-encoded 32-byte key material"
        )
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(key).encrypt(nonce, value.encode("utf-8"), None)
    return "v1:" + base64.b64encode(nonce + ciphertext).decode("ascii")


def decrypt_feedback(value: str) -> str:
    if not value.startswith("v1:"):
        raise SecurityConfigurationError("Unsupported encrypted feedback format")
    configured_key = os.getenv("FIELD_ENCRYPTION_KEY", "")
    if configured_key.startswith("base64:"):
        configured_key = configured_key.removeprefix("base64:")
    try:
        key = base64.b64decode(configured_key, validate=True)
        encrypted = base64.b64decode(value[3:], validate=True)
    except (binascii.Error, ValueError) as exc:
        raise SecurityConfigurationError(
            "Invalid encrypted feedback configuration"
        ) from exc
    if len(key) != 32 or len(encrypted) < 12 + 16:
        raise SecurityConfigurationError("Invalid encrypted feedback configuration")
    try:
        plaintext = AESGCM(key).decrypt(encrypted[:12], encrypted[12:], None)
    except InvalidTag as exc:
        raise SecurityConfigurationError("Feedback could not be decrypted") from exc
    try:
        return plaintext.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SecurityConfigurationError("Feedback could not be decrypted") from exc


def sanitize_text(value: str) -> str:
    return html.escape(value.strip(), quote=True)


def _scrypt(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=PASSWORD_SCRYPT_N,
        r=PASSWORD_SCRYPT_R,
        p=PASSWORD_SCRYPT_P,
        dklen=PASSWORD_SCRYPT_BYTES,
    )


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = _scrypt(password, salt)
    return "scrypt${}${}${}${}${}".format(
        PASSWORD_SCRYPT_N,
        PASSWORD_SCRYPT_R,
        PASSWORD_SCRYPT_P,
        base64.b64encode(salt).decode("ascii"),
        base64.b64encode(digest).decode("ascii"),
    )


_DUMMY_SALT = b"evaluation-gateway"
_DUMMY_DIGEST = _scrypt("not-a-real-password", _DUMMY_SALT)
_DUMMY_PASSWORD_HASH = "scrypt${}${}${}${}${}".format(
    PASSWORD_SCRYPT_N,
    PASSWORD_SCRYPT_R,
    PASSWORD_SCRYPT_P,
    base64.b64encode(_DUMMY_SALT).decode("ascii"),
    base64.b64encode(_DUMMY_DIGEST).decode("ascii"),
)


def verify_password(password: str, encoded_hash: str | None) -> bool:
    if encoded_hash is None:
        encoded_hash = _DUMMY_PASSWORD_HASH
        has_account_hash = False
    else:
        has_account_hash = True
    try:
        scheme, n_text, r_text, p_text, salt_text, digest_text = encoded_hash.split("$")
        n, r, p = int(n_text), int(r_text), int(p_text)
        salt = base64.b64decode(salt_text, validate=True)
        expected = base64.b64decode(digest_text, validate=True)
        if (
            scheme != "scrypt"
            or n != PASSWORD_SCRYPT_N
            or r != PASSWORD_SCRYPT_R
            or p != PASSWORD_SCRYPT_P
            or len(salt) < 16
            or len(expected) != PASSWORD_SCRYPT_BYTES
        ):
            raise ValueError("Invalid password hash")
        actual = _scrypt(password, salt)
    except (ValueError, binascii.Error):
        _scrypt(password, _DUMMY_SALT)
        return False
    return has_account_hash and hmac.compare_digest(actual, expected)


def request_access_token(sub: str, roles: list[str]) -> tuple[str, int]:
    token_url = os.getenv("TOKEN_ISSUER_URL")
    issuer_secret = os.getenv("TOKEN_ISSUER_SECRET")
    if not token_url or not issuer_secret:
        raise SecurityConfigurationError("Token issuance is not configured")
    body = json.dumps({"sub": sub, "roles": ",".join(roles)}).encode("utf-8")
    request = urllib.request.Request(
        token_url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "X-Issuer-Secret": issuer_secret,
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=3) as response:
            result = json.loads(response.read())
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise TokenIssuerUnavailableError from exc
    access_token = result.get("access_token")
    expires_in = result.get("expires_in")
    if not isinstance(access_token, str) or not isinstance(expires_in, int):
        raise TokenIssuerUnavailableError
    return access_token, expires_in


class RequestRateLimiter:
    def __init__(
        self,
        clock: Callable[[], float] = time.monotonic,
        limit: int = 50,
        window_seconds: float = 60.0,
        lockout_seconds: float = 10.0,
        expensive_delay_seconds: float = 0.25,
    ) -> None:
        self._clock = clock
        self._limit = limit
        self._window_seconds = window_seconds
        self._lockout_seconds = lockout_seconds
        self._expensive_delay_seconds = expensive_delay_seconds
        self._requests: dict[str, deque[float]] = defaultdict(deque)
        self._locked_until: dict[str, float] = {}
        self._last_expensive: dict[str, float] = {}
        self._checks = 0
        self._lock = threading.Lock()

    def check(self, key: str, expensive: bool = False) -> float | None:
        now = self._clock()
        with self._lock:
            self._checks += 1
            if self._checks % 256 == 0:
                for tracked_key, tracked_requests in list(self._requests.items()):
                    while (
                        tracked_requests
                        and now - tracked_requests[0] >= self._window_seconds
                    ):
                        tracked_requests.popleft()
                    if not tracked_requests and now >= self._locked_until.get(
                        tracked_key, 0
                    ):
                        self._requests.pop(tracked_key, None)
                        self._locked_until.pop(tracked_key, None)
                        self._last_expensive.pop(tracked_key, None)

            locked_until = self._locked_until.get(key, 0)
            if now < locked_until:
                return locked_until - now

            self._locked_until.pop(key, None)
            requests = self._requests[key]
            while requests and now - requests[0] >= self._window_seconds:
                requests.popleft()
            if len(requests) >= self._limit:
                self._locked_until[key] = now + self._lockout_seconds
                return self._lockout_seconds
            requests.append(now)

            if expensive:
                last_request = self._last_expensive.get(key)
                if (
                    last_request is not None
                    and now - last_request < self._expensive_delay_seconds
                ):
                    return self._expensive_delay_seconds - (now - last_request)
                self._last_expensive[key] = now
        return None
