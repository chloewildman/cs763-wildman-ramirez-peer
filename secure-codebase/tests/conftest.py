# # Tool: Luna-6 GPT
#
# AI Contribution: 100%
#


from __future__ import annotations

import base64
import importlib.util
import threading
from collections.abc import Callable, Iterator
from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path

import pytest
from app.main import app, create_store
from app.security import RequestRateLimiter
from fastapi.testclient import TestClient

ISSUER_FILE = (
    Path(__file__).resolve().parents[1] / "mock-token-issuer" / "mock_issuer.py"
)
ISSUER_SECRET = "test-only-issuer-secret"
JWT_ISSUER = "http://localhost:9000"
JWT_AUDIENCE = "cs763-api"

spec = importlib.util.spec_from_file_location("mock_issuer", ISSUER_FILE)
if spec is None or spec.loader is None:
    raise RuntimeError("Could not load the repository's mock token issuer")
mock_issuer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mock_issuer)


@dataclass
class IssuerContext:
    key: object
    algorithm: str
    jwk: dict[str, object]
    jwks_url: str
    token_url: str
    negative_tokens: dict[str, dict[str, str]]

    def issue(self, sub: str, roles: list[str]) -> str:
        return mock_issuer.issue_token(
            self.key,
            self.algorithm,
            self.jwk,
            sub=sub,
            roles=roles,
            iss=JWT_ISSUER,
            aud=JWT_AUDIENCE,
        )


@pytest.fixture(scope="session")
def test_issuer(
    tmp_path_factory: pytest.TempPathFactory,
) -> Iterator[IssuerContext]:
    keys_dir = tmp_path_factory.mktemp("mock-issuer") / "keys"
    mock_issuer.keygen(str(keys_dir), "RS256", False)
    key, algorithm, jwk = mock_issuer.load_keys(str(keys_dir))

    handler = mock_issuer.Handler
    handler.key = key
    handler.alg = algorithm
    handler.jwk = jwk
    handler.issuer = JWT_ISSUER
    handler.audience = JWT_AUDIENCE
    handler.issue_secret = ISSUER_SECRET
    server = mock_issuer.IssuerServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    issuer_url = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        yield IssuerContext(
            key=key,
            algorithm=algorithm,
            jwk=jwk,
            jwks_url=f"{issuer_url}/.well-known/jwks.json",
            token_url=f"{issuer_url}/token",
            negative_tokens=mock_issuer.negative_tokens(
                key,
                algorithm,
                jwk,
                sub="alice",
                other_sub="bob",
                iss=JWT_ISSUER,
                aud=JWT_AUDIENCE,
            ),
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


@pytest.fixture(autouse=True)
def reset_service(monkeypatch: pytest.MonkeyPatch, test_issuer: IssuerContext) -> None:
    monkeypatch.setenv("JWT_JWK_SET_URI", test_issuer.jwks_url)
    monkeypatch.setenv("JWT_ISSUER", JWT_ISSUER)
    monkeypatch.setenv("JWT_AUDIENCE", JWT_AUDIENCE)
    monkeypatch.setenv("TOKEN_ISSUER_URL", test_issuer.token_url)
    monkeypatch.setenv("TOKEN_ISSUER_SECRET", ISSUER_SECRET)
    monkeypatch.setenv(
        "FIELD_ENCRYPTION_KEY",
        "base64:" + base64.b64encode(b"0123456789abcdef0123456789abcdef").decode(),
    )
    app.state.store = deepcopy(create_store())
    app.state.rate_limiter = RequestRateLimiter()


@pytest.fixture
def client() -> TestClient:
    return TestClient(app)


@pytest.fixture
def auth_headers(
    test_issuer: IssuerContext,
) -> Callable[[str, list[str]], dict[str, str]]:
    def build(sub: str, roles: list[str]) -> dict[str, str]:
        token = test_issuer.issue(sub, roles)
        return {"Authorization": f"Bearer {token}"}

    return build
