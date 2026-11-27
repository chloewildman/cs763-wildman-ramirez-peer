# Functional Peer Review and Evaluation Gateway

## AI Usage Log
| AI Contribution % | Summary of prompt |
| :---------------: | ----------------- |
|       100%        | Using ProjectPortalDomainServices to create the functional codebase w nine specific test cases and using postgresql |

This FastAPI implementation follows the Domain 3 functional requirements and
REST endpoints in the provided `ProjectPortalDomainServices` document. It
stores its state in PostgreSQL as a JSONB document, initialized with sample
projects, scoped rubrics, and reviews when the database is first used.

Configure the required environment variables before starting the API. Copy the
root `.env.example` to `.env`, replace every placeholder, and never commit `.env`.
`FIELD_ENCRYPTION_KEY` must be a base64 encoding of exactly 32 random bytes.
For example, generate one with:

```sh
python -c "import base64,secrets; print('base64:' + base64.b64encode(secrets.token_bytes(32)).decode())"
```

The API validates RS256/ES256 bearer tokens against the mock issuer's configured
JWKS endpoint. Only `POST /api/v1/auth/login` is available without a token.
Administrators create accounts at `POST /api/v1/auth/users`; each new user must
set their own password at `POST /api/v1/auth/password` using a valid token for
their subject. Login verifies the stored password and returns the access token
in a `Secure`, `HttpOnly`, `SameSite=Strict` cookie.

The sample membership data and the role/authorization design are described in
[prompt-architecture.md](./prompt-architecture.md). The seeded `admin` subject
is a local-development bootstrap identity; use the mock issuer to obtain a
signed admin token. With Compose running, the issuer's `/token` endpoint
requires the `TOKEN_ISSUER_SECRET` value from `.env`:

```sh
curl -s -X POST http://localhost:9000/token \
  -H "X-Issuer-Secret: $TOKEN_ISSUER_SECRET" \
  -H "Content-Type: application/json" \
  -d '{"sub":"admin","roles":"admin"}'
```

Use the returned `access_token` as a bearer token when creating users. An
administrator can issue a temporary token for a newly created subject so the
user can set their first password. The mock issuer is for development/testing
only.

From the repository root, copy `.env.example` to `.env`, set strong values for
all placeholders, then start the application with `docker compose up --build`.
The app is available at `http://localhost:8000`; the issuer is bound to
`127.0.0.1:9000`.

Run the functional tests:

```sh
python -m pip install -r requirements.txt -r requirements-dev.txt
python -m pytest -q
```

The API documentation is available at `/docs` after authentication. The seeded
sample data is stored in PostgreSQL and persists between process restarts. Each
request locks and updates the single JSONB state document to avoid lost updates;
this keeps the functional prototype simple but serializes requests. A production
deployment with higher throughput should move the data into normalized
relational tables and use a shared rate-limit backend.
