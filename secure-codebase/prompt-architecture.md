# Security Architecture

## AI Contribution Header
AI contribution: 100%

Human contribution: 0%

AI generated this file after making code modifications.

## Identity and enrollment

- The service validates RS256 and ES256 JWTs against the configured fixed JWKS
  URL. It requires `exp`, `iss`, `aud`, and `sub`; it rejects non-allowlisted
  algorithms and does not follow a token-supplied `jku`.
- The JWT `sub` is the caller identity, and authorization roles are read from
  the JWT `roles` array. The signed token issuer is trusted to issue roles.
- Only `POST /api/v1/auth/login` is anonymous. User creation is limited to
  administrators at `POST /api/v1/auth/users`; accounts are created without a
  password. A user sets their own initial password at
  `POST /api/v1/auth/password` after presenting a valid token for their subject.
- Login uses a generic failure response and a dummy scrypt verification for
  unknown or unset accounts. A successful login returns an access token only in
  a `Secure`, `HttpOnly`, `SameSite=Strict` cookie.
- The seeded `admin` subject is a development bootstrap account. Replace the
  static demonstration data and bootstrap procedure for a production deployment.

## Roles and authorization

| Role | Allowed operations |
|---|---|
| `admin` | Read all reviews, reports, and rubrics; create users; manage rubrics; modify/delete another review only with a matching subject confirmation and non-empty reason. Updates visibly record `admin_modified_by` and `admin_modified_at`. |
| `faculty_instructor` | Submit reviews for projects in a locally assigned course/lab; read all raw reviews for assigned projects; read course/lab reports; create, update, and delete rubrics in assigned scopes. |
| `student_peer` | Submit reviews only for locally assigned projects; read, update, and delete only their own reviews; read only project-level aggregate summaries otherwise. |
| `student` | Read aggregate summaries only for locally assigned projects. |

Course and lab teaching assignments and student project assignments are in the
service's local `memberships` data. They are never accepted from JWT claims or
request bodies. The initial fixture assigns `faculty.alice` to courses `CS501`,
`CS502`, and `CS503`, and labs `lab-cybersec` and `lab-systems`; `student.bob`
and `student.carol` are assigned to `project-101`, with `student.carol` also
assigned to `project-102`.

Single-review reads, updates, and deletes check the review's `reviewer_sub`.
Unauthorized single-review access consistently returns 404. Lists are filtered
to the caller's readable rows. `reviewer_sub` is returned only to that reviewer
and administrators; peer-review responses remain anonymous to faculty and
other students. Students receive aggregate summaries, not raw peer reviews.
Rubrics are editable only by faculty assigned to their scope or administrators.

## Data protection and abuse controls

- Review feedback is HTML-escaped before storage and encrypted with AES-256-GCM
  using a fresh 96-bit nonce for every value. It is decrypted only after the
  row-level authorization check. Scores remain unencrypted for aggregation.
- `FIELD_ENCRYPTION_KEY` is a base64-encoded 32-byte key supplied to the
  container through Compose. `.env` is ignored; `.env.example` contains
  placeholders only.
- Requests are limited to 50 per identity per rolling minute. The next request
  starts a 10-second lockout; if the rolling window is still full when it ends,
  requests remain denied until older requests expire. Login, summary, report,
  and review-list requests also have a 250 ms minimum interval. The limiter is
  process-local; use shared storage if the service is scaled beyond the
  single-process Compose deployment.
- Structured activity records contain username, method/route, resource ID,
  response outcome, and timestamp. They do not include tokens or request bodies.
  PostgreSQL-backed requests persist records in `evaluation_gateway_audit`.
- Input models reject unknown fields, constrain string/list/numeric sizes, and
  sanitize stored text. Passwords must be 16-72 ASCII characters with upper-,
  lowercase, digit, and allowed non-markup punctuation.
- `/health`, `/actuator/health`, API docs, and all other routes require a valid
  token; health endpoints require the `admin` role. Container health checks use
  a local TCP readiness probe instead of making a public health route.

## Verification and implementation order

Implementation was production-first: the controls were wired through the
existing middleware and endpoints before the expanded tests were added. This
service has one shared JSONB state document and authorization decisions cross
route boundaries, so tests were then updated to exercise the integrated JWT,
membership, ownership, encryption, and logging behavior rather than isolated
helpers. Existing functional assertions were retained while adding authenticated
identities and explicit negative-security cases.
