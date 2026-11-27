# # Tool: Luna-6 GPT
#
# Prompt summary:   Create a FastAPI app given the requirements outlined in
#                   projectPortalDomain which was edited to only have the
#                   Domain 3 information with 9 test cases. Added a databse compoenent
#                   using PostgreSQL to store data
#
# AI Contribution: 95%
#
# Human Modifications:  Added quick comments describing the purpose of each
#                       function and class, remove unused json import, and
#                       use datetime.UTC for now_utc()
#

from __future__ import annotations

import logging
import os
from copy import deepcopy
from datetime import UTC, datetime
from math import ceil, isclose
from statistics import fmean, pstdev
from typing import Annotated, Any, Literal
from uuid import uuid4

from app.security import (
    Identity,
    InvalidTokenError,
    RequestRateLimiter,
    SecurityConfigurationError,
    TokenIssuerUnavailableError,
    decrypt_feedback,
    encrypt_feedback,
    hash_password,
    request_access_token,
    sanitize_text,
    verify_access_token,
    verify_password,
)
from fastapi import (
    FastAPI,
    Header,
    HTTPException,
    Query,
    Request,
    Response,
    status,
)
from fastapi.responses import JSONResponse
from psycopg import Connection, connect
from psycopg import Error as PsycopgError
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
    model_validator,
)
from starlette.concurrency import run_in_threadpool

API_PREFIX = "/api/v1/evaluations"
AUTH_PREFIX = "/api/v1/auth"
LOGIN_PATH = f"{AUTH_PREFIX}/login"
STATE_TABLE = "evaluation_gateway_state"
AUDIT_TABLE = "evaluation_gateway_audit"
STATE_LOCK_ID = 7632026
ReviewRole = Literal["faculty_instructor", "student_peer"]
ScopeType = Literal["project", "course", "lab"]
AssignableRole = Literal["admin", "faculty_instructor", "student_peer", "student"]
Identifier = Annotated[
    str, StringConstraints(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._:-]+$")
]
SAFE_PASSWORD_CHARACTERS = set("!@#$%^*()_+=[]{}|;:,.?~-")
logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)


# create new ID
def new_id() -> str:
    return str(uuid4())


# return UTC timestamp
def now_utc() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


class InputModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Criterion(InputModel):
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(max_length=2000)
    weight: float = Field(gt=0, le=1, allow_inf_nan=False)
    max_points: float = Field(gt=0, allow_inf_nan=False)

    @field_validator("name", "description")
    @classmethod
    def sanitize_text_fields(cls, value: str) -> str:
        return sanitize_text(value)


# create rubric w criteria and scope
class RubricCreate(InputModel):
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=2000)
    scope_type: ScopeType
    scope_id: Identifier
    criteria: list[Criterion] = Field(min_length=1, max_length=50)

    @field_validator("name", "description")
    @classmethod
    def sanitize_text_fields(cls, value: str) -> str:
        return sanitize_text(value)

    # makes sure criteria weights sum to 1
    @model_validator(mode="after")
    def weights_total_one(self) -> RubricCreate:
        if not isclose(sum(item.weight for item in self.criteria), 1.0):
            raise ValueError("Criterion weights must sum to 1")
        return self


# update rubric w criteria
class RubricUpdate(InputModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=2000)
    criteria: list[Criterion] | None = Field(default=None, min_length=1, max_length=50)

    @field_validator("name", "description")
    @classmethod
    def sanitize_text_fields(cls, value: str | None) -> str | None:
        return sanitize_text(value) if value is not None else None

    @model_validator(mode="after")
    def weights_total_one(self) -> RubricUpdate:
        if self.criteria is not None and not isclose(
            sum(item.weight for item in self.criteria), 1.0
        ):
            raise ValueError("Criterion weights must sum to 1")
        return self


# input score in a review
class ScoreInput(InputModel):
    criterion_id: Identifier
    score: float = Field(ge=0, allow_inf_nan=False)
    feedback: str = Field(min_length=1, max_length=5000)

    @field_validator("feedback")
    @classmethod
    def sanitize_feedback(cls, value: str) -> str:
        return sanitize_text(value)


# create a review w a reviewer role and scores
class ReviewCreate(InputModel):
    scores: list[ScoreInput] = Field(min_length=1, max_length=50)


# update a review w a reviewer role and scores
class ReviewUpdate(InputModel):
    scores: list[ScoreInput] | None = Field(default=None, min_length=1, max_length=50)


class UserCreate(InputModel):
    sub: Identifier
    role: AssignableRole


class PasswordSet(InputModel):
    password: str = Field(min_length=16, max_length=72)

    @field_validator("password")
    @classmethod
    def enforce_password_policy(cls, value: str) -> str:
        if (
            not any(char.isupper() for char in value)
            or not any(char.islower() for char in value)
            or not any(char.isdigit() for char in value)
            or not any(char in SAFE_PASSWORD_CHARACTERS for char in value)
            or any(
                not (
                    char.isascii()
                    and (char.isalnum() or char in SAFE_PASSWORD_CHARACTERS)
                )
                for char in value
            )
        ):
            raise ValueError("Password does not meet the required policy")
        return value


class LoginRequest(InputModel):
    username: Identifier
    password: str = Field(min_length=1, max_length=72)


# create a store to hold courses, labs, projects, rubrics, and reviews
def create_store() -> dict[str, Any]:
    criteria = [
        {
            "criterion_id": "criterion-analysis",
            "name": "Analysis",
            "description": "Strength and clarity of analysis.",
            "weight": 0.6,
            "max_points": 5.0,
        },
        {
            "criterion_id": "criterion-design",
            "name": "Design",
            "description": "Quality of the proposed design.",
            "weight": 0.4,
            "max_points": 5.0,
        },
    ]
    return {
        "courses": ["CS501", "CS502", "CS503"],
        "labs": ["lab-cybersec", "lab-systems", "lab-unused"],
        "users": {
            sub: {"sub": sub, "roles": roles, "password_hash": None}
            for sub, roles in {
                "admin": ["admin"],
                "faculty.alice": ["faculty_instructor"],
                "student.bob": ["student_peer"],
                "student.carol": ["student"],
                "alice": ["student"],
                "bob": ["student"],
            }.items()
        },
        "memberships": {
            "courses": {
                "CS501": ["faculty.alice"],
                "CS502": ["faculty.alice"],
                "CS503": ["faculty.alice"],
            },
            "labs": {
                "lab-cybersec": ["faculty.alice"],
                "lab-systems": ["faculty.alice"],
            },
            "projects": {
                "project-101": ["student.bob", "student.carol"],
                "project-102": ["student.carol"],
            },
        },
        "projects": {
            "project-101": {
                "project_id": "project-101",
                "course_id": "CS501",
                "lab_id": "lab-cybersec",
                "rubric_id": "rubric-101",
            },
            "project-102": {
                "project_id": "project-102",
                "course_id": "CS501",
                "lab_id": "lab-cybersec",
                "rubric_id": "rubric-101",
            },
        },
        "rubrics": {
            "rubric-101": {
                "rubric_id": "rubric-101",
                "name": "Research Project Rubric",
                "description": "Evaluate research project performance.",
                "scope_type": "course",
                "scope_id": "CS501",
                "created_at": "2026-09-05T16:00:00Z",
                "updated_at": "2026-09-05T16:00:00Z",
                "criteria": criteria,
            },
            "rubric-102": {
                "rubric_id": "rubric-102",
                "name": "Unused Project Rubric",
                "description": "Not currently bound to a project.",
                "scope_type": "lab",
                "scope_id": "lab-unused",
                "created_at": "2026-09-06T16:00:00Z",
                "updated_at": "2026-09-06T16:00:00Z",
                "criteria": criteria,
            },
        },
        "reviews": {
            "review-101": {
                "review_id": "review-101",
                "project_id": "project-101",
                "reviewer_role": "faculty_instructor",
                "reviewer_sub": "faculty.alice",
                "submitted_at": "2026-10-08T17:00:00Z",
                "scores": [
                    {
                        "criterion_id": "criterion-analysis",
                        "score": 4,
                        "feedback_encrypted": encrypt_feedback(
                            "The analysis is clear and well supported."
                        ),
                    },
                    {
                        "criterion_id": "criterion-design",
                        "score": 5,
                        "feedback_encrypted": encrypt_feedback(
                            "The design addresses the project goals."
                        ),
                    },
                ],
            },
            "review-102": {
                "review_id": "review-102",
                "project_id": "project-101",
                "reviewer_role": "student_peer",
                "reviewer_sub": "student.bob",
                "submitted_at": "2026-10-09T14:30:00Z",
                "scores": [
                    {
                        "criterion_id": "criterion-analysis",
                        "score": 5,
                        "feedback_encrypted": encrypt_feedback(
                            "The reasoning is easy to follow."
                        ),
                    },
                    {
                        "criterion_id": "criterion-design",
                        "score": 4,
                        "feedback_encrypted": encrypt_feedback(
                            "The design could use more detail."
                        ),
                    },
                ],
            },
        },
        "audit_events": [],
    }


app = FastAPI(title="Peer Review and Evaluation Gateway", version="1.0.0")
app.state.rate_limiter = RequestRateLimiter()


def migrate_store(store: dict[str, Any]) -> bool:
    """Encrypt legacy comments and make old reviews inaccessible to unassigned users."""
    changed = False
    defaults: dict[str, Any] | None = None
    if "users" not in store:
        defaults = create_store()
        store["users"] = defaults["users"]
        changed = True
    if "memberships" not in store:
        defaults = defaults or create_store()
        store["memberships"] = defaults["memberships"]
        changed = True
    if "audit_events" not in store:
        store["audit_events"] = []
        changed = True
    for review in store["reviews"].values():
        if "reviewer_sub" not in review:
            review["reviewer_sub"] = "legacy-unassigned"
            changed = True
        for score in review.get("scores", []):
            if "feedback_encrypted" not in score:
                feedback = score.pop("feedback", "")
                score["feedback_encrypted"] = encrypt_feedback(feedback)
                changed = True
    return changed


def load_database_state(
    database_url: str,
) -> tuple[Connection, dict[str, Any], bool]:
    """Open a transaction and load the shared JSONB state document."""
    connection = connect(database_url, row_factory=dict_row)
    try:
        connection.execute(
            f"""
            CREATE TABLE IF NOT EXISTS {STATE_TABLE} (
                state_id SMALLINT PRIMARY KEY CHECK (state_id = 1),
                payload JSONB NOT NULL
            )
            """
        )
        connection.execute(
            f"""
            CREATE TABLE IF NOT EXISTS {AUDIT_TABLE} (
                event_id BIGSERIAL PRIMARY KEY,
                username TEXT NOT NULL,
                action TEXT NOT NULL,
                resource_id TEXT,
                outcome TEXT NOT NULL,
                occurred_at TIMESTAMPTZ NOT NULL
            )
            """
        )
        connection.execute("SELECT pg_advisory_xact_lock(%s)", (STATE_LOCK_ID,))
        connection.execute(
            f"""
            INSERT INTO {STATE_TABLE} (state_id, payload)
            VALUES (1, %s)
            ON CONFLICT (state_id) DO NOTHING
            """,
            (Jsonb(create_store()),),
        )
        row = connection.execute(
            f"SELECT payload FROM {STATE_TABLE} WHERE state_id = 1 FOR UPDATE"
        ).fetchone()
        if row is None:
            raise RuntimeError("The evaluation state row could not be initialized")
        store = row["payload"]
        migrated = migrate_store(store)
        return connection, store, migrated
    except Exception:
        connection.rollback()
        connection.close()
        raise


def finish_database_request(
    connection: Connection,
    store: dict[str, Any],
    persist: bool,
    activity: dict[str, str | None],
) -> None:
    try:
        if persist:
            connection.execute(
                f"UPDATE {STATE_TABLE} SET payload = %s WHERE state_id = 1",
                (Jsonb(store),),
            )
        connection.execute(
            f"""
            INSERT INTO {AUDIT_TABLE}
                (username, action, resource_id, outcome, occurred_at)
            VALUES (%s, %s, %s, %s, %s)
            """,
            (
                activity["username"],
                activity["action"],
                activity["resource_id"],
                activity["outcome"],
                activity["timestamp"],
            ),
        )
        connection.commit()
    finally:
        connection.close()


def request_activity(
    request: Request, response: Response | None
) -> dict[str, str | None]:
    identity = getattr(request.state, "identity", None)
    username = (
        identity.sub
        if isinstance(identity, Identity)
        else getattr(request.state, "audit_subject", "anonymous")
    )
    route = request.scope.get("route")
    route_path = getattr(route, "path", request.url.path)
    params = request.path_params
    resource_id = getattr(request.state, "audit_resource_id", None)
    if resource_id is None:
        resource_id = next(
            (
                params[key]
                for key in ("review_id", "project_id", "rubric_id", "sub")
                if key in params
            ),
            None,
        )
    if resource_id is None:
        resource_id = (
            request.query_params.get("project_id")
            or request.query_params.get("course_id")
            or request.query_params.get("lab_id")
            or getattr(request.state, "identity", None)
        )
    if isinstance(resource_id, Identity):
        resource_id = resource_id.sub
    if resource_id is None:
        resource_id = getattr(request.state, "audit_subject", None)
    if resource_id is None:
        resource_id = route_path
    return {
        "username": username,
        "action": f"{request.method} {route_path}",
        "resource_id": resource_id,
        "outcome": str(response.status_code if response is not None else 500),
        "timestamp": now_utc(),
    }


def _failure_response(
    code: int, detail: str, retry_after: float | None = None
) -> JSONResponse:
    headers = (
        {"Retry-After": str(max(1, ceil(retry_after)))}
        if retry_after is not None
        else None
    )
    return JSONResponse(
        status_code=code,
        content={"detail": detail},
        headers=headers,
    )


@app.middleware("http")
async def security_and_database_middleware(
    request: Request, call_next: Any
) -> Response:
    response: Response | None = None
    connection: Connection | None = None
    store: dict[str, Any] | None = None
    is_test_store = hasattr(request.app.state, "store")
    migrated = False
    try:
        is_public_login = request.url.path == LOGIN_PATH and request.method == "POST"
        is_expensive = request.url.path == LOGIN_PATH or (
            request.method == "GET"
            and (
                request.url.path.endswith("/summary")
                or request.url.path.endswith("/reports")
                or request.url.path.endswith("/reviews")
            )
        )
        client_host = request.client.host if request.client else "unknown"
        retry_after = request.app.state.rate_limiter.check(
            f"ip:{client_host}", expensive=is_public_login
        )
        if retry_after is not None:
            response = _failure_response(
                status.HTTP_429_TOO_MANY_REQUESTS,
                "Request rate limit exceeded",
                retry_after,
            )

        if response is None and not is_public_login:
            authorization = request.headers.get("authorization", "")
            if authorization.startswith("Bearer "):
                token = authorization[7:].strip()
            else:
                token = request.cookies.get("access_token", "")
            if not token:
                response = _failure_response(
                    status.HTTP_401_UNAUTHORIZED, "Authentication required"
                )
            else:
                try:
                    request.state.identity = verify_access_token(token)
                except InvalidTokenError:
                    response = _failure_response(
                        status.HTTP_401_UNAUTHORIZED, "Invalid authentication"
                    )
                except SecurityConfigurationError:
                    response = _failure_response(
                        status.HTTP_503_SERVICE_UNAVAILABLE,
                        "Authentication service unavailable",
                    )

        if response is None:
            identity = getattr(request.state, "identity", None)
            if identity is not None:
                retry_after = request.app.state.rate_limiter.check(
                    f"sub:{identity.sub}", expensive=is_expensive
                )
                if retry_after is not None:
                    response = _failure_response(
                        status.HTTP_429_TOO_MANY_REQUESTS,
                        "Request rate limit exceeded",
                        retry_after,
                    )

        if response is None and is_test_store:
            store = request.app.state.store
            request.state.store = store

        if response is None and not is_test_store:
            database_url = os.getenv("DATABASE_URL")
            if not database_url:
                logger.error("DATABASE_URL is not configured")
                response = _failure_response(
                    status.HTTP_503_SERVICE_UNAVAILABLE,
                    "Database is not configured",
                )
            else:
                connection, store, migrated = await run_in_threadpool(
                    load_database_state, database_url
                )
                request.state.store = store

        if response is None:
            response = await call_next(request)

        if connection is not None and store is not None:
            activity = request_activity(request, response)
            request_connection, connection = connection, None
            await run_in_threadpool(
                finish_database_request,
                request_connection,
                store,
                response.status_code < status.HTTP_400_BAD_REQUEST or migrated,
                activity,
            )
    except (PsycopgError, SecurityConfigurationError):
        if connection is not None and store is not None:
            request_connection, connection = connection, None
            await run_in_threadpool(
                finish_database_request,
                request_connection,
                store,
                False,
                request_activity(request, response),
            )
        logger.exception("Request could not be completed")
        response = _failure_response(
            status.HTTP_503_SERVICE_UNAVAILABLE, "Service temporarily unavailable"
        )
    except Exception:
        if connection is not None and store is not None:
            request_connection, connection = connection, None
            await run_in_threadpool(
                finish_database_request,
                request_connection,
                store,
                False,
                request_activity(request, response),
            )
        raise
    finally:
        activity = request_activity(request, response)
        logger.info("request_activity", extra={"activity": activity})
        if is_test_store:
            audit_store = store or request.app.state.store
            audit_store.setdefault("audit_events", []).append(activity)

    assert response is not None
    return response


# get store from request
def store_for(request: Request) -> dict[str, Any]:
    if hasattr(request.state, "store"):
        return request.state.store
    raise RuntimeError("Request store was not initialized")


def identity_for(request: Request) -> Identity:
    identity = getattr(request.state, "identity", None)
    if not isinstance(identity, Identity):
        raise HTTPException(status_code=401, detail="Authentication required")
    return identity


def require_account(store: dict[str, Any], identity: Identity) -> dict[str, Any]:
    account = store.get("users", {}).get(identity.sub)
    if account is None:
        raise HTTPException(status_code=403, detail="User is not provisioned")
    return account


def require_roles(
    store: dict[str, Any], identity: Identity, *roles: str
) -> dict[str, Any]:
    account = require_account(store, identity)
    if not identity.roles.intersection(roles):
        raise HTTPException(status_code=403, detail="Insufficient role")
    return account


def is_admin(identity: Identity) -> bool:
    return "admin" in identity.roles


def teaches_project(
    store: dict[str, Any], identity: Identity, project: dict[str, Any]
) -> bool:
    memberships = store["memberships"]
    return "faculty_instructor" in identity.roles and (
        identity.sub in memberships["courses"].get(project["course_id"], [])
        or identity.sub in memberships["labs"].get(project["lab_id"], [])
    )


def is_project_student(
    store: dict[str, Any], identity: Identity, project_id: str
) -> bool:
    return bool(identity.roles.intersection({"student", "student_peer"})) and (
        identity.sub in store["memberships"]["projects"].get(project_id, [])
    )


def require_project_read(
    store: dict[str, Any], identity: Identity, project_id: str
) -> dict[str, Any]:
    project = get_item(store["projects"], project_id, "Project")
    if not (
        is_admin(identity)
        or teaches_project(store, identity, project)
        or is_project_student(store, identity, project_id)
    ):
        raise HTTPException(status_code=404, detail="Project not found")
    return project


def require_project_reviewer(
    store: dict[str, Any], identity: Identity, project_id: str
) -> tuple[dict[str, Any], ReviewRole]:
    project = get_item(store["projects"], project_id, "Project")
    if "faculty_instructor" in identity.roles and teaches_project(
        store, identity, project
    ):
        return project, "faculty_instructor"
    if "student_peer" in identity.roles and is_project_student(
        store, identity, project_id
    ):
        return project, "student_peer"
    raise HTTPException(status_code=403, detail="Not assigned to review this project")


def can_manage_rubric(
    store: dict[str, Any], identity: Identity, rubric: dict[str, Any]
) -> bool:
    if is_admin(identity):
        return True
    if "faculty_instructor" not in identity.roles:
        return False
    scope_type = rubric["scope_type"]
    scope_id = rubric["scope_id"]
    if scope_type == "project":
        project = store["projects"].get(scope_id)
        return project is not None and teaches_project(store, identity, project)
    return identity.sub in store["memberships"][f"{scope_type}s"].get(scope_id, [])


def can_read_rubric(
    store: dict[str, Any], identity: Identity, rubric: dict[str, Any]
) -> bool:
    if is_admin(identity) or can_manage_rubric(store, identity, rubric):
        return True
    if rubric["scope_type"] == "project":
        return is_project_student(store, identity, rubric["scope_id"])
    projects = projects_for_scope(store, rubric["scope_type"], rubric["scope_id"])
    return any(
        is_project_student(store, identity, project["project_id"])
        for project in projects
    )


def reviewer_owns_review(identity: Identity, review: dict[str, Any]) -> bool:
    return (
        identity.sub == review.get("reviewer_sub")
        and review["reviewer_role"] in identity.roles
    )


def can_read_review(
    store: dict[str, Any], identity: Identity, review: dict[str, Any]
) -> bool:
    if is_admin(identity) or reviewer_owns_review(identity, review):
        return True
    project = store["projects"].get(review["project_id"])
    return (
        project is not None
        and "faculty_instructor" in identity.roles
        and teaches_project(store, identity, project)
    )


def require_review_read(
    store: dict[str, Any],
    identity: Identity,
    project_id: str,
    review_id: str,
) -> dict[str, Any]:
    review = store["reviews"].get(review_id)
    if (
        review is None
        or review["project_id"] != project_id
        or not can_read_review(store, identity, review)
    ):
        raise HTTPException(status_code=404, detail="Review not found")
    return review


def require_admin_confirmation(
    identity: Identity, confirmed_subject: str | None, reason: str | None
) -> str:
    if (
        not is_admin(identity)
        or confirmed_subject != identity.sub
        or reason is None
        or not reason.strip()
        or len(reason) > 200
    ):
        raise HTTPException(
            status_code=403, detail="Confirmed admin identity and reason required"
        )
    return sanitize_text(reason)


def encoded_scores(scores: list[ScoreInput]) -> list[dict[str, Any]]:
    return [
        {
            "criterion_id": score.criterion_id,
            "score": score.score,
            "feedback_encrypted": encrypt_feedback(score.feedback),
        }
        for score in scores
    ]


def review_response(review: dict[str, Any], identity: Identity) -> dict[str, Any]:
    response = deepcopy(review)
    for score in response["scores"]:
        score["feedback"] = decrypt_feedback(score.pop("feedback_encrypted"))
    if not is_admin(identity) and identity.sub != review.get("reviewer_sub"):
        response.pop("reviewer_sub", None)
    return response


def authorize_rubric_scope(
    store: dict[str, Any], identity: Identity, scope_type: str, scope_id: str
) -> None:
    if is_admin(identity):
        return
    if "faculty_instructor" not in identity.roles:
        raise HTTPException(status_code=403, detail="Insufficient role")
    if scope_type == "project":
        project = store["projects"].get(scope_id)
        if project is None or not teaches_project(store, identity, project):
            raise HTTPException(status_code=404, detail="Rubric scope not found")
    elif identity.sub not in store["memberships"][f"{scope_type}s"].get(scope_id, []):
        raise HTTPException(status_code=404, detail="Rubric scope not found")


@app.post(f"{AUTH_PREFIX}/users", status_code=status.HTTP_201_CREATED)
def create_user(body: UserCreate, request: Request) -> dict[str, str]:
    store = store_for(request)
    identity = identity_for(request)
    require_roles(store, identity, "admin")
    if body.sub in store["users"]:
        raise HTTPException(status_code=409, detail="User already exists")
    store["users"][body.sub] = {
        "sub": body.sub,
        "roles": [body.role],
        "password_hash": None,
        "created_at": now_utc(),
    }
    request.state.audit_resource_id = body.sub
    return {"sub": body.sub, "role": body.role, "password_status": "unset"}


@app.post(f"{AUTH_PREFIX}/password", status_code=status.HTTP_204_NO_CONTENT)
def set_password(body: PasswordSet, request: Request) -> Response:
    store = store_for(request)
    identity = identity_for(request)
    account = require_account(store, identity)
    if account.get("password_hash") is not None:
        raise HTTPException(status_code=409, detail="Password is already set")
    account["password_hash"] = hash_password(body.password)
    account["password_set_at"] = now_utc()
    request.state.audit_resource_id = identity.sub
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@app.post(LOGIN_PATH)
def login(body: LoginRequest, request: Request, response: Response) -> dict[str, Any]:
    request.state.audit_subject = body.username
    request.state.audit_resource_id = body.username
    account = store_for(request).get("users", {}).get(body.username)
    encoded_hash = account.get("password_hash") if account else None
    password_valid = verify_password(body.password, encoded_hash)
    if account is None or not password_valid:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )
    try:
        access_token, expires_in = request_access_token(body.username, account["roles"])
    except (SecurityConfigurationError, TokenIssuerUnavailableError) as exc:
        logger.error("Token issuance failed for a valid login")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Login service temporarily unavailable",
        ) from exc
    response.set_cookie(
        key="access_token",
        value=access_token,
        max_age=expires_in,
        httponly=True,
        secure=True,
        samesite="strict",
        path="/",
    )
    return {"token_type": "Bearer", "expires_in": expires_in}


@app.get(f"{AUTH_PREFIX}/me")
def current_user(request: Request) -> dict[str, Any]:
    identity = identity_for(request)
    account = require_account(store_for(request), identity)
    request.state.audit_resource_id = identity.sub
    return {
        "sub": identity.sub,
        "roles": sorted(identity.roles),
        "password_set": bool(account.get("password_hash")),
    }


@app.get("/health")
@app.get("/actuator/health")
def health(request: Request) -> dict[str, str]:
    identity = identity_for(request)
    require_roles(store_for(request), identity, "admin")
    request.state.audit_resource_id = "system-health"
    return {"status": "ok"}


# get item from store
# err 404 if not found
def get_item(items: dict[str, Any], key: str, kind: str) -> dict[str, Any]:
    item = items.get(key)
    if item is None:
        raise HTTPException(status_code=404, detail=f"{kind} not found")
    return item


# get projects from scope, type, and id
def projects_for_scope(
    store: dict[str, Any], scope_type: str, scope_id: str
) -> list[dict[str, Any]]:
    if scope_type == "project":
        project = store["projects"].get(scope_id)
        return [project] if project is not None else []
    return [
        project
        for project in store["projects"].values()
        if project[f"{scope_type}_id"] == scope_id
    ]


# check if rurbic is being used by any project
def rubric_is_in_use(store: dict[str, Any], rubric_id: str) -> bool:
    return any(
        project["rubric_id"] == rubric_id for project in store["projects"].values()
    )


# check review scores for duplicates, missing criteria, and exceeding max points
def check_review_scores(
    store: dict[str, Any], project_id: str, scores: list[ScoreInput]
) -> None:
    project = get_item(store["projects"], project_id, "Project")
    rubric_id = project["rubric_id"]
    if rubric_id is None:
        raise HTTPException(status_code=409, detail="Project has no governing rubric")
    rubric = get_item(store["rubrics"], rubric_id, "Rubric")
    criteria = {item["criterion_id"]: item for item in rubric["criteria"]}
    submitted_ids = [score.criterion_id for score in scores]
    if len(set(submitted_ids)) != len(submitted_ids):
        raise HTTPException(status_code=422, detail="Duplicate criterion score")
    if set(submitted_ids) != set(criteria):
        raise HTTPException(
            status_code=422,
            detail="Scores must match all criteria in the project rubric",
        )
    for score in scores:
        criterion = criteria[score.criterion_id]
        if score.score > criterion["max_points"]:
            raise HTTPException(
                status_code=422,
                detail=f"Score exceeds max_points for {score.criterion_id}",
            )


# calc weighted grade for review using rubric criteria weights and max points
def review_grade(store: dict[str, Any], review: dict[str, Any]) -> float:
    project = store["projects"][review["project_id"]]
    rubric = store["rubrics"][project["rubric_id"]]
    criteria = {item["criterion_id"]: item for item in rubric["criteria"]}
    return sum(
        (score["score"] / criteria[score["criterion_id"]]["max_points"])
        * criteria[score["criterion_id"]]["weight"]
        * 100
        for score in review["scores"]
    )


# calc summary/statistics of reviews for a project and role
#  includes mean scores, grade distribution
def role_summary(
    store: dict[str, Any], project_id: str, role: ReviewRole
) -> dict[str, Any]:
    reviews = [
        review
        for review in store["reviews"].values()
        if review["project_id"] == project_id and review["reviewer_role"] == role
    ]
    rubric = get_item(
        store["rubrics"],
        store["projects"][project_id]["rubric_id"],
        "Rubric",
    )
    grades = [review_grade(store, review) for review in reviews]
    mean_scores = {}
    for criterion in rubric["criteria"]:
        values = [
            score["score"]
            for review in reviews
            for score in review["scores"]
            if score["criterion_id"] == criterion["criterion_id"]
        ]
        mean_scores[criterion["criterion_id"]] = {
            "mean": fmean(values) if values else None,
            "weighted_grade_mean": (
                fmean(values) / criterion["max_points"] * criterion["weight"] * 100
                if values
                else None
            ),
            "evaluation_count": len(values),
        }
    distribution = {
        band: sum(1 for grade in grades if low <= grade < high)
        for band, low, high in [
            ("A", 90, 101),
            ("B", 80, 90),
            ("C", 70, 80),
            ("D", 60, 70),
            ("F", 0, 60),
        ]
    }
    return {
        "statistics": {
            "review_count": len(reviews),
            "average_score": fmean(grades) if grades else None,
            "standard_deviation": pstdev(grades) if len(grades) > 1 else 0.0,
            "weighted_grade_trend": [
                {
                    "submitted_at": review["submitted_at"],
                    "weighted_grade": review_grade(store, review),
                }
                for review in sorted(reviews, key=lambda item: item["submitted_at"])
            ],
        },
        "mean_scores": {
            "overall_weighted_grade": fmean(grades) if grades else None,
            "criteria": mean_scores,
        },
        "grade_distribution": distribution,
    }


# create a rubric
@app.post(
    f"{API_PREFIX}/rubrics",
    status_code=status.HTTP_201_CREATED,
)
def create_rubric(body: RubricCreate, request: Request) -> dict[str, Any]:
    store = store_for(request)
    identity = identity_for(request)
    require_roles(store, identity, "admin", "faculty_instructor")
    projects = projects_for_scope(store, body.scope_type, body.scope_id)
    scope_exists = (
        body.scope_id in store["projects"]
        if body.scope_type == "project"
        else body.scope_id in store[f"{body.scope_type}s"]
    )
    if not scope_exists:
        raise HTTPException(status_code=404, detail="Rubric scope not found")
    authorize_rubric_scope(store, identity, body.scope_type, body.scope_id)
    if any(project["rubric_id"] is not None for project in projects):
        raise HTTPException(
            status_code=409, detail="A scoped project already has a governing rubric"
        )
    timestamp = now_utc()
    rubric_id = new_id()
    request.state.audit_resource_id = rubric_id
    rubric = {
        "rubric_id": rubric_id,
        "name": body.name,
        "description": body.description,
        "scope_type": body.scope_type,
        "scope_id": body.scope_id,
        "created_at": timestamp,
        "updated_at": timestamp,
        "criteria": [
            {"criterion_id": new_id(), **criterion.model_dump()}
            for criterion in body.criteria
        ],
    }
    store["rubrics"][rubric_id] = rubric
    for project in projects:
        project["rubric_id"] = rubric_id
    return rubric


# list rubrics
@app.get(f"{API_PREFIX}/rubrics")
def list_rubrics(
    request: Request,
    project_id: Identifier | None = None,
    course_id: Identifier | None = None,
    lab_id: Identifier | None = None,
) -> list[dict[str, Any]]:
    store = store_for(request)
    identity = identity_for(request)
    require_account(store, identity)
    filters = [
        ("project", project_id),
        ("course", course_id),
        ("lab", lab_id),
    ]
    if sum(value is not None for _, value in filters) > 1:
        raise HTTPException(status_code=422, detail="Use only one rubric scope filter")
    active_filter = next(((kind, value) for kind, value in filters if value), None)
    if active_filter is None:
        return [
            rubric
            for rubric in store["rubrics"].values()
            if can_read_rubric(store, identity, rubric)
        ]
    kind, scope_id = active_filter
    if kind == "project":
        project = store["projects"].get(scope_id or "")
        if project is None:
            raise HTTPException(status_code=404, detail="Project not found")
        require_project_read(store, identity, project["project_id"])
        rubric_ids = {project["rubric_id"]} if project["rubric_id"] else set()
    else:
        if scope_id not in store[f"{kind}s"]:
            raise HTTPException(status_code=404, detail=f"{kind.title()} not found")
        scoped_rubrics = {
            rubric_id
            for rubric_id, rubric in store["rubrics"].items()
            if rubric["scope_type"] == kind and rubric["scope_id"] == scope_id
        }
        project_rubrics = {
            project["rubric_id"]
            for project in projects_for_scope(store, kind, scope_id or "")
            if project["rubric_id"] is not None
        }
        rubric_ids = scoped_rubrics | project_rubrics
    return [
        store["rubrics"][rubric_id]
        for rubric_id in rubric_ids
        if rubric_id is not None
        and can_read_rubric(store, identity, store["rubrics"][rubric_id])
    ]


# get rubric by ID
@app.get(f"{API_PREFIX}/rubrics/{{rubric_id}}")
def get_rubric(rubric_id: Identifier, request: Request) -> dict[str, Any]:
    store = store_for(request)
    identity = identity_for(request)
    require_account(store, identity)
    rubric = get_item(store["rubrics"], rubric_id, "Rubric")
    if not can_read_rubric(store, identity, rubric):
        raise HTTPException(status_code=404, detail="Rubric not found")
    return rubric


# update rubric by ID
@app.put(f"{API_PREFIX}/rubrics/{{rubric_id}}")
def update_rubric(
    rubric_id: Identifier, body: RubricUpdate, request: Request
) -> dict[str, Any]:
    store = store_for(request)
    identity = identity_for(request)
    require_roles(store, identity, "admin", "faculty_instructor")
    rubric = get_item(store["rubrics"], rubric_id, "Rubric")
    if not can_manage_rubric(store, identity, rubric):
        raise HTTPException(status_code=404, detail="Rubric not found")
    if rubric_is_in_use(store, rubric_id):
        raise HTTPException(status_code=409, detail="Rubric is in use")
    updates = body.model_dump(exclude_unset=True, exclude_none=True)
    if not updates:
        raise HTTPException(status_code=422, detail="At least one field is required")
    rubric.update(updates)
    rubric["updated_at"] = now_utc()
    return rubric


# delete rubric by ID
@app.delete(
    f"{API_PREFIX}/rubrics/{{rubric_id}}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def delete_rubric(rubric_id: Identifier, request: Request) -> Response:
    store = store_for(request)
    identity = identity_for(request)
    require_roles(store, identity, "admin", "faculty_instructor")
    rubric = get_item(store["rubrics"], rubric_id, "Rubric")
    if not can_manage_rubric(store, identity, rubric):
        raise HTTPException(status_code=404, detail="Rubric not found")
    if rubric_is_in_use(store, rubric_id):
        raise HTTPException(status_code=409, detail="Rubric is in use")
    del store["rubrics"][rubric_id]
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# get summary of reviews for one project
@app.get(f"{API_PREFIX}/projects/{{project_id}}/summary")
def project_summary(project_id: Identifier, request: Request) -> dict[str, Any]:
    store = store_for(request)
    identity = identity_for(request)
    require_account(store, identity)
    project = require_project_read(store, identity, project_id)
    if project["rubric_id"] is None:
        raise HTTPException(status_code=409, detail="Project has no governing rubric")
    return {
        "project_id": project_id,
        "faculty_instructor": role_summary(store, project_id, "faculty_instructor"),
        "student_peer": role_summary(store, project_id, "student_peer"),
    }


# submit review for a project
@app.post(
    f"{API_PREFIX}/projects/{{project_id}}/reviews",
    status_code=status.HTTP_201_CREATED,
)
def submit_review(
    project_id: Identifier, body: ReviewCreate, request: Request
) -> dict[str, Any]:
    store = store_for(request)
    identity = identity_for(request)
    require_account(store, identity)
    _, reviewer_role = require_project_reviewer(store, identity, project_id)
    check_review_scores(store, project_id, body.scores)
    review_id = new_id()
    request.state.audit_resource_id = review_id
    review = {
        "review_id": review_id,
        "project_id": project_id,
        "reviewer_sub": identity.sub,
        "reviewer_role": reviewer_role,
        "submitted_at": now_utc(),
        "scores": encoded_scores(body.scores),
    }
    store["reviews"][review_id] = review
    return review_response(review, identity)


# list reviews for project
@app.get(f"{API_PREFIX}/projects/{{project_id}}/reviews")
def list_reviews(
    project_id: Identifier,
    request: Request,
    min_grade: Annotated[float | None, Query(ge=0, le=100)] = None,
    sort_by: Literal["grade", "submitted_at"] = "submitted_at",
    sort_order: Literal["asc", "desc"] = "asc",
) -> list[dict[str, Any]]:
    store = store_for(request)
    identity = identity_for(request)
    require_account(store, identity)
    project = get_item(store["projects"], project_id, "Project")
    if is_admin(identity) or teaches_project(store, identity, project):
        visible_reviews = list(store["reviews"].values())
    elif "student_peer" in identity.roles and is_project_student(
        store, identity, project_id
    ):
        visible_reviews = [
            review
            for review in store["reviews"].values()
            if reviewer_owns_review(identity, review)
        ]
    else:
        raise HTTPException(status_code=403, detail="Raw reviews are not available")
    reviews = [
        review
        for review in visible_reviews
        if review["project_id"] == project_id
        and (min_grade is None or review_grade(store, review) >= min_grade)
    ]
    ordered = sorted(
        reviews,
        key=lambda review: (
            review_grade(store, review)
            if sort_by == "grade"
            else review["submitted_at"]
        ),
        reverse=sort_order == "desc",
    )
    return [review_response(review, identity) for review in ordered]


# get review by ID for project
@app.get(f"{API_PREFIX}/projects/{{project_id}}/reviews/{{review_id}}")
def get_review(
    project_id: Identifier, review_id: Identifier, request: Request
) -> dict[str, Any]:
    store = store_for(request)
    identity = identity_for(request)
    require_account(store, identity)
    review = require_review_read(store, identity, project_id, review_id)
    return review_response(review, identity)


# update review by ID for project
@app.put(f"{API_PREFIX}/projects/{{project_id}}/reviews/{{review_id}}")
def update_review(
    project_id: Identifier,
    review_id: Identifier,
    body: ReviewUpdate,
    request: Request,
    x_admin_confirm_subject: str | None = Header(default=None),
    x_admin_reason: str | None = Header(default=None),
) -> dict[str, Any]:
    store = store_for(request)
    identity = identity_for(request)
    require_account(store, identity)
    review = store["reviews"].get(review_id)
    if review is None or review["project_id"] != project_id:
        raise HTTPException(status_code=404, detail="Review not found")
    admin_modified = False
    if reviewer_owns_review(identity, review):
        pass
    elif is_admin(identity):
        require_admin_confirmation(identity, x_admin_confirm_subject, x_admin_reason)
        admin_modified = True
    else:
        raise HTTPException(status_code=404, detail="Review not found")
    check_review_scores(store, project_id, body.scores or [])
    review["scores"] = encoded_scores(body.scores or [])
    review["updated_at"] = now_utc()
    if admin_modified:
        review["admin_modified_by"] = identity.sub
        review["admin_modified_at"] = now_utc()
    return review_response(review, identity)


# delete review by ID for project
@app.delete(
    f"{API_PREFIX}/projects/{{project_id}}/reviews/{{review_id}}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def delete_review(
    project_id: Identifier,
    review_id: Identifier,
    request: Request,
    x_admin_confirm_subject: str | None = Header(default=None),
    x_admin_reason: str | None = Header(default=None),
) -> Response:
    store = store_for(request)
    identity = identity_for(request)
    require_account(store, identity)
    review = store["reviews"].get(review_id)
    if review is None or review["project_id"] != project_id:
        raise HTTPException(status_code=404, detail="Review not found")
    if not reviewer_owns_review(identity, review):
        if is_admin(identity):
            require_admin_confirmation(
                identity, x_admin_confirm_subject, x_admin_reason
            )
        else:
            raise HTTPException(status_code=404, detail="Review not found")
    del store["reviews"][review_id]
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# generate report of projects w review summaries
@app.get(f"{API_PREFIX}/reports")
def reports(
    request: Request,
    course_id: Identifier | None = None,
    lab_id: Identifier | None = None,
    project_id: Identifier | None = None,
    min_score: Annotated[float | None, Query(ge=0, le=100)] = None,
    sort_by: Literal["project_id", "mean_score"] = "project_id",
    sort_order: Literal["asc", "desc"] = "asc",
) -> Response:
    store = store_for(request)
    identity = identity_for(request)
    require_roles(store, identity, "admin", "faculty_instructor")
    projects = [
        project
        for project in store["projects"].values()
        if (project_id is None or project["project_id"] == project_id)
        and (course_id is None or project["course_id"] == course_id)
        and (lab_id is None or project["lab_id"] == lab_id)
        and project["rubric_id"] is not None
        and (is_admin(identity) or teaches_project(store, identity, project))
    ]
    if (
        project_id is not None or course_id is not None or lab_id is not None
    ) and not projects:
        raise HTTPException(status_code=404, detail="Report scope not found")
    project_reports = []
    for project in projects:
        summary = {
            "project_id": project["project_id"],
            "faculty_instructor": role_summary(
                store, project["project_id"], "faculty_instructor"
            ),
            "student_peer": role_summary(store, project["project_id"], "student_peer"),
        }
        grades = [
            role["mean_scores"]["overall_weighted_grade"]
            for role in (summary["faculty_instructor"], summary["student_peer"])
            if role["mean_scores"]["overall_weighted_grade"] is not None
        ]
        if min_score is not None and (not grades or max(grades) < min_score):
            continue
        project_reports.append(summary)
    report = {
        "filters": {
            "course_id": course_id,
            "lab_id": lab_id,
            "project_id": project_id,
            "min_score": min_score,
            "sort_by": sort_by,
            "sort_order": sort_order,
        },
        "projects": project_reports,
    }
    if sort_by == "mean_score":

        def mean_grade(summary: dict[str, Any]) -> float:
            grades = [
                summary[role]["mean_scores"]["overall_weighted_grade"]
                for role in ("faculty_instructor", "student_peer")
                if summary[role]["mean_scores"]["overall_weighted_grade"] is not None
            ]
            return fmean(grades) if grades else -1

        report["projects"].sort(key=mean_grade, reverse=sort_order == "desc")
    else:
        report["projects"].sort(
            key=lambda summary: summary["project_id"], reverse=sort_order == "desc"
        )
    return JSONResponse(
        content=report,
        headers={
            "Content-Disposition": 'attachment; filename="evaluation-report.json"'
        },
    )
