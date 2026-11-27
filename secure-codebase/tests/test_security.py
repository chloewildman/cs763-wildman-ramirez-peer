# # Tool: Luna-6 GPT
#
# AI Contribution: 100%
#

from __future__ import annotations

import base64
import logging
import statistics
import time
from collections.abc import Callable

import pytest
from app.main import API_PREFIX, AUTH_PREFIX, app
from app.security import RequestRateLimiter
from conftest import IssuerContext
from fastapi.testclient import TestClient

SCORES = [
    {
        "criterion_id": "criterion-analysis",
        "score": 4,
        "feedback": "Reasoning is clear.",
    },
    {
        "criterion_id": "criterion-design",
        "score": 5,
        "feedback": "The design is complete.",
    },
]


def test_anonymous_users_only_reach_login(
    client: TestClient,
) -> None:
    protected_requests = [
        ("GET", "/health", None),
        ("GET", "/actuator/health", None),
        ("GET", "/docs", None),
        ("GET", "/openapi.json", None),
        ("GET", f"{AUTH_PREFIX}/me", None),
        ("POST", f"{AUTH_PREFIX}/users", {"sub": "new-user", "role": "student"}),
        ("POST", f"{AUTH_PREFIX}/password", {"password": "ValidPassword123!"}),
        ("GET", f"{API_PREFIX}/projects/project-101/reviews", None),
        ("POST", f"{API_PREFIX}/rubrics", {}),
    ]
    for method, path, body in protected_requests:
        response = client.request(method, path, json=body)
        assert response.status_code == 401, path

    login_response = client.post(
        f"{AUTH_PREFIX}/login",
        json={"username": "not-provisioned", "password": "wrong-password"},
    )
    assert login_response.status_code == 401
    assert login_response.json()["detail"] == "Invalid username or password"


def test_mock_issuer_negative_token_expectations(
    client: TestClient, test_issuer: IssuerContext
) -> None:
    for label, token_case in test_issuer.negative_tokens.items():
        response = client.get(
            f"{AUTH_PREFIX}/me",
            headers={"Authorization": f"Bearer {token_case['token']}"},
        )
        if token_case["expect"] == "accept":
            assert response.status_code == 200, label
        else:
            assert response.status_code == 401, label


def test_valid_other_subject_cannot_read_update_or_delete_owner_review(
    client: TestClient, test_issuer: IssuerContext
) -> None:
    token = test_issuer.negative_tokens["valid_other_user"]["token"]
    headers = {"Authorization": f"Bearer {token}"}
    review_url = f"{API_PREFIX}/projects/project-101/reviews/review-101"

    assert client.get(review_url, headers=headers).status_code == 404
    assert (
        client.put(review_url, headers=headers, json={"scores": SCORES}).status_code
        == 404
    )
    assert client.delete(review_url, headers=headers).status_code == 404
    assert "review-101" in app.state.store["reviews"]


def test_only_admin_can_access_actuator_endpoint(
    client: TestClient,
    auth_headers: Callable[[str, list[str]], dict[str, str]],
) -> None:
    path = "/actuator/health"
    assert client.get(path).status_code == 401
    assert (
        client.get(
            path, headers=auth_headers("student.bob", ["student_peer"])
        ).status_code
        == 403
    )
    response = client.get(path, headers=auth_headers("admin", ["admin"]))
    assert response.status_code == 200


def test_only_admin_can_create_users(
    client: TestClient,
    auth_headers: Callable[[str, list[str]], dict[str, str]],
) -> None:
    body = {"sub": "created-user", "role": "student"}
    denied = client.post(
        f"{AUTH_PREFIX}/users",
        headers=auth_headers("student.bob", ["student_peer"]),
        json=body,
    )
    assert denied.status_code == 403

    response = client.post(
        f"{AUTH_PREFIX}/users",
        headers=auth_headers("admin", ["admin"]),
        json=body,
    )
    assert response.status_code == 201
    assert response.json()["password_status"] == "unset"
    assert app.state.store["users"]["created-user"]["password_hash"] is None


@pytest.mark.parametrize(
    "password",
    [
        "Short1!",
        "alllowercase123456!",
        "ALLUPPERCASE123456!",
        "NoDigitsPassword!!",
        "NoSpecialCharacters123",
        "UnsafeMarkup<Password123!",
    ],
)
def test_password_set_rejects_weak_or_unsafe_passwords(
    client: TestClient,
    auth_headers: Callable[[str, list[str]], dict[str, str]],
    password: str,
) -> None:
    client.post(
        f"{AUTH_PREFIX}/users",
        headers=auth_headers("admin", ["admin"]),
        json={"sub": "password-user", "role": "student"},
    )
    response = client.post(
        f"{AUTH_PREFIX}/password",
        headers=auth_headers("password-user", ["student"]),
        json={"password": password},
    )
    assert response.status_code == 422
    assert app.state.store["users"]["password-user"]["password_hash"] is None


def test_password_set_accepts_strong_password_and_login_sets_secure_cookie(
    client: TestClient,
    auth_headers: Callable[[str, list[str]], dict[str, str]],
) -> None:
    client.post(
        f"{AUTH_PREFIX}/users",
        headers=auth_headers("admin", ["admin"]),
        json={"sub": "password-user", "role": "student"},
    )
    password = "StrongPassword123!"
    set_response = client.post(
        f"{AUTH_PREFIX}/password",
        headers=auth_headers("password-user", ["student"]),
        json={"password": password},
    )
    assert set_response.status_code == 204
    assert password not in str(app.state.store["users"]["password-user"])

    login_response = client.post(
        f"{AUTH_PREFIX}/login",
        json={"username": "password-user", "password": password},
    )
    assert login_response.status_code == 200
    assert "access_token" not in login_response.json()
    cookie = login_response.headers["set-cookie"].lower()
    assert "httponly" in cookie
    assert "secure" in cookie
    assert "samesite=strict" in cookie


def test_login_failures_are_generic_and_timing_similar(
    client: TestClient,
) -> None:
    app.state.store["users"]["timing-user"] = {
        "sub": "timing-user",
        "roles": ["student"],
        "password_hash": None,
    }

    def failed_login(username: str) -> float:
        started = time.perf_counter()
        response = client.post(
            f"{AUTH_PREFIX}/login",
            json={"username": username, "password": "IncorrectPassword123!"},
        )
        elapsed = time.perf_counter() - started
        assert response.status_code == 401
        assert response.json()["detail"] == "Invalid username or password"
        time.sleep(0.26)
        return elapsed

    known_user_times = [failed_login("timing-user") for _ in range(3)]
    unknown_user_times = [failed_login("missing-user") for _ in range(3)]
    assert (
        abs(statistics.median(known_user_times) - statistics.median(unknown_user_times))
        < 0.1
    )


def test_lower_privilege_cannot_manage_rubrics(
    client: TestClient,
    auth_headers: Callable[[str, list[str]], dict[str, str]],
) -> None:
    response = client.post(
        f"{API_PREFIX}/rubrics",
        headers=auth_headers("student.carol", ["student"]),
        json={
            "name": "Student rubric",
            "description": "",
            "scope_type": "course",
            "scope_id": "CS503",
            "criteria": [
                {
                    "name": "Research",
                    "description": "Research quality.",
                    "weight": 1.0,
                    "max_points": 5,
                }
            ],
        },
    )
    assert response.status_code == 403


def test_review_role_cannot_be_overridden_in_request_body(
    client: TestClient,
    auth_headers: Callable[[str, list[str]], dict[str, str]],
) -> None:
    response = client.post(
        f"{API_PREFIX}/projects/project-101/reviews",
        headers=auth_headers("student.carol", ["student_peer"]),
        json={"reviewer_role": "faculty_instructor", "scores": SCORES},
    )
    assert response.status_code == 422
    assert not any(
        review["reviewer_sub"] == "student.carol"
        for review in app.state.store["reviews"].values()
    )


def test_project_membership_and_review_ownership_filter_access(
    client: TestClient,
    auth_headers: Callable[[str, list[str]], dict[str, str]],
) -> None:
    clock = [1000.0]
    app.state.rate_limiter = RequestRateLimiter(clock=lambda: clock[0])
    bob_headers = auth_headers("student.bob", ["student_peer"])
    summary = client.get(
        f"{API_PREFIX}/projects/project-101/summary", headers=bob_headers
    )
    assert summary.status_code == 200

    clock[0] += 0.25
    unassigned = client.get(
        f"{API_PREFIX}/projects/project-102/summary", headers=bob_headers
    )
    assert unassigned.status_code == 404

    own_review = client.get(
        f"{API_PREFIX}/projects/project-101/reviews/review-102",
        headers=bob_headers,
    )
    assert own_review.status_code == 200
    assert own_review.json()["reviewer_sub"] == "student.bob"

    another_review = client.get(
        f"{API_PREFIX}/projects/project-101/reviews/review-101",
        headers=bob_headers,
    )
    assert another_review.status_code == 404

    clock[0] += 0.25
    listed_reviews = client.get(
        f"{API_PREFIX}/projects/project-101/reviews", headers=bob_headers
    )
    assert [item["review_id"] for item in listed_reviews.json()] == ["review-102"]


def test_admin_update_requires_confirmation_and_marks_review(
    client: TestClient,
    auth_headers: Callable[[str, list[str]], dict[str, str]],
) -> None:
    review_url = f"{API_PREFIX}/projects/project-101/reviews/review-101"
    admin_headers = auth_headers("admin", ["admin"])
    denied = client.put(review_url, headers=admin_headers, json={"scores": SCORES})
    assert denied.status_code == 403
    assert "admin_modified_by" not in app.state.store["reviews"]["review-101"]

    confirmed_headers = {
        **admin_headers,
        "X-Admin-Confirm-Subject": "admin",
        "X-Admin-Reason": "Correcting a grading entry",
    }
    response = client.put(
        review_url, headers=confirmed_headers, json={"scores": SCORES}
    )
    assert response.status_code == 200
    assert response.json()["admin_modified_by"] == "admin"
    assert response.json()["admin_modified_at"]
    assert app.state.store["reviews"]["review-101"]["admin_modified_by"] == "admin"


def test_feedback_is_sanitized_encrypted_at_rest_and_decrypted_for_owner(
    client: TestClient,
    auth_headers: Callable[[str, list[str]], dict[str, str]],
) -> None:
    feedback = "<script>alert(1)</script>"
    response = client.post(
        f"{API_PREFIX}/projects/project-101/reviews",
        headers=auth_headers("student.carol", ["student_peer"]),
        json={
            "scores": [
                {
                    "criterion_id": "criterion-analysis",
                    "score": 4,
                    "feedback": feedback,
                },
                {
                    "criterion_id": "criterion-design",
                    "score": 5,
                    "feedback": "Safe feedback.",
                },
            ]
        },
    )
    assert response.status_code == 201
    created = response.json()
    assert created["scores"][0]["feedback"] == "&lt;script&gt;alert(1)&lt;/script&gt;"

    raw_scores = app.state.store["reviews"][created["review_id"]]["scores"]
    assert "feedback" not in raw_scores[0]
    assert raw_scores[0]["feedback_encrypted"].startswith("v1:")
    assert feedback not in str(raw_scores)
    nonces = [
        base64.b64decode(score["feedback_encrypted"][3:])[:12] for score in raw_scores
    ]
    assert len(set(nonces)) == len(nonces)

    reread = client.get(
        f"{API_PREFIX}/projects/project-101/reviews/{created['review_id']}",
        headers=auth_headers("student.carol", ["student_peer"]),
    )
    assert reread.status_code == 200
    assert reread.json()["scores"][0]["feedback"] == created["scores"][0]["feedback"]


def test_activity_log_has_identity_action_resource_outcome_and_time(
    client: TestClient,
    auth_headers: Callable[[str, list[str]], dict[str, str]],
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO, logger="app.main")
    response = client.get(
        f"{API_PREFIX}/projects/project-101/reviews/review-101",
        headers=auth_headers("faculty.alice", ["faculty_instructor"]),
    )
    assert response.status_code == 200

    events = [
        record.activity
        for record in caplog.records
        if record.name == "app.main" and hasattr(record, "activity")
    ]
    event = next(item for item in events if item["resource_id"] == "review-101")
    assert event["username"] == "faculty.alice"
    assert event["action"].endswith("/reviews/{review_id}")
    assert event["outcome"] == "200"
    assert event["timestamp"]
    assert "Authorization" not in str(event)
    assert "Bearer" not in str(event)


def test_rate_limit_locks_out_for_ten_seconds(
    client: TestClient,
    auth_headers: Callable[[str, list[str]], dict[str, str]],
) -> None:
    clock = [1000.0]
    app.state.rate_limiter = RequestRateLimiter(clock=lambda: clock[0])
    headers = auth_headers("student.bob", ["student_peer"])
    for _ in range(50):
        response = client.get(f"{AUTH_PREFIX}/me", headers=headers)
        assert response.status_code == 200

    assert client.get(f"{AUTH_PREFIX}/me", headers=headers).status_code == 429
    clock[0] += 9.9
    assert client.get(f"{AUTH_PREFIX}/me", headers=headers).status_code == 429
    clock[0] += 0.2
    assert client.get(f"{AUTH_PREFIX}/me", headers=headers).status_code == 429
    clock[0] += 50
    assert client.get(f"{AUTH_PREFIX}/me", headers=headers).status_code == 200


def test_unauthenticated_requests_are_also_rate_limited(
    client: TestClient,
) -> None:
    clock = [1000.0]
    app.state.rate_limiter = RequestRateLimiter(clock=lambda: clock[0])
    for _ in range(50):
        assert client.get(f"{AUTH_PREFIX}/me").status_code == 401
    assert client.get(f"{AUTH_PREFIX}/me").status_code == 429


def test_expensive_reads_enforce_a_minimum_interval(
    client: TestClient,
    auth_headers: Callable[[str, list[str]], dict[str, str]],
) -> None:
    clock = [1000.0]
    app.state.rate_limiter = RequestRateLimiter(clock=lambda: clock[0])
    headers = auth_headers("faculty.alice", ["faculty_instructor"])
    url = f"{API_PREFIX}/projects/project-101/summary"
    assert client.get(url, headers=headers).status_code == 200
    assert client.get(url, headers=headers).status_code == 429
    clock[0] += 0.25
    assert client.get(url, headers=headers).status_code == 200
