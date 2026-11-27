# # Tool: Luna-6 GPT
#
# AI Contribution: 100%
#

from __future__ import annotations

import os
from uuid import uuid4

import pytest
from app import main
from psycopg import connect


def test_postgres_stores_review_feedback_as_ciphertext(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    database_url = os.getenv("TEST_DATABASE_URL")
    if not database_url:
        pytest.skip("Set TEST_DATABASE_URL to run PostgreSQL storage verification")

    suffix = uuid4().hex
    state_table = f"evaluation_gateway_state_test_{suffix}"
    audit_table = f"evaluation_gateway_audit_test_{suffix}"
    monkeypatch.setattr(main, "STATE_TABLE", state_table)
    monkeypatch.setattr(main, "AUDIT_TABLE", audit_table)
    connection = None
    try:
        connection, store, _ = main.load_database_state(database_url)
        row = connection.execute(
            f"""
            SELECT payload #>> '{{reviews,review-101,scores,0,feedback_encrypted}}'
                AS encrypted_feedback,
                   payload #> '{{reviews,review-101,scores,0}}' AS raw_score
            FROM {state_table}
            WHERE state_id = 1
            """
        ).fetchone()
        assert row is not None
        assert row["encrypted_feedback"].startswith("v1:")
        assert "feedback" not in row["raw_score"]
        assert "feedback_encrypted" in row["raw_score"]
        assert store["reviews"]["review-101"]["scores"][0]["feedback_encrypted"]

        request_event = {
            "username": "test",
            "action": "GET /test",
            "resource_id": "review-101",
            "outcome": "200",
            "timestamp": main.now_utc(),
        }
        request_connection, connection = connection, None
        main.finish_database_request(
            request_connection, store, persist=False, activity=request_event
        )
    finally:
        if connection is not None:
            connection.rollback()
            connection.close()
        with connect(database_url) as cleanup:
            cleanup.execute(f"DROP TABLE IF EXISTS {audit_table}, {state_table}")
