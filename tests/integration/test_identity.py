"""Identity-provider hardening (threat model #1 and #3).

#1 Brute force: the fifth wrong password (not the fourth) locks the account
temporarily, and even the right password is refused until the wait ends.
A throwaway user is created through the admin API for this, so the
development users are never locked.

#3 Refresh-token replay: refresh tokens are single use (revokeRefreshToken,
refreshTokenMaxReuse 0), so a stolen, already-used refresh token is refused.
"""

from __future__ import annotations

import os
import secrets
import time
from collections.abc import Iterator
from typing import Any

import httpx
import pytest

KEYCLOAK_URL = os.environ.get("PF_KEYCLOAK_URL", "http://localhost:8080")
TOKEN_URL = f"{KEYCLOAK_URL}/realms/parallelf/protocol/openid-connect/token"
ADMIN = f"{KEYCLOAK_URL}/admin/realms/parallelf"
FAILURE_FACTOR = 5


def password_grant(username: str, password: str) -> httpx.Response:
    return httpx.post(
        TOKEN_URL,
        data={
            "grant_type": "password",
            "client_id": "parallelf-dev-cli",
            "username": username,
            "password": password,
        },
        timeout=10,
    )


@pytest.fixture(scope="module")
def admin() -> Iterator[httpx.Client]:
    username = os.environ.get("KC_BOOTSTRAP_ADMIN_USERNAME", "admin")
    password = os.environ.get("KC_BOOTSTRAP_ADMIN_PASSWORD", "")
    if not password:
        pytest.fail("KC_BOOTSTRAP_ADMIN_PASSWORD is not set; run `make test-integration`")
    response = httpx.post(
        f"{KEYCLOAK_URL}/realms/master/protocol/openid-connect/token",
        data={
            "grant_type": "password",
            "client_id": "admin-cli",
            "username": username,
            "password": password,
        },
        timeout=10,
    )
    assert response.status_code == 200, response.text
    token = response.json()["access_token"]
    with httpx.Client(headers={"Authorization": f"Bearer {token}"}, timeout=10) as client:
        yield client


@pytest.fixture
def throwaway_user(admin: httpx.Client) -> Iterator[tuple[str, str, str]]:
    username = f"it-lockout-{secrets.token_hex(3)}"
    password = secrets.token_urlsafe(18)
    response = admin.post(
        f"{ADMIN}/users",
        json={
            "username": username,
            "enabled": True,
            "emailVerified": True,
            "email": f"{username}@parallelf.test",
            "firstName": "Lockout",
            "lastName": "Test",
            "credentials": [{"type": "password", "value": password, "temporary": False}],
        },
    )
    assert response.status_code == 201, response.text
    user_id = response.headers["location"].rsplit("/", 1)[-1]
    try:
        yield username, password, user_id
    finally:
        admin.delete(f"{ADMIN}/users/{user_id}")


def test_repeated_wrong_passwords_lock_the_account(
    admin: httpx.Client, throwaway_user: tuple[str, str, str]
) -> None:
    username, password, user_id = throwaway_user
    assert password_grant(username, password).status_code == 200

    def lockout() -> dict[str, Any]:
        status = admin.get(f"{ADMIN}/attack-detection/brute-force/users/{user_id}")
        assert status.status_code == 200, status.text
        return dict(status.json())

    # Spaced over a second apart, so Keycloak's separate quick-login check
    # (failures within 1 s lock at once) does not mask the failure count.
    for attempt in range(1, FAILURE_FACTOR + 1):
        time.sleep(1.2)
        assert password_grant(username, "wrong-" + password).status_code == 401
        if attempt < FAILURE_FACTOR:
            assert lockout()["disabled"] is False, f"locked after only {attempt} failures"
    status = lockout()
    assert status["disabled"] is True
    assert status["numFailures"] == FAILURE_FACTOR

    # Locked: the right password no longer yields a token.
    locked = password_grant(username, password)
    assert locked.status_code in (400, 401), locked.text
    assert "access_token" not in locked.text

    # An administrator can lift the lock.
    assert admin.delete(f"{ADMIN}/attack-detection/brute-force/users/{user_id}").is_success
    assert password_grant(username, password).status_code == 200


def test_a_used_refresh_token_cannot_be_replayed() -> None:
    password = os.environ.get("PF_DEV_VIEWER_PASSWORD", "")
    if not password:
        pytest.fail("PF_DEV_VIEWER_PASSWORD is not set; run `make test-integration`")
    first = password_grant("viewer", password)
    assert first.status_code == 200, first.text
    stolen = first.json()["refresh_token"]

    def refresh(token: str) -> httpx.Response:
        return httpx.post(
            TOKEN_URL,
            data={
                "grant_type": "refresh_token",
                "client_id": "parallelf-dev-cli",
                "refresh_token": token,
            },
            timeout=10,
        )

    rotated = refresh(stolen)
    assert rotated.status_code == 200, rotated.text
    assert rotated.json()["refresh_token"] != stolen

    replay = refresh(stolen)
    assert replay.status_code == 400, replay.text
    assert replay.json()["error"] == "invalid_grant"
