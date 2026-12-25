import sqlite3

from werkzeug.security import generate_password_hash

import app as app_module
from conftest import csrf_from
from database import DATABASE_NAME


def _ensure_test_admin():
    conn = sqlite3.connect(DATABASE_NAME)
    try:
        conn.execute(
            "INSERT OR IGNORE INTO users (username, email, password_hash, role)"
            " VALUES (?, ?, ?, 'admin')",
            ("testadmin", "testadmin@example.invalid",
             generate_password_hash("test-admin-password-123")),
        )
        conn.commit()
    finally:
        conn.close()


def _login(client, username, password):
    page = client.get("/login")
    token = csrf_from(page.get_data(as_text=True))
    return client.post(
        "/login",
        data={"username": username, "password": password, "csrf_token": token},
    )


def test_no_default_admin_account(client):
    conn = sqlite3.connect(DATABASE_NAME)
    try:
        count = conn.execute(
            "SELECT COUNT(*) FROM users WHERE username = 'admin'"
        ).fetchone()[0]
    finally:
        conn.close()
    assert count == 0


def test_post_without_csrf_token_is_rejected(client):
    response = client.post(
        "/login", data={"username": "admin", "password": "whatever12345"}
    )
    assert response.status_code == 403


def test_admin_login_and_csrf_protected_action(client):
    _ensure_test_admin()
    response = _login(client, "testadmin", "test-admin-password-123")
    assert response.status_code == 302
    assert "/dashboard" in response.headers["Location"]

    # Without a token the state-changing POST is rejected.
    rejected = client.post(
        "/courses/add",
        data={"course_code": "CSRF101", "course_name": "CSRF Test"},
    )
    assert rejected.status_code == 403

    # With the token from the rendered form it succeeds.
    page = client.get("/courses")
    token = csrf_from(page.get_data(as_text=True))
    accepted = client.post(
        "/courses/add",
        data={
            "course_code": "CSRF101",
            "course_name": "CSRF Test",
            "csrf_token": token,
        },
    )
    assert accepted.status_code == 302


def test_logout_requires_post(client):
    assert client.get("/logout").status_code == 405


def test_unauthenticated_dashboard_redirects_to_login(client):
    response = client.get("/dashboard")
    assert response.status_code == 302
    assert "/login" in response.headers["Location"]
