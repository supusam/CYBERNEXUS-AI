import pytest
from fastapi import HTTPException
from app import auth

def test_bearer_token_authenticates_registered_user(tmp_path, monkeypatch):
    monkeypatch.setattr(auth.settings, "auth_secret", "test-secret-that-is-long-enough")
    monkeypatch.setattr(auth.settings, "audit_dir", str(tmp_path))
    monkeypatch.setattr(auth.settings, "bootstrap_admin_username", "")
    monkeypatch.setattr(auth.settings, "bootstrap_admin_password", "")
    conn = auth._db()
    auth._insert_user(conn, "reviewer", "a-strong-test-password", "approver")
    row = conn.execute("SELECT user_id, username, role FROM users WHERE username='reviewer'").fetchone()
    conn.close()
    token = auth._token(dict(row))
    user = auth.current_user("Bearer " + token)
    assert user["username"] == "reviewer"
    assert user["role"] == "approver"
    auth.require_roles(user, "approver")

def test_invalid_token_is_rejected(tmp_path, monkeypatch):
    monkeypatch.setattr(auth.settings, "auth_secret", "test-secret-that-is-long-enough")
    monkeypatch.setattr(auth.settings, "audit_dir", str(tmp_path))
    with pytest.raises(HTTPException) as exc:
        auth.current_user("Bearer invalid.token")
    assert exc.value.status_code == 401

def test_maker_role_cannot_act_as_approver():
    with pytest.raises(HTTPException) as exc:
        auth.require_roles({"user_id":"maker-1","username":"maker","role":"maker"}, "approver", "admin")
    assert exc.value.status_code == 403
