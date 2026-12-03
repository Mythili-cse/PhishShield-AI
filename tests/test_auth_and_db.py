"""Tests for authentication, password hashing, and parameterized SQLite operations."""

from __future__ import annotations

from pathlib import Path

from src.auth import (
    authenticate_user,
    change_user_password,
    hash_password,
    register_user,
    update_profile_details,
    validate_password,
    verify_password,
)
from src.database import (
    clear_user_history,
    get_scan_by_id,
    get_user_dashboard_stats,
    get_user_scans,
    init_db,
    insert_scan,
)
from src.pages.history import scans_to_csv_bytes


def test_password_validation_and_hashing():
    ok_weak, issues = validate_password("weak")
    assert ok_weak is False
    assert len(issues) >= 3

    ok_strong, issues_strong = validate_password("Shield@2026!")
    assert ok_strong is True
    assert issues_strong == []

    h1 = hash_password("Shield@2026!")
    h2 = hash_password("Shield@2026!")
    assert h1 != h2  # Salted per hash
    assert verify_password("Shield@2026!", h1) is True
    assert verify_password("WrongPass@2026!", h1) is False


def test_auth_lifecycle_and_profile_updates(tmp_path: Path):
    db_path = tmp_path / "test_auth.db"
    init_db(db_path)

    # Mismatched passwords
    bad_reg = register_user("Alex Morgan", "alex@example.com", "Shield@2026!", "Mismatch@1", db_path=db_path)
    assert bad_reg.success is False

    # Valid registration
    reg = register_user("Alex Morgan", "Alex@Example.com", "Shield@2026!", "Shield@2026!", db_path=db_path)
    assert reg.success is True
    assert reg.user is not None
    assert reg.user["email"] == "alex@example.com"
    assert "password_hash" not in reg.user

    # Duplicate email blocked
    dup = register_user("Alex Two", "alex@example.com", "Shield@2026!", "Shield@2026!", db_path=db_path)
    assert dup.success is False

    # Wrong password returns generic failure
    bad_login = authenticate_user("alex@example.com", "Wrong@123!", db_path=db_path)
    assert bad_login.success is False
    assert bad_login.message == "Invalid email or password."

    # Valid login
    login = authenticate_user("alex@example.com", "Shield@2026!", db_path=db_path)
    assert login.success is True
    user_id = int(login.user["id"])

    # Update profile
    upd = update_profile_details(user_id, "Alex Taylor", db_path=db_path)
    assert upd.success is True
    assert upd.user["full_name"] == "Alex Taylor"

    # Change password
    bad_cpw = change_user_password(user_id, "WrongCurr@1", "NewPass@2026!", "NewPass@2026!", db_path=db_path)
    assert bad_cpw.success is False

    good_cpw = change_user_password(user_id, "Shield@2026!", "NewPass@2026!", "NewPass@2026!", db_path=db_path)
    assert good_cpw.success is True
    assert authenticate_user("alex@example.com", "Shield@2026!", db_path=db_path).success is False
    assert authenticate_user("alex@example.com", "NewPass@2026!", db_path=db_path).success is True


def test_database_scan_crud_isolation_and_csv(tmp_path: Path):
    db_path = tmp_path / "test_scans.db"
    init_db(db_path)

    u1 = register_user("User One", "u1@example.com", "Shield@2026!", "Shield@2026!", db_path=db_path).user
    u2 = register_user("User Two", "u2@example.com", "Shield@2026!", "Shield@2026!", db_path=db_path).user
    assert u1 is not None and u2 is not None

    scan1_id = insert_scan(
        u1["id"],
        {
            "submitted_url": "https://example.org",
            "normalized_url": "https://example.org",
            "domain": "example.org",
            "risk_label": "Safe",
            "risk_score": 8.5,
            "phishing_probability": 0.085,
            "prediction": 0,
            "summary": "Low risk.",
            "reasons": ["Standard structure."],
            "features": {"url_length": 19},
            "recommendations": ["Verify domain."],
        },
        db_path=db_path,
    )
    scan2_id = insert_scan(
        u1["id"],
        {
            "submitted_url": "http://192.168.1.5/paypal/login",
            "normalized_url": "http://192.168.1.5/paypal/login",
            "domain": "192.168.1.5",
            "risk_label": "High Risk",
            "risk_score": 94.0,
            "phishing_probability": 0.94,
            "prediction": 1,
            "summary": "High risk.",
            "reasons": ["Direct IP address used."],
            "features": {"uses_ip_address": 1},
            "recommendations": ["Do not open."],
        },
        db_path=db_path,
    )

    stats = get_user_dashboard_stats(u1["id"], db_path=db_path)
    assert stats == {"total_scans": 2, "safe_count": 1, "suspicious_count": 0, "high_risk_count": 1}

    # Filter & search (including SQL injection probe treated safely as literal string)
    assert len(get_user_scans(u1["id"], risk_filter="High Risk", db_path=db_path)) == 1
    assert len(get_user_scans(u1["id"], search_query="paypal", db_path=db_path)) == 1
    assert len(get_user_scans(u1["id"], search_query="' OR '1'='1", db_path=db_path)) == 0

    # Isolation check: User 2 cannot access User 1 scans
    assert get_scan_by_id(scan1_id, u2["id"], db_path=db_path) is None
    assert get_user_scans(u2["id"], db_path=db_path) == []
    assert clear_user_history(u2["id"], db_path=db_path) == 0

    # CSV export check
    u1_scans = get_user_scans(u1["id"], db_path=db_path)
    csv_text = scans_to_csv_bytes(u1_scans).decode("utf-8")
    assert "example.org" in csv_text
    assert "192.168.1.5" in csv_text

    # Clear history
    assert get_scan_by_id(scan2_id, u1["id"], db_path=db_path) is not None
    deleted = clear_user_history(u1["id"], db_path=db_path)
    assert deleted == 2
    assert get_user_dashboard_stats(u1["id"], db_path=db_path)["total_scans"] == 0
