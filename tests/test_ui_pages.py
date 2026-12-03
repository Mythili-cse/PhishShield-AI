"""End-to-end UI tests for the redesigned PhishShield AI SaaS pages and content rules."""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

PROJECT_ROOT = Path(__file__).resolve().parent.parent

FORBIDDEN_UI_TERMS = (
    "python",
    "sqlite",
    "sql",
    "streamlit",
    "scikit-learn",
    "sklearn",
    "machine learning",
    "database",
    "argon2",
    "joblib",
    "logisticregression",
    "logistic regression",
    "randomforest",
    "random forest",
    "histgradientboosting",
    "phishshield_model",
    "pip install",
    "requirements.txt",
    "app.py",
)


@pytest.fixture(autouse=True)
def isolated_test_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Redirect DEFAULT_DB_PATH across modules to a clean temporary database per test."""
    test_db = tmp_path / "ui_test.db"
    monkeypatch.setattr("src.database.DEFAULT_DB_PATH", test_db)
    monkeypatch.setattr("src.auth.DEFAULT_DB_PATH", test_db)
    yield test_db


def _iter_rendered_string_literals(file_path: Path) -> list[str]:
    """Extract string constants excluding import statements."""
    tree = ast.parse(file_path.read_text(encoding="utf-8"))
    literals: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            literals.append(node.value)
    return literals


def test_ui_files_do_not_leak_internal_implementation_terms():
    ui_files = [
        PROJECT_ROOT / "app.py",
        PROJECT_ROOT / "src" / "explainer.py",
        PROJECT_ROOT / "src" / "styles.py",
    ] + list((PROJECT_ROOT / "src" / "pages").glob("*.py"))

    for file_path in ui_files:
        for literal in _iter_rendered_string_literals(file_path):
            lowered = literal.lower()
            for term in FORBIDDEN_UI_TERMS:
                assert not re.search(rf"\b{re.escape(term)}\b", lowered), (
                    f"Forbidden internal term '{term}' found in {file_path.name}: {literal[:80]}"
                )


def test_public_homepage_auth_and_full_workspace_journey():
    at = AppTest.from_file(str(PROJECT_ROOT / "app.py"), default_timeout=15)
    at.run()
    assert not at.exception

    # 1. Public Homepage immediately visible (not login first)
    assert at.session_state["current_page"] == "Landing"
    all_md = " ".join(m.value for m in at.markdown)
    assert "Stay One Step Ahead of Online Threats." in all_md
    assert "Features" in all_md
    assert "How It Works" in all_md
    assert "Security" in all_md
    assert "Explore Features" in all_md
    # Ensure hero illustration is rendered cleanly via image asset, never raw SVG/XML code
    assert "<svg" not in all_md
    assert "<!--" not in all_md
    assert "data:image/svg+xml;base64," in all_md

    # Public navbar & Hero CTA work
    at.text_input(key="landing_cta_url").set_value("http://192.168.1.45/paypal/login/verify.php").run()
    at.button(key="landing_analyze_btn").click().run()
    assert at.session_state["current_page"] == "Sign In"

    # 2. Signup screen + password visibility toggle + validation guidance
    at.radio(key="auth_mode_radio").set_value("Create Account").run()
    pw_type_hidden = at.text_input(key="signup_pw_input").proto.type
    at.checkbox(key="signup_show_pw").check().run()
    assert at.text_input(key="signup_pw_input").proto.type != pw_type_hidden

    at.text_input(key="signup_name_input").set_value("Jordan Blake")
    at.text_input(key="signup_email_input").set_value("jordan@example.com")
    at.text_input(key="signup_pw_input").set_value("Shield@2026!")
    at.text_input(key="signup_confirm_pw_input").set_value("Shield@2026!")
    at.button(key="signup_submit_btn").click().run()
    assert not at.exception
    assert at.session_state["user"]["email"] == "jordan@example.com"
    assert at.session_state["current_page"] == "URL Scanner"

    # 3. URL Scanner: scan prefilled high-risk link + safe sample link
    scan_submit = [b for b in at.button if b.label == "Scan URL"][0]
    scan_submit.click().run()
    assert not at.exception
    assert at.session_state.get("latest_scan_id") is not None
    assert any("completed" in s.value.lower() for s in at.success)

    at.button(key="sample_safe_btn").click().run()
    scan_submit = [b for b in at.button if b.label == "Scan URL"][0]
    scan_submit.click().run()
    assert not at.exception

    # 4. Dashboard
    at.button(key="nav_btn_Dashboard").click().run()
    assert not at.exception
    dash_md = " ".join(m.value for m in at.markdown)
    assert "Security Dashboard" in dash_md
    assert "Threat Distribution" in dash_md

    # 5. Threat Analysis
    at.button(key="nav_btn_Threat Analysis").click().run()
    assert not at.exception
    ta_md = " ".join(m.value for m in at.markdown)
    assert "Suspicious Pattern Indicators" in ta_md

    # 6. Scan History search, filter & confirmed clear
    at.button(key="nav_btn_Scan History").click().run()
    assert not at.exception
    at.text_input(key="history_search_input").set_value("wikipedia").run()
    at.selectbox(key="history_risk_filter").set_value("Safe").run()
    assert not at.exception

    at.checkbox(key="confirm_clear_history_cb").check().run()
    at.button(key="clear_history_btn").click().run()
    assert not at.exception

    # 7. Security Insights & self-check
    at.button(key="nav_btn_Security Insights").click().run()
    assert not at.exception
    check_btn = [b for b in at.button if b.label == "Check Answers"][0]
    check_btn.click().run()
    assert not at.exception

    # 8. Settings profile update, password toggle & Sign Out
    at.button(key="nav_btn_Settings").click().run()
    assert not at.exception
    settings_pw_hidden = at.text_input(key="settings_new_pw").proto.type
    at.checkbox(key="settings_show_pw").check().run()
    assert at.text_input(key="settings_new_pw").proto.type != settings_pw_hidden
    at.text_input[0].set_value("Jordan A. Blake")
    save_prof = [b for b in at.button if b.label == "Save Profile"][0]
    save_prof.click().run()
    assert not at.exception
    assert at.session_state["user"]["full_name"] == "Jordan A. Blake"

    at.button(key="settings_logout_btn").click().run()
    assert not at.exception
    assert "user" not in at.session_state
    assert at.session_state["current_page"] == "Landing"

    # 9. Re-login with Sign In screen + visibility toggle
    at.button(key="land_login_btn").click().run()
    assert at.session_state["current_page"] == "Sign In"
    login_pw_hidden = at.text_input(key="login_pw_input").proto.type
    at.checkbox(key="login_show_pw").check().run()
    assert at.text_input(key="login_pw_input").proto.type != login_pw_hidden
    at.text_input(key="login_email_input").set_value("jordan@example.com")
    at.text_input(key="login_pw_input").set_value("Shield@2026!")
    at.button(key="login_submit_btn").click().run()
    assert not at.exception
    assert at.session_state["current_page"] == "Dashboard"


def test_protected_route_guard_and_invalid_url_ui():
    at = AppTest.from_file(str(PROJECT_ROOT / "app.py"), default_timeout=15)
    at.session_state["current_page"] = "Dashboard"
    at.run()
    assert not at.exception
    assert at.session_state["current_page"] == "Sign In"

    at.radio(key="auth_mode_radio").set_value("Create Account").run()
    at.text_input(key="signup_name_input").set_value("Casey Lin")
    at.text_input(key="signup_email_input").set_value("casey@example.com")
    at.text_input(key="signup_pw_input").set_value("Shield@2026!")
    at.text_input(key="signup_confirm_pw_input").set_value("Shield@2026!")
    at.button(key="signup_submit_btn").click().run()

    at.button(key="nav_btn_URL Scanner").click().run()
    at.text_input[0].set_value("javascript:alert(1)")
    [b for b in at.button if b.label == "Scan URL"][0].click().run()
    assert not at.exception
    assert len(at.error) >= 1
    assert at.session_state.get("latest_scan_id") is None


def test_inject_global_styles_signature_compatibility():
    import inspect
    from src.styles import inject_global_styles

    sig = inspect.signature(inject_global_styles)
    assert "hide_sidebar" in sig.parameters
    assert sig.parameters["hide_sidebar"].default is False

    # Verify both default and explicit calls execute cleanly inside AppTest
    at = AppTest.from_string(
        "from src.styles import inject_global_styles\ninject_global_styles()\ninject_global_styles(hide_sidebar=True)\ninject_global_styles(hide_sidebar=False)\n",
        default_timeout=10,
    )
    at.run()
    assert not at.exception
