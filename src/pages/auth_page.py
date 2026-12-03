"""Redesigned split-screen Sign In and Create Account screens."""

from __future__ import annotations

import streamlit as st

from src.auth import (
    authenticate_user,
    register_user,
    validate_email,
    validate_password,
)
from src.styles import get_logo_data_uri


def _render_password_guidance(password_value: str) -> None:
    """Render live password strength checklist for signup guidance."""
    checks = [
        ("At least 8 characters", len(password_value) >= 8),
        ("Uppercase letter (A-Z)", any(ch.isupper() for ch in password_value)),
        ("Lowercase letter (a-z)", any(ch.islower() for ch in password_value)),
        ("Number (0-9)", any(ch.isdigit() for ch in password_value)),
        ("Special character (!@#$...)", any(not ch.isalnum() for ch in password_value)),
    ]
    _, issues = validate_password(password_value) if password_value else (False, ["empty"])
    items_html = []
    for label, passed in checks:
        color = "#16845B" if (password_value and passed) else "#6B7280"
        dot = "&#10003;" if (password_value and passed) else "&bull;"
        weight = "700" if (password_value and passed) else "500"
        items_html.append(
            f'<div style="font-size:0.8rem; color:{color}; font-weight:{weight}; line-height:1.55;">'
            f'{dot} {label}</div>'
        )
    border_col = "#16845B" if (password_value and not issues) else "#E5E7EB"
    st.markdown(
        f"""
        <div style="background:#F5F5F7; border:1px solid {border_col}; border-radius:12px; padding:0.75rem 0.9rem; margin:0.4rem 0 0.75rem 0;">
            <div style="font-size:0.78rem; font-weight:700; color:#111318; margin-bottom:0.25rem;">
                Password Requirements
            </div>
            {''.join(items_html)}
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_auth_page() -> None:
    """Render split-screen login and signup workflows preserving backend security."""
    logo_uri = get_logo_data_uri()
    top_l, top_r = st.columns([4, 1.3])
    with top_l:
        logo_img = (
            f'<img src="{logo_uri}" alt="PhishShield AI logo" width="34" height="34" style="border-radius:9px;" />'
            if logo_uri
            else ""
        )
        st.markdown(
            f"""
            <div style="display:flex; align-items:center; gap:0.65rem; margin-bottom:0.35rem;">
                {logo_img}
                <div>
                    <div style="font-size:1.15rem; font-weight:800; color:#111318; line-height:1.1;">PhishShield AI</div>
                    <div style="font-size:0.72rem; font-weight:600; color:#6B7280;">Phishing Threat Defense</div>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with top_r:
        if st.button("Back to Homepage", use_container_width=True, key="auth_back_home"):
            st.session_state["current_page"] = "Landing"
            st.rerun()

    st.markdown("<hr style='margin:0.75rem 0 1.5rem 0; border-color:#E5E7EB;' />", unsafe_allow_html=True)

    if st.session_state.get("pending_scan_url"):
        st.info("Sign in or create an account to inspect your submitted web address.")

    left_panel, right_panel = st.columns([1.0, 1.25], gap="large")

    with left_panel:
        st.markdown(
            """
            <div class="ps-auth-dark-panel">
                <span style="display:inline-block; background:rgba(215,25,63,0.18); color:#FF8FA3; border:1px solid rgba(215,25,63,0.45); border-radius:999px; font-size:0.75rem; font-weight:700; padding:0.28rem 0.75rem; letter-spacing:0.05em; text-transform:uppercase; margin-bottom:1rem;">
                    Protected Security Workspace
                </span>
                <h2 style="color:#FFFFFF; font-size:1.75rem; font-weight:800; line-height:1.18; margin:0 0 0.75rem 0; letter-spacing:-0.02em;">
                    Inspect Every Link Before You Trust It.
                </h2>
                <p style="color:#D1D5DB; font-size:0.93rem; line-height:1.6; margin:0 0 1.4rem 0;">
                    Access your personal security workspace to scan questionable URLs safely,
                    review plain-language risk explanations, and track threat trends over time.
                </p>
                <div style="border-top:1px solid #2A2E39; padding-top:1.1rem; display:flex; flex-direction:column; gap:0.85rem;">
                    <div>
                        <div style="color:#FFFFFF; font-weight:700; font-size:0.9rem;">Zero-Visit URL Analysis</div>
                        <div style="color:#9CA3AF; font-size:0.82rem;">Every link is evaluated without opening or loading remote pages.</div>
                    </div>
                    <div>
                        <div style="color:#FFFFFF; font-weight:700; font-size:0.9rem;">Detailed Risk Breakdown</div>
                        <div style="color:#9CA3AF; font-size:0.82rem;">Clear findings highlight disguised domains, redirects, and lure wording.</div>
                    </div>
                    <div>
                        <div style="color:#FFFFFF; font-weight:700; font-size:0.9rem;">Private Scan Archive</div>
                        <div style="color:#9CA3AF; font-size:0.82rem;">Search, filter, export CSV reports, and clear history anytime.</div>
                    </div>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with right_panel:
        default_mode = st.session_state.get("auth_tab", "Sign In")
        mode = st.radio(
            "Authentication mode",
            options=["Sign In", "Create Account"],
            index=0 if default_mode == "Sign In" else 1,
            horizontal=True,
            label_visibility="collapsed",
            key="auth_mode_radio",
        )

        if mode == "Sign In":
            st.markdown(
                """
                <div class="ps-card" style="margin-bottom:0.85rem; padding:1.2rem 1.35rem;">
                    <h2 style="margin:0 0 0.25rem 0; font-size:1.45rem; font-weight:800; color:#111318;">
                        Welcome Back
                    </h2>
                    <p style="margin:0; font-size:0.9rem; color:#6B7280;">
                        Sign in to open your Security Dashboard, URL Scanner, and Scan History.
                    </p>
                </div>
                """,
                unsafe_allow_html=True,
            )

            email = st.text_input(
                "Email Address",
                placeholder="alex@company.com",
                key="login_email_input",
            )
            if email.strip():
                email_ok, email_msg = validate_email(email)
                if not email_ok:
                    st.caption(f"Email format check: {email_msg}")

            show_login_pw = st.checkbox("Show password", key="login_show_pw")
            password = st.text_input(
                "Password",
                type="default" if show_login_pw else "password",
                placeholder="Enter your password",
                key="login_pw_input",
            )

            st.markdown("<div style='height:0.35rem;'></div>", unsafe_allow_html=True)
            submitted = st.button(
                "Sign In",
                type="primary",
                use_container_width=True,
                key="login_submit_btn",
            )

            if submitted:
                with st.spinner("Verifying credentials..."):
                    res = authenticate_user(email=email, password=password)
                if res.success and res.user is not None:
                    st.session_state["user"] = res.user
                    target = "URL Scanner" if st.session_state.get("pending_scan_url") else "Dashboard"
                    st.session_state["current_page"] = target
                    st.rerun()
                else:
                    st.error(res.message)

            st.caption(
                "Signed-in users can update their password anytime in Settings."
            )

        else:
            st.markdown(
                """
                <div class="ps-card" style="margin-bottom:0.85rem; padding:1.2rem 1.35rem;">
                    <h2 style="margin:0 0 0.25rem 0; font-size:1.45rem; font-weight:800; color:#111318;">
                        Create Your Account
                    </h2>
                    <p style="margin:0; font-size:0.9rem; color:#6B7280;">
                        Set up your private PhishShield AI workspace in less than a minute.
                    </p>
                </div>
                """,
                unsafe_allow_html=True,
            )

            full_name = st.text_input(
                "Full Name",
                placeholder="Alex Morgan",
                key="signup_name_input",
            )
            email = st.text_input(
                "Email Address",
                placeholder="alex@company.com",
                key="signup_email_input",
            )
            if email.strip():
                email_ok, email_msg = validate_email(email)
                if not email_ok:
                    st.caption(f"Email format check: {email_msg}")

            show_signup_pw = st.checkbox("Show passwords", key="signup_show_pw")
            pw_col1, pw_col2 = st.columns(2)
            with pw_col1:
                password = st.text_input(
                    "Password",
                    type="default" if show_signup_pw else "password",
                    placeholder="Create a strong password",
                    key="signup_pw_input",
                )
            with pw_col2:
                confirm_password = st.text_input(
                    "Confirm Password",
                    type="default" if show_signup_pw else "password",
                    placeholder="Re-enter password",
                    key="signup_confirm_pw_input",
                )

            _render_password_guidance(password)

            submitted = st.button(
                "Create Account",
                type="primary",
                use_container_width=True,
                key="signup_submit_btn",
            )

            if submitted:
                with st.spinner("Creating your security workspace..."):
                    res = register_user(
                        full_name=full_name,
                        email=email,
                        password=password,
                        confirm_password=confirm_password,
                    )
                if res.success and res.user is not None:
                    st.session_state["user"] = res.user
                    target = "URL Scanner" if st.session_state.get("pending_scan_url") else "Dashboard"
                    st.session_state["current_page"] = target
                    st.rerun()
                else:
                    st.error(res.message)
