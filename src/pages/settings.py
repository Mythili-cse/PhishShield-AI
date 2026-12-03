"""Account Settings page with Red Contrast profile card, password toggle, and sign out."""

from __future__ import annotations

from html import escape

import streamlit as st

from src.auth import change_user_password, update_profile_details
from src.database import get_user_dashboard_stats
from src.styles import render_page_header


def render_settings_page() -> None:
    """Render user profile details, account management forms, and logout control."""
    user = st.session_state["user"]
    user_id = int(user["id"])
    stats = get_user_dashboard_stats(user_id)

    render_page_header(
        "Settings",
        "Manage your account details, security credentials, and active workspace session.",
    )

    col_profile, col_forms = st.columns([1.05, 1.45], gap="large")

    with col_profile:
        st.markdown(
            f"""
            <div class="ps-dark-section" style="margin:0 0 0.85rem 0; padding:1.6rem 1.5rem;">
                <div style="font-size:0.74rem; font-weight:700; color:#FF8FA3; text-transform:uppercase; letter-spacing:0.05em; margin-bottom:0.45rem;">
                    Account Profile
                </div>
                <div style="font-size:1.3rem; font-weight:800; color:#FFFFFF; margin-bottom:0.2rem;">
                    {escape(user['full_name'])}
                </div>
                <div style="font-size:0.9rem; color:#D1D5DB; font-weight:500; margin-bottom:1.1rem; word-break:break-all;">
                    {escape(user['email'])}
                </div>
                <hr style="border-color:#2A2E39; margin:0.85rem 0;" />
                <div style="display:flex; justify-content:space-between; font-size:0.86rem; margin-bottom:0.5rem;">
                    <span style="color:#9CA3AF;">Member Since</span>
                    <span style="color:#FFFFFF; font-weight:600;">{escape(user['created_at'])}</span>
                </div>
                <div style="display:flex; justify-content:space-between; font-size:0.86rem; margin-bottom:0.5rem;">
                    <span style="color:#9CA3AF;">Total Links Scanned</span>
                    <span style="color:#FFFFFF; font-weight:700;">{stats['total_scans']}</span>
                </div>
                <div style="display:flex; justify-content:space-between; font-size:0.86rem;">
                    <span style="color:#9CA3AF;">High-Risk Alerts Logged</span>
                    <span style="color:#FF8FA3; font-weight:700;">{stats['high_risk_count']}</span>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        if st.button("Sign Out of Workspace", type="secondary", use_container_width=True, key="settings_logout_btn"):
            for key in list(st.session_state.keys()):
                del st.session_state[key]
            st.session_state["current_page"] = "Landing"
            st.rerun()

    with col_forms:
        st.markdown(
            "<div class='ps-card-muted' style='padding:1rem 1.25rem; margin-bottom:0.65rem;'>"
            "<div style='font-weight:700; font-size:1rem; color:#111318;'>Display Name</div>"
            "<div style='font-size:0.85rem; color:#6B7280;'>Update the name shown across your PhishShield AI workspace.</div></div>",
            unsafe_allow_html=True,
        )
        with st.form("profile_update_form", clear_on_submit=False):
            new_name = st.text_input("Full Name", value=user["full_name"])
            save_name = st.form_submit_button("Save Profile", type="primary")
        if save_name:
            res = update_profile_details(user_id=user_id, full_name=new_name)
            if res.success and res.user is not None:
                st.session_state["user"] = res.user
                st.success(res.message)
                st.rerun()
            else:
                st.error(res.message)

        st.markdown("<div style='height:0.85rem;'></div>", unsafe_allow_html=True)

        st.markdown(
            "<div class='ps-card-muted' style='padding:1rem 1.25rem; margin-bottom:0.65rem;'>"
            "<div style='font-weight:700; font-size:1rem; color:#111318;'>Change Password</div>"
            "<div style='font-size:0.85rem; color:#6B7280;'>Use at least 8 characters with uppercase, lowercase, a number, and a symbol.</div></div>",
            unsafe_allow_html=True,
        )
        show_pw = st.checkbox("Show passwords", key="settings_show_pw")
        pw_type = "default" if show_pw else "password"
        current_pw = st.text_input("Current Password", type=pw_type, key="settings_curr_pw")
        new_pw = st.text_input("New Password", type=pw_type, key="settings_new_pw")
        confirm_pw = st.text_input("Confirm New Password", type=pw_type, key="settings_confirm_pw")
        if st.button("Update Password", type="primary", key="settings_update_pw_btn"):
            res = change_user_password(
                user_id=user_id,
                current_password=current_pw,
                new_password=new_pw,
                confirm_password=confirm_pw,
            )
            if res.success:
                st.success(res.message)
            else:
                st.error(res.message)
