"""PhishShield AI — Main Application Entry Point."""

from __future__ import annotations

import importlib
import inspect
from html import escape

import streamlit as st

import src.styles as _styles_module
from src.database import init_db
from src.pages.auth_page import render_auth_page
from src.pages.dashboard import render_dashboard_page
from src.pages.history import render_history_page
from src.pages.insights import render_insights_page
from src.pages.landing import render_landing_page
from src.pages.scanner import render_scanner_page
from src.pages.settings import render_settings_page
from src.pages.threat_analysis import render_threat_analysis_page

if "hide_sidebar" not in inspect.signature(_styles_module.inject_global_styles).parameters:
    _styles_module = importlib.reload(_styles_module)

get_logo_data_uri = _styles_module.get_logo_data_uri
inject_global_styles = _styles_module.inject_global_styles

st.set_page_config(
    page_title="PhishShield AI | Phishing URL Detection Platform",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

PROTECTED_PAGES = [
    "Dashboard",
    "URL Scanner",
    "Threat Analysis",
    "Scan History",
    "Security Insights",
    "Settings",
]

ALL_SIDEBAR_NAV = PROTECTED_PAGES + ["Homepage"]


def _render_sidebar(user: dict, current_page: str) -> None:
    """Render consistent Red Contrast sidebar navigation for authenticated workspace."""
    logo_uri = get_logo_data_uri()
    with st.sidebar:
        logo_img = (
            f'<img src="{logo_uri}" alt="PhishShield AI" width="34" height="34" style="border-radius:9px;" />'
            if logo_uri
            else ""
        )
        st.markdown(
            f"""
            <div style="display:flex; align-items:center; gap:0.7rem; padding:0.2rem 0 1rem 0; border-bottom:1px solid #E5E7EB; margin-bottom:1rem;">
                {logo_img}
                <div>
                    <div style="font-size:1.05rem; font-weight:800; color:#111318; line-height:1.15;">PhishShield AI</div>
                    <div style="font-size:0.72rem; font-weight:600; color:#6B7280;">Phishing Threat Defense</div>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        st.markdown(
            f"""
            <div style="padding:0.8rem 0.9rem; background:#15171C; border-radius:12px; margin-bottom:1rem;">
                <div style="font-size:0.7rem; font-weight:700; color:#FF8FA3; text-transform:uppercase; letter-spacing:0.05em;">Active Workspace</div>
                <div style="font-size:0.92rem; font-weight:700; color:#FFFFFF; margin-top:0.15rem;">{escape(user['full_name'])}</div>
                <div style="font-size:0.78rem; color:#9CA3AF; word-break:break-all;">{escape(user['email'])}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        for label in ALL_SIDEBAR_NAV:
            target_page = "Landing" if label == "Homepage" else label
            is_active = current_page == target_page
            if st.button(
                label,
                type="primary" if is_active else "secondary",
                use_container_width=True,
                key=f"nav_btn_{target_page}",
            ):
                st.session_state["current_page"] = target_page
                st.rerun()

        st.markdown("<div style='height:1.25rem;'></div>", unsafe_allow_html=True)
        if st.button("Sign Out", use_container_width=True, key="sidebar_logout_btn"):
            for key in list(st.session_state.keys()):
                del st.session_state[key]
            st.session_state["current_page"] = "Landing"
            st.rerun()


def main() -> None:
    """Initialize application state, enforce protection rules, and render active page."""
    init_db()

    if "current_page" not in st.session_state:
        st.session_state["current_page"] = "Landing"

    user = st.session_state.get("user")
    current_page = st.session_state["current_page"]

    # Enforce authentication guard for protected workspace pages.
    if user is None and current_page not in ("Landing", "Sign In"):
        current_page = "Sign In"
        st.session_state["current_page"] = "Sign In"

    is_public_view = (user is None) or (current_page in ("Landing", "Sign In"))
    inject_global_styles(hide_sidebar=is_public_view)

    if not is_public_view and user is not None:
        _render_sidebar(user, current_page)

    if current_page == "Landing":
        render_landing_page()
    elif current_page == "Sign In":
        if user is not None:
            st.session_state["current_page"] = "Dashboard"
            render_dashboard_page()
        else:
            render_auth_page()
    elif current_page == "Dashboard":
        render_dashboard_page()
    elif current_page == "URL Scanner":
        render_scanner_page()
    elif current_page == "Threat Analysis":
        render_threat_analysis_page()
    elif current_page == "Scan History":
        render_history_page()
    elif current_page == "Security Insights":
        render_insights_page()
    elif current_page == "Settings":
        render_settings_page()
    else:
        render_landing_page()


if __name__ == "__main__":
    main()
