"""Public commercial SaaS homepage for PhishShield AI."""

from __future__ import annotations

import base64
from pathlib import Path

import streamlit as st

from src.styles import get_logo_data_uri

HERO_SVG_PATH = Path(__file__).resolve().parent.parent.parent / "assets" / "hero_illustration.svg"


def _hero_security_illustration() -> str:
    """Return a clean, responsive rendered SVG illustration card."""
    if not HERO_SVG_PATH.exists():
        return ""
    encoded = base64.b64encode(HERO_SVG_PATH.read_bytes()).decode("ascii")
    data_uri = f"data:image/svg+xml;base64,{encoded}"
    return (
        '<div style="background:#15171C; border-radius:20px; padding:1rem; '
        'border:1px solid #262933; box-shadow:0 18px 40px rgba(17,19,24,0.16);">'
        f'<img src="{data_uri}" alt="PhishShield AI threat inspection overview" '
        'style="width:100%; height:auto; display:block; border-radius:14px;" />'
        "</div>"
    )


def render_landing_page() -> None:
    """Render the public commercial SaaS homepage with navbar, hero, features, steps, security, and footer."""
    logo_uri = get_logo_data_uri()
    user = st.session_state.get("user")

    # Anchor target for Home
    st.markdown("<div id='home'></div>", unsafe_allow_html=True)

    # Top Commercial SaaS Navbar
    nav_brand, nav_links, nav_actions = st.columns([1.8, 2.8, 2.0])
    with nav_brand:
        logo_img = (
            f'<img src="{logo_uri}" alt="PhishShield AI logo" width="36" height="36" style="border-radius:10px;" />'
            if logo_uri
            else ""
        )
        st.markdown(
            f"""
            <div style="display:flex; align-items:center; gap:0.7rem; padding-top:0.1rem;">
                {logo_img}
                <div>
                    <div style="font-size:1.15rem; font-weight:800; color:#111318; line-height:1.1;">PhishShield AI</div>
                    <div style="font-size:0.72rem; font-weight:600; color:#6B7280;">Phishing Threat Defense</div>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with nav_links:
        st.markdown(
            """
            <div class="ps-nav-links">
                <a class="ps-nav-link" href="#home">Home</a>
                <a class="ps-nav-link" href="#features">Features</a>
                <a class="ps-nav-link" href="#how-it-works">How It Works</a>
                <a class="ps-nav-link" href="#security">Security</a>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with nav_actions:
        act_c1, act_c2 = st.columns(2)
        if user:
            with act_c1:
                if st.button("Dashboard", use_container_width=True, key="land_dash_btn"):
                    st.session_state["current_page"] = "Dashboard"
                    st.rerun()
            with act_c2:
                if st.button("URL Scanner", type="primary", use_container_width=True, key="land_scan_btn"):
                    st.session_state["current_page"] = "URL Scanner"
                    st.rerun()
        else:
            with act_c1:
                if st.button("Sign In", use_container_width=True, key="land_login_btn"):
                    st.session_state["auth_tab"] = "Sign In"
                    st.session_state["current_page"] = "Sign In"
                    st.rerun()
            with act_c2:
                if st.button("Get Started", type="primary", use_container_width=True, key="land_signup_btn"):
                    st.session_state["auth_tab"] = "Create Account"
                    st.session_state["current_page"] = "Sign In"
                    st.rerun()

    st.markdown("<hr style='margin:0.85rem 0 2rem 0; border-color:#E5E7EB;' />", unsafe_allow_html=True)

    # Hero Section
    hero_l, hero_r = st.columns([1.22, 1.0], gap="large")
    with hero_l:
        st.markdown(
            """
            <span class="ps-eyebrow">Zero-Touch URL Security Platform</span>
            <h1 class="ps-hero-title">Stay One Step Ahead of Online Threats.</h1>
            <p class="ps-hero-subtitle">
                PhishShield AI inspects suspicious web links before anyone clicks them.
                Get instant phishing risk scores, clear threat classifications, and understandable
                warnings without ever visiting the target site.
            </p>
            """,
            unsafe_allow_html=True,
        )

        cta_primary_col, cta_secondary_col = st.columns([1.05, 1.0])
        with cta_primary_col:
            if st.button("Scan a URL", type="primary", use_container_width=True, key="hero_scan_cta"):
                if user:
                    st.session_state["current_page"] = "URL Scanner"
                else:
                    st.session_state["auth_tab"] = "Sign In"
                    st.session_state["current_page"] = "Sign In"
                st.rerun()
        with cta_secondary_col:
            st.markdown(
                '<a class="ps-btn-outline" href="#features">Explore Features</a>',
                unsafe_allow_html=True,
            )

        st.markdown(
            """
            <div style="margin-top:1.35rem; padding:1rem 1.1rem; background:#F5F5F7; border:1px solid #E5E7EB; border-radius:14px;">
                <div style="font-size:0.82rem; font-weight:700; color:#111318; margin-bottom:0.45rem;">
                    Quick Threat Check — Paste a Link to Inspect
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        q_col1, q_col2 = st.columns([3.2, 1.3])
        with q_col1:
            quick_url = st.text_input(
                "Enter a web address",
                placeholder="https://example.com/account/verify",
                label_visibility="collapsed",
                key="landing_cta_url",
            )
        with q_col2:
            if st.button("Analyze URL", type="primary", use_container_width=True, key="landing_analyze_btn"):
                if quick_url.strip():
                    st.session_state["pending_scan_url"] = quick_url.strip()
                if user:
                    st.session_state["current_page"] = "URL Scanner"
                else:
                    st.session_state["auth_tab"] = "Sign In"
                    st.session_state["current_page"] = "Sign In"
                st.rerun()

    with hero_r:
        st.markdown(_hero_security_illustration(), unsafe_allow_html=True)

    # Features Section
    st.markdown("<div id='features' style='height:2.4rem;'></div>", unsafe_allow_html=True)
    st.markdown(
        """
        <div class="ps-section-kicker">Platform Capabilities</div>
        <h2 class="ps-section-heading">Built to Catch Deceptive Links Before They Cause Harm</h2>
        <p class="ps-section-sub">
            Every scan evaluates structural patterns, domain depth, obfuscation characters, and social-engineering
            cues so individuals and teams can make confident decisions in seconds.
        </p>
        """,
        unsafe_allow_html=True,
    )

    features_row1 = [
        (
            "01",
            "Safe Zero-Visit Inspection",
            "Links are examined strictly as text. PhishShield AI never opens, downloads, or navigates to suspicious pages.",
        ),
        (
            "02",
            "Instant Risk Scoring",
            "Every URL receives a clear 0 to 100 risk score and an unmistakable Safe, Suspicious, or High Risk verdict.",
        ),
        (
            "03",
            "Plain-Language Explanations",
            "See exactly why a link was flagged—from disguised brand domains and link shorteners to hidden redirects.",
        ),
    ]
    features_row2 = [
        (
            "04",
            "Deep Threat Breakdown",
            "Review domain structure, subdomain nesting, protocol safety, special symbols, and tailored precaution steps.",
        ),
        (
            "05",
            "Searchable Scan History",
            "Keep an organized archive of past inspections, filter by threat severity, and export clean CSV audit reports.",
        ),
        (
            "06",
            "Security Awareness Hub",
            "Strengthen everyday habits with practical warning signs, real-world examples, and interactive self-checks.",
        ),
    ]

    for row_items in (features_row1, features_row2):
        cols = st.columns(3)
        for col, (icon_txt, title, desc) in zip(cols, row_items):
            with col:
                st.markdown(
                    f"""
                    <div class="ps-card" style="height:100%;">
                        <div class="ps-feature-icon">{icon_txt}</div>
                        <div style="font-size:1.02rem; font-weight:700; color:#111318; margin-bottom:0.4rem;">{title}</div>
                        <p style="margin:0; font-size:0.9rem; color:#6B7280; line-height:1.6;">{desc}</p>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

    # How It Works Section
    st.markdown("<div id='how-it-works' style='height:2.2rem;'></div>", unsafe_allow_html=True)
    st.markdown(
        """
        <div class="ps-card-muted" style="padding:2rem 1.75rem; border-radius:20px;">
            <div class="ps-section-kicker">How It Works</div>
            <h2 class="ps-section-heading">Three Simple Steps From Doubt to Clarity</h2>
            <p class="ps-section-sub" style="margin-bottom:0;">
                Verify questionable email, chat, or SMS links in seconds without risking exposure.
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    s1, s2, s3 = st.columns(3)
    steps = [
        (
            "STEP 1",
            "Paste Any Web Link",
            "Copy a questionable URL from an email, message, or document and submit it inside the URL Scanner.",
        ),
        (
            "STEP 2",
            "Automated Structural Inspection",
            "Our threat engine validates the address and checks dozens of domain, path, keyword, and symbol signals safely.",
        ),
        (
            "STEP 3",
            "Review Score & Guidance",
            "Get an immediate risk verdict, understandable findings, and practical safety steps tailored to the result.",
        ),
    ]
    for col, (num, title, desc) in zip((s1, s2, s3), steps):
        with col:
            st.markdown(
                f"""
                <div class="ps-step-card">
                    <span class="ps-step-num">{num}</span>
                    <div style="font-size:1.05rem; font-weight:700; color:#111318; margin-bottom:0.45rem;">{title}</div>
                    <p style="margin:0; font-size:0.9rem; color:#6B7280; line-height:1.6;">{desc}</p>
                </div>
                """,
                unsafe_allow_html=True,
            )

    # Dark Contrast Security & Privacy Section
    st.markdown("<div id='security' style='height:2rem;'></div>", unsafe_allow_html=True)
    st.markdown(
        """
        <div class="ps-dark-section">
            <div style="color:#FF6B86; font-size:0.78rem; font-weight:700; letter-spacing:0.06em; text-transform:uppercase; margin-bottom:0.45rem;">
                Security &amp; Privacy First
            </div>
            <h2 style="color:#FFFFFF; font-size:clamp(1.45rem,2.4vw,1.95rem); font-weight:800; margin:0 0 0.6rem 0; letter-spacing:-0.015em;">
                Engineered for Safe Inspection Without Compromising Privacy
            </h2>
            <p style="color:#D1D5DB; font-size:0.96rem; max-width:680px; line-height:1.6; margin:0 0 1.4rem 0;">
                Analyzing untrusted links should never introduce new risk. PhishShield AI keeps every inspection
                isolated and protects your workspace credentials and scan records.
            </p>
            <div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(220px, 1fr)); gap:1rem;">
                <div class="ps-dark-pill">
                    <div style="color:#FFFFFF; font-weight:700; font-size:0.96rem; margin-bottom:0.3rem;">Zero-Visit Isolation</div>
                    <div style="color:#9CA3AF; font-size:0.86rem; line-height:1.5;">
                        Submitted URLs are never fetched, opened, or executed in a browser.
                    </div>
                </div>
                <div class="ps-dark-pill">
                    <div style="color:#FFFFFF; font-weight:700; font-size:0.96rem; margin-bottom:0.3rem;">Protected Accounts</div>
                    <div style="color:#9CA3AF; font-size:0.86rem; line-height:1.5;">
                        Strong password policies and protected credential storage keep accounts secure.
                    </div>
                </div>
                <div class="ps-dark-pill">
                    <div style="color:#FFFFFF; font-weight:700; font-size:0.96rem; margin-bottom:0.3rem;">Private Scan History</div>
                    <div style="color:#9CA3AF; font-size:0.86rem; line-height:1.5;">
                        Your inspection records remain scoped to your account with full clear and export controls.
                    </div>
                </div>
                <div class="ps-dark-pill">
                    <div style="color:#FFFFFF; font-weight:700; font-size:0.96rem; margin-bottom:0.3rem;">Honest Assessments</div>
                    <div style="color:#9CA3AF; font-size:0.86rem; line-height:1.5;">
                        Transparent risk factors highlight what looks suspicious and where manual verification matters.
                    </div>
                </div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    cta_b_l, cta_b_r = st.columns([3.2, 1.3])
    with cta_b_l:
        st.markdown(
            """
            <div class="ps-card-muted" style="margin-bottom:0; padding:1.15rem 1.35rem;">
                <div style="font-weight:800; font-size:1.05rem; color:#111318;">Ready to inspect suspicious links safely?</div>
                <div style="font-size:0.88rem; color:#6B7280;">Create a free workspace account or sign in to start scanning immediately.</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with cta_b_r:
        st.markdown("<div style='height:0.35rem;'></div>", unsafe_allow_html=True)
        if st.button(
            "Open Security Workspace" if user else "Create Free Account",
            type="primary",
            use_container_width=True,
            key="footer_cta_btn",
        ):
            if user:
                st.session_state["current_page"] = "URL Scanner"
            else:
                st.session_state["auth_tab"] = "Create Account"
                st.session_state["current_page"] = "Sign In"
            st.rerun()

    # Professional Footer
    st.markdown(
        """
        <div class="ps-saas-footer">
            <div>
                <strong style="color:#111318;">PhishShield AI</strong> &middot;
                <span>&copy; 2026 PhishShield AI. All rights reserved.</span>
            </div>
            <div class="ps-footer-links">
                <a href="#home">Home</a>
                <a href="#features">Features</a>
                <a href="#how-it-works">How It Works</a>
                <a href="#security">Security</a>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )
