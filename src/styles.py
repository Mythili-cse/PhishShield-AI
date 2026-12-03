"""Red Contrast cybersecurity SaaS design system and reusable UI helpers."""

from __future__ import annotations

import base64
from html import escape
from pathlib import Path

import streamlit as st

PALETTE = {
    "background": "#FFFFFF",
    "secondary_bg": "#F5F5F7",
    "text": "#111318",
    "primary": "#D7193F",
    "dark_red": "#A50F2D",
    "dark_section": "#15171C",
    "secondary_text": "#6B7280",
    "border": "#E5E7EB",
    "success": "#16845B",
    "warning": "#E5A126",
}

LOGO_PATH = Path(__file__).resolve().parent.parent / "assets" / "logo.svg"


def get_logo_data_uri() -> str:
    """Return an inline SVG data URI for the PhishShield AI brand mark."""
    if not LOGO_PATH.exists():
        return ""
    raw = LOGO_PATH.read_bytes()
    encoded = base64.b64encode(raw).decode("ascii")
    return f"data:image/svg+xml;base64,{encoded}"


def inject_global_styles(hide_sidebar: bool = False) -> None:
    """Apply the Red Contrast cybersecurity SaaS theme across all pages."""
    sidebar_hide_css = (
        """
        section[data-testid="stSidebar"],
        [data-testid="collapsedControl"],
        [data-testid="stSidebarCollapsedControl"] {
            display: none !important;
        }
        """
        if hide_sidebar
        else ""
    )

    st.markdown(
        f"""
        <style>
        @import url('https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap');

        :root {{
            --ps-bg: #FFFFFF;
            --ps-bg-alt: #F5F5F7;
            --ps-text: #111318;
            --ps-red: #D7193F;
            --ps-red-dark: #A50F2D;
            --ps-dark: #15171C;
            --ps-muted: #6B7280;
            --ps-border: #E5E7EB;
            --ps-success: #16845B;
            --ps-warning: #E5A126;
        }}

        html, body, [class*="css"] {{
            font-family: 'Plus Jakarta Sans', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            color: var(--ps-text);
        }}

        .stApp {{
            background-color: var(--ps-bg);
            color: var(--ps-text);
        }}

        #MainMenu, footer, [data-testid="stDeployButton"] {{
            visibility: hidden;
            display: none;
        }}

        header[data-testid="stHeader"] {{
            background: rgba(255, 255, 255, 0.9);
            backdrop-filter: blur(10px);
            border-bottom: 1px solid rgba(229, 231, 235, 0.55);
        }}

        {sidebar_hide_css}

        .block-container {{
            padding-top: 1.5rem;
            padding-bottom: 3rem;
            max-width: 1220px;
        }}

        /* Sidebar styling */
        section[data-testid="stSidebar"] {{
            background-color: var(--ps-bg-alt);
            border-right: 1px solid var(--ps-border);
        }}

        section[data-testid="stSidebar"] .block-container {{
            padding-top: 1.25rem;
        }}

        /* Buttons */
        .stButton > button, .stDownloadButton > button, .stFormSubmitButton > button {{
            border-radius: 10px;
            font-weight: 600;
            font-size: 0.92rem;
            padding: 0.58rem 1.15rem;
            transition: all 0.18s ease;
            border: 1px solid var(--ps-border);
            background-color: var(--ps-bg);
            color: var(--ps-text);
        }}

        .stButton > button:hover, .stDownloadButton > button:hover {{
            border-color: #CBD5E1;
            background-color: var(--ps-bg-alt);
            transform: translateY(-1px);
        }}

        .stButton > button[kind="primary"],
        .stFormSubmitButton > button[kind="primary"] {{
            background-color: var(--ps-red);
            color: #FFFFFF;
            border-color: var(--ps-red);
            box-shadow: 0 4px 14px rgba(215, 25, 63, 0.22);
        }}

        .stButton > button[kind="primary"]:hover,
        .stFormSubmitButton > button[kind="primary"]:hover {{
            background-color: var(--ps-red-dark);
            border-color: var(--ps-red-dark);
            color: #FFFFFF;
            transform: translateY(-1px);
            box-shadow: 0 6px 18px rgba(165, 15, 45, 0.30);
        }}

        .stButton > button:disabled {{
            opacity: 0.5;
            transform: none !important;
        }}

        /* Inputs */
        .stTextInput > div > div > input,
        .stSelectbox > div > div,
        .stTextArea textarea {{
            background-color: var(--ps-bg);
            color: var(--ps-text);
            border-radius: 10px;
            border: 1px solid var(--ps-border);
            transition: border-color 0.15s ease, box-shadow 0.15s ease;
        }}

        .stTextInput > div > div > input:focus {{
            border-color: var(--ps-red);
            box-shadow: 0 0 0 3px rgba(215, 25, 63, 0.12);
        }}

        /* Navbar */
        .ps-nav-links {{
            display: flex;
            align-items: center;
            justify-content: center;
            gap: 1.65rem;
            padding-top: 0.45rem;
            flex-wrap: wrap;
        }}

        .ps-nav-link {{
            color: var(--ps-text) !important;
            text-decoration: none !important;
            font-size: 0.92rem;
            font-weight: 600;
            transition: color 0.15s ease;
        }}

        .ps-nav-link:hover {{
            color: var(--ps-red) !important;
        }}

        /* Cards & Containers */
        .ps-card {{
            background-color: var(--ps-bg);
            border: 1px solid var(--ps-border);
            border-radius: 16px;
            padding: 1.4rem 1.5rem;
            box-shadow: 0 2px 14px rgba(17, 19, 24, 0.04);
            transition: transform 0.18s ease, box-shadow 0.18s ease, border-color 0.18s ease;
            margin-bottom: 1rem;
        }}

        .ps-card:hover {{
            box-shadow: 0 8px 24px rgba(17, 19, 24, 0.075);
        }}

        .ps-card-muted {{
            background-color: var(--ps-bg-alt);
            border: 1px solid var(--ps-border);
            border-radius: 16px;
            padding: 1.4rem 1.5rem;
            margin-bottom: 1rem;
        }}

        .ps-kpi-card {{
            background-color: var(--ps-bg);
            border: 1px solid var(--ps-border);
            border-radius: 16px;
            padding: 1.2rem 1.3rem;
            box-shadow: 0 2px 12px rgba(17, 19, 24, 0.04);
            transition: transform 0.16s ease, box-shadow 0.16s ease;
        }}

        .ps-kpi-card:hover {{
            transform: translateY(-2px);
            box-shadow: 0 8px 20px rgba(17, 19, 24, 0.08);
        }}

        .ps-kpi-label {{
            font-size: 0.78rem;
            font-weight: 700;
            color: var(--ps-muted);
            text-transform: uppercase;
            letter-spacing: 0.05em;
            margin-bottom: 0.45rem;
        }}

        .ps-kpi-value {{
            font-size: 1.9rem;
            font-weight: 800;
            color: var(--ps-text);
            line-height: 1.15;
            font-variant-numeric: tabular-nums;
        }}

        .ps-kpi-sub {{
            font-size: 0.8rem;
            color: var(--ps-muted);
            margin-top: 0.35rem;
        }}

        /* Hero & SaaS Homepage Sections */
        .ps-eyebrow {{
            display: inline-flex;
            align-items: center;
            gap: 0.4rem;
            background-color: #FDF2F4;
            color: var(--ps-red);
            border: 1px solid #F9D2DA;
            font-size: 0.78rem;
            font-weight: 700;
            letter-spacing: 0.05em;
            text-transform: uppercase;
            padding: 0.35rem 0.85rem;
            border-radius: 999px;
            margin-bottom: 1rem;
        }}

        .ps-hero-title {{
            font-size: clamp(2.15rem, 4vw, 3.2rem);
            font-weight: 800;
            color: var(--ps-text);
            line-height: 1.1;
            margin: 0 0 1rem 0;
            letter-spacing: -0.025em;
        }}

        .ps-hero-subtitle {{
            font-size: 1.07rem;
            line-height: 1.65;
            color: var(--ps-muted);
            margin: 0 0 1.35rem 0;
            max-width: 590px;
        }}

        .ps-btn-outline {{
            display: inline-flex;
            align-items: center;
            justify-content: center;
            width: 100%;
            padding: 0.56rem 1.15rem;
            border-radius: 10px;
            border: 1px solid var(--ps-border);
            background-color: var(--ps-bg);
            color: var(--ps-text) !important;
            text-decoration: none !important;
            font-weight: 600;
            font-size: 0.92rem;
            transition: all 0.16s ease;
            box-sizing: border-box;
        }}

        .ps-btn-outline:hover {{
            border-color: var(--ps-text);
            background-color: var(--ps-bg-alt);
        }}

        .ps-section-kicker {{
            font-size: 0.78rem;
            font-weight: 700;
            letter-spacing: 0.06em;
            text-transform: uppercase;
            color: var(--ps-red);
            margin-bottom: 0.4rem;
        }}

        .ps-section-heading {{
            font-size: clamp(1.5rem, 2.5vw, 2rem);
            font-weight: 800;
            color: var(--ps-text);
            margin: 0 0 0.5rem 0;
            letter-spacing: -0.02em;
        }}

        .ps-section-sub {{
            font-size: 0.98rem;
            color: var(--ps-muted);
            margin: 0 0 1.4rem 0;
            max-width: 660px;
            line-height: 1.6;
        }}

        .ps-feature-icon {{
            width: 42px;
            height: 42px;
            border-radius: 11px;
            background-color: #FDF2F4;
            color: var(--ps-red);
            display: inline-flex;
            align-items: center;
            justify-content: center;
            font-weight: 800;
            font-size: 1.1rem;
            margin-bottom: 0.85rem;
            border: 1px solid #F9D2DA;
        }}

        .ps-step-card {{
            background-color: var(--ps-bg);
            border: 1px solid var(--ps-border);
            border-radius: 16px;
            padding: 1.5rem;
            height: 100%;
            box-shadow: 0 2px 12px rgba(17, 19, 24, 0.035);
        }}

        .ps-step-num {{
            display: inline-block;
            font-size: 0.78rem;
            font-weight: 800;
            color: #FFFFFF;
            background-color: var(--ps-dark);
            padding: 0.25rem 0.65rem;
            border-radius: 8px;
            margin-bottom: 0.85rem;
            letter-spacing: 0.04em;
        }}

        .ps-dark-section {{
            background-color: var(--ps-dark);
            color: #FFFFFF;
            border-radius: 20px;
            padding: 2.35rem 2.25rem;
            margin: 1.5rem 0;
            border: 1px solid #262933;
        }}

        .ps-dark-pill {{
            background-color: rgba(255, 255, 255, 0.06);
            border: 1px solid rgba(255, 255, 255, 0.12);
            border-radius: 14px;
            padding: 1.15rem 1.2rem;
            height: 100%;
        }}

        .ps-auth-dark-panel {{
            background-color: var(--ps-dark);
            color: #FFFFFF;
            border-radius: 18px;
            padding: 2.15rem 2rem;
            border: 1px solid #262933;
            height: 100%;
        }}

        /* Page headers */
        .ps-page-title {{
            font-size: 1.7rem;
            font-weight: 800;
            color: var(--ps-text);
            margin: 0 0 0.25rem 0;
            letter-spacing: -0.02em;
        }}

        .ps-page-desc {{
            font-size: 0.95rem;
            color: var(--ps-muted);
            margin: 0 0 1.35rem 0;
        }}

        /* Badges */
        .ps-badge {{
            display: inline-flex;
            align-items: center;
            gap: 0.35rem;
            padding: 0.3rem 0.8rem;
            border-radius: 999px;
            font-size: 0.8rem;
            font-weight: 700;
            white-space: nowrap;
        }}

        .ps-badge-safe {{
            background-color: #EAF7F1;
            color: #126E4B;
            border: 1px solid #BCE5D3;
        }}

        .ps-badge-suspicious {{
            background-color: #FEF6E6;
            color: #A76B09;
            border: 1px solid #F7DA9C;
        }}

        .ps-badge-high {{
            background-color: #FDF0F3;
            color: #A50F2D;
            border: 1px solid #F5BFC9;
        }}

        /* Finding rows */
        .ps-finding {{
            background-color: var(--ps-bg-alt);
            border: 1px solid var(--ps-border);
            border-left: 4px solid var(--ps-dark);
            border-radius: 12px;
            padding: 0.9rem 1.05rem;
            margin-bottom: 0.65rem;
        }}

        .ps-finding-high {{
            border-left-color: var(--ps-red);
            background-color: #FFF8F9;
        }}

        .ps-finding-medium {{
            border-left-color: var(--ps-warning);
            background-color: #FFFCF4;
        }}

        .ps-finding-low {{
            border-left-color: var(--ps-dark);
        }}

        .ps-finding-safe {{
            border-left-color: var(--ps-success);
            background-color: #F4FBF7;
        }}

        .ps-mono-url {{
            font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
            font-size: 0.87rem;
            background-color: var(--ps-bg-alt);
            padding: 0.5rem 0.75rem;
            border-radius: 10px;
            border: 1px solid var(--ps-border);
            word-break: break-all;
            color: var(--ps-text);
        }}

        .ps-saas-footer {{
            margin-top: 2.5rem;
            padding: 1.75rem 0 0.5rem 0;
            border-top: 1px solid var(--ps-border);
            color: var(--ps-muted);
            font-size: 0.85rem;
            display: flex;
            flex-wrap: wrap;
            justify-content: space-between;
            align-items: center;
            gap: 1rem;
        }}

        .ps-footer-links {{
            display: flex;
            flex-wrap: wrap;
            gap: 1.25rem;
        }}

        .ps-footer-links a {{
            color: var(--ps-muted) !important;
            text-decoration: none !important;
            font-weight: 600;
        }}

        .ps-footer-links a:hover {{
            color: var(--ps-red) !important;
        }}

        /* Tabs styling */
        .stTabs [data-baseweb="tab-list"] {{
            gap: 0.5rem;
            flex-wrap: wrap;
        }}

        .stTabs [data-baseweb="tab"] {{
            border-radius: 10px;
            padding: 0.45rem 1rem;
            font-weight: 600;
        }}

        .stTabs [aria-selected="true"] {{
            color: var(--ps-red) !important;
        }}

        @media (max-width: 768px) {{
            .block-container {{
                padding-top: 1rem;
                padding-left: 1rem;
                padding-right: 1rem;
            }}
            .ps-dark-section, .ps-auth-dark-panel {{
                padding: 1.4rem 1.2rem;
            }}
            .ps-nav-links {{
                gap: 1rem;
                padding-bottom: 0.5rem;
            }}
        }}
        </style>
        """,
        unsafe_allow_html=True,
    )


def risk_badge_html(risk_label: str) -> str:
    """Return a styled HTML status pill for Safe, Suspicious, or High Risk."""
    if risk_label == "High Risk":
        cls = "ps-badge ps-badge-high"
    elif risk_label == "Suspicious":
        cls = "ps-badge ps-badge-suspicious"
    else:
        cls = "ps-badge ps-badge-safe"
    return f'<span class="{cls}">{escape(risk_label)}</span>'


def risk_color(risk_label: str) -> str:
    """Return the palette hex color corresponding to a risk category."""
    if risk_label == "High Risk":
        return PALETTE["primary"]
    if risk_label == "Suspicious":
        return PALETTE["warning"]
    return PALETTE["success"]


def render_page_header(title: str, description: str) -> None:
    """Render a consistent enterprise page title and subtitle."""
    st.markdown(
        f"""
        <div style="margin-bottom: 1.25rem;">
            <h1 class="ps-page-title">{escape(title)}</h1>
            <p class="ps-page-desc">{escape(description)}</p>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_kpi_card(label: str, value: str | int, subtitle: str, accent: str) -> None:
    """Render a crisp KPI metric card with subtle colored top accent."""
    st.markdown(
        f"""
        <div class="ps-kpi-card" style="border-top: 3px solid {escape(accent)};">
            <div class="ps-kpi-label">{escape(str(label))}</div>
            <div class="ps-kpi-value">{escape(str(value))}</div>
            <div class="ps-kpi-sub">{escape(str(subtitle))}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
