"""URL Scanner page with static validation, live threat scoring, and visual risk gauge."""

from __future__ import annotations

from html import escape

import plotly.graph_objects as go
import streamlit as st

from src.database import get_scan_by_id, insert_scan
from src.predictor import scan_url
from src.styles import PALETTE, render_page_header, risk_badge_html, risk_color


def _build_gauge_chart(risk_score: float, risk_label: str) -> go.Figure:
    """Create a crisp Red Contrast risk score gauge visualization."""
    accent = risk_color(risk_label)
    fig = go.Figure(
        go.Indicator(
            mode="gauge+number",
            value=risk_score,
            number={"suffix": " / 100", "font": {"size": 28, "color": PALETTE["text"]}},
            title={"text": "Phishing Risk Score", "font": {"size": 14, "color": PALETTE["secondary_text"]}},
            gauge={
                "axis": {"range": [0, 100], "tickwidth": 1, "tickcolor": "#D1D5DB"},
                "bar": {"color": accent, "thickness": 0.34},
                "bgcolor": "#F5F5F7",
                "borderwidth": 0,
                "steps": [
                    {"range": [0, 30], "color": "#EAF7F1"},
                    {"range": [30, 70], "color": "#FEF6E6"},
                    {"range": [70, 100], "color": "#FDF0F3"},
                ],
                "threshold": {
                    "line": {"color": PALETTE["dark_section"], "width": 2.5},
                    "thickness": 0.75,
                    "value": risk_score,
                },
            },
        )
    )
    fig.update_layout(
        height=245,
        margin=dict(t=35, b=10, l=25, r=25),
        paper_bgcolor="rgba(0,0,0,0)",
        font=dict(family="Plus Jakarta Sans, sans-serif", color=PALETTE["text"]),
    )
    return fig


def _verdict_banner_style(risk_label: str) -> tuple[str, str, str]:
    if risk_label == "High Risk":
        return ("#FDF0F3", "#D7193F", "#A50F2D")
    if risk_label == "Suspicious":
        return ("#FEF6E6", "#E5A126", "#9A6207")
    return ("#EAF7F1", "#16845B", "#126E4B")


def render_scanner_page() -> None:
    """Render the interactive URL scanner and immediate threat assessment view."""
    user = st.session_state["user"]
    user_id = int(user["id"])

    render_page_header(
        "URL Scanner",
        "Inspect any web link in full isolation without ever visiting or loading the destination.",
    )

    if "scanner_input_value" not in st.session_state:
        st.session_state["scanner_input_value"] = ""

    pending = st.session_state.pop("pending_scan_url", None)
    if pending:
        st.session_state["scanner_input_value"] = pending

    st.markdown(
        """
        <div class="ps-card-muted" style="padding:1.15rem 1.35rem; margin-bottom:0.85rem;">
            <div style="font-weight:700; font-size:1rem; color:#111318; margin-bottom:0.2rem;">
                Submit Web Address for Inspection
            </div>
            <div style="font-size:0.88rem; color:#6B7280;">
                Enter a full link (https://...) or domain path. Links are examined purely as text for your protection.
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # Sample quick-fill pills for testing
    ex_c1, ex_c2, ex_c3, ex_c4 = st.columns([1.2, 1.35, 1.35, 2.1])
    with ex_c1:
        if st.button("Sample: Safe Link", use_container_width=True, key="sample_safe_btn"):
            st.session_state["scanner_input_value"] = "https://en.wikipedia.org/wiki/Cybersecurity"
            st.rerun()
    with ex_c2:
        if st.button("Sample: Shortened Link", use_container_width=True, key="sample_susp_btn"):
            st.session_state["scanner_input_value"] = "http://bit.ly/account-update-check"
            st.rerun()
    with ex_c3:
        if st.button("Sample: High-Risk Link", use_container_width=True, key="sample_high_btn"):
            st.session_state["scanner_input_value"] = "http://192.168.1.45/paypal/login/verify.php"
            st.rerun()

    with st.form("url_scan_form", clear_on_submit=False):
        in_col, btn_col = st.columns([4.2, 1.2])
        with in_col:
            url_input = st.text_input(
                "Web Address (URL)",
                value=st.session_state["scanner_input_value"],
                placeholder="https://example.com/login",
                label_visibility="collapsed",
            )
        with btn_col:
            scan_clicked = st.form_submit_button("Scan URL", type="primary", use_container_width=True)

    if scan_clicked:
        st.session_state["scanner_input_value"] = url_input
        with st.spinner("Inspecting link structure safely..."):
            outcome = scan_url(url_input)
        if not outcome.is_valid or outcome.record is None or outcome.explanation is None:
            st.error(outcome.error_message)
        else:
            try:
                scan_id = insert_scan(user_id, outcome.record)
                st.session_state["latest_scan_id"] = scan_id
                st.session_state["selected_scan_id"] = scan_id
                st.session_state["latest_explanation"] = outcome.explanation
                st.success("Scan completed and saved to your history.")
            except Exception:
                st.error("Scan completed, but the record could not be saved right now.")

    latest_id = st.session_state.get("latest_scan_id")
    if latest_id is None:
        st.markdown(
            """
            <div class="ps-card" style="text-align:center; padding:2rem 1.25rem; margin-top:0.5rem;">
                <div style="font-weight:700; font-size:1rem; color:#111318; margin-bottom:0.3rem;">
                    Ready for Your First Inspection
                </div>
                <div style="font-size:0.9rem; color:#6B7280;">
                    Paste a link above or choose one of the quick test samples to inspect its risk profile.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        return

    record = get_scan_by_id(int(latest_id), user_id)
    if record is None:
        return

    bg_tint, border_col, title_col = _verdict_banner_style(record["risk_label"])
    st.markdown(
        f"""
        <div style="background:{bg_tint}; border:1px solid {border_col}; border-left:5px solid {border_col}; border-radius:14px; padding:1rem 1.25rem; margin:0.9rem 0 1rem 0; display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.75rem;">
            <div>
                <div style="font-size:0.75rem; font-weight:800; color:{title_col}; text-transform:uppercase; letter-spacing:0.05em;">Scan Verdict</div>
                <div style="font-size:1.15rem; font-weight:800; color:#111318;">{escape(record['risk_label'])} &mdash; Risk Score {record['risk_score']:.1f} / 100</div>
            </div>
            {risk_badge_html(record['risk_label'])}
        </div>
        """,
        unsafe_allow_html=True,
    )

    res_left, res_right = st.columns([1.25, 1.85])
    with res_left:
        st.markdown("<div class='ps-card'>", unsafe_allow_html=True)
        fig = _build_gauge_chart(float(record["risk_score"]), record["risk_label"])
        st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})
        st.markdown(
            f"<div style='text-align:center; margin-top:-0.5rem;'>{risk_badge_html(record['risk_label'])}</div>",
            unsafe_allow_html=True,
        )
        st.markdown("</div>", unsafe_allow_html=True)

    with res_right:
        st.markdown(
            f"""
            <div class="ps-card">
                <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.5rem; margin-bottom:0.65rem;">
                    <span style="font-size:1.08rem; font-weight:800; color:#111318;">Assessment Summary</span>
                    {risk_badge_html(record['risk_label'])}
                </div>
                <p style="font-size:0.94rem; color:#111318; line-height:1.55; margin:0 0 0.9rem 0;">
                    {escape(record['summary'])}
                </p>
                <div style="font-size:0.76rem; font-weight:700; color:#6B7280; text-transform:uppercase; margin-bottom:0.3rem;">
                    Inspected Web Address
                </div>
                <div class="ps-mono-url">{escape(record['normalized_url'])}</div>
                <div style="display:flex; flex-wrap:wrap; gap:1.4rem; margin-top:0.85rem; font-size:0.86rem; color:#6B7280;">
                    <div><strong style="color:#111318;">Host:</strong> {escape(record['domain'])}</div>
                    <div><strong style="color:#111318;">Scanned:</strong> {escape(record['scanned_at'])}</div>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        act_c1, act_c2 = st.columns(2)
        with act_c1:
            if st.button("Open Full Threat Analysis", type="primary", use_container_width=True, key="scan_to_analysis"):
                st.session_state["selected_scan_id"] = record["id"]
                st.session_state["current_page"] = "Threat Analysis"
                st.rerun()
        with act_c2:
            if st.button("View Scan History", use_container_width=True, key="scan_to_history"):
                st.session_state["current_page"] = "Scan History"
                st.rerun()

    # Understandable feature explanations
    exp_col1, exp_col2 = st.columns(2)
    explanation = st.session_state.get("latest_explanation")
    risk_factors = explanation.get("risk_factors", []) if explanation else []
    protective_factors = explanation.get("protective_factors", []) if explanation else []

    with exp_col1:
        st.markdown(
            "<div style='font-weight:700; font-size:1rem; color:#111318; margin:0.5rem 0;'>Key Findings</div>",
            unsafe_allow_html=True,
        )
        if risk_factors:
            for item in risk_factors:
                sev = item.get("severity", "Low").lower()
                cls = f"ps-finding ps-finding-{sev if sev in ('high', 'medium', 'low') else 'low'}"
                st.markdown(
                    f"""
                    <div class="{cls}">
                        <div style="font-weight:700; font-size:0.9rem; color:#111318;">{escape(item['title'])}</div>
                        <div style="font-size:0.85rem; color:#6B7280; margin-top:0.2rem;">{escape(item['detail'])}</div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
        else:
            for reason in record.get("reasons", []):
                st.markdown(
                    f"""
                    <div class="ps-finding ps-finding-safe">
                        <div style="font-size:0.88rem; color:#111318;">{escape(reason)}</div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

    with exp_col2:
        st.markdown(
            "<div style='font-weight:700; font-size:1rem; color:#111318; margin:0.5rem 0;'>Recommended Precautions</div>",
            unsafe_allow_html=True,
        )
        for rec in record.get("recommendations", []):
            st.markdown(
                f"""
                <div class="ps-finding">
                    <div style="font-size:0.87rem; color:#111318;">{escape(rec)}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )
        if protective_factors:
            with st.expander("Protective Signals Observed"):
                for pf in protective_factors:
                    st.markdown(f"- **{pf['title']}**: {pf['detail']}")
