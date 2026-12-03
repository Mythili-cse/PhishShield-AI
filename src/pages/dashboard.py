"""Security Dashboard page with Red Contrast KPIs, Plotly charts, and recent activity."""

from __future__ import annotations

from html import escape

import plotly.graph_objects as go
import streamlit as st

from src.database import get_user_dashboard_stats, get_user_scans
from src.styles import (
    PALETTE,
    render_kpi_card,
    render_page_header,
    risk_badge_html,
    risk_color,
)


def render_dashboard_page() -> None:
    """Render user-scoped security metrics, risk distribution charts, and recent scans."""
    user = st.session_state["user"]
    user_id = int(user["id"])

    head_l, head_r = st.columns([4, 1.35])
    with head_l:
        render_page_header(
            "Security Dashboard",
            "Real-time overview of inspected web links, threat ratios, and recent activity.",
        )
    with head_r:
        st.markdown("<div style='height:0.35rem;'></div>", unsafe_allow_html=True)
        if st.button("Scan New URL", type="primary", use_container_width=True, key="dash_new_scan"):
            st.session_state["current_page"] = "URL Scanner"
            st.rerun()

    stats = get_user_dashboard_stats(user_id)
    scans = get_user_scans(user_id, limit=100)

    k1, k2, k3, k4 = st.columns(4)
    with k1:
        render_kpi_card(
            "Total URLs Scanned",
            stats["total_scans"],
            "Cumulative links inspected",
            PALETTE["primary"],
        )
    with k2:
        render_kpi_card(
            "Safe URLs",
            stats["safe_count"],
            "Low risk indicators",
            PALETTE["success"],
        )
    with k3:
        render_kpi_card(
            "Suspicious URLs",
            stats["suspicious_count"],
            "Warrants verification",
            PALETTE["warning"],
        )
    with k4:
        render_kpi_card(
            "High-Risk URLs",
            stats["high_risk_count"],
            "Likely phishing threat",
            PALETTE["dark_red"],
        )

    st.markdown("<div style='height: 1.15rem;'></div>", unsafe_allow_html=True)

    if stats["total_scans"] == 0:
        st.markdown(
            """
            <div class="ps-card-muted" style="text-align:center; padding:2.6rem 1.5rem;">
                <h3 style="margin:0 0 0.5rem 0; color:#111318; font-weight:800;">No Scans Recorded Yet</h3>
                <p style="margin:0 0 1.25rem 0; color:#6B7280; font-size:0.95rem;">
                    Run your first URL check to unlock live threat charts and recent scan tracking.
                </p>
            </div>
            """,
            unsafe_allow_html=True,
        )
        c_left, c_mid, c_right = st.columns([2, 1.4, 2])
        with c_mid:
            if st.button("Scan Your First URL", type="primary", use_container_width=True, key="dash_empty_cta"):
                st.session_state["current_page"] = "URL Scanner"
                st.rerun()
        return

    chart_col1, chart_col2 = st.columns([1.05, 1.35])

    with chart_col1:
        st.markdown(
            "<div class='ps-card'><div style='font-weight:700; font-size:1rem; color:#111318; margin-bottom:0.4rem;'>Threat Distribution</div>",
            unsafe_allow_html=True,
        )
        labels = ["Safe", "Suspicious", "High Risk"]
        values = [stats["safe_count"], stats["suspicious_count"], stats["high_risk_count"]]
        colors = [PALETTE["success"], PALETTE["warning"], PALETTE["primary"]]

        fig_donut = go.Figure(
            data=[
                go.Pie(
                    labels=labels,
                    values=values,
                    hole=0.60,
                    marker=dict(colors=colors, line=dict(color="#FFFFFF", width=2.5)),
                    textinfo="label+percent",
                    hovertemplate="%{label}: %{value} scans (%{percent})<extra></extra>",
                )
            ]
        )
        fig_donut.update_layout(
            margin=dict(t=10, b=10, l=10, r=10),
            height=300,
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font=dict(color=PALETTE["text"], family="Plus Jakarta Sans, sans-serif"),
            showlegend=True,
            legend=dict(orientation="h", yanchor="bottom", y=-0.12, xanchor="center", x=0.5),
        )
        st.plotly_chart(fig_donut, use_container_width=True, config={"displayModeBar": False})
        st.markdown("</div>", unsafe_allow_html=True)

    with chart_col2:
        st.markdown(
            "<div class='ps-card'><div style='font-weight:700; font-size:1rem; color:#111318; margin-bottom:0.4rem;'>Recent Scan Risk Scores</div>",
            unsafe_allow_html=True,
        )
        recent_for_chart = list(reversed(scans[:15]))
        x_labels = [
            f"#{item['id']} {item['domain'][:18]}" for item in recent_for_chart
        ]
        y_scores = [float(item["risk_score"]) for item in recent_for_chart]
        bar_colors = [risk_color(item["risk_label"]) for item in recent_for_chart]

        fig_bar = go.Figure(
            data=[
                go.Bar(
                    x=x_labels,
                    y=y_scores,
                    marker_color=bar_colors,
                    hovertemplate="<b>%{x}</b><br>Risk Score: %{y:.1f}/100<extra></extra>",
                )
            ]
        )
        fig_bar.add_hline(y=30, line_dash="dot", line_color=PALETTE["warning"], opacity=0.75)
        fig_bar.add_hline(y=70, line_dash="dot", line_color=PALETTE["primary"], opacity=0.75)
        fig_bar.update_layout(
            margin=dict(t=10, b=30, l=25, r=10),
            height=300,
            yaxis=dict(range=[0, 105], title="Risk Score", gridcolor="#E5E7EB"),
            xaxis=dict(title="", tickangle=-25),
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font=dict(color=PALETTE["text"], family="Plus Jakarta Sans, sans-serif"),
        )
        st.plotly_chart(fig_bar, use_container_width=True, config={"displayModeBar": False})
        st.markdown("</div>", unsafe_allow_html=True)

    # Recent scan activity list
    st.markdown(
        "<div style='font-weight:800; font-size:1.1rem; color:#111318; margin:0.75rem 0 0.65rem 0;'>Recent Scan Activity</div>",
        unsafe_allow_html=True,
    )

    for item in scans[:8]:
        row_col1, row_col2, row_col3, row_col4 = st.columns([3.4, 1.1, 1.3, 1.0])
        with row_col1:
            st.markdown(
                f"""
                <div style="padding:0.45rem 0;">
                    <div style="font-weight:700; color:#111318; font-size:0.93rem;">{escape(item['domain'] or 'Unknown Domain')}</div>
                    <div style="font-size:0.8rem; color:#6B7280; word-break:break-all;">{escape(item['normalized_url'][:95])}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )
        with row_col2:
            st.markdown(
                f"<div style='padding-top:0.55rem;'>{risk_badge_html(item['risk_label'])}</div>",
                unsafe_allow_html=True,
            )
        with row_col3:
            st.markdown(
                f"""
                <div style="padding:0.45rem 0;">
                    <div style="font-weight:700; color:#111318; font-size:0.9rem;">{item['risk_score']:.1f} / 100</div>
                    <div style="font-size:0.78rem; color:#6B7280;">{escape(item['scanned_at'])}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )
        with row_col4:
            st.markdown("<div style='padding-top:0.35rem;'>", unsafe_allow_html=True)
            if st.button("Inspect", key=f"dash_inspect_{item['id']}", use_container_width=True):
                st.session_state["selected_scan_id"] = item["id"]
                st.session_state["current_page"] = "Threat Analysis"
                st.rerun()
            st.markdown("</div>", unsafe_allow_html=True)
        st.markdown("<hr style='margin:0.25rem 0; border-color:#E5E7EB; opacity:0.7;' />", unsafe_allow_html=True)
