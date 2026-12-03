"""Threat Analysis page with Red Contrast visual breakdown and safety guidance."""

from __future__ import annotations

from html import escape

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from src.database import get_scan_by_id, get_user_scans
from src.styles import PALETTE, render_page_header, risk_badge_html


def _indicator_card(title: str, flagged: bool, status_text: str, detail: str) -> None:
    border_color = PALETTE["primary"] if flagged else PALETTE["success"]
    pill_bg = "#FDF0F3" if flagged else "#EAF7F1"
    pill_fg = "#A50F2D" if flagged else "#126E4B"
    st.markdown(
        f"""
        <div class="ps-card" style="border-left: 4px solid {border_color}; padding: 0.95rem 1.05rem; margin-bottom:0.7rem;">
            <div style="display:flex; justify-content:space-between; align-items:center; gap:0.5rem; margin-bottom:0.3rem;">
                <span style="font-weight:700; font-size:0.9rem; color:#111318;">{escape(title)}</span>
                <span style="background:{pill_bg}; color:{pill_fg}; padding:0.18rem 0.6rem; border-radius:999px; font-size:0.75rem; font-weight:700;">
                    {escape(status_text)}
                </span>
            </div>
            <div style="font-size:0.82rem; color:#6B7280; line-height:1.45;">{escape(detail)}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_threat_analysis_page() -> None:
    """Render in-depth feature breakdown, suspicious pattern checks, and safety recommendations."""
    user = st.session_state["user"]
    user_id = int(user["id"])

    render_page_header(
        "Threat Analysis",
        "Examine detailed structural indicators, classification rationale, and tailored precautions.",
    )

    scans = get_user_scans(user_id, limit=200)
    if not scans:
        st.markdown(
            """
            <div class="ps-card-muted" style="text-align:center; padding:2.5rem 1.5rem;">
                <h3 style="margin:0 0 0.5rem 0; color:#111318; font-weight:800;">No Scans Available to Inspect</h3>
                <p style="margin:0; color:#6B7280; font-size:0.95rem;">
                    Analyze a web address in the URL Scanner first to view its detailed threat breakdown.
                </p>
            </div>
            """,
            unsafe_allow_html=True,
        )
        c1, c2, c3 = st.columns([2, 1.4, 2])
        with c2:
            if st.button("Go to URL Scanner", type="primary", use_container_width=True, key="ta_empty_btn"):
                st.session_state["current_page"] = "URL Scanner"
                st.rerun()
        return

    scan_ids = [int(s["id"]) for s in scans]
    labels_by_id = {
        int(s["id"]): f"#{s['id']} — {s['domain']} ({s['risk_label']}, {s['risk_score']:.1f}/100)"
        for s in scans
    }

    current_selected = st.session_state.get("selected_scan_id")
    if current_selected not in scan_ids:
        current_selected = scan_ids[0]
        st.session_state["selected_scan_id"] = current_selected

    sel_col, btn_col = st.columns([4, 1.25])
    with sel_col:
        chosen_id = st.selectbox(
            "Select Scan Record to Inspect",
            options=scan_ids,
            index=scan_ids.index(current_selected),
            format_func=lambda sid: labels_by_id.get(sid, f"Scan #{sid}"),
            key="threat_analysis_selector",
        )
        st.session_state["selected_scan_id"] = chosen_id
    with btn_col:
        st.markdown("<div style='height:1.72rem;'></div>", unsafe_allow_html=True)
        if st.button("Scan Another URL", use_container_width=True, key="ta_new_scan_btn"):
            st.session_state["current_page"] = "URL Scanner"
            st.rerun()

    record = get_scan_by_id(int(chosen_id), user_id)
    if record is None:
        st.warning("Selected scan record could not be found.")
        return

    features = record.get("features") or {}

    # High-contrast dark overview header card
    st.markdown(
        f"""
        <div class="ps-dark-section" style="margin:0.5rem 0 1.25rem 0; padding:1.5rem 1.65rem;">
            <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.75rem; margin-bottom:0.85rem;">
                <div>
                    <div style="font-size:0.74rem; font-weight:700; color:#FF8FA3; text-transform:uppercase; letter-spacing:0.05em;">Analyzed Target</div>
                    <div style="font-size:1.2rem; font-weight:800; color:#FFFFFF;">{escape(record['domain'])}</div>
                </div>
                <div style="display:flex; align-items:center; gap:0.85rem;">
                    <div style="text-align:right;">
                        <div style="font-size:0.74rem; color:#9CA3AF; font-weight:600;">Risk Score</div>
                        <div style="font-size:1.35rem; font-weight:800; color:#FFFFFF;">{record['risk_score']:.1f} / 100</div>
                    </div>
                    {risk_badge_html(record['risk_label'])}
                </div>
            </div>
            <div style="font-family:ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size:0.86rem; background:#1E2129; color:#E5E7EB; padding:0.55rem 0.75rem; border-radius:10px; border:1px solid #2D313D; word-break:break-all;">
                {escape(record['normalized_url'])}
            </div>
            <p style="margin:0.85rem 0 0 0; font-size:0.93rem; color:#D1D5DB; line-height:1.55;">
                {escape(record['summary'])}
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # Suspicious pattern indicators grid
    st.markdown(
        "<h3 style='font-size:1.08rem; font-weight:800; color:#111318; margin:0.5rem 0 0.65rem 0;'>Suspicious Pattern Indicators</h3>",
        unsafe_allow_html=True,
    )

    ind_c1, ind_c2 = st.columns(2)
    with ind_c1:
        is_https = bool(features.get("is_https", 0))
        _indicator_card(
            "Encrypted Transport (HTTPS)",
            flagged=not is_https,
            status_text="HTTPS Present" if is_https else "Missing HTTPS",
            detail="HTTPS encrypts browser traffic, though deceptive websites can still use certificates."
            if is_https
            else "Link lacks HTTPS encryption, increasing exposure if credentials are submitted.",
        )

        uses_ip = bool(features.get("uses_ip_address", 0))
        _indicator_card(
            "Numeric IP Host Check",
            flagged=uses_ip,
            status_text="IP Detected" if uses_ip else "Named Domain",
            detail="Uses a direct IP address instead of a domain name—a strong phishing indicator."
            if uses_ip
            else "Uses a standard hostname instead of a raw numeric IP address.",
        )

        is_shortener = bool(features.get("is_url_shortener", 0))
        _indicator_card(
            "Link Shortener Check",
            flagged=is_shortener,
            status_text="Shortener Used" if is_shortener else "Direct Destination",
            detail="Destination is masked behind a known link-shortening service."
            if is_shortener
            else "Link does not use a known third-party URL shortener.",
        )

        has_symbols = bool(features.get("has_suspicious_symbols", 0))
        _indicator_card(
            "Obfuscation & Redirect Symbols",
            flagged=has_symbols,
            status_text="Flagged" if has_symbols else "Clear",
            detail="Contains '@', extra '//' path redirects, or encoded character sequences."
            if has_symbols
            else "No '@', unusual redirect slashes, or excessive encoding symbols found.",
        )

    with ind_c2:
        kw_count = int(features.get("suspicious_keyword_count", 0))
        kws = ", ".join(features.get("matched_keywords") or [])
        _indicator_card(
            "Credential & Action Lure Keywords",
            flagged=kw_count > 0,
            status_text=f"{kw_count} Detected" if kw_count > 0 else "None Found",
            detail=f"Matched terms: {kws}" if kw_count > 0 else "No common urgent or login-lure terms detected.",
        )

        brand_flag = bool(features.get("brand_in_subdomain_or_path", 0))
        brands = ", ".join(features.get("matched_brands") or [])
        _indicator_card(
            "Brand Impersonation Pattern",
            flagged=brand_flag,
            status_text="Brand in Path/Subdomain" if brand_flag else "Clear",
            detail=f"Recognizable brand term outside primary domain ({brands})."
            if brand_flag
            else "No major brand names embedded inside subdomains or path parameters.",
        )

        subdomains = int(features.get("num_subdomains", 0))
        _indicator_card(
            "Subdomain Depth",
            flagged=subdomains >= 3,
            status_text=f"{subdomains} Subdomain(s)",
            detail="Deep subdomain chains are often used to mimic trusted login portals."
            if subdomains >= 3
            else "Subdomain nesting depth falls within normal range.",
        )

        punycode = bool(features.get("has_punycode", 0))
        _indicator_card(
            "Look-Alike Domain Encoding",
            flagged=punycode,
            status_text="Encoded Domain" if punycode else "Standard ASCII",
            detail="Contains internationalized 'xn--' encoding, sometimes used for look-alike spoofing."
            if punycode
            else "Standard domain characters without internationalized encoding.",
        )

    # Structural metrics chart + table
    st.markdown("<div style='height:0.5rem;'></div>", unsafe_allow_html=True)
    viz_col, tbl_col = st.columns([1.2, 1.0])

    with viz_col:
        st.markdown(
            "<div class='ps-card'><div style='font-weight:700; font-size:1rem; color:#111318; margin-bottom:0.4rem;'>Structural Link Profile</div>",
            unsafe_allow_html=True,
        )
        metric_labels = [
            "URL Length",
            "Domain Length",
            "Path Length",
            "Query Length",
            "Special Characters",
            "Digits",
        ]
        metric_vals = [
            int(features.get("url_length", 0)),
            int(features.get("domain_length", 0)),
            int(features.get("path_length", 0)),
            int(features.get("query_length", 0)),
            int(features.get("special_char_count", 0)),
            int(features.get("digit_count", 0)),
        ]
        fig = go.Figure(
            data=[
                go.Bar(
                    x=metric_vals,
                    y=metric_labels,
                    orientation="h",
                    marker_color=PALETTE["primary"],
                    text=metric_vals,
                    textposition="auto",
                )
            ]
        )
        fig.update_layout(
            height=290,
            margin=dict(t=10, b=10, l=10, r=15),
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            xaxis=dict(title="Count / Length", gridcolor="#E5E7EB"),
            yaxis=dict(autorange="reversed"),
            font=dict(color=PALETTE["text"], family="Plus Jakarta Sans, sans-serif"),
        )
        st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})
        st.markdown("</div>", unsafe_allow_html=True)

    with tbl_col:
        st.markdown(
            "<div class='ps-card'><div style='font-weight:700; font-size:1rem; color:#111318; margin-bottom:0.4rem;'>Extracted Signal Breakdown</div>",
            unsafe_allow_html=True,
        )
        rows = [
            ("Total URL Length", f"{int(features.get('url_length', 0))} chars"),
            ("Domain Length", f"{int(features.get('domain_length', 0))} chars"),
            ("Subdomain Levels", str(int(features.get("num_subdomains", 0)))),
            ("Path Segments", str(int(features.get("path_depth", 0)))),
            ("Dots (.)", str(int(features.get("dot_count", 0)))),
            ("Hyphens (-) Total / Domain", f"{int(features.get('hyphen_count', 0))} / {int(features.get('domain_hyphen_count', 0))}"),
            ("Slashes (/) & Underscores (_)", f"{int(features.get('slash_count', 0))} / {int(features.get('underscore_count', 0))}"),
            ("Query Tokens (? / = / &)", f"{int(features.get('question_count', 0))} / {int(features.get('equal_count', 0))} / {int(features.get('ampersand_count', 0))}"),
            ("Encoded (%) & '@' Symbols", f"{int(features.get('percent_count', 0))} / {int(features.get('at_count', 0))}"),
            ("Digit Share", f"{float(features.get('digit_ratio', 0.0)) * 100:.1f}%"),
        ]
        df_metrics = pd.DataFrame(rows, columns=["Indicator", "Observed Value"])
        st.dataframe(df_metrics, hide_index=True, use_container_width=True, height=290)
        st.markdown("</div>", unsafe_allow_html=True)

    # Reasons and recommendations
    r_col, rec_col = st.columns(2)
    with r_col:
        st.markdown(
            "<div style='font-weight:700; font-size:1.02rem; color:#111318; margin:0.5rem 0;'>Reasons for Classification</div>",
            unsafe_allow_html=True,
        )
        for reason in record.get("reasons", []):
            st.markdown(
                f"""
                <div class="ps-finding">
                    <div style="font-size:0.88rem; color:#111318;">{escape(reason)}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

    with rec_col:
        st.markdown(
            "<div style='font-weight:700; font-size:1.02rem; color:#111318; margin:0.5rem 0;'>Safety Recommendations</div>",
            unsafe_allow_html=True,
        )
        for rec in record.get("recommendations", []):
            st.markdown(
                f"""
                <div class="ps-finding ps-finding-safe">
                    <div style="font-size:0.88rem; color:#111318;">{escape(rec)}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )
