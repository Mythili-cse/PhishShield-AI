"""Scan History page with Red Contrast layout, search, filters, CSV export, and clear."""

from __future__ import annotations

from html import escape

import pandas as pd
import streamlit as st

from src.database import clear_user_history, get_user_scans
from src.styles import render_page_header, risk_badge_html


def scans_to_csv_bytes(scans: list[dict]) -> bytes:
    """Convert scan records to UTF-8 CSV bytes for safe download."""
    export_rows = [
        {
            "Scan ID": item["id"],
            "Scanned At": item["scanned_at"],
            "Domain": item["domain"],
            "Normalized URL": item["normalized_url"],
            "Risk Classification": item["risk_label"],
            "Risk Score (0-100)": item["risk_score"],
            "Summary": item["summary"],
        }
        for item in scans
    ]
    df = pd.DataFrame(export_rows)
    return df.to_csv(index=False).encode("utf-8")


def render_history_page() -> None:
    """Render searchable, filterable scan archive with CSV export and history clearing."""
    user = st.session_state["user"]
    user_id = int(user["id"])

    render_page_header(
        "Scan History",
        "Search previous link inspections, filter by threat severity, export CSV reports, or clear records.",
    )

    # Filter bar
    f1, f2, f3 = st.columns([2.6, 1.3, 1.2])
    with f1:
        search_query = st.text_input(
            "Search by domain or URL",
            placeholder="Filter by domain or keyword...",
            key="history_search_input",
        )
    with f2:
        risk_filter = st.selectbox(
            "Risk Classification",
            options=["All", "Safe", "Suspicious", "High Risk"],
            key="history_risk_filter",
        )
    with f3:
        sort_order = st.selectbox(
            "Sort Order",
            options=["Newest First", "Highest Risk First", "Lowest Risk First"],
            key="history_sort_select",
        )

    records = get_user_scans(
        user_id=user_id,
        search_query=search_query,
        risk_filter=risk_filter,
        limit=500,
    )

    if sort_order == "Highest Risk First":
        records = sorted(records, key=lambda x: (-float(x["risk_score"]), -int(x["id"])))
    elif sort_order == "Lowest Risk First":
        records = sorted(records, key=lambda x: (float(x["risk_score"]), -int(x["id"])))

    # Action bar: count, CSV export, New Scan
    act1, act2, act3 = st.columns([2.2, 1.4, 1.4])
    with act1:
        st.markdown(
            f"<div style='padding-top:0.5rem; font-size:0.92rem; color:#6B7280;'>Showing <strong style='color:#111318;'>{len(records)}</strong> matching record(s)</div>",
            unsafe_allow_html=True,
        )
    with act2:
        if records:
            st.download_button(
                label="Export CSV",
                data=scans_to_csv_bytes(records),
                file_name="phishshield_scan_history.csv",
                mime="text/csv",
                use_container_width=True,
                key="history_export_csv",
            )
    with act3:
        if st.button("Scan New URL", type="primary", use_container_width=True, key="history_new_scan"):
            st.session_state["current_page"] = "URL Scanner"
            st.rerun()

    st.markdown("<div style='height:0.5rem;'></div>", unsafe_allow_html=True)

    if not records:
        st.markdown(
            """
            <div class="ps-card-muted" style="text-align:center; padding:2.1rem 1.25rem;">
                <div style="font-weight:700; font-size:1.05rem; color:#111318; margin-bottom:0.35rem;">
                    No Matching Scan Records
                </div>
                <div style="font-size:0.9rem; color:#6B7280;">
                    Try adjusting your search or filter criteria, or run a new URL scan.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    else:
        for item in records:
            with st.container():
                c1, c2, c3, c4 = st.columns([3.5, 1.1, 1.3, 1.1])
                with c1:
                    st.markdown(
                        f"""
                        <div style="padding:0.35rem 0;">
                            <div style="font-weight:700; font-size:0.94rem; color:#111318;">
                                #{item['id']} &middot; {escape(item['domain'])}
                            </div>
                            <div style="font-size:0.81rem; color:#6B7280; word-break:break-all;">
                                {escape(item['normalized_url'][:110])}
                            </div>
                        </div>
                        """,
                        unsafe_allow_html=True,
                    )
                with c2:
                    st.markdown(
                        f"<div style='padding-top:0.55rem;'>{risk_badge_html(item['risk_label'])}</div>",
                        unsafe_allow_html=True,
                    )
                with c3:
                    st.markdown(
                        f"""
                        <div style="padding:0.35rem 0;">
                            <div style="font-weight:700; color:#111318; font-size:0.9rem;">{item['risk_score']:.1f} / 100</div>
                            <div style="font-size:0.78rem; color:#6B7280;">{escape(item['scanned_at'])}</div>
                        </div>
                        """,
                        unsafe_allow_html=True,
                    )
                with c4:
                    st.markdown("<div style='padding-top:0.3rem;'>", unsafe_allow_html=True)
                    if st.button("View Report", key=f"hist_view_{item['id']}", use_container_width=True):
                        st.session_state["selected_scan_id"] = item["id"]
                        st.session_state["current_page"] = "Threat Analysis"
                        st.rerun()
                    st.markdown("</div>", unsafe_allow_html=True)

                with st.expander(f"Quick summary for #{item['id']}"):
                    st.write(item["summary"])
                    if item.get("reasons"):
                        st.markdown("**Key Findings:**")
                        for r in item["reasons"]:
                            st.markdown(f"- {r}")

                st.markdown("<hr style='margin:0.2rem 0; border-color:#E5E7EB; opacity:0.7;' />", unsafe_allow_html=True)

    # Clear history with explicit confirmation
    all_user_records = get_user_scans(user_id=user_id, limit=1)
    if all_user_records:
        st.markdown("<div style='height:1.25rem;'></div>", unsafe_allow_html=True)
        with st.expander("Manage & Clear Scan History"):
            st.warning(
                "Clearing your scan history permanently removes all saved link assessments from your account."
            )
            confirm_clear = st.checkbox(
                "I understand this will permanently delete my saved scan records.",
                key="confirm_clear_history_cb",
            )
            if st.button(
                "Clear All History",
                type="secondary",
                disabled=not confirm_clear,
                key="clear_history_btn",
            ):
                deleted = clear_user_history(user_id)
                st.session_state.pop("latest_scan_id", None)
                st.session_state.pop("selected_scan_id", None)
                st.session_state.pop("latest_explanation", None)
                st.success(f"Removed {deleted} scan record(s) from your history.")
                st.rerun()
