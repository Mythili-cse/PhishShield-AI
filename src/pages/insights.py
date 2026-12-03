"""Security Insights educational awareness page in Red Contrast style."""

from __future__ import annotations

import streamlit as st

from src.styles import render_page_header


def render_insights_page() -> None:
    """Render phishing awareness guidance, warning signs, safe browsing habits, and examples."""
    render_page_header(
        "Security Insights",
        "Learn how deceptive links are constructed, spot phishing tactics early, and build safer browsing habits.",
    )

    tab_signs, tab_practices, tab_examples, tab_check = st.tabs(
        [
            "Phishing Warning Signs",
            "Safe Browsing Practices",
            "Educational Examples",
            "Spot-the-Phish Self-Check",
        ]
    )

    with tab_signs:
        c1, c2 = st.columns(2)
        with c1:
            st.markdown(
                """
                <div class="ps-card" style="border-left:4px solid #D7193F;">
                    <h4 style="margin:0 0 0.4rem 0; color:#111318;">1. Look-Alike &amp; Misspelled Domains</h4>
                    <p style="margin:0; color:#6B7280; font-size:0.9rem; line-height:1.55;">
                        Attackers register domains that swap characters (such as <code>rn</code> for <code>m</code>
                        or <code>0</code> for <code>o</code>), add extra hyphens, or use internationalized
                        domain encodings to impersonate well-known brands.
                    </p>
                </div>
                <div class="ps-card" style="border-left:4px solid #E5A126;">
                    <h4 style="margin:0 0 0.4rem 0; color:#111318;">2. Deep Subdomain Deception</h4>
                    <p style="margin:0; color:#6B7280; font-size:0.9rem; line-height:1.55;">
                        A link such as <code>login.bank-brand.example-host.com</code> belongs to
                        <code>example-host.com</code>, not the trusted bank. Always read the domain
                        immediately before the first single slash.
                    </p>
                </div>
                <div class="ps-card" style="border-left:4px solid #15171C;">
                    <h4 style="margin:0 0 0.4rem 0; color:#111318;">3. Raw IP Addresses &amp; Unusual Ports</h4>
                    <p style="margin:0; color:#6B7280; font-size:0.9rem; line-height:1.55;">
                        Legitimate organizations rarely ask customers to sign in through a numeric
                        IP address or non-standard port number. Treat numeric host links as high risk.
                    </p>
                </div>
                """,
                unsafe_allow_html=True,
            )
        with c2:
            st.markdown(
                """
                <div class="ps-card" style="border-left:4px solid #D7193F;">
                    <h4 style="margin:0 0 0.4rem 0; color:#111318;">4. Masked Redirects &amp; Link Shorteners</h4>
                    <p style="margin:0; color:#6B7280; font-size:0.9rem; line-height:1.55;">
                        Embedded <code>@</code> symbols, extra <code>//</code> sequences inside paths,
                        and shortened links hide the true destination website until after a click occurs.
                    </p>
                </div>
                <div class="ps-card" style="border-left:4px solid #E5A126;">
                    <h4 style="margin:0 0 0.4rem 0; color:#111318;">5. Urgent Account &amp; Payment Lures</h4>
                    <p style="margin:0; color:#6B7280; font-size:0.9rem; line-height:1.55;">
                        Phishing links frequently pack terms like <code>verify</code>, <code>suspend</code>,
                        <code>urgent</code>, or <code>password-update</code> into the address to pressure
                        quick action without verification.
                    </p>
                </div>
                <div class="ps-card" style="border-left:4px solid #16845B;">
                    <h4 style="margin:0 0 0.4rem 0; color:#111318;">6. HTTPS Does Not Guarantee Trust</h4>
                    <p style="margin:0; color:#6B7280; font-size:0.9rem; line-height:1.55;">
                        The browser padlock only means traffic between your device and the server is encrypted.
                        Phishing sites routinely enable HTTPS—always verify the exact domain owner.
                    </p>
                </div>
                """,
                unsafe_allow_html=True,
            )

    with tab_practices:
        st.markdown(
            """
            <div class="ps-card">
                <h4 style="margin:0 0 0.75rem 0; color:#111318;">Everyday Browsing Safeguards</h4>
                <ul style="margin:0; padding-left:1.25rem; color:#111318; line-height:1.85; font-size:0.94rem;">
                    <li><strong>Use trusted bookmarks for sensitive accounts:</strong> Open banking, email, and workplace portals directly from saved bookmarks rather than email or SMS links.</li>
                    <li><strong>Inspect links before clicking:</strong> Hover over buttons or inspect link text with PhishShield AI whenever a message requests sign-in or payment confirmation.</li>
                    <li><strong>Enable Multi-Factor Authentication (MFA):</strong> Hardware keys or authenticator apps block most automated account takeovers even if a password is exposed.</li>
                    <li><strong>Verify out-of-band:</strong> When an urgent request arrives from a colleague, vendor, or bank, confirm via an official phone number or known internal chat channel.</li>
                    <li><strong>Use a password manager:</strong> Password managers will not autofill saved credentials on look-alike phishing domains.</li>
                </ul>
            </div>
            """,
            unsafe_allow_html=True,
        )

        if st.button("Open URL Scanner to Test a Link", type="primary", key="insights_to_scanner"):
            st.session_state["current_page"] = "URL Scanner"
            st.rerun()

    with tab_examples:
        st.info(
            "Examples below are safely defanged (non-clickable) for educational study."
        )
        examples = [
            {
                "label": "Safe Pattern — Official Portal",
                "color": "#16845B",
                "sample": "hxxps://accounts[.]examplebank[.]com/signin",
                "explanation": "Short, clean hierarchy where the primary domain directly before '/signin' belongs to the expected organization.",
            },
            {
                "label": "Suspicious Pattern — Shortened Destination",
                "color": "#E5A126",
                "sample": "hxxp://bit[.]ly/urgent-billing-review",
                "explanation": "The real destination domain is hidden behind a link shortener and pairs an urgent billing cue with unencrypted HTTP.",
            },
            {
                "label": "High-Risk Pattern — Brand Subdomain + Look-Alike Extension",
                "color": "#D7193F",
                "sample": "hxxp://secure-login[.]paypal-verify-support[.]example-tk[.]invalid/auth/confirm",
                "explanation": "Combines multiple hyphens, deceptive brand keywords in a subdomain, an unencrypted link, and a disposable domain extension.",
            },
        ]
        for ex in examples:
            st.markdown(
                f"""
                <div class="ps-card" style="border-left:4px solid {ex['color']};">
                    <div style="font-weight:700; font-size:1rem; color:#111318; margin-bottom:0.4rem;">{ex['label']}</div>
                    <div class="ps-mono-url" style="margin-bottom:0.55rem;">{ex['sample']}</div>
                    <div style="font-size:0.9rem; color:#6B7280; line-height:1.55;">{ex['explanation']}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

    with tab_check:
        st.markdown(
            "<div class='ps-card-muted'><div style='font-weight:700; font-size:1rem; color:#111318;'>Test Your Phishing Awareness</div>"
            "<div style='font-size:0.9rem; color:#6B7280;'>Review each defanged address and select whether it looks trustworthy or deceptive.</div></div>",
            unsafe_allow_html=True,
        )
        with st.form("insights_quiz_form"):
            q1 = st.radio(
                "1. hxxps://login[.]microsoft-security-check[.]support-portal[.]invalid/verify",
                ["Legitimate Microsoft portal", "Deceptive phishing link"],
                index=None,
            )
            q2 = st.radio(
                "2. hxxp://198[.]51[.]100[.]24/webmail/auth/password-reset",
                ["Safe internal login", "High-risk suspicious link"],
                index=None,
            )
            q3 = st.radio(
                "3. hxxps://docs[.]example-cloud[.]org/guides/security/index.html",
                ["Standard legitimate documentation link", "Phishing lure"],
                index=None,
            )
            submitted = st.form_submit_button("Check Answers", type="primary")

        if submitted:
            score = 0
            if q1 == "Deceptive phishing link":
                score += 1
            if q2 == "High-risk suspicious link":
                score += 1
            if q3 == "Standard legitimate documentation link":
                score += 1

            st.success(f"Self-Check Score: {score} / 3")
            st.markdown(
                "- **1:** Phishing — `microsoft-security-check` is only a subdomain of `support-portal.invalid`.\n"
                "- **2:** High Risk — Uses a raw IP address and unencrypted HTTP for a password reset.\n"
                "- **3:** Legitimate — Clean domain ownership (`example-cloud.org`) with standard path structure."
            )
