"""Human-understandable threat explanations and safety guidance."""

from __future__ import annotations

from typing import Any


def classify_risk(phishing_probability: float) -> tuple[str, float]:
    """Map predicted phishing probability [0, 1] to risk label and 0-100 score."""
    bounded = max(0.0, min(1.0, float(phishing_probability)))
    risk_score = round(bounded * 100.0, 1)
    if bounded >= 0.70:
        return "High Risk", risk_score
    if bounded >= 0.30:
        return "Suspicious", risk_score
    return "Safe", risk_score


def build_threat_explanation(
    features: dict[str, Any],
    phishing_probability: float,
    scheme_assumed: bool = False,
) -> dict[str, Any]:
    """Build structured, plain-language reasons, indicators, and safety advice."""
    risk_label, risk_score = classify_risk(phishing_probability)

    risk_factors: list[dict[str, str]] = []
    protective_factors: list[dict[str, str]] = []

    if features.get("uses_ip_address"):
        risk_factors.append(
            {
                "title": "Direct IP Address Used",
                "severity": "High",
                "detail": "The link points directly to a numeric network address instead of a recognizable domain name.",
            }
        )
    else:
        protective_factors.append(
            {
                "title": "Standard Domain Format",
                "detail": "The address uses a named domain rather than a raw numeric IP address.",
            }
        )

    if features.get("has_at_symbol"):
        risk_factors.append(
            {
                "title": "Embedded '@' Redirect Symbol",
                "severity": "High",
                "detail": "Contains an '@' symbol, which browsers can interpret in ways that disguise the true destination.",
            }
        )

    if features.get("has_punycode"):
        risk_factors.append(
            {
                "title": "Look-Alike Encoded Domain",
                "severity": "High",
                "detail": "Uses encoded international domain characters ('xn--'), sometimes used to mimic trusted brand names.",
            }
        )

    if features.get("is_url_shortener"):
        risk_factors.append(
            {
                "title": "Shortened Destination Link",
                "severity": "Medium",
                "detail": "Uses a link-shortening service that conceals the final destination website before you click.",
            }
        )

    if not features.get("is_https"):
        detail = (
            "No web protocol was entered, so unencrypted HTTP was assumed for inspection."
            if scheme_assumed
            else "The link uses unencrypted HTTP rather than HTTPS, leaving submitted data unprotected."
        )
        risk_factors.append(
            {
                "title": "Unencrypted Connection (No HTTPS)",
                "severity": "Medium",
                "detail": detail,
            }
        )
    else:
        protective_factors.append(
            {
                "title": "HTTPS Encryption Indicator",
                "detail": "The link specifies HTTPS, though attackers can also obtain certificates on deceptive sites.",
            }
        )

    matched_keywords = features.get("_matched_keywords") or []
    if matched_keywords:
        preview = ", ".join(matched_keywords[:5])
        risk_factors.append(
            {
                "title": "Sensitive Action Keywords Detected",
                "severity": "Medium" if len(matched_keywords) == 1 else "High",
                "detail": f"Includes terms frequently used in credential-harvesting lures ({preview}).",
            }
        )
    else:
        protective_factors.append(
            {
                "title": "No Common Lure Keywords",
                "detail": "No typical account-verification, password, or urgent-action keywords appear in the link.",
            }
        )

    matched_brands = features.get("_matched_brands") or []
    if matched_brands:
        brand_preview = ", ".join(matched_brands[:4])
        risk_factors.append(
            {
                "title": "Brand Reference in Subdomain or Path",
                "severity": "High",
                "detail": f"Contains recognizable brand terms ({brand_preview}) outside the main domain, a common impersonation pattern.",
            }
        )

    subdomains = int(features.get("num_subdomains", 0))
    if subdomains >= 3:
        risk_factors.append(
            {
                "title": "Deep Subdomain Nesting",
                "severity": "Medium",
                "detail": f"Contains {subdomains} subdomain levels, a common tactic to make fake links resemble trusted brands.",
            }
        )

    domain_hyphens = int(features.get("domain_hyphen_count", 0))
    if domain_hyphens >= 2:
        risk_factors.append(
            {
                "title": "Multiple Hyphens in Domain",
                "severity": "Medium",
                "detail": f"The domain includes {domain_hyphens} hyphens, often used to fabricate look-alike brand addresses.",
            }
        )

    if features.get("has_double_slash_path"):
        risk_factors.append(
            {
                "title": "Unusual Path Redirect Pattern",
                "severity": "Medium",
                "detail": "Contains extra '//' sequences after the main domain, which can indicate a hidden redirect.",
            }
        )

    if features.get("has_non_standard_port"):
        risk_factors.append(
            {
                "title": "Non-Standard Port Specified",
                "severity": "Medium",
                "detail": "Specifies a custom port number rather than standard web browsing ports.",
            }
        )

    if features.get("is_suspicious_tld"):
        risk_factors.append(
            {
                "title": "Higher-Risk Domain Extension",
                "severity": "Low",
                "detail": "Uses a domain extension frequently observed in temporary or abusive phishing campaigns.",
            }
        )

    url_length = int(features.get("url_length", 0))
    if url_length >= 75:
        risk_factors.append(
            {
                "title": "Unusually Long Web Address",
                "severity": "Low",
                "detail": f"At {url_length} characters, this link is longer than typical legitimate landing pages.",
            }
        )

    if int(features.get("percent_count", 0)) >= 3 or int(features.get("special_char_count", 0)) >= 18:
        risk_factors.append(
            {
                "title": "Heavy Special-Character Obfuscation",
                "severity": "Low",
                "detail": "Contains dense punctuation or encoded characters that can obscure the destination path.",
            }
        )

    if risk_label == "High Risk":
        summary = (
            f"High phishing likelihood detected (Risk Score: {risk_score}/100). "
            "Multiple structural and lexical warning signs match patterns commonly seen in deceptive links."
        )
        recommendations = [
            "Do not open this link or enter any login, payment, or personal details.",
            "If the message claims to be from a known company or bank, navigate manually via your own bookmark or official app.",
            "Report the message as phishing to your email provider or security team and delete it.",
            "If you already interacted with this site, change your password immediately and enable multi-factor authentication.",
        ]
    elif risk_label == "Suspicious":
        summary = (
            f"Moderate risk indicators observed (Risk Score: {risk_score}/100). "
            "Some characteristics resemble patterns found in suspicious links and warrant caution."
        )
        recommendations = [
            "Verify the sender and the exact domain spelling before opening the link.",
            "Avoid signing in or downloading files unless you independently confirm the destination is genuine.",
            "Prefer typing the organization's official web address directly into your browser.",
            "Inspect whether the link was unexpectedly shortened or urges immediate action.",
        ]
    else:
        summary = (
            f"Low phishing risk detected (Risk Score: {risk_score}/100). "
            "The link structure aligns with typical legitimate web addresses, though caution is always advised."
        )
        recommendations = [
            "Confirm the domain name exactly matches the organization you expect to visit.",
            "Verify the browser displays a valid padlock icon before entering sensitive credentials.",
            "Stay alert for unexpected login prompts, urgent requests, or unsolicited attachments.",
        ]

    if risk_factors:
        reasons = [f"{item['title']}: {item['detail']}" for item in risk_factors]
    else:
        reasons = [
            "No major structural anomalies, obfuscation symbols, or suspicious lure keywords were found in the web address."
        ]

    return {
        "risk_label": risk_label,
        "risk_score": risk_score,
        "summary": summary,
        "reasons": reasons,
        "risk_factors": risk_factors,
        "protective_factors": protective_factors,
        "recommendations": recommendations,
    }
