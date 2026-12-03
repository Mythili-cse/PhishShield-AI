"""Static URL lexical and structural feature extraction."""

from __future__ import annotations

import ipaddress
import math
from collections import Counter
from typing import Any
from urllib.parse import urlparse

import numpy as np
import pandas as pd
import tldextract

# Offline extractor only: never fetches PSL over the network.
_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

SHORTENER_DOMAINS = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "adf.ly",
        "bit.do",
        "mcaf.ee",
        "su.pr",
        "tiny.cc",
        "lnkd.in",
        "db.tt",
        "qr.ae",
        "rebrand.ly",
        "cutt.ly",
        "rb.gy",
        "shorturl.at",
        "v.gd",
        "bl.ink",
        "cli.gs",
        "s.id",
        "x.co",
        "short.io",
        "t2m.io",
    }
)

SUSPICIOUS_KEYWORDS = (
    "login",
    "signin",
    "sign-in",
    "verify",
    "verification",
    "update",
    "account",
    "banking",
    "secure",
    "security-",
    "confirm",
    "password",
    "credential",
    "wallet",
    "suspend",
    "urgent",
    "unlock",
    "billing",
    "invoice",
    "webscr",
    "recover",
    "authenticate",
    "cmd=",
    "token",
    "redirect",
)

IMPERSONATED_BRANDS = (
    "paypal",
    "appleid",
    "microsoft",
    "amazon",
    "netflix",
    "dropbox",
    "office365",
    "chase",
    "wellsfargo",
    "dhl",
    "fedex",
)

SUSPICIOUS_TLDS = frozenset(
    {
        "tk",
        "ml",
        "ga",
        "cf",
        "gq",
        "xyz",
        "top",
        "club",
        "online",
        "site",
        "work",
        "click",
        "link",
        "buzz",
        "icu",
        "cam",
        "rest",
        "monster",
        "cfd",
        "sbs",
    }
)

FEATURE_COLUMNS: list[str] = [
    "url_length",
    "domain_length",
    "path_length",
    "query_length",
    "num_subdomains",
    "path_depth",
    "uses_ip_address",
    "is_https",
    "has_non_standard_port",
    "is_url_shortener",
    "has_punycode",
    "is_suspicious_tld",
    "tld_length",
    "has_at_symbol",
    "has_double_slash_path",
    "has_suspicious_symbols",
    "suspicious_keyword_count",
    "has_suspicious_keywords",
    "brand_in_subdomain_or_path",
    "dot_count",
    "hyphen_count",
    "domain_hyphen_count",
    "underscore_count",
    "slash_count",
    "question_count",
    "equal_count",
    "ampersand_count",
    "percent_count",
    "digit_count",
    "domain_digit_count",
    "special_char_count",
    "digit_ratio",
    "letter_ratio",
    "url_entropy",
    "domain_entropy",
]


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    entropy = 0.0
    for count in counts.values():
        prob = count / length
        entropy -= prob * math.log2(prob)
    return round(entropy, 4)


def _is_ip_literal(host: str) -> bool:
    if not host:
        return False
    cleaned = host.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


def extract_url_features(url: str) -> dict[str, Any]:
    """Extract lexical and structural features from a normalized URL string."""
    raw = str(url).strip()
    parsed = urlparse(raw)
    scheme = (parsed.scheme or "").lower()
    hostname = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""
    fragment = parsed.fragment or ""
    rest_after_scheme = f"{path}?{query}#{fragment}"

    uses_ip = int(_is_ip_literal(hostname))
    subdomain = ""

    if uses_ip or not hostname:
        subdomain_count = 0
        registered_domain = hostname
        tld = ""
    else:
        ext = _TLD_EXTRACTOR(hostname)
        subdomain = ext.subdomain
        subdomain_count = len([part for part in subdomain.split(".") if part]) if subdomain else 0
        registered_domain = (
            f"{ext.domain}.{ext.suffix}".lower() if ext.domain and ext.suffix else hostname
        )
        tld = (ext.suffix or "").lower()

    url_lower = raw.lower()
    matched_keywords = [kw for kw in SUSPICIOUS_KEYWORDS if kw in url_lower]
    sub_and_path = f"{subdomain if not uses_ip and hostname else ''}/{path}?{query}".lower()
    matched_brands = [b for b in IMPERSONATED_BRANDS if b in sub_and_path]

    try:
        port = parsed.port
    except ValueError:
        port = None

    has_non_standard_port = int(port is not None and port not in (80, 443))
    has_at = int("@" in raw)
    has_double_slash_path = int("//" in path or "//" in query)
    percent_count = raw.count("%")
    has_tilde = "~" in raw
    has_suspicious_symbols = int(has_at or has_double_slash_path or percent_count > 0 or has_tilde)

    dot_count = raw.count(".")
    hyphen_count = raw.count("-")
    domain_hyphen_count = hostname.count("-")
    underscore_count = raw.count("_")
    slash_count = raw.count("/")
    question_count = raw.count("?")
    equal_count = raw.count("=")
    ampersand_count = raw.count("&")

    digit_count = sum(1 for ch in raw if ch.isdigit())
    domain_digit_count = sum(1 for ch in hostname if ch.isdigit())
    letter_count = sum(1 for ch in raw if ch.isalpha())
    special_char_count = sum(1 for ch in raw if not ch.isalnum())

    url_len = len(raw)
    path_segments = [seg for seg in path.split("/") if seg]
    tld_top = tld.split(".")[-1] if tld else ""

    return {
        "url_length": url_len,
        "domain_length": len(hostname),
        "path_length": len(path),
        "query_length": len(query),
        "num_subdomains": subdomain_count,
        "path_depth": len(path_segments),
        "uses_ip_address": uses_ip,
        "is_https": int(scheme == "https"),
        "has_non_standard_port": has_non_standard_port,
        "is_url_shortener": int(registered_domain in SHORTENER_DOMAINS),
        "has_punycode": int("xn--" in hostname),
        "is_suspicious_tld": int(tld_top in SUSPICIOUS_TLDS),
        "tld_length": len(tld),
        "has_at_symbol": has_at,
        "has_double_slash_path": has_double_slash_path,
        "has_suspicious_symbols": has_suspicious_symbols,
        "suspicious_keyword_count": len(matched_keywords),
        "has_suspicious_keywords": int(len(matched_keywords) > 0),
        "brand_in_subdomain_or_path": int(len(matched_brands) > 0),
        "dot_count": dot_count,
        "hyphen_count": hyphen_count,
        "domain_hyphen_count": domain_hyphen_count,
        "underscore_count": underscore_count,
        "slash_count": slash_count,
        "question_count": question_count,
        "equal_count": equal_count,
        "ampersand_count": ampersand_count,
        "at_count": raw.count("@"),
        "percent_count": percent_count,
        "digit_count": digit_count,
        "domain_digit_count": domain_digit_count,
        "special_char_count": special_char_count,
        "digit_ratio": round(digit_count / max(url_len, 1), 4),
        "letter_ratio": round(letter_count / max(url_len, 1), 4),
        "url_entropy": _shannon_entropy(raw),
        "domain_entropy": _shannon_entropy(hostname),
        "_matched_keywords": matched_keywords,
        "_matched_brands": matched_brands,
        "_hostname": hostname,
        "_registered_domain": registered_domain,
        "_tld": tld,
        "_rest_after_scheme": rest_after_scheme,
    }


def extract_feature_matrix(urls: list[str] | pd.Series) -> pd.DataFrame:
    """Extract ordered numeric feature matrix matching FEATURE_COLUMNS."""
    rows = []
    for u in urls:
        feats = extract_url_features(u)
        rows.append([feats[col] for col in FEATURE_COLUMNS])
    return pd.DataFrame(rows, columns=FEATURE_COLUMNS, dtype=np.float64)
