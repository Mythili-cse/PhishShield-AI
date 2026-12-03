"""Tests for static URL validation and normalization."""

from __future__ import annotations

from src.url_validator import MAX_URL_LENGTH, validate_and_normalize_url


def test_valid_https_and_normalization():
    res = validate_and_normalize_url("  HTTPS://Example.COM/Login?ref=1  ")
    assert res.is_valid is True
    assert res.normalized_url == "https://example.com/Login?ref=1"
    assert res.scheme_assumed is False


def test_scheme_less_domain_normalized():
    res = validate_and_normalize_url("portal.example.org/account")
    assert res.is_valid is True
    assert res.normalized_url == "http://portal.example.org/account"
    assert res.scheme_assumed is True


def test_ip_literal_supported():
    res = validate_and_normalize_url("http://192.168.1.45/login")
    assert res.is_valid is True
    assert res.normalized_url == "http://192.168.1.45/login"


def test_empty_and_none_rejected():
    assert validate_and_normalize_url(None).is_valid is False
    assert validate_and_normalize_url("").is_valid is False
    assert validate_and_normalize_url("   ").is_valid is False


def test_excessive_length_rejected():
    long_url = "https://example.com/" + ("a" * MAX_URL_LENGTH)
    res = validate_and_normalize_url(long_url)
    assert res.is_valid is False
    assert "maximum" in res.error_message.lower()


def test_dangerous_and_unsupported_schemes_rejected():
    for bad in (
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "vbscript:msgbox(1)",
        "file:///C:/Windows/System32",
        "ftp://files.example.com/archive.zip",
    ):
        res = validate_and_normalize_url(bad)
        assert res.is_valid is False


def test_whitespace_and_malformed_hosts_rejected():
    for bad in (
        "https://exa mple.com",
        "https://bad..example.com",
        "https://singlelabel",
        "https://123.456",
        "https://example.com:99999/test",
        "http://example.com/\nnewline",
    ):
        res = validate_and_normalize_url(bad)
        assert res.is_valid is False
