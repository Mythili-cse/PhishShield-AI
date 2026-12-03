"""Tests for URL feature extraction, ML inference, and threat explanations."""

from __future__ import annotations

from pathlib import Path

from src.explainer import build_threat_explanation, classify_risk
from src.features import FEATURE_COLUMNS, extract_feature_matrix, extract_url_features
from src.predictor import scan_url


def test_feature_extraction_indicators():
    url = "http://login.paypal.verify-account.tk:8080/secure//update?user=a&token=1%202@evil"
    feats = extract_url_features(url)

    assert feats["url_length"] == len(url)
    assert feats["is_https"] == 0
    assert feats["uses_ip_address"] == 0
    assert feats["has_non_standard_port"] == 1
    assert feats["is_suspicious_tld"] == 1
    assert feats["has_at_symbol"] == 1
    assert feats["has_double_slash_path"] == 1
    assert feats["has_suspicious_symbols"] == 1
    assert feats["num_subdomains"] >= 2
    assert feats["suspicious_keyword_count"] >= 3
    assert feats["brand_in_subdomain_or_path"] == 1
    assert feats["percent_count"] == 1
    assert feats["question_count"] == 1
    assert feats["equal_count"] == 2
    assert feats["ampersand_count"] == 1
    assert feats["at_count"] == 1


def test_ip_and_shortener_features():
    ip_feats = extract_url_features("http://192.168.10.5/admin/login")
    assert ip_feats["uses_ip_address"] == 1
    assert ip_feats["num_subdomains"] == 0

    short_feats = extract_url_features("https://bit.ly/3xTestLink")
    assert short_feats["is_url_shortener"] == 1
    assert short_feats["is_https"] == 1


def test_feature_matrix_shape_and_columns():
    df = extract_feature_matrix(
        ["https://www.wikipedia.org/wiki/Python", "http://192.168.1.1/login"]
    )
    assert list(df.columns) == FEATURE_COLUMNS
    assert df.shape == (2, len(FEATURE_COLUMNS))
    assert not df.isnull().any().any()


def test_model_predictions_on_real_patterns():
    safe_res = scan_url("https://en.wikipedia.org/wiki/Computer_security")
    assert safe_res.is_valid is True
    assert safe_res.record is not None
    assert safe_res.record["risk_label"] == "Safe"
    assert 0.0 <= safe_res.record["risk_score"] < 30.0

    phish_res = scan_url("http://192.168.1.45/paypal/login/verify.php?cmd=_login")
    assert phish_res.is_valid is True
    assert phish_res.record is not None
    assert phish_res.record["risk_label"] == "High Risk"
    assert phish_res.record["risk_score"] >= 70.0
    assert len(phish_res.record["reasons"]) >= 2
    assert len(phish_res.record["recommendations"]) >= 3


def test_scan_url_handles_invalid_and_missing_model(tmp_path: Path):
    invalid = scan_url("javascript:alert(1)")
    assert invalid.is_valid is False
    assert invalid.error_message

    missing_model = scan_url("https://example.com", model_path=tmp_path / "missing.joblib")
    assert missing_model.is_valid is False
    assert "unavailable" in missing_model.error_message.lower()
    assert "joblib" not in missing_model.error_message.lower()


def test_classify_risk_thresholds():
    assert classify_risk(0.12) == ("Safe", 12.0)
    assert classify_risk(0.45) == ("Suspicious", 45.0)
    assert classify_risk(0.88) == ("High Risk", 88.0)

    exp = build_threat_explanation({"uses_ip_address": 1, "is_https": 0}, 0.9)
    assert exp["risk_label"] == "High Risk"
    assert any("IP Address" in item["title"] for item in exp["risk_factors"])
