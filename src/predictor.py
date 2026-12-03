"""Inference service combining URL validation, feature extraction, ML scoring, and explanations."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd

from src.explainer import build_threat_explanation
from src.features import FEATURE_COLUMNS, extract_url_features
from src.url_validator import validate_and_normalize_url

MODEL_PATH = Path(__file__).resolve().parent.parent / "models" / "phishshield_model.joblib"


@dataclass(frozen=True)
class ScanOutcome:
    """Result of scanning a single submitted URL."""

    is_valid: bool
    error_message: str = ""
    record: dict[str, Any] | None = None
    explanation: dict[str, Any] | None = None


@lru_cache(maxsize=1)
def load_model_artifact(model_path: str = str(MODEL_PATH)) -> dict[str, Any]:
    """Load the persisted classification pipeline and feature metadata."""
    resolved = Path(model_path)
    if not resolved.exists():
        raise FileNotFoundError("Detection engine is not initialized.")
    artifact = joblib.load(resolved)
    if "model" not in artifact or "feature_columns" not in artifact:
        raise ValueError("Detection engine artifact is incomplete.")
    return artifact


def scan_url(raw_url: str | None, model_path: Path | str = MODEL_PATH) -> ScanOutcome:
    """Safely validate, extract features, classify, and explain a submitted URL."""
    validation = validate_and_normalize_url(raw_url)
    if not validation.is_valid:
        return ScanOutcome(is_valid=False, error_message=validation.error_message)

    try:
        artifact = load_model_artifact(str(model_path))
    except Exception:
        return ScanOutcome(
            is_valid=False,
            error_message="The threat analysis service is temporarily unavailable. Please try again shortly.",
        )

    model = artifact["model"]
    feature_columns = artifact.get("feature_columns", FEATURE_COLUMNS)

    extracted = extract_url_features(validation.normalized_url)
    ordered_row = [[extracted[col] for col in feature_columns]]
    X_single = pd.DataFrame(ordered_row, columns=feature_columns, dtype=np.float64)

    try:
        probs = model.predict_proba(X_single)[0]
        phishing_prob = float(probs[1])
        prediction = int(phishing_prob >= 0.5)
    except Exception:
        return ScanOutcome(
            is_valid=False,
            error_message="Unable to score this URL safely right now.",
        )

    explanation = build_threat_explanation(
        features=extracted,
        phishing_probability=phishing_prob,
        scheme_assumed=validation.scheme_assumed,
    )

    public_features = {k: v for k, v in extracted.items() if not k.startswith("_")}
    public_features["matched_keywords"] = extracted.get("_matched_keywords", [])
    public_features["matched_brands"] = extracted.get("_matched_brands", [])
    public_features["registered_domain"] = extracted.get("_registered_domain", "")

    record = {
        "submitted_url": raw_url.strip(),
        "normalized_url": validation.normalized_url,
        "domain": extracted.get("_hostname") or extracted.get("_registered_domain") or "",
        "risk_label": explanation["risk_label"],
        "risk_score": explanation["risk_score"],
        "phishing_probability": round(phishing_prob, 4),
        "prediction": prediction,
        "summary": explanation["summary"],
        "reasons": explanation["reasons"],
        "features": public_features,
        "recommendations": explanation["recommendations"],
        "scanned_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
    }

    return ScanOutcome(
        is_valid=True,
        record=record,
        explanation=explanation,
    )
