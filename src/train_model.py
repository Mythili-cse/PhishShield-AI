"""Clean public phishing datasets, extract URL features, train, evaluate, and save model."""

from __future__ import annotations

import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.features import FEATURE_COLUMNS, extract_feature_matrix
from src.url_validator import validate_and_normalize_url

PHIUSIIL_CSV = PROJECT_ROOT / "data" / "raw" / "phiusiil_raw.csv"
ISCX_BENIGN_CSV = PROJECT_ROOT / "data" / "raw" / "iscx_benign.csv"
MODELS_DIR = PROJECT_ROOT / "models"
MODEL_PATH = MODELS_DIR / "phishshield_model.joblib"
METRICS_PATH = MODELS_DIR / "model_metrics.json"
DATASET_SUMMARY_PATH = PROJECT_ROOT / "data" / "dataset_summary.json"


def load_and_clean_datasets() -> tuple[pd.DataFrame, dict[str, Any]]:
    """Load PhiUSIIL and ISCX-URL2016 benign URLs, validate, and deduplicate."""
    if not PHIUSIIL_CSV.exists():
        raise FileNotFoundError(
            f"Missing {PHIUSIIL_CSV}. Run `python src/download_data.py` first."
        )

    phi_df = pd.read_csv(PHIUSIIL_CSV, usecols=["URL", "label"])
    phi_df = phi_df.dropna(subset=["URL", "label"]).copy()
    phi_df["label"] = pd.to_numeric(phi_df["label"], errors="coerce")
    phi_df = phi_df[phi_df["label"].isin([0, 1])].copy()
    # In PhiUSIIL: label 0 = phishing, label 1 = legitimate.
    phi_df["is_phishing"] = (phi_df["label"].astype(int) == 0).astype(int)
    phi_df["source"] = "PhiUSIIL-UCI-967"
    phi_raw_count = len(phi_df)

    frames = [phi_df[["URL", "is_phishing", "source"]]]
    iscx_raw_count = 0
    if ISCX_BENIGN_CSV.exists():
        iscx_df = pd.read_csv(ISCX_BENIGN_CSV, header=None, names=["URL"])
        iscx_df = iscx_df.dropna(subset=["URL"]).copy()
        iscx_df["is_phishing"] = 0
        iscx_df["source"] = "ISCX-URL2016-Benign"
        iscx_raw_count = len(iscx_df)
        frames.append(iscx_df[["URL", "is_phishing", "source"]])

    combined = pd.concat(frames, ignore_index=True)

    normalized_urls: list[str] = []
    valid_labels: list[int] = []
    valid_sources: list[str] = []
    invalid_count = 0

    for raw_url, label, src in zip(
        combined["URL"].astype(str),
        combined["is_phishing"].astype(int),
        combined["source"],
    ):
        res = validate_and_normalize_url(raw_url)
        if res.is_valid:
            normalized_urls.append(res.normalized_url)
            valid_labels.append(label)
            valid_sources.append(src)
        else:
            invalid_count += 1

    clean_df = pd.DataFrame(
        {
            "url": normalized_urls,
            "is_phishing": valid_labels,
            "source": valid_sources,
        }
    )

    before_dedup = len(clean_df)
    # Remove URLs that appear with conflicting labels across datasets.
    label_nunique = clean_df.groupby("url")["is_phishing"].transform("nunique")
    conflicting_count = int((label_nunique > 1).sum())
    clean_df = clean_df[label_nunique == 1].copy()
    clean_df = clean_df.drop_duplicates(subset=["url"], keep="first").reset_index(drop=True)
    duplicates_removed = before_dedup - len(clean_df)

    summary = {
        "phiusiil_raw_rows": int(phi_raw_count),
        "iscx_benign_raw_rows": int(iscx_raw_count),
        "combined_raw_rows": int(phi_raw_count + iscx_raw_count),
        "invalid_or_malformed_dropped": int(invalid_count),
        "conflicting_label_rows_dropped": int(conflicting_count),
        "duplicates_removed": int(duplicates_removed),
        "final_clean_rows": int(len(clean_df)),
        "legitimate_count": int((clean_df["is_phishing"] == 0).sum()),
        "phishing_count": int((clean_df["is_phishing"] == 1).sum()),
    }
    return clean_df, summary


def evaluate_model(model: Any, X_test: pd.DataFrame, y_test: np.ndarray) -> dict[str, Any]:
    """Compute classification metrics on held-out test split."""
    y_pred = model.predict(X_test)
    y_prob = model.predict_proba(X_test)[:, 1]
    cm = confusion_matrix(y_test, y_pred)
    return {
        "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
        "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_test, y_pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_test, y_prob)), 4),
        "confusion_matrix": {
            "true_negative": int(cm[0, 0]),
            "false_positive": int(cm[0, 1]),
            "false_negative": int(cm[1, 0]),
            "true_positive": int(cm[1, 1]),
        },
    }


def _generalization_check(model: Any) -> dict[str, Any]:
    """Verify the classifier does not falsely flag standard HTTPS pages with paths."""
    safe_reference = [
        "https://www.google.com",
        "https://en.wikipedia.org/wiki/Phishing",
        "https://docs.python.org/3/library/urllib.parse.html",
        "https://www.nytimes.com/section/technology",
        "https://www.amazon.com/dp/B09V3KXJPB",
        "https://stackoverflow.com/questions/12345",
    ]
    phish_reference = [
        "http://192.168.1.45/paypal/login/verify.php",
        "http://secure-appleid-verify.tk/signin",
        "https://fb-restriction-case-97be5.web.app/",
        "http://bit.ly/verify-account-now",
        "http://paypal-secure-update.xyz/auth/confirm.php",
    ]
    all_urls = safe_reference + phish_reference
    expected = [0] * len(safe_reference) + [1] * len(phish_reference)
    X_ref = extract_feature_matrix(all_urls)
    probs = model.predict_proba(X_ref)[:, 1]
    preds = (probs >= 0.5).astype(int).tolist()
    passed = sum(int(p == e) for p, e in zip(preds, expected))
    return {
        "passed": passed,
        "total": len(expected),
        "pass_rate": round(passed / len(expected), 4),
    }


def train_and_save() -> dict[str, Any]:
    """Run full cleaning, feature extraction, stratified training, evaluation, and saving."""
    t0 = time.perf_counter()
    print("Loading and validating datasets...", flush=True)
    clean_df, dataset_summary = load_and_clean_datasets()
    print(f"Dataset summary: {json.dumps(dataset_summary, indent=2)}", flush=True)

    print("Extracting URL features...", flush=True)
    t_feat = time.perf_counter()
    X = extract_feature_matrix(clean_df["url"])
    y = clean_df["is_phishing"].to_numpy(dtype=np.int64)
    print(
        f"Extracted {X.shape[1]} features for {X.shape[0]:,} URLs in {time.perf_counter() - t_feat:.1f}s",
        flush=True,
    )

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.20,
        random_state=42,
        stratify=y,
    )

    candidates: dict[str, Any] = {
        "LogisticRegression": Pipeline(
            [
                ("scaler", StandardScaler()),
                (
                    "clf",
                    LogisticRegression(
                        max_iter=1000,
                        C=1.0,
                        class_weight="balanced",
                        random_state=42,
                    ),
                ),
            ]
        ),
        "RandomForest": RandomForestClassifier(
            n_estimators=160,
            max_depth=22,
            min_samples_leaf=4,
            n_jobs=-1,
            random_state=42,
        ),
        "HistGradientBoosting": HistGradientBoostingClassifier(
            max_iter=250,
            learning_rate=0.08,
            max_leaf_nodes=63,
            min_samples_leaf=30,
            random_state=42,
        ),
    }

    results: dict[str, dict[str, Any]] = {}
    fitted_models: dict[str, Any] = {}

    for name, estimator in candidates.items():
        t_fit = time.perf_counter()
        print(f"Training {name}...", flush=True)
        estimator.fit(X_train, y_train)
        metrics = evaluate_model(estimator, X_test, y_test)
        metrics["training_seconds"] = round(time.perf_counter() - t_fit, 2)
        metrics["generalization_check"] = _generalization_check(estimator)
        results[name] = metrics
        fitted_models[name] = estimator
        print(
            f"  {name} -> Acc: {metrics['accuracy']:.4f}, F1: {metrics['f1_score']:.4f}, "
            f"ROC-AUC: {metrics['roc_auc']:.4f}, Gen: {metrics['generalization_check']['passed']}/{metrics['generalization_check']['total']}",
            flush=True,
        )

    best_name = max(
        results,
        key=lambda k: (
            results[k]["generalization_check"]["pass_rate"],
            results[k]["roc_auc"],
            results[k]["f1_score"],
        ),
    )
    best_model = fitted_models[best_name]
    best_metrics = results[best_name]
    print(f"Selected best model: {best_name}", flush=True)

    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    DATASET_SUMMARY_PATH.parent.mkdir(parents=True, exist_ok=True)

    artifact = {
        "model": best_model,
        "model_name": best_name,
        "feature_columns": FEATURE_COLUMNS,
        "trained_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "metrics": best_metrics,
        "dataset_summary": dataset_summary,
        "train_size": int(len(X_train)),
        "test_size": int(len(X_test)),
    }
    joblib.dump(artifact, MODEL_PATH, compress=3)

    metrics_report = {
        "selected_model": best_name,
        "trained_at_utc": artifact["trained_at_utc"],
        "train_samples": int(len(X_train)),
        "test_samples": int(len(X_test)),
        "feature_count": len(FEATURE_COLUMNS),
        "feature_columns": FEATURE_COLUMNS,
        "dataset_summary": dataset_summary,
        "candidate_evaluations": results,
        "selected_metrics": best_metrics,
    }
    METRICS_PATH.write_text(json.dumps(metrics_report, indent=2), encoding="utf-8")
    DATASET_SUMMARY_PATH.write_text(json.dumps(dataset_summary, indent=2), encoding="utf-8")

    print(
        f"Saved model to {MODEL_PATH} ({MODEL_PATH.stat().st_size / (1024 * 1024):.2f} MB) "
        f"in {time.perf_counter() - t0:.1f}s",
        flush=True,
    )
    return metrics_report


if __name__ == "__main__":
    train_and_save()
