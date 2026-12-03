"""Download the documented public PhiUSIIL Phishing URL Dataset."""

from __future__ import annotations

from pathlib import Path

import requests

RAW_DIR = Path(__file__).resolve().parent.parent / "data" / "raw"
OUTPUT_CSV = RAW_DIR / "phiusiil_raw.csv"

SOURCES = [
    (
        "UCI Machine Learning Repository (Official)",
        "https://archive.ics.uci.edu/static/public/967/data.csv",
    ),
    (
        "GitHub Public Mirror (PhiUSIIL)",
        "https://raw.githubusercontent.com/elaaatif/DATA-MINING-PhiUSIIL-Phishing-URL/main/PhiUSIIL_Phishing_URL_Dataset.csv",
    ),
]


def download_dataset() -> Path:
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    for label, url in SOURCES:
        print(f"Trying {label}: {url}", flush=True)
        try:
            with requests.get(url, stream=True, timeout=30) as resp:
                resp.raise_for_status()
                tmp_path = OUTPUT_CSV.with_suffix(".tmp")
                total_bytes = 0
                with tmp_path.open("wb") as handle:
                    for chunk in resp.iter_content(chunk_size=1024 * 256):
                        if chunk:
                            handle.write(chunk)
                            total_bytes += len(chunk)
                if total_bytes < 1024:
                    raise RuntimeError(f"Downloaded file unexpectedly small ({total_bytes} bytes)")
                tmp_path.replace(OUTPUT_CSV)
                print(f"Downloaded {total_bytes:,} bytes to {OUTPUT_CSV}", flush=True)
                return OUTPUT_CSV
        except Exception as exc:
            print(f"Failed {label}: {exc}", flush=True)
    raise RuntimeError("Could not download the phishing URL dataset from any documented source.")


if __name__ == "__main__":
    download_dataset()
