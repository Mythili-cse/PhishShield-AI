"""Parameterized SQLite persistence layer for users and URL scan records."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "data" / "phishshield.db"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


@contextmanager
def get_connection(db_path: Path | str | None = None) -> Iterator[sqlite3.Connection]:
    """Open a SQLite connection with foreign keys enabled and dict-like row access."""
    resolved = Path(DEFAULT_DB_PATH if db_path is None else db_path)
    resolved.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(resolved), detect_types=sqlite3.PARSE_DECLTYPES)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA foreign_keys = ON;")
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: Path | str | None = None) -> None:
    """Create database tables and indexes if they do not exist."""
    with get_connection(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                submitted_url TEXT NOT NULL,
                normalized_url TEXT NOT NULL,
                domain TEXT NOT NULL,
                risk_label TEXT NOT NULL,
                risk_score REAL NOT NULL,
                phishing_probability REAL NOT NULL,
                prediction INTEGER NOT NULL,
                summary TEXT NOT NULL,
                reasons_json TEXT NOT NULL,
                features_json TEXT NOT NULL,
                recommendations_json TEXT NOT NULL,
                scanned_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
            );
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_scans_user_time ON scans (user_id, id DESC);"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_scans_user_risk ON scans (user_id, risk_label);"
        )


def create_user(
    full_name: str,
    email: str,
    password_hash: str,
    db_path: Path | str | None = None,
) -> int:
    """Insert a new user record and return its ID."""
    init_db(db_path)
    now = _utc_now_iso()
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO users (full_name, email, password_hash, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?);
            """,
            (full_name.strip(), email.strip().lower(), password_hash, now, now),
        )
        return int(cursor.lastrowid)


def get_user_by_email(email: str, db_path: Path | str | None = None) -> dict[str, Any] | None:
    """Fetch a user record by normalized email."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        row = conn.execute(
            """
            SELECT id, full_name, email, password_hash, created_at, updated_at
            FROM users
            WHERE email = ?;
            """,
            (email.strip().lower(),),
        ).fetchone()
    return dict(row) if row is not None else None


def get_user_by_id(user_id: int, db_path: Path | str | None = None) -> dict[str, Any] | None:
    """Fetch a user record by primary key."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        row = conn.execute(
            """
            SELECT id, full_name, email, password_hash, created_at, updated_at
            FROM users
            WHERE id = ?;
            """,
            (int(user_id),),
        ).fetchone()
    return dict(row) if row is not None else None


def update_user_profile(
    user_id: int,
    full_name: str,
    db_path: Path | str | None = None,
) -> bool:
    """Update a user's display name."""
    init_db(db_path)
    now = _utc_now_iso()
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            UPDATE users
            SET full_name = ?, updated_at = ?
            WHERE id = ?;
            """,
            (full_name.strip(), now, int(user_id)),
        )
        return cursor.rowcount > 0


def update_user_password(
    user_id: int,
    new_password_hash: str,
    db_path: Path | str | None = None,
) -> bool:
    """Update a user's password hash."""
    init_db(db_path)
    now = _utc_now_iso()
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            UPDATE users
            SET password_hash = ?, updated_at = ?
            WHERE id = ?;
            """,
            (new_password_hash, now, int(user_id)),
        )
        return cursor.rowcount > 0


def insert_scan(
    user_id: int,
    scan_record: dict[str, Any],
    db_path: Path | str | None = None,
) -> int:
    """Persist a completed URL scan for the specified user."""
    init_db(db_path)
    now = scan_record.get("scanned_at") or _utc_now_iso()
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO scans (
                user_id, submitted_url, normalized_url, domain,
                risk_label, risk_score, phishing_probability, prediction,
                summary, reasons_json, features_json, recommendations_json, scanned_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                int(user_id),
                str(scan_record["submitted_url"]),
                str(scan_record["normalized_url"]),
                str(scan_record["domain"]),
                str(scan_record["risk_label"]),
                float(scan_record["risk_score"]),
                float(scan_record["phishing_probability"]),
                int(scan_record["prediction"]),
                str(scan_record["summary"]),
                json.dumps(scan_record.get("reasons", [])),
                json.dumps(scan_record.get("features", {})),
                json.dumps(scan_record.get("recommendations", [])),
                now,
            ),
        )
        return int(cursor.lastrowid)


def _deserialize_scan_row(row: sqlite3.Row) -> dict[str, Any]:
    item = dict(row)
    for json_col, target_col in (
        ("reasons_json", "reasons"),
        ("features_json", "features"),
        ("recommendations_json", "recommendations"),
    ):
        try:
            item[target_col] = json.loads(item.pop(json_col))
        except (ValueError, TypeError):
            item[target_col] = [] if target_col != "features" else {}
    return item


def get_user_scans(
    user_id: int,
    search_query: str = "",
    risk_filter: str = "All",
    limit: int = 500,
    db_path: Path | str | None = None,
) -> list[dict[str, Any]]:
    """Return scan records for a user with optional keyword and risk-level filters."""
    init_db(db_path)
    clauses = ["user_id = ?"]
    params: list[Any] = [int(user_id)]

    cleaned_query = search_query.strip()
    if cleaned_query:
        like_term = f"%{cleaned_query}%"
        clauses.append("(submitted_url LIKE ? OR normalized_url LIKE ? OR domain LIKE ?)")
        params.extend([like_term, like_term, like_term])

    if risk_filter and risk_filter != "All":
        clauses.append("risk_label = ?")
        params.append(risk_filter)

    where_sql = " AND ".join(clauses)
    params.append(int(limit))

    with get_connection(db_path) as conn:
        rows = conn.execute(
            f"""
            SELECT id, user_id, submitted_url, normalized_url, domain,
                   risk_label, risk_score, phishing_probability, prediction,
                   summary, reasons_json, features_json, recommendations_json, scanned_at
            FROM scans
            WHERE {where_sql}
            ORDER BY id DESC
            LIMIT ?;
            """,
            tuple(params),
        ).fetchall()

    return [_deserialize_scan_row(r) for r in rows]


def get_scan_by_id(
    scan_id: int,
    user_id: int,
    db_path: Path | str | None = None,
) -> dict[str, Any] | None:
    """Fetch a single scan record owned by user_id."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        row = conn.execute(
            """
            SELECT id, user_id, submitted_url, normalized_url, domain,
                   risk_label, risk_score, phishing_probability, prediction,
                   summary, reasons_json, features_json, recommendations_json, scanned_at
            FROM scans
            WHERE id = ? AND user_id = ?;
            """,
            (int(scan_id), int(user_id)),
        ).fetchone()
    return _deserialize_scan_row(row) if row is not None else None


def get_user_dashboard_stats(
    user_id: int,
    db_path: Path | str | None = None,
) -> dict[str, int]:
    """Return aggregate scan counts by risk category for a user."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        row = conn.execute(
            """
            SELECT
                COUNT(*) AS total_scans,
                COALESCE(SUM(CASE WHEN risk_label = 'Safe' THEN 1 ELSE 0 END), 0) AS safe_count,
                COALESCE(SUM(CASE WHEN risk_label = 'Suspicious' THEN 1 ELSE 0 END), 0) AS suspicious_count,
                COALESCE(SUM(CASE WHEN risk_label = 'High Risk' THEN 1 ELSE 0 END), 0) AS high_risk_count
            FROM scans
            WHERE user_id = ?;
            """,
            (int(user_id),),
        ).fetchone()
    return {
        "total_scans": int(row["total_scans"]) if row else 0,
        "safe_count": int(row["safe_count"]) if row else 0,
        "suspicious_count": int(row["suspicious_count"]) if row else 0,
        "high_risk_count": int(row["high_risk_count"]) if row else 0,
    }


def clear_user_history(user_id: int, db_path: Path | str | None = None) -> int:
    """Delete all scan records belonging to user_id and return deleted row count."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            "DELETE FROM scans WHERE user_id = ?;",
            (int(user_id),),
        )
        return int(cursor.rowcount)
