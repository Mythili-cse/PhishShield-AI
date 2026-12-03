"""User authentication, password validation, and secure credential hashing."""

from __future__ import annotations

import re
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError

from src.database import (
    DEFAULT_DB_PATH,
    create_user,
    get_user_by_email,
    get_user_by_id,
    update_user_password,
    update_user_profile,
)

_PASSWORD_HASHER = PasswordHasher()
_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


@dataclass(frozen=True)
class AuthResult:
    """Outcome of a registration, login, or password update request."""

    success: bool
    message: str
    user: dict[str, Any] | None = None


def validate_email(email: str | None) -> tuple[bool, str]:
    """Validate and normalize an email address."""
    if not email or not isinstance(email, str):
        return False, "Please enter a valid email address."
    cleaned = email.strip().lower()
    if len(cleaned) > 254 or not _EMAIL_RE.match(cleaned):
        return False, "Please enter a valid email address."
    return True, cleaned


def validate_full_name(full_name: str | None) -> tuple[bool, str]:
    """Validate a user's display name."""
    if not full_name or not isinstance(full_name, str):
        return False, "Please enter your full name."
    cleaned = " ".join(full_name.strip().split())
    if len(cleaned) < 2 or len(cleaned) > 80:
        return False, "Full name must be between 2 and 80 characters."
    return True, cleaned


def validate_password(password: str | None) -> tuple[bool, list[str]]:
    """Validate password complexity requirements."""
    if not password or not isinstance(password, str):
        return False, ["Password is required."]

    issues: list[str] = []
    if len(password) < 8:
        issues.append("At least 8 characters")
    if len(password) > 128:
        issues.append("At most 128 characters")
    if not any(ch.isupper() for ch in password):
        issues.append("At least one uppercase letter")
    if not any(ch.islower() for ch in password):
        issues.append("At least one lowercase letter")
    if not any(ch.isdigit() for ch in password):
        issues.append("At least one number")
    if not any(not ch.isalnum() for ch in password):
        issues.append("At least one special character")

    return len(issues) == 0, issues


def hash_password(password: str) -> str:
    """Return a salted, one-way password hash."""
    return _PASSWORD_HASHER.hash(password)


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against its stored hash."""
    if not password or not stored_hash:
        return False
    try:
        return _PASSWORD_HASHER.verify(stored_hash, password)
    except (VerifyMismatchError, InvalidHashError, ValueError):
        return False


def _sanitize_user(user_row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": user_row["id"],
        "full_name": user_row["full_name"],
        "email": user_row["email"],
        "created_at": user_row["created_at"],
        "updated_at": user_row["updated_at"],
    }


def register_user(
    full_name: str,
    email: str,
    password: str,
    confirm_password: str,
    db_path: Path | str | None = None,
) -> AuthResult:
    """Validate inputs, hash password, and create a new user account."""
    name_ok, name_or_err = validate_full_name(full_name)
    if not name_ok:
        return AuthResult(success=False, message=name_or_err)

    email_ok, email_or_err = validate_email(email)
    if not email_ok:
        return AuthResult(success=False, message=email_or_err)

    if password != confirm_password:
        return AuthResult(success=False, message="Passwords do not match.")

    pw_ok, pw_issues = validate_password(password)
    if not pw_ok:
        return AuthResult(
            success=False,
            message="Password requirements not met: " + ", ".join(pw_issues) + ".",
        )

    if get_user_by_email(email_or_err, db_path=db_path) is not None:
        return AuthResult(
            success=False,
            message="An account with this email address already exists.",
        )

    pw_hash = hash_password(password)
    try:
        user_id = create_user(
            full_name=name_or_err,
            email=email_or_err,
            password_hash=pw_hash,
            db_path=db_path,
        )
    except sqlite3.IntegrityError:
        return AuthResult(
            success=False,
            message="An account with this email address already exists.",
        )
    except Exception:
        return AuthResult(
            success=False,
            message="Unable to complete account creation right now. Please try again.",
        )

    created = get_user_by_id(user_id, db_path=db_path)
    if created is None:
        return AuthResult(
            success=False,
            message="Account creation could not be verified. Please try again.",
        )
    return AuthResult(
        success=True,
        message="Account created successfully.",
        user=_sanitize_user(created),
    )


def authenticate_user(
    email: str,
    password: str,
    db_path: Path | str | None = None,
) -> AuthResult:
    """Verify credentials and return sanitized user details if valid."""
    email_ok, email_or_err = validate_email(email)
    if not email_ok or not password:
        return AuthResult(success=False, message="Invalid email or password.")

    try:
        user_row = get_user_by_email(email_or_err, db_path=db_path)
    except Exception:
        return AuthResult(
            success=False,
            message="Unable to sign in right now. Please try again.",
        )

    if user_row is None or not verify_password(password, user_row["password_hash"]):
        return AuthResult(success=False, message="Invalid email or password.")

    return AuthResult(
        success=True,
        message="Signed in successfully.",
        user=_sanitize_user(user_row),
    )


def update_profile_details(
    user_id: int,
    full_name: str,
    db_path: Path | str | None = None,
) -> AuthResult:
    """Update the authenticated user's display name."""
    name_ok, name_or_err = validate_full_name(full_name)
    if not name_ok:
        return AuthResult(success=False, message=name_or_err)

    try:
        updated = update_user_profile(user_id, name_or_err, db_path=db_path)
        if not updated:
            return AuthResult(success=False, message="Account not found.")
        user_row = get_user_by_id(user_id, db_path=db_path)
    except Exception:
        return AuthResult(
            success=False,
            message="Unable to update profile details right now.",
        )

    return AuthResult(
        success=True,
        message="Profile updated successfully.",
        user=_sanitize_user(user_row) if user_row else None,
    )


def change_user_password(
    user_id: int,
    current_password: str,
    new_password: str,
    confirm_password: str,
    db_path: Path | str | None = None,
) -> AuthResult:
    """Verify current password, validate new password, and update stored credentials."""
    if not current_password:
        return AuthResult(success=False, message="Please enter your current password.")

    if new_password != confirm_password:
        return AuthResult(success=False, message="New passwords do not match.")

    pw_ok, pw_issues = validate_password(new_password)
    if not pw_ok:
        return AuthResult(
            success=False,
            message="New password requirements not met: " + ", ".join(pw_issues) + ".",
        )

    try:
        user_row = get_user_by_id(user_id, db_path=db_path)
        if user_row is None:
            return AuthResult(success=False, message="Account not found.")
        if not verify_password(current_password, user_row["password_hash"]):
            return AuthResult(success=False, message="Current password is incorrect.")
        if verify_password(new_password, user_row["password_hash"]):
            return AuthResult(
                success=False,
                message="New password must differ from your current password.",
            )
        new_hash = hash_password(new_password)
        update_user_password(user_id, new_hash, db_path=db_path)
    except Exception:
        return AuthResult(
            success=False,
            message="Unable to update password right now. Please try again.",
        )

    return AuthResult(success=True, message="Password updated successfully.")
