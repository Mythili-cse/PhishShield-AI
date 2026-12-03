"""Safe URL validation and normalization without network access."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlparse, urlunparse

MAX_URL_LENGTH = 2048

_DISALLOWED_SCHEMES = {
    "javascript",
    "data",
    "vbscript",
    "file",
    "about",
    "blob",
    "ftp",
    "mailto",
    "tel",
}

_CONTROL_OR_WHITESPACE_RE = re.compile(r"[\x00-\x20\x7f]")
_SCHEME_PREFIX_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*):")
_HOSTNAME_LABEL_RE = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$")


@dataclass(frozen=True)
class ValidationResult:
    """Outcome of static URL validation and normalization."""

    is_valid: bool
    normalized_url: str
    error_message: str = ""
    scheme_assumed: bool = False


def _is_valid_ip_host(host: str) -> bool:
    """Return True when host is a valid IPv4 or bracketed/unbracketed IPv6 literal."""
    cleaned = host.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


def _is_valid_hostname(hostname: str) -> bool:
    """Validate an ASCII or punycode hostname or IP address."""
    if not hostname or len(hostname) > 253:
        return False

    if _is_valid_ip_host(hostname):
        return True

    # Support IDN by encoding via IDNA if non-ASCII characters are present.
    try:
        ascii_host = hostname.encode("idna").decode("ascii")
    except UnicodeError:
        return False

    if ascii_host.endswith("."):
        ascii_host = ascii_host[:-1]

    if not ascii_host or ".." in ascii_host:
        return False

    labels = ascii_host.split(".")
    if len(labels) < 2:
        return False

    if not all(_HOSTNAME_LABEL_RE.match(label) for label in labels):
        return False

    # Top-level label should not be purely numeric for domain names.
    if labels[-1].isdigit():
        return False

    return True


def validate_and_normalize_url(raw_url: str | None) -> ValidationResult:
    """Validate and normalize a URL string statically without visiting it.

    Rejects empty strings, control characters, excessively long inputs,
    non-HTTP(S) schemes, and malformed hosts.
    """
    if raw_url is None or not isinstance(raw_url, str):
        return ValidationResult(
            is_valid=False,
            normalized_url="",
            error_message="Please enter a valid web address to scan.",
        )

    candidate = raw_url.strip()
    if not candidate:
        return ValidationResult(
            is_valid=False,
            normalized_url="",
            error_message="Please enter a URL before starting a scan.",
        )

    if len(candidate) > MAX_URL_LENGTH:
        return ValidationResult(
            is_valid=False,
            normalized_url="",
            error_message=f"URL exceeds the maximum supported length of {MAX_URL_LENGTH} characters.",
        )

    if _CONTROL_OR_WHITESPACE_RE.search(candidate):
        return ValidationResult(
            is_valid=False,
            normalized_url="",
            error_message="URL contains spaces or unsupported control characters.",
        )

    scheme_assumed = False
    scheme_match = _SCHEME_PREFIX_RE.match(candidate)
    if scheme_match:
        scheme = scheme_match.group(1).lower()
        if scheme in _DISALLOWED_SCHEMES or scheme not in {"http", "https"}:
            return ValidationResult(
                is_valid=False,
                normalized_url="",
                error_message="Only standard web links (http or https) are supported.",
            )
        if not candidate.lower().startswith(("http://", "https://")):
            return ValidationResult(
                is_valid=False,
                normalized_url="",
                error_message="The web address format is incomplete. Use http:// or https://.",
            )
    else:
        if candidate.startswith("//"):
            candidate = f"http:{candidate}"
        else:
            candidate = f"http://{candidate}"
        scheme_assumed = True

    try:
        parsed = urlparse(candidate)
    except ValueError:
        return ValidationResult(
            is_valid=False,
            normalized_url="",
            error_message="The submitted URL could not be parsed safely.",
        )

    if parsed.scheme.lower() not in {"http", "https"}:
        return ValidationResult(
            is_valid=False,
            normalized_url="",
            error_message="Only standard web links (http or https) are supported.",
        )

    hostname = parsed.hostname
    if not hostname or not _is_valid_hostname(hostname):
        return ValidationResult(
            is_valid=False,
            normalized_url="",
            error_message="Please enter a URL with a valid domain name or IP address.",
        )

    # Validate explicit port if present.
    try:
        port = parsed.port
    except ValueError:
        return ValidationResult(
            is_valid=False,
            normalized_url="",
            error_message="The URL contains an invalid port number.",
        )

    # Rebuild normalized netloc (lowercase host, preserve userinfo/port if present).
    netloc_host = f"[{hostname.lower()}]" if ":" in hostname else hostname.lower()
    userinfo = ""
    if parsed.username is not None:
        userinfo = parsed.username
        if parsed.password is not None:
            userinfo = f"{userinfo}:{parsed.password}"
        userinfo = f"{userinfo}@"

    port_part = f":{port}" if port is not None else ""
    normalized_netloc = f"{userinfo}{netloc_host}{port_part}"

    normalized = urlunparse(
        (
            parsed.scheme.lower(),
            normalized_netloc,
            parsed.path or "",
            parsed.params or "",
            parsed.query or "",
            parsed.fragment or "",
        )
    )

    return ValidationResult(
        is_valid=True,
        normalized_url=normalized,
        error_message="",
        scheme_assumed=scheme_assumed,
    )
