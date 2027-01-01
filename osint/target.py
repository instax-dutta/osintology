"""Target loading and validation for target.json."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


def _as_list(value: Any, field_name: str) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        items = [value]
    elif isinstance(value, (list, tuple)):
        items = list(value)
    else:
        raise ValueError(f"{field_name} must be null, a string, or a list")
    result: list[str] = []
    for item in items:
        if item is None:
            continue
        text = str(item).strip()
        if text:
            result.append(text)
    return result


def _dedupe(values: list[str], *, lower: bool = False) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        key = value.lower() if lower else value
        if key not in seen:
            seen.add(key)
            result.append(value)
    return result


def _as_text(value: Any, field_name: str) -> str | None:
    if value is None:
        return None
    if isinstance(value, (str, int, float)):
        text = str(value).strip()
        return text or None
    raise ValueError(f"{field_name} must be null or a string")


def _ensure_scheme(url: str) -> str:
    if url.startswith(("http://", "https://", "ftp://")):
        return url
    return "https://" + url.lstrip("/")


@dataclass
class Target:
    full_name: str | None = None
    known_emails: list[str] = field(default_factory=list)
    known_usernames: list[str] = field(default_factory=list)
    known_phones: list[str] = field(default_factory=list)
    known_urls: list[str] = field(default_factory=list)
    city: str | None = None
    employer: str | None = None
    dob: str | None = None
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def primary_email(self) -> str | None:
        return self.known_emails[0] if self.known_emails else None

    @property
    def primary_username(self) -> str | None:
        return self.known_usernames[0] if self.known_usernames else None

    def as_dict(self) -> dict[str, Any]:
        return {
            "full_name": self.full_name,
            "known_emails": self.known_emails,
            "known_usernames": self.known_usernames,
            "known_phones": self.known_phones,
            "known_urls": self.known_urls,
            "city": self.city,
            "employer": self.employer,
            "dob": self.dob,
        }


def load_target(path: str | Path) -> Target:
    target_path = Path(path)
    if not target_path.exists():
        raise FileNotFoundError(f"Target file not found: {target_path}")
    try:
        data = json.loads(target_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"target.json is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("target.json must contain a JSON object")

    emails = [email.lower() for email in _as_list(data.get("known_emails"), "known_emails")]
    usernames = [u.lstrip("@") for u in _as_list(data.get("known_usernames"), "known_usernames")]
    phones = _as_list(data.get("known_phones"), "known_phones")
    urls = [_ensure_scheme(u) for u in _as_list(data.get("known_urls"), "known_urls")]

    target = Target(
        full_name=_as_text(data.get("full_name"), "full_name"),
        known_emails=_dedupe(emails, lower=True),
        known_usernames=_dedupe(usernames, lower=True),
        known_phones=_dedupe(phones),
        known_urls=_dedupe(urls),
        city=_as_text(data.get("city"), "city"),
        employer=_as_text(data.get("employer"), "employer"),
        dob=_as_text(data.get("dob"), "dob"),
        raw=data,
    )
    if not any(
        [
            target.full_name,
            target.known_emails,
            target.known_usernames,
            target.known_phones,
            target.known_urls,
        ]
    ):
        raise ValueError(
            "target.json needs at least one actionable field: full_name, known_emails, "
            "known_usernames, known_phones, or known_urls"
        )
    return target
