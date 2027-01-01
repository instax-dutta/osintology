"""Shared parsing, formatting, and domain helpers."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from datetime import datetime, timezone
from urllib.parse import urlparse
from zoneinfo import ZoneInfo

IST = ZoneInfo("Asia/Kolkata")

ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07]*(?:\x07|\x1b\\)")
EMAIL_RE = re.compile(r"(?<![\w.+-])([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})(?![\w-])")
URL_RE = re.compile(r"https?://[^\s<>\"'()\[\]{}]+", re.IGNORECASE)
PHONE_RE = re.compile(
    r"(?<![\w@.])(?:\+\d{1,3}[\s.\-]?)?(?:\(\d{2,4}\)|\d{2,4})[\s.\-]?\d{3,4}[\s.\-]?\d{3,4}(?![\w])"
)
DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.IGNORECASE)

FREE_MAIL_DOMAINS = {
    "gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.in", "yahoo.co.uk", "ymail.com",
    "hotmail.com", "outlook.com", "live.com", "msn.com", "icloud.com", "me.com", "mac.com",
    "proton.me", "protonmail.com", "pm.me", "aol.com", "mail.com", "gmx.com", "gmx.net",
    "yandex.com", "yandex.ru", "zoho.com", "fastmail.com", "tutanota.com", "tuta.io",
}

NON_CORPORATE_DOMAINS = {
    "twitter.com", "x.com", "facebook.com", "instagram.com", "linkedin.com", "github.com",
    "github.io", "gitlab.com", "medium.com", "reddit.com", "youtube.com", "youtu.be",
    "tiktok.com", "telegram.org", "t.me", "discord.com", "discord.gg", "linktr.ee",
    "about.me", "gravatar.com", "pinterest.com", "tumblr.com", "mastodon.social",
    "threads.net", "bsky.app", "keybase.io", "wikipedia.org", "google.com", "goo.gl",
    "bit.ly", "tinyurl.com", "archive.org", "web.archive.org",
}

TWO_LEVEL_TLDS = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.in", "net.in",
    "org.in", "com.br", "com.sg", "co.jp", "co.nz", "co.za", "com.mx",
}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def format_ist(moment: datetime | None = None) -> str:
    moment = moment or datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    local = moment.astimezone(IST)
    hour = local.strftime("%I").lstrip("0") or "12"
    return f"{hour}:{local.strftime('%M')} {local.strftime('%p')} IST, {local.strftime('%b')} {local.day}, {local.year}"


def iso_to_ist(value: str | None) -> str:
    if not value:
        return "unknown"
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        return format_ist(moment)
    except (ValueError, TypeError):
        return str(value)


def strip_ansi(text: str | None) -> str:
    return ANSI_RE.sub("", text or "")


def safe_slug(value: str, max_len: int = 48) -> str:
    slug = re.sub(r"[^A-Za-z0-9._-]+", "_", value).strip("._-")
    return (slug or "item")[:max_len]


def dedupe(values: list[str], *, lower: bool = False) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        key = value.lower() if lower else value
        if key not in seen:
            seen.add(key)
            result.append(value)
    return result


def ensure_scheme(url: str) -> str:
    url = (url or "").strip()
    if url.startswith(("http://", "https://", "ftp://")):
        return url
    return "https://" + url.lstrip("/")


def truncate(text: str | None, limit: int = 500) -> str:
    text = " ".join((text or "").split())
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 1)].rstrip() + "…"


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def redact_secret(value: str) -> str:
    return f"sha256:{sha256_text(value)[:16]}"


def extract_emails(text: str | None) -> list[str]:
    found = [m.group(1).lower().rstrip(".") for m in EMAIL_RE.finditer(text or "")]
    return dedupe(found)


def extract_urls(text: str | None) -> list[str]:
    found = [m.group(0).rstrip(".,;:!?") for m in URL_RE.finditer(text or "")]
    return dedupe(found)


def _valid_phone(raw: str) -> str | None:
    raw = raw.strip()
    if re.fullmatch(r"\d{4}[-/]\d{1,2}[-/]\d{1,2}", raw):
        return None
    digits = re.sub(r"\D", "", raw)
    if not (8 <= len(digits) <= 15):
        return None
    if not (raw.startswith("+") or len(digits) >= 10 or re.search(r"[()\s.\-]", raw)):
        return None
    return " ".join(raw.split())


def extract_phones(text: str | None) -> list[str]:
    found: list[str] = []
    seen_digits: set[str] = set()
    for match in PHONE_RE.finditer(text or ""):
        candidate = _valid_phone(match.group(0))
        if not candidate:
            continue
        digits = re.sub(r"\D", "", candidate)
        if digits not in seen_digits:
            seen_digits.add(digits)
            found.append(candidate)
    return found


def host_from_url(url: str | None) -> str:
    try:
        parsed = urlparse(ensure_scheme(url or ""))
        return (parsed.hostname or "").lower().strip(".")
    except ValueError:
        return ""


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def registrable_domain(host: str | None) -> str:
    host = (host or "").lower().strip(".")
    if not host or is_ip(host) or "." not in host:
        return ""
    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in TWO_LEVEL_TLDS:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def is_domain_like(value: str | None) -> bool:
    return bool(value and DOMAIN_RE.match(value.strip().strip("/")))


def employer_domain(employer: str | None) -> str:
    employer = (employer or "").strip()
    if not employer:
        return ""
    if is_domain_like(employer):
        return registrable_domain(employer)
    slug = re.sub(r"[^a-z0-9]+", "-", employer.lower()).strip("-")
    return f"{slug}.com" if slug else ""


def candidate_domains(target, *, max_count: int | None = None) -> list[str]:
    """Candidate corporate domains from known data, employer included."""
    domains: list[str] = []
    for email in target.known_emails:
        domain = registrable_domain(email.rsplit("@", 1)[-1])
        if domain and domain not in FREE_MAIL_DOMAINS:
            domains.append(domain)
    emp = employer_domain(target.employer)
    if emp:
        domains.append(emp)
    for url in target.known_urls:
        domain = registrable_domain(host_from_url(url))
        if domain and domain not in NON_CORPORATE_DOMAINS and domain not in FREE_MAIL_DOMAINS:
            domains.append(domain)
    domains = dedupe(domains)
    return domains[:max_count] if max_count else domains


def extract_json(text: str | None):
    """Decode the first JSON object/array embedded in noisy CLI output."""
    cleaned = strip_ansi(text)
    decoder = json.JSONDecoder()
    for index, char in enumerate(cleaned):
        if char not in "[{":
            continue
        try:
            value, _ = decoder.raw_decode(cleaned[index:])
            return value
        except json.JSONDecodeError:
            continue
    return None


def parse_json_lines(text: str | None) -> list:
    items = []
    for line in strip_ansi(text).splitlines():
        line = line.strip()
        if not line or line[0] not in "[{":
            continue
        try:
            items.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return items


def normalize_phone_digits(phone: str) -> str:
    return re.sub(r"\D", "", phone or "")
