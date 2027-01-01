"""Unit tests for shared parsing/formatting helpers in osint.util."""

from __future__ import annotations

from datetime import datetime, timezone

from osint.confidence import account_confidence, confidence_label
from osint.util import (
    candidate_domains,
    dedupe,
    employer_domain,
    ensure_scheme,
    extract_emails,
    extract_json,
    extract_phones,
    extract_urls,
    format_ist,
    host_from_url,
    is_domain_like,
    iso_to_ist,
    normalize_phone_digits,
    parse_json_lines,
    redact_secret,
    registrable_domain,
    safe_slug,
    strip_ansi,
    truncate,
)
from osint.target import Target


def test_extract_emails_lowercases_dedupes_and_strips_punctuation():
    text = "Mail Ada@Example.com, ada@example.com or (bob.smith+tag@sub.example.co.uk)."
    assert extract_emails(text) == ["ada@example.com", "bob.smith+tag@sub.example.co.uk"]


def test_extract_phones_accepts_real_numbers_and_rejects_dates():
    text = "Call +1 415 555 0100 or (415) 555-0100. Signed 2020-01-15, born 1990-12-10."
    phones = extract_phones(text)
    assert phones[0] == "+1 415 555 0100"
    assert any("555-0100" in p for p in phones)
    assert all(p not in ("2020-01-15", "1990-12-10") for p in phones)
    assert extract_phones("no phones here") == []


def test_extract_urls_trims_trailing_punctuation():
    text = "See https://example.com/page.html. Also (http://example.org/a?b=1),"
    assert extract_urls(text) == ["https://example.com/page.html", "http://example.org/a?b=1"]


def test_extract_json_finds_object_inside_noisy_output():
    noisy = "[*] banner\n[+] result: {\"a\": 1, \"b\": [2, 3]}\ntrailing"
    assert extract_json(noisy) == {"a": 1, "b": [2, 3]}
    assert extract_json("no json at all") is None


def test_parse_json_lines_ignores_broken_lines():
    text = 'banner\n{"a": 1}\nnot json\n[1, 2]\n{bad'
    assert parse_json_lines(text) == [{"a": 1}, [1, 2]]


def test_strip_ansi_removes_color_codes():
    assert strip_ansi("\x1b[32m[+]\x1b[0m github.com") == "[+] github.com"


def test_safe_slug_truncates_and_replaces():
    assert safe_slug("a@b.com") == "a_b.com"
    assert safe_slug("../../etc/passwd") == "etc_passwd"
    assert len(safe_slug("x" * 200)) == 48
    assert safe_slug("") == "item"


def test_redact_secret_is_stable_and_never_echoes_plaintext():
    token = "AKIAIOSFODNN7EXAMPLE"
    redacted = redact_secret(token)
    assert token not in redacted
    assert redacted.startswith("sha256:") and len(redacted) == len("sha256:") + 16
    assert redacted == redact_secret(token)
    assert redacted != redact_secret(token + "x")


def test_registrable_domain_handles_two_level_tlds_and_ips():
    assert registrable_domain("mail.sub.example.co.uk") == "example.co.uk"
    assert registrable_domain("www.example.com") == "example.com"
    assert registrable_domain("127.0.0.1") == ""
    assert host_from_url("https://Example.COM/x") == "example.com"
    assert is_domain_like("example.com") and not is_domain_like("not a domain")


def test_employer_domain_and_candidate_domains():
    assert employer_domain("Analytical Engines Ltd") == "analytical-engines-ltd.com"
    assert employer_domain("example.org") == "example.org"
    assert employer_domain("") == ""
    target = Target(
        known_emails=["ada@corp.example.com", "ada@gmail.com"],
        known_urls=["https://github.com/ada", "https://blog.corp2.io/post"],
        employer="Analytical Engines Ltd",
    )
    # Registrable domains only: subdomains collapse, free-mail and social hosts are dropped.
    domains = candidate_domains(target)
    assert domains == ["example.com", "analytical-engines-ltd.com", "corp2.io"]
    assert candidate_domains(target, max_count=1) == ["example.com"]


def test_format_ist_and_iso_to_ist():
    assert format_ist(datetime(2026, 12, 30, 15, 4, tzinfo=timezone.utc)) == "8:34 PM IST, Dec 30, 2026"
    # Midnight IST rolls to the next calendar day and uses 12 AM, not 0 AM.
    assert format_ist(datetime(2026, 12, 30, 18, 30, tzinfo=timezone.utc)) == "12:00 AM IST, Dec 31, 2026"
    assert iso_to_ist("2026-12-30T15:04:00+00:00") == "8:34 PM IST, Dec 30, 2026"
    assert iso_to_ist(None) == "unknown"


def test_dedupe_truncate_and_misc_helpers():
    assert dedupe(["A", "a", "B"], lower=True) == ["A", "B"]
    assert truncate("  a   b  ", 10) == "a b"
    assert truncate("abcdefghij", 5).endswith("…")
    assert ensure_scheme("example.com/x") == "https://example.com/x"
    assert ensure_scheme("http://example.com") == "http://example.com"
    assert normalize_phone_digits("+1 (415) 555-0100") == "14155550100"


def test_confidence_helpers():
    assert confidence_label(0.9) == "high"
    assert confidence_label(0.7) == "medium"
    assert confidence_label(0.5) == "low"
    assert confidence_label(0.1) == "very low"
    score, reason = account_confidence(["sherlock", "maigret"], "high")
    assert score == 0.90 and "Sherlock and Maigret" in reason
    bumped, _ = account_confidence(["sherlock", "maigret"], "high", name_match=True)
    assert bumped == 0.95
    assert account_confidence(["sherlock"])[0] == 0.60
    assert account_confidence(["maigret"], "medium")[0] == 0.68
