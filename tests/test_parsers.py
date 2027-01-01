"""Parser-level tests for every wrapper: realistic CLI output in, normalized structures out."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from conftest import make_fixture_docs

from osint.config import Config, DEFAULT_CONFIG, deep_merge
from osint.util import redact_secret
from osint.wrappers import breach, documents, domain, email as email_mod, google, phone, reverse_image, sites, username

# ---------------------------------------------------------------------------
# username
# ---------------------------------------------------------------------------
def test_parse_sherlock_handles_ansi_and_both_line_formats():
    text = (
        "\x1b[1;92m[*] Checking username ada_example on:\x1b[0m\n"
        "[+] GitHub: https://github.com/ada_example\n"
        "https://example.com/ada_example\n"
        "[-] Twitter: https://twitter.com/ada_example\n"
    )
    hits = username.parse_sherlock(text, "ada_example")
    assert [(h["site"], h["url"], h["found_by"]) for h in hits] == [
        ("GitHub", "https://github.com/ada_example", ["sherlock"]),
        ("example.com", "https://example.com/ada_example", ["sherlock"]),
    ]


def test_parse_maigret_payload_filters_unclaimed_low_confidence_and_similar():
    payload = {
        "sites": [
            {"sitename": "GitHub", "url_user": "https://github.com/ada_example",
             "status": {"status": "Claimed", "ids": {"fullname": "Ada"}, "confidence": "high"}},
            {"sitename": "AvailableSite", "url_user": "https://available.example/ada_example",
             "status": {"status": "Available"}},
            {"sitename": "LowConf", "url_user": "https://low.example/ada_example",
             "status": {"status": "Claimed", "confidence": "low"}},
            {"sitename": "Similar", "url_user": "https://similar.example/other", "is_similar": True,
             "status": {"status": "Claimed", "confidence": "high"}},
            {"sitename": "NoUrl", "url_main": "https://nourl.example/",
             "status": {"status": "Claimed", "confidence": "medium", "ids": {}}},
            {"sitename": "BadUrl", "url_user": "ftp://bad.example/ada", "status": "Claimed"},
        ]
    }
    hits = username.parse_maigret_payload(payload, "ada_example")
    assert [(h["site"], h["url"], h["maigret_confidence"]) for h in hits] == [
        ("GitHub", "https://github.com/ada_example", "high"),
        ("NoUrl", "https://nourl.example/ada_example", "medium"),
    ]
    assert hits[0]["ids"] == {"fullname": "Ada"}


def test_parse_maigret_stdout_conf_filter():
    text = (
        "[+] [conf high] GitHub: https://github.com/ada_example\n"
        "[+] [conf low] LowSite: https://low.example/ada_example\n"
        "[+] Example Site: https://example.com/ada_example\n"
        "[-] Missing: https://missing.example/ada\n"
    )
    hits = username.parse_maigret_stdout(text, "ada_example")
    assert [(h["site"], h["maigret_confidence"]) for h in hits] == [
        ("GitHub", "high"), ("Example Site", "medium"),
    ]


def test_parse_profile_html_extracts_bio_followers_join_date_avatar():
    html = """
    <html><head><title>Ada Example (ada_example) · GitHub</title>
    <meta property="og:image" content="/avatar.png">
    </head><body>
    <span class="p-name">Ada Lovelace Example</span>
    <div class="p-note">Researcher building <b>analytical engines</b>.</div>
    <a href="/followers">123 followers</a>
    <span>Joined March 4, 2015</span>
    </body></html>
    """
    profile = username.parse_profile_html(html, "https://github.com/ada_example")
    assert profile["display_name"] == "Ada Lovelace Example"
    assert profile["bio"] == "Researcher building analytical engines."
    assert profile["followers"] == "123"
    assert profile["join_date"] == "March 4, 2015"
    assert profile["avatar_url"] == "https://github.com/avatar.png"


def test_parse_profile_html_prefers_jsonld():
    html = """
    <html><head><script type="application/ld+json">
    {"@type": "Person", "name": "Ada Lovelace Example", "description": "Engine analyst",
     "image": {"url": "https://cdn.example/ada.jpg"}, "dateCreated": "2015-03-04",
     "interactionStatistic": {"userInteractionCount": 4321}}
    </script></head><body></body></html>
    """
    profile = username.parse_profile_html(html, "https://example.com/ada")
    assert profile["display_name"] == "Ada Lovelace Example"
    assert profile["bio"] == "Engine analyst"
    assert profile["followers"] == "4321"
    assert profile["join_date"] == "2015-03-04"
    assert profile["avatar_url"] == "https://cdn.example/ada.jpg"


def test_merge_matches_dedupes_by_url_and_merges_sources():
    sherlock_hits = [
        {"site": "GitHub", "url": "https://github.com/ada_example/", "username": "ada", "found_by": ["sherlock"]},
        {"site": "OnlySherlock.example", "url": "https://onlysherlock.example/ada", "username": "ada", "found_by": ["sherlock"]},
    ]
    maigret_hits = [
        {"site": "GitHub", "url": "https://github.com/ada_example", "username": "ada", "found_by": ["maigret"],
         "maigret_confidence": "high", "ids": {"fullname": "Ada"}},
    ]
    merged = username.merge_matches(sherlock_hits, maigret_hits)
    assert len(merged) == 2
    github = merged[0]
    assert github["site"] == "GitHub"
    assert github["found_by"] == ["sherlock", "maigret"]
    assert github["maigret_confidence"] == "high"
    assert github["ids"] == {"fullname": "Ada"}
    assert merged[1]["found_by"] == ["sherlock"]


# ---------------------------------------------------------------------------
# email
# ---------------------------------------------------------------------------
def test_parse_holehe_extracts_positive_sites_only():
    text = "\x1b[0m[*] Checking\n[+] github.com\n[+] gitlab.com\n[-] twitter.com\n[+] https://ignored\n"
    assert email_mod.parse_holehe(text) == ["github.com", "gitlab.com"]


def test_parse_h8mail_redacts_passwords():
    payload = {
        "targets": [
            {
                "target": "ada.example@example.com", "pwn_num": 1,
                "data": [["SOURCE:hibp", "Breach:ExampleBreach", "Password:SuperSecret123", "URL:https://example.com/breach"]],
            },
            {"target": "none@example.com", "pwn_num": 0, "data": []},
        ]
    }
    records = email_mod.parse_h8mail_payload(payload)
    assert len(records) == 1
    record = records[0]
    assert record["email"] == "ada.example@example.com"
    assert record["breach"] == "ExampleBreach"
    assert record["source"] == "hibp"
    assert record["url"] == "https://example.com/breach"
    assert record["password_exposed_redacted"] is True
    assert "Password" not in record["fields"]
    assert "SuperSecret123" not in json.dumps(records)


def test_redact_passwords_in_text():
    raw = "Found breach: ExampleBreach Password: SuperSecret123 URL: https://example.com/breach"
    redacted = email_mod._redact_passwords_in_text(raw)
    assert "SuperSecret123" not in redacted
    assert "Password: <redacted>" in redacted
    assert "ExampleBreach" in redacted


def test_parse_emailrep_keeps_only_scalar_details():
    payload = {
        "email": "ada.example@example.com", "reputation": "high", "suspicious": False, "references": 3,
        "details": {"credentials_leaked": True, "profiles": ["github", "linkedin"]},
        "summary": "high reputation",
    }
    parsed = email_mod.parse_emailrep(payload, "ada.example@example.com")
    assert parsed["status"] == "ok"
    assert parsed["reputation"] == "high"
    assert parsed["details"] == {"credentials_leaked": True}
    assert email_mod.parse_emailrep("garbage", "x@example.com")["status"] == "unparsed"


def test_smtp_verify_invalid_email_and_confidence_table():
    result = email_mod.smtp_verify_one("not-an-email")
    assert result["status"] == "invalid" and result["error"] == "not an email address"
    assert email_mod.smtp_verify_one("user@")["status"] == "invalid"
    assert email_mod.smtp_result_confidence("deliverable")[0] == 0.85
    assert email_mod.smtp_result_confidence("catch_all")[0] == 0.55
    assert email_mod.smtp_result_confidence("unknown-status")[0] == 0.30


def test_write_h8mail_ini_permissions_and_content(tmp_path: Path):
    path = tmp_path / "cfg" / "h8mail.ini"
    email_mod.write_h8mail_ini(path, {"hibp": "k1", "hunterio": ""})
    text = path.read_text(encoding="utf-8")
    assert "[h8mail]" in text and "hibp = k1" in text and "hunterio" not in text
    assert (path.stat().st_mode & 0o777) == 0o600


# ---------------------------------------------------------------------------
# phone
# ---------------------------------------------------------------------------
def test_parse_phoneinfoga_box_and_json():
    box = """
┌──────────────────────────┐
│ Number: +14155550100     │
│ Country: United States   │
│ Carrier: Example Mobile  │
│ Line type: Mobile        │
└──────────────────────────┘
"""
    fields = phone.parse_phoneinfoga(box)
    assert fields["number"] == "+14155550100"
    assert fields["country"] == "United States"
    assert fields["carrier"] == "Example Mobile"
    assert fields["line_type"] == "Mobile"

    payload = json.dumps({"e164": "+14155550100", "carrier": "Example Mobile", "line_type": "mobile"})
    assert phone.parse_phoneinfoga(payload) == {"e164": "+14155550100", "carrier": "Example Mobile", "line_type": "mobile"}
    assert phone.parse_phoneinfoga("") == {}


# ---------------------------------------------------------------------------
# domain
# ---------------------------------------------------------------------------
def test_parse_theharvester_stdout_and_normalize():
    text = """
[*] Emails found:
------------------
Ada@Example.com
ceo@example.com
[*] Hosts found:
------------------
mail.example.com:93.184.216.34
vpn.example.com:93.184.216.34
not a host
[*] IPs found:
----------------
93.184.216.34
"""
    raw = domain.parse_theharvester_stdout(text)
    assert raw["emails"] == ["ada@example.com", "ceo@example.com"]
    assert raw["hosts"] == ["mail.example.com:93.184.216.34", "vpn.example.com:93.184.216.34", "not a host"]
    assert raw["ips"] == ["93.184.216.34"]

    normalized = domain.normalize_harvester_bucket("example.com", raw)
    assert normalized["emails"] == ["ada@example.com", "ceo@example.com"]
    assert normalized["hosts"] == ["mail.example.com", "vpn.example.com"]
    assert normalized["host_ips"] == {"mail.example.com": "93.184.216.34", "vpn.example.com": "93.184.216.34"}


def test_parse_recon_ng_stdout_and_script():
    text = "mail.example.com\nvpn.example.com\ncontact@example.com\nexample.com\nother.org\n"
    parsed = domain.parse_recon_ng_stdout(text, "example.com")
    assert parsed == {"hosts": ["mail.example.com", "vpn.example.com"], "emails": ["contact@example.com"]}
    script = domain.build_recon_ng_script("ws", "example.com")
    assert "options set SOURCE example.com" in script and "workspace create" not in script


# ---------------------------------------------------------------------------
# google (ghunt)
# ---------------------------------------------------------------------------
def test_normalize_ghunt_strips_secret_like_fields():
    payload = {
        "email": "ada.example@example.com",
        "profile": {"name": "Ada Lovelace Example", "profile_picture": "https://example.com/a.jpg", "description": "Engine analyst"},
        "gaia_id": "1234567890",
        "services": [{"name": "YouTube"}, "Photos"],
        "token": "SECRET-TOKEN", "cookies": "SECRET-COOKIE",
        "extra": {"auth_token": "SECRET"},
    }
    account = google.normalize_ghunt(payload, "ada.example@example.com")
    assert account["status"] == "ok"
    assert account["name"] == "Ada Lovelace Example"
    assert account["gaia_id"] == "1234567890"
    assert account["profile_picture"] == "https://example.com/a.jpg"
    assert account["services"] == ["YouTube", "Photos"]
    dumped = json.dumps(account)
    assert "SECRET" not in dumped
    assert google._is_error_payload(account) is False
    assert google._is_error_payload({"error": "not found"}) is True
    assert google._is_error_payload({}) is True


# ---------------------------------------------------------------------------
# breach (mosint / spiderfoot)
# ---------------------------------------------------------------------------
def test_normalize_mosint_payload_extracts_structured_entities():
    payload = {
        "email": "ada.example@example.com",
        "breaches": [{"name": "ExampleBreach", "date": "2020-01-15", "description": "leaked credentials"}],
        "names": ["Ada Lovelace Example"],
        "services": ["github.com"],
        "urls": ["https://github.com/ada_example"],
    }
    result = breach.normalize_mosint_payload(payload, "ada.example@example.com")
    assert result["status"] == "ok"
    assert "ExampleBreach" in result["breaches"]
    assert "Ada Lovelace Example" in result["names"]
    assert result["services"] == ["github.com"]
    assert result["urls"] == ["https://github.com/ada_example"]
    assert result["emails"] == ["ada.example@example.com"]


def test_normalize_mosint_payload_falls_back_to_text():
    text = "Breach: ExampleLeak\nPwned in 2021\nName: Ada Lovelace\ncontact: leak@example.com\n"
    result = breach.normalize_mosint_payload(None, "ada.example@example.com", fallback_text=text)
    assert "leak@example.com" in result["emails"]
    assert any("ExampleLeak" in b for b in result["breaches"])
    assert "Ada Lovelace" in result["names"]
    assert result["top_keys"] == ["text"]


def test_spiderfoot_plan_skips_shodan_without_key():
    def make_ctx(shodan: str):
        cfg = Config(deep_merge(DEFAULT_CONFIG, {"api_keys": {"shodan": shodan}}))
        return SimpleNamespace(config=cfg, api_key=cfg.api_key)

    plan = breach.spiderfoot_plan(make_ctx(""), ["a@example.com"], ["ada"], ["example.com"])
    assert plan == [
        {"target": "a@example.com", "modules": ["sfp_email"]},
        {"target": "ada", "modules": ["sfp_accounts", "sfp_social"]},
        {"target": "example.com", "modules": ["sfp_whois", "sfp_dnsresolve"]},
    ]
    plan_with_key = breach.spiderfoot_plan(make_ctx("shodan-key"), ["a@example.com"], ["ada"], ["example.com"])
    assert "sfp_shodan" in plan_with_key[-1]["modules"]


def test_parse_spiderfoot_events_handles_jsonl_arrays_and_bad_lines():
    text = (
        '{"type": "EMAILADDR", "data": "a@example.com", "module": "sfp_email"}\n'
        'not json\n'
        '[{"type": "DOMAIN_NAME", "data": "sf.example.com", "module": "sfp_dnsresolve"},'
        ' {"type": "SOCIAL_MEDIA", "data": "https://social.example.com/ada", "module": "sfp_social"}]\n'
        '{"type": "NO_DATA"}\n'
    )
    events = breach.parse_spiderfoot_events(text)
    assert [(e["type"], e["data"]) for e in events] == [
        ("EMAILADDR", "a@example.com"),
        ("DOMAIN_NAME", "sf.example.com"),
        ("SOCIAL_MEDIA", "https://social.example.com/ada"),
    ]


# ---------------------------------------------------------------------------
# sites
# ---------------------------------------------------------------------------
def test_parse_exiftool_group_tag_lines():
    text = "[EXIF]          Artist                          : Ada Lovelace Example\n[File]          FileSize                        : 1234\n"
    assert sites.parse_exiftool(text) == {"EXIF:Artist": "Ada Lovelace Example", "File:FileSize": "1234"}


def test_parse_curl_headers_multiple_blocks_and_continuations():
    text = (
        "HTTP/1.1 301 Moved Permanently\r\n"
        "Location: https://example.com/\r\n"
        "Server: TestServer/1.0\r\n"
        "X-Long: part one\r\n"
        "   part two\r\n"
        "\r\n"
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/html\r\n"
        "\r\n"
    )
    blocks = sites.parse_curl_headers(text)
    assert [b["status_code"] for b in blocks] == [301, 200]
    assert blocks[0]["headers"]["location"] == "https://example.com/"
    assert blocks[0]["headers"]["x-long"] == "part one part two"
    assert blocks[1]["headers"]["content-type"] == "text/html"


def test_wayback_archive_url_parsing():
    text = "SavePageNow\nArchive URL: https://web.archive.org/web/20240102030405/https://example.com/page.html\n"
    assert sites.parse_wayback(text) == "https://web.archive.org/web/20240102030405/https://example.com/page.html"
    assert sites.parse_wayback("boom") is None


def test_trufflehog_redaction_end_to_end():
    secret = "AKIAIOSFODNN7EXAMPLE"
    line = json.dumps({"DetectorName": "AWS", "Verified": True, "Raw": secret,
                       "SourceMetadata": {"Data": {"Filesystem": {"file": "page.html", "line": 3}}}})
    filtered = sites.redact_trufflehog_line(line)
    assert secret not in filtered
    findings = sites.parse_trufflehog(filtered)
    assert len(findings) == 1
    assert findings[0]["secret_redacted"] == redact_secret(secret)
    assert findings[0]["verified"] is True
    assert findings[0]["file"] == "page.html" and findings[0]["line"] == 3
    assert secret not in json.dumps(findings)


def test_filter_indicator_lines():
    text = "author: ada@example.com\nnoise line\nuser=ada_example\n@handle\n"
    assert sites.filter_indicator_lines(text) == ["author: ada@example.com", "user=ada_example", "@handle"]


# ---------------------------------------------------------------------------
# documents
# ---------------------------------------------------------------------------
def test_parse_metagoofil_collects_files_and_urls(tmp_path: Path):
    out_dir = tmp_path / "meta"
    out_dir.mkdir()
    (out_dir / "report.pdf").write_bytes(b"%PDF")
    parsed = documents.parse_metagoofil("Downloaded http://example.com/files/report.pdf ok", out_dir)
    assert parsed["files"] == [str(out_dir / "report.pdf")]
    assert parsed["urls"] == ["http://example.com/files/report.pdf"]


def test_analyze_document_pdf_and_docx(tmp_path: Path):
    docs_dir = tmp_path / "docs"
    make_fixture_docs(docs_dir)

    pdf = documents.analyze_document(docs_dir / "report.pdf", max_pages=5, max_file_mb=5, target_name="Ada Lovelace Example")
    assert pdf["status"] == "parsed", pdf
    assert pdf["type"] == "pdf" and pdf["pages"] == 1
    assert "ada.leak@example.com" in pdf["emails"]
    assert any("415" in p and "0100" in p for p in pdf["phones"]), pdf["phones"]
    assert "Ada Lovelace Example" in pdf["names"]
    assert pdf["sha256"] and len(pdf["sha256"]) == 64

    docx_doc = documents.analyze_document(docs_dir / "memo.docx", max_pages=5, max_file_mb=5, target_name="Ada Lovelace Example")
    assert docx_doc["status"] == "parsed", docx_doc
    assert docx_doc["type"] == "docx"
    assert "memo.contact@example.com" in docx_doc["emails"]
    assert "Grace Hopper Example" in docx_doc["names"]
    assert docx_doc["metadata"].get("author") == "Ada Lovelace Example"


def test_analyze_document_skips_unsupported_and_errors_missing(tmp_path: Path):
    txt = tmp_path / "note.txt"
    txt.write_text("hello", encoding="utf-8")
    skipped = documents.analyze_document(txt, max_pages=5, max_file_mb=5, target_name=None)
    assert skipped["status"] == "skipped" and "unsupported" in skipped["error"]

    missing = documents.analyze_document(tmp_path / "nope.pdf", max_pages=5, max_file_mb=5, target_name=None)
    assert missing["status"] == "error" and "FileNotFoundError" in missing["error"]

    oversized = documents.analyze_document(txt, max_pages=5, max_file_mb=0.0, target_name=None)
    assert oversized["status"] == "skipped" and "max_file_mb" in oversized["error"]


# ---------------------------------------------------------------------------
# reverse image
# ---------------------------------------------------------------------------
def test_reverse_image_urls_and_link_extraction():
    lens = reverse_image.build_search_url("google_lens", "https://example.com/avatar.png")
    assert lens == "https://lens.google.com/uploadbyurl?url=https%3A%2F%2Fexample.com%2Favatar.png"
    yandex = reverse_image.build_search_url("yandex", "https://example.com/avatar.png")
    assert yandex.startswith("https://yandex.com/images/search?rpt=imageview&url=")
    assert reverse_image.build_search_url("unknown", "https://example.com/a.png") is None

    html = """
    <a href="https://www.google.com/search?q=ada">Google noise</a>
    <a href="https://yandex.ru/images/ada">Yandex noise</a>
    <a href="https://encrypted-tbn0.gstatic.com/img">gstatic</a>
    <a href="javascript:void(0)">js</a>
    <a href="/url?q=https://other.example.com">relative google</a>
    <a href="https://match.example.com/ada">Ada Match</a>
    <a href="https://match.example.com/ada">duplicate</a>
    <a href="https://second.example.org/profile">Second</a>
    """
    results = reverse_image.extract_result_links(html, "https://lens.google.com/uploadbyurl?url=x", "google_lens", max_results=10)
    assert results == [
        {"url": "https://match.example.com/ada", "title": "Ada Match"},
        {"url": "https://second.example.org/profile", "title": "Second"},
    ]
    assert len(reverse_image.extract_result_links(html, "https://lens.google.com/x", "google_lens", max_results=1)) == 1
