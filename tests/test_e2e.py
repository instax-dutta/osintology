"""End-to-end tests: drive run_all.main against the local HTTP server and fake CLI shims."""

from __future__ import annotations

import json
import sqlite3
import stat
import sys
from pathlib import Path

import yaml
from conftest import project_config

import report_generator
import run_all

SECRET_PASSWORD = "SuperSecret123"
SECRET_TOKEN = "AKIAIOSFODNN7EXAMPLE"

EXPECTED_TOOLS = {
    "sherlock", "maigret", "holehe", "h8mail", "emailrep", "phoneinfoga", "theHarvester",
    "recon-ng", "ghunt", "mosint", "spiderfoot", "exiftool", "strings", "curl", "waybackpy",
    "trufflehog", "metagoofil",
}


def _run(ws: dict, *extra: str) -> int:
    return run_all.main(["--root", str(ws["proj"]), "--target", str(ws["target_path"]), "--config", str(ws["config"]), *extra])


def _rows(db: Path, sql: str, params: tuple = ()) -> list[sqlite3.Row]:
    conn = sqlite3.connect(db)
    conn.row_factory = sqlite3.Row
    try:
        return conn.execute(sql, params).fetchall()
    finally:
        conn.close()


def test_full_pipeline_with_shims(workspace):
    ws = workspace
    root: Path = ws["proj"]
    base: str = ws["http_base"]
    assert _run(ws) == 0

    # --- top-level artifacts -------------------------------------------------
    for name in ("results.sqlite", "summary.md", "report.md", "avatars.txt"):
        assert (root / name).exists(), name
    summary = (root / "summary.md").read_text(encoding="utf-8")
    report = (root / "report.md").read_text(encoding="utf-8")
    for section in ("## 1. Identity Summary", "## 2. Accounts by Platform", "## 3. Emails", "## 4. Phones",
                    "## 5. Breaches and Leaked Credentials", "## 6. Documents", "## 7. Domains, Sites, and Infrastructure",
                    "## 8. Timeline", "## 9. Confidence and Coverage", "## 10. Methodology and Caveats"):
        assert section in report, section

    # --- run row and per-module statuses ------------------------------------
    db = root / "results.sqlite"
    run = _rows(db, "SELECT * FROM runs")[0]
    assert run["status"] == "completed" and run["finished_at"]
    assert run["run_id"].startswith("run-")
    combined = {name: json.loads((root / "out" / name / "combined.json").read_text()) for name in
                ("username", "email", "phone", "domain", "google", "sites", "breach", "documents", "reverse_image")}
    assert combined["username"]["status"] == "ok"
    assert combined["email"]["status"] == "ok"
    assert combined["phone"]["status"] == "ok"
    assert combined["domain"]["status"] == "ok"
    assert combined["google"]["status"] == "ok"
    assert combined["sites"]["status"] == "ok"
    assert combined["breach"]["status"] == "ok"
    assert combined["documents"]["status"] == "ok"
    assert combined["reverse_image"]["status"] == "skipped"
    for name, result in combined.items():
        assert f"| {name} | {result['status']} |" in summary, name

    # --- tool coverage: every wrapped CLI actually ran ---------------------
    tool_statuses = {(r["tool"], r["status"]) for r in _rows(db, "SELECT tool, status FROM tool_runs")}
    for tool in EXPECTED_TOOLS:
        assert any(t == tool and s == "ok" for t, s in tool_statuses), tool
    # emailrep fails once and succeeds on the retry
    emailrep_runs = _rows(db, "SELECT * FROM tool_runs WHERE tool = 'emailrep'")
    assert len(emailrep_runs) == 1 and emailrep_runs[0]["attempts"] == 2 and emailrep_runs[0]["status"] == "ok"
    # tools that were disabled/skipped are recorded, not silently dropped
    assert ("smtp_verify", "skipped") in tool_statuses
    assert ("google_dorks", "skipped") in tool_statuses
    assert ("google_lens", "skipped") in tool_statuses and ("yandex", "skipped") in tool_statuses
    # raw files exist for shelled-out tools
    for raw in ("out/username/sherlock.raw", "out/username/maigret.raw", "out/email/holehe.raw", "out/email/h8mail.raw",
                "out/email/emailrep.raw", "out/phone/phoneinfoga.raw", "out/domain/theHarvester.raw", "out/domain/recon-ng.raw",
                "out/google/ghunt.raw", "out/breach/mosint.raw", "out/breach/spiderfoot.raw", "out/sites/exiftool.raw",
                "out/sites/strings.raw", "out/sites/curl.raw", "out/sites/waybackpy.raw", "out/sites/trufflehog.raw",
                "out/documents/metagoofil.raw"):
        assert (root / raw).exists(), raw
    for log in ("orchestrator", "username", "email", "phone", "domain", "google", "sites", "breach", "documents", "reverse_image"):
        assert (root / "logs" / f"{log}.log").exists(), log

    # --- username accounts, enrichment, snapshots, avatars -----------------
    accounts = {r["url"]: r for r in _rows(db, "SELECT * FROM findings WHERE kind = 'account'")}
    gh = accounts[f"{base}/github/ada_example"]
    assert gh["source_tool"] == "sherlock+maigret"
    assert gh["confidence"] == 0.95  # both tools + name match bonus
    gh_details = json.loads(gh["details_json"])
    assert gh_details["profile"]["bio"] == "Researcher building analytical engines."
    assert gh_details["profile"]["followers"] == "123"
    assert gh_details["profile"]["join_date"] == "March 4, 2015"
    assert gh_details["profile"]["avatar_url"] == f"{base}/avatar.png"
    assert gh_details["html_snapshot"].startswith("out/username/html/") and (root / gh_details["html_snapshot"]).exists()

    ex = accounts[f"{base}/example/ada_example"]
    assert ex["source_tool"] == "sherlock+maigret" and ex["confidence"] == 0.90
    ex_details = json.loads(ex["details_json"])
    assert ex_details["profile"]["bio"] == "Analytical engine enthusiast"
    assert ex_details["profile"]["avatar_url"] == f"{base}/avatar2.png"
    assert (root / ex_details["html_snapshot"]).exists()

    avatars = (root / "avatars.txt").read_text().splitlines()
    assert avatars == [f"{base}/avatar.png", f"{base}/avatar2.png"]
    avatar_findings = {r["value"] for r in _rows(db, "SELECT value FROM findings WHERE kind = 'avatar'")}
    assert {f"{base}/avatar.png", f"{base}/avatar2.png", "https://example.com/ghunt-avatar.jpg"} <= avatar_findings

    # --- email vector -------------------------------------------------------
    sites = {r["value"]: r for r in _rows(db, "SELECT * FROM findings WHERE source_tool = 'holehe'")}
    assert set(sites) == {
        "ada.example@example.com registered on github.com",
        "ada.example@example.com registered on gitlab.com",
    }
    rep = _rows(db, "SELECT * FROM findings WHERE kind = 'email_reputation'")
    assert len(rep) == 1 and "reputation=high" in rep[0]["value"] and rep[0]["confidence"] == 0.70
    h8 = _rows(db, "SELECT * FROM findings WHERE kind = 'breach' AND source_tool = 'h8mail'")
    assert len(h8) == 1 and "ExampleBreach" in h8[0]["value"]
    assert json.loads(h8[0]["details_json"])["password_exposed_redacted"] is True
    assert json.loads(h8[0]["details_json"])["url"] == "https://example.com/breach"

    # --- phone vector -------------------------------------------------------
    phone_info = _rows(db, "SELECT * FROM findings WHERE kind = 'phone_info'")
    assert len(phone_info) == 1 and "carrier=Example Mobile" in phone_info[0]["value"]
    assert phone_info[0]["confidence"] == 0.72

    # --- domain vector ------------------------------------------------------
    harvested = {r["value"] for r in _rows(db, "SELECT value FROM findings WHERE source_tool = 'theHarvester' AND kind = 'harvested_email'")}
    assert harvested == {"ada@example.com", "ceo@example.com"}
    recon_emails = {r["value"] for r in _rows(db, "SELECT value FROM findings WHERE source_tool = 'recon-ng' AND kind = 'harvested_email'")}
    assert recon_emails == {"contact@example.com"}
    hosts = {r["value"] for r in _rows(db, "SELECT value FROM findings WHERE source_tool = 'theHarvester' AND kind = 'domain'")}
    assert hosts == {"mail.example.com", "vpn.example.com"}
    assert {r["value"] for r in _rows(db, "SELECT value FROM findings WHERE source_tool = 'recon-ng' AND kind = 'domain'")} == {
        "mail.example.com", "vpn.example.com",
    }
    domains_doc = json.loads((root / "out" / "domain" / "domains.json").read_text())
    assert domains_doc["domains"] == ["example.com", "analytical-engines-ltd.com"]

    # --- google / ghunt -----------------------------------------------------
    g = _rows(db, "SELECT * FROM findings WHERE kind = 'google_account'")
    assert len(g) == 1 and "gaia_id=1234567890" in g[0]["value"] and g[0]["confidence"] == 0.88

    # --- sites vector -------------------------------------------------------
    headers = {r["value"] for r in _rows(db, "SELECT value FROM findings WHERE kind = 'http_header' AND source_tool = 'curl'")}
    assert "server: TestServer/1.0" in headers and "x-powered-by: TestPHP/8.2" in headers
    meta = {r["value"] for r in _rows(db, "SELECT value FROM findings WHERE source_tool = 'exiftool'")}
    assert any("Artist = Ada Lovelace Example" in m for m in meta), meta
    assert any("Creator = ada.example@example.com" in m for m in meta), meta
    extracted = {r["value"] for r in _rows(db, "SELECT value FROM findings WHERE source_tool = 'strings' AND kind = 'extracted_email'")}
    assert "ada.example@example.com" in extracted
    archives = _rows(db, "SELECT * FROM findings WHERE kind = 'archive'")
    assert len(archives) >= 1 and archives[0]["value"].startswith("https://web.archive.org/web/")
    secrets_rows = _rows(db, "SELECT * FROM findings WHERE kind = 'secret'")
    assert len(secrets_rows) >= 1
    assert any("sha256:" in r["value"] and "AWS" in r["value"] for r in secrets_rows)
    # strings raw file keeps only indicator lines
    strings_raw = (root / "out" / "sites" / "strings.raw").read_text()
    assert "author: ada.example@example.com" in strings_raw and "unrelated binary noise" not in strings_raw
    # downloads went to disk
    downloads = json.loads((root / "out" / "sites" / "downloads.json").read_text())["downloads"]
    assert len(downloads) == 2 and all(d["downloaded"] for d in downloads)
    assert all((root / d["path"]).exists() for d in downloads if d.get("path"))

    # --- breach vector ------------------------------------------------------
    intel = _rows(db, "SELECT * FROM findings WHERE kind = 'email_intel'")
    assert len(intel) == 1 and "breaches=1" in intel[0]["value"]
    mosint_breach = _rows(db, "SELECT * FROM findings WHERE source_tool = 'mosint' AND kind = 'breach'")
    assert len(mosint_breach) == 1 and "ExampleBreach" in mosint_breach[0]["value"]
    sf_runs = json.loads((root / "out" / "breach" / "spiderfoot.json").read_text())["runs"]
    assert [r["target"] for r in sf_runs] == ["ada.example@example.com", "ada_example", "example.com", "analytical-engines-ltd.com"]
    sf_modules = [r["modules"] for r in sf_runs]
    assert "sfp_email" in sf_modules[0] and sf_modules[1] == ["sfp_accounts", "sfp_social"]
    assert sf_modules[2] == ["sfp_whois", "sfp_dnsresolve"]  # no Shodan key -> sfp_shodan dropped
    sf_domains = {r["value"] for r in _rows(db, "SELECT value FROM findings WHERE source_tool = 'spiderfoot' AND kind = 'domain'")}
    assert sf_domains == {"sf.example.com"}
    sf_social = [r for r in _rows(db, "SELECT * FROM findings WHERE source_tool = 'spiderfoot' AND kind = 'account'")]
    assert any(r["url"] == "https://social.example.com/ada" for r in sf_social)
    # h8mail artifacts were shared into out/breach
    assert (root / "out" / "breach" / "h8mail.json").exists() and (root / "out" / "breach" / "h8mail.raw").exists()

    # --- documents vector ---------------------------------------------------
    doc_findings = _rows(db, "SELECT * FROM findings WHERE kind = 'document'")
    # metagoofil pulls the two fixture docs for each of the two domains (4), plus report.pdf from the known URL
    assert len(doc_findings) == 5, [r["value"] for r in doc_findings]
    doc_entities = _rows(db, "SELECT * FROM findings WHERE kind = 'document_entity'")
    ent = {(json.loads(r["details_json"])["entity_type"], r["value"]) for r in doc_entities}
    assert ("email", "ada.leak@example.com") in ent and ("email", "memo.contact@example.com") in ent
    assert ("name", "Ada Lovelace Example") in ent and ("name", "Grace Hopper Example") in ent
    assert any(t == "phone" and "415" in v for t, v in ent)
    # doc entity for the target's full name gets the higher confidence
    ada = [r for r in doc_entities if r["value"] == "Ada Lovelace Example"][0]
    grace = [r for r in doc_entities if r["value"] == "Grace Hopper Example"][0]
    assert ada["confidence"] == 0.78 and grace["confidence"] == 0.55
    docs_payload = json.loads((root / "out" / "documents" / "documents.json").read_text())
    assert docs_payload["status"] == "ok"
    assert {d["type"] for d in docs_payload["documents"]} == {"pdf", "docx"}
    assert all(d["status"] == "parsed" for d in docs_payload["documents"])
    assert any(d["origin"] == "sites" for d in docs_payload["documents"])
    assert any(d["origin"].startswith("metagoofil:") for d in docs_payload["documents"])

    # --- secrets never leak to any artifact ---------------------------------
    for path in [db, root / "summary.md", root / "report.md", *(root / "out").rglob("*"), *(root / "logs").rglob("*")]:
        if path.is_file():
            data = path.read_bytes()
            assert SECRET_PASSWORD.encode() not in data, f"plaintext password leaked in {path}"
            assert SECRET_TOKEN.encode() not in data, f"plaintext secret leaked in {path}"
    assert not (root / "out" / "email" / "h8mail_config.ini").exists()
    assert not (root / "out" / "email" / "h8mail_native.json").exists()

    # --- report content -----------------------------------------------------
    github_url = f"{base}/github/ada_example"
    assert f"- **@ada_example** - [{github_url}](<{github_url}>)" in report
    assert f"{base}/example/ada_example" in report
    assert "Researcher building analytical engines." in report
    assert "123 followers" not in report  # rendered as "Followers: 123"
    assert "Followers: 123" in report and "Joined: March 4, 2015" in report
    assert "github.com (0.78)" in report and "gitlab.com (0.78)" in report
    assert "ExampleBreach" in report and "reputation=high" in report
    assert "Example Mobile" in report
    assert "ada.leak@example.com" in report and "memo.contact@example.com" in report
    assert "Grace Hopper Example" in report
    assert "sf.example.com" in report
    assert "https://web.archive.org/web/20240102030405/https://example.com/page.html" in report
    assert "Wayback capture" in report or "Wayback" in report
    assert "sha256:" in report
    assert "Passwords seen in raw breach sources are redacted" in report
    assert "high" in report


def test_rerun_cleans_previous_outputs(workspace):
    ws = workspace
    root: Path = ws["proj"]
    assert _run(ws) == 0
    first_run = _rows(root / "results.sqlite", "SELECT run_id FROM runs")[0]["run_id"]
    stale = root / "out" / "email" / "stale.raw"
    stale.write_text("old")
    (root / "logs" / "stale.log").write_text("old")
    summary = (root / "summary.md").read_text()
    assert "| Cleaned before run | logs/ |" in summary  # proj/logs exists from the fixture setup

    assert _run(ws) == 0
    assert not stale.exists() and not (root / "logs" / "stale.log").exists()
    second = (root / "summary.md").read_text()
    assert "| Cleaned before run |" in second
    for name in ("out/", "logs/", "results.sqlite", "summary.md", "report.md", "avatars.txt"):
        assert name in second.split("| Cleaned before run |")[1].split("|")[0], name
    # old workspace artifacts were wiped, including the old database: exactly one run remains
    runs = _rows(root / "results.sqlite", "SELECT run_id FROM runs")
    assert len(runs) == 1 and runs[0]["run_id"].startswith("run-") and runs[0]["run_id"] != first_run
    assert not (root / "out" / "email" / "stale.raw").exists()


def test_missing_tools_and_keys_skip_gracefully(workspace):
    ws = workspace
    root: Path = ws["proj"]
    cfg = project_config(ws["tools"], shim_enabled=False)
    ws["config"].write_text(yaml.safe_dump(cfg), encoding="utf-8")
    assert _run(ws) == 0

    combined = {name: json.loads((root / "out" / name / "combined.json").read_text()) for name in
                ("username", "email", "phone", "domain", "google", "sites", "breach", "documents", "reverse_image")}
    expected = {
        "username": "skipped", "email": "skipped", "phone": "skipped", "domain": "skipped",
        "google": "skipped", "sites": "ok", "breach": "skipped", "documents": "ok", "reverse_image": "skipped",
    }
    assert {k: v["status"] for k, v in combined.items()} == expected
    # documents still works on files downloaded from known URLs even without metagoofil
    assert combined["documents"]["tools"]["metagoofil"]["status"] == "skipped"
    assert combined["documents"]["documents_parsed"] == 1

    db = root / "results.sqlite"
    run = _rows(db, "SELECT * FROM runs")[0]
    assert run["status"] == "completed"
    tool_rows = _rows(db, "SELECT tool, status, error FROM tool_runs")
    assert all(r["status"] == "skipped" for r in tool_rows), [(r["tool"], r["status"]) for r in tool_rows]
    skip_errors = {r["tool"]: r["error"] for r in tool_rows}
    assert "executable not found" in skip_errors["sherlock"]
    assert "no HIBP/Hunter/EmailRep API key" in skip_errors["h8mail"]
    assert "no HIBP/Hunter/EmailRep API key" in skip_errors["h8mail"]
    # curl is missing in this config too, so sites has no downloads and no findings beyond inputs
    assert "executable not found" in skip_errors["curl"]
    assert not any((root / "out" / "email").glob("*.raw"))
    # summary still produced, report still produced, user sees why things were skipped
    summary = (root / "summary.md").read_text()
    assert "| username | skipped |" in summary
    report = (root / "report.md").read_text()
    assert "_No high-confidence accounts were enumerated" in report
    assert "_No breach records found" in report
    assert "_No documents were retrieved" not in report and "ada.leak@example.com" in report


def test_cli_input_errors_return_2(workspace, tmp_path: Path, capsys):
    ws = workspace
    root: Path = ws["proj"]
    assert run_all.main(["--root", str(root), "--target", str(ws["target_path"]), "--config", str(tmp_path / "nope.yaml")]) == 2
    assert "config file not found" in capsys.readouterr().err

    assert run_all.main(["--root", str(root), "--target", str(tmp_path / "missing.json"), "--config", str(ws["config"])]) == 2
    assert "target file not found" in capsys.readouterr().err.lower()

    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    assert run_all.main(["--root", str(root), "--target", str(bad), "--config", str(ws["config"])]) == 2

    empty = tmp_path / "empty.json"
    empty.write_text(json.dumps({"full_name": None, "known_emails": []}), encoding="utf-8")
    assert run_all.main(["--root", str(root), "--target", str(empty), "--config", str(ws["config"])]) == 2
    assert "actionable" in capsys.readouterr().err


def test_minimal_target_runs_without_optional_vectors(workspace, http_base, capsys):
    ws = workspace
    root: Path = ws["proj"]
    # Only a full name and an employer: no emails, usernames, phones, or URLs.
    ws["target_path"].write_text(json.dumps({"full_name": "Ada Lovelace Example", "employer": "Analytical Engines Ltd"}), encoding="utf-8")
    assert _run(ws) == 0
    out = capsys.readouterr().out
    assert "completed" in out and "report.md" in out

    combined = {name: json.loads((root / "out" / name / "combined.json").read_text()) for name in
                ("username", "email", "phone", "google", "reverse_image")}
    for name in ("username", "email", "phone", "google", "reverse_image"):
        assert combined[name]["status"] == "skipped", name
    assert (root / "avatars.txt").exists() and (root / "avatars.txt").read_text() == ""
    # the domain and documents vectors still have the employer-derived domain to work with
    assert combined_domain(root) == "ok"
    assert "mail.example.com" in (root / "report.md").read_text()
    # no stray target data
    assert not (root / "out" / "username" / "html").exists() or not list((root / "out" / "username" / "html").glob("*.html"))


def combined_domain(root: Path) -> str:
    return json.loads((root / "out" / "domain" / "combined.json").read_text())["status"]


def test_report_generator_cli_and_data_only_rendering(workspace, tmp_path: Path, capsys):
    ws = workspace
    root: Path = ws["proj"]
    assert _run(ws) == 0
    # Regenerate a report from a copy of the db in isolation (no .raw / .json needed).
    db_copy = tmp_path / "copy.sqlite"
    db_copy.write_bytes((root / "results.sqlite").read_bytes())
    out_path = tmp_path / "nested" / "dossier.md"
    assert report_generator.main(["--db", str(db_copy), "--out", str(out_path)]) == 0
    assert "Wrote" in capsys.readouterr().out
    text = out_path.read_text(encoding="utf-8")
    assert text == (root / "report.md").read_text(encoding="utf-8")
    assert text.endswith("\n")

    # Missing db -> exit 1 with message, no traceback
    assert report_generator.main(["--db", str(tmp_path / "missing.sqlite"), "--out", str(tmp_path / "x.md")]) == 1
    assert "report_generator failed" in capsys.readouterr().err


def test_report_handles_empty_findings_database(tmp_path: Path):
    from osint.db import Database
    from osint.util import utc_now_iso

    db_path = tmp_path / "empty.sqlite"
    db = Database(db_path)
    db.create_run("run-empty", utc_now_iso(), {"full_name": "Nobody"}, {})
    db.finish_run("run-empty", utc_now_iso(), "completed")
    db.close()
    text = report_generator.build_report(db_path)
    assert "# OSINT Dossier - Nobody" in text
    assert "## 1. Identity Summary" in text and "## 8. Timeline" in text
    assert "_No high-confidence accounts were enumerated" in text
    # An explicit unknown run id is an error, not a silent fallback.
    try:
        report_generator.build_report(db_path, run_id="run-does-not-exist")
    except LookupError as exc:
        assert "run-does-not-exist" in str(exc)
    else:
        raise AssertionError("expected LookupError for unknown run id")
    assert report_generator.main(["--db", str(tmp_path / "absent.sqlite"), "--out", str(tmp_path / "r.md")]) == 1
