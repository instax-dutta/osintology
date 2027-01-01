"""Core runtime tests: rate limiter, database, subprocess runner, fail-soft, browser session."""

from __future__ import annotations

import asyncio
import stat
import sys
import time
from pathlib import Path

import pytest
from conftest import build_context

import run_all
from osint.browser import BrowserSession, BrowserUnavailable
from osint.ratelimit import RateLimiter
from osint.runner import skip_tool
from osint.wrappers import username


def _script(path: Path, body: str) -> str:
    path.write_text(f"#!{sys.executable}\n{body}", encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return str(path)


def test_rate_limiter_spaces_operations():
    async def scenario():
        limiter = RateLimiter(50)  # 20ms spacing
        stamps: list[float] = []
        for _ in range(5):
            await limiter.wait()
            stamps.append(time.monotonic())
        return stamps

    stamps = asyncio.run(scenario())
    gaps = [b - a for a, b in zip(stamps, stamps[1:])]
    assert all(gap >= 0.015 for gap in gaps), gaps
    assert sum(gaps) >= 0.07

    with pytest.raises(ValueError):
        RateLimiter(0)


def test_database_records_run_tools_findings_and_clamps_confidence(tmp_path: Path):
    ctx, db = build_context(tmp_path / "proj")
    assert ctx.db.query("SELECT status FROM runs WHERE run_id = ?", ("run-test",))[0]["status"] == "running"
    db.finish_run("run-test", "2026-12-30T12:00:00+00:00", "completed")
    assert db.query("SELECT status FROM runs WHERE run_id = ?", ("run-test",))[0]["status"] == "completed"

    ctx.add_finding(vector="email", tool="holehe", kind="email_registration", value="a@example.com",
                    confidence=7.5, reason="test", details={"site": "github.com"})
    ctx.add_finding(vector="email", tool="holehe", kind="email_registration", value="b@example.com",
                    confidence=-2, reason="test")
    rows = db.query("SELECT * FROM findings ORDER BY id")
    assert [r["confidence"] for r in rows] == [1.0, 0.0]
    assert rows[0]["details_json"] == '{"site": "github.com"}'
    db.close()


def test_run_command_captures_raw_and_retries_nonzero_exit(tmp_path: Path):
    ctx, _ = build_context(
        tmp_path / "proj",
        overrides={"retries": {"count": 1, "backoff_seconds": 0}, "timeouts": {"tool_seconds": 10}},
    )
    counter = tmp_path / "count.txt"
    flaky = _script(
        tmp_path / "flaky",
        f"""
import pathlib, sys
p = pathlib.Path({str(counter)!r})
n = int(p.read_text()) if p.exists() else 0
n += 1
p.write_text(str(n))
print(f"attempt {{n}}")
sys.exit(1 if n == 1 else 0)
""",
    )
    res = asyncio.run(ctx.run_command("flaky", [flaky], vector="email"))
    assert res.status == "ok"
    assert res.attempts == 2
    assert res.returncode == 0
    assert counter.read_text() == "2"
    raw = (ctx.root / "out" / "email" / "flaky.raw").read_text()
    # raw appends every attempt
    assert "attempt 1" in raw and "attempt 2" in raw
    rows = ctx.db.query("SELECT * FROM tool_runs WHERE tool = 'flaky'")
    assert len(rows) == 1
    assert rows[0]["status"] == "ok" and rows[0]["attempts"] == 2
    assert rows[0]["raw_path"] == "out/email/flaky.raw"


def test_run_command_fails_after_exhausting_retry(tmp_path: Path):
    ctx, _ = build_context(
        tmp_path / "proj",
        overrides={"retries": {"count": 1, "backoff_seconds": 0}, "timeouts": {"tool_seconds": 10}},
    )
    bad = _script(tmp_path / "bad", "import sys\nsys.stderr.write('boom\\n')\nprint('partial')\nsys.exit(3)\n")
    res = asyncio.run(ctx.run_command("bad", [bad], vector="phone"))
    assert res.status == "failed" and res.attempts == 2 and res.returncode == 3
    assert "exit code 3" in (res.error or "") and "boom" in (res.error or "")
    rows = ctx.db.query("SELECT * FROM tool_runs WHERE tool = 'bad'")
    assert rows[0]["status"] == "failed" and rows[0]["attempts"] == 2
    log_text = (ctx.root / "logs" / "phone.log").read_text()
    assert "status=failed attempts=2" in log_text


def test_run_command_skips_missing_binary_without_retry(tmp_path: Path):
    ctx, _ = build_context(tmp_path / "proj", overrides={"retries": {"count": 3, "backoff_seconds": 0}})
    res = asyncio.run(ctx.run_command("ghost", ["definitely_not_a_real_binary_xyz"], vector="domain"))
    assert res.status == "skipped"
    assert res.attempts == 0
    assert "executable not found" in (res.error or "")
    assert not (ctx.root / "out" / "domain" / "ghost.raw").exists()
    rows = ctx.db.query("SELECT * FROM tool_runs WHERE tool = 'ghost'")
    assert rows[0]["status"] == "skipped" and rows[0]["attempts"] == 0


def test_run_command_timeout_is_retried_and_raw_filter_runs(tmp_path: Path):
    ctx, _ = build_context(
        tmp_path / "proj",
        overrides={"retries": {"count": 1, "backoff_seconds": 0}, "timeouts": {"tool_seconds": 0.3}},
    )
    slow = _script(tmp_path / "slow", "import time\nprint('noise line', flush=True)\nprint('author: a@example.com', flush=True)\ntime.sleep(5)\n")
    res = asyncio.run(
        ctx.run_command(
            "slow", [slow], vector="sites", timeout=0.3,
            raw_filter=lambda text: "".join(line for line in text.splitlines(keepends=True) if "author" in line),
        )
    )
    assert res.status == "timeout" and res.attempts == 2
    raw_path = ctx.root / "out" / "sites" / "slow.raw"
    assert raw_path.exists()
    # Partial stdout of a killed process is best-effort; unfiltered noise must never reach raw.
    assert "noise line" not in raw_path.read_text()


def test_run_command_raw_filter_applies_to_saved_raw_only(tmp_path: Path):
    ctx, _ = build_context(tmp_path / "proj", overrides={"retries": {"count": 0}})
    noisy = _script(tmp_path / "noisy", "print('context line')\nprint('author: a@example.com')\nprint('more noise')\n")
    res = asyncio.run(
        ctx.run_command(
            "noisy", [noisy], vector="sites",
            raw_filter=lambda text: "".join(line + "\n" for line in text.splitlines() if "author" in line),
        )
    )
    assert res.status == "ok"
    assert "author: a@example.com" in res.stdout  # caller still gets full stdout for parsing
    assert (ctx.root / "out" / "sites" / "noisy.raw").read_text() == "author: a@example.com\n"


def test_run_command_keeps_stdout_verbatim_when_filter_raises(tmp_path: Path):
    ctx, _ = build_context(tmp_path / "proj", overrides={"retries": {"count": 0}})
    ok = _script(tmp_path / "ok", "print('secret=abc')\n")
    res = asyncio.run(
        ctx.run_command("ok", [ok], vector="sites", raw_filter=lambda text: (_ for _ in ()).throw(RuntimeError("bad filter")))
    )
    assert res.status == "ok"
    assert "secret=abc" in (ctx.root / "out" / "sites" / "ok.raw").read_text()


def test_skip_tool_writes_artifact_db_row_and_log(tmp_path: Path):
    ctx, db = build_context(tmp_path / "proj")
    data = skip_tool(ctx, vector="google", tool="ghunt", reason="no known_emails in target")
    assert data["status"] == "skipped" and data["_json_path"] == "out/google/ghunt.json"
    assert (ctx.root / "out" / "google" / "ghunt.json").exists()
    rows = db.query("SELECT * FROM tool_runs WHERE tool = 'ghunt'")
    assert rows[0]["status"] == "skipped" and rows[0]["error"] == "no known_emails in target" and rows[0]["attempts"] == 0
    assert "tool=ghunt skipped" in (ctx.root / "logs" / "google.log").read_text()


def test_run_module_catches_crash_and_returns_failed(tmp_path: Path):
    ctx, _ = build_context(tmp_path / "proj")

    async def boom(_ctx):
        raise RuntimeError("kaboom")

    result = asyncio.run(run_all.run_module("phone", boom, ctx, asyncio.Semaphore(2)))
    assert result["status"] == "failed" and "kaboom" in result["error"]
    assert ctx.json_path("phone", "combined").exists()
    log_text = (ctx.root / "logs" / "phone.log").read_text()
    assert "module crashed: RuntimeError: kaboom" in log_text
    assert "module finished status=failed" in log_text


def test_clean_generated_removes_only_outputs(tmp_path: Path):
    root = tmp_path / "proj"
    (root / "out" / "email").mkdir(parents=True)
    (root / "out" / "email" / "x.raw").write_text("x")
    (root / "logs").mkdir()
    (root / "logs" / "a.log").write_text("x")
    for name in ("results.sqlite", "summary.md", "report.md", "avatars.txt"):
        (root / name).write_text("x")
    (root / "config.yaml").write_text("keep")
    removed = run_all.clean_generated(root)
    assert set(removed) == {"out/", "logs/", "results.sqlite", "summary.md", "report.md", "avatars.txt"}
    assert not (root / "out").exists() and not (root / "summary.md").exists()
    assert (root / "config.yaml").read_text() == "keep"


def test_seed_input_findings(tmp_path: Path):
    ctx, db = build_context(
        tmp_path / "proj",
        target={"full_name": "Ada Lovelace", "known_emails": ["a@example.com"], "known_usernames": ["ada"],
                "known_phones": ["+14155550100"], "known_urls": ["https://example.com/"], "city": None,
                "employer": "Engines", "dob": None},
    )
    count = run_all.seed_input_findings(ctx)
    assert count == 6
    rows = db.query("SELECT kind, value, confidence FROM findings ORDER BY id")
    assert [(r["kind"], r["value"]) for r in rows] == [
        ("email", "a@example.com"), ("username", "ada"), ("phone", "+14155550100"),
        ("url", "https://example.com/"), ("identity", "Ada Lovelace"), ("identity", "Engines"),
    ]
    assert all(r["confidence"] == 0.99 for r in rows)


def test_playwright_browser_session_fetches_local_page(tmp_path: Path, http_base: str):
    ctx, _ = build_context(tmp_path / "proj")

    async def scenario():
        try:
            async with BrowserSession(ctx) as session:
                return await session.fetch(f"{http_base}/github/ada_example", timeout_ms=15000)
        except BrowserUnavailable as exc:
            pytest.skip(f"Playwright/Chromium unavailable: {exc}")

    page = asyncio.run(scenario())
    assert page.error is None, page.error
    assert page.status == 200
    assert "Ada Lovelace Example" in page.html
    assert "Ada Example" in page.title


def test_enrich_hits_uses_playwright_and_saves_snapshot(tmp_path: Path, http_base: str):
    ctx, _ = build_context(
        tmp_path / "proj",
        overrides={"profile_enrichment": {"enabled": True, "fallback_http": False, "max_hits": 5, "timeout_seconds": 15}},
    )
    hits = [{"site": "GitHub", "url": f"{http_base}/github/ada_example", "username": "ada_example", "found_by": ["sherlock"]}]
    log = ctx.logger("username")
    try:
        asyncio.run(username._enrich_hits(ctx, hits, log))
    except Exception as exc:  # pragma: no cover - only when chromium is missing
        pytest.skip(f"Playwright/Chromium unavailable: {exc}")
    hit = hits[0]
    if hit.get("profile", {}).get("fetch_source") != "playwright":
        pytest.skip(f"Playwright unavailable in this environment: {hit.get('enrichment_error')}")
    assert hit["profile"]["bio"] == "Researcher building analytical engines."
    assert hit["profile"]["followers"] == "123"
    assert hit["profile"]["join_date"] == "March 4, 2015"
    assert hit["profile"]["avatar_url"] == f"{http_base}/avatar.png"
    snapshot = ctx.root / hit["html_snapshot"]
    assert snapshot.exists() and "Ada Lovelace Example" in snapshot.read_text()
