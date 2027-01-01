#!/usr/bin/env python3
"""OSINT orchestrator: load target.json, run every vector module, emit summary.md, results.sqlite, report.md."""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import shutil
import sys
import time
import traceback
from pathlib import Path
from typing import Any, Awaitable, Callable

from osint.config import Config, load_config
from osint.db import Database
from osint.ratelimit import RateLimiter
from osint.runner import ReconContext
from osint.target import Target, load_target
from osint.util import iso_to_ist, utc_now_iso
from osint.wrappers import (
    breach,
    documents,
    domain,
    email,
    google,
    phone,
    reverse_image,
    sites,
    username,
)

ROOT = Path(__file__).resolve().parent

GENERATED_PATHS = (
    "out",
    "logs",
    "results.sqlite",
    "results.sqlite-wal",
    "results.sqlite-shm",
    "summary.md",
    "report.md",
    "avatars.txt",
)

PHASE_ONE: list[tuple[str, Callable[[ReconContext], Awaitable[dict[str, Any]]]]] = [
    ("username", username.run),
    ("email", email.run),
    ("phone", phone.run),
    ("domain", domain.run),
    ("google", google.run),
    ("sites", sites.run),
]

PHASE_TWO: list[tuple[str, Callable[[ReconContext], Awaitable[dict[str, Any]]]]] = [
    ("breach", breach.run),
    ("documents", documents.run),
    ("reverse_image", reverse_image.run),
]


def clean_generated(root: Path) -> list[str]:
    removed: list[str] = []
    for name in GENERATED_PATHS:
        path = root / name
        if path.is_dir():
            shutil.rmtree(path, ignore_errors=True)
            removed.append(name + "/")
        elif path.exists():
            try:
                path.unlink()
                removed.append(name)
            except OSError:
                pass
    return removed


def seed_input_findings(ctx: ReconContext) -> int:
    """Record user-supplied target fields as high-confidence baseline findings."""
    target = ctx.target
    names = 0
    for email in target.known_emails:
        ctx.add_finding(
            vector="input", tool="target.json", kind="email", value=email,
            confidence=0.99, reason="User-supplied target input",
        )
        names += 1
    for username in target.known_usernames:
        ctx.add_finding(
            vector="input", tool="target.json", kind="username", value=username,
            confidence=0.99, reason="User-supplied target input",
        )
        names += 1
    for phone in target.known_phones:
        ctx.add_finding(
            vector="input", tool="target.json", kind="phone", value=phone,
            confidence=0.99, reason="User-supplied target input",
        )
        names += 1
    for url in target.known_urls:
        ctx.add_finding(
            vector="input", tool="target.json", kind="url", value=url, url=url,
            confidence=0.99, reason="User-supplied target input",
        )
        names += 1
    for kind, value in (
        ("identity", target.full_name),
        ("identity", target.city),
        ("identity", target.employer),
        ("identity", target.dob),
    ):
        if not value:
            continue
        ctx.add_finding(
            vector="input", tool="target.json", kind=kind, value=value,
            confidence=0.99, reason="User-supplied target input",
        )
        names += 1
    return names


async def run_module(
    name: str,
    func: Callable[[ReconContext], Awaitable[dict[str, Any]]],
    ctx: ReconContext,
    semaphore: asyncio.Semaphore,
) -> dict[str, Any]:
    started = time.monotonic()
    async with semaphore:
        try:
            data = await func(ctx)
            result = data if isinstance(data, dict) else {"status": "failed", "error": "module returned non-dict"}
        except Exception as exc:
            ctx.log(name, "exception", "module crashed: %s: %s\n%s", type(exc).__name__, exc, traceback.format_exc())
            result = {"vector": name, "status": "failed", "error": f"{type(exc).__name__}: {exc}"}
            # Persist a failed combined artifact so downstream tools and reports see the gap.
            existing = ctx.json_path(name, "combined")
            if not existing.exists():
                ctx.write_json(name, "combined", result)
    elapsed = round(time.monotonic() - started, 2)
    if not isinstance(result.get("status"), str):
        result["status"] = "failed"
    ctx.log(name, "info", "module finished status=%s elapsed=%.2fs", result.get("status"), elapsed)
    return result


def _status_icon(status: str) -> str:
    return {"ok": "ok", "skipped": "skipped", "failed": "failed", "partial": "partial"}.get(status, status)


def write_summary(
    ctx: ReconContext,
    *,
    target_path: Path,
    config_path: Path | None,
    started_at: str,
    finished_at: str,
    timings: dict[str, float],
    results: dict[str, dict[str, Any]],
    cleaned: list[str],
    report_path: str | None,
    report_error: str | None,
) -> str:
    target = ctx.target
    rows = ctx.db.query(
        "SELECT vector, kind, COUNT(*) AS n, MAX(confidence) AS max_conf FROM findings "
        "WHERE run_id = ? GROUP BY vector, kind ORDER BY vector, kind",
        (ctx.run_id,),
    )
    tool_rows = ctx.db.query(
        "SELECT tool, status, COUNT(*) AS n FROM tool_runs WHERE run_id = ? GROUP BY tool, status ORDER BY tool, status",
        (ctx.run_id,),
    )
    tool_map: dict[str, dict[str, int]] = {}
    for row in tool_rows:
        tool_map.setdefault(row["tool"], {})[row["status"]] = int(row["n"])
    finding_total = sum(int(r["n"]) for r in rows)

    lines: list[str] = [f"# OSINT Run Summary - {target.full_name or 'Unknown target'}", ""]
    lines += [
        "| Field | Value |",
        "|---|---|",
        f"| Run ID | `{ctx.run_id}` |",
        f"| Started | {iso_to_ist(started_at)} |",
        f"| Finished | {iso_to_ist(finished_at)} |",
        f"| Target file | `{target_path}` |",
        f"| Config file | `{config_path if config_path else 'defaults (no config.yaml)'}` |",
        f"| Cleaned before run | {', '.join(cleaned) if cleaned else 'nothing (fresh workspace)'} |",
        f"| Findings | {finding_total} |",
        f"| Report | {f'`{report_path}`' if report_path else f'not generated: {report_error}'} |",
        "",
        "## Modules",
        "",
        "| Vector | Status | Tool time | Note |",
        "|---|---|---|---|",
    ]
    for name, _ in PHASE_ONE + PHASE_TWO:
        result = results.get(name, {"status": "failed", "error": "not run"})
        status = str(result.get("status", "failed"))
        reason = result.get("reason") or result.get("error")
        note = str(reason) if reason and status != "ok" else ""
        lines.append(f"| {name} | {_status_icon(status)} | {timings.get(name, 0.0):.1f}s | {'- ' + note.replace('|', '/') if note else '-'} |")
    lines.append("")

    lines += [
        "## Tools",
        "",
        "| Tool | Statuses |",
        "|---|---|",
    ]
    for tool in sorted(tool_map):
        statuses = ", ".join(f"{status} x{count}" for status, count in sorted(tool_map[tool].items()))
        lines.append(f"| {tool} | {statuses} |")
    lines.append("")

    lines += [
        "## Findings by vector and kind",
        "",
        "| Vector | Kind | Count | Max confidence |",
        "|---|---|---|---|",
    ]
    for row in rows:
        lines.append(f"| {row['vector']} | {row['kind']} | {int(row['n'])} | {float(row['max_conf']):.2f} |")
    lines.append("")

    # Headline items: strongest signal-bearing findings, container findings excluded.
    headline_kinds = {
        "account", "avatar", "email_registration", "email_reputation", "email_verification",
        "breach", "email_intel", "phone_info", "phone_dork", "harvested_email", "extracted_email",
        "google_account", "archive", "secret", "document", "reverse_image",
    }
    headline = ctx.db.query(
        "SELECT vector, source_tool, kind, value, url, confidence FROM findings "
        "WHERE run_id = ? AND vector != 'input' ORDER BY confidence DESC, id ASC LIMIT 40",
        (ctx.run_id,),
    )
    top = [r for r in headline if r["kind"] in headline_kinds][:25]
    lines += ["## Top findings", ""]
    if not top:
        lines.append("_No non-input findings were produced. Check the module/tool status tables and `logs/` for missing binaries or API keys._")
    else:
        lines.append("| Confidence | Vector | Tool | Kind | Value | URL |")
        lines.append("|---|---|---|---|---|---|")
        for row in top:
            value = str(row["value"]).replace("|", "\\|")[:180]
            url = str(row["url"] or "-").replace("|", "\\|")
            lines.append(
                f"| {float(row['confidence']):.2f} | {row['vector']} | {row['source_tool']} | {row['kind']} | {value} | {url} |"
            )
    lines.append("")

    lines += [
        "## Output layout",
        "",
        "- `results.sqlite` - runs, tool_runs, findings tables (this run: `" + ctx.run_id + "`)",
        "- `out/<vector>/*.raw` and `out/<vector>/*.json` - raw tool stdout and normalized artifacts",
        "- `logs/<module>.log` - per-module logs",
        "- `summary.md` - this file",
        f"- `report.md` - {'generated' if report_path else 'not generated'}",
        "- `avatars.txt` - avatar URLs used for reverse image search",
        "",
    ]
    text = "\n".join(lines)
    (ctx.root / "summary.md").write_text(text, encoding="utf-8")
    return text


def generate_final_report(root: Path, db_path: Path, run_id: str) -> tuple[str | None, str | None]:
    try:
        if str(root) not in sys.path:
            sys.path.insert(0, str(root))
        from report_generator import generate_report

        out_path = root / "report.md"
        generate_report(db_path, out_path, run_id=run_id)
        return str(out_path), None
    except Exception as exc:
        return None, f"{type(exc).__name__}: {exc}"


async def orchestrate(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    target_path = Path(args.target)
    if not target_path.is_absolute():
        target_path = root / target_path
    config_path = Path(args.config) if args.config else root / "config.yaml"
    if not config_path.is_absolute():
        config_path = root / config_path
    if args.config and not config_path.exists():
        print(f"error: config file not found: {config_path}", file=sys.stderr)
        return 2

    config: Config = load_config(config_path if config_path.exists() else None)
    target: Target = load_target(target_path)

    cleaned = clean_generated(root)
    for folder in ("out", "logs"):
        (root / folder).mkdir(parents=True, exist_ok=True)
    db_path = root / "results.sqlite"
    db = Database(db_path)
    fingerprint = hashlib.sha256(json.dumps(target.as_dict(), sort_keys=True).encode()).hexdigest()[:8]
    run_id = f"run-{time.strftime('%Y%m%d-%H%M%S', time.gmtime())}-{fingerprint}"
    started_at = utc_now_iso()
    run_started = time.monotonic()
    db.create_run(run_id, started_at, target.raw, {"config": config.data})
    limiter = RateLimiter(float(config.get("rate_limit.requests_per_second", 1.0)))
    ctx = ReconContext(root=root, target=target, config=config, db=db, run_id=run_id, rate_limiter=limiter)
    seed_input_findings(ctx)
    ctx.log("orchestrator", "info", "run_id=%s target=%s vectors=phase1:%s phase2:%s", run_id, target_path, [n for n, _ in PHASE_ONE], [n for n, _ in PHASE_TWO])

    concurrency = int(config.get("concurrency", 5))
    semaphore = asyncio.Semaphore(concurrency)
    results: dict[str, dict[str, Any]] = {}
    timings: dict[str, float] = {}
    run_status = "completed"

    try:
        phase1_start = time.monotonic()
        phase1 = await asyncio.gather(*[run_module(name, func, ctx, semaphore) for name, func in PHASE_ONE])
        phase1_elapsed = time.monotonic() - phase1_start
        for name, result in zip((n for n, _ in PHASE_ONE), phase1):
            results[name] = result
        ctx.log("orchestrator", "info", "phase 1 complete in %.2fs: %s", phase1_elapsed, {n: results[n].get("status") for n in results})

        phase2_start = time.monotonic()
        phase2 = await asyncio.gather(*[run_module(name, func, ctx, semaphore) for name, func in PHASE_TWO])
        phase2_elapsed = time.monotonic() - phase2_start
        for name, result in zip((n for n, _ in PHASE_TWO), phase2):
            results[name] = result
        ctx.log("orchestrator", "info", "phase 2 complete in %.2fs: %s", phase2_elapsed, {n: results[n].get("status") for n in results if n in dict(PHASE_TWO)})

        total_elapsed = time.monotonic() - run_started
        for name in results:
            # approximate per-vector durations from findings/module logs is noisy; recompute from stored tool_runs
            rows = db.query(
                "SELECT COALESCE(SUM(duration_ms), 0) AS ms FROM tool_runs WHERE run_id = ? AND vector = ?",
                (run_id, name),
            )
            tools_ms = float(rows[0]["ms"] or 0) / 1000.0 if rows else 0.0
            timings[name] = tools_ms
        if all(results.get(n, {}).get("status") == "failed" for n, _ in PHASE_ONE + PHASE_TWO):
            run_status = "failed"
        finished_at = utc_now_iso()
        db.finish_run(run_id, finished_at, run_status)
    except BaseException as exc:  # keep DB/run state honest even on cancellation
        finished_at = utc_now_iso()
        run_status = "failed" if isinstance(exc, Exception) else "interrupted"
        try:
            db.finish_run(run_id, finished_at, run_status)
            ctx.log("orchestrator", "exception", "orchestrator failed: %s: %s\n%s", type(exc).__name__, exc, traceback.format_exc())
        except Exception:
            pass
        db.close()
        raise

    report_path, report_error = generate_final_report(root, db_path, run_id)
    if report_error:
        ctx.log("orchestrator", "warning", "report generation failed: %s", report_error)
    write_summary(
        ctx,
        target_path=target_path,
        config_path=config_path if config_path.exists() else None,
        started_at=started_at,
        finished_at=finished_at,
        timings=timings,
        results=results,
        cleaned=cleaned,
        report_path=report_path,
        report_error=report_error,
    )
    ctx.log("orchestrator", "info", "run finished status=%s elapsed=%.2fs report=%s error=%s", run_status, time.monotonic() - run_started, report_path, report_error)
    total_ms = int((time.monotonic() - run_started) * 1000)
    print(f"Run {run_id} {run_status} in {total_ms / 1000.0:.1f}s")
    print(f"  target:   {target_path}")
    print(f"  database: {db_path}")
    print(f"  summary:  {root / 'summary.md'}")
    print(f"  report:   {report_path or 'FAILED: ' + str(report_error)}")
    print(f"  artifacts:{root / 'out'}")
    print(f"  logs:     {root / 'logs'}")
    db.close()
    return 0 if report_path else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run the full OSINT recon pipeline against target.json")
    parser.add_argument("--target", default="target.json", help="Path to target JSON (default: target.json; relative paths resolve from project root)")
    parser.add_argument("--config", default=None, help="Path to config.yaml (default: ./config.yaml if present, else built-in defaults)")
    parser.add_argument("--root", default=str(ROOT), help="Project root where out/, logs/, results.sqlite etc. are written (default: script directory)")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return asyncio.run(orchestrate(args))
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
