"""Phone OSINT: PhoneInfoga full scan plus Google dorks via googlesearch-python."""

from __future__ import annotations

import asyncio
import re
from typing import Any

from ..runner import ReconContext, skip_tool
from ..search import google_search
from ..util import extract_json, strip_ansi, truncate, utc_now_iso

VECTOR = "phone"

_PHONEINFOGA_KEYS = {
    "raw local": "raw_local",
    "raw_local": "raw_local",
    "local": "local",
    "e.164": "e164",
    "e164": "e164",
    "number": "number",
    "country": "country",
    "carrier": "carrier",
    "line type": "line_type",
    "line_type": "line_type",
    "timezone": "timezone",
    "found": "found",
    "valid": "valid",
}


def _clean_box_line(line: str) -> str:
    return line.strip().strip("│|┃║ ").strip()


def parse_phoneinfoga(text: str) -> dict[str, Any]:
    """Parse PhoneInfoga v2 tree/box output into typed fields. Never raises."""
    fields: dict[str, Any] = {}
    cleaned = strip_ansi(text or "")
    stripped = cleaned.strip()
    if stripped.startswith("{"):
        payload = extract_json(stripped)
        if isinstance(payload, dict):
            for key, value in payload.items():
                norm = _PHONEINFOGA_KEYS.get(str(key).strip().lower().replace(" ", "_")) or _PHONEINFOGA_KEYS.get(
                    str(key).strip().lower()
                )
                if norm and isinstance(value, (str, int, float, bool)):
                    fields[norm] = value
            if len(fields) >= 2:
                return fields
    for raw_line in cleaned.splitlines():
        line = _clean_box_line(raw_line)
        if not line or ":" not in line:
            continue
        key, _, value = line.partition(":")
        key_norm = re.sub(r"\s+", " ", key).strip().lower()
        value = value.strip()
        if not value:
            continue
        mapped = _PHONEINFOGA_KEYS.get(key_norm) or _PHONEINFOGA_KEYS.get(key_norm.replace(" ", "_"))
        if mapped and mapped not in fields:
            fields[mapped] = truncate(value, 200)
        elif key_norm.startswith("carrier") and "carrier" not in fields:
            fields["carrier"] = truncate(value, 200)
        elif key_norm.startswith("line type") and "line_type" not in fields:
            fields["line_type"] = truncate(value, 200)
        elif key_norm.startswith("timezone") and "timezone" not in fields:
            fields["timezone"] = truncate(value, 200)
    return fields


async def run_phoneinfoga(ctx: ReconContext, phones: list[str]) -> dict[str, Any]:
    cmd = ctx.tool("phoneinfoga")
    hits: list[dict[str, Any]] = []
    queries: list[dict[str, Any]] = []
    statuses: list[str] = []
    for phone in phones:
        res = await ctx.run_command("phoneinfoga", [cmd, "scan", "-n", phone], vector=VECTOR, timeout=240)
        statuses.append(res.status)
        fields = parse_phoneinfoga(res.stdout) if res.stdout else {}
        hits.append({"phone": phone, "fields": fields, "found": bool(fields)})
        queries.append({"phone": phone, "status": res.status, "error": res.error, "fields": sorted(fields)})
        ctx.log(VECTOR, "info", "phoneinfoga phone=%s status=%s fields=%s", phone, res.status, sorted(fields))
        if res.status == "skipped":
            break
    status = _rollup(statuses)
    data = {"tool": "phoneinfoga", "vector": VECTOR, "status": status, "queries": queries, "results": hits}
    ctx.write_json(VECTOR, "phoneinfoga", data)
    return data


async def run_google_dorks(ctx: ReconContext, phones: list[str]) -> dict[str, Any]:
    if not bool(ctx.config.get("google_dorks.enabled", True)):
        return skip_tool(ctx, vector=VECTOR, tool="google_dorks", reason="google_dorks disabled in config")
    if not phones:
        return skip_tool(ctx, vector=VECTOR, tool="google_dorks", reason="no known_phones in target")
    num_results = int(ctx.config.get("google_dorks.results_per_query", 8))
    sleep_seconds = float(ctx.config.get("google_dorks.sleep_seconds", 1.0))
    queries: list[dict[str, Any]] = []
    raw_chunks: list[str] = []
    all_results: list[dict[str, Any]] = []
    ts = utc_now_iso()
    for phone in phones:
        for query in (
            f'"{phone}"',
            f'"{phone}" site:facebook.com OR site:truecaller.com',
        ):
            results, error = await google_search(ctx, query, num_results=num_results, sleep_interval=sleep_seconds)
            for item in results:
                all_results.append(
                    {"phone": phone, "query": query, "url": item["url"], "title": item["title"], "description": item["description"]}
                )
                raw_chunks.append(f"# query: {query}\n# title: {item['title']}\n{item['url']}\n{item['description']}\n")
            queries.append(
                {"phone": phone, "query": query, "status": "ok" if error is None else "failed", "error": error, "results": len(results)}
            )
            ctx.log(VECTOR, "info", "google dork phone=%s query=%r status=%s results=%d error=%s",
                    phone, query, "ok" if error is None else "failed", len(results), error)
    if raw_chunks:
        ctx.write_raw(VECTOR, "google_dorks", "\n".join(raw_chunks))
    status = "ok" if any(q["status"] == "ok" for q in queries) else "failed"
    data = {"tool": "google_dorks", "vector": VECTOR, "status": status, "queries": queries, "results": all_results}
    ctx.write_json(VECTOR, "google_dorks", data)
    return data


def _rollup(statuses: list[str]) -> str:
    if not statuses:
        return "skipped"
    if "ok" in statuses:
        return "ok"
    if all(s == "skipped" for s in statuses):
        return "skipped"
    return "failed"


async def _safe(name: str, coro, ctx: ReconContext) -> dict[str, Any]:
    try:
        return await coro
    except Exception as exc:
        ctx.log(VECTOR, "exception", "%s crashed: %s: %s", name, type(exc).__name__, exc)
        return {"tool": name, "vector": VECTOR, "status": "failed", "error": f"{type(exc).__name__}: {exc}"}


async def run(ctx: ReconContext) -> dict[str, Any]:
    phones = list(ctx.target.known_phones)
    if not phones:
        skip_tool(ctx, vector=VECTOR, tool="phoneinfoga", reason="no known_phones in target")
        skip_tool(ctx, vector=VECTOR, tool="google_dorks", reason="no known_phones in target")
        data = {"vector": VECTOR, "status": "skipped", "reason": "no known_phones in target", "phones": [], "generated_at": utc_now_iso()}
        ctx.write_json(VECTOR, "combined", data)
        return data

    infoga, dorks = await asyncio.gather(
        _safe("phoneinfoga", run_phoneinfoga(ctx, phones), ctx),
        _safe("google_dorks", run_google_dorks(ctx, phones), ctx),
    )

    for item in infoga.get("results", []):
        fields = item.get("fields") or {}
        if not fields:
            continue
        summary_parts = [f"{k}={fields[k]}" for k in ("e164", "country", "carrier", "line_type", "timezone") if fields.get(k)]
        summary = "; ".join(summary_parts) or ", ".join(f"{k}={v}" for k, v in fields.items())
        ctx.add_finding(
            vector=VECTOR, tool="phoneinfoga", kind="phone_info",
            value=f"{item['phone']}: {summary}",
            confidence=0.72, reason="PhoneInfoga scan output (carrier/line-type data from public sources; may be stale)",
            details={"phone": item["phone"], "fields": fields},
        )
    for item in dorks.get("results", []):
        ctx.add_finding(
            vector=VECTOR, tool="google_dorks", kind="phone_dork",
            value=truncate(item.get("title") or item["url"], 200),
            url=item.get("url"),
            confidence=0.45, reason="Search-engine dork hit for the phone number; unverified",
            details={"phone": item.get("phone"), "query": item.get("query"), "description": truncate(item.get("description"), 300)},
        )

    tool_statuses = [infoga.get("status"), dorks.get("status")]
    overall = "ok" if "ok" in tool_statuses else ("skipped" if all(s == "skipped" for s in tool_statuses) else "failed")
    data = {
        "vector": VECTOR,
        "status": overall,
        "phones": phones,
        "tools": {
            "phoneinfoga": {"status": infoga.get("status"), "results": len(infoga.get("results", []))},
            "google_dorks": {"status": dorks.get("status"), "results": len(dorks.get("results", []))},
        },
        "generated_at": utc_now_iso(),
    }
    ctx.write_json(VECTOR, "combined", data)
    ctx.log(VECTOR, "info", "phone vector complete: %s", data["tools"])
    return data
