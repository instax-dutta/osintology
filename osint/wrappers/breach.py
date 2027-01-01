"""Breach and email-intel phase: shared h8mail artifacts, mosint, SpiderFoot curated modules."""

from __future__ import annotations

import json
import re
import shutil
from typing import Any

from ..runner import ReconContext, skip_tool
from ..util import (
    candidate_domains,
    dedupe,
    extract_emails,
    extract_json,
    parse_json_lines,
    strip_ansi,
    truncate,
    utc_now_iso,
)

VECTOR = "breach"


# ---------------------------------------------------------------------------
# Shared h8mail artifacts from the email vector
# ---------------------------------------------------------------------------
def collect_h8mail(ctx: ReconContext) -> dict[str, Any]:
    src_json = ctx.out_dir / "email" / "h8mail.json"
    src_raw = ctx.out_dir / "email" / "h8mail.raw"
    dst_raw = ctx.raw_path(VECTOR, "h8mail")
    dst_json = ctx.json_path(VECTOR, "h8mail")
    dst_raw.parent.mkdir(parents=True, exist_ok=True)
    if not src_json.exists():
        skip_tool(ctx, vector=VECTOR, tool="h8mail", reason="no h8mail artifact from email vector", json_name="h8mail")
        return {"status": "skipped", "source_json": None, "source_raw": None}
    try:
        payload = json.loads(src_json.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError) as exc:
        ctx.log(VECTOR, "warning", "could not read email/h8mail.json: %s", exc)
        payload = {"tool": "h8mail", "status": "failed", "error": str(exc), "breaches": []}
    if src_raw.exists():
        try:
            shutil.copyfile(src_raw, dst_raw)
        except OSError as exc:
            ctx.log(VECTOR, "warning", "could not copy h8mail.raw: %s", exc)
    try:
        dst_json.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    except OSError as exc:
        ctx.log(VECTOR, "warning", "could not write breach/h8mail.json: %s", exc)
    ctx.log(VECTOR, "info", "h8mail shared from email vector: status=%s", payload.get("status"))
    return {
        "status": payload.get("status"),
        "source_json": ctx.rel(src_json),
        "source_raw": ctx.rel(src_raw) if src_raw.exists() else None,
        "breaches": len(payload.get("breaches", [])) if isinstance(payload, dict) else 0,
    }


# ---------------------------------------------------------------------------
# mosint
# ---------------------------------------------------------------------------
def _normalize_key(key: Any) -> str:
    return re.sub(r"_+", "_", re.sub(r"[^a-z0-9]+", "_", str(key).lower())).strip("_")


def _walk_scalars(node: Any, max_items: int = 5000, max_depth: int = 8) -> dict[str, list[str]]:
    """Collect scalar leaves keyed by their nearest enclosing key name."""
    collected: dict[str, list[str]] = {}
    stack: list[tuple[Any, int, str | None]] = [(node, 0, None)]
    seen = 0

    def add(bucket_name: str, value: Any) -> None:
        nonlocal seen
        if not str(value).strip():
            return
        seen += 1
        bucket = collected.setdefault(bucket_name, [])
        if len(bucket) < 40:
            bucket.append(truncate(str(value), 300))

    while stack and seen < max_items:
        current, depth, context = stack.pop()
        if depth > max_depth:
            continue
        if isinstance(current, dict):
            for key, value in current.items():
                norm = _normalize_key(key)
                if isinstance(value, (dict, list)):
                    stack.append((value, depth + 1, norm or context))
                elif isinstance(value, (str, int, float, bool)):
                    add(norm or context or "_values", value)
                    # A dict inside a list (e.g. breaches[].name) also names its container.
                    if context and norm in ("name", "title", "breach", "breaches"):
                        add(context, value)
        elif isinstance(current, list):
            for value in current:
                if isinstance(value, (dict, list)):
                    stack.append((value, depth + 1, context))
                elif isinstance(value, (str, int, float, bool)):
                    add(context or "_list_values", value)
    return collected


def normalize_mosint_payload(payload: Any, email: str, fallback_text: str = "") -> dict[str, Any]:
    result: dict[str, Any] = {
        "email": email, "status": "ok", "emails": [], "breaches": [], "names": [], "services": [],
        "urls": [], "top_keys": [], "raw_text_excerpt": None,
    }
    if payload is not None:
        collected = _walk_scalars(payload)
        result["top_keys"] = sorted(str(k) for k in payload.keys())[:20] if isinstance(payload, dict) else []
        emails: list[str] = []
        for key, values in collected.items():
            for value in values:
                if "@" in value and re.fullmatch(r"[^@\s]+@[^@\s]+\.[A-Za-z]{2,}", value.strip()):
                    emails.append(value.strip().lower())
        result["emails"] = dedupe(emails, lower=True)[:30]
        breaches: list[str] = []
        names: list[str] = []
        services: list[str] = []
        urls: list[str] = []
        for key, values in collected.items():
            if any(tok in key for tok in ("breach", "pwn", "leak", "paste", "exposure")) and not any(
                tok in key for tok in ("count", "num", "total", "score", "found", "bool", "success")
            ):
                breaches.extend(v for v in values if not re.fullmatch(r"[\d.\-]+", v))
            if key in ("name", "names", "full_name", "fullname", "username", "user", "login", "display_name", "nickname", "given_name", "family_name"):
                names.extend(values)
            if key.startswith(("service", "provider")) or key in ("source", "sources", "site", "platform", "sites"):
                services.extend(values)
            if key.startswith("url") or key in ("link", "links", "profile", "profile_url"):
                urls.extend(v for v in values if v.startswith(("http://", "https://")))
        result["breaches"] = dedupe(breaches)[:40]
        breach_set = {b.lower() for b in result["breaches"]}
        result["names"] = dedupe([n for n in names if n.lower() not in breach_set])[:20]
        result["services"] = dedupe(services)[:30]
        result["urls"] = dedupe(urls)[:30]
        joined = " ".join(breaches)
        result["emails"] = dedupe(result["emails"] + extract_emails(joined), lower=True)[:30]
    elif fallback_text:
        cleaned = strip_ansi(fallback_text)
        result["raw_text_excerpt"] = truncate(cleaned, 800)
        result["emails"] = extract_emails(cleaned)[:30]
        breach_lines = dedupe(
            [truncate(line.strip(), 200) for line in cleaned.splitlines() if re.search(r"(?i)breach|pwned|leaked|paste|exposed", line) and "@" not in line or (re.search(r"(?i)breach|pwned|leaked|paste", line) and "@" in line)]
        )
        result["breaches"] = [line for line in breach_lines if len(line) > 3][:30]
        names = []
        for line in cleaned.splitlines():
            match = re.search(r"(?i)\b(?:name|username|full[ _]?name)\s*[:=]\s*([^\n|]{2,80})", line)
            if match:
                names.append(match.group(1).strip())
        result["names"] = dedupe(names)[:10]
        result["services"] = []
        result["urls"] = []
        result["top_keys"] = ["text"]
    return result


async def run_mosint(ctx: ReconContext, emails: list[str]) -> dict[str, Any]:
    if not bool(ctx.config.get("breach.mosint_enabled", True)):
        return skip_tool(ctx, vector=VECTOR, tool="mosint", reason="breach.mosint_enabled is false")
    cmd = ctx.tool("mosint")
    results: list[dict[str, Any]] = []
    statuses: list[str] = []
    for email in emails:
        res = await ctx.run_command("mosint", [cmd, "scan", "--json", email], vector=VECTOR, timeout=300)
        used = "v4-scan-json"
        payload = None
        if res.status == "ok":
            payload = extract_json(res.stdout)
            if payload is None:
                lines = parse_json_lines(res.stdout)
                if len(lines) == 1:
                    payload = lines[0]
                elif lines:
                    payload = lines
        elif res.status == "failed":
            # mosint v3 used `mosint <email>` and printed human-readable text.
            legacy = await ctx.run_command("mosint", [cmd, email], vector=VECTOR, timeout=300)
            ctx.log(VECTOR, "info", "mosint legacy fallback email=%s status=%s error=%s", email, legacy.status, legacy.error)
            if legacy.status == "ok":
                res = legacy
                used = "v3-legacy"
                payload = extract_json(legacy.stdout)
        statuses.append(res.status)
        normalized = normalize_mosint_payload(payload, email, fallback_text=res.stdout or "") if res.status == "ok" else {
            "email": email, "status": res.status, "emails": [], "breaches": [], "names": [], "services": [], "urls": [], "top_keys": [],
        }
        normalized["command_style"] = used
        normalized["error"] = res.error
        results.append(normalized)
        ctx.log(
            VECTOR, "info", "mosint email=%s style=%s status=%s breaches=%d names=%d emails=%d",
            email, used, res.status, len(normalized["breaches"]), len(normalized["names"]), len(normalized["emails"]),
        )
        if res.status == "skipped":
            break
    status = "ok" if "ok" in statuses else ("skipped" if statuses and all(s == "skipped" for s in statuses) else "failed")
    data = {"tool": "mosint", "vector": VECTOR, "status": status, "results": results}
    ctx.write_json(VECTOR, "mosint", data)
    return data


# ---------------------------------------------------------------------------
# SpiderFoot
# ---------------------------------------------------------------------------
def spiderfoot_plan(ctx: ReconContext, emails: list[str], usernames: list[str], domains: list[str]) -> list[dict[str, Any]]:
    configured = list(ctx.config.get("breach.spiderfoot_modules") or [])
    has_shodan = bool(ctx.api_key("shodan"))
    allowed = set(configured)
    plan: list[dict[str, Any]] = []
    for email in emails[:2]:
        mods = [m for m in ("sfp_email",) if m in allowed]
        if mods:
            plan.append({"target": email, "modules": mods})
    for username in usernames[:2]:
        mods = [m for m in ("sfp_accounts", "sfp_social") if m in allowed]
        if mods:
            plan.append({"target": username, "modules": mods})
    for domain in domains[:2]:
        mods = [m for m in ("sfp_whois", "sfp_dnsresolve", "sfp_shodan") if m in allowed]
        if not has_shodan:
            mods = [m for m in mods if m != "sfp_shodan"]
        if mods:
            plan.append({"target": domain, "modules": mods})
    return plan


def parse_spiderfoot_events(text: str) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    raw_events: list[Any] = []
    for line in strip_ansi(text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("{") or line.startswith("["):
            try:
                parsed = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(parsed, list):
                raw_events.extend(parsed)
            else:
                raw_events.append(parsed)
    if not raw_events:
        parsed = extract_json(text)
        if isinstance(parsed, list):
            raw_events = parsed
        elif isinstance(parsed, dict):
            raw_events = [parsed]
    for item in raw_events:
        if not isinstance(item, dict):
            continue
        event_type = str(item.get("type") or item.get("event_type") or "").strip()
        data = item.get("data") or item.get("value") or item.get("event_data")
        if not event_type or data in (None, ""):
            continue
        events.append(
            {
                "type": event_type,
                "data": truncate(str(data), 500),
                "module": item.get("module") or item.get("module_name"),
                "source": item.get("source") if isinstance(item.get("source"), (str, type(None))) else None,
                "confidence": item.get("confidence"),
                "visibility": item.get("visibility"),
            }
        )
    return events


async def run_spiderfoot(ctx: ReconContext, plan: list[dict[str, Any]]) -> dict[str, Any]:
    if not bool(ctx.config.get("breach.spiderfoot_enabled", True)):
        return skip_tool(ctx, vector=VECTOR, tool="spiderfoot", reason="breach.spiderfoot_enabled is false")
    if not plan:
        return skip_tool(ctx, vector=VECTOR, tool="spiderfoot", reason="no target/module combination available (or disabled by missing Shodan key)")
    cmd = ctx.tool("spiderfoot")
    timeout = float(ctx.config.get("breach.spiderfoot_timeout_seconds", 600))
    runs: list[dict[str, Any]] = []
    all_events: list[dict[str, Any]] = []
    statuses: list[str] = []
    for item in plan:
        target = item["target"]
        modules = item["modules"]
        argv = [cmd, "-s", target, "-m", ",".join(modules), "-o", "json", "-q"]
        res = await ctx.run_command("spiderfoot", argv, vector=VECTOR, timeout=timeout)
        statuses.append(res.status)
        events = parse_spiderfoot_events(res.stdout) if res.status == "ok" and res.stdout else []
        for event in events:
            event["target"] = target
        all_events.extend(events)
        runs.append({"target": target, "modules": modules, "status": res.status, "error": res.error, "events": events, "event_count": len(events)})
        ctx.log(VECTOR, "info", "spiderfoot target=%s modules=%s status=%s events=%d", target, ",".join(modules), res.status, len(events))
        if res.status == "skipped":
            break
    status = "ok" if "ok" in statuses else ("skipped" if statuses and all(s == "skipped" for s in statuses) else "failed")
    data = {"tool": "spiderfoot", "vector": VECTOR, "status": status, "plan": plan, "runs": runs, "events": all_events}
    ctx.write_json(VECTOR, "spiderfoot", data)
    return data


# ---------------------------------------------------------------------------
# Module entry point
# ---------------------------------------------------------------------------
def _spiderfoot_finding(event: dict[str, Any], ctx: ReconContext) -> None:
    event_type = event["type"].upper()
    module = event.get("module") or "spiderfoot"
    base_details = {"target": event.get("target"), "type": event["type"], "module": event.get("module"), "source": event.get("source")}
    data = event["data"]
    if "EMAIL" in event_type:
        ctx.add_finding(
            vector=VECTOR, tool="spiderfoot", kind="extracted_email", value=data.lower(), confidence=0.70,
            reason=f"SpiderFoot {event['type']} event from {module}", details=base_details,
        )
    elif event_type in ("DOMAIN_NAME", "INTERNET_NAME", "SUBDOMAIN", "DOMAIN_NAME_PARENT"):
        ctx.add_finding(
            vector=VECTOR, tool="spiderfoot", kind="domain", value=data.lower(), confidence=0.68,
            reason=f"SpiderFoot {event['type']} event from {module}", details=base_details,
        )
    elif any(tok in event_type for tok in ("BREACH", "LEAK", "CREDENTIAL", "PASSWORD")):
        ctx.add_finding(
            vector=VECTOR, tool="spiderfoot", kind="breach", value=truncate(data, 250), confidence=0.65,
            reason=f"SpiderFoot {event['type']} event from {module}", details=base_details,
        )
    elif event_type in ("SOCIAL_MEDIA", "ACCOUNT_EXISTS"):
        url = data if data.startswith(("http://", "https://")) else None
        ctx.add_finding(
            vector=VECTOR, tool="spiderfoot", kind="account", value=truncate(data, 200), url=url,
            confidence=0.60, reason=f"SpiderFoot {event['type']} event from {module}",
            details={**base_details, "platform": module},
        )
    elif event_type in ("HUMAN_NAME", "USERNAME"):
        ctx.add_finding(
            vector=VECTOR, tool="spiderfoot", kind="identity", value=truncate(data, 200), confidence=0.62,
            reason=f"SpiderFoot {event['type']} event from {module}", details=base_details,
        )
    elif data.startswith(("http://", "https://")):
        ctx.add_finding(
            vector=VECTOR, tool="spiderfoot", kind="spiderfoot_event", value=truncate(data, 250), url=data,
            confidence=0.50, reason=f"SpiderFoot {event['type']} event from {module}", details=base_details,
        )


async def run(ctx: ReconContext) -> dict[str, Any]:
    emails = list(ctx.target.known_emails)
    usernames = list(ctx.target.known_usernames)
    domains: list[str] = []
    domain_combined = ctx.out_dir / "domain" / "combined.json"
    if domain_combined.exists():
        try:
            domains = list(json.loads(domain_combined.read_text(encoding="utf-8")).get("domains") or [])
        except (OSError, json.JSONDecodeError, TypeError):
            domains = []
    if not domains:
        domains = candidate_domains(ctx.target)
    ctx.write_json(VECTOR, "targets", {"emails": emails, "usernames": usernames, "domains": domains})

    h8mail = collect_h8mail(ctx)

    if not emails:
        skip_tool(ctx, vector=VECTOR, tool="mosint", reason="no known_emails in target")
        mosint = {"tool": "mosint", "vector": VECTOR, "status": "skipped", "reason": "no known_emails in target", "results": []}
    else:
        try:
            mosint = await run_mosint(ctx, emails)
        except Exception as exc:
            ctx.log(VECTOR, "exception", "mosint crashed: %s: %s", type(exc).__name__, exc)
            mosint = {"tool": "mosint", "vector": VECTOR, "status": "failed", "error": str(exc), "results": []}

    plan = spiderfoot_plan(ctx, emails, usernames, domains)
    try:
        spiderfoot = await run_spiderfoot(ctx, plan)
    except Exception as exc:
        ctx.log(VECTOR, "exception", "spiderfoot crashed: %s: %s", type(exc).__name__, exc)
        spiderfoot = {"tool": "spiderfoot", "vector": VECTOR, "status": "failed", "error": str(exc), "events": []}

    # Findings from mosint
    for item in mosint.get("results", []):
        if item.get("status") != "ok":
            continue
        email = item["email"]
        summary = (
            f"mosint intel for {email}: breaches={len(item.get('breaches', []))}, "
            f"names={len(item.get('names', []))}, services={len(item.get('services', []))}, urls={len(item.get('urls', []))}"
        )
        ctx.add_finding(
            vector=VECTOR, tool="mosint", kind="email_intel", value=summary,
            confidence=0.72, reason=f"mosint ({item.get('command_style')}) aggregate email intelligence",
            details={
                "email": email, "names": item.get("names"), "services": item.get("services"),
                "urls": item.get("urls"), "related_emails": item.get("emails"), "top_keys": item.get("top_keys"),
            },
        )
        for breach in item.get("breaches", []):
            ctx.add_finding(
                vector=VECTOR, tool="mosint", kind="breach", value=f"{email}: {breach}",
                confidence=0.72, reason="mosint reports breach/leak exposure for this email",
                details={"email": email},
            )
    # Findings from spiderfoot
    for event in spiderfoot.get("events", []):
        _spiderfoot_finding(event, ctx)

    tool_statuses = [mosint.get("status"), spiderfoot.get("status"), h8mail.get("status")]
    overall = "ok" if "ok" in tool_statuses else ("skipped" if all(s in ("skipped", "disabled") for s in tool_statuses) else "failed")
    data = {
        "vector": VECTOR,
        "status": overall,
        "targets": {"emails": emails, "usernames": usernames, "domains": domains},
        "tools": {
            "h8mail": h8mail,
            "mosint": {"status": mosint.get("status"), "results": len(mosint.get("results", []))},
            "spiderfoot": {"status": spiderfoot.get("status"), "events": len(spiderfoot.get("events", [])), "runs": len(spiderfoot.get("runs", []))},
        },
        "generated_at": utc_now_iso(),
    }
    ctx.write_json(VECTOR, "combined", data)
    ctx.log(VECTOR, "info", "breach vector complete: %s", data["tools"])
    return data
