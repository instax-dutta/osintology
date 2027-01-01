"""Google account OSINT via GHunt in email mode."""

from __future__ import annotations

import json
import re
from typing import Any

from ..runner import ReconContext, skip_tool
from ..util import extract_json, safe_slug, truncate, utc_now_iso

VECTOR = "google"


def _first_scalar(node: Any, keys: tuple[str, ...]) -> Any:
    if isinstance(node, dict):
        for key in keys:
            value = node.get(key)
            if isinstance(value, (str, int, float, bool)) and str(value).strip():
                return value
        for value in node.values():
            found = _first_scalar(value, keys)
            if found not in (None, ""):
                return found
    elif isinstance(node, list):
        for item in node:
            found = _first_scalar(item, keys)
            if found not in (None, ""):
                return found
    return None


def _collect_services(payload: Any) -> list[str]:
    services: list[str] = []
    if isinstance(payload, dict):
        raw = payload.get("services")
        if isinstance(raw, list):
            for item in raw:
                if isinstance(item, str):
                    services.append(item)
                elif isinstance(item, dict):
                    name = item.get("name") or item.get("service") or item.get("title")
                    if name:
                        services.append(str(name))
        elif isinstance(raw, dict):
            for key, value in raw.items():
                if value:
                    services.append(str(key))
    return services


def _safe_scalars(node: Any, prefix: str = "", depth: int = 0) -> dict[str, Any]:
    result: dict[str, Any] = {}
    if depth > 2:
        return result
    if isinstance(node, dict):
        for key, value in node.items():
            if any(token in str(key).lower() for token in ("token", "cookie", "secret", "auth")):
                continue
            name = f"{prefix}.{key}" if prefix else str(key)
            if isinstance(value, (str, int, float, bool)) and value not in ("", None):
                result[name] = truncate(str(value), 300)
            elif isinstance(value, dict):
                result.update(_safe_scalars(value, name, depth + 1))
    return result


def normalize_ghunt(payload: Any, email: str) -> dict[str, Any]:
    profile = payload.get("profile") if isinstance(payload, dict) and isinstance(payload.get("profile"), dict) else {}
    source = profile or payload
    name = _first_scalar(profile, ("name", "display_name", "full_name", "given_name")) if profile else None
    if not name:
        name = _first_scalar(payload, ("name", "display_name", "full_name"))
    gaia_id = _first_scalar(payload, ("gaia_id", "gaiaId", "person_id"))
    picture = _first_scalar(source, ("profile_picture", "profile_picture_url", "profile_pic", "photo", "avatar", "picture"))
    if not picture:
        picture = _first_scalar(payload, ("profile_picture", "profile_picture_url", "photo", "avatar"))
    cover = _first_scalar(source, ("cover_photo", "cover_photo_url", "cover"))
    if not cover:
        cover = _first_scalar(payload, ("cover_photo", "cover_photo_url"))
    description = _first_scalar(source, ("description", "bio", "about")) if profile else None
    return {
        "email": email,
        "status": "ok",
        "name": str(name) if name not in (None, "") else None,
        "gaia_id": str(gaia_id) if gaia_id not in (None, "") else None,
        "profile_picture": str(picture) if picture not in (None, "") else None,
        "cover_photo": str(cover) if cover not in (None, "") else None,
        "description": truncate(str(description), 500) if description not in (None, "") else None,
        "services": _collect_services(payload),
        "extra": _safe_scalars(payload),
    }


def _is_error_payload(payload: Any) -> bool:
    if not isinstance(payload, dict):
        return True
    if payload.get("error"):
        return True
    meaningful = ("gaia_id", "gaiaId", "profile", "name", "email", "services")
    if any(payload.get(key) for key in meaningful):
        return False
    extra = payload.get("extra") if isinstance(payload.get("extra"), dict) else {}
    return not extra


async def run(ctx: ReconContext) -> dict[str, Any]:
    emails = list(ctx.target.known_emails)
    if not bool(ctx.config.get("ghunt.enabled", True)):
        data = skip_tool(ctx, vector=VECTOR, tool="ghunt", reason="ghunt.enabled is false")
        ctx.write_json(VECTOR, "combined", {"vector": VECTOR, "status": "skipped", "reason": "disabled", "accounts": []})
        return data
    if not emails:
        skip_tool(ctx, vector=VECTOR, tool="ghunt", reason="no known_emails in target")
        data = {"vector": VECTOR, "status": "skipped", "reason": "no known_emails in target", "accounts": [], "generated_at": utc_now_iso()}
        ctx.write_json(VECTOR, "combined", data)
        return data

    cmd = ctx.tool("ghunt")
    native_dir = ctx.out_dir / VECTOR
    native_dir.mkdir(parents=True, exist_ok=True)
    accounts: list[dict[str, Any]] = []
    queries: list[dict[str, Any]] = []
    statuses: list[str] = []
    for email in emails:
        native_json = native_dir / f"ghunt_native_{safe_slug(email)}.json"
        if native_json.exists():
            try:
                native_json.unlink()
            except OSError:
                pass
        argv = [cmd, "email", email, "--json", str(native_json)]
        res = await ctx.run_command("ghunt", argv, vector=VECTOR, timeout=240)
        statuses.append(res.status)
        payload: Any = None
        if native_json.exists():
            try:
                payload = json.loads(native_json.read_text(encoding="utf-8", errors="replace"))
            except (OSError, json.JSONDecodeError) as exc:
                ctx.log(VECTOR, "warning", "could not parse ghunt json for %s: %s", email, exc)
            try:
                native_json.unlink()
            except OSError:
                pass
        if payload is None and res.stdout.strip():
            payload = extract_json(res.stdout)
        parsed = normalize_ghunt(payload, email) if payload is not None else None
        if parsed and _is_error_payload(parsed):
            parsed["status"] = "error_or_empty"
        if parsed:
            accounts.append(parsed)
        queries.append(
            {
                "email": email, "status": res.status, "error": res.error,
                "parsed": bool(parsed and parsed.get("status") == "ok"),
            }
        )
        ctx.log(VECTOR, "info", "ghunt email=%s status=%s parsed=%s", email, res.status, bool(parsed and parsed.get("status") == "ok"))
        if res.status == "skipped":
            break

    status = "ok" if "ok" in statuses else ("skipped" if statuses and all(s == "skipped" for s in statuses) else "failed")
    for account in accounts:
        if account.get("status") != "ok":
            continue
        summary_bits = [account.get("email")]
        if account.get("name"):
            summary_bits.append(account["name"])
        if account.get("gaia_id"):
            summary_bits.append(f"gaia_id={account['gaia_id']}")
        ctx.add_finding(
            vector=VECTOR, tool="ghunt", kind="google_account",
            value=" | ".join(str(b) for b in summary_bits if b),
            url=None, confidence=0.88,
            reason="GHunt Google account lookup (requires a logged-in GHunt session)",
            details=account,
        )
        if account.get("profile_picture"):
            ctx.add_finding(
                vector=VECTOR, tool="ghunt", kind="avatar", value=account["profile_picture"],
                url=account["profile_picture"], confidence=0.85,
                reason="Google profile picture URL returned by GHunt",
                details={"email": account.get("email"), "gaia_id": account.get("gaia_id")},
            )
    data = {"vector": VECTOR, "status": status, "emails": emails, "queries": queries, "accounts": accounts, "generated_at": utc_now_iso()}
    ctx.write_json(VECTOR, "combined", data)
    ctx.write_json(VECTOR, "ghunt", {"tool": "ghunt", "vector": VECTOR, "status": status, "queries": queries, "accounts": accounts})
    ctx.log(VECTOR, "info", "google vector complete: status=%s accounts=%d", status, len(accounts))
    return data
