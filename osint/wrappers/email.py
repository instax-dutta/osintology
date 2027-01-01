"""Email enumeration: holehe, h8mail, emailrep, and a manual SMTP-to-MX verifier."""

from __future__ import annotations

import asyncio
import json
import os
import random
import re
import secrets
import smtplib
import string
from pathlib import Path
from typing import Any

from ..runner import ReconContext, skip_tool
from ..util import dedupe, extract_json, is_domain_like, strip_ansi, truncate, utc_now_iso

VECTOR = "email"

SENSITIVE_KEYS = ("password", "pass", "pwd", "hash", "hashed", "secret", "token")


# ---------------------------------------------------------------------------
# holehe
# ---------------------------------------------------------------------------
def parse_holehe(text: str) -> list[str]:
    sites: list[str] = []
    for raw_line in strip_ansi(text).splitlines():
        line = raw_line.strip()
        match = re.match(r"^\[\+\]\s+([^\s,;]+)", line)
        if not match:
            continue
        site = match.group(1).strip().strip(".").lower()
        if site and not site.startswith("http") and len(site) <= 120:
            sites.append(site)
    return dedupe(sites)


async def run_holehe(ctx: ReconContext, emails: list[str]) -> dict[str, Any]:
    cmd = ctx.tool("holehe")
    hits: list[dict[str, Any]] = []
    queries: list[dict[str, Any]] = []
    statuses: list[str] = []
    for email in emails:
        res = await ctx.run_command("holehe", [cmd, email, "--no-color"], vector=VECTOR, timeout=300)
        statuses.append(res.status)
        sites = parse_holehe(res.stdout) if res.stdout else []
        hits.extend({"email": email, "site": site, "found_by": ["holehe"]} for site in sites)
        queries.append({"email": email, "status": res.status, "error": res.error, "hits": len(sites)})
        ctx.log(VECTOR, "info", "holehe email=%s status=%s hits=%d", email, res.status, len(sites))
        if res.status == "skipped":
            break
    status = _rollup_status(statuses)
    data = {"tool": "holehe", "vector": VECTOR, "status": status, "queries": queries, "hits": hits}
    ctx.write_json(VECTOR, "holehe", data)
    return data


# ---------------------------------------------------------------------------
# h8mail
# ---------------------------------------------------------------------------
def write_h8mail_ini(path: Path, keys: dict[str, str]) -> None:
    lines = ["[h8mail]", "; generated per run; deleted afterwards"]
    for name, value in keys.items():
        if value:
            lines.append(f"{name} = {value}")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")


def _redact_passwords_in_text(text: str) -> str:
    return re.sub(
        r"(?i)(pass(?:word)?(?:\s*\d+)?\s*[:=]\s*)\S+",
        r"\1<redacted>",
        text,
    )


def parse_h8mail_payload(payload: Any) -> list[dict[str, Any]]:
    """Normalize h8mail JSON: targets[].data is a list of groups of 'Key:Value' strings."""
    records: list[dict[str, Any]] = []
    if isinstance(payload, dict):
        targets = payload.get("targets")
    elif isinstance(payload, list):
        targets = payload
    else:
        targets = None
    if not isinstance(targets, list):
        return records
    for target_entry in targets:
        if not isinstance(target_entry, dict):
            continue
        email = str(target_entry.get("target") or "").strip().lower() or None
        pwn_num = target_entry.get("pwn_num")
        groups = target_entry.get("data") or []
        if isinstance(groups, dict):
            groups = [groups]
        parsed_any = False
        for group in groups if isinstance(groups, list) else []:
            fields: dict[str, str] = {}
            redacted_password = False
            items = group if isinstance(group, list) else [group]
            for item in items:
                if not isinstance(item, str):
                    continue
                key, sep, value = item.partition(":")
                if not sep:
                    continue
                key = key.strip()
                value = value.strip()
                low = key.lower()
                if any(token in low for token in SENSITIVE_KEYS):
                    redacted_password = True
                    continue
                if key:
                    fields[key] = value
            if not fields and not redacted_password:
                continue
            parsed_any = True
            breach = (
                fields.get("Breach")
                or fields.get("breach")
                or fields.get("Name")
                or fields.get("name")
                or fields.get("Title")
                or "Unknown breach"
            )
            source = fields.get("SOURCE") or fields.get("Source") or "h8mail"
            url = next((v for k, v in fields.items() if k.lower() in ("url", "link") and is_http(v)), None)
            safe_fields = {
                k: truncate(v, 300)
                for k, v in fields.items()
                if k.upper() not in ("SOURCE",)
            }
            records.append(
                {
                    "email": email,
                    "breach": truncate(breach, 200),
                    "source": truncate(source, 80),
                    "url": url,
                    "password_exposed_redacted": redacted_password,
                    "fields": safe_fields,
                }
            )
        if not parsed_any and isinstance(pwn_num, int) and pwn_num > 0:
            records.append(
                {
                    "email": email,
                    "breach": "Unspecified breach data reported by h8mail",
                    "source": "h8mail",
                    "url": None,
                    "password_exposed_redacted": False,
                    "fields": {"pwn_num": str(pwn_num)},
                }
            )
    return records


def is_http(value: str | None) -> bool:
    return bool(value and value.startswith(("http://", "https://")))


async def run_h8mail(ctx: ReconContext, emails: list[str]) -> dict[str, Any]:
    keys: dict[str, str] = {}
    hibp = ctx.api_key("hibp")
    hunter = ctx.api_key("hunter")
    emailrep = ctx.api_key("emailrep")
    if hibp:
        keys["hibp"] = hibp
    if hunter:
        keys["hunterio"] = hunter
    if emailrep:
        keys["emailrep"] = emailrep
    if not keys:
        return skip_tool(
            ctx,
            vector=VECTOR,
            tool="h8mail",
            reason="no HIBP/Hunter/EmailRep API key configured; h8mail skipped",
        )

    cmd = ctx.tool("h8mail")
    ini_path = ctx.out_dir / VECTOR / "h8mail_config.ini"
    native_json = ctx.out_dir / VECTOR / "h8mail_native.json"
    try:
        write_h8mail_ini(ini_path, keys)
    except OSError as exc:
        ctx.log(VECTOR, "error", "could not write h8mail config: %s", exc)
        return skip_tool(ctx, vector=VECTOR, tool="h8mail", reason=f"could not write h8mail config: {exc}")
    if native_json.exists():
        try:
            native_json.unlink()
        except OSError:
            pass
    argv = [
        cmd, "-t", *emails, "-c", str(ini_path), "-sk", "-j", str(native_json), "--hide",
    ]
    records: list[dict[str, Any]] = []
    try:
        res = await ctx.run_command(
            "h8mail", argv, vector=VECTOR, timeout=420,
            raw_filter=_redact_passwords_in_text,
        )
        if res.status == "ok":
            payload: Any = None
            if native_json.exists():
                try:
                    payload = json.loads(native_json.read_text(encoding="utf-8", errors="replace"))
                except (OSError, json.JSONDecodeError) as exc:
                    ctx.log(VECTOR, "warning", "could not parse h8mail native json: %s", exc)
            if payload is None and res.stdout.strip():
                payload = extract_json(res.stdout)
            records = parse_h8mail_payload(payload)
    finally:
        # Native JSON and INI can contain plaintext credentials; remove before anything else runs.
        for secret_file in (ini_path, native_json):
            try:
                if secret_file.exists():
                    secret_file.unlink()
            except OSError:
                pass
    data = {
        "tool": "h8mail",
        "vector": VECTOR,
        "status": res.status,
        "error": res.error,
        "keys_configured": sorted(keys),
        "targets": emails,
        "breaches": records,
    }
    ctx.write_json(VECTOR, "h8mail", data)
    ctx.log(VECTOR, "info", "h8mail status=%s breaches=%d", res.status, len(records))
    return data


# ---------------------------------------------------------------------------
# emailrep CLI
# ---------------------------------------------------------------------------
def parse_emailrep(payload: Any, email: str) -> dict[str, Any]:
    if not isinstance(payload, dict):
        return {"email": email, "status": "unparsed", "details": {}, "raw": truncate(str(payload), 500)}
    details = payload.get("details") if isinstance(payload.get("details"), dict) else {}
    safe_details = {
        k: v for k, v in details.items()
        if isinstance(v, (str, int, float, bool, type(None)))
    }
    return {
        "email": email,
        "status": "ok",
        "reputation": payload.get("reputation"),
        "suspicious": payload.get("suspicious"),
        "references": payload.get("references"),
        "summary": truncate(str(payload.get("summary") or ""), 300) or None,
        "details": safe_details,
    }


async def run_emailrep(ctx: ReconContext, emails: list[str]) -> dict[str, Any]:
    cmd = ctx.tool("emailrep")
    results: list[dict[str, Any]] = []
    queries: list[dict[str, Any]] = []
    statuses: list[str] = []
    for email in emails:
        res = await ctx.run_command("emailrep", [cmd, email], vector=VECTOR, timeout=90)
        statuses.append(res.status)
        payload = extract_json(res.stdout) if res.stdout else None
        if payload is not None:
            results.append(parse_emailrep(payload, email))
        elif res.status == "ok":
            results.append({"email": email, "status": "unparsed", "details": {}, "raw": truncate(res.stdout, 300)})
        queries.append({"email": email, "status": res.status, "error": res.error, "parsed": payload is not None})
        ctx.log(VECTOR, "info", "emailrep email=%s status=%s parsed=%s", email, res.status, payload is not None)
        if res.status == "skipped":
            break
    data = {
        "tool": "emailrep",
        "vector": VECTOR,
        "status": _rollup_status(statuses),
        "queries": queries,
        "results": results,
    }
    ctx.write_json(VECTOR, "emailrep", data)
    return data


# ---------------------------------------------------------------------------
# Manual SMTP-to-MX verifier (dnspython + smtplib)
# ---------------------------------------------------------------------------
def resolve_mx(domain: str, timeout: float) -> list[str]:
    import dns.resolver

    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    resolver.timeout = timeout
    answers = resolver.resolve(domain, "MX")
    hosts = sorted(((int(r.preference), str(r.exchange).rstrip(".")) for r in answers), key=lambda x: x[0])
    return [host for _, host in hosts if host]


def smtp_verify_one(
    email: str,
    *,
    port: int = 25,
    timeout: float = 8.0,
    probe_catch_all: bool = True,
    from_domain: str = "",
) -> dict[str, Any]:
    """Verify a mailbox by talking SMTP to the domain's MX. Never raises."""
    email = (email or "").strip().lower()
    result: dict[str, Any] = {
        "email": email,
        "status": "inconclusive",
        "mx_hosts": [],
        "mx_used": None,
        "smtp_code": None,
        "smtp_message": None,
        "catch_all": None,
        "error": None,
    }
    if "@" not in email:
        result["status"] = "invalid"
        result["error"] = "not an email address"
        return result
    local, domain = email.rsplit("@", 1)
    if not domain or not local:
        result["status"] = "invalid"
        result["error"] = "missing local part or domain"
        return result
    try:
        mx_hosts = resolve_mx(domain, timeout)
    except Exception as exc:
        name = type(exc).__name__
        if "NXDOMAIN" in name or "NoAnswer" in name or "NoNameservers" in name:
            result["status"] = "no_mx"
        else:
            result["error"] = f"MX lookup failed: {name}: {exc}"
        return result
    result["mx_hosts"] = mx_hosts[:5]
    if not mx_hosts:
        result["status"] = "no_mx"
        return result

    mail_from = f"osint-verify@{from_domain or domain}"
    probe_local = "osint-probe-" + "".join(random.choices(string.ascii_lowercase + string.digits, k=10))
    last_error: str | None = None
    for host in mx_hosts[:3]:
        smtp = None
        try:
            smtp = smtplib.SMTP(timeout=timeout)
            smtp.connect(host, port)
            smtp.ehlo_or_helo_if_needed()
            smtp.mail(mail_from)
            code, message = smtp.rcpt(email)
            result["mx_used"] = host
            result["smtp_code"] = int(code)
            result["smtp_message"] = truncate(message.decode("utf-8", "replace") if isinstance(message, bytes) else str(message), 200)
            if 500 <= code < 600:
                result["status"] = "undeliverable"
                return result
            if code not in (250, 251, 252):
                result["status"] = "inconclusive"
                return result
            # RCPT accepted; probe catch-all.
            if probe_catch_all:
                try:
                    smtp.rset()
                    smtp.mail(mail_from)
                    probe_code, _ = smtp.rcpt(f"{probe_local}@{domain}")
                    catch_all = probe_code in (250, 251, 252)
                    result["catch_all"] = catch_all
                    result["status"] = "catch_all" if catch_all else "deliverable"
                except Exception as exc:
                    result["catch_all"] = None
                    result["error"] = f"catch-all probe failed: {type(exc).__name__}: {exc}"
                    result["status"] = "deliverable"
            else:
                result["status"] = "deliverable"
            return result
        except Exception as exc:
            last_error = f"{type(exc).__name__}: {exc}"
            continue
        finally:
            if smtp is not None:
                try:
                    smtp.quit()
                except Exception:
                    try:
                        smtp.close()
                    except Exception:
                        pass
    result["status"] = "unreachable"
    result["error"] = last_error or "could not connect to any MX host"
    return result


def smtp_result_confidence(status: str) -> tuple[float, str]:
    return {
        "deliverable": (0.85, "SMTP RCPT accepted and domain is not catch-all"),
        "catch_all": (0.55, "Domain accepts mail for arbitrary addresses (catch-all); mailbox unproven"),
        "undeliverable": (0.80, "SMTP RCPT rejected with a 5xx permanent error"),
        "no_mx": (0.80, "Domain has no MX records"),
        "inconclusive": (0.30, "SMTP verification inconclusive (temporary error or timeout)"),
        "unreachable": (0.25, "Could not reach any MX on the configured SMTP port"),
        "invalid": (0.90, "Address is syntactically invalid"),
    }.get(status, (0.30, "SMTP verification inconclusive"))


async def run_smtp_verifier(ctx: ReconContext, emails: list[str]) -> dict[str, Any]:
    if not bool(ctx.config.get("smtp_verify.enabled", True)):
        data = skip_tool(ctx, vector=VECTOR, tool="smtp_verify", reason="smtp_verify disabled in config", extra={"results": []})
        return data
    port = int(ctx.config.get("smtp_verify.port", 25))
    timeout = float(ctx.config.get("timeouts.smtp_seconds", 8))
    probe_catch_all = bool(ctx.config.get("smtp_verify.probe_catch_all", True))
    from_domain = str(ctx.config.get("smtp_verify.from_domain") or "").strip()
    results: list[dict[str, Any]] = []
    for email in emails:
        await ctx.throttle()
        try:
            res = await asyncio.to_thread(
                smtp_verify_one, email, port=port, timeout=timeout,
                probe_catch_all=probe_catch_all, from_domain=from_domain,
            )
        except Exception as exc:  # defensive: smtp_verify_one should never raise
            res = {"email": email, "status": "inconclusive", "error": f"{type(exc).__name__}: {exc}"}
        results.append(res)
        ctx.log(
            VECTOR, "info", "smtp_verify email=%s status=%s mx=%s code=%s catch_all=%s error=%s",
            email, res.get("status"), res.get("mx_used"), res.get("smtp_code"), res.get("catch_all"), res.get("error"),
        )
    data = {"tool": "smtp_verify", "vector": VECTOR, "status": "ok", "results": results}
    ctx.write_json(VECTOR, "smtp_verify", data)
    return data


# ---------------------------------------------------------------------------
# Module entry point
# ---------------------------------------------------------------------------
def _rollup_status(statuses: list[str]) -> str:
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
    emails = list(ctx.target.known_emails)
    if not emails:
        ctx.write_raw(VECTOR, "holehe", "")
        for tool in ("holehe", "h8mail", "emailrep", "smtp_verify"):
            skip_tool(
                ctx, vector=VECTOR, tool=tool, reason="no known_emails in target",
                extra={"results": []} if tool == "smtp_verify" else None,
            )
        data = {"vector": VECTOR, "status": "skipped", "reason": "no known_emails in target", "emails": [], "generated_at": utc_now_iso()}
        ctx.write_json(VECTOR, "combined", data)
        return data

    holehe, h8mail, emailrep, smtp = await asyncio.gather(
        _safe("holehe", run_holehe(ctx, emails), ctx),
        _safe("h8mail", run_h8mail(ctx, emails), ctx),
        _safe("emailrep", run_emailrep(ctx, emails), ctx),
        _safe("smtp_verify", run_smtp_verifier(ctx, emails), ctx),
    )

    # Persist findings
    for hit in holehe.get("hits", []):
        site = hit["site"]
        ctx.add_finding(
            vector=VECTOR, tool="holehe", kind="email_registration",
            value=f"{hit['email']} registered on {site}",
            url=f"https://{site}" if is_domain_like(site) else None,
            confidence=0.78, reason="Holehe password-reset flow indicates an account at this site",
            details={"email": hit["email"], "site": site},
        )
    for breach in h8mail.get("breaches", []):
        target_email = breach.get("email")
        ctx.add_finding(
            vector=VECTOR, tool="h8mail", kind="breach",
            value=f"{target_email or 'target'} in breach: {breach.get('breach')} (source: {breach.get('source')})",
            url=breach.get("url"),
            confidence=0.82, reason="h8mail breach lookup returned this record; passwords redacted",
            details=breach,
        )
    for item in emailrep.get("results", []):
        if item.get("status") != "ok":
            continue
        summary = (
            f"{item['email']}: reputation={item.get('reputation')}, suspicious={item.get('suspicious')}, "
            f"references={item.get('references')}"
        )
        ctx.add_finding(
            vector=VECTOR, tool="emailrep", kind="email_reputation", value=summary,
            confidence=0.70, reason="EmailRep CLI aggregate reputation response",
            details={k: v for k, v in item.items() if k != "raw"},
        )
    for item in smtp.get("results", []):
        status = item.get("status", "inconclusive")
        score, reason = smtp_result_confidence(status)
        ctx.add_finding(
            vector=VECTOR, tool="smtp_verify", kind="email_verification",
            value=f"{item.get('email')}: {status}",
            confidence=score, reason=reason,
            details={k: item.get(k) for k in ("mx_hosts", "mx_used", "smtp_code", "smtp_message", "catch_all", "error")},
        )

    overall = _rollup_status([holehe.get("status"), h8mail.get("status"), emailrep.get("status"), smtp.get("status")])
    data = {
        "vector": VECTOR,
        "status": overall,
        "emails": emails,
        "tools": {
            "holehe": {"status": holehe.get("status"), "hits": len(holehe.get("hits", []))},
            "h8mail": {"status": h8mail.get("status"), "breaches": len(h8mail.get("breaches", [])), "reason": h8mail.get("reason")},
            "emailrep": {"status": emailrep.get("status"), "results": len(emailrep.get("results", []))},
            "smtp_verify": {"status": smtp.get("status"), "results": len(smtp.get("results", []))},
        },
        "generated_at": utc_now_iso(),
    }
    ctx.write_json(VECTOR, "combined", data)
    ctx.log(VECTOR, "info", "email vector complete: %s", data["tools"])
    return data
