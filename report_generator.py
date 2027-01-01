#!/usr/bin/env python3
"""Turn results.sqlite into a Markdown OSINT dossier (report.md)."""

from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from osint.confidence import confidence_label
from osint.util import format_ist, host_from_url, iso_to_ist

DEFAULT_DB = "results.sqlite"
DEFAULT_OUT = "report.md"

KIND_LABELS = {
    "account": "Account",
    "avatar": "Avatar URL",
    "email": "Email (input)",
    "username": "Username (input)",
    "phone": "Phone (input)",
    "url": "URL (input)",
    "identity": "Identity attribute",
    "email_registration": "Email registration (holehe)",
    "email_reputation": "Email reputation",
    "email_verification": "Email verification",
    "breach": "Breach record",
    "email_intel": "Email intelligence",
    "phone_info": "Phone information",
    "phone_dork": "Phone dork hit",
    "harvested_email": "Harvested email",
    "extracted_email": "Extracted email",
    "domain": "Domain / host",
    "google_account": "Google account",
    "url_metadata": "URL metadata",
    "http_header": "HTTP header",
    "archive": "Web archive",
    "secret": "Potential secret (redacted)",
    "string_indicator": "String indicator",
    "document": "Document",
    "document_entity": "Document entity",
    "reverse_image": "Reverse image result",
    "spiderfoot_event": "SpiderFoot event",
}


# ---------------------------------------------------------------------------
# Formatting helpers
# ---------------------------------------------------------------------------
def _md(value: Any, limit: int = 300) -> str:
    text = str("" if value is None else value)
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", text)
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) > limit:
        text = text[: max(0, limit - 1)].rstrip() + "…"
    return text.replace("|", "\\|")


def _md_link(url: Any, label: Any = None, limit: int = 120) -> str:
    url_text = str(url or "").strip()
    if not url_text.startswith(("http://", "https://")):
        return _md(url_text, limit)
    safe = url_text.replace(" ", "%20").replace("<", "%3C").replace(">", "%3E").replace(")", "%29").replace("(", "%28")
    text = _md(label if label not in (None, "") else url_text, limit)
    text = text.replace("[", "\\[").replace("]", "\\]")
    return f"[{text}](<{safe}>)"


def _score(confidence: float) -> str:
    value = max(0.0, min(1.0, float(confidence or 0.0)))
    return f"{value:.2f} ({confidence_label(value)})"


def _table(headers: list[str], rows: list[list[str]]) -> str:
    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join(["---"] * len(headers)) + "|"]
    for row in rows:
        lines.append("| " + " | ".join(row) + " |")
    return "\n".join(lines)


def _parse_moment(value: Any) -> datetime | None:
    """Parse common date formats into an aware UTC datetime, or None."""
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    # PDF date: D:YYYYMMDDHHmmSS...
    pdf = re.match(r"^D:(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?", text)
    if pdf:
        parts = [int(p) if p else default for p, default in zip(pdf.groups(), (0, 1, 1, 0, 0, 0))]
        try:
            return datetime(parts[0], parts[1], parts[2], parts[3], parts[4], parts[5], tzinfo=timezone.utc)
        except ValueError:
            return None
    candidate = text.replace("Z", "+00:00")
    try:
        moment = datetime.fromisoformat(candidate)
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        return moment.astimezone(timezone.utc)
    except ValueError:
        pass
    for fmt in (
        "%B %d, %Y", "%b %d, %Y", "%B %d %Y", "%b %d %Y", "%d %B %Y", "%d %b %Y",
        "%Y-%m-%d", "%Y/%m/%d", "%B %Y", "%b %Y", "%Y",
    ):
        try:
            moment = datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
            return moment
        except ValueError:
            continue
    return None


def _display_moment(moment: datetime, original: Any = None) -> str:
    if original is not None and not re.search(r"\d{1,2}:\d{2}", str(original)):
        # Date-only values have no clock time to convert; show them as recorded.
        return _md(original, 80)
    return format_ist(moment)


# ---------------------------------------------------------------------------
# Data access
# ---------------------------------------------------------------------------
def _connect(db_path: str | Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    return conn


def _pick_run(conn: sqlite3.Connection, run_id: str | None) -> sqlite3.Row:
    if run_id:
        row = conn.execute("SELECT * FROM runs WHERE run_id = ?", (run_id,)).fetchone()
    else:
        row = conn.execute("SELECT * FROM runs ORDER BY started_at DESC LIMIT 1").fetchone()
    if row is None:
        raise LookupError("No run found in results.sqlite" + (f" for run_id={run_id}" if run_id else ""))
    return row


def _load_findings(conn: sqlite3.Connection, run_id: str) -> list[dict[str, Any]]:
    rows = conn.execute("SELECT * FROM findings WHERE run_id = ? ORDER BY id ASC", (run_id,)).fetchall()
    findings: list[dict[str, Any]] = []
    for row in rows:
        item = dict(row)
        try:
            item["details"] = json.loads(row["details_json"] or "{}")
        except (TypeError, json.JSONDecodeError):
            item["details"] = {}
        if not isinstance(item["details"], dict):
            item["details"] = {}
        findings.append(item)
    return findings


def _by_kind(findings: list[dict[str, Any]], *kinds: str) -> list[dict[str, Any]]:
    wanted = set(kinds)
    return [f for f in findings if f["kind"] in wanted]


# ---------------------------------------------------------------------------
# Report sections
# ---------------------------------------------------------------------------
def _section_header(run: sqlite3.Row, target: dict[str, Any], generated_at: str) -> str:
    name = target.get("full_name") or "Unknown target"
    lines = [f"# OSINT Dossier - {_md(name, 120)}", ""]
    lines.append(
        _table(
            ["Field", "Value"],
            [
                ["Run ID", f"`{_md(run['run_id'], 80)}`"],
                ["Run status", _md(run["status"])],
                ["Started", iso_to_ist(run["started_at"])],
                ["Finished", iso_to_ist(run["finished_at"]) if run["finished_at"] else "in progress"],
                ["Report generated", generated_at],
            ],
        )
    )
    lines += ["", "> Every data point below carries a numeric confidence score and its reason. Scores are heuristic; verify before relying on them.", ""]
    return "\n".join(lines)


def _section_identity(run: sqlite3.Row, target: dict[str, Any], findings: list[dict[str, Any]]) -> str:
    lines = ["## 1. Identity Summary", ""]
    rows = [
        ["Full name", _md(target.get("full_name") or "-"), "0.99 (high) - user-supplied"],
        ["Known emails", _md(", ".join(target.get("known_emails") or []) or "-", 400), "0.99 (high) - user-supplied"],
        ["Known usernames", _md(", ".join("@" + u for u in (target.get("known_usernames") or [])) or "-", 400), "0.99 (high) - user-supplied"],
        ["Known phones", _md(", ".join(target.get("known_phones") or []) or "-", 400), "0.99 (high) - user-supplied"],
        ["Known URLs", _md(", ".join(target.get("known_urls") or []) or "-", 600), "0.99 (high) - user-supplied"],
        ["City", _md(target.get("city") or "-"), "0.99 (high) - user-supplied" if target.get("city") else "-"],
        ["Employer", _md(target.get("employer") or "-"), "0.99 (high) - user-supplied" if target.get("employer") else "-"],
        ["Date of birth", _md(target.get("dob") or "-"), "0.99 (high) - user-supplied" if target.get("dob") else "-"],
    ]
    lines.append(_table(["Input field", "Value", "Confidence"], rows))
    lines.append("")

    accounts = _by_kind(findings, "account")
    by_kind = Counter(f["kind"] for f in findings)
    lines.append("### Snapshot")
    lines.append("")
    lines.append(f"- Accounts discovered: **{len({(f['url'] or f['value']).lower() for f in accounts})}**")
    lines.append(f"- Email addresses referenced in findings: **{len({f['value'].lower() for f in findings if f['kind'] in ('email', 'harvested_email', 'extracted_email')})}**")
    lines.append(f"- Breach records: **{by_kind.get('breach', 0)}**")
    lines.append(f"- Documents parsed: **{sum(1 for f in _by_kind(findings, 'document'))}**")
    lines.append(f"- Total findings: **{len(findings)}**")
    lines.append("")

    identities = [
        f for f in findings
        if f["kind"] == "identity" and f["vector"] != "input"
    ]
    if identities:
        lines += ["### Discovered identity signals", ""]
        for f in sorted(identities, key=lambda x: -x["confidence"]):
            lines.append(f"- {_md(f['value'], 200)} - {_score(f['confidence'])} - {_md(f['source_tool'])}: {_md(f['confidence_reason'], 200)}")
        lines.append("")
    return "\n".join(lines)


def _section_accounts(findings: list[dict[str, Any]]) -> str:
    lines = ["## 2. Accounts by Platform", ""]
    accounts = _by_kind(findings, "account")
    if not accounts:
        lines += ["_No high-confidence accounts were enumerated (username tools missing, skipped, or no hits)._", ""]
        return "\n".join(lines)

    merged: dict[tuple[str, str], dict[str, Any]] = {}
    for f in accounts:
        d = f["details"]
        url = f.get("url") or (d.get("url") if isinstance(d.get("url"), str) else None)
        platform = d.get("platform") or (host_from_url(url) if url else None) or "Unknown"
        key = (str(platform).lower(), str(url or f["value"]).lower())
        if key not in merged:
            merged[key] = {
                "platform": str(platform), "url": url, "value": f["value"], "confidence": float(f["confidence"]),
                "reason": f["confidence_reason"], "source_tool": f["source_tool"], "found_by": set(), "profile": {},
                "username": d.get("username"), "name_match": d.get("name_match"), "html_snapshot": d.get("html_snapshot"),
            }
        item = merged[key]
        if float(f["confidence"]) > item["confidence"]:
            item.update({"confidence": float(f["confidence"]), "reason": f["confidence_reason"], "source_tool": f["source_tool"]})
        for tool in (d.get("found_by") or []) + [f["source_tool"]]:
            if tool:
                item["found_by"].add(str(tool))
        if isinstance(d.get("profile"), dict) and d["profile"] and not item["profile"]:
            item["profile"] = d["profile"]
        if d.get("username") and not item.get("username"):
            item["username"] = d.get("username")
        if d.get("html_snapshot") and not item.get("html_snapshot"):
            item["html_snapshot"] = d.get("html_snapshot")

    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in merged.values():
        groups[item["platform"]].append(item)

    for platform in sorted(groups, key=lambda p: p.lower()):
        lines += [f"### {_md(platform, 100)}", ""]
        for item in sorted(groups[platform], key=lambda x: -x["confidence"]):
            label = f"@{item['username']}" if item.get("username") else item["value"]
            link = _md_link(item["url"], item["url"]) if item.get("url") else "-"
            found_by = ", ".join(sorted(item["found_by"])) or item["source_tool"]
            lines.append(f"- **{_md(label, 140)}** - {link}")
            lines.append(f"  - Confidence: **{_score(item['confidence'])}** - {_md(item['reason'], 200)}")
            lines.append(f"  - Found by: {_md(found_by, 120)}")
            profile = item.get("profile") or {}
            if profile:
                for label_key, field in (
                    ("Display name", "display_name"), ("Bio", "bio"), ("Followers", "followers"),
                    ("Joined", "join_date"), ("Avatar", "avatar_url"), ("Page title", "page_title"),
                ):
                    value = profile.get(field)
                    if not value:
                        continue
                    if field == "avatar_url":
                        lines.append(f"  - {label_key}: {_md_link(value, value, 160)}")
                    else:
                        lines.append(f"  - {label_key}: {_md(value, 220)}")
                if profile.get("fetch_source"):
                    lines.append(f"  - Profile fetch: {_md(profile.get('fetch_source'))} (HTTP {profile.get('http_status')})")
            if item.get("html_snapshot"):
                lines.append(f"  - HTML snapshot: `{_md(item['html_snapshot'], 160)}`")
            if item.get("name_match"):
                lines.append("  - Name/bio matches target full name (+0.05 confidence bonus applied)")
        lines.append("")

    avatars = _by_kind(findings, "avatar")
    if avatars:
        lines += ["### Avatar URLs", ""]
        seen: set[str] = set()
        for f in sorted(avatars, key=lambda x: -x["confidence"]):
            if f["value"] in seen:
                continue
            seen.add(f["value"])
            lines.append(f"- {_md_link(f['value'], f['value'], 160)} - {_score(f['confidence'])} - {_md(f['confidence_reason'], 160)}")
        lines.append("")
    return "\n".join(lines)


def _section_emails(target: dict[str, Any], findings: list[dict[str, Any]]) -> str:
    lines = ["## 3. Emails", ""]
    known = list(dict.fromkeys([e.lower() for e in (target.get("known_emails") or [])] + [
        f["value"].lower() for f in findings if f["kind"] == "email"
    ]))
    if not known:
        lines += ["_No known email addresses were supplied._", ""]

    for email in known:
        lines += [f"### {_md(email, 160)}", ""]
        lines.append("- Confidence: **0.99 (high)** - user-supplied target input")
        gaccts = [f for f in _by_kind(findings, "google_account") if (f["details"].get("email") or "").lower() == email]
        for f in gaccts:
            d = f["details"]
            bits = []
            if d.get("name"):
                bits.append(f"name: {_md(d['name'], 120)}")
            if d.get("gaia_id"):
                bits.append(f"gaia_id: {_md(d['gaia_id'], 80)}")
            if d.get("services"):
                bits.append(f"services: {_md(', '.join(map(str, d['services'])), 160)}")
            if d.get("profile_picture"):
                bits.append(f"picture: {_md_link(d['profile_picture'], 'profile picture', 80)}")
            lines.append(f"- **Google account:** {_md(f['value'], 200)} - {_score(f['confidence'])} - {_md(f['confidence_reason'], 180)}")
            if bits:
                lines.append(f"  - {'; '.join(bits)}")
            if d.get("description"):
                lines.append(f"  - Description: {_md(d['description'], 200)}")

        verifications = [f for f in _by_kind(findings, "email_verification") if f["value"].lower().startswith(email + ":")]
        for f in verifications:
            status = f["value"].split(":", 1)[1].strip()
            d = f["details"]
            extra_bits = []
            if d.get("mx_used"):
                extra_bits.append(f"MX {_md(d['mx_used'])}")
            if d.get("smtp_code"):
                extra_bits.append(f"SMTP {d['smtp_code']}")
            if d.get("catch_all") is not None:
                extra_bits.append(f"catch_all={d['catch_all']}")
            if d.get("error"):
                extra_bits.append(f"error: {_md(d['error'], 100)}")
            extra = f" ({'; '.join(extra_bits)})" if extra_bits else ""
            lines.append(f"- **SMTP/MX verification:** {_md(status)} - {_score(f['confidence'])} - {_md(f['confidence_reason'], 180)}{extra}")

        reps = [f for f in _by_kind(findings, "email_reputation") if f["value"].lower().startswith(email)]
        for f in reps:
            lines.append(f"- **Reputation (EmailRep):** {_md(f['value'], 240)} - {_score(f['confidence'])} - {_md(f['confidence_reason'], 160)}")
            d = f["details"].get("details") or {}
            flags = [f"{k}={v}" for k, v in d.items() if v not in (None, False, "", []) and isinstance(v, (str, int, float, bool))][:12]
            if flags:
                lines.append(f"  - Flags: {_md('; '.join(flags), 400)}")

        regs = [f for f in _by_kind(findings, "email_registration") if (f["details"].get("email") or "").lower() == email]
        if regs:
            sites = sorted({(f["details"].get("site") or f["value"], float(f["confidence"])) for f in regs})
            lines.append(f"- **Registered on {len(sites)} site(s) (holehe):** " + ", ".join(f"{_md(site, 60)} ({conf:.2f})" for site, conf in sites[:80]))
        else:
            lines.append("- **Registered sites (holehe):** none found or holehe skipped")
        lines.append("")

    # Other discovered emails
    discovered: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for f in findings:
        if f["kind"] in ("harvested_email", "extracted_email"):
            discovered[f["value"].lower()].append(f)
        elif f["kind"] == "document_entity" and f["details"].get("entity_type") == "email":
            discovered[f["value"].lower()].append(f)
        elif f["kind"] == "email_intel":
            for addr in (f["details"].get("related_emails") or []):
                if isinstance(addr, str) and "@" in addr:
                    discovered[addr.lower()].append(f)
    for email in known:
        discovered.pop(email, None)
    lines += ["### Other discovered email addresses", ""]
    if not discovered:
        lines += ["_None found._", ""]
    else:
        lines.append("| Email | Source | Confidence | Context |")
        lines.append("|---|---|---|---|")
        for email in sorted(discovered, key=lambda e: -max(float(x["confidence"]) for x in discovered[e])):
            items = discovered[email]
            best = max(items, key=lambda x: float(x["confidence"]))
            sources = ", ".join(sorted({str(x["source_tool"]) for x in items}))
            context = best["confidence_reason"]
            if best["kind"] == "email_intel":
                context = "Related email reported by mosint"
            elif best["details"].get("domain"):
                context = f"domain: {best['details']['domain']} - {context}"
            elif best["details"].get("file"):
                context = f"file: {best['details']['file']} - {context}"
            lines.append(f"| {_md(email, 120)} | {_md(sources, 80)} | {_score(best['confidence'])} | {_md(context, 200)} |")
        lines.append("")
    return "\n".join(lines)


def _section_phones(target: dict[str, Any], findings: list[dict[str, Any]]) -> str:
    lines = ["## 4. Phones", ""]
    known = list(dict.fromkeys(list(target.get("known_phones") or []) + [
        f["value"] for f in findings if f["kind"] == "phone"
    ]))
    if not known:
        lines += ["_No known phone numbers were supplied._", ""]
    for phone in known:
        lines += [f"### {_md(phone, 80)}", ""]
        lines.append("- Confidence: **0.99 (high)** - user-supplied target input")
        infos = [f for f in _by_kind(findings, "phone_info") if (f["details"].get("phone") or f["value"].split(":", 1)[0]) == phone]
        for f in infos:
            fields = f["details"].get("fields") or {}
            pretty = ", ".join(f"{k}={_md(v, 80)}" for k, v in fields.items())
            lines.append(f"- **PhoneInfoga:** {pretty or _md(f['value'], 200)} - {_score(f['confidence'])} - {_md(f['confidence_reason'], 180)}")
        if not infos:
            lines.append("- **PhoneInfoga:** no data or tool skipped")
        dorks = [f for f in _by_kind(findings, "phone_dork") if (f["details"].get("phone") or "") == phone]
        if dorks:
            lines.append(f"- **Dork hits ({len(dorks)}):**")
            for f in dorks:
                query = f["details"].get("query") or ""
                title = f["value"] or f.get("url") or ""
                lines.append(f"  - {_md_link(f.get('url'), title, 140)} - {_score(f['confidence'])} - query `{_md(query, 120)}` - {_md(f['confidence_reason'], 160)}")
        else:
            lines.append("- **Google dorks:** no hits or skipped")
        lines.append("")

    doc_phones = [f for f in _by_kind(findings, "document_entity") if f["details"].get("entity_type") == "phone"]
    if doc_phones:
        lines += ["### Phone-like strings extracted from documents", ""]
        lines.append("| Phone (heuristic) | Document | Confidence |")
        lines.append("|---|---|---|")
        for f in sorted(doc_phones, key=lambda x: -x["confidence"]):
            lines.append(f"| {_md(f['value'], 60)} | {_md(f['details'].get('file') or '-', 120)} | {_score(f['confidence'])} |")
        lines.append("")
    return "\n".join(lines)


def _section_breaches(findings: list[dict[str, Any]]) -> str:
    lines = ["## 5. Breaches and Leaked Credentials", ""]
    breaches = sorted(_by_kind(findings, "breach"), key=lambda x: -x["confidence"])
    if not breaches:
        lines += ["_No breach records found (or h8mail/mosint/SpiderFoot were skipped or returned nothing). See the tool coverage table for module status._", ""]
    else:
        lines.append("| Identity | Breach / exposure | Source | Confidence | Link | Reason |")
        lines.append("|---|---|---|---|---|---|")
        for f in breaches:
            d = f["details"]
            identity = d.get("email") or "-"
            if identity == "-":
                match = re.search(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", f["value"])
                identity = match.group(0) if match else "-"
            breach_name = d.get("breach") if d.get("breach") else f["value"]
            if d.get("breach") and d.get("email") and str(f["value"]).startswith(str(d["email"])):
                breach_name = f["value"].split(":", 1)[-1].strip() if ": " in f["value"] else d["breach"]
            link = _md_link(d.get("url"), "source", 80) if d.get("url") else "-"
            lines.append(
                f"| {_md(identity, 80)} | {_md(breach_name, 180)} | {_md(f['source_tool'], 40)} | {_score(f['confidence'])} | {link} | {_md(f['confidence_reason'], 180)} |"
            )
        lines.append("")
        if any((f["details"] or {}).get("password_exposed_redacted") for f in breaches):
            lines.append("> Passwords seen in raw breach sources are redacted and never written to the database or report.")
            lines.append("")

    intel = _by_kind(findings, "email_intel")
    if intel:
        lines += ["### Email intelligence summaries (mosint)", ""]
        for f in intel:
            d = f["details"]
            lines.append(f"- {_md(f['value'], 260)} - {_score(f['confidence'])} - {_md(f['confidence_reason'], 160)}")
            for label, key in (("Names", "names"), ("Services", "services"), ("URLs", "urls"), ("Related emails", "related_emails")):
                values = d.get(key) or []
                if values:
                    if key == "urls":
                        rendered = ", ".join(_md_link(u, u, 100) for u in values[:8])
                    else:
                        rendered = _md(", ".join(map(str, values[:15])), 400)
                    lines.append(f"  - {label}: {rendered}")
        lines.append("")
    return "\n".join(lines)


def _section_documents(findings: list[dict[str, Any]]) -> str:
    lines = ["## 6. Documents", ""]
    docs = _by_kind(findings, "document")
    entities = _by_kind(findings, "document_entity")
    by_file: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for e in entities:
        by_file[str(e["details"].get("file") or "")].append(e)
    if not docs and not entities:
        lines += ["_No documents were retrieved or parsed (metagoofil skipped, no downloads, or unsupported)._", ""]
        return "\n".join(lines)
    for f in sorted(docs, key=lambda x: -x["confidence"]):
        d = f["details"]
        meta = d.get("metadata") if isinstance(d.get("metadata"), dict) else {}
        lines.append(f"- **{_md(d.get('file') or f['value'], 160)}** - {_score(f['confidence'])} - {_md(f['confidence_reason'], 180)}")
        lines.append(f"  - Origin: {_md(d.get('origin') or '-', 140)}")
        if f.get("url"):
            lines.append(f"  - Source URL: {_md_link(f['url'], f['url'], 160)}")
        if d.get("sha256"):
            lines.append(f"  - SHA-256: `{_md(d['sha256'], 80)}`")
        if meta:
            bits = [f"{_md(k, 40)}={_md(v, 120)}" for k, v in list(meta.items())[:10] if v]
            if bits:
                lines.append(f"  - Metadata: {'; '.join(bits)}")
        linked = by_file.get(str(d.get("file") or ""), [])
        for entity_type, label in (("email", "Emails"), ("phone", "Phones"), ("name", "Names")):
            values = [e for e in linked if e["details"].get("entity_type") == entity_type]
            if values:
                rendered = ", ".join(f"{_md(e['value'], 90)} ({e['confidence']:.2f})" for e in sorted(values, key=lambda x: -x["confidence"])[:25])
                lines.append(f"  - {label}: {rendered}")
    orphan_files = sorted(set(by_file) - {str((f["details"] or {}).get("file") or "") for f in docs})
    for file_key in orphan_files:
        items = by_file[file_key]
        lines.append(f"- **{_md(file_key or 'unknown file', 160)}** - parsed entities without a document record")
        for entity_type in ("email", "phone", "name"):
            values = [e["value"] for e in items if e["details"].get("entity_type") == entity_type]
            if values:
                lines.append(f"  - {entity_type}: {_md(', '.join(map(str, values[:20])), 400)}")
    lines.append("")
    return "\n".join(lines)


def _section_infrastructure(findings: list[dict[str, Any]]) -> str:
    lines = ["## 7. Domains, Sites, and Infrastructure", ""]

    domains: dict[str, dict[str, Any]] = {}
    for f in _by_kind(findings, "domain"):
        key = f["value"].lower()
        if key not in domains or float(f["confidence"]) > domains[key]["confidence"]:
            domains[key] = {
                "value": f["value"], "confidence": float(f["confidence"]), "reason": f["confidence_reason"],
                "source": f["source_tool"], "sources": {str(f["source_tool"])},
            }
        else:
            domains[key]["sources"].add(str(f["source_tool"]))
    lines += ["### Domains and hosts", ""]
    if domains:
        lines.append("| Domain / host | Sources | Confidence | Reason |")
        lines.append("|---|---|---|---|")
        for item in sorted(domains.values(), key=lambda x: (-x["confidence"], x["value"])):
            lines.append(f"| {_md(item['value'], 120)} | {_md(', '.join(sorted(item['sources'])), 80)} | {_score(item['confidence'])} | {_md(item['reason'], 200)} |")
        lines.append("")
    else:
        lines += ["_None discovered._", ""]

    archives = _by_kind(findings, "archive")
    if archives:
        lines += ["### Web archives", ""]
        for f in archives:
            lines.append(f"- {_md_link(f['value'], f['value'], 160)} - {_score(f['confidence'])} - source URL: {_md(f['details'].get('source_url') or '-', 160)}")
        lines.append("")

    reverse = _by_kind(findings, "reverse_image")
    lines += ["### Reverse image search", ""]
    if reverse:
        lines.append("_Result links are unverified candidates; visual similarity was not scored._")
        lines.append("")
        lines.append("| Avatar | Engine | Result | Confidence |")
        lines.append("|---|---|---|---|")
        for f in sorted(reverse, key=lambda x: -x["confidence"])[:80]:
            lines.append(f"| {_md(f['details'].get('avatar_url') or '-', 100)} | {_md(f['details'].get('engine') or f['source_tool'], 30)} | {_md_link(f.get('url'), f['value'], 120)} | {_score(f['confidence'])} |")
        lines.append("")
    else:
        lines += ["_No reverse image results (no avatars, Playwright unavailable, or engines blocked)._", ""]

    secrets = _by_kind(findings, "secret")
    lines += ["### Exposed secrets and indicators", ""]
    if secrets:
        lines.append("| Detector | Verified | Redacted value | File | Confidence |")
        lines.append("|---|---|---|---|---|")
        for f in sorted(secrets, key=lambda x: -x["confidence"]):
            d = f["details"]
            lines.append(f"| {_md(d.get('detector') or f['source_tool'], 40)} | {'yes' if d.get('verified') else 'no'} | `{_md(d.get('secret_redacted') or 'redacted', 80)}` | {_md(d.get('file') or '-', 120)} | {_score(f['confidence'])} |")
        lines.append("")
    else:
        lines += ["_No secrets detected by trufflehog (or trufflehog was skipped)._", ""]

    metadata = _by_kind(findings, "url_metadata")
    if metadata:
        lines += ["### Embedded URL/document metadata (exiftool)", ""]
        lines.append("| URL | Tag = value | Confidence |")
        lines.append("|---|---|---|")
        for f in sorted(metadata, key=lambda x: -x["confidence"])[:80]:
            lines.append(f"| {_md(f.get('url') or '-', 100)} | {_md(f['value'], 200)} | {_score(f['confidence'])} |")
        lines.append("")

    headers = _by_kind(findings, "http_header")
    if headers:
        lines += ["### HTTP headers (curl)", ""]
        lines.append("| URL | Header | Confidence |")
        lines.append("|---|---|---|")
        seen_headers: set[tuple[str, str]] = set()
        for f in sorted(headers, key=lambda x: -x["confidence"]):
            key = (str(f.get("url")), f["value"])
            if key in seen_headers:
                continue
            seen_headers.add(key)
            lines.append(f"| {_md(f.get('url') or '-', 100)} | {_md(f['value'], 200)} | {_score(f['confidence'])} |")
        lines.append("")

    indicators = _by_kind(findings, "string_indicator")
    if indicators:
        lines += ["### String indicators (informational, low confidence)", ""]
        lines.append(f"Total keyword-matching strings extracted: **{len(indicators)}**. Top {min(15, len(indicators))} shown.")
        lines.append("")
        lines.append("| URL | Line | Confidence |")
        lines.append("|---|---|---|")
        for f in indicators[:15]:
            lines.append(f"| {_md(f.get('url') or '-', 100)} | `{_md(f['value'], 180)}` | {_score(f['confidence'])} |")
        lines.append("")

    spider = _by_kind(findings, "spiderfoot_event")
    if spider:
        lines += ["### Other SpiderFoot events", ""]
        for f in spider[:40]:
            lines.append(f"- {_md(f['value'], 180)} - {_score(f['confidence'])} - {_md(f['confidence_reason'], 160)}")
        lines.append("")
    return "\n".join(lines)


def _section_timeline(run: sqlite3.Row, findings: list[dict[str, Any]]) -> str:
    lines = ["## 8. Timeline", ""]
    entries: list[dict[str, Any]] = []

    def add(moment: datetime | None, display: str, label: str, confidence: Any, source: str, text_only: bool = False) -> None:
        entries.append({
            "sort": moment if moment is not None else datetime(9999, 12, 31, tzinfo=timezone.utc),
            "display": display, "label": label, "confidence": confidence, "source": source, "text_only": text_only,
        })

    for key, label in (("started_at", "Run started"), ("finished_at", "Run finished")):
        value = run[key]
        if not value:
            continue
        moment = _parse_moment(value)
        if moment is not None:
            add(moment, format_ist(moment), label, None, "orchestrator")

    # evidence collection per vector
    vector_first: dict[str, tuple[datetime | None, str, int, float]] = {}
    for f in findings:
        if f["vector"] == "input":
            continue
        key = f["vector"]
        moment = _parse_moment(f["created_at"])
        if key not in vector_first:
            vector_first[key] = (moment, f["created_at"], 1, float(f["confidence"]))
        else:
            first_moment, first_raw, count, max_conf = vector_first[key]
            vector_first[key] = (first_moment, first_raw, count + 1, max(max_conf, float(f["confidence"])))
    for vector, (moment, raw, count, max_conf) in vector_first.items():
        if moment is not None:
            add(moment, format_ist(moment), f"Evidence collected: {vector} ({count} finding(s))", max_conf, f"{vector} module")

    # account join dates
    seen_accounts: set[str] = set()
    for f in _by_kind(findings, "account"):
        d = f["details"]
        profile = d.get("profile") if isinstance(d.get("profile"), dict) else {}
        join_raw = profile.get("join_date")
        if not join_raw:
            continue
        key = str(d.get("url") or f.get("url") or f["value"]).lower()
        if key in seen_accounts:
            continue
        seen_accounts.add(key)
        moment = _parse_moment(join_raw)
        if moment is None:
            continue
        add(moment, _display_moment(moment, join_raw), f"Account joined: {_md(d.get('platform') or 'Unknown')} - {_md(d.get('url') or f['value'], 120)}", f["confidence"], "profile enrichment", text_only=not bool(re.search(r"\d{1,2}:\d{2}", str(join_raw))))

    # document metadata dates
    for f in _by_kind(findings, "document"):
        d = f["details"]
        meta = d.get("metadata") if isinstance(d.get("metadata"), dict) else {}
        for key, value in meta.items():
            low = str(key).lower()
            if not any(tok in low for tok in ("created", "modified", "creationdate", "moddate", "date")):
                continue
            moment = _parse_moment(value)
            if moment is None:
                continue
            add(moment, _display_moment(moment, value), f"Document date: {_md(d.get('file') or 'document', 100)} ({_md(key, 40)})", f["confidence"], "document metadata", text_only=not bool(re.search(r"\d{1,2}:\d{2}", str(value))))

    # archive capture timestamps
    for f in _by_kind(findings, "archive"):
        match = re.search(r"/web/(\d{4})(\d{2})(\d{2})(\d{2})?(\d{2})?(\d{2})?", str(f["value"]))
        if not match:
            continue
        parts = [int(p) if p else 0 for p in match.groups()]
        try:
            moment = datetime(parts[0], parts[1], parts[2], parts[3], parts[4], parts[5], tzinfo=timezone.utc)
        except ValueError:
            continue
        add(moment, format_ist(moment), f"Wayback capture: {_md_link(f['value'], f['value'], 140)}", f["confidence"], "waybackpy")

    # breach dates if present
    for f in _by_kind(findings, "breach"):
        d = f["details"]
        candidates = []
        if isinstance(d.get("fields"), dict):
            candidates += [v for k, v in d["fields"].items() if "date" in str(k).lower()]
        if d.get("date"):
            candidates.append(d["date"])
        for value in candidates:
            moment = _parse_moment(value)
            if moment is not None:
                add(moment, _display_moment(moment, value), f"Breach date: {_md(d.get('breach') or f['value'], 100)}", f["confidence"], "breach data", text_only=not bool(re.search(r"\d{1,2}:\d{2}", str(value))))

    # GHunt extra dated fields
    for f in _by_kind(findings, "google_account"):
        extra = f["details"].get("extra") if isinstance(f["details"].get("extra"), dict) else {}
        for key, value in extra.items():
            low = str(key).lower()
            if not any(tok in low for tok in ("created", "joined", "last_seen", "lastseen", "birthday")):
                continue
            moment = _parse_moment(value)
            if moment is None:
                continue
            add(moment, _display_moment(moment, value), f"Google account date: {_md(key, 60)} ({_md(f['details'].get('email') or '', 60)})", f["confidence"], "ghunt", text_only=not bool(re.search(r"\d{1,2}:\d{2}", str(value))))

    if not entries:
        lines += ["_No dated events were recovered._", ""]
        return "\n".join(lines)
    entries.sort(key=lambda e: (e["sort"], e["label"]))
    lines.append(f"{len(entries)} dated/datable event(s), ordered oldest to newest. Timestamps are shown in IST; date-only values are shown as recorded.")
    lines.append("")
    for e in entries:
        conf = f"confidence {_score(e['confidence'])}" if e["confidence"] is not None else "run event"
        lines.append(f"- **{e['display']}** - {e['label']} ({conf}; {_md(e['source'], 80)})")
    lines.append("")
    return "\n".join(lines)


def _section_confidence_and_coverage(conn: sqlite3.Connection, run_id: str, findings: list[dict[str, Any]]) -> str:
    lines = ["## 9. Confidence and Coverage", ""]
    if findings:
        scores = [float(f["confidence"]) for f in findings]
        bands = Counter(confidence_label(s) for s in scores)
        lines += ["### Confidence distribution", ""]
        lines.append(
            _table(
                ["Band", "Range", "Findings"],
                [
                    ["high", ">= 0.85", str(bands.get("high", 0))],
                    ["medium", "0.65 - 0.84", str(bands.get("medium", 0))],
                    ["low", "0.40 - 0.64", str(bands.get("low", 0))],
                    ["very low", "< 0.40", str(bands.get("very low", 0))],
                ],
            )
        )
        lines += ["", f"- Average confidence across {len(scores)} finding(s): **{sum(scores) / len(scores):.2f}**", ""]
        lines += [
            "Rubric: 0.99 user-supplied; 0.85-0.98 corroborated/authoritative; 0.65-0.84 single-tool or enriched signal; 0.40-0.64 heuristic/search hit; below 0.40 unverified visual or string match.",
            "",
        ]
        by_kind = Counter((f["kind"], f["source_tool"]) for f in findings)
        lines += ["### Finding counts by kind and source", ""]
        lines.append("| Kind | Source tool | Count | Max confidence |")
        lines.append("|---|---|---|---|")
        max_by: dict[tuple[str, str], float] = {}
        for f in findings:
            key = (f["kind"], f["source_tool"])
            max_by[key] = max(max_by.get(key, 0.0), float(f["confidence"]))
        for (kind, tool), count in sorted(by_kind.items(), key=lambda kv: (-kv[1], kv[0])):
            label = f"{KIND_LABELS.get(kind, kind)} (`{kind}`)"
            lines.append(f"| {label} | {_md(tool, 50)} | {count} | {max_by[(kind, tool)]:.2f} |")
        lines.append("")

    tool_rows = conn.execute(
        """
        SELECT vector, tool,
               COUNT(*) AS calls,
               SUM(attempts) AS attempts,
               GROUP_CONCAT(DISTINCT status) AS statuses,
               MAX(duration_ms) AS max_ms,
               MAX(error) AS last_error
        FROM tool_runs WHERE run_id = ?
        GROUP BY vector, tool
        ORDER BY vector, tool
        """,
        (run_id,),
    ).fetchall()
    lines += ["### Tool coverage and gaps", ""]
    if not tool_rows:
        lines += ["_No tool invocations were recorded._", ""]
    else:
        lines.append("| Vector | Tool | Statuses | Calls | Attempts | Max duration (s) | Last error / skip reason |")
        lines.append("|---|---|---|---|---|---|---|")
        for row in tool_rows:
            statuses = (row["statuses"] or "").replace(",", ", ")
            error = f": {_md(row['last_error'], 160)}" if row["last_error"] else ""
            lines.append(
                f"| {_md(row['vector'], 20)} | {_md(row['tool'], 30)} | {_md(statuses, 40)} | {row['calls']} | {row['attempts'] or 0} | "
                f"{(row['max_ms'] or 0) / 1000:.1f} | {_md(error.strip(': '), 200) if error else '-'} |"
            )
        lines.append("")
    return "\n".join(lines)


def _section_methodology() -> str:
    return "\n".join(
        [
            "## 10. Methodology and Caveats",
            "",
            "- Collection is passive/open-source: search engines, public profiles, MX/SMTP mailbox probes, breach-data APIs when keys are configured, and public documents.",
            "- Values from search-engine dorks, heuristic regexes, metadata, and reverse-image links are leads, not facts; each row's confidence reflects that.",
            "- Plaintext passwords and raw secrets are redacted before storage; see `out/` and `logs/` for raw tool output and treat those directories as sensitive.",
            "- A skipped tool usually means the binary or optional API key was missing; the tool coverage table lists each skip reason.",
            "- Use only where you have authorization and a lawful basis. This report is not legal or investigative advice.",
            "",
        ]
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
def build_report(db_path: str | Path = DEFAULT_DB, run_id: str | None = None) -> str:
    if not Path(db_path).exists():
        raise FileNotFoundError(f"Database not found: {db_path}")
    conn = _connect(db_path)
    try:
        run = _pick_run(conn, run_id)
        findings = _load_findings(conn, run["run_id"])
        target = json.loads(run["target_json"] or "{}")
        generated_at = format_ist()
        parts = [
            _section_header(run, target, generated_at),
            _section_identity(run, target, findings),
            _section_accounts(findings),
            _section_emails(target, findings),
            _section_phones(target, findings),
            _section_breaches(findings),
            _section_documents(findings),
            _section_infrastructure(findings),
            _section_timeline(run, findings),
            _section_confidence_and_coverage(conn, run["run_id"], findings),
            _section_methodology(),
        ]
        return "\n".join(parts).rstrip() + "\n"
    finally:
        conn.close()


def generate_report(
    db_path: str | Path = DEFAULT_DB,
    output_path: str | Path = DEFAULT_OUT,
    run_id: str | None = None,
) -> str:
    report = build_report(db_path, run_id=run_id)
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(report, encoding="utf-8")
    return str(out)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate a Markdown OSINT dossier from results.sqlite")
    parser.add_argument("--db", default=DEFAULT_DB, help=f"SQLite database path (default: {DEFAULT_DB})")
    parser.add_argument("--out", default=DEFAULT_OUT, help=f"Markdown output path (default: {DEFAULT_OUT})")
    parser.add_argument("--run-id", default=None, help="Run ID to render (default: latest run)")
    args = parser.parse_args(argv)
    try:
        path = generate_report(args.db, args.out, run_id=args.run_id)
    except Exception as exc:
        print(f"report_generator failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    print(f"Wrote {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
