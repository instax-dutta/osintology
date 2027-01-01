"""Site/page artifacts: downloads, exiftool, strings|grep, curl headers, waybackpy, trufflehog."""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import shutil
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

from ..runner import ReconContext, skip_tool
from ..util import (
    dedupe,
    extract_emails,
    redact_secret,
    safe_slug,
    truncate,
    utc_now_iso,
)

VECTOR = "sites"

INTERESTING_META = (
    "author", "creator", "artist", "owner", "email", "copyright", "rights", "software",
    "company", "manager", "title", "subject", "description", "keywords", "comment",
    "gps", "latitude", "longitude", "make", "model", "hostname", "username", "user",
    "lastmodifiedby", "producer", "publisher", "source",
)
INTERESTING_HEADERS = (
    "server", "x-powered-by", "via", "x-generator", "x-drupal-cache", "x-aspnet-version",
    "x-aspnetmvc-version", "x-pingback", "content-type", "last-modified", "location",
)
INDICATOR_RE = re.compile(r"author|email|user|@", re.IGNORECASE)
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


# ---------------------------------------------------------------------------
# Downloads
# ---------------------------------------------------------------------------
def _filename_for(url: str, index: int, content_type: str) -> str:
    parsed = urlparse(url)
    basename = unquote(Path(parsed.path).name) or "index"
    basename = safe_slug(basename, 80)
    if "." not in basename:
        if "html" in content_type.lower():
            basename += ".html"
        elif "pdf" in content_type.lower():
            basename += ".pdf"
        elif "json" in content_type.lower():
            basename += ".json"
        elif "text/plain" in content_type.lower():
            basename += ".txt"
    return f"{index:02d}_{safe_slug(parsed.hostname or 'site', 40)}_{basename}"


def _download_sync(url: str, dest: Path, *, timeout: float, max_bytes: int, user_agent: str) -> dict[str, Any]:
    import requests

    headers = {
        "User-Agent": user_agent,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,application/pdf,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
    }
    result: dict[str, Any] = {"downloaded": False, "status_code": None, "final_url": None, "content_type": "", "bytes": 0, "sha256": None, "error": None}
    try:
        with requests.get(url, headers=headers, timeout=timeout, stream=True, allow_redirects=True) as resp:
            result["status_code"] = resp.status_code
            result["final_url"] = resp.url
            result["content_type"] = resp.headers.get("Content-Type", "")
            if resp.status_code >= 400:
                result["error"] = f"HTTP {resp.status_code}"
                return result
            declared = resp.headers.get("Content-Length")
            if declared and declared.isdigit() and int(declared) > max_bytes:
                result["error"] = f"Content-Length {declared} exceeds max {max_bytes} bytes"
                return result
            hasher = hashlib.sha256()
            total = 0
            dest.parent.mkdir(parents=True, exist_ok=True)
            tmp = dest.with_suffix(dest.suffix + ".part")
            with tmp.open("wb") as handle:
                for chunk in resp.iter_content(chunk_size=65536):
                    if not chunk:
                        continue
                    total += len(chunk)
                    if total > max_bytes:
                        raise ValueError(f"download exceeded max {max_bytes} bytes")
                    handle.write(chunk)
                    hasher.update(chunk)
            tmp.replace(dest)
            result.update({"downloaded": True, "bytes": total, "sha256": hasher.hexdigest()})
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
    return result


async def download_url(ctx: ReconContext, url: str, index: int, download_dir: Path) -> dict[str, Any]:
    timeout = float(ctx.config.get("timeouts.http_seconds", 20))
    max_bytes = int(float(ctx.config.get("http.max_download_mb", 25)) * 1024 * 1024)
    ua = str(ctx.config.get("http.spoof_user_agent") or ctx.config.get("http.user_agent"))
    retries = int(ctx.config.get("retries.count", 1))
    backoff = float(ctx.config.get("retries.backoff_seconds", 1.0))
    last: dict[str, Any] = {"downloaded": False, "status_code": None, "final_url": None, "content_type": "", "bytes": 0, "sha256": None, "error": "not attempted"}
    # Determine provisional filename; rename after content-type is known only for extension-less files.
    dest = download_dir / _filename_for(url, index, "")
    for attempt in range(retries + 1):
        await ctx.throttle()
        result = await asyncio.to_thread(_download_sync, url, dest, timeout=timeout, max_bytes=max_bytes, user_agent=ua)
        last = result
        if result.get("downloaded") or (result.get("status_code") is not None and 400 <= int(result["status_code"]) < 500):
            break
        # retry once on transport error or 5xx
        if attempt < retries:
            await asyncio.sleep(backoff)
    if last.get("downloaded") and "." not in dest.name.split("_", 2)[-1]:
        new_name = _filename_for(url, index, last.get("content_type", ""))
        if new_name != dest.name:
            target = download_dir / new_name
            try:
                dest.replace(target)
                dest = target
            except OSError:
                pass
    rel = ctx.rel(dest) if last.get("downloaded") else None
    return {
        "index": index,
        "url": url,
        "path": rel,
        "filename": dest.name if last.get("downloaded") else None,
        **last,
    }


async def download_all(ctx: ReconContext, urls: list[str]) -> list[dict[str, Any]]:
    download_dir = ctx.out_dir / VECTOR / "downloads"
    if bool(ctx.config.get("sites.download", True)):
        for child in list(download_dir.glob("*")) if download_dir.exists() else []:
            try:
                if child.is_dir():
                    shutil.rmtree(child, ignore_errors=True)
                else:
                    child.unlink()
            except OSError:
                pass
    download_dir.mkdir(parents=True, exist_ok=True)
    manifest: list[dict[str, Any]] = []
    if not bool(ctx.config.get("sites.download", True)):
        return manifest
    for index, url in enumerate(urls):
        item = await download_url(ctx, url, index, download_dir)
        manifest.append(item)
        ctx.log(
            VECTOR, "info", "download url=%s status=%s bytes=%s path=%s error=%s",
            url, item.get("status_code"), item.get("bytes"), item.get("path"), item.get("error"),
        )
    return manifest


# ---------------------------------------------------------------------------
# exiftool
# ---------------------------------------------------------------------------
def parse_exiftool(text: str) -> dict[str, str]:
    tags: dict[str, str] = {}
    for raw_line in (text or "").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        match = re.match(r"^\[([^\]]+)\]\s+([^:]+?)\s*:\s?(.*)$", line)
        if not match:
            # tolerate plain "Tag: Value" output without groups
            plain = re.match(r"^([A-Za-z0-9_.\- ]+?)\s*:\s?(.*)$", line)
            if not plain:
                continue
            group, tag, value = "unknown", plain.group(1), plain.group(2)
        else:
            group, tag, value = match.group(1), match.group(2), match.group(3)
        key = f"{group.strip()}:{tag.strip()}"
        tags[key] = truncate(value, 600)
    return tags


async def run_exiftool(ctx: ReconContext, manifest: list[dict[str, Any]]) -> dict[str, Any]:
    cmd = ctx.tool("exiftool")
    downloaded = [m for m in manifest if m.get("downloaded") and m.get("path")]
    if not downloaded:
        return skip_tool(ctx, vector=VECTOR, tool="exiftool", reason="no site files downloaded to inspect")
    results: list[dict[str, Any]] = []
    statuses: list[str] = []
    for item in downloaded:
        abs_path = (ctx.root / item["path"]).resolve()
        res = await ctx.run_command("exiftool", [cmd, "-a", "-G1", "-s", str(abs_path)], vector=VECTOR, timeout=120)
        statuses.append(res.status)
        tags = parse_exiftool(res.stdout) if res.stdout else {}
        results.append({"url": item["url"], "file": item["path"], "status": res.status, "error": res.error, "tags": tags})
        ctx.log(VECTOR, "info", "exiftool file=%s status=%s tags=%d", item["path"], res.status, len(tags))
        if res.status == "skipped":
            break
    status = "ok" if "ok" in statuses else ("skipped" if statuses and all(s == "skipped" for s in statuses) else "failed")
    data = {"tool": "exiftool", "vector": VECTOR, "status": status, "results": results}
    ctx.write_json(VECTOR, "exiftool", data)
    return data


# ---------------------------------------------------------------------------
# strings | grep -iE 'author|email|user|@'
# ---------------------------------------------------------------------------
def filter_indicator_lines(text: str) -> list[str]:
    return [line for line in (text or "").splitlines() if line.strip() and INDICATOR_RE.search(line)]


def _raw_indicator_filter(text: str) -> str:
    lines = filter_indicator_lines(text)
    return "\n".join(lines) + ("\n" if lines else "")


async def run_strings(ctx: ReconContext, manifest: list[dict[str, Any]]) -> dict[str, Any]:
    cmd = ctx.tool("strings")
    downloaded = [m for m in manifest if m.get("downloaded") and m.get("path")]
    if not downloaded:
        return skip_tool(ctx, vector=VECTOR, tool="strings", reason="no site files downloaded to inspect")
    results: list[dict[str, Any]] = []
    statuses: list[str] = []
    for item in downloaded:
        abs_path = (ctx.root / item["path"]).resolve()
        res = await ctx.run_command(
            "strings", [cmd, str(abs_path)], vector=VECTOR, timeout=120, raw_filter=_raw_indicator_filter,
        )
        statuses.append(res.status)
        lines = filter_indicator_lines(res.stdout) if res.status == "ok" else []
        lines = [truncate(line.strip(), 300) for line in lines]
        emails = extract_emails("\n".join(lines))
        results.append(
            {
                "url": item["url"], "file": item["path"], "status": res.status, "error": res.error,
                "match_count": len(lines), "indicators": lines[:200], "emails": emails,
            }
        )
        ctx.log(VECTOR, "info", "strings file=%s status=%s matches=%d emails=%d", item["path"], res.status, len(lines), len(emails))
        if res.status == "skipped":
            break
    status = "ok" if "ok" in statuses else ("skipped" if statuses and all(s == "skipped" for s in statuses) else "failed")
    data = {"tool": "strings", "vector": VECTOR, "status": status, "results": results}
    ctx.write_json(VECTOR, "strings", data)
    return data


# ---------------------------------------------------------------------------
# curl -s -L -I -A <spoofed UA>
# ---------------------------------------------------------------------------
def parse_curl_headers(text: str) -> list[dict[str, Any]]:
    blocks: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    last_key: str | None = None
    for raw_line in (text or "").splitlines():
        line = raw_line.rstrip("\r")
        if not line.strip():
            continue
        status = re.match(r"^HTTP/\S+\s+(\d{3})", line.strip(), re.I)
        if status:
            current = {"status_line": line.strip(), "status_code": int(status.group(1)), "headers": {}}
            blocks.append(current)
            last_key = None
            continue
        if current is None:
            continue
        if raw_line[:1] in (" ", "\t") and last_key:
            current["headers"][last_key] = (current["headers"][last_key] + " " + line.strip()).strip()
            continue
        if ":" in line:
            key, _, value = line.partition(":")
            key = key.strip().lower()
            current["headers"][key] = value.strip()
            last_key = key
    return blocks


async def run_curl_headers(ctx: ReconContext, urls: list[str]) -> dict[str, Any]:
    cmd = ctx.tool("curl")
    ua = str(ctx.config.get("http.spoof_user_agent") or ctx.config.get("http.user_agent"))
    http_timeout = int(float(ctx.config.get("timeouts.http_seconds", 20)))
    results: list[dict[str, Any]] = []
    statuses: list[str] = []
    for url in urls:
        argv = [cmd, "-s", "-L", "-I", "--max-time", str(http_timeout), "-A", ua, url]
        res = await ctx.run_command("curl", argv, vector=VECTOR, timeout=http_timeout + 30)
        statuses.append(res.status)
        blocks = parse_curl_headers(res.stdout) if res.stdout else []
        final_headers = blocks[-1]["headers"] if blocks else {}
        results.append(
            {
                "url": url,
                "status": res.status,
                "error": res.error,
                "blocks": blocks,
                "final_status": blocks[-1]["status_code"] if blocks else None,
                "headers": final_headers,
            }
        )
        ctx.log(
            VECTOR, "info", "curl url=%s status=%s http_status=%s blocks=%d error=%s",
            url, res.status, results[-1]["final_status"], len(blocks), res.error,
        )
    status = "ok" if "ok" in statuses else ("skipped" if statuses and all(s == "skipped" for s in statuses) else "failed")
    data = {"tool": "curl", "vector": VECTOR, "status": status, "user_agent": ua, "results": results}
    ctx.write_json(VECTOR, "curl_headers", data)
    return data


# ---------------------------------------------------------------------------
# waybackpy
# ---------------------------------------------------------------------------
ARCHIVE_URL_RE = re.compile(r"https?://web\.archive\.org/web/[^\s\"'<>]+", re.I)


def parse_wayback(text: str) -> str | None:
    matches = ARCHIVE_URL_RE.findall(text or "")
    return matches[-1].rstrip(".,);") if matches else None


async def run_waybackpy(ctx: ReconContext, urls: list[str]) -> dict[str, Any]:
    if not bool(ctx.config.get("sites.wayback_enabled", True)):
        return skip_tool(ctx, vector=VECTOR, tool="waybackpy", reason="sites.wayback_enabled is false")
    cmd = ctx.tool("waybackpy")
    ua = str(ctx.config.get("http.spoof_user_agent") or ctx.config.get("http.user_agent"))
    results: list[dict[str, Any]] = []
    statuses: list[str] = []
    for url in urls:
        argv = [cmd, "--url", url, "--user_agent", ua, "--save"]
        res = await ctx.run_command("waybackpy", argv, vector=VECTOR, timeout=150)
        statuses.append(res.status)
        archive_url = parse_wayback(res.stdout) if res.stdout else None
        results.append({"url": url, "status": res.status, "error": res.error, "archive_url": archive_url})
        ctx.log(VECTOR, "info", "waybackpy url=%s status=%s archive=%s error=%s", url, res.status, archive_url, res.error)
        if res.status == "skipped":
            break
    status = "ok" if "ok" in statuses else ("skipped" if statuses and all(s == "skipped" for s in statuses) else "failed")
    data = {"tool": "waybackpy", "vector": VECTOR, "status": status, "results": results}
    ctx.write_json(VECTOR, "waybackpy", data)
    return data


# ---------------------------------------------------------------------------
# trufflehog
# ---------------------------------------------------------------------------
def redact_trufflehog_line(line: str) -> str:
    try:
        obj = json.loads(line)
    except Exception:
        return line
    if isinstance(obj, dict):
        for key in ("Raw", "RawV2", "raw", "raw_v2"):
            if key in obj and isinstance(obj[key], str) and obj[key]:
                obj[key] = redact_secret(obj[key])
        for nested in ("Data", "data"):
            value = obj.get(nested)
            if isinstance(value, dict):
                for key in ("Raw", "RawV2", "raw", "raw_v2"):
                    if key in value and isinstance(value[key], str) and value[key]:
                        value[key] = redact_secret(value[key])
    return json.dumps(obj, ensure_ascii=False)


def _raw_trufflehog_filter(text: str) -> str:
    return "\n".join(redact_trufflehog_line(line) for line in (text or "").splitlines() if line.strip()) + (
        "\n" if (text or "").strip() else ""
    )


def parse_trufflehog(text: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        detector = obj.get("DetectorName") or obj.get("detector_name") or "unknown"
        verified = bool(obj.get("Verified") if "Verified" in obj else obj.get("verified", False))
        raw_secret = obj.get("Raw") or obj.get("RawV2") or ""
        if not raw_secret:
            redacted = None
        elif str(raw_secret).startswith("sha256:"):
            redacted = str(raw_secret)  # already redacted by the raw filter; do not hash twice
        else:
            redacted = redact_secret(str(raw_secret))
        source = obj.get("SourceMetadata") or obj.get("source_metadata") or {}
        file_path = None
        line_no = None
        try:
            data = source.get("Data", {}).get("Filesystem", {}) if isinstance(source, dict) else {}
            file_path = data.get("file") or data.get("File")
            line_no = data.get("line") or data.get("Line")
        except Exception:
            pass
        findings.append(
            {
                "detector": str(detector),
                "verified": verified,
                "secret_redacted": redacted,
                "file": file_path,
                "line": line_no,
                "decoder": obj.get("DecoderName") or obj.get("decoder_name"),
            }
        )
    return findings


async def run_trufflehog(ctx: ReconContext) -> dict[str, Any]:
    if not bool(ctx.config.get("sites.trufflehog_enabled", True)):
        return skip_tool(ctx, vector=VECTOR, tool="trufflehog", reason="sites.trufflehog_enabled is false")
    download_dir = ctx.out_dir / VECTOR / "downloads"
    files = [p for p in download_dir.glob("*") if p.is_file()] if download_dir.exists() else []
    if not files:
        return skip_tool(ctx, vector=VECTOR, tool="trufflehog", reason="no downloaded site files to scan")
    cmd = ctx.tool("trufflehog")
    argv = [cmd, "filesystem", str(download_dir), "--json"]
    res = await ctx.run_command(
        "trufflehog", argv, vector=VECTOR, timeout=300, raw_filter=_raw_trufflehog_filter,
    )
    findings = parse_trufflehog(res.stdout) if res.status == "ok" and res.stdout else []
    data = {"tool": "trufflehog", "vector": VECTOR, "status": res.status, "error": res.error, "findings": findings}
    ctx.write_json(VECTOR, "trufflehog", data)
    ctx.log(VECTOR, "info", "trufflehog status=%s findings=%d", res.status, len(findings))
    return data


# ---------------------------------------------------------------------------
# Module entry point
# ---------------------------------------------------------------------------
async def _safe(name: str, coro, ctx: ReconContext) -> dict[str, Any]:
    try:
        return await coro
    except Exception as exc:
        ctx.log(VECTOR, "exception", "%s crashed: %s: %s", name, type(exc).__name__, exc)
        return {"tool": name, "vector": VECTOR, "status": "failed", "error": f"{type(exc).__name__}: {exc}"}


async def run(ctx: ReconContext) -> dict[str, Any]:
    max_urls = int(ctx.config.get("sites.max_urls", 25))
    urls = list(ctx.target.known_urls)[:max_urls]
    if not urls:
        for tool in ("exiftool", "strings", "curl", "waybackpy", "trufflehog"):
            skip_tool(ctx, vector=VECTOR, tool=tool, reason="no known_urls in target")
        ctx.write_json(VECTOR, "downloads", {"downloads": []})
        data = {"vector": VECTOR, "status": "skipped", "reason": "no known_urls in target", "urls": [], "generated_at": utc_now_iso()}
        ctx.write_json(VECTOR, "combined", data)
        return data

    manifest = await download_all(ctx, urls)
    ctx.write_json(VECTOR, "downloads", {"downloads": manifest})

    # Run the independent tools concurrently; global limiter still serializes starts.
    exiftool, strings_res, curl_res, wayback = await asyncio.gather(
        _safe("exiftool", run_exiftool(ctx, manifest), ctx),
        _safe("strings", run_strings(ctx, manifest), ctx),
        _safe("curl", run_curl_headers(ctx, urls), ctx),
        _safe("waybackpy", run_waybackpy(ctx, urls), ctx),
    )
    trufflehog = await _safe("trufflehog", run_trufflehog(ctx), ctx)

    # Findings
    for item in exiftool.get("results", []):
        for tag, value in (item.get("tags") or {}).items():
            low_tag = tag.lower()
            if any(key in low_tag for key in INTERESTING_META):
                ctx.add_finding(
                    vector=VECTOR, tool="exiftool", kind="url_metadata",
                    value=f"{tag} = {truncate(value, 200)}", url=item.get("url"),
                    confidence=0.65, reason="Embedded metadata from downloaded site artifact (exiftool)",
                    details={"file": item.get("file"), "tag": tag},
                )
                for email in extract_emails(value):
                    ctx.add_finding(
                        vector=VECTOR, tool="exiftool", kind="extracted_email", value=email, url=item.get("url"),
                        confidence=0.65, reason="Email address embedded in document metadata (exiftool)",
                        details={"file": item.get("file"), "tag": tag},
                    )
    for item in strings_res.get("results", []):
        for email in item.get("emails", []):
            ctx.add_finding(
                vector=VECTOR, tool="strings", kind="extracted_email", value=email, url=item.get("url"),
                confidence=0.60, reason="Email-like string in strings output of site artifact",
                details={"file": item.get("file")},
            )
        for line in (item.get("indicators") or [])[:25]:
            if EMAIL_RE.fullmatch(line.strip()):
                continue
            ctx.add_finding(
                vector=VECTOR, tool="strings", kind="string_indicator", value=line, url=item.get("url"),
                confidence=0.35, reason="Keyword match (author/email/user/@) in strings output; informational",
                details={"file": item.get("file")},
            )
    for item in curl_res.get("results", []):
        blocks = item.get("blocks") or []
        for block in blocks:
            for header, value in (block.get("headers") or {}).items():
                if header not in INTERESTING_HEADERS:
                    continue
                ctx.add_finding(
                    vector=VECTOR, tool="curl", kind="http_header",
                    value=f"{header}: {truncate(value, 200)}", url=item.get("url"),
                    confidence=0.80, reason="HTTP response header captured with curl (spoofed User-Agent)",
                    details={"status_code": block.get("status_code"), "final_url": None},
                )
        if item.get("final_status") is not None:
            ctx.add_finding(
                vector=VECTOR, tool="curl", kind="http_header",
                value=f"HTTP status {item['final_status']} for {item['url']}", url=item.get("url"),
                confidence=0.85, reason="HTTP status line captured with curl",
                details={"status_code": item.get("final_status")},
            )
    for item in wayback.get("results", []):
        if item.get("archive_url"):
            ctx.add_finding(
                vector=VECTOR, tool="waybackpy", kind="archive", value=item["archive_url"],
                url=item["archive_url"], confidence=0.85,
                reason="Wayback Machine SavePageNow archive URL",
                details={"source_url": item.get("url")},
            )
    for finding in trufflehog.get("findings", []):
        ctx.add_finding(
            vector=VECTOR, tool="trufflehog", kind="secret",
            value=f"{finding['detector']}: {finding.get('secret_redacted') or 'potential secret'}",
            url=None,
            confidence=0.85 if finding.get("verified") else 0.50,
            reason="TruffleHog verified secret in downloaded site artifact" if finding.get("verified")
            else "TruffleHog potential secret in downloaded site artifact (unverified); value redacted",
            details=finding,
        )

    tool_statuses = [
        exiftool.get("status"), strings_res.get("status"), curl_res.get("status"),
        wayback.get("status"), trufflehog.get("status"),
    ]
    if any(m.get("downloaded") for m in manifest) or "ok" in tool_statuses:
        overall = "ok"
    elif all(s == "skipped" for s in tool_statuses):
        overall = "skipped"
    else:
        overall = "failed"
    data = {
        "vector": VECTOR,
        "status": overall,
        "urls": urls,
        "downloads": manifest,
        "tools": {
            "exiftool": {"status": exiftool.get("status"), "results": len(exiftool.get("results", []))},
            "strings": {"status": strings_res.get("status"), "results": len(strings_res.get("results", []))},
            "curl": {"status": curl_res.get("status"), "results": len(curl_res.get("results", []))},
            "waybackpy": {"status": wayback.get("status"), "results": len(wayback.get("results", []))},
            "trufflehog": {"status": trufflehog.get("status"), "findings": len(trufflehog.get("findings", []))},
        },
        "generated_at": utc_now_iso(),
    }
    ctx.write_json(VECTOR, "combined", data)
    ctx.log(VECTOR, "info", "sites vector complete: %s", data["tools"])
    return data
