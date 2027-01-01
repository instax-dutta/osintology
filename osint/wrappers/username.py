"""Username enumeration via Sherlock + Maigret, then headless profile enrichment."""

from __future__ import annotations

import asyncio
import html as html_lib
import json
import re
import shutil
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

from ..browser import BrowserSession, BrowserUnavailable
from ..confidence import account_confidence
from ..runner import ReconContext, skip_tool
from ..util import (
    dedupe,
    host_from_url,
    parse_json_lines,
    safe_slug,
    strip_ansi,
    truncate,
    utc_now_iso,
)


# ---------------------------------------------------------------------------
# Parsers
# ---------------------------------------------------------------------------
def _site_from(label: str | None, url: str) -> str:
    name = re.sub(r"\s+", " ", (label or "")).strip(" -:\t")
    if not name or re.search(r"https?://|found|username", name, re.I):
        return host_from_url(url) or "unknown"
    return name[:80]


def _hit_url_key(url: str) -> str:
    return url.strip().rstrip("/").lower()


def parse_sherlock(text: str, username: str) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    for raw_line in strip_ansi(text).splitlines():
        line = raw_line.strip()
        if not line:
            continue
        url = ""
        label = ""
        match = re.search(r"\[\+\]\s*(?:(?P<label>[^:]{1,100}?):\s*)?(?P<url>https?://\S+)", line)
        if match:
            label = match.group("label") or ""
            url = match.group("url")
        elif re.fullmatch(r"https?://\S+", line):
            url = line
        if not url:
            continue
        url = url.rstrip(".,);")
        hits.append({"site": _site_from(label, url), "url": url, "username": username, "found_by": ["sherlock"]})
    return hits


def _extract_maigret_record(rec: dict[str, Any], username: str) -> dict[str, Any] | None:
    if not isinstance(rec, dict) or rec.get("is_similar"):
        return None
    status_raw = rec.get("status")
    ids: dict[str, Any] = {}
    confidence = rec.get("confidence")
    if isinstance(status_raw, dict):
        status_val = status_raw.get("status") or status_raw.get("state") or ""
        ids = status_raw.get("ids") or rec.get("ids") or {}
        confidence = status_raw.get("confidence") or confidence
    else:
        status_val = status_raw or ""
        ids = rec.get("ids") or {}
    status_norm = str(status_val).strip().lower()
    # Maigret reports "Claimed" for existing profiles and "Available" for unused ones.
    accepted = {"claimed", "found", "exists", "taken", "yes", "true"}
    if status_norm and status_norm not in accepted:
        return None
    if not isinstance(ids, dict):
        ids = {}
    confidence_norm = str(confidence or "").strip().lower()
    if confidence_norm == "low":
        return None
    if confidence_norm not in {"high", "medium"}:
        confidence_norm = "high" if ids else "medium"
    url = rec.get("url_user") or rec.get("url") or rec.get("profile_url") or ""
    if not url and rec.get("url_main"):
        url = str(rec["url_main"]).rstrip("/") + "/" + username
    if not url or not str(url).startswith(("http://", "https://")):
        return None
    site = str(rec.get("sitename") or rec.get("site") or host_from_url(url) or "unknown")
    return {
        "site": site,
        "url": str(url),
        "username": username,
        "maigret_confidence": confidence_norm,
        "ids": ids,
        "found_by": ["maigret"],
    }


def parse_maigret_payload(payload: Any, username: str) -> list[dict[str, Any]]:
    records: list[Any] = []
    if isinstance(payload, list):
        records = payload
    elif isinstance(payload, dict):
        if isinstance(payload.get("matches"), list):
            records = payload["matches"]
        elif isinstance(payload.get("sites"), list):
            records = payload["sites"]
        elif "sitename" in payload or "url_user" in payload:
            records = [payload]
    hits = []
    for rec in records:
        parsed = _extract_maigret_record(rec, username)
        if parsed:
            hits.append(parsed)
    return hits


def parse_maigret_stdout(text: str, username: str) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    for raw_line in strip_ansi(text).splitlines():
        line = raw_line.strip()
        if not line.startswith("[+]"):
            continue
        match = re.match(
            r"^\[\+\]\s*(?:\[conf\s+(?P<conf>high|medium|low)\]\s*)?(?P<label>.+?):\s*(?P<url>https?://\S+)",
            line,
            re.I,
        )
        if not match:
            continue
        conf = (match.group("conf") or "medium").lower()
        if conf == "low":
            continue
        url = match.group("url").rstrip(".,);")
        hits.append(
            {
                "site": _site_from(match.group("label"), url),
                "url": url,
                "username": username,
                "maigret_confidence": conf,
                "ids": {},
                "found_by": ["maigret"],
            }
        )
    return hits


# ---------------------------------------------------------------------------
# Tool wrappers
# ---------------------------------------------------------------------------
async def run_sherlock(ctx: ReconContext, usernames: list[str]) -> dict[str, Any]:
    vector = "username"
    log = ctx.logger(vector)
    if not usernames:
        return skip_tool(ctx, vector=vector, tool="sherlock", reason="no known_usernames in target")
    cmd = ctx.tool("sherlock")
    hits: list[dict[str, Any]] = []
    queries: list[dict[str, Any]] = []
    statuses: list[str] = []
    for username in usernames:
        argv = [cmd, username, "--print-found", "--no-color", "--timeout", "15"]
        res = await ctx.run_command("sherlock", argv, vector=vector, timeout=300)
        statuses.append(res.status)
        parsed = parse_sherlock(res.stdout, username) if res.stdout else []
        hits.extend(parsed)
        queries.append({"username": username, "status": res.status, "error": res.error, "hits": len(parsed)})
        log.info("sherlock username=%s status=%s hits=%d", username, res.status, len(parsed))
        if res.status == "skipped":
            break
    unique: dict[str, dict[str, Any]] = {}
    for hit in hits:
        unique.setdefault(_hit_url_key(hit["url"]), hit)
    status = "ok" if "ok" in statuses else ("skipped" if statuses and all(s == "skipped" for s in statuses) else "failed")
    data = {"tool": "sherlock", "vector": vector, "status": status, "queries": queries, "hits": list(unique.values())}
    ctx.write_json(vector, "sherlock", data)
    if status == "skipped":
        log.warning("sherlock executable not found; skipping")
    return data


async def run_maigret(ctx: ReconContext, usernames: list[str]) -> dict[str, Any]:
    vector = "username"
    log = ctx.logger(vector)
    if not usernames:
        return skip_tool(ctx, vector=vector, tool="maigret", reason="no known_usernames in target")
    cmd = ctx.tool("maigret")
    report_root = ctx.out_dir / vector / "maigret_reports"
    hits: list[dict[str, Any]] = []
    queries: list[dict[str, Any]] = []
    statuses: list[str] = []
    for username in usernames:
        folder = report_root / safe_slug(username)
        if folder.exists():
            shutil.rmtree(folder, ignore_errors=True)
        folder.mkdir(parents=True, exist_ok=True)
        argv = [
            cmd, username, "-J", "ndjson", "-fo", str(folder),
            "--no-color", "--no-progressbar", "--no-recursion",
        ]
        res = await ctx.run_command("maigret", argv, vector=vector, timeout=420)
        statuses.append(res.status)
        found: list[dict[str, Any]] = []
        for report_file in sorted(folder.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True):
            try:
                raw_text = report_file.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            payload_items: list[Any] = []
            try:
                payload_items = [json.loads(raw_text)]
            except json.JSONDecodeError:
                payload_items = parse_json_lines(raw_text)
            for payload in payload_items:
                found.extend(parse_maigret_payload(payload, username))
            if found:
                break
        if not found and res.stdout:
            found = parse_maigret_stdout(res.stdout, username)
        hits.extend(found)
        queries.append({"username": username, "status": res.status, "error": res.error, "hits": len(found)})
        log.info("maigret username=%s status=%s hits=%d", username, res.status, len(found))
        if res.status == "skipped":
            break
    unique: dict[str, dict[str, Any]] = {}
    for hit in hits:
        key = _hit_url_key(hit["url"])
        if key in unique:
            if hit.get("maigret_confidence") == "high":
                unique[key].update(hit)
        else:
            unique[key] = hit
    status = "ok" if "ok" in statuses else ("skipped" if statuses and all(s == "skipped" for s in statuses) else "failed")
    data = {"tool": "maigret", "vector": vector, "status": status, "queries": queries, "hits": list(unique.values())}
    ctx.write_json(vector, "maigret", data)
    if status == "skipped":
        log.warning("maigret executable not found; skipping")
    return data


# ---------------------------------------------------------------------------
# Profile page parsing
# ---------------------------------------------------------------------------
class _ProfileHTMLParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.meta: dict[str, str] = {}
        self.jsonld: list[str] = []
        self.images: list[dict[str, str]] = []
        self.anchors: list[dict[str, str]] = []
        self.times: list[dict[str, str]] = []
        self.text_parts: list[str] = []
        self.title_parts: list[str] = []
        self._in_title = False
        self._in_jsonld = False
        self._jsonld_buf: list[str] = []
        self._skip_depth = 0
        self._open_anchors: list[int] = []
        self._open_times: list[int] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        attr = {k.lower(): (v or "") for k, v in attrs}
        if tag == "meta":
            key = attr.get("property") or attr.get("name") or attr.get("itemprop")
            if key and attr.get("content"):
                self.meta.setdefault(key.lower(), attr["content"])
        elif tag == "script":
            if "ld+json" in attr.get("type", "").lower():
                self._in_jsonld = True
                self._jsonld_buf = []
            else:
                self._skip_depth += 1
        elif tag in {"style", "noscript"}:
            self._skip_depth += 1
        elif tag == "img":
            self.images.append(attr)
        elif tag == "a":
            self.anchors.append({"href": attr.get("href", ""), "text": "", "class": attr.get("class", "")})
            self._open_anchors.append(len(self.anchors) - 1)
        elif tag == "time":
            self.times.append({"datetime": attr.get("datetime", ""), "text": ""})
            self._open_times.append(len(self.times) - 1)
        elif tag == "title":
            self._in_title = True

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag == "script":
            if self._in_jsonld:
                self.jsonld.append("".join(self._jsonld_buf).strip())
                self._jsonld_buf = []
                self._in_jsonld = False
            elif self._skip_depth:
                self._skip_depth -= 1
        elif tag in {"style", "noscript"} and self._skip_depth:
            self._skip_depth -= 1
        elif tag == "a" and self._open_anchors:
            self._open_anchors.pop()
        elif tag == "time" and self._open_times:
            self._open_times.pop()
        elif tag == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._in_jsonld:
            self._jsonld_buf.append(data)
            return
        if self._in_title:
            self.title_parts.append(data)
        if self._skip_depth:
            return
        self.text_parts.append(data)
        for index in self._open_anchors:
            self.anchors[index]["text"] += data
        for index in self._open_times:
            self.times[index]["text"] += data


def _clean_text(value: str | None) -> str:
    text = re.sub(r"\s+", " ", html_lib.unescape(value or "")).strip()
    # Inline tags were joined with spaces; pull punctuation back onto its word.
    return re.sub(r"\s+([.,;:!?)])", r"\1", text)


def _strip_tags(fragment: str) -> str:
    return _clean_text(re.sub(r"<[^>]+>", " ", fragment or ""))


def _walk_json(node: Any):
    if isinstance(node, dict):
        yield node
        for value in node.values():
            yield from _walk_json(value)
    elif isinstance(node, list):
        for item in node:
            yield from _walk_json(item)


def _best_person_jsonld(parsed: list[Any]) -> dict[str, Any]:
    best: dict[str, Any] = {}
    best_score = 0
    for root in parsed:
        for node in _walk_json(root):
            types = node.get("@type", "")
            type_text = " ".join(types) if isinstance(types, list) else str(types)
            score = 0
            if "person" in type_text.lower():
                score += 5
            if "profilepage" in type_text.lower():
                score += 3
            for key, weight in (
                ("description", 3), ("image", 2), ("name", 2), ("dateCreated", 2),
                ("interactionStatistic", 2),
            ):
                if key in node:
                    score += weight
            if score > best_score:
                best, best_score = node, score
    return best if best_score >= 4 else {}


def _first_str(value: Any) -> str | None:
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        for key in ("url", "contentUrl", "@id", "name"):
            if isinstance(value.get(key), str):
                return value[key]
    if isinstance(value, list) and value:
        return _first_str(value[0])
    return None


def _jsonld_followers(node: dict[str, Any]) -> str | None:
    for key in ("followers", "followerCount", "follower_count"):
        value = node.get(key)
        if isinstance(value, (int, float, str)):
            return str(value)
    stats = node.get("interactionStatistic")
    if isinstance(stats, dict):
        stats = [stats]
    if isinstance(stats, list):
        for item in stats:
            if not isinstance(item, dict):
                continue
            interaction = str(item.get("interactionType", ""))
            if "Follow" in interaction or "follow" in interaction:
                value = item.get("userInteractionCount")
                if value is not None:
                    return str(value)
        for item in stats:
            if isinstance(item, dict) and item.get("userInteractionCount") is not None:
                return str(item["userInteractionCount"])
    return None


def parse_profile_html(html_text: str, page_url: str = "") -> dict[str, Any]:
    """Extract display name, bio, followers, join date, and avatar from profile HTML."""
    parser = _ProfileHTMLParser()
    try:
        parser.feed(html_text or "")
        parser.close()
    except Exception:
        pass
    parsed_ld: list[Any] = []
    for block in parser.jsonld:
        try:
            parsed_ld.append(json.loads(block))
        except (json.JSONDecodeError, TypeError):
            continue
    person = _best_person_jsonld(parsed_ld)
    text = _clean_text(" ".join(parser.text_parts))
    title = _clean_text(" ".join(parser.title_parts))
    meta = {k.lower(): _clean_text(v) for k, v in parser.meta.items()}

    # display name
    display_name = _clean_text(_first_str(person.get("name"))) or None
    if not display_name:
        name_match = re.search(
            r"<([a-z0-9]+)[^>]*(?:itemprop|class|id)\s*=\s*[\"'][^\"']*"
            r"(?:fullname|display-name|profile-name|p-name|user-name)[^\"']*[\"'][^>]*>(.*?)</\1>",
            html_text or "",
            re.I | re.S,
        )
        if name_match:
            display_name = _strip_tags(name_match.group(2))[:160] or None
    if not display_name:
        og_title = meta.get("og:title") or meta.get("twitter:title") or title
        if og_title:
            display_name = re.split(r"\s+[·|•]\s+|\s+-\s+", og_title)[0].strip(" @")[:160] or None

    # bio
    bio = _clean_text(_first_str(person.get("description"))) or None
    if not bio:
        bio_match = re.search(
            r"<([a-z0-9]+)[^>]*(?:itemprop|class|id)\s*=\s*[\"'][^\"']*"
            r"(?:biography|\bbio\b|description|p-note|user-profile-bio|about)[^\"']*[\"'][^>]*>(.*?)</\1>",
            html_text or "",
            re.I | re.S,
        )
        if bio_match:
            bio = _strip_tags(bio_match.group(2))[:500] or None
    if not bio:
        for key in ("og:description", "twitter:description", "description"):
            if meta.get(key):
                bio = meta[key][:500]
                break
    bio = truncate(bio, 500) if bio else None

    # followers
    followers = _jsonld_followers(person)
    if not followers:
        for pattern in (
            r"([\d][\d,.\s]*[KMB]?)\s*(?:followers?|Followers?)\b",
            r"Followers?\s*[:\-]?\s*([\d][\d,.\s]*[KMB]?)",
        ):
            match = re.search(pattern, text)
            if match:
                followers = re.sub(r"\s+", "", match.group(1)).rstrip(".,")
                break
    if not followers:
        for anchor in parser.anchors:
            match = re.search(r"([\d][\d,.\s]*[KMB]?)\s*followers?", _clean_text(anchor.get("text")), re.I)
            if match:
                followers = re.sub(r"\s+", "", match.group(1)).rstrip(".,")
                break

    # join date
    join_date = _clean_text(_first_str(person.get("dateCreated"))) or None
    if not join_date:
        date_re = (
            r"(?:Joined|Member since|Date joined|Joined on|On)\s*[:\-]?\s*"
            r"([A-Z][a-z]{2,8}\.?\s+\d{1,2},?\s+\d{4}|[A-Z][a-z]{2,8}\.?\s+\d{4}|"
            r"\d{4}-\d{2}-\d{2}|\d{1,2}\s+[A-Z][a-z]{2,8}\s+\d{4})"
        )
        match = re.search(date_re, text)
        if match:
            join_date = match.group(1)
    if not join_date and re.search(r"\bjoined\b", text, re.I):
        for item in parser.times:
            if item.get("datetime"):
                join_date = item["datetime"]
                break
    join_date = truncate(join_date, 80) if join_date else None

    # avatar URL
    avatar_raw = _first_str(person.get("image"))
    if not avatar_raw:
        for key in ("og:image", "twitter:image", "image", "thumbnailurl"):
            if meta.get(key):
                avatar_raw = meta[key]
                break
    if not avatar_raw:
        for img in parser.images:
            hint = " ".join([img.get("class", ""), img.get("id", ""), img.get("alt", ""), img.get("itemprop", "")]).lower()
            if any(token in hint for token in ("avatar", "profile", "userpic", "portrait", "headshot")):
                avatar_raw = img.get("src") or img.get("data-src") or ""
                if avatar_raw:
                    break
    avatar_url = None
    if avatar_raw and not avatar_raw.startswith("data:"):
        avatar_url = urljoin(page_url or "", html_lib.unescape(avatar_raw).strip())

    return {
        "display_name": display_name,
        "bio": bio,
        "followers": str(followers)[:40] if followers is not None else None,
        "join_date": join_date,
        "avatar_url": avatar_url,
        "page_title": title[:200] or None,
    }


def _prefill_from_ids(ids: dict[str, Any]) -> dict[str, Any]:
    def pick(*keys: str) -> Any:
        for key in keys:
            if ids.get(key) not in (None, "", [], {}):
                return ids[key]
        return None

    avatar = pick("avatar_url", "avatar", "profile_pic", "profile_picture", "image")
    if isinstance(avatar, dict):
        avatar = avatar.get("url")
    followers = pick("followers", "follower_count", "followers_count")
    return {
        "display_name": str(pick("name", "full_name", "fullname") or "") or None,
        "bio": str(pick("bio", "description", "about") or "") or None,
        "followers": str(followers) if followers is not None else None,
        "join_date": str(pick("join_date", "joined", "date_joined", "dateCreated") or "") or None,
        "avatar_url": str(avatar) if isinstance(avatar, str) and avatar else None,
    }


def _name_matches_target(profile: dict[str, Any], full_name: str | None) -> bool:
    if not full_name:
        return False
    target = re.sub(r"\s+", " ", full_name).strip().lower()
    haystack = " ".join(
        str(profile.get(key) or "") for key in ("display_name", "bio", "page_title")
    ).lower()
    return bool(target and target in re.sub(r"\s+", " ", haystack))


def merge_matches(
    sherlock_hits: list[dict[str, Any]], maigret_hits: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    merged: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for source, hits in (("sherlock", sherlock_hits), ("maigret", maigret_hits)):
        for hit in hits:
            key = _hit_url_key(hit["url"])
            if key not in merged:
                merged[key] = {
                    "site": hit["site"],
                    "url": hit["url"],
                    "username": hit.get("username"),
                    "found_by": [],
                    "maigret_confidence": None,
                    "ids": {},
                }
                order.append(key)
            item = merged[key]
            if source not in item["found_by"]:
                item["found_by"].append(source)
            if source == "maigret":
                item["maigret_confidence"] = hit.get("maigret_confidence")
                item["ids"] = hit.get("ids") or {}
                if hit.get("site"):
                    item["site"] = hit["site"]
            elif source == "sherlock" and not item.get("username"):
                item["username"] = hit.get("username")
    return [merged[key] for key in order]


# ---------------------------------------------------------------------------
# Enrichment
# ---------------------------------------------------------------------------
async def _fetch_http(ctx: ReconContext, url: str) -> tuple[str | None, int | None, str | None, str]:
    """HTTP fallback used only when Playwright is unavailable or a page fails."""
    import requests

    headers = {
        "User-Agent": str(ctx.config.get("http.spoof_user_agent") or ctx.config.get("http.user_agent")),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
    }
    timeout = float(ctx.config.get("timeouts.http_seconds", 20))
    retries = int(ctx.config.get("retries.count", 1))
    backoff = float(ctx.config.get("retries.backoff_seconds", 1.0))
    last_error = "unknown error"
    for attempt in range(retries + 1):
        await ctx.throttle()
        try:
            response = await asyncio.to_thread(requests.get, url, headers=headers, timeout=timeout, allow_redirects=True)
            if response.status_code >= 400:
                last_error = f"HTTP {response.status_code}"
            else:
                return response.text, response.status_code, response.url, ""
        except Exception as exc:
            last_error = f"{type(exc).__name__}: {exc}"
        if attempt < retries:
            await asyncio.sleep(backoff)
    return None, None, None, last_error


async def _enrich_hits(ctx: ReconContext, hits: list[dict[str, Any]], log) -> None:
    if not hits:
        return
    enabled = bool(ctx.config.get("profile_enrichment.enabled", True))
    fallback = bool(ctx.config.get("profile_enrichment.fallback_http", True))
    max_hits = int(ctx.config.get("profile_enrichment.max_hits", 60))
    timeout_ms = int(float(ctx.config.get("profile_enrichment.timeout_seconds", 25)) * 1000)
    wait_until = str(ctx.config.get("profile_enrichment.wait_until", "domcontentloaded"))
    snap_dir = ctx.out_dir / "username" / "html"
    snap_dir.mkdir(parents=True, exist_ok=True)

    session: BrowserSession | None = None
    browser_error: str | None = None
    if enabled:
        try:
            session = await BrowserSession(ctx).__aenter__()
        except BrowserUnavailable as exc:
            browser_error = str(exc)
            log.warning("headless Playwright unavailable, using HTTP fallback: %s", browser_error)
    else:
        browser_error = "Playwright enrichment disabled in config"

    try:
        for index, hit in enumerate(hits):
            prefill = _prefill_from_ids(hit.get("ids") or {})
            if index >= max_hits:
                hit["profile"] = prefill
                hit["enrichment_error"] = f"not enriched: more than max_hits={max_hits}"
                continue
            url = hit["url"]
            html_text: str | None = None
            fetch_error: str | None = None
            http_status: int | None = None
            final_url = url
            source = "none"
            if session is not None:
                page = await session.fetch(url, timeout_ms=timeout_ms, wait_until=wait_until, wait_ms=250)
                http_status, final_url = page.status, page.final_url or url
                if page.html:
                    html_text, source = page.html, "playwright"
                if page.error:
                    fetch_error = page.error
                    log.warning("profile fetch failed via Playwright url=%s: %s", url, page.error)
            if html_text is None and fallback:
                text, status, final, http_error = await _fetch_http(ctx, url)
                if text is not None:
                    html_text, http_status, final_url, source = text, status, final or url, "http-fallback"
                    fetch_error = None
                elif not fetch_error:
                    fetch_error = http_error
            if html_text is None:
                hit["profile"] = prefill
                hit["enrichment_error"] = fetch_error or "page fetch failed"
                log.info("profile not fetched url=%s reason=%s", url, hit["enrichment_error"])
                continue
            snapshot = snap_dir / f"{index:02d}_{safe_slug(hit.get('username') or 'user')}_{safe_slug(hit['site'])}.html"
            snapshot.write_text(html_text, encoding="utf-8", errors="replace")
            profile = parse_profile_html(html_text, final_url)
            for key, value in prefill.items():
                if not profile.get(key) and value:
                    profile[key] = value
            profile["fetch_source"] = source
            profile["http_status"] = http_status
            profile["final_url"] = final_url
            hit["profile"] = profile
            hit["html_snapshot"] = ctx.rel(snapshot)
            if fetch_error:
                hit["enrichment_warning"] = fetch_error
            log.info(
                "profile enriched site=%s source=%s status=%s bio=%s followers=%s join=%s avatar=%s",
                hit["site"], source, http_status, bool(profile.get("bio")), profile.get("followers"),
                profile.get("join_date"), bool(profile.get("avatar_url")),
            )
    finally:
        if session is not None:
            await session.__aexit__(None, None, None)
    if browser_error:
        ctx._browser_error_username = browser_error  # exposed in combined.json below


# ---------------------------------------------------------------------------
# Module entry point
# ---------------------------------------------------------------------------
async def run(ctx: ReconContext) -> dict[str, Any]:
    vector = "username"
    log = ctx.logger(vector)
    usernames = list(ctx.target.known_usernames)
    # Always create avatars.txt, even when there is nothing to enumerate.
    avatars_path = ctx.root / "avatars.txt"
    if not usernames:
        skip_tool(ctx, vector=vector, tool="sherlock", reason="no known_usernames in target")
        skip_tool(ctx, vector=vector, tool="maigret", reason="no known_usernames in target")
        avatars_path.write_text("", encoding="utf-8")
        data = {
            "vector": vector, "status": "skipped", "reason": "no known_usernames in target",
            "matches": [], "avatars": [], "generated_at": utc_now_iso(),
        }
        ctx.write_json(vector, "combined", data)
        return data

    sherlock = await run_sherlock(ctx, usernames)
    maigret = await run_maigret(ctx, usernames)
    matches = merge_matches(sherlock.get("hits", []), maigret.get("hits", []))
    log.info("username union: %d high-confidence candidate match(es)", len(matches))

    try:
        await _enrich_hits(ctx, matches, log)
    except Exception as exc:
        log.exception("profile enrichment crashed; continuing with unenriched hits: %s", exc)

    avatars: list[str] = []
    for hit in matches:
        profile = hit.get("profile") or {}
        name_match = _name_matches_target(profile, ctx.target.full_name)
        score, reason = account_confidence(hit.get("found_by", []), hit.get("maigret_confidence"), name_match)
        hit["confidence"] = score
        hit["confidence_reason"] = reason
        hit["name_match"] = name_match
        avatar_url = profile.get("avatar_url")
        if avatar_url and avatar_url not in avatars:
            avatars.append(avatar_url)
        details = {
            "platform": hit.get("site"),
            "username": hit.get("username"),
            "url": hit.get("url"),
            "found_by": hit.get("found_by", []),
            "maigret_confidence": hit.get("maigret_confidence"),
            "profile": profile,
            "html_snapshot": hit.get("html_snapshot"),
            "enrichment_error": hit.get("enrichment_error"),
            "name_match": name_match,
        }
        ctx.add_finding(
            vector=vector,
            tool="sherlock+maigret" if len(hit.get("found_by", [])) > 1 else (hit.get("found_by") or ["username"])[0],
            kind="account",
            value=f"@{hit.get('username')} on {hit.get('site')}",
            url=hit.get("url"),
            confidence=score,
            reason=reason,
            details=details,
        )
        if avatar_url:
            ctx.add_finding(
                vector=vector,
                tool="profile-enrichment",
                kind="avatar",
                value=avatar_url,
                url=avatar_url,
                confidence=min(0.85, score),
                reason="Avatar URL extracted from matched profile page",
                details={"platform": hit.get("site"), "username": hit.get("username"), "account_url": hit.get("url")},
            )

    avatars_path.write_text("\n".join(avatars) + ("\n" if avatars else ""), encoding="utf-8")
    tool_statuses = [sherlock.get("status"), maigret.get("status")]
    if matches or "ok" in tool_statuses:
        overall = "ok"
    elif tool_statuses and all(s == "skipped" for s in tool_statuses) and not any(m.get("found_by") for m in matches):
        overall = "skipped"
    else:
        overall = "failed"
    data = {
        "vector": vector,
        "status": overall,
        "inputs": {"usernames": usernames},
        "matches": matches,
        "avatars": avatars,
        "profile_enrichment": {
            "enabled": bool(ctx.config.get("profile_enrichment.enabled", True)),
            "browser_error": getattr(ctx, "_browser_error_username", None),
        },
        "generated_at": utc_now_iso(),
    }
    ctx.write_json(vector, "combined", data)
    log.info("username vector complete: matches=%d avatars=%d", len(matches), len(avatars))
    return data
