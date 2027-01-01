"""Reverse image search on avatar URLs via Playwright (Google Lens and Yandex)."""

from __future__ import annotations

import asyncio
import re
from html.parser import HTMLParser
from typing import Any
from urllib.parse import quote, urljoin

from ..browser import BrowserSession, BrowserUnavailable
from ..runner import ReconContext, skip_tool
from ..util import dedupe, host_from_url, truncate, utc_now_iso

VECTOR = "reverse_image"

BLOCKED_HOST_PARTS = (
    "google.", "gstatic.", "googleusercontent.", "ggpht.", "googleapis.", "doubleclick.",
    "yandex.", "yastatic.", "yandexcloud.", "yandexadexchange.", "w3.org", "schema.org",
)

ENGINE_URLS = {
    "google_lens": "https://lens.google.com/uploadbyurl?url={image_url}",
    "yandex": "https://yandex.com/images/search?rpt=imageview&url={image_url}",
}


class _AnchorParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.anchors: list[dict[str, str]] = []
        self._current: dict[str, str] | None = None
        self._buf: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() == "a":
            attr = {k.lower(): (v or "") for k, v in attrs}
            if attr.get("href"):
                self._current = {"href": attr["href"], "text": ""}
                self._buf = []

    def handle_data(self, data: str) -> None:
        if self._current is not None:
            self._buf.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "a" and self._current is not None:
            self._current["text"] = re.sub(r"\s+", " ", " ".join(self._buf)).strip()
            self.anchors.append(self._current)
            self._current = None
            self._buf = []


def build_search_url(engine: str, avatar_url: str) -> str | None:
    template = ENGINE_URLS.get(engine)
    return template.format(image_url=quote(avatar_url, safe="")) if template else None


def extract_result_links(html_text: str, page_url: str, engine: str, max_results: int = 10) -> list[dict[str, str]]:
    parser = _AnchorParser()
    try:
        parser.feed(html_text or "")
        parser.close()
    except Exception:
        pass
    results: list[dict[str, str]] = []
    seen: set[str] = set()
    for anchor in parser.anchors:
        href = (anchor.get("href") or "").strip()
        if not href or href.startswith(("javascript:", "data:", "mailto:", "#")):
            continue
        absolute = urljoin(page_url, href)
        if not absolute.startswith(("http://", "https://")):
            continue
        host = host_from_url(absolute)
        if not host or any(part in host for part in BLOCKED_HOST_PARTS):
            continue
        if absolute in seen:
            continue
        seen.add(absolute)
        text = truncate(anchor.get("text") or host, 160)
        results.append({"url": absolute, "title": text})
        if len(results) >= max_results:
            break
    return results


def read_avatars(ctx: ReconContext) -> list[str]:
    path = ctx.root / "avatars.txt"
    if not path.exists():
        return []
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    return dedupe([line.strip() for line in lines if line.strip().startswith(("http://", "https://"))])


async def run(ctx: ReconContext) -> dict[str, Any]:
    if not bool(ctx.config.get("reverse_image.enabled", True)):
        for engine in ENGINE_URLS:
            skip_tool(ctx, vector=VECTOR, tool=engine, reason="reverse_image.enabled is false")
        data = {"vector": VECTOR, "status": "skipped", "reason": "disabled", "avatars": [], "engines": {}, "generated_at": utc_now_iso()}
        ctx.write_json(VECTOR, "combined", data)
        return data
    avatars = read_avatars(ctx)[: int(ctx.config.get("reverse_image.max_avatars", 5))]
    engines = [e for e in (ctx.config.get("reverse_image.engines") or []) if e in ENGINE_URLS]
    if not avatars:
        for engine in engines:
            skip_tool(ctx, vector=VECTOR, tool=engine, reason="no avatar URLs in avatars.txt")
        data = {"vector": VECTOR, "status": "skipped", "reason": "no avatar URLs", "avatars": [], "engines": {}, "generated_at": utc_now_iso()}
        ctx.write_json(VECTOR, "combined", data)
        return data
    if not engines:
        return {"vector": VECTOR, "status": "skipped", "reason": "no supported engines configured"}

    max_results = int(ctx.config.get("reverse_image.max_results", 10))
    timeout_ms = int(float(ctx.config.get("reverse_image.timeout_seconds", 30)) * 1000)
    wait_ms = 1500
    snapshot_dir = ctx.out_dir / VECTOR / "html"
    snapshot_dir.mkdir(parents=True, exist_ok=True)

    per_engine: dict[str, list[dict[str, Any]]] = {engine: [] for engine in engines}
    browser_error: str | None = None

    try:
        async with BrowserSession(ctx) as session:
            for engine in engines:
                for index, avatar in enumerate(avatars):
                    search_url = build_search_url(engine, avatar)
                    entry: dict[str, Any] = {
                        "engine": engine, "avatar_url": avatar, "search_url": search_url,
                        "status": "failed", "http_status": None, "final_url": None,
                        "html_snapshot": None, "error": None, "results": [],
                    }
                    page = await session.fetch(search_url, timeout_ms=timeout_ms, wait_ms=wait_ms)
                    entry["http_status"] = page.status
                    entry["final_url"] = page.final_url
                    if page.html:
                        snapshot = snapshot_dir / f"{engine}_{index:02d}.html"
                        try:
                            snapshot.write_text(page.html, encoding="utf-8", errors="replace")
                            entry["html_snapshot"] = ctx.rel(snapshot)
                        except OSError as exc:
                            ctx.log(VECTOR, "warning", "could not save snapshot: %s", exc)
                        entry["results"] = extract_result_links(page.html, page.final_url or search_url, engine, max_results)
                        entry["status"] = "ok" if page.error is None else "partial"
                    if page.error:
                        entry["error"] = page.error
                    per_engine[engine].append(entry)
                    ctx.log(
                        VECTOR, "info", "reverse image engine=%s index=%d avatar=%s status=%s results=%d error=%s",
                        engine, index, truncate(avatar, 120), entry["status"], len(entry["results"]), entry["error"],
                    )
    except BrowserUnavailable as exc:
        browser_error = str(exc)
        ctx.log(VECTOR, "warning", "Playwright unavailable for reverse image search: %s", browser_error)
    except Exception as exc:
        browser_error = f"{type(exc).__name__}: {exc}"
        ctx.log(VECTOR, "exception", "reverse image crashed: %s", browser_error)

    if browser_error:
        for engine in engines:
            if not per_engine[engine]:
                for index, avatar in enumerate(avatars):
                    per_engine[engine].append(
                        {
                            "engine": engine, "avatar_url": avatar,
                            "search_url": build_search_url(engine, avatar), "status": "skipped",
                            "http_status": None, "final_url": None, "html_snapshot": None,
                            "error": browser_error, "results": [],
                        }
                    )
                skip_tool(ctx, vector=VECTOR, tool=engine, reason=browser_error, json_name=engine)
                # skip_tool already wrote tool JSON; overwrite with the detailed entries below.

    summary: dict[str, Any] = {}
    for engine in engines:
        entries = per_engine[engine]
        raw_lines: list[str] = []
        for entry in entries:
            raw_lines.append(f"# engine: {engine} avatar: {entry['avatar_url']} search_url: {entry['search_url']}")
            if entry.get("error"):
                raw_lines.append(f"# error: {entry['error']}")
            for item in entry.get("results", []):
                raw_lines.append(f"{item['url']}\t{item['title']}")
        if raw_lines:
            ctx.write_raw(VECTOR, engine, "\n".join(raw_lines) + "\n")
        if any(e["status"] == "ok" for e in entries):
            status = "ok"
        elif entries and all(e["status"] == "skipped" for e in entries):
            status = "skipped"
        else:
            status = "failed"
        payload = {"tool": engine, "vector": VECTOR, "status": status, "error": browser_error, "entries": entries}
        ctx.write_json(VECTOR, engine, payload)
        summary[engine] = {"status": status, "entries": len(entries), "results": sum(len(e.get("results", [])) for e in entries), "error": browser_error}
        for entry in entries:
            for item in entry.get("results", []):
                ctx.add_finding(
                    vector=VECTOR, tool=engine, kind="reverse_image",
                    value=truncate(item.get("title") or item["url"], 200),
                    url=item.get("url"),
                    confidence=0.30,
                    reason=f"{engine} reverse-image result link; visual similarity not verified",
                    details={"engine": engine, "avatar_url": entry["avatar_url"], "title": item.get("title"), "search_url": entry.get("search_url")},
                )

    any_ok = any(s["status"] == "ok" for s in summary.values())
    data = {
        "vector": VECTOR,
        "status": "ok" if any_ok else ("skipped" if summary and all(s["status"] == "skipped" for s in summary.values()) else "failed"),
        "avatars": avatars,
        "engines": summary,
        "browser_error": browser_error,
        "generated_at": utc_now_iso(),
    }
    ctx.write_json(VECTOR, "combined", data)
    ctx.log(VECTOR, "info", "reverse_image vector complete: %s", summary)
    return data
