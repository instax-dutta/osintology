"""Small async adapter around googlesearch-python with one retry."""

from __future__ import annotations

import asyncio
from typing import Any

from .runner import ReconContext


def _search_sync(query: str, num_results: int, sleep_interval: float, timeout: int) -> list[dict[str, str]]:
    from googlesearch import search

    results: list[dict[str, str]] = []
    for item in search(
        query,
        num_results=num_results,
        advanced=True,
        sleep_interval=sleep_interval,
        timeout=timeout,
    ):
        if isinstance(item, str):
            results.append({"url": item, "title": "", "description": ""})
        else:
            results.append(
                {
                    "url": str(getattr(item, "url", "") or ""),
                    "title": str(getattr(item, "title", "") or ""),
                    "description": str(getattr(item, "description", "") or ""),
                }
            )
    return [r for r in results if r["url"]]


async def google_search(
    ctx: ReconContext,
    query: str,
    *,
    num_results: int = 8,
    sleep_interval: float = 0.0,
) -> tuple[list[dict[str, str]], str | None]:
    """Return (results, error). Each call respects the global limiter and retries once."""
    retries = int(ctx.config.get("retries.count", 1))
    backoff = float(ctx.config.get("retries.backoff_seconds", 1.0))
    http_timeout = int(ctx.config.get("timeouts.http_seconds", 20))
    last_error: str | None = None
    for attempt in range(retries + 1):
        await ctx.throttle()
        try:
            results = await asyncio.to_thread(
                _search_sync, query, max(1, int(num_results)), float(sleep_interval), http_timeout
            )
            return results, None
        except Exception as exc:  # fail soft: missing package, 429, parser changes
            last_error = f"{type(exc).__name__}: {exc}"
            if attempt < retries:
                await asyncio.sleep(backoff)
    return [], last_error
