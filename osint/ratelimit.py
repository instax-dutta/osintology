"""A single global async rate limiter shared by every module and wrapper."""

from __future__ import annotations

import asyncio


class RateLimiter:
    """Spaces starts of operations to at most `requests_per_second`."""

    def __init__(self, requests_per_second: float):
        if requests_per_second <= 0:
            raise ValueError("requests_per_second must be greater than 0")
        self.interval = 1.0 / float(requests_per_second)
        self._next_at = 0.0
        self._lock = asyncio.Lock()

    async def wait(self) -> None:
        async with self._lock:
            loop = asyncio.get_running_loop()
            now = loop.time()
            delay = max(0.0, self._next_at - now)
            self._next_at = max(now, self._next_at) + self.interval
        if delay > 0:
            await asyncio.sleep(delay)
