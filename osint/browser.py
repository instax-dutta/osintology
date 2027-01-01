"""Playwright headless-Chromium session shared by profile enrichment and reverse image."""

from __future__ import annotations

from dataclasses import dataclass

from .runner import ReconContext


class BrowserUnavailable(RuntimeError):
    pass


@dataclass
class PageResult:
    status: int | None
    final_url: str
    html: str
    title: str
    error: str | None = None


class BrowserSession:
    def __init__(self, ctx: ReconContext):
        self.ctx = ctx
        self._pw = None
        self._browser = None
        self._user_agent = str(
            ctx.config.get("http.spoof_user_agent") or ctx.config.get("http.user_agent")
        )

    async def __aenter__(self) -> "BrowserSession":
        try:
            from playwright.async_api import async_playwright
        except Exception as exc:
            raise BrowserUnavailable(f"playwright is not installed: {exc}") from exc
        try:
            self._pw = await async_playwright().start()
            self._browser = await self._pw.chromium.launch(
                headless=True,
                args=[
                    "--no-sandbox",
                    "--disable-dev-shm-usage",
                    "--disable-blink-features=AutomationControlled",
                ],
            )
        except Exception as exc:
            await self._stop()
            raise BrowserUnavailable(f"could not launch headless Chromium: {exc}") from exc
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        await self._stop()

    async def _stop(self) -> None:
        if self._browser is not None:
            try:
                await self._browser.close()
            except Exception:
                pass
            self._browser = None
        if self._pw is not None:
            try:
                await self._pw.stop()
            except Exception:
                pass
            self._pw = None

    async def fetch(
        self,
        url: str,
        *,
        timeout_ms: int = 25000,
        wait_until: str = "domcontentloaded",
        wait_ms: int = 0,
    ) -> PageResult:
        if self._browser is None:
            return PageResult(None, url, "", "", "browser is not running")
        await self.ctx.throttle()
        context = None
        page = None
        try:
            context = await self._browser.new_context(
                user_agent=self._user_agent,
                locale="en-US",
                viewport={"width": 1366, "height": 900},
                ignore_https_errors=True,
                extra_http_headers={"Accept-Language": "en-US,en;q=0.9"},
            )
            page = await context.new_page()
            response = await page.goto(url, wait_until=wait_until, timeout=timeout_ms)
            if wait_ms:
                await page.wait_for_timeout(wait_ms)
            html = await page.content()
            title = await page.title()
            status = response.status if response is not None else None
            return PageResult(status, page.url, html, title, None)
        except Exception as exc:
            return PageResult(None, url, "", "", f"{type(exc).__name__}: {exc}")
        finally:
            if context is not None:
                try:
                    await context.close()
                except Exception:
                    pass
