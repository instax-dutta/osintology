"""Shared execution context: rate limiting, subprocess retries, raw/JSON artifacts, findings."""

from __future__ import annotations

import asyncio
import json
import os
import shlex
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .config import Config
from .db import Database
from .logging_utils import get_module_logger
from .ratelimit import RateLimiter
from .target import Target
from .util import safe_slug, truncate, utc_now_iso


@dataclass
class CommandResult:
    tool: str
    vector: str
    argv: list[str]
    status: str
    returncode: int | None
    stdout: str
    stderr: str
    attempts: int
    duration_ms: int
    error: str | None
    raw_path: str
    command: str
    extra: dict[str, Any] = field(default_factory=dict)


class ReconContext:
    def __init__(
        self,
        *,
        root: Path,
        target: Target,
        config: Config,
        db: Database,
        run_id: str,
        rate_limiter: RateLimiter,
    ):
        self.root = Path(root).resolve()
        self.target = target
        self.config = config
        self.db = db
        self.run_id = run_id
        self.rate_limiter = rate_limiter
        self.out_dir = self.root / "out"
        self.logs_dir = self.root / "logs"
        self._loggers: dict[str, Any] = {}
        self._raw_initialized: set[Path] = set()

    # ---------- logging and throttling ----------
    def logger(self, vector: str):
        if vector not in self._loggers:
            self._loggers[vector] = get_module_logger(vector, self.logs_dir)
        return self._loggers[vector]

    def log(self, vector: str, level: str, message: str, *args: Any) -> None:
        getattr(self.logger(vector), level)(message, *args)

    async def throttle(self) -> None:
        await self.rate_limiter.wait()

    def tool(self, name: str) -> str:
        return self.config.tool(name)

    def api_key(self, name: str) -> str:
        return self.config.api_key(name)

    # ---------- artifacts ----------
    def rel(self, path: Path) -> str:
        try:
            return path.resolve().relative_to(self.root).as_posix()
        except ValueError:
            return str(path)

    def _artifact_path(self, vector: str, name: str, suffix: str) -> Path:
        folder = self.out_dir / safe_slug(vector)
        folder.mkdir(parents=True, exist_ok=True)
        return folder / f"{safe_slug(name, 120)}{suffix}"

    def raw_path(self, vector: str, raw_name: str) -> Path:
        return self._artifact_path(vector, raw_name, ".raw")

    def json_path(self, vector: str, json_name: str) -> Path:
        return self._artifact_path(vector, json_name, ".json")

    def write_json(self, vector: str, name: str, data: Any) -> str:
        path = self.json_path(vector, name)
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str) + "\n", encoding="utf-8")
        tmp.replace(path)
        return self.rel(path)

    def write_raw(self, vector: str, raw_name: str, text: str | bytes) -> str:
        data = text.encode("utf-8", errors="replace") if isinstance(text, str) else text
        self._append_raw(self.raw_path(vector, raw_name), data)
        return self.rel(self.raw_path(vector, raw_name))

    def _append_raw(self, path: Path, data: bytes) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        mode = "ab" if path in self._raw_initialized else "wb"
        with path.open(mode) as handle:
            handle.write(data)
        self._raw_initialized.add(path)

    # ---------- findings ----------
    def add_finding(
        self,
        *,
        vector: str,
        tool: str,
        kind: str,
        value: Any,
        confidence: float,
        reason: str,
        url: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        self.db.add_finding(
            run_id=self.run_id,
            vector=vector,
            source_tool=tool,
            kind=kind,
            value=str(value),
            url=url,
            confidence=float(confidence),
            confidence_reason=reason,
            details=details or {},
            created_at=utc_now_iso(),
        )

    # ---------- subprocess execution ----------
    async def run_command(
        self,
        tool: str,
        argv: list[str],
        *,
        vector: str,
        raw_name: str | None = None,
        timeout: float | None = None,
        env: dict[str, str] | None = None,
        cwd: Path | None = None,
        retries: int | None = None,
        raw_filter: Callable[[str], str] | None = None,
    ) -> CommandResult:
        """Run a CLI tool, capture stdout to raw, retry once on failure, and record it.

        A missing executable is a graceful skip and is not retried. Non-zero exits and
        timeouts are retried `retries` times (default from config, i.e. once).
        """
        argv = [str(part) for part in argv]
        raw_path = self.raw_path(vector, raw_name or tool)
        rel_raw = self.rel(raw_path)
        log = self.logger(vector)
        retries = int(self.config.get("retries.count", 1) if retries is None else retries)
        timeout = float(timeout if timeout is not None else self.config.get("timeouts.tool_seconds", 240))
        backoff = float(self.config.get("retries.backoff_seconds", 1.0))
        proc_env = os.environ.copy()
        if env:
            proc_env.update({str(k): str(v) for k, v in env.items() if v is not None})
        run_cwd = Path(cwd) if cwd else self.root
        command_display = shlex.join(argv)
        started_at = utc_now_iso()
        t0 = time.monotonic()
        status = "failed"
        returncode: int | None = None
        final_stdout = ""
        final_stderr = ""
        error: str | None = None
        attempts_made = 0

        for attempt in range(retries + 1):
            await self.throttle()
            try:
                proc = await asyncio.create_subprocess_exec(
                    *argv,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    cwd=str(run_cwd),
                    env=proc_env,
                )
            except FileNotFoundError:
                status = "skipped"
                error = f"executable not found: {argv[0]}"
                log.warning("tool=%s skipped: %s", tool, error)
                break
            except PermissionError as exc:
                status = "failed"
                error = f"permission denied: {argv[0]} ({exc})"
                log.error("tool=%s failed: %s", tool, error)
                break
            except OSError as exc:
                attempts_made += 1
                error = f"could not start process: {exc}"
                log.warning("tool=%s attempt=%d start error: %s", tool, attempts_made, error)
                if attempt < retries:
                    await asyncio.sleep(backoff)
                continue

            attempts_made += 1
            try:
                stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout)
            except asyncio.TimeoutError:
                proc.kill()
                try:
                    stdout_b, stderr_b = await proc.communicate()
                except Exception:
                    stdout_b, stderr_b = b"", b""
                stdout = stdout_b.decode("utf-8", errors="replace")
                stderr = stderr_b.decode("utf-8", errors="replace")
                final_stdout, final_stderr = stdout, stderr
                raw_text = stdout
                if raw_filter:
                    try:
                        raw_text = raw_filter(stdout)
                    except Exception:
                        raw_text = stdout
                self._append_raw(raw_path, raw_text.encode("utf-8", errors="replace"))
                returncode = proc.returncode
                status = "timeout"
                error = f"timed out after {timeout:g}s"
                log.warning("tool=%s attempt=%d/%d timed out after %gs", tool, attempts_made, retries + 1, timeout)
                if attempt < retries:
                    await asyncio.sleep(backoff)
                continue

            stdout = stdout_b.decode("utf-8", errors="replace")
            stderr = stderr_b.decode("utf-8", errors="replace")
            final_stdout, final_stderr = stdout, stderr
            returncode = proc.returncode
            raw_text = stdout
            if raw_filter:
                try:
                    raw_text = raw_filter(stdout)
                except Exception as exc:
                    log.warning("raw filter failed for tool=%s: %s", tool, exc)
            self._append_raw(raw_path, raw_text.encode("utf-8", errors="replace"))
            if returncode == 0:
                status = "ok"
                error = None
                break
            status = "failed"
            detail = truncate(stderr or stdout or "no output", 300)
            error = f"exit code {returncode}: {detail}"
            log.warning(
                "tool=%s attempt=%d/%d exit=%s stderr=%s",
                tool, attempts_made, retries + 1, returncode, truncate(stderr, 500),
            )
            if attempt < retries:
                await asyncio.sleep(backoff)

        duration_ms = int((time.monotonic() - t0) * 1000)
        finished_at = utc_now_iso()
        self.db.add_tool_run(
            run_id=self.run_id,
            vector=vector,
            tool=tool,
            status=status,
            attempts=attempts_made,
            returncode=returncode,
            command=command_display,
            duration_ms=duration_ms,
            error=error,
            raw_path=rel_raw,
            started_at=started_at,
            finished_at=finished_at,
        )
        log.info(
            "tool=%s status=%s attempts=%d returncode=%s duration_ms=%d raw=%s",
            tool, status, attempts_made, returncode, duration_ms, rel_raw,
        )
        if final_stderr.strip() and status != "ok":
            log.info("tool=%s stderr=%s", tool, truncate(final_stderr, 1000))
        return CommandResult(
            tool=tool,
            vector=vector,
            argv=argv,
            status=status,
            returncode=returncode,
            stdout=final_stdout,
            stderr=final_stderr,
            attempts=attempts_made,
            duration_ms=duration_ms,
            error=error,
            raw_path=rel_raw,
            command=command_display,
        )


def skip_tool(
    ctx: ReconContext,
    *,
    vector: str,
    tool: str,
    reason: str,
    json_name: str | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Write a skipped tool JSON artifact, record the gap, and log it."""
    now = utc_now_iso()
    data = {"tool": tool, "vector": vector, "status": "skipped", "reason": reason}
    if extra:
        data.update(extra)
    json_rel = ctx.write_json(vector, json_name or tool, data)
    data["_json_path"] = json_rel
    ctx.db.add_tool_run(
        run_id=ctx.run_id,
        vector=vector,
        tool=tool,
        status="skipped",
        attempts=0,
        error=reason,
        raw_path=None,
        started_at=now,
        finished_at=now,
    )
    ctx.logger(vector).warning("tool=%s skipped: %s", tool, reason)
    return data
