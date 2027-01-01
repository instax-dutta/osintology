# osint - core runtime

## Purpose

Shared runtime for every recon vector: configuration, target loading, rate limiting, subprocess execution, SQLite persistence, confidence scoring, search helpers, browser automation, logging, and text utilities.

## Ownership

- `config.py` - `DEFAULT_CONFIG`, `Config`, `load_config`, env-var overrides, API key placeholder detection.
- `target.py` - `Target`, `load_target`; validation and normalization of `target.json`.
- `runner.py` - `ReconContext`, `CommandResult`, `run_command`, `skip_tool`; the single path for shelling out to CLI tools.
- `db.py` - `Database`; tables `runs`, `tool_runs`, `findings`.
- `confidence.py` - confidence scale, reason strings, clamping.
- `ratelimit.py` - process-wide `RateLimiter` awaited before external calls.
- `search.py` - `googlesearch-python` wrapper with rate limit and soft failure.
- `browser.py` - `BrowserSession`, `BrowserUnavailable` (Playwright headless fetch).
- `logging_utils.py` - per-module loggers writing `logs/<module>.log`.
- `util.py` - JSON extraction, URL/domain/email/phone normalization, secret hashing, IST formatting.

## Local Contracts

- `run_command` retries failed/timed-out commands per `retries.count`, appends stdout/stderr to `out/<vector>/<tool>.raw`, writes one `tool_runs` row, and returns status `ok|failed|skipped|timeout`. Missing executable is `skipped` with `attempts=0` and no retry.
- `raw_filter` transforms only the bytes written to the `.raw` file; `CommandResult.stdout` stays verbatim for parsers.
- `skip_tool` writes `out/<vector>/<tool>.json` with `status: skipped`, records a `tool_runs` row, and logs the reason.
- Every module returns a JSON-serializable dict with `vector`, `status`, and its payload. Wrappers persist their own JSON via `ctx.write_json(vector, name, data)`; `run_all` writes `combined.json`.
- Secrets: plaintext passwords and trufflehog raw values must never reach disk. Redact or hash before writing raw files, JSON, DB rows, or logs.
- Config is merged over `DEFAULT_CONFIG`; blank or placeholder API keys count as absent.
- Times stored in DB/logs are UTC ISO; user-facing Markdown renders IST 12-hour format via `iso_to_ist`.
- Fail soft: wrappers catch per-tool and per-item errors, log to the module log, and continue.

## Work Guidance

- Use `ctx.run_command` for every external CLI; do not call `subprocess` directly from wrappers.
- Use `ctx.config.get("tools.<name>", "<default>")` to resolve executable names so tests can inject shims.
- Keep `raw` captures under `out/<vector>/` and normalized JSON under the same vector directory.

## Verification

- `.venv/bin/python -m py_compile run_all.py report_generator.py osint/*.py osint/wrappers/*.py`
- `.venv/bin/python -m pytest -q tests/test_core.py tests/test_util.py tests/test_config_target.py`

## Child DOX Index

- `osint/wrappers/AGENTS.md` - per-vector recon modules that wrap the external tools and emit normalized JSON plus findings.
