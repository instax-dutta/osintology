# tests - pytest suite

## Purpose

Offline, deterministic tests for the framework. External OSINT binaries are replaced by executable Python shims wired through a temporary `config.yaml`; HTTP targets are served by a local `ThreadingHTTPServer` fixture.

## Ownership

- `conftest.py` - local HTTP fixtures (`/github/ada_example`, `/example/ada_example`, `/page.html`, `/avatar.png`, `/avatar2.png`, `/report.pdf`, `/memo.docx`), PDF/DOCX fixture builders, `SHIMS`, `project_config`, `workspace`, `build_context`, `http_base`.
- `test_util.py`, `test_config_target.py` - utility and config/target loader tests.
- `test_parsers.py` - per-wrapper parser tests (username, email, phone, domain, google/ghunt, breach, sites, documents, reverse_image).
- `test_core.py` - rate limiter, DB, `run_command` retry/timeout/raw_filter/skip behavior, `skip_tool`, fail-soft module crash, cleanup, seed findings, Playwright fetch and enrichment.
- `test_e2e.py` - full `run_all.main` pipeline with shims, rerun cleanup, missing-tools skip behavior, CLI exit 2 cases, minimal target, report generator and empty DB.

## Local Contracts

- Tests never require network access or installed OSINT binaries. Playwright tests skip when Chromium is unavailable.
- `project_config(tools, shim_enabled=...)` must keep `profile_enrichment.enabled=False`, `smtp_verify.enabled=False`, `google_dorks.enabled=False`, `domain.use_google=False`, `reverse_image.enabled=False`, and rate 50 so the suite stays fast and deterministic.
- Shim outputs mirror the documented output formats the wrappers parse; a wrapper flag change requires a matching shim update.
- E2E asserts no plaintext secret (`SuperSecret123`, `AKIAIOSFODNN7EXAMPLE`) appears in DB, raw/JSON artifacts, logs, `summary.md`, or `report.md`.
- Use `.venv/bin/python` for pytest; system Python 3.15 breaks greenlet/Playwright.

## Work Guidance

- Prefer adding assertions to existing test modules over creating new ones.
- Keep fixture documents minimal (small valid PDF/DOCX) and served from `tmp_path/served_docs`.

## Verification

- `.venv/bin/python -m pytest -q`

## Child DOX Index

None.
