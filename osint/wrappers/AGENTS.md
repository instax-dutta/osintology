# osint/wrappers - recon vectors

## Purpose

One module per recon vector. Each `async def run(ctx)` shells out to its external tools through `ReconContext`, writes `out/<vector>/*.raw` and `*.json`, records findings via `ctx.add_finding`, and returns a combined result dict.

## Ownership

- `username.py` - sherlock + maigret, hit merging, confidence scoring, Playwright/HTTP profile enrichment, HTML snapshots under `out/username/html/`, avatar collection.
- `email.py` - holehe, h8mail (HIBP/Hunter via temp config deleted after parse), emailrep CLI, SMTP-to-MX verifier fallback.
- `phone.py` - phoneinfoga scan plus googlesearch-python dorks.
- `domain.py` - theHarvester, recon-ng, candidate domain inference from name/employer; writes `out/domain/domains.json` consumed by later vectors.
- `google.py` - ghunt email mode.
- `sites.py` - per known URL: exiftool, strings (filtered raw), curl headers, waybackpy, trufflehog (redacted raw), file downloads under `out/sites/downloads/`.
- `breach.py` - h8mail artifact sharing from email vector, mosint, spiderfoot curated module subset; drops `sfp_shodan` without a Shodan key.
- `documents.py` - metagoofil per discovered domain plus pdfplumber/python-docx parsing of downloaded and site-fetched documents; regex extraction of emails, phones, names.
- `reverse_image.py` - writes `avatars.txt` and runs Playwright reverse image engines.

## Local Contracts

- Vector status rollup: `ok` if any tool succeeded, `skipped` if every tool was skipped, else `failed`; modules with no applicable input return `skipped` with a reason and still write `combined.json`.
- Artifacts: every shelled-out tool gets `out/<vector>/<tool>.json`; raw stdout goes to `out/<vector>/<tool>.raw`.
- Findings carry `vector`, `source_tool`, `kind`, `value`, `url`, `confidence`, `confidence_reason`, `details`. Never store plaintext passwords or secrets; h8mail and trufflehog emit redacted/hashed forms only.
- Phase-2 vectors depend on phase-1 artifacts: `breach` reads `out/email/h8mail.*` and `out/domain/domains.json`; `documents` reads `out/domain/domains.json` and `out/sites/downloads.json`; `reverse_image` reads `avatars.txt`.
- Playwright profile enrichment falls back to plain HTTP when `profile_enrichment.fallback_http` is true and browser launch fails.

## Work Guidance

- Parse tool output defensively: locate JSON with `extract_json`/`parse_json_lines`; tolerate unknown fields and multiple historical CLI output shapes.
- Keep tool command lines aligned with the shims in `tests/conftest.py`; update both together when a wrapper's flags change.
- Use stable ordering for lists written to artifacts (sorted or discovery order) so reruns are deterministic.

## Verification

- `.venv/bin/python -m pytest -q tests/test_parsers.py tests/test_e2e.py`

## Child DOX Index

None.
