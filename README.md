# osintology

Self-contained OSINT recon framework for a single target person. Linux (Kali/Parrot), Python 3.11+, CLI only. Wraps free open-source tools, normalizes everything into one SQLite database, and renders a Markdown dossier.

Use only against targets you are authorized to investigate and where your collection is lawful. Every data point carries a confidence score; scores are heuristics, not proof.

## Highlights

- 15 wrapped CLI tools: sherlock, maigret, holehe, h8mail, theHarvester, recon-ng, ghunt, mosint, emailrep, phoneinfoga, spiderfoot, exiftool, metagoofil, waybackpy, trufflehog, plus strings, curl and googlesearch-python.
- Async orchestrator with per-module fail-soft handling, global rate limit, one retry per failed command, and two phases (direct vectors first, then breach, documents, and reverse image on discovered artifacts).
- Playwright headless profile enrichment (bio, followers, join date, avatar, HTML snapshot).
- Secret redaction: breach passwords and trufflehog raw values are hashed before touching disk or the database.
- Offline test suite with local HTTP fixtures and CLI shims (no external binaries or network needed).
- CLI and Docker workflows, optional API keys that degrade gracefully when absent.

## Layout

```
config.yaml            optional settings, tool paths, API key placeholders
target.json            sample target
target.example.json    blank template
run_all.py             orchestrator (concurrent vectors, rate limit, retries, summary)
report_generator.py    results.sqlite -> report.md dossier
osint/                 core modules (config, runner, db, browser, search, ...)
osint/wrappers/        one module per recon vector
scripts/install_tools.sh   installs external CLI tools (Linux)
tests/                 pytest suite (local HTTP fixtures + fake CLI shims)
AGENTS.md              DOX documentation tree (per-folder contracts)
Makefile, Dockerfile, docker-compose.yml, requirements.txt, PLAN.md, LICENSE
```

## Install

```bash
make install          # .venv + pinned Python deps + Playwright Chromium
make install-tools    # external OSINT CLIs (Linux; idempotent, per-tool sections)
```

`make install-tools` installs `sherlock`, `maigret`, `holehe`, `h8mail`, `theHarvester`, `recon-ng`, `ghunt`, `mosint`, `emailrep`, `phoneinfoga`, `spiderfoot`, `exiftool`, `metagoofil`, `waybackpy`, `trufflehog` and `curl`/`strings`. If a tool is missing at run time its wrapper is recorded as `skipped` and the rest of the pipeline continues. Tool command names can be overridden under `tools:` in `config.yaml`.

Docker: `docker compose build` then `docker compose run --rm osintology --target target.json --config config.yaml` (`INSTALL_EXTRA_TOOLS=1` build arg adds the Go tools and GHunt).

## Configure

Edit `config.yaml` (optional) or export environment variables:

- `HIBP_API_KEY` - enables HIBP lookup in h8mail
- `HUNTER_API_KEY` - enables Hunter lookup in h8mail
- `SHODAN_API_KEY` - adds `sfp_shodan` to the SpiderFoot module plan (dropped when absent)
- `EMAILREP_API_KEY` - optional EmailRep API key
- `GITHUB_TOKEN` - reserved

Blank or placeholder keys skip the dependent tool gracefully. `h8mail` is skipped entirely unless at least one of HIBP/Hunter/EmailRep keys is present.

## Target

`target.json` keys, any may be `null` or omitted:

```json
{
  "full_name": "Ada Lovelace Example",
  "known_emails": ["ada.example@example.com"],
  "known_usernames": ["ada_example"],
  "known_phones": ["+14155550100"],
  "known_urls": ["https://example.com/"],
  "city": "London",
  "employer": "Analytical Engines Ltd",
  "dob": "1990-12-10"
}
```

## Run

```bash
make run                      # .venv/bin/python run_all.py --target target.json --config config.yaml
.venv/bin/python run_all.py --target target.json --config config.yaml
.venv/bin/python report_generator.py --db results.sqlite --out report.md
make clean                    # remove out/, logs/, results.sqlite, summary.md, report.md, avatars.txt
```

Each run cleans generated artifacts first (listed in `summary.md` under "Cleaned before run"). Exit codes: `0` completed (even with skipped/failed tools), `2` bad input/config/CLI args.

## Output

```
out/<vector>/<tool>.raw        verbatim stdout/stderr capture (secrets redacted where noted)
out/<vector>/<tool>.json       normalized tool output
out/<vector>/combined.json     merged vector result and status
out/username/html/*.html       Playwright HTML snapshots of matched profiles
out/sites/downloads/           files downloaded from known URLs for document parsing
out/documents/metagoofil/      documents pulled by metagoofil
logs/<module>.log              per-module logs (orchestrator, username, email, ...)
logs/orchestrator.log          run-level decisions
results.sqlite                 runs, tool_runs, findings
summary.md                     run summary, module/tool statuses, top findings
report.md                      final dossier
avatars.txt                    collected avatar URLs for reverse image search
```

Vectors: `username`, `email`, `phone`, `domain`, `google`, `sites` run in phase 1; `breach`, `documents`, `reverse_image` run in phase 2 (they consume phase-1 discoveries such as `avatars.txt` and downloaded documents). All are wrapped in per-module exception handling; a crash is logged and turns into a `failed` module status, never a non-zero exit.

## Handling of sensitive values

- h8mail passwords and trufflehog raw secrets are hashed/redacted in raw captures and `details_json`; the plaintext value is never written to artifacts or logs. Trufflehog raw lines are filtered through a redactor before they touch disk.
- Temporary h8mail config/native JSON files carrying secrets are deleted after parsing.
- SMTP verification only performs DNS lookups and SMTP `RCPT` probes when `smtp_verify.enabled` is true; disable it in `config.yaml` if outbound port 25 is not appropriate.

## Tests

```bash
make test     # .venv/bin/python -m pytest -q
```

Tests use a local HTTP server and executable Python CLI shims wired through `tools:` in a temporary `config.yaml`, so they run without external OSINT binaries or network access. One Playwright test fetches a local fixture page; it skips if Chromium cannot launch.

## Credits

- The `AGENTS.md` hierarchy follows the DOX framework by [Agent Zero](https://www.agent-zero.ai/) - [agent0ai/dox](https://github.com/agent0ai/dox), MIT License, Copyright (c) 2026 Agent Zero.
- All wrapped tools belong to their respective authors and keep their own licenses.

## License

MIT License. See [LICENSE](LICENSE).
