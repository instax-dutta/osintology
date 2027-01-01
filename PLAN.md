# OSINT Recon Framework - Module Plan

Target input is `target.json` with nullable `full_name`, `known_emails`, `known_usernames`, `known_phones`, `known_urls`, `city`, `employer`, `dob`. Lists accept either a JSON array or a single string. Everything below is CLI-only and runs from `.venv/bin/python` or Docker.

| Vector (`out/<vector>/`) | Tools / libraries | Raw artifact | Normalized JSON artifact | Findings written to `results.sqlite` |
|---|---|---|---|---|
| `username` | `sherlock`, `maigret`, Playwright (headless Chromium), optional HTTP fallback | `sherlock.raw`, `maigret.raw` | `sherlock.json`, `maigret.json`, `combined.json` | High-confidence `account` hits, enriched bio/followers/join date/avatar, `avatar` URLs; HTML snapshots in `out/username/html/`; root `avatars.txt` |
| `email` | `holehe`, `h8mail` (HIBP/EmailRep/Hunter keys from `config.yaml`), `emailrep` CLI, custom SMTP-to-MX verifier (`dnspython` + `smtplib`-free socket SMTP) | `holehe.raw`, `h8mail.raw`, `emailrep.raw` | `holehe.json`, `h8mail.json`, `emailrep.json`, `smtp_verify.json` | `email_registration`, `email_reputation`, `breach`, `email_verification` |
| `phone` | `phoneinfoga scan`, `googlesearch-python` dorks for the quoted number and site-restricted query | `phoneinfoga.raw`, `google_dorks.raw` | `phoneinfoga.json`, `google_dorks.json` | `phone_info`, `phone_dork` |
| `domain` | `theHarvester` across `google,bing,duckduckgo` for name+employer domain candidates, optional `recon-ng` resource script | `theHarvester.raw`, `recon-ng.raw` | `theHarvester.json`, `recon-ng.json` | `harvested_email`, `domain` |
| `google` | `ghunt email <email> --json ...` | `ghunt.raw` | `ghunt.json` | `google_account` |
| `sites` | Python download, `exiftool -a -G1 -s`, `strings` piped through Python equivalent of `grep -iE 'author|email|user|@'`, `curl -s -L -I -A <spoofed UA>`, `waybackpy`, `trufflehog filesystem` | `exiftool.raw`, `strings.raw`, `curl_headers.raw`, `waybackpy.raw`, `trufflehog.raw` | matching `.json` files + `downloads/manifest.json` | `url_metadata`, `string_indicator`, `extracted_email`, `http_header`, `archive`, `secret` |
| `breach` | `mosint` (v4 `scan --json`, falls back to v3), `spiderfoot` CLI with curated modules (`sfp_accounts,sfp_social,sfp_whois,sfp_dnsresolve,sfp_shodan,sfp_email`), shared `h8mail` output from `email` | `mosint.raw`, `spiderfoot.raw`, copied `h8mail.raw` | `mosint.json`, `spiderfoot.json`, copied `h8mail.json` | `email_intel`, `spiderfoot_event`; h8mail findings are already in `email` vector |
| `documents` | `metagoofil` on discovered domains, then `pdfplumber` (PDF) and `python-docx` (DOCX) with regex extraction for emails/phones/names; also parses downloaded docs from `sites` | `metagoofil.raw` | `metagoofil.json`, `documents.json` | `document`, `document_entity` |
| `reverse_image` | Playwright headless Chromium against Google Lens and Yandex image-search URLs built from `avatars.txt` | `google_lens.raw`, `yandex.raw` | `google_lens.json`, `yandex.json` | `reverse_image_match` (low confidence, unverified similarity) |

## Execution and data flow

1. `run_all.py` loads `target.json` and `config.yaml`, resets per-run artifacts, creates `results.sqlite`, and records user-supplied inputs as confidence `0.99` findings.
2. Phase 1 runs concurrently: `username`, `email`, `phone`, `domain`, `google`, `sites`.
3. Phase 2 runs concurrently: `breach` (reuses h8mail), `documents` (uses discovered domains and site downloads), `reverse_image` (uses `avatars.txt`).
4. Every external operation goes through one global async rate limiter and one retry on failure. Each tool wrapper shells out, captures stdout to `out/<vector>/<tool>.raw`, writes normalized JSON, and logs failures to `logs/<vector>.log`. Missing binaries, missing keys, missing optional libraries, and network blocks are skipped or failed soft.
5. At the end `summary.md` is written, then `report_generator.py` turns `results.sqlite` into `report.md` with identity summary, accounts, emails, phones, breaches, documents, timeline, confidence for every data point, and a coverage/gaps table.

## Output layout

```
./out/<vector>/*.raw
./out/<vector>/*.json
./out/<vector>/html/*.html          # profile/reverse-image snapshots
./out/<vector>/downloads/*          # site files
./logs/<vector>.log
./results.sqlite
./summary.md
./report.md
./avatars.txt
```

## Confidence rubric (examples)

- `0.99` user-supplied input.
- `0.90-0.98` corroborated across independent sources or authoritative API output.
- `0.65-0.89` single-tool signal, profile enrichment, SMTP-verified mailbox status.
- `0.40-0.64` heuristic extraction, catch-all mailbox, search-engine hit, unverified secret.
- `<0.40` unverified visual similarity or weak string match. Every finding stores its numeric score and a one-line reason.

## Operational notes

- `config.yaml` keys are empty placeholders and can be overridden by env vars (`HIBP_API_KEY`, `SHODAN_API_KEY`, `HUNTER_API_KEY`, `GITHUB_TOKEN`, `EMAILREP_API_KEY`). Placeholder values are ignored.
- `ghunt` needs a one-time `ghunt login`; `emailrep` needs `emailrep setup -k <key>` only for authenticated quota. Missing auth fails soft.
- Run only against people and systems you are authorized to investigate. Raw artifacts can contain secrets or personal data; protect `out/`, `logs/`, and `results.sqlite`.
