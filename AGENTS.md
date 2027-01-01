# DOX framework

- DOX is highly performant AGENTS.md hierarchy installed here
- Agent must follow DOX instructions across any edits

## Core Contract

- AGENTS.md files are binding work contracts for their subtrees
- Work products, source materials, instructions, records, assets, and durable docs must stay understandable from the nearest applicable AGENTS.md plus every parent AGENTS.md above it

## Read Before Editing

1. Read the root AGENTS.md
2. Identify every file or folder you expect to touch
3. Walk from the repository root to each target path
4. Read every AGENTS.md found along each route
5. If a parent AGENTS.md lists a child AGENTS.md whose scope contains the path, read that child and continue from there
6. Use the nearest AGENTS.md as the local contract and parent docs for repo-wide rules
7. If docs conflict, the closer doc controls local work details, but no child doc may weaken DOX

Do not rely on memory. Re-read the applicable DOX chain in the current session before editing.

## Update After Editing

Every meaningful change requires a DOX pass before the task is done.

Update the closest owning AGENTS.md when a change affects:

- purpose, scope, ownership, or responsibilities
- durable structure, contracts, workflows, or operating rules
- required inputs, outputs, permissions, constraints, side effects, or artifacts
- user preferences about behavior, communication, process, organization, or quality
- AGENTS.md creation, deletion, move, rename, or index contents

Update parent docs when parent-level structure, ownership, workflow, or child index changes. Update child docs when parent changes alter local rules. Remove stale or contradictory text immediately. Small edits that do not change behavior or contracts may leave docs unchanged, but the DOX pass still must happen.

## Hierarchy

- Root AGENTS.md is the DOX rail: project-wide instructions, global preferences, durable workflow rules, and the top-level Child DOX Index
- Child AGENTS.md files own domain-specific instructions and their own Child DOX Index
- Each parent explains what its direct children cover and what stays owned by the parent
- The closer a doc is to the work, the more specific and practical it must be

## Child Doc Shape

- Create a child AGENTS.md when a folder becomes a durable boundary with its own purpose, rules, responsibilities, workflow, materials, or quality standards
- Work Guidance must reflect the current standards of the project or user instructions; if there are no specific standards or instructions yet, leave it empty
- Verification must reflect an existing check; if no verification framework exists yet, leave it empty and update it when one exists

Default section order:
- Purpose
- Ownership
- Local Contracts
- Work Guidance
- Verification
- Child DOX Index

## Style

- Keep docs concise, current, and operational
- Document stable contracts, not diary entries
- Put broad rules in parent docs and concrete details in child docs
- Prefer direct bullets with explicit names
- Do not duplicate rules across many files unless each scope needs a local version
- Delete stale notes instead of explaining history
- Trim obvious statements, repeated rules, misplaced detail, and warnings for risks that no longer exist

## Closeout

1. Re-check changed paths against the DOX chain
2. Update nearest owning docs and any affected parents or children
3. Refresh every affected Child DOX Index
4. Remove stale or contradictory text
5. Run existing verification when relevant
6. Report any docs intentionally left unchanged and why

## Project

- `osintology` is a self-contained OSINT recon framework for one target person, targeting Linux (Kali/Parrot), Python 3.11+, CLI only.
- Entry points: `run_all.py` (orchestrator: loads target/config, cleans generated outputs, runs phase-1 vectors `username`, `email`, `phone`, `domain`, `google`, `sites` and phase-2 vectors `breach`, `documents`, `reverse_image` concurrently with a global rate limit, writes `summary.md` and `results.sqlite`) and `report_generator.py` (`results.sqlite` -> `report.md` dossier).
- Artifacts: `out/<vector>/*.raw|*.json`, `logs/<module>.log`, `results.sqlite`, `summary.md`, `report.md`, `avatars.txt`. These are generated and git-ignored.
- `config.yaml` holds optional settings, tool command overrides, and blank/placeholder API keys; environment variables `HIBP_API_KEY`, `SHODAN_API_KEY`, `HUNTER_API_KEY`, `GITHUB_TOKEN`, `EMAILREP_API_KEY` override. Missing keys or binaries skip the dependent tool gracefully, never crash.
- Exit codes: `0` run completed (even with skipped/failed tools), `2` bad input/config/CLI args.
- Test stack: `.venv/bin/python -m pytest -q` (local HTTP fixtures + Python CLI shims); external OSINT binaries and Docker are not required for tests.
- Planning context lives in `PLAN.md`; user-facing usage in `README.md`.

## User Preferences

- No emojis in repository content or replies; use dashes, not em dashes.
- Fail soft everywhere: catch exceptions, log to `logs/<module>.log`, continue.
- Never write plaintext secrets or passwords to artifacts, DB, or logs.
- Verify claims with real command output before reporting completion.
- Never assume or copy a license; read the source before publishing derived data or models.

## Child DOX Index

- `osint/AGENTS.md` - shared runtime: config, target, rate limiter, subprocess runner, DB, confidence, browser, search, logging, utilities.
- `osint/wrappers/AGENTS.md` - one module per recon vector wrapping the external tools and emitting normalized JSON and findings.
- `tests/AGENTS.md` - offline pytest suite, local HTTP fixtures, CLI shims, E2E assertions.
- `scripts/AGENTS.md` - Linux installer for external OSINT CLI tools.
