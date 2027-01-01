# scripts - tool installation

## Purpose

Bootstrap external OSINT CLI tools on Linux (Kali/Parrot/Debian) for users who want the wrapped binaries available to the framework.

## Ownership

- `install_tools.sh` - idempotent, best-effort installer for OS packages, pip tools, Go tools, and GHunt; logs `FAILED:` for each failure and continues.

## Local Contracts

- Uses `PYTHON_BIN`, `GO_BIN`, `LOCAL_BIN` overrides; installs into `$HOME/.local/bin` and prepends it to `PATH` for the script run.
- Each tool install is independent; a single failure never aborts the script.
- Some tools (ghunt, spiderfoot, mosint) need manual login/API configuration after install.

## Work Guidance

- Keep the script safe to rerun: skip tools already on `PATH`.
- Do not add interactive prompts or GUI dependencies.

## Verification

- Static/editor check only: `bash -n scripts/install_tools.sh`. Real execution requires Linux with apt and network access and is not verified in CI.

## Child DOX Index

None.
