SHELL := /bin/bash
PYTHON ?= $(shell command -v python3.11 || command -v python3)
VENV := .venv
VPY := $(VENV)/bin/python
TARGET ?= target.json
CONFIG ?= config.yaml

.PHONY: help install install-tools run clean test report

help:
	@echo "Targets:"
	@echo "  make install        Create $(VENV), install pinned Python deps + Playwright Chromium"
	@echo "  make install-tools  Install external OSINT CLI tools (Linux; see scripts/install_tools.sh)"
	@echo "  make run            Run full pipeline: TARGET=$(TARGET) CONFIG=$(CONFIG)"
	@echo "  make report         Regenerate report.md from results.sqlite"
	@echo "  make test           Run the test suite"
	@echo "  make clean          Remove out/, logs/, results.sqlite, summary.md, report.md, avatars.txt"

install:
	$(PYTHON) -m venv $(VENV)
	$(VPY) -m pip install --upgrade pip
	$(VPY) -m pip install -r requirements.txt
	$(VPY) -m playwright install chromium
	@echo "Python environment ready in $(VENV). Run 'make install-tools' to add external CLI tools."

install-tools:
	bash scripts/install_tools.sh

run:
	$(VPY) run_all.py --target $(TARGET) --config $(CONFIG)

report:
	$(VPY) report_generator.py --db results.sqlite --out report.md

test:
	$(VPY) -m pytest -q

clean:
	rm -rf out logs results.sqlite results.sqlite-wal results.sqlite-shm summary.md report.md avatars.txt .pytest_cache
