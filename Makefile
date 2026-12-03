# Sightline — cross-platform task runner.
# Windows users can use the .\scripts\*.ps1 equivalents instead.

PY ?= python
VENV ?= .venv
ifeq ($(OS),Windows_NT)
	PY_BIN := $(VENV)/Scripts/python.exe
else
	PY_BIN := $(VENV)/bin/python
endif

.PHONY: help setup seed run serve test eval audit providers clean docker

help:
	@echo "make setup      create venv, install deps, seed data"
	@echo "make run        seed + detect + triage (writes reports)"
	@echo "make serve      start the console on :8000"
	@echo "make test       run the test suite"
	@echo "make eval       score against the answer key"
	@echo "make audit      run the six code-security review agents"
	@echo "make providers  show model routing and health"
	@echo "make clean      remove venv, database and generated reports"
	@echo "make docker     build and run with Docker Compose"

setup:
	$(PY) -m venv $(VENV)
	$(PY_BIN) -m pip install --upgrade pip
	$(PY_BIN) -m pip install -r requirements.txt
	$(PY_BIN) -m app.cli seed

seed:
	$(PY_BIN) -m app.cli seed

run:
	$(PY_BIN) -m app.cli run

serve:
	$(PY_BIN) -m app.cli serve

test:
	$(PY_BIN) -m pytest

eval:
	$(PY_BIN) -m app.cli eval

audit:
	$(PY_BIN) -m app.cli audit

providers:
	$(PY_BIN) -m app.cli providers

clean:
	rm -rf $(VENV) data/sightline.db* data/soc.db* data/probe.db reports/* evidence/trace.jsonl .pytest_cache
	find . -name __pycache__ -type d -exec rm -rf {} + 2>/dev/null || true

docker:
	docker compose up --build
