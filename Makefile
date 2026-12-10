.PHONY: check check-backend check-frontend format train redteam run

PYTHON := .venv/bin/python
RUFF := .venv/bin/ruff
MYPY := .venv/bin/mypy
PYTEST := .venv/bin/pytest
UVICORN := .venv/bin/uvicorn

check: check-backend check-frontend

check-backend:
	$(RUFF) format --check backend scripts
	$(RUFF) check backend scripts
	$(MYPY) --config-file backend/pyproject.toml backend/llm_shield scripts
	PYTHONPATH=backend $(PYTEST) backend/tests -q --cov=llm_shield --cov-fail-under=85

check-frontend:
	npm --prefix frontend run typecheck
	npm --prefix frontend run test
	npm --prefix frontend run build

format:
	$(RUFF) format backend scripts
	$(RUFF) check --fix backend scripts

train:
	PYTHONPATH=backend $(PYTHON) scripts/train_classifier.py

redteam:
	PYTHONPATH=backend $(PYTHON) -m llm_shield.redteam

run:
	PYTHONPATH=backend $(UVICORN) --factory llm_shield.main:create_app --host 0.0.0.0 --port 8000
