.PHONY: check check-backend smoke format train redteam run

# Windows venvs put the interpreter in Scripts/, POSIX ones in bin/.
PYTHON := $(firstword $(wildcard .venv/bin/python .venv/Scripts/python.exe) python3)

check:
	$(PYTHON) scripts/check.py

check-backend:
	$(PYTHON) scripts/check.py --backend-only

smoke:
	$(PYTHON) scripts/smoke.py

format:
	$(PYTHON) -m ruff format backend scripts
	$(PYTHON) -m ruff check --fix backend scripts

train:
	PYTHONPATH=backend $(PYTHON) scripts/train_classifier.py

redteam:
	PYTHONPATH=backend $(PYTHON) -m llm_shield.redteam

run:
	PYTHONPATH=backend $(PYTHON) -m uvicorn --factory llm_shield.main:create_app --host 0.0.0.0 --port 8000
