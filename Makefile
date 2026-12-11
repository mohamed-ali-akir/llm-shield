.PHONY: check check-backend smoke format fetch-model dataset train evaluate redteam run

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

fetch-model:
	$(PYTHON) scripts/fetch_model.py

# Model pipeline (training venv .venv-train with torch CUDA, see docs/MODEL_CARD.md).
TRAIN_PYTHON := $(firstword $(wildcard .venv-train/bin/python .venv-train/Scripts/python.exe) python3)

dataset:
	$(TRAIN_PYTHON) scripts/build_dataset.py

train:
	$(TRAIN_PYTHON) scripts/train_e5.py
	$(TRAIN_PYTHON) scripts/export_onnx.py

evaluate:
	$(TRAIN_PYTHON) scripts/evaluate.py --device cuda

redteam:
	PYTHONPATH=backend $(PYTHON) -m llm_shield.redteam

run:
	PYTHONPATH=backend $(PYTHON) -m uvicorn --factory llm_shield.main:create_app --host 0.0.0.0 --port 8000
