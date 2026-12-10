# Règles du projet LLM-Shield

## Commandes exactes

- Installer le backend : `python3 -m venv .venv && .venv/bin/pip install -e "./backend[dev]"`
- Installer le frontend : `npm --prefix frontend install`
- Vérification complète (obligatoire avant tout commit) : `make check`
- Entraîner et exporter le classifieur ONNX : `make train`
- Lancer le banc de Red-Teaming : `make redteam`
- Lancer le serveur en local : `make run` (sert API + frontend buildé sur `http://localhost:8000`)

## Conventions

- Python 3.12 strictement typé (`mypy --strict` sur `backend/llm_shield`), formaté et linté par `ruff`.
- Frontend TypeScript strict (`tsc --noEmit`), tests avec Vitest, build Vite servi par FastAPI.
- Tout commit passe par le hook `.githooks/pre-commit` qui exécute `make check`. Ne jamais contourner avec `--no-verify`.
- Toujours écrire les tests en même temps que le code ; pour un bug, écrire d'abord le test qui échoue.
- Ne jamais mentionner d'assistant IA dans les commits ou PR.

## Sécurité et secrets

- Ne jamais lire, afficher ni logger le contenu de `.env`, `.env.*` (hors `.env.example`) ou `secrets/`.
- Ne jamais enregistrer de PII brute (email, IBAN, NIR, carte bancaire, clé API) dans SQLite, les logs applicatifs ou les messages d'erreur HTTP.
- Toujours séparer strictement les datasets d'entraînement (`datasets/*_train.jsonl`) et d'évaluation (`datasets/redteam_eval.jsonl`).

## Pièges connus

- Sur `skl2onnx`, fixer explicitement `options={id(clf): {"zipmap": False}}` pour obtenir un tenseur numpy dense des probabilités au lieu d'une liste de dictionnaires.
- Garder `scikit-learn<1.8.0` tant que `skl2onnx` importe `PassiveAggressiveClassifier` (supprimé dans `scikit-learn 1.10`).
- Pour le streaming SSE, un jeton `[PII_1]` peut être découpé entre deux chunks : toujours tamponner les fragments commençant par `[` avant de flusher vers le client.
