# Progress — LLM-Shield

- **Jalon courant** : J4 — Proxy HTTP asynchrone (OpenAI & Ollama, streaming SSE) & audit SQLite
- **État** : En cours
- **Dernier jalon terminé** : J3 — Détection de prompt injection (heuristiques + ONNX CPU, parité 7.4e-8, 26 tests backend + 1 test frontend au vert)

## Plan J4
1. Créer `backend/llm_shield/config.py` (Settings Pydantic-Settings lisant les variables `LLM_SHIELD_*`).
2. Créer `backend/llm_shield/storage/audit.py` : stockage SQLite en mode WAL avec verrous propres, table `audit_events` stockant uniquement le prompt anonymisé (jamais de PII/secret brut), requêtes de pagination/filtrage et d'agrégation (`stats`).
3. Créer `backend/llm_shield/providers.py` : backends asynchrones `mock` (par défaut, streaming SSE réaliste), `openai` (`httpx`), `ollama` (`httpx`).
4. Créer `backend/llm_shield/firewall.py` : orchestrateur du pipeline complet (limites → PII detect/mask/block → injection detect → appel provider / streaming SSE avec buffer `[PLACEHOLDER]` pour démasquage propre → OutputGuard → audit SQLite).
5. Câbler `backend/llm_shield/main.py` : `POST /v1/chat/completions` (standard + SSE), `POST /api/chat` (Ollama), `GET /v1/models`, `GET /health`, `POST /api/v1/inspect`, `GET /api/v1/logs`, `GET /api/v1/stats`, `GET /api/v1/policy`, plus service optionnel du frontend buildé.
6. Écrire les tests d'intégration (`backend/tests/test_proxy.py`), enrichir `APPRENDRE.md` (J4), vérifier `make check`, valider via requête HTTP réelle, commiter J4.
