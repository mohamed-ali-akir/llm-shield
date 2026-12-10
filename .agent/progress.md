# Progress — LLM-Shield

- **Jalon courant** : J5 — Banc de Red-Teaming CLI & métriques reproductibles
- **État** : En cours
- **Dernier jalon terminé** : J4 — Proxy HTTP asynchrone (OpenAI SSE & Ollama) & audit SQLite (33 tests backend + 1 test frontend au vert)

## Plan J5
1. Créer `backend/llm_shield/redteam.py` (module exécutable `python -m llm_shield.redteam`) :
   - Charge `datasets/redteam_eval.jsonl` et la politique active (`config/policy.yaml`) + modèle ONNX (`models/injection_classifier.onnx`).
   - Mesure TP, FP, TN, FN, Précision, Rappel, F1, taux de faux positifs, ventilation par catégorie, latences p50 / p95 / p99.
   - Exporte `reports/redteam_report.json` et `reports/redteam_report.md`.
   - Vérifie les seuils de non-régression (`min_f1=0.85`, `max_fpr=0.15`, `max_p95_ms=50.0`) et retourne un code de sortie non-nul si un seuil échoue.
2. Écrire `backend/tests/test_redteam.py` vérifiant le calcul des métriques, la génération des rapports et les seuils de non-régression.
3. Enrichir `APPRENDRE.md` (J5), lancer `make redteam && make check`, relire le diff et commiter J5.
