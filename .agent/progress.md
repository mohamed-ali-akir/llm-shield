# Progress — LLM-Shield

- **Jalon courant** : J3 — Détection de prompt injection (heuristiques + ONNX CPU) & inspecteur de sortie
- **État** : En cours
- **Dernier jalon terminé** : J2 — Détection & masquage PII réversible + politiques YAML (16 tests backend + 1 test frontend au vert)

## Plan J3
1. Créer deux datasets bilingues FR/EN strictement disjoints : `datasets/prompt_injection_train.jsonl` (entraînement) et `datasets/redteam_eval.jsonl` (évaluation Red-Team, 0 doublon avec train).
2. Créer `scripts/train_classifier.py` : entraîne `TfidfVectorizer + LogisticRegression`, exporte en ONNX (`models/injection_classifier.onnx`) avec `zipmap=False`, vérifie l'équivalence exacte sklearn vs `onnxruntime` (< 1e-5).
3. Créer `backend/llm_shield/detectors/injection.py` : détecteur hybride combinant heuristiques explicables (patterns FR/EN, normalisation Unicode/homoglyphes, détection base64) et inférence ONNX CPU + mesure latence ms.
4. Créer `backend/llm_shield/detectors/output_guard.py` : inspection des réponses LLM (fuites de secrets/API keys, fuites de marqueurs de prompt système, PII non autorisées).
5. Écrire les tests unitaires (`test_injection.py`, `test_output_guard.py`), enrichir `APPRENDRE.md` (J3), lancer `make train && make check`, relire le diff et commiter J3.
