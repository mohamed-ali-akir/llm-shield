# Progress — LLM-Shield

- **Jalon courant** : J2 — Détection & masquage PII réversible + politiques YAML
- **État** : En cours
- **Dernier jalon terminé** : J1 — Socle et outillage (hook pre-commit vérifié, `make check` au vert)

## Plan J2
1. Créer `config/policy.yaml` (politique déclarative complète) et `backend/llm_shield/policy.py` (modèles Pydantic v2 + chargement/validation + rechargement sûr).
2. Créer `backend/llm_shield/detectors/pii.py` : détecteurs Email, téléphone FR/INTL, IBAN (validation modulo 97), NIR (numéro sécu FR avec clé modulo 97), carte bancaire (Luhn), clés API / secrets (`sk-`, `ghp_`, `AKIA`, JWT), IPv4, résolution des chevauchements par priorité/longueur.
3. Créer `PIIMasker` (masquage réversible `[TYPE_N]` + démasquage propre + représentation sûre sans valeur brute dans les logs).
4. Écrire les tests unitaires complets (`backend/tests/test_policy.py` et `backend/tests/test_pii.py`) couvrant valides, faux positifs, chevauchements, entrées vides/invalides.
5. Enrichir `APPRENDRE.md` (section J2), vérifier `make check`, relire `git diff` avec `REVIEW.md`, commiter `J2: détection et masquage PII réversible + politiques YAML`.
