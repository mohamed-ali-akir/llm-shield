# LLM-Shield

## Objectif

Construire un pare-feu open-source et un banc de Red-Teaming pour applications LLM, 100 % exécutable en local sans GPU : un proxy HTTP compatible OpenAI et Ollama qui inspecte les entrées/sorties (masquage PII réversible, détection de prompt injection hybride heuristiques + classifieur ONNX CPU, prévention de fuites), journalise les décisions sans stocker de données sensibles en clair, et expose un dashboard + playground web.

## Utilisateurs et cas d'usage

- **Développeurs / équipes IA** : intercaler `LLM-Shield` devant OpenAI ou Ollama en changeant uniquement `base_url` pour protéger une application contre les prompt injections et les fuites PII/RGPD.
- **Équipes sécurité / ML** : exécuter le banc de Red-Teaming en CLI ou CI pour mesurer Précision, Rappel, F1, faux positifs et latence p95.
- **Recruteurs / évaluateurs** : lancer l'application en une commande (mode démo Mock LLM intégré sans clé API) et tester en direct les attaques et le masquage PII dans le playground web.

## Périmètre

### Inclus
- Proxy HTTP asynchrone FastAPI compatible OpenAI (`POST /v1/chat/completions`, standard et streaming SSE) et Ollama (`POST /api/chat`), avec backends `mock` (par défaut), `openai` et `ollama`.
- Détecteur et masqueur PII réversible (emails, téléphones FR/INTL, IBAN avec validation mod 97, NIR/numéro sécu FR, cartes bancaires Luhn, clés API/secrets, IPv4).
- Détecteur de prompt injection hybride : règles heuristiques explicables (FR/EN, normalisation Unicode, détection base64) + classifieur ML entraîné avec `scikit-learn` et exporté en **ONNX** (`onnxruntime` CPU).
- Inspecteur de sortie (détection de fuites de secrets / prompt système + démasquage PII contrôlé par politique).
- Politiques déclaratives YAML validées par Pydantic (`config/policy.yaml`).
- Journal d'audit SQLite garanti sans PII/secrets en clair + API de stats/logs/inspection.
- Banc de Red-Teaming CLI (`python -m llm_shield.redteam`) avec dataset d'évaluation séparé, métriques complètes et rapport JSON/Markdown.
- Interface web React + TypeScript + Tailwind (Playground interactif, Dashboard d'audit, vue Politique & Red-Team) buildée et servie par FastAPI.
- `Dockerfile` multi-stage, `docker-compose.yml`, workflow GitHub Actions CI, `README.md` et `APPRENDRE.md` (choix techniques, leçons et questions d'entretien, sans exercices à coder).

### Exclu
- Fine-tuning de LLM lourds nécessitant un GPU.
- Authentification multi-tenant / SSO / RBAC avancé (hors scope v1, API locale ou protégée par clé optionnelle).
- Déploiement cloud automatique en production et `git push` sans accord explicite de l'utilisateur.

## Contraintes techniques

- Backend : Python 3.12, FastAPI, Pydantic v2, `httpx`, `scikit-learn`, `skl2onnx`, `onnxruntime` (CPU), SQLite.
- Frontend : React 19 / TypeScript, Vite, Tailwind CSS, Vitest.
- Qualité : une seule commande `make check` enchaînant lint (`ruff`), typage (`mypy`), tests Python (`pytest`), lint/typecheck/tests/build frontend (`npm`).
- Sécurité : aucune PII ni aucun secret en clair dans les logs SQLite ou stdout ; `.env*` et `secrets/` ignorés par git ; hook `pre-commit` bloquant.
- Déterminisme : entraînement du classifieur ONNX reproductible (seed fixe) et dataset d'évaluation strictement séparé du dataset d'entraînement.

## Définition de « terminé » (critères vérifiables)

1. `make check` passe avec code retour 0 (lint, typecheck, tests backend & frontend, build frontend).
2. Le modèle ONNX est entraîné reproductiblement (`make train`) et l'inférence CPU via `onnxruntime` est vérifiée équivalente à `scikit-learn`.
3. Le banc de Red-Teaming (`make redteam`) atteint F1 >= 0.85 et latence p95 < 50 ms sur CPU, avec rapport généré.
4. Le proxy répond correctement en mode standard et streaming SSE sur `/v1/chat/completions` et `/api/chat`, bloque une prompt injection, masque/démasque une PII et n'enregistre aucune PII en clair dans SQLite.
5. Le Dashboard et le Playground web sont servis par FastAPI et validés visuellement dans le navigateur (captures à l'appui).
6. Le `Dockerfile` et le workflow CI sont prêts et cohérents ; `README.md` et `APPRENDRE.md` sont complets.

## Jalons

### [x] J1 — Socle et outillage
- Livrable : structure du projet, venv Python + dépendances, squelette FastAPI + React/Vite/Tailwind, `Makefile` (`make check`), `.agent/rules/projet.md`, `.githooks/pre-commit`, `.gitignore`, `.env.example`, `REVIEW.md`, `APPRENDRE.md` (section J1), dépôt GitHub privé `mohamed-ali-akir/llm-shield` créé (sans push).
- Critères vérifiables : `make check` passe à 0 ; casser un test fait échouer `make check` et bloque un commit via le hook `pre-commit` ; réparer permet le commit `J1: socle et outillage`.
- Commande de vérification : `make check`
- Dépend de : —

### [x] J2 — Détection & masquage PII réversible + politiques YAML
- Livrable : moteur de politiques YAML (`config/policy.yaml` + schéma Pydantic), détecteur PII (email, téléphone, IBAN mod97, NIR, carte Luhn, clés API, IPv4), masqueur/démasqueur réversible (`PIIMasker`), tests unitaires complets, section J2 dans `APPRENDRE.md`.
- Critères vérifiables : détection précise sans faux positifs sur numéros invalides (IBAN/Luhn), gestion des chevauchements, aller-retour `mask` -> `unmask` exact, `make check` au vert.
- Commande de vérification : `make check`
- Dépend de : J1
- Point sensible : gestion des données sensibles (ne jamais logger la valeur brute d'une PII), précision des regex/validations pour limiter les faux positifs.

### [x] J3 — Détection de prompt injection (heuristiques + ONNX CPU) & inspecteur de sortie
- Livrable : datasets bilingues FR/EN séparés (`train` vs `redteam_eval`), script d'entraînement & export ONNX (`scripts/train_classifier.py`, `make train`), détecteur hybride (heuristiques + `onnxruntime` CPU), inspecteur de sortie (`output_guard.py`), tests unitaires et vérification d'équivalence sklearn/ONNX, section J3 dans `APPRENDRE.md`.
- Critères vérifiables : `make train` génère `models/injection_classifier.onnx`, l'écart max de probabilité entre sklearn et ONNX est < 1e-5, les attaques FR/EN (override, extraction, jailbreak, base64) sont détectées et les prompts légitimes passent, `make check` au vert.
- Commande de vérification : `make train && make check`
- Dépend de : J2
- Point sensible : séparation stricte train/eval (zéro data leakage) et faux positifs sur prompts légitimes techniques.

### [ ] J4 — Proxy HTTP asynchrone (OpenAI & Ollama, streaming SSE) & audit SQLite
- Livrable : proxy FastAPI (`/v1/chat/completions`, `/api/chat`, `/v1/models`, `/health`), backends `mock` / `openai` / `ollama` avec streaming SSE, stockage d'audit SQLite anonymisé, API `/api/v1/inspect`, `/api/v1/logs`, `/api/v1/stats`, `/api/v1/policy`, tests d'intégration bout en bout, section J4 dans `APPRENDRE.md`.
- Critères vérifiables : requêtes normales et streaming SSE passent avec masquage/démasquage, injections bloquées avec réponse structurée, aucune PII en clair dans la base SQLite, `make check` au vert.
- Commande de vérification : `make check`
- Dépend de : J3
- Point sensible : streaming SSE (réinjection PII et contrôle de sortie sur flux fragmenté), concurrence SQLite, isolation des secrets.

### [ ] J5 — Banc de Red-Teaming CLI & métriques reproductibles
- Livrable : module `llm_shield.redteam` (`make redteam`), calcul matrice de confusion, Précision, Rappel, F1, taux de faux positifs, ventilation par catégorie, latences p50/p95/p99, export rapport JSON et Markdown (`reports/redteam_report.md`), tests de non-régression, section J5 dans `APPRENDRE.md`.
- Critères vérifiables : `make redteam` réussit avec F1 >= 0.85, faux positifs <= 15 %, latence p95 < 50 ms sur CPU ; rapport généré ; `make check` au vert.
- Commande de vérification : `make redteam && make check`
- Dépend de : J4

### [ ] J6 — Dashboard & Playground React, Docker, CI et clôture
- Livrable : interface React + TypeScript + Tailwind (Playground interactif avec scénarios, Dashboard d'audit avec stats/filtres, vue Politique & Red-Team), service statique intégré dans FastAPI, `Dockerfile` multi-stage, `docker-compose.yml`, `.github/workflows/ci.yml`, `README.md` complet, validation navigateur avec captures, section J6 dans `APPRENDRE.md`.
- Critères vérifiables : `make check` et `make redteam` au vert, parcours complet vérifié dans le navigateur sur le serveur lancé, `README.md` complet, `.agent/progress.md` supprimé.
- Commande de vérification : `make check && make redteam`
- Dépend de : J5

## Décisions prises (et pourquoi)

- **Python 3.12 + FastAPI + ONNX Runtime CPU** : choix par défaut validé par l'utilisateur ; écosystème IA natif, inférence déterministe sans GPU et forte lisibilité pour une alternance/poursuite d'études en IA.
- **React + TypeScript + Vite + Tailwind servis par FastAPI** : déploiement mono-conteneur simple en une commande.
- **Mode démo `mock` intégré par défaut** : permet à un recruteur de tester le proxy, le streaming SSE et le playground sans clé API ni Ollama, tout en supportant OpenAI et Ollama dès configuration.
- **Dépôt GitHub privé `mohamed-ali-akir/llm-shield`** : le jeton GitHub de la VM n'autorise pas la création directe de dépôt (`createRepository`) et la conversation n'est pas rattachée à un projet. Le dépôt git local est prêt sur `main` avec l'auteur `Mohamed-Ali Akir` ; la commande exacte de push sera fournie en clôture.
- **Mode apprentissage adapté (`APPRENDRE.md`)** : inclut les choix techniques, leçons et questions de test/entretien par jalon, sans tâche de code laissée à l'utilisateur (selon sa demande explicite).
- **Exécution séquentielle (sans parallélisme)** : choix par défaut validé par l'utilisateur.

## Écarts avec le prompt d'origine (et pourquoi)

- Aucun écart majeur : le prompt d'origine demandait de réaliser le projet `LLM-Shield` présenté précédemment, adapté avec les réponses de la phase 2 (dépôt privé + `APPRENDRE.md` sans exercice à coder).
