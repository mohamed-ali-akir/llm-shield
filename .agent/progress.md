# Progress — LLM-Shield

- **Jalon courant** : J6 — Dashboard & Playground React, Docker, CI et clôture
- **État** : En cours
- **Dernier jalon terminé** : J5 — Banc de Red-Teaming CLI (F1=0.9474, FPR=0.0000, p95=0.388 ms, 35 tests backend au vert)

## Plan J6
1. Construire le frontend React + TypeScript + Tailwind complet :
   - `frontend/src/api.ts` (types TypeScript + client fetch typé pour `/health`, `/api/v1/inspect`, `/api/v1/logs`, `/api/v1/stats`, `/api/v1/policy`, `/api/v1/redteam/latest`).
   - `frontend/src/App.tsx` avec 3 onglets soignés (thème sécurité/observabilité sombre, contrasté, lisible) :
     1. **Playground** : scénarios pré-remplis (légitime, PII IBAN+email+NIR, injection FR/EN, fuite clé API, délimiteur `</system>`), visualisation en direct de la décision, score hybride / heuristique / ONNX, entités PII détectées, prompt anonymisé envoyé au LLM, réponse finale démasquée, latence ms.
     2. **Audit & Stats** : KPIs (requêtes, bloquées, masquées, latence p95), barres de répartition par catégorie et par type PII, journal des événements filtrable par décision.
     3. **Politique & Red-Team** : affichage du rapport Red-Team (`F1`, `FPR`, matrice de confusion, latences p50/p95/p99, tableau par catégorie) et de la politique YAML active.
   - Tests Vitest complets (`frontend/src/App.test.tsx`).
2. Créer `Dockerfile` (multi-stage Node + Python), `docker-compose.yml`, `.github/workflows/ci.yml`.
3. Rédiger `README.md` complet et enrichir `APPRENDRE.md` (section J6).
4. Lancer `make check && make redteam`, démarrer le serveur FastAPI en local et valider visuellement l'application dans le navigateur intégré d'Antigravity.
5. Clôture Phase 8 : cocher J6 dans `SPEC.md`, supprimer `.agent/progress.md`, relire `.agent/rules/`, commiter J6.
