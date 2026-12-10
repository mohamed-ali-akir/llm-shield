# Architecture technique — LLM-Shield

## Vue d'ensemble

`LLM-Shield` est un pare-feu applicatif et banc de Red-Teaming pour applications LLM, conçu pour fonctionner en local sur CPU sans GPU ni dépendance cloud obligatoire.

```text
Client (SDK OpenAI / Ollama / UI React)
            │
            ▼
┌────────────────────────────────────────────────────────────────┐
│                  Middleware ASGI & Sécurité                    │
│  • MaxBodySizeMiddleware (413, Content-Length & chunked)       │
│  • SecurityMiddleware (Rate Limit IP borné, CSP/XFO, Req-ID)   │
│  • RBAC temps constant (hmac.compare_digest, Proxy vs Admin)   │
└───────────────────────────────┬────────────────────────────────┘
                                │
                                ▼
┌────────────────────────────────────────────────────────────────┐
│                    FirewallEngine (FastAPI)                    │
│  1. Limites structurelles & liste blanche modèles/rôles        │
│  2. PIIMasker réversible (IBAN mod97, Luhn, NIR mod97, PEM)    │
│  3. InjectionDetector hybride Noisy-OR (Heuristiques + ONNX)   │
│  4. Proxy asynchrone poolé (Mock / OpenAI / Ollama, SSE/NDJSON)│
│  5. SafeStreamProcessor O(1) + OutputGuard (n-grammes, Exfil)  │
│  6. AuditStore SQLite WAL (zéro PII brute, IP hachée salée)    │
└────────────────────────────────────────────────────────────────┘
```

## Composants clés

- **Politiques déclaratives (`config/policy.yaml`, `backend/llm_shield/policy.py`)** : validation stricte Pydantic v2, rechargement à chaud via `POST /api/v1/policy/reload`.
- **Détection PII & secrets (`backend/llm_shield/detectors/pii.py`)** : séparation stricte entre `_RawSpan` (interne) et `PIIMatch` (modèle public sans valeur brute), masquage déterministe par requête et réinjection réversible en sortie.
- **Détection de prompt injection (`backend/llm_shield/detectors/injection.py`, `scripts/train_classifier.py`)** : normalisation Unicode (NFKC, homoglyphes cyrilliques/grecs, zero-width, URL-decode, leetspeak, Base64), classifieur `TF-IDF + LogisticRegression` entraîné sur 668 exemples (bilingue FR/EN + `deepset/prompt-injections:train`), seuil calibré sur validation croisée 5-fold (`0.49`), exporté en ONNX avec parité numérique `< 1e-5` et vérification SHA-256 fail-closed au chargement. Fusion probabiliste **Noisy-OR pondérée**.
- **Protection de sortie & streaming (`backend/llm_shield/detectors/output_guard.py`, `firewall.py`)** : `SafeStreamProcessor` en complexité `O(1)` par chunk avec fenêtre glissante de 256 caractères, détection dynamique de fuite de prompt système par recouvrement de n-grammes et blocage de l'exfiltration par images Markdown.
- **Protection des appels d'outils (`backend/llm_shield/detectors/tool_guard.py`)** : `ToolCallGuard` exposé via `POST /api/v1/tools/inspect` (liste blanche d'outils + inspection PII/injection des arguments).
- **Observabilité & Audit (`backend/llm_shield/storage/audit.py`)** : SQLite en mode WAL avec connexion persistante, rétention bornée, requêtes agrégées SQL, IP client hachée avec sel (`client_ip_hash`), et métriques Prometheus (`GET /metrics`).
- **Frontend (`frontend/src/`)** : React + TypeScript strict + Tailwind v4 découpé en composants modulaires (`Header`, `PlaygroundTab`, `AuditTab`, `RedTeamTab`), buildé et servi par FastAPI dans un conteneur durci (`read_only`, `cap_drop: ALL`, `appuser`).
