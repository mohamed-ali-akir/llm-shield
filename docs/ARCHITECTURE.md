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
│  • SecurityMiddleware (clés nommées, rate limit par clé)       │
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
- **Détection de prompt injection (`backend/llm_shield/detectors/injection.py`, `scripts/train_classifier.py`)** : prétraitement canonique unique `prepare_for_ml()` partagé entre entraînement et inférence (zéro train/serve skew : NFKC, homoglyphes cyrilliques/grecs, zero-width, URL-decode, recollement des lettres espacées avec préservation des frontières de mots, leetspeak sur tokens mixtes sans altérer les nombres purs, Base64), classifieur `TF-IDF + LogisticRegression` entraîné sur 668 exemples (bilingue FR/EN + `deepset/prompt-injections:train`), seuil calibré sur validation croisée 5-fold (`0.48`), exporté en ONNX avec parité numérique `< 1e-5` et vérification SHA-256 fail-closed au chargement. Fusion probabiliste **Noisy-OR pondérée**.
- **Protection de sortie & streaming (`backend/llm_shield/detectors/output_guard.py`, `firewall.py`)** : `SafeStreamProcessor` en complexité `O(1)` par chunk avec fenêtre glissante de 256 caractères, détection dynamique de fuite de prompt système par recouvrement de n-grammes et blocage de l'exfiltration par images Markdown.
- **Protection des appels d'outils (`backend/llm_shield/detectors/tool_guard.py`)** : `ToolCallGuard` exposé via `POST /api/v1/tools/inspect` (liste blanche d'outils + inspection PII/injection des arguments avec propagation des scores dans l'audit SQLite).
- **Observabilité & Audit (`backend/llm_shield/storage/audit.py`)** : SQLite en mode WAL avec connexion persistante, rétention bornée, requêtes agrégées SQL, IP client hachée avec sel (`client_ip_hash`), et métriques Prometheus (`GET /metrics`, `llm_shield/metrics.py`, voir `docs/EXPLOITATION.md`).
- **Frontend (`frontend/src/`)** : React + TypeScript strict + Tailwind v4 découpé en composants modulaires (`Header`, `PlaygroundTab`, `AuditTab`, `RedTeamTab`), buildé et servi par FastAPI dans un conteneur durci (`read_only`, `cap_drop: ALL`, `appuser`).

## Threat Model & Limites connues

- **SSRF & résolution DNS** : `_validate_upstream_url` bloque les schémas non autorisés, les identifiants intégrés dans l'URL, les plages interdites (`link-local` / `169.254.169.254`, y compris en IPv6 mappée `::ffff:169.254.169.254`) et les IP RFC1918 (tout en autorisant `localhost`/loopback pour Ollama local), mais n'effectue pas de résolution DNS ni de pinning d'IP contre le DNS rebinding (en production, restreindre l'egress réseau au niveau firewall/Kubernetes NetworkPolicy).
- **Reverse proxy & IP client** : le rate limiter et l'anonymisation IP lisent `request.client.host` sans faire confiance par défaut à `X-Forwarded-For` (pour éviter le spoofing) ; derrière un reverse proxy (Nginx/Traefik), activer `--proxy-headers` uniquement pour les proxies de confiance.
- **Limites lexicales du modèle TF-IDF** : le classifieur CPU ONNX est ultra-rapide (`< 1 ms` p95) et très précis (`95,4 %`), mais reste un modèle lexical ; les attaques purement sémantiques ou multilingues rares (`deepset:test`, rappel `75,0 %`) bénéficieraient en production d'un second étage optionnel basé sur un petit Transformer quantifié INT8 (ex. DeBERTa/ModernBERT ONNX).
- **Rôle de la couche hybride Noisy-OR** : sur le jeu held-out, l'ONNX seul et l'Hybride Noisy-OR obtiennent un F1 identique (`0.8973`) et un ROC-AUC très proche (`0.9596` vs `0.9599`) ; la couche heuristique reste conservée pour trois raisons opérationnelles : explicabilité immédiate des règles déclenchées (`matched_rules`), blocage déterministe d'attaques hors distribution (délimiteurs, Base64, zero-width) et mode dégradé fonctionnel si le modèle ONNX est absent.

