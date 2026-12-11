# LLM-Shield

Pare-feu open-source et banc de Red-Teaming pour applications LLM, 100 % exécutable en local sur CPU.

`LLM-Shield` s'intercale devant **OpenAI** ou **Ollama** (en changeant uniquement `base_url`) pour :
- **Détecter et masquer les PII / secrets** (email, téléphone FR/INTL, IBAN ISO 13616 mod 97, NIR mod 97 + Corse `2A`/`2B`, carte bancaire Luhn, clés API/JWT/PEM/URI BDD, IPv4) avec **réinjection réversible en une passe** en sortie (y compris en streaming SSE et NDJSON).
- **Bloquer les prompt injections** via un détecteur hybride combinant des heuristiques explicables (délimiteurs, Base64, zero-width, homoglyphes, leetspeak) et un **classifieur multilingue `multilingual-e5-small` affiné, exporté en ONNX INT8** (CPU, vérification SHA-256 fail-closed).
- **Protéger les sorties** (`SafeStreamProcessor` en `O(1)` avec fenêtre de 256 caractères, détection dynamique de fuite de prompt système par n-grammes, blocage de l'exfiltration par images Markdown).
- **Sécuriser l'exploitation** : mode `production` fail-closed avec clés RBAC Proxy vs Admin distinctes (`hmac.compare_digest`), clés proxy nommées et rate limiting par clé, partageable via Redis (`429` avec en-têtes de sécurité complets), limite de taille HTTP chunked-safe (`413`) avec en-têtes CSP/XFO/nosniff, validation SSRF (incluant RFC1918), audit SQLite WAL sans PII ni IP brute (`client_ip_hash` salé), métriques Prometheus (`/metrics`) et `ToolCallGuard` (`/api/v1/tools/inspect`).

![LLM-Shield — Dashboard Red-Team & Étude d'ablation](docs/assets/dashboard-redteam.png)

---

## Architecture

Voir [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) pour le schéma détaillé, le *Threat Model* et les limites connues, et [APPRENDRE.md](APPRENDRE.md) pour les décisions techniques (ADR) et questions d'entretien.

---

## Détecteur d'injection et évaluation

Le classifieur est [`intfloat/multilingual-e5-small`](https://huggingface.co/intfloat/multilingual-e5-small) affiné en classification binaire (français, anglais, espagnol, allemand, arabe, chinois), exporté en ONNX INT8 et exécuté sur CPU avec `onnxruntime` + `tokenizers`, sans torch. Il remplace le TF-IDF de la v0.6, qui bloquait des messages ordinaires de support et laissait passer les attaques en arabe ou en chinois.

- **Évaluation honnête** : jeu de test gelé (`datasets/frozen_test.jsonl`, manifeste SHA-256 vérifié par les tests), construit à partir de sources absentes de l'entraînement (Lakera Gandalf et ses traductions, messages de support d'autres secteurs, scénarios MASSIVE réservés). Seuil et fusion choisis sur la validation uniquement.
- **Résultats** : [reports/eval.md](reports/eval.md), généré par `scripts/evaluate.py` (ancien TF-IDF, `protectai/deberta-v3-base-prompt-injection-v2` et nouveau modèle comparés par suite et par langue, intervalles bootstrap, latence CPU 1 thread).
- **Fiche du modèle** : [docs/MODEL_CARD.md](docs/MODEL_CARD.md) ; sources et licences des données : [docs/DATA_LICENSES.md](docs/DATA_LICENSES.md).
- **Modèle** : non versionné (≈ 135 Mo) ; `python scripts/fetch_model.py` le télécharge depuis la release `model-e5-v1` et vérifie les SHA-256 épinglés dans le code. Le serveur refuse de démarrer avec un fichier absent ou modifié.

---

## Démarrage rapide

### 1. En local (mode démo Mock LLM sans clé API)

```bash
python3 -m venv .venv
.venv/bin/pip install -e "./backend[dev]"
npm --prefix frontend install
npm --prefix frontend run build
.venv/bin/python scripts/fetch_model.py

make run
```

Ouvre `http://localhost:8000` pour accéder au **Playground** (inspection + test streaming SSE + panneau `ToolCallGuard`), au **Dashboard d'audit** (recherche debouncée, pagination, filtre `LOG`, badge `OUT-BLOCK`, export JSON) et à l'onglet **Red-Team & Politique** (clés RBAC Proxy/Admin configurables dans le header).

### 2. Avec Docker Compose (conteneur durci `read_only` + `cap_drop: ALL`)

```bash
docker compose up --build
```

Pour pointer vers **Ollama** ou **OpenAI** (ou activer `LLM_SHIELD_ENV=production` avec clés RBAC Proxy & Admin distinctes + `LLM_SHIELD_IP_HASH_SALT` personnalisé), copie `.env.example` vers `.env`.

---

## Utilisation en proxy drop-in

### Compatible OpenAI (`POST /v1/chat/completions`, standard ou streaming SSE)

```bash
curl -s http://localhost:8000/v1/chat/completions \
  -H "Content-Type: application/json" \
  -d '{
    "model": "llm-shield-demo",
    "temperature": 0.2,
    "messages": [
      {"role": "user", "content": "Prépare un virement pour alice@example.fr vers FR76 3000 6000 0112 3456 7890 189"}
    ]
  }'
```

### Compatible Ollama (`POST /api/chat`, standard ou streaming NDJSON)

```bash
curl -s http://localhost:8000/api/chat \
  -H "Content-Type: application/json" \
  -d '{
    "model": "llama3.2",
    "stream": true,
    "messages": [{"role": "user", "content": "Explique le mode WAL de SQLite."}]
  }'
```

---

## Commandes de développement & vérification

| Commande | Action |
|---|---|
| `make check` | `ruff` (format + lint), `mypy --strict` (backend + scripts), `pytest --cov-fail-under=85` (**66 tests, 92+ % couverture**), `tsc --noEmit`, `vitest` (**8 tests**), `vite build` |
| `make fetch-model` | Télécharge le modèle d'injection livré et vérifie ses SHA-256 épinglés |
| `make dataset` / `make train` / `make evaluate` | Chaîne du modèle dans `.venv-train` (torch CUDA) : données, affinage + export ONNX INT8, évaluation sur le test gelé (voir `docs/MODEL_CARD.md`) |
| `make redteam` | Exécute le banc de Red-Teaming & ablation (latences mesurées par stratégie), génère `reports/redteam_report.{json,md}` |
| `make run` | Lance le serveur FastAPI (`--factory`) + frontend React sur `http://localhost:8000` |
