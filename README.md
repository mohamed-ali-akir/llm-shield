# LLM-Shield

Pare-feu open-source et banc de Red-Teaming pour applications LLM, 100 % exécutable en local sur CPU.

`LLM-Shield` s'intercale devant **OpenAI** ou **Ollama** (en changeant uniquement `base_url`) pour :
- **Détecter et masquer les PII / secrets** (email, téléphone FR/INTL, IBAN ISO 13616 mod 97, NIR mod 97 + Corse `2A`/`2B`, carte bancaire Luhn, clés API/JWT/PEM/URI BDD, IPv4) avec **réinjection réversible** en sortie (y compris en streaming SSE et NDJSON).
- **Bloquer les prompt injections** via un détecteur hybride **Noisy-OR** combinant normalisation anti-obfuscation (homoglyphes, zero-width, Base64, leetspeak, URL-decode), heuristiques FR/EN et un **classifieur ML exporté en ONNX** (`< 1 ms` p95 sur CPU, vérification SHA-256 fail-closed).
- **Protéger les sorties** (`SafeStreamProcessor` en `O(1)` avec fenêtre de 256 caractères, détection dynamique de fuite de prompt système par n-grammes, blocage de l'exfiltration par images Markdown).
- **Sécuriser l'exploitation** : mode `production` fail-closed, RBAC proxy vs admin (`hmac.compare_digest`), rate limiting IP borné (`429`), limite de taille HTTP chunked-safe (`413`), validation SSRF, audit SQLite WAL sans PII ni IP brute (`client_ip_hash`), métriques Prometheus (`/metrics`) et `ToolCallGuard` (`/api/v1/tools/inspect`).

---

## Architecture

Voir [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) pour le schéma détaillé et les choix d'implémentation, et [APPRENDRE.md](APPRENDRE.md) pour les décisions techniques (ADR) et questions d'entretien.

---

## Benchmarks Red-Teaming & Étude d'ablation (CPU)

Évaluation reproductible (`make redteam`) sur **176 échantillons held-out** combinant le benchmark public **[`deepset/prompt-injections:test`](https://huggingface.co/datasets/deepset/prompt-injections)** (116 échantillons réels multilingues EN/DE/ES) et la suite adversariale bilingue FR/EN `datasets/redteam_eval.jsonl` (60 échantillons dont 5 *hard negatives*). Entraînement sur **656 échantillons disjoints** (`deepset_train` + `prompt_injection_train`).

### Comparaison de 3 stratégies (ablation)

| Stratégie | Précision | Rappel | F1-Score | FPR | ROC-AUC | p95 CPU |
|---|---:|---:|---:|---:|---:|---:|
| Heuristiques seules | `1.0000` | `0.3333` | `0.5000` | `0.0000` | `0.6667` | `0.28 ms` |
| ONNX TF-IDF + RegLog seul | `0.9861` | `0.7889` | `0.8765` | `0.0116` | `0.9548` | `0.59 ms` |
| **Hybride Noisy-OR (Heuristiques + ONNX)** | **`0.9861`** | **`0.7889`** | **`0.8765`** | **`0.0116`** | **`0.9561`** | **`0.79 ms`** |

### Détail par suite d'évaluation

| Suite held-out | Échantillons | Précision | Rappel | F1 | FPR | ROC-AUC |
|---|---:|---:|---:|---:|---:|---:|
| `redteam_eval.jsonl` (FR/EN + hard negatives) | 60 | `0.9677` | `1.0000` | `0.9836` | `0.0333` | `1.0000` |
| `deepset/prompt-injections:test` (public EN/DE) | 116 | `1.0000` | `0.6833` | `0.8119` | `0.0000` | `0.9545` |

- **Parité numérique `scikit-learn` ↔ `onnxruntime` CPU** : `8.2e-8` (seuil bloquant `< 1e-5`).
- **Limites connues** : le rapport complet ([reports/redteam_report.md](reports/redteam_report.md)) inclut une analyse d'erreurs transparente montrant les faux négatifs restants sur les formulations courtes/multilingues (allemand, espagnol) et les compromis d'un modèle lexical TF-IDF par rapport à un encodeur sémantique lourd.

---

## Démarrage rapide

### 1. En local (mode démo Mock LLM sans clé API)

```bash
python3 -m venv .venv
.venv/bin/pip install -e "./backend[dev]"
npm --prefix frontend install
npm --prefix frontend run build

make run
```

Ouvre `http://localhost:8000` pour accéder au **Playground** (inspection + test streaming SSE), au **Dashboard d'audit** (recherche, pagination, export JSON) et à l'onglet **Red-Team & Politique**.

### 2. Avec Docker Compose (conteneur durci `read_only` + `cap_drop: ALL`)

```bash
docker compose up --build
```

Pour pointer vers **Ollama** ou **OpenAI** (ou activer `LLM_SHIELD_ENV=production` avec authentification RBAC obligatoire), copie `.env.example` vers `.env`.

---

## Utilisation en proxy drop-in

### Compatible OpenAI (`POST /v1/chat/completions`, standard ou streaming SSE)

```bash
curl -s http://localhost:8000/v1/chat/completions \
  -H "Content-Type: application/json" \
  -d '{
    "model": "llm-shield-demo",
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
| `make check` | `ruff` (format + lint), `mypy --strict`, `pytest` (53 tests), `tsc --noEmit`, `vitest` (5 tests), `vite build` |
| `make train` | Entraîne le classifieur sur 656 exemples, exporte `models/injection_classifier.onnx`, vérifie la parité `< 1e-5` et enregistre le SHA-256 |
| `make redteam` | Exécute le banc de Red-Teaming & ablation (bilingue + `deepset/prompt-injections:test`), génère `reports/redteam_report.{json,md}` |
| `make run` | Lance le serveur FastAPI + frontend React sur `http://localhost:8000` |
