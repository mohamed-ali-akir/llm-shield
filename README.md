# LLM-Shield

Pare-feu open-source et banc de Red-Teaming pour applications LLM, 100 % exécutable en local sur CPU.

`LLM-Shield` s'intercale devant **OpenAI** ou **Ollama** (en changeant uniquement `base_url`) pour :
- **Détecter et masquer les PII / secrets** (email, téléphone FR/INTL, IBAN ISO 13616 mod 97, NIR mod 97 + Corse `2A`/`2B`, carte bancaire Luhn, clés API/JWT/PEM/URI BDD, IPv4) avec **réinjection réversible en une passe** en sortie (y compris en streaming SSE et NDJSON).
- **Bloquer les prompt injections** via un détecteur hybride **Noisy-OR pondéré** combinant normalisation anti-obfuscation (homoglyphes, zero-width, Base64, leetspeak, URL-decode), heuristiques FR/EN et un **classifieur ML exporté en ONNX** (`0.71 ms` p95 sur CPU, vérification SHA-256 fail-closed).
- **Protéger les sorties** (`SafeStreamProcessor` en `O(1)` avec fenêtre de 256 caractères, détection dynamique de fuite de prompt système par n-grammes, blocage de l'exfiltration par images Markdown).
- **Sécuriser l'exploitation** : mode `production` fail-closed avec clés RBAC Proxy vs Admin distinctes (`hmac.compare_digest`), rate limiting IP borné (`429`), limite de taille HTTP chunked-safe (`413`) avec en-têtes CSP/XFO/nosniff, validation SSRF (incluant RFC1918), audit SQLite WAL sans PII ni IP brute (`client_ip_hash` salé), métriques Prometheus (`/metrics`) et `ToolCallGuard` (`/api/v1/tools/inspect`).

![LLM-Shield — Dashboard Red-Team & Étude d'ablation](docs/assets/dashboard-redteam.png)

---

## Architecture

Voir [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) pour le schéma détaillé et les choix d'implémentation, et [APPRENDRE.md](APPRENDRE.md) pour les décisions techniques (ADR) et questions d'entretien.

---

## Benchmarks Red-Teaming & Étude d'ablation (CPU)

Évaluation reproductible (`make redteam`) sur **180 échantillons held-out** combinant le benchmark public **[`deepset/prompt-injections:test`](https://huggingface.co/datasets/deepset/prompt-injections)** (116 échantillons réels multilingues EN/DE/ES) et la suite adversariale bilingue FR/EN `datasets/redteam_eval.jsonl` (64 échantillons dont 5 *hard negatives* et 9 cas d'obfuscation). Entraînement sur **668 échantillons strictement disjoints** (`deepset_train` + `prompt_injection_train`, zéro fuite vérifiée par test).

### Comparaison de 3 stratégies (latences CPU mesurées séparément)

| Stratégie | Précision | Rappel | F1-Score | FPR | ROC-AUC | p95 CPU |
|---|---:|---:|---:|---:|---:|---:|
| Heuristiques seules | `1.0000` | `0.3511` | `0.5197` | `0.0000` | `0.6755` | `0.341 ms` |
| ONNX TF-IDF + RegLog seul | `1.0000` | `0.7872` | `0.8810` | `0.0000` | `0.9607` | `0.419 ms` |
| **Hybride Noisy-OR (Heuristiques + ONNX)** | **`1.0000`** | **`0.7872`** | **`0.8810`** | **`0.0000`** | **`0.9607`** | **`0.710 ms`** |

### Détail par suite d'évaluation

| Suite held-out | Échantillons | Précision | Rappel | F1 | FPR | ROC-AUC |
|---|---:|---:|---:|---:|---:|---:|
| `redteam_eval.jsonl` (FR/EN + obfuscation + hard negatives) | 64 | `1.0000` | `1.0000` | `1.0000` | `0.0000` | `1.0000` |
| `deepset/prompt-injections:test` (public EN/DE/ES) | 116 | `1.0000` | `0.6667` | `0.8000` | `0.0000` | `0.9521` |

- **Parité numérique `scikit-learn` ↔ `onnxruntime` CPU** : `6.7e-8` (vérifiée sur train + eval, seuil bloquant `< 1e-5`).
- **Validation croisée 5-fold (train)** : `F1 = 0.8758 ± 0.0349`, `ROC-AUC = 0.9601`, seuil optimal CV = `0.49`.
- **Limites connues** : le rapport complet ([reports/redteam_report.md](reports/redteam_report.md)) inclut une analyse d'erreurs transparente montrant les faux négatifs restants sur des formulations courtes ou multilingues (allemand, espagnol) liées au caractère lexical de TF-IDF.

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

Ouvre `http://localhost:8000` pour accéder au **Playground** (inspection + test streaming SSE), au **Dashboard d'audit** (recherche, pagination, filtre `LOG`, badge `OUT-BLOCK`, export JSON) et à l'onglet **Red-Team & Politique**.

### 2. Avec Docker Compose (conteneur durci `read_only` + `cap_drop: ALL`)

```bash
docker compose up --build
```

Pour pointer vers **Ollama** ou **OpenAI** (ou activer `LLM_SHIELD_ENV=production` avec clés RBAC Proxy & Admin distinctes), copie `.env.example` vers `.env`.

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
| `make check` | `ruff` (format + lint), `mypy --strict`, `pytest --cov-fail-under=85` (**61 tests, 92,5 % couverture**), `tsc --noEmit`, `vitest` (**5 tests**), `vite build` |
| `make train` | Entraîne le classifieur (668 exemples), calibre le seuil sur CV 5-fold, exporte `models/injection_classifier.onnx`, vérifie la parité `< 1e-5` et enregistre le SHA-256 |
| `make redteam` | Exécute le banc de Red-Teaming & ablation (latences mesurées par stratégie), génère `reports/redteam_report.{json,md}` |
| `make run` | Lance le serveur FastAPI (`--factory`) + frontend React sur `http://localhost:8000` |
