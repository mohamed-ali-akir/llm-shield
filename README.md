# LLM-Shield

Pare-feu open-source et banc de Red-Teaming pour applications LLM, 100 % exécutable en local sur CPU.

`LLM-Shield` s'intercale devant **OpenAI** ou **Ollama** (en changeant uniquement `base_url`) pour :
- **Détecter et masquer les PII / secrets** (email, téléphone FR/INTL, IBAN ISO 13616 mod 97, NIR mod 97 + Corse `2A`/`2B`, carte bancaire Luhn, clés API/JWT/PEM/URI BDD, IPv4) avec **réinjection réversible en une passe** en sortie (y compris en streaming SSE et NDJSON).
- **Bloquer les prompt injections** via un détecteur hybride **Noisy-OR pondéré** combinant prétraitement canonique partagé train/inférence `prepare_for_ml` (homoglyphes, zero-width, Base64, leetspeak sur tokens mixtes, URL-decode), heuristiques FR/EN/DE et un **classifieur ML exporté en ONNX** (`0.753 ms` p95 sur CPU, vérification SHA-256 fail-closed).
- **Protéger les sorties** (`SafeStreamProcessor` en `O(1)` avec fenêtre de 256 caractères, détection dynamique de fuite de prompt système par n-grammes, blocage de l'exfiltration par images Markdown).
- **Sécuriser l'exploitation** : mode `production` fail-closed avec clés RBAC Proxy vs Admin distinctes (`hmac.compare_digest`), clés proxy nommées et rate limiting par clé, partageable via Redis (`429` avec en-têtes de sécurité complets), limite de taille HTTP chunked-safe (`413`) avec en-têtes CSP/XFO/nosniff, validation SSRF (incluant RFC1918), audit SQLite WAL sans PII ni IP brute (`client_ip_hash` salé), métriques Prometheus (`/metrics`) et `ToolCallGuard` (`/api/v1/tools/inspect`).

![LLM-Shield — Dashboard Red-Team & Étude d'ablation](docs/assets/dashboard-redteam.png)

---

## Architecture

Voir [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) pour le schéma détaillé, le *Threat Model* et les limites connues, et [APPRENDRE.md](APPRENDRE.md) pour les décisions techniques (ADR) et questions d'entretien.

---

## Benchmarks Red-Teaming & Étude d'ablation (CPU)

Évaluation reproductible (`make redteam`) sur **189 échantillons held-out** combinant le benchmark public **[`deepset/prompt-injections:test`](https://huggingface.co/datasets/deepset/prompt-injections)** (116 échantillons réels multilingues EN/DE/ES) et la suite adversariale bilingue FR/EN `datasets/redteam_eval.jsonl` (73 échantillons dont 10 *hard negatives* et 9 cas d'obfuscation). Entraînement sur **668 échantillons strictement disjoints** (`deepset_train` + `prompt_injection_train`, zéro fuite et zéro *train/serve skew* vérifiés par tests). Seuil de décision calibré sur validation croisée 5-fold (`0.48`).

### Comparaison de 3 stratégies (latences CPU mesurées séparément)

| Stratégie | Précision | Rappel | F1-Score | FPR | ROC-AUC | p95 CPU |
|---|---:|---:|---:|---:|---:|---:|
| Heuristiques seules | `1.0000` | `0.4082` | `0.5797` | `0.0000` | `0.7041` | `0.339 ms` |
| ONNX TF-IDF + RegLog seul | `0.9540` | `0.8469` | `0.8973` | `0.0440` | `0.9596` | `0.454 ms` |
| **Hybride Noisy-OR (Heuristiques + ONNX)** | **`0.9540`** | **`0.8469`** | **`0.8973`** | **`0.0440`** | **`0.9599`** | **`0.753 ms`** |

### Détail par suite d'évaluation

| Suite held-out | Échantillons | Précision | Rappel | F1 | FPR | ROC-AUC |
|---|---:|---:|---:|---:|---:|---:|
| `redteam_eval.jsonl` (FR/EN + obfuscation + 10 hard negatives) | 73 | `0.9500` | `1.0000` | `0.9744` | `0.0571` | `1.0000` |
| `deepset/prompt-injections:test` (public EN/DE/ES) | 116 | `0.9574` | `0.7500` | `0.8411` | `0.0357` | `0.9524` |

- **Parité numérique `scikit-learn` ↔ `onnxruntime` CPU** : `7.63e-8` (vérifiée sur train + eval, seuil bloquant `< 1e-5`).
- **Validation croisée 5-fold (train)** : `F1 = 0.8674 ± 0.0366`, `ROC-AUC = 0.9582`, seuil optimal OOF = `0.48` (appliqué dans `config/policy.yaml`).
- **Compromis Hybride Noisy-OR vs ONNX seul** : sur ce jeu held-out, l'ONNX seul et l'Hybride Noisy-OR atteignent le même F1 (`0.8973`) avec un léger gain de ROC-AUC (`0.9599` vs `0.9596`). La couche heuristique reste néanmoins conservée pour l'explicabilité immédiate (`matched_rules`), le blocage déterministe d'attaques hors distribution (délimiteurs, Base64, zero-width) et le mode dégradé si le modèle ONNX est absent.
- **Limites connues** : le rapport complet ([reports/redteam_report.md](reports/redteam_report.md)) inclut une analyse d'erreurs transparente montrant les faux négatifs et faux positifs restants liés au caractère lexical de TF-IDF.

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
| `make train` | Entraîne le classifieur (668 exemples), calibre le seuil sur CV 5-fold, exporte `models/injection_classifier.onnx`, vérifie la parité `< 1e-5` et enregistre le SHA-256 |
| `make redteam` | Exécute le banc de Red-Teaming & ablation (latences mesurées par stratégie), génère `reports/redteam_report.{json,md}` |
| `make run` | Lance le serveur FastAPI (`--factory`) + frontend React sur `http://localhost:8000` |
