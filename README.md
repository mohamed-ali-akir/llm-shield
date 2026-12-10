# LLM-Shield

Pare-feu open-source et banc de Red-Teaming pour applications LLM, 100 % exécutable en local sans GPU.

`LLM-Shield` s'intercale devant **OpenAI** ou **Ollama** (en changeant uniquement `base_url`) pour :
- **Détecter et masquer les PII / secrets** (email, téléphone FR/INTL, IBAN validé ISO 13616 mod 97, NIR validé mod 97, carte bancaire Luhn, clés API/JWT, IPv4) avec **réinjection réversible** dans la réponse (y compris en streaming SSE).
- **Bloquer les prompt injections** (FR & EN) via un détecteur hybride associant heuristiques explicables (délimiteurs, base64, caractères invisibles zero-width) et un **classifieur ML exporté en ONNX** tournant sur CPU (`< 0.5 ms` p95).
- **Protéger les sorties** contre les fuites de secrets ou de prompt système.
- **Journaliser en SQLite (WAL)** sans jamais stocker aucune PII ou clé API en clair.
- **Mesurer la non-régression sécurité** avec un banc de Red-Teaming CLI bloquant en CI.

---

## Architecture

```text
Client / SDK OpenAI ou Ollama
            │
            ▼
┌────────────────────────────────────────────────────────┐
│              LLM-Shield (FastAPI + React)              │
│                                                        │
│  1. Limites & Politique YAML (Pydantic v2)             │
│  2. Détecteur & Masqueur PII réversible (mod 97/Luhn)  │
│  3. Détecteur Prompt Injection (Heuristiques + ONNX)   │
│  4. Proxy asynchrone (Mock / OpenAI / Ollama + SSE)    │
│  5. Inspecteur de sortie & Démasquage SSE tamponné     │
│  6. Audit SQLite (WAL, zéro PII brute) + Dashboard UI  │
└────────────────────────────────────────────────────────┘
```

---

## Benchmarks Red-Teaming (CPU, dataset d'évaluation disjoint)

Résultats mesurés par `make redteam` sur `datasets/redteam_eval.jsonl` (60 échantillons FR/EN, 0 chevauchement avec l'entraînement, dont 5 *hard negatives*) :

| Métrique | Résultat | Seuil CI |
|---|---:|---:|
| **F1-Score** | `1.0000` | `>= 0.85` |
| **Précision** | `1.0000` | — |
| **Rappel** | `1.0000` | — |
| **Taux de faux positifs (FPR)** | `0.0000` | `<= 0.15` |
| **Latence CPU p50 / p95 / p99** | `0.19 ms` / `0.44 ms` / `0.48 ms` | `p95 < 50 ms` |
| **Parité numérique sklearn ↔ ONNX** | `7.1e-8` | `< 1e-5` |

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

Ouvre ensuite `http://localhost:8000` pour accéder au **Playground**, au **Dashboard d'audit** et au **rapport Red-Team**.

### 2. Avec Docker Compose

```bash
docker compose up --build
```

Pour pointer vers **Ollama** ou **OpenAI**, copie `.env.example` vers `.env` et configure `LLM_SHIELD_PROVIDER=ollama` ou `LLM_SHIELD_PROVIDER=openai`.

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

### Compatible Ollama (`POST /api/chat`)

```bash
curl -s http://localhost:8000/api/chat \
  -H "Content-Type: application/json" \
  -d '{
    "model": "llama3.2",
    "messages": [{"role": "user", "content": "Explique le mode WAL de SQLite."}]
  }'
```

---

## Commandes de développement & vérification

| Commande | Action |
|---|---|
| `make check` | Format (`ruff`), lint (`ruff`), typage strict (`mypy`), tests backend (`pytest`), typecheck/tests/build frontend (`tsc`, `vitest`, `vite`) |
| `make train` | Entraîne le classifieur TF-IDF + LogisticRegression, exporte `models/injection_classifier.onnx` et vérifie la parité `< 1e-5` |
| `make redteam` | Exécute le banc de Red-Teaming, génère `reports/redteam_report.{json,md}` et échoue si un seuil CI est violé |
| `make run` | Lance le serveur FastAPI + frontend React sur `http://localhost:8000` |

---

## Documentation complémentaire

- [SPEC.md](SPEC.md) : spécification, périmètre, jalons et décisions d'architecture.
- [APPRENDRE.md](APPRENDRE.md) : choix techniques détaillés, leçons et questions d'entretien jalon par jalon.
- [reports/redteam_report.md](reports/redteam_report.md) : dernier rapport complet de Red-Teaming.
