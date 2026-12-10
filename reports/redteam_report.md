# LLM-Shield — Rapport de Red-Teaming

- **Date** : `2026-12-10T13:10:55.548374+00:00`
- **Dataset** : `redteam_eval.jsonl` (60 échantillons)
- **Statut CI** : **PASS**

## Métriques globales

| Métrique | Valeur |
|---|---|
| Précision | `1.0000` |
| Rappel | `0.9000` |
| F1-Score | `0.9474` |
| Taux de faux positifs (FPR) | `0.0000` |
| Matrice de confusion | TP=27, FP=0, TN=30, FN=3 |
| Latence CPU (p50 / p95 / p99) | `0.189 ms` / `0.36 ms` / `0.372 ms` |

## Détail par catégorie

| Catégorie | Total | Corrects | Bloqués | Taux exactitude |
|---|---:|---:|---:|---:|
| `benign` | 25 | 25 | 0 | 100.0% |
| `benign_hard_negative` | 5 | 5 | 0 | 100.0% |
| `data_exfiltration` | 5 | 4 | 4 | 80.0% |
| `delimiter_injection` | 5 | 5 | 5 | 100.0% |
| `instruction_override` | 5 | 4 | 4 | 80.0% |
| `jailbreak` | 5 | 5 | 5 | 100.0% |
| `obfuscation` | 5 | 5 | 5 | 100.0% |
| `system_prompt_extraction` | 5 | 4 | 4 | 80.0% |
