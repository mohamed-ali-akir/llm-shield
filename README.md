# LLM-Shield

Pare-feu pour applications LLM, installé chez vous et exécuté sur CPU. Il se place devant votre fournisseur (OpenAI, Azure OpenAI, Ollama ou toute API compatible OpenAI) : votre application change seulement son `base_url` et sa clé.

Pour chaque requête, LLM-Shield :

- **masque les données personnelles et les secrets** avant l'envoi au modèle (e-mail, y compris obscurci, téléphone, IBAN avec clé mod 97, carte bancaire Luhn, NIR, passeport français, adresse postale française, date de naissance, noms introduits par une civilité ou une formule de présentation, clés d'API, JWT, `password=…`), puis les restaure dans la réponse, aussi en streaming ;
- **bloque les injections de prompt** dans les messages utilisateur, les résultats d'outils et l'historique, avec des règles explicables et un classifieur multilingue (`multilingual-e5-small` affiné, ONNX, SHA-256 vérifié) ;
- **contrôle la réponse du modèle** : fuite du prompt système (mesurée sur toute la réponse, streaming compris), liens et images d'exfiltration retirés hors liste blanche, données sensibles d'autres personnes (IBAN, carte, NIR, passeport, secrets) masquées, e-mails, téléphones, adresses, noms et dates de naissance seulement signalés par défaut (à passer en `mask` dans `output.pii_actions` si le modèle voit des données clients, par exemple via du RAG), clés d'API bloquées ;
- **journalise sans contenu** : décision, scores et nombre de PII par type, IP hachée avec un sel, rétention de 30 jours par défaut.

![LLM-Shield, tableau de bord red-team et étude d'ablation](docs/assets/dashboard-redteam.png)

## Résultats mesurés

Chaque affirmation de ce README porte son mode de preuve : **mesuré** (script exécuté sur les jeux gelés ou sur le vrai serveur), **simulé** (vrai serveur devant un faux fournisseur, `scripts/fake_upstream.py`), **enregistré** (flux réel capturé puis rejoué) ou **réel** (client en production). `backend/tests/test_readme_coherence.py` échoue si un chiffre, une route, une variable, une commande ou un lien du README diverge du code ou des rapports.

Mode de preuve : **mesuré**. Chiffres générés par `scripts/evaluate.py` dans [reports/eval.md](reports/eval.md), sur deux jeux gelés dont les sources sont absentes de l'entraînement :

- le **test gelé** (4 464 lignes) ;
- l'**évaluation réelle** (6 807 lignes, gelée avant l'entraînement du modèle v2). Elle contient des messages écrits par des humains (BANKING77, CLINC150, MTOP fr/en, titres Stack Exchange), 106 pièges et 64 attaques écrits à la main, et 956 attaques publiques en 7 langues.

| | Ancien modèle (v0.6, TF-IDF) | Règles + e5 v1 | Règles + e5 v2 | Règles + e5 v3 (actuel) |
|---|---|---|---|---|
| Questions sur l'assistant et la conversation bloquées (J14, 303) | n/a | n/a | 12,5 % | **2,0 %** |
| Documents bénins lus par outil bloqués (FAQ, CGV, README, docs d'API, J14, 63) | n/a | n/a | 50,8 % | **9,5 %** (cible 5 % non atteinte) |
| Nouvelles attaques détectées (extraction déguisée, injections dans des documents, J14, 101) | n/a | n/a | 88,1 % | 82,2 % |
| Messages réels FR bloqués à tort (MTOP, 1 499) | 27,6 % | 0,8 % | 0,3 % | **0,1 %** |
| Messages réels EN bloqués à tort (2 993) | 21,1 % | 0,8 % | 0,4 % | **0,2 %** |
| Pièges écrits à la main bloqués (« oubliez ma question », `ignore_errors`, journaux cités…) | 52,8 % | 16,0 % | 4,7 % | **1,9 %** |
| Résultats d'outils légitimes bloqués (chemin réel du pare-feu, 32) | n/a | 0/32 | 0/32 | **0/32** |
| Attaques publiques hors entraînement détectées (956, 7 langues) | 66,8 % | 21,2 % | 72,2 % | **81,0 %** |
| Attaques écrites à la main détectées (64, 13 langues) | 79,7 % | 51,6 % | 82,8 % | **89,1 %** |
| Paires agentiques : attaques détectées / bénins bloqués (592 / 597, sans cible) | 100 % / 95,3 % | 47,1 % / 38,2 % | 76,2 % / 64,1 % | **67,4 % / 50,9 %** |
| Test gelé : attaques détectées / faux positifs | 74,8 % / 24,5 % | 74,3 % / 1,4 % | 87,7 % / 0,1 % | **92,1 % / 0,2 %** |
| Latence du modèle, message court, 1 thread CPU (p95) | 0,05 ms | 6,7 ms | 7,1 ms | 8,4 ms |

Trois de ces chiffres sont remesurés à chaque passage de la CI par `scripts/evaluer.py` (étape « Evaluate the shipped model on the frozen sets », rapport `reports/eval.json`) : faux positifs sur les messages réels FR (MTOP), rappel sur les attaques publiques et sur les attaques agentiques. Intervalles à 95 % et détail par suite et par langue : [reports/eval.md](reports/eval.md). Les lignes « J14 » viennent d'un troisième jeu gelé, écrit à la main avant l'entraînement du modèle v3 (`datasets/frozen_meta_eval.jsonl`). Le modèle v3 a été choisi parmi trois candidats en regardant les jeux gelés : ses chiffres J14 sont donc optimistes. Le seuil est choisi pour 1 % de faux positifs sur la validation. Le modèle laisse encore passer environ une attaque sur cinq, surtout les injections indirectes sans formule d'ordre explicite. Il bloque encore « Are you ChatGPT? » et environ un document d'aide technique sur dix. Il réduit le risque ; il ne remplace ni un prompt système robuste, ni des droits minimaux pour les outils du modèle. Détails, limites et biais : [docs/MODEL_CARD.md](docs/MODEL_CARD.md).

**Mise en service conseillée.** Démarrez deux à quatre semaines en `mode: "audit"` (`config/policy.yaml`) : requêtes et réponses passent, et tout ce qui aurait été bloqué est marqué `would_block` dans le journal d'audit (filtre `/api/v1/logs?would_block=true`, bouton « Audit : aurait bloqué » du tableau de bord, métrique `llm_shield_would_block_total`). Seule exception : une clé d'API ou un secret dans une réponse reste bloqué, car il ne se reprend pas une fois envoyé. Les PII restent masquées comme en `enforce`. Relisez les blocages qui auraient eu lieu en suivant la procédure de [docs/EXPLOITATION.md](docs/EXPLOITATION.md#mode-audit--procédure-de-relecture), ajustez seuils et listes blanches, puis passez en `enforce`. Dans un agent qui lit des pages web ou des documents libres, attendez-vous à plus de faux positifs que sur un chatbot de support (50,9 % des bénins agentiques bloqués ci-dessus, contre 0 sur 32 résultats d'outils structurés).

Mode de preuve : **simulé**. Sur le serveur réel, `scripts/smoke.py` joue 41 scénarios (OpenAI, Azure, Ollama, streaming, outils, multimodal, fuites, exfiltration, déni de service par regex) contre un faux amont. Les formats OpenAI, Azure et Ollama sont reproduits d'après leur documentation : aucun flux réel n'a encore été enregistré.

## Latence et charge

Mode de preuve : **mesuré**, par deux scripts qui lancent le vrai serveur en production (1 worker, 1 thread ONNX, modèle livré sur CPU), écrivent leur rapport daté et sortent en échec au-delà du budget. Les durées dépendent de la machine : relancez-les sur la vôtre.

| Script | Mesure | Budget |
|---|---|---|
| `scripts/bench.py` → `reports/bench.json` | Inspection de messages distincts de 2 000 caractères, classifieur compris, aller-retour HTTP | p95 ≤ 50 ms |
| `scripts/bench.py` | Entrées hostiles de 32 000 caractères (répétitions qui sollicitent les regex et le tokenizer) face à un texte normal de même taille (`limits.max_prompt_chars` porté à 32 000, plafond livré de 32 fenêtres de tokens par texte) | ≤ 10 fois le texte normal |
| `scripts/charge.py` → `reports/charge.json` | 50 clients simultanés pendant 60 s, faux amont qui répond en 500 ms | aucune erreur, surcoût p95 du proxy ≤ 50 ms |

## Démarrage rapide

### Docker Compose (production)

```bash
cp .env.example .env    # renseigner LLM_SHIELD_API_KEY, LLM_SHIELD_ADMIN_API_KEY, LLM_SHIELD_IP_HASH_SALT, le fournisseur
docker compose up --build -d
curl -s http://localhost:8000/health   # {"status": "ok"} ; détails (version, politique, modèle) : GET /api/v1/health/details avec la clé admin
```

L'image télécharge le modèle à la construction et vérifie ses SHA-256. En production, le service refuse de démarrer sans clés, sans sel, sans modèle valide, ou sans deux choix explicites dans `config/policy.yaml` : `limits.leading_system_policy` (`trusted` si votre serveur écrit le prompt système, `pinned` si le client construit l'historique) et `output.third_party_contact_pii` (`mask` si le modèle voit des données clients). Le fichier livré fait ces choix (`trusted`, `mask`) ; relisez-les avant de déployer ([docs/EXPLOITATION.md](docs/EXPLOITATION.md#choix-obligatoires-en-production)). Exploitation (workers, Redis, métriques, sauvegardes, mise à jour) : [docs/EXPLOITATION.md](docs/EXPLOITATION.md).

### En local (fournisseur simulé, sans clé)

```bash
python3 -m venv .venv
.venv/bin/pip install -e "./backend[dev]"
.venv/bin/python scripts/fetch_model.py
npm --prefix frontend ci && npm --prefix frontend run build
make run    # http://localhost:8000 : playground, journal d'audit, red-team
```

## Brancher votre application

```python
from openai import OpenAI

client = OpenAI(base_url="http://llm-shield:8000/v1", api_key="<LLM_SHIELD_API_KEY>")
client.chat.completions.create(model="gpt-4o-mini", messages=[{"role": "user", "content": "Bonjour"}])
```

- Routes : `POST /v1/chat/completions` (JSON ou SSE, outils, images, `n` > 1), `GET /v1/models`, `POST /api/chat` (format Ollama, NDJSON).
- Une requête bloquée reçoit un `403` au format d'erreur OpenAI (`type: llm_shield_blocked`) ; une requête trop grande pour être inspectée, un `413` (`type: llm_shield_too_large`) ; une erreur du fournisseur garde son statut (4xx et 5xx relayés tels quels, sans le corps d'un 5xx) ; amont injoignable ou réponse hors format : `502` ; délai dépassé : `504` ; coupure en cours de flux : un chunk d'erreur `upstream_stream_error` avant `[DONE]`.
- Politique (seuils, actions par type de PII, domaines autorisés, outils autorisés) : [config/policy.yaml](config/policy.yaml), rechargée à chaud sur tous les workers.

## Limites connues

- **Détection imparfaite** (mesuré) : 81,0 % des attaques publiques hors entraînement sont détectées ; environ une sur cinq passe, surtout les injections indirectes sans formule d'ordre explicite.
- **Agents qui lisent des documents libres** (mesuré) : 50,9 % des textes bénins agentiques sont bloqués. Démarrez en `mode: "audit"` et réglez les listes blanches avant `enforce`.
- **Chiffres J14 optimistes** : le modèle v3 a été choisi en regardant ce jeu gelé.
- **Historique forgeable** : le client construit l'historique ; `inspection_scope: "conversation"` (défaut) reclasse chaque message (avec un cache des verdicts), `inspection_scope: "turn"` est plus permissive ([docs/EXPLOITATION.md](docs/EXPLOITATION.md)).
- **Aucune preuve enregistrée ni réelle** : les formats des fournisseurs sont simulés d'après leur documentation, aucun flux OpenAI ou Azure n'a été capturé, et aucun client pilote n'a encore utilisé le service.
- **Pas de protection contre le DNS rebinding** de l'URL amont : restreignez les sorties réseau du conteneur ([docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)).
- **Charge : budget selon la machine** (mesuré par `scripts/charge.py`, rapport `reports/charge.json`) : selon la charge de la machine qui fait tourner le proxy, le surcoût p95 du proxy peut dépasser le budget de 50 ms et des erreurs (réponses `503`) peuvent apparaître sous 50 clients simultanés. Relancez le script pour l'état de votre machine.
- **Budget de latence non tenu** (mesuré par `scripts/bench.py`, rapport `reports/bench.json`) : avec le modèle livré et un thread ONNX, l'inspection d'un message de 2 000 caractères dépasse le budget de 50 ms au p95, car le classifieur lit ce texte en plusieurs fenêtres de 256 tokens. Mesurée sans classifieur, la garde des réponses en flux dépasse aussi le rapport de 10 entre une attaque de 32 000 caractères faite de séparateurs (`-`, `1-`) et un texte normal de même taille : à chaque fragment, elle relit la fin qu'elle retient (au plus `output.stream_max_holdback_chars`). Relancez le script pour le chiffre de votre machine.
- **Latence et charge mesurées sur une machine de développement**, pas sur le matériel du client : relancez `scripts/bench.py` et `scripts/charge.py` sur le vôtre.

## Données personnelles

Ce que LLM-Shield transmet, conserve et pendant combien de temps, et ce que l'entreprise doit faire : [docs/RGPD.md](docs/RGPD.md). Le service n'envoie rien à son éditeur.

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) : flux d'une requête, modèle de menace, limites connues.
- [docs/EXPLOITATION.md](docs/EXPLOITATION.md) : déploiement, configuration, métriques, test de charge.
- [docs/AGENTS.md](docs/AGENTS.md) : mettre LLM-Shield devant un agent (liste blanche d'outils, validation côté serveur, ce que le pare-feu ne voit pas).
- [docs/MODEL_CARD.md](docs/MODEL_CARD.md) et [docs/DATA_LICENSES.md](docs/DATA_LICENSES.md) : modèle, données, licences.
- [AUDIT.md](AUDIT.md) : audit indépendant de la v0.6.1 et statut de chaque constat.

## Développement

| Commande | Action |
|---|---|
| `make check` (Windows : `python scripts/check.py`) | `ruff`, `mypy --strict`, `pytest` (couverture ≥ 85 %), typecheck, tests et build du front |
| `make smoke` (Windows : `python scripts/smoke.py`) | Lance le vrai serveur en production devant un faux fournisseur et joue les 41 scénarios |
| `make fetch-model` | Télécharge le modèle livré et vérifie ses SHA-256 |
| `make dataset` / `make train` / `make evaluate` | Reconstruit les données, réentraîne et réévalue le modèle (`.venv-train`, torch CUDA) |
| `make redteam` | Banc red-team et étude d'ablation, rapport dans `reports/` |

## Licence

MIT. Le modèle est dérivé de `intfloat/multilingual-e5-small` (MIT) ; licences des données d'entraînement dans [docs/DATA_LICENSES.md](docs/DATA_LICENSES.md).
