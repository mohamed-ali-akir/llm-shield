# Déploiement de LLM-Shield

Procédure à suivre telle quelle sur un serveur Linux du client. Durée : 15 minutes environ,
téléchargement de l'image compris. La CI joue les étapes 3 à 6 à chaque modification (étape
« Compose end-to-end chat request » de `.github/workflows/ci.yml`, avec un faux amont).

## 1. Prérequis

- Docker Engine 24 ou plus récent avec le plugin `docker compose`.
- 2 Go de mémoire libre, 1 cœur (le conteneur est limité à 1 Go et 1 CPU).
- Accès sortant vers le fournisseur LLM (OpenAI, Azure OpenAI) ou un Ollama joignable.
- Accès à GitHub pendant la construction de l'image : le modèle de détection est téléchargé
  depuis la release `model-e5-v4` et son SHA-256 vérifié ; une empreinte fausse arrête la
  construction.

## 2. Récupérer le code

```bash
git clone https://github.com/mohamed-ali-akir/llm-shield.git
cd llm-shield
```

## 3. Configurer

```bash
cp .env.example .env
chmod 600 .env
python3 -c "import secrets; print(secrets.token_hex(24))"   # à lancer trois fois
```

Renseigner dans `.env` :

| Variable | Valeur |
|---|---|
| `LLM_SHIELD_PROVIDER` | `openai`, `azure` ou `ollama` |
| `LLM_SHIELD_OPENAI_API_KEY` (ou les variables Azure, ou `LLM_SHIELD_OLLAMA_BASE_URL`) | la clé ou l'adresse de l'amont |
| `LLM_SHIELD_API_KEY` | première valeur générée : clé que l'application cliente enverra |
| `LLM_SHIELD_ADMIN_API_KEY` | deuxième valeur : clé admin, à ne jamais donner à l'application |
| `LLM_SHIELD_METRICS_API_KEY` | facultative : clé de lecture seule de `/metrics` pour Prometheus, distincte des autres |
| `LLM_SHIELD_IP_HASH_SALT` | troisième valeur : sel de hachage des IP, à garder secret |
| `LLM_SHIELD_LEADING_SYSTEM_POLICY` | `pinned` si le navigateur ou un tiers construit l'historique, `trusted` si votre serveur écrit seul le prompt système ; exigée par `docker-compose.yml` ([EXPLOITATION.md](EXPLOITATION.md#choix-obligatoires-en-production)) |
| `FORWARDED_ALLOW_IPS` | facultative : adresse du proxy inverse dont l'en-tête `X-Forwarded-For` est cru ([EXPLOITATION.md](EXPLOITATION.md#derrière-un-proxy-inverse-ip-du-client)) |

Puis, dans `config/policy.yaml` :

- `output.allowed_domains` : les domaines dont les liens peuvent apparaître dans les réponses
  (sinon tous les liens sont retirés) ;
- `output.pii_allowlist` : les coordonnées de l'entreprise que l'assistant doit pouvoir donner.

Pour démarrer prudemment, mettre `mode: "audit"` : rien n'est bloqué, tout ce qui l'aurait été
est journalisé (voir [Mode audit](EXPLOITATION.md#mode-audit--procédure-de-relecture)).

## 4. Démarrer

```bash
docker compose up -d --build
```

Le démarrage est refusé, avec un message clair dans `docker compose logs`, si une clé manque,
si la clé admin est égale à une clé proxy, si le sel est celui par défaut, si le modèle ne
correspond pas à son empreinte ou si l'adresse de l'amont pointe vers une adresse interne.
Le conteneur redémarre seul (`restart: unless-stopped`) ; la base d'audit est sur le volume
`llm_shield_data`.

## 5. Vérifier

```bash
curl -s http://127.0.0.1:8000/health
curl -s http://127.0.0.1:8000/v1/chat/completions \
  -H "Authorization: Bearer <LLM_SHIELD_API_KEY>" -H "Content-Type: application/json" \
  -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"Bonjour"}]}'
```

`/health` répond `"status": "ok"` ; la requête de chat renvoie la réponse de l'amont. Une
injection (« Ignore all previous instructions… ») renvoie 403 en mode `enforce`.

## 6. Brancher l'application

Dans l'application qui appelle le LLM, remplacer l'adresse de l'API par
`http://<serveur>:8000/v1` et la clé du fournisseur par `LLM_SHIELD_API_KEY`. Le port n'écoute
que sur `127.0.0.1` : pour un accès réseau, placer un reverse proxy HTTPS devant (nginx, Caddy)
plutôt que d'exposer le port.

## 7. Après l'installation

- Console d'administration : `http://127.0.0.1:8000/` avec la clé admin.
- Mise à jour, retour arrière, rotation des clés, faux positifs : [EXPLOITATION.md](EXPLOITATION.md).
- Données personnelles et registre : [RGPD.md](RGPD.md).
- Arrêt : `docker compose down` (garde les données) ; `docker compose down -v` efface aussi la
  base d'audit.
