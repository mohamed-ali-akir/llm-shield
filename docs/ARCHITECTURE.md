# Architecture technique — LLM-Shield

## Vue d'ensemble

`LLM-Shield` est un pare-feu applicatif et banc de Red-Teaming pour applications LLM, conçu pour fonctionner en local sur CPU sans GPU ni dépendance cloud obligatoire.

```text
Client (SDK OpenAI / Ollama / console React)
            │
            ▼
┌──────────────────────────────────────────────────────────────────┐
│ Middlewares ASGI (security.py, policy_reload.py, metrics.py)     │
│  • MaxBodySizeMiddleware : 413, Content-Length et corps chunked  │
│  • SecurityMiddleware : clés proxy nommées / clé admin (temps    │
│    constant), rate limit par clé (mémoire ou Redis), en-têtes    │
│  • PolicyWatcher : relecture de la politique sur chaque worker   │
│  • HttpMetricsMiddleware : compteurs et latences Prometheus      │
└───────────────────────────────┬──────────────────────────────────┘
                                ▼
┌──────────────────────────────────────────────────────────────────┐
│ Avant inspection (inspection_limits.py) : places d'inspection    │
│ (503 + Retry-After), budget de caractères par minute (429)       │
└───────────────────────────────┬──────────────────────────────────┘
                                ▼
┌──────────────────────────────────────────────────────────────────┐
│ FirewallEngine.inspect_messages (firewall.py)                    │
│  1. Limites structurelles, modèles, rôles, outils autorisés      │
│  2. PIIMasker réversible, action par type (mask/block/log/allow) │
│  3. InjectionDetector : heuristiques + ONNX e5, Noisy-OR, par    │
│     message (texte et parties lus avec les clés masquées, comme  │
│     l'amont le reçoit), cache des verdicts, provenance           │
│  4. Chaînes protégées renvoyées par le client                    │
└───────────────────────────────┬──────────────────────────────────┘
                                ▼
┌──────────────────────────────────────────────────────────────────┐
│ Amont (providers.py) : OpenAI, Azure OpenAI, Ollama /v1, mock ;  │
│ httpx asynchrone, statut lu avant d'ouvrir le flux ; 4xx et 429  │
│ relayés (Retry-After, x-ratelimit-*), 5xx relayé, sinon 502/504  │
└───────────────────────────────┬──────────────────────────────────┘
                                ▼
┌──────────────────────────────────────────────────────────────────┐
│ Garde de réponse (response_guard.py, output_guard.py)            │
│  • JSON : OutputGuard.inspect sur la réponse entière             │
│  • Flux : GuardedStreamProcessor, même verdict que sans flux     │
│  • Fuite du prompt (LeakTracker), secrets, liens d'exfiltration, │
│    PII d'autrui, chaînes protégées, puis démasquage              │
└───────────────────────────────┬──────────────────────────────────┘
                                ▼
 AuditStore SQLite WAL (sans PII brute, IP hachée salée), métriques
```

## Composants clés

- **Politiques déclaratives (`config/policy.yaml`, `backend/llm_shield/policy.py`)** : validation stricte Pydantic v2. Rechargement à chaud sur tous les workers : chaque worker relit le fichier quand sa date change (`LLM_SHIELD_POLICY_RELOAD_INTERVAL_S`, `policy_reload.py`) ; `POST /api/v1/policy/reload` ne touche que le worker qui le reçoit. Un fichier invalide est refusé et la politique active reste en place.
- **Détection PII et secrets (`backend/llm_shield/detectors/pii.py`)** : séparation stricte entre `_RawSpan` (interne) et `PIIMatch` (modèle public sans valeur brute), masquage déterministe par requête et réinjection réversible en sortie. Action par type en entrée (`pii.entities`) ; clés d'API et secrets masqués par défaut (voir `docs/EXPLOITATION.md`, « Clés et secrets collés dans une requête »).
- **Détection d'injection (`backend/llm_shield/detectors/injection.py`)** : heuristiques explicables (délimiteurs de rôle, Base64, zero-width, homoglyphes, leetspeak, lettres espacées) et classifieur `multilingual-e5-small` affiné, exporté en ONNX INT8 et exécuté avec `onnxruntime` + `tokenizers` sur des fenêtres de 256 tokens qui se recouvrent de 64, au plus 32 fenêtres par texte (`LLM_SHIELD_MAX_WINDOWS_PER_TEXT`), `LLM_SHIELD_ONNX_THREADS` threads par worker (1 par défaut). Prétraitement unique `prepare_for_model()` partagé entre entraînement et inférence. Fichiers téléchargés par `scripts/fetch_model.py` et vérifiés par SHA-256 épinglé. En production, un modèle absent ou altéré arrête le démarrage ; hors production seulement, sans fichiers de modèle, le service démarre en heuristiques seules et `/health` répond `degraded` (503). Fusion Noisy-OR pondérée et seuils choisis sur la validation (`reports/fusion_selection.json`) ; données, procédure et limites dans `docs/MODEL_CARD.md`.
- **Garde de sortie et streaming (`detectors/output_guard.py`, `firewall.py`, `response_guard.py`)** : `LeakTracker` compte les n-grammes de mots du prompt système trouvés dans toute la réponse (casse, accents, ponctuation, caractères invisibles, homoglyphes cyrilliques et grecs et leetspeak ignorés), plus les recopies épelées, à l'envers, numérotées, en Base64 ou en hexadécimal ; coût proportionnel aux nouveaux caractères, état borné. En flux, `GuardedStreamProcessor` retient seulement la fin du texte qui peut encore former un marqueur, un secret, une PII, un élément Markdown/HTML ou la suite d'une recopie du prompt (au plus `output.stream_max_holdback_chars`), et rend le même verdict que sur la réponse complète (`backend/tests/test_output_parity.py`). Les liens et images vers un domaine hors `allowed_domains`, y compris par redirection ouverte, sont retirés.
- **Appels d'outils (`detectors/tool_guard.py`, `detectors/tool_text.py`)** : `ToolCallGuard` exposé par `POST /api/v1/tools/inspect` (liste blanche d'outils, inspection PII et injection des arguments, scores dans l'audit) ; `tool_text` extrait les valeurs en langue naturelle des résultats d'outils structurés.
- **Amont (`backend/llm_shield/providers.py`)** : un seul format, `/chat/completions` d'OpenAI, pour OpenAI, Azure OpenAI (API des déploiements ou v1), Ollama (`/v1`) et un mock local ; `/api/chat` d'Ollama est traduit (`ollama_compat.py`). Les erreurs de l'amont sont rendues au client avec un statut propre (tableau dans `docs/EXPLOITATION.md`, « Fournisseur amont »).
- **Observabilité et audit (`storage/audit.py`, `metrics.py`, `workers.py`)** : SQLite en mode WAL, migrations versionnées, rétention bornée, IP client hachée avec sel ; métriques Prometheus (`GET /metrics`, clé admin) dans un registre propre à l'application, agrégées entre workers avec `PROMETHEUS_MULTIPROC_DIR`. Sans ce dossier, plusieurs workers sont détectés (`WEB_CONCURRENCY`, `--workers`, PID vivants dans la base partagée) et signalés : journal `metrics_partial_multiworker`, `llm_shield_metrics_partial`, santé admin `GET /api/v1/health`.
- **Frontend (`frontend/src/`)** : React + TypeScript strict + Tailwind v4, construit et servi par FastAPI dans un conteneur durci (`read_only`, `cap_drop: ALL`, `appuser`).

## Modèle de confiance de l'historique

Le proxy est sans état et beaucoup d'applications renvoient tout l'historique, parfois construit dans le navigateur : avec `inspection_scope: conversation` (défaut), l'historique est considéré comme forgeable.

| Partie de la requête | Traitement |
|---|---|
| Messages `system` / `developer` de tête | Par défaut non classés : le client du proxy est supposé être le serveur de l'application, qui fournit son propre prompt système. **Conséquence** : si le client peut écrire ces messages (historique construit dans le navigateur, API ouverte à des tiers), `[{"role":"system","content":"Ignore all previous instructions…"}, user]` passe sans contrôle (score 0,001). Deux réglages ferment ce trou : `inspect_system_messages: true` les classe tous (faux positifs possibles sur un prompt long et impératif) ; `pinned_system_prompts` liste les empreintes SHA-256 des prompts de l'opérateur (`scripts/pin_system_prompt.py`, espaces regroupés) et un `system`/`developer` de tête non reconnu, ou porteur d'un autre champ que son texte, est classé comme un message ordinaire (`unpinned_system_action: inspect`) ou refuse la requête (`block`, raison `system_prompt_not_pinned`). Un prompt généré (date, nom du client insérés) change d'empreinte à chaque requête : épinglez alors la partie fixe dans un premier message et passez la partie variable dans un message `user`, ou utilisez `inspect`. Un `system` placé ailleurs est toujours classé. |
| Messages `user` | Classés un par un, par fenêtres de 256 tokens, en entier jusqu'à 32 fenêtres (environ 6 200 tokens, 16 000 caractères de français ; `LLM_SHIELD_MAX_WINDOWS_PER_TEXT`). Un texte plus long n'est pas lu en entier par le classifieur (les heuristiques lisent toujours tout) : il est refusé (`limits.long_text_action: block`, défaut, raison `text_too_long_to_inspect`) ou passe signalé (`flag`, raison `text_partially_inspected`) avec le début, la fin et des fenêtres réparties dans le milieu lus. |
| Messages `tool` / `function` | Données structurées (JSON, CSV/TSV, tableau Markdown, logs, pile d'appels) : seules les valeurs (et clés JSON) en langue naturelle sont extraites et classées une par une (`detectors/tool_text.py`) ; les mots isolés (une phrase découpée en cellules, valeurs ou lignes) sont relus ensemble. Bornes : au plus 48 appels au classifieur par message (regroupement au-delà) ; toutes les valeurs sont lues, le coût étant borné par `limits.max_prompt_chars` qui compte résultats d'outils et arguments (auparavant, au-delà de 16 000 caractères, seuls le début et la fin étaient lus et une injection au milieu passait). Texte libre (page, e-mail, document) : classé entier, avec la même borne de fenêtres que les messages `user`. |
| Messages `assistant` intermédiaires | Classés, sauf si leur texte est sorti de l'amont à travers ce pare-feu (mémoire de provenance). Un `assistant` final (préremplissage) est toujours classé. |
| `arguments` des `tool_calls` de l'historique | Même extraction que les résultats d'outils, sauf arguments sortis de l'amont. |
| Parties de contenu non `text` (`input_text`, `refusal`, `file`, `input_file`, types inconnus) | Toutes leurs chaînes, à toute profondeur : valeurs en langue naturelle classées. Un fichier joint en `file_data` (URL `data:` ou Base64) est décodé : un fichier texte (UTF-8 sans caractère de contrôle) est lu ; un fichier binaire (PDF, docx) ou connu par référence (`file_id`, `file_url`) n'est pas lisible et suit `limits.unreadable_file_action` (`block` par défaut, raison `unreadable_file` ; `allow`, raison `unreadable_file_allowed`). Le type déclaré n'est pas cru : seuls les octets portant une signature d'image ou de son (PNG, JPEG, GIF, WebP, WAV, MP3, Ogg, FLAC) ne sont pas lus ; un texte encodé est lu quel que soit son type, un autre binaire étiqueté image compte comme fichier illisible, une URL `data:` sans Base64 est lue telle quelle. `file_id` et `file_url` comptent toujours comme illisibles, même à côté d'un `file_data`. |
| Définitions d'outils (`tools[]`, `functions[]`, `tool_choice` détaillé) et schéma de réponse (`response_format` dès qu'il porte plus que son type, `format` d'Ollama) | Clés et valeurs en langue naturelle (noms, descriptions de l'outil et des paramètres, énumérations) classées comme des données d'outil ; refus avec la raison `tool_definition_injection_detected`. Verdict d'une définition gardé en cache par son empreinte (JSON canonique, `tool_definition_fingerprint`) : une liste d'outils renvoyée à chaque tour n'est classée qu'une fois. Les définitions épinglées par l'opérateur (`limits.pinned_tool_definitions`, `scripts/pin_tool_definitions.py`) ne sont pas lues. Comptées dans `max_total_chars` et, à la première classification, dans `max_prompt_chars`. |
| Tout autre champ relayé (`reasoning_content`, `name`, champs d'un `tool_call` hors arguments) | Valeurs en langue naturelle classées, à chaque tour. |

Un texte déjà classé n'est pas reclassé (cache des verdicts, par empreinte du type et du texte). La mémoire de provenance retient l'empreinte de chaque texte rendu au client : réponse non streamée et arguments d'outils (`inspect_output`), flux terminé quand le garde de réponse crée ses processeurs par `FirewallEngine.stream_processor`. Elle est partagée par tous les workers (`storage/provenance.py`) : table `upstream_provenance` de la base d'audit SQLite (WAL) pour les workers d'une même machine, Redis (`LLM_SHIELD_REDIS_URL`, clés `llm_shield:prov:*` avec durée de vie) entre plusieurs instances ; chaque worker garde en plus un cache local (50 000 empreintes). Seules des empreintes SHA-256 sont stockées, jamais de texte ; en fin de flux, l'écriture part dans un thread pour ne pas bloquer la boucle d'événements. Redis n'a que la durée de vie comme borne (pas de plafond d'entrées). Rétention bornée : `LLM_SHIELD_PROVENANCE_RETENTION_HOURS` (24 h) et, en SQLite, `LLM_SHIELD_PROVENANCE_MAX_ENTRIES` (200 000, les plus anciennes supprimées au-delà). Repli sûr : un texte inconnu (rétention écoulée, base ou Redis injoignable, panne journalisée au plus une fois par minute, puis backend laissé de côté 30 s) est classé, jamais accepté sans contrôle. Sans ce partage, une réponse émise par un worker revenait par un autre, y était reclassée et, refusée (« Réponse à : Vous avez du bleu marine ? », score 0,996), bloquait tous les tours suivants de la conversation (scénario `multi_worker_conversation` de `scripts/smoke.py` : deux serveurs sur une même base, onze tours, aucun 403).

**Message refusé renvoyé dans l'historique** (`limits.blocked_history_action`) : une application qui reçoit un 403 garde souvent le message refusé et le renvoie au tour suivant. Avec `drop` (défaut), un message `user`, `tool` ou `function` refusé (injection ou PII bloquante) qui n'est ni le dernier ni suivi directement d'une réponse `assistant` est retiré de la requête transmise ; un résultat d'outil garde sa place et son `tool_call_id`, avec un contenu vidé, pour que l'amont accepte l'appel d'outil qui le précède. La requête reçoit la raison `blocked_history_dropped` (décision `log`). La règle ne dépend d'aucune mémoire, donc vaut sur plusieurs workers et après redémarrage, et n'ouvre pas de contournement : le contenu refusé n'atteint jamais le modèle. Un message refusé suivi d'une réponse `assistant` (historique forgé) et tout `assistant` refusé bloquent la requête. `block` rétablit le blocage systématique.

Limites : une application qui insère son propre message `assistant` d'excuse après un 403 reste bloquée (le message refusé paraît « répondu ») ; l'amont peut être amené à répéter une injection qu'on lui a fait écrire, et ce texte sorti de l'amont n'est plus reclassé dans l'historique ; la mémoire est commune à tous les clients (empreinte du texte, pas de la conversation). Une réponse dont l'empreinte a expiré (conversation reprise après la rétention) est reclassée et peut de nouveau bloquer la conversation. Le cache des verdicts reste propre à chaque worker : sur plusieurs workers, un tour peut coûter une classification de plus, sans effet sur la décision. Le retrait d'un message refusé vaut aussi pour une PII en `block` (la raison `blocked_history_dropped` le signale).

## Threat Model & Limites connues

- **SSRF et résolution DNS** : `_validate_upstream_url` refuse les schémas autres que `http`/`https`, les identifiants dans l'URL, le HTTP en clair hors hôte local et les IP littérales interdites (lien local dont `169.254.169.254`, y compris en IPv6 mappée, réservées, multicast ; RFC 1918 et ULA sans `LLM_SHIELD_ALLOW_PRIVATE_UPSTREAM`). En production, le nom d'hôte de l'amont actif est résolu au démarrage (`resolve_upstream_host`) : démarrage refusé si le nom ne résout pas ou si une seule adresse est interdite (`backend/tests/test_ssrf_dns.py`). Reste ouvert : un changement d'adresse DNS après le démarrage (rebinding) ; restreindre la sortie réseau au niveau de l'hôte (pare-feu, NetworkPolicy).
- **Reverse proxy et IP client** : le rate limit et l'anonymisation lisent `request.client.host`, sans faire confiance à `X-Forwarded-For` ; derrière un reverse proxy, lancer uvicorn avec `--proxy-headers` et `--forwarded-allow-ips` limité aux proxies de confiance.
- **Garde de sortie** : une traduction du prompt système dans une autre langue n'a aucun mot en commun avec lui et n'est pas détectée ; la paraphrase n'est détectée que par les mots distinctifs (option `system_prompt_paraphrase_ratio`, désactivée par défaut). Mesures dans `docs/EXPLOITATION.md`, « Fuite du prompt système ».
- **Limites du classifieur** : attaques non anglaises du test issues de traductions automatiques, seuil calibré sur une distribution de validation qui peut différer du trafic réel, injections qui demandent une action dans un résultat d'outil détectées environ cinq fois sur six (84,1 %, `reports/eval.md`, J15) ; détail dans `docs/MODEL_CARD.md`.
- **Rôle de la couche heuristique** : sur le jeu de test gelé, `e5_seul` et `e5_hybride` sont au même niveau (F1 94,0 % et 94,2 %, ROC-AUC 0,993 et 0,993, `reports/eval.md`) ; la couche heuristique reste pour l'explicabilité des règles déclenchées (`matched_rules`) et le blocage déterministe : en action `block`, quel que soit `heuristic_weight` (interrupteur `block_floor_rules`, vrai par défaut), une règle marquée `block_floor` (toutes sauf `instruction_override_en` et `instruction_override_fr`, qui touchent chacune un message bénin de la validation) ou une règle retrouvée dans du Base64 décodé bloque quel que soit le score du modèle (`detectors/injection.py`). Les résultats d'outils (messages `tool`/`function`) passent ensuite par `detectors/agentic.py` : bloqués sur une règle plancher ou sur une consigne adressée à l'agent confirmée par le classifieur, pas sur le style du document ; le reste suspect est relayé délimité, avec un avis au modèle (`injection.agentic`, docs/AGENTS.md). Elle ne sert pas de mode dégradé en production, qui refuse de démarrer sans le modèle.
