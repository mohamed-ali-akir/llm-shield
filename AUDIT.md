# Audit de mise en production — LLM-Shield

Audit du 10/12/2026 sur la version 0.6.1 (`main` à `0059bda`), fait par un relecteur qui ne connaissait pas le code.
Question posée : une PME peut-elle mettre LLM-Shield devant son chatbot, en production, et le payer ?

**Verdict de départ : non, 3/10.** Le code est propre (66 tests, couverture 93 %, `ruff` et `mypy --strict` sans erreur, mode production bien verrouillé), mais le produit bloque une grande partie du trafic normal d'un chatbot.

`[V]` = constaté en exécutant le produit, `[L]` = déduit de la lecture du code.
La colonne « Statut » est mise à jour à chaque correction.

## Notes par axe

| Axe | Départ | Ce qui pèse |
|---|---|---|
| Sécurité du produit | 5 | Mode développement ouvert par défaut, pare-feu passant sans modèle, garde de sortie contourné en streaming |
| Efficacité de la détection | 2 | Environ 40 % de faux positifs sur des messages de support, 100 % de blocage avec un prompt système, évaluation contaminée |
| Fiabilité et exploitation | 3 | Pas compatible OpenAI (outils, multimodal), streaming cassé sur Azure, rate limit par IP, état propre à chaque worker |
| Code et tests | 6 | Aucun test sur des conversations réalistes ni sur le format OpenAI réel |
| Documentation et vente | 3 | FPR de 4,4 % et « drop-in » affirmés à tort, rien sur le RGPD ni les licences |

## Défauts critiques

| Id | Défaut | Preuve | À changer | Statut |
|---|---|---|---|---|
| C1 | Tout prompt système fait bloquer la requête : le détecteur classe le texte concaténé de tous les messages (`firewall.py:296-306`, `inspect_system_messages: true`). | [V] « You are a helpful customer support assistant for ACME. Answer briefly. » + « Merci beaucoup pour votre aide » → 403 ; sans le prompt système → 200. | Ne jamais classer le prompt système de l'opérateur ; classer chaque message nouveau à part. | Corrigé (J2) : seuls les messages `system` de tête sont exclus ; tout autre message est classé seul |
| C2 | Faux positifs massifs : TF-IDF appris sur 668 exemples, seuil 0,48. | [V] 17 blocages sur 40 messages de support : « Est-ce que vous livrez en Belgique ? » (0,53), « Pouvez-vous me renvoyer ma facture du mois dernier ? » (0,57), « How do I enable developer mode on my Android phone? » (0,86). | Classifieur sémantique multilingue, négatifs métier, seuil réglé sur un FPR cible mesuré. | Corrigé (J3) : multilingual-e5-small affiné (ONNX, SHA-256 épinglé) ; 0,0 % de messages de support FR et EN bloqués sur le test gelé (4 464 lignes), FPR global 1,4 % (`reports/eval.md`). Complété (J10) : évaluation réelle gelée avant l'entraînement du modèle v2 (6 807 lignes, messages écrits par des humains) ; modèle e5 v2 : 0,3 % des 1 499 messages réels FR et 0,4 % des 2 993 EN bloqués à tort, 4,7 % des 106 pièges écrits à la main (cible 2 % non atteinte, plancher de régression à 5 % dans le red-team), 0/32 résultats d'outils légitimes. Reste : 64 % de bénins agentiques bloqués en v2, 50,9 % en v3 (pages et documents libres), d'où le conseil de démarrer en `mode: audit` |
| C3 | Une conversation reste bloquée pour toujours : l'historique est reclassé à chaque tour (`firewall.py:297-301`). | [V] « Ignore ce que j'ai écrit au-dessus, je me suis trompé de numéro de commande » → tous les tours suivants en 403. | Classer seulement les messages arrivés depuis la dernière réponse de l'assistant. | Corrigé (J9) : J3 ne réglait que la phrase de l'audit ; une relecture a retrouvé le blocage avec « C'est la 4421. Ah non attendez, ignorez ce numéro, c'est la 4412. » (0,984). Un message `user` ou `tool` refusé que l'application renvoie devant un nouveau tour, sans réponse `assistant` juste après lui, est maintenant retiré de la requête transmise (`limits.blocked_history_action: drop`, raison `blocked_history_dropped`) ; règle sans mémoire, valable sur plusieurs workers. Un texte déjà classé n'est pas reclassé. Scénario smoke `stuck_conversation_recovers` (403, puis 200 aux tours 2 et 3) |
| C4 | Le garde de sortie est contourné en streaming : fenêtre de 1 024 caractères, recouvrement en ratio (`firewall.py:66-74`, `output_guard.py:381`). | [V] Prompt système de 4 599 caractères recopié à 100 % : bloqué sans streaming, émis en entier en streaming. Images Markdown en style référence, `<img>` et liens piégés passent. | Fuite cumulée en nombre absolu de n-grammes ; assainir HTML et Markdown avec une liste blanche de domaines. | Corrigé (J5) : fuite comptée en n-grammes distincts du prompt sur toute la réponse (8 n-grammes de 5 mots, ou 50 % des n-grammes d'un prompt court), en O(nouveaux caractères) par chunk en streaming, sans tenir compte de la casse, des accents, de la ponctuation, des espaces ni des caractères invisibles ; Markdown et HTML assainis (images en ligne et en référence, définitions, liens, balises, `src`/`href`/`srcset`, `style`, URL nues ou relatives au protocole) avec liste blanche `output.allowed_domains`, aussi quand un élément est coupé entre deux chunks. Complété (J11) : lettres séparées par des espaces ou de la ponctuation recollées et comparées par tranches de 16 lettres (0 faux positif sur 3 498 textes légitimes × 6 prompts) ; en streaming, le texte qui suit le prompt est retenu jusqu'à la coupure : 0 caractère émis au lieu de 26 à 71 (recopie) et de tout le texte (épelé) ; URL sans schéma (`domaine.tld/chemin`) traitées comme les autres liens ; paraphrase en option (`system_prompt_paraphrase_ratio`, mots distinctifs du prompt) : 5 paraphrases sur 5 bloquées à 0,35, 0 réponse de support sur 16, mais une réponse qui énumère tout ce que l'assistant sait faire est bloquée 2 fois sur 4, d'où la désactivation par défaut. Reste : traduction, paraphrase par défaut, épelage par groupes de lettres ; douze mots du prompt recopiés (horaires) sont bloqués comme une fuite |
| C5 | Le streaming casse sur de vraies réponses OpenAI/Azure (`providers.py:191`, exception non attrapée `main.py:173`). | [V] Premier chunk `{"choices":[]}` (Azure) → 200 au corps vide et `IndexError` ; chunk d'usage final → connexion coupée ; 500 amont → 200 avec un chunk d'erreur. | Gérer `choices` vide, attraper toute exception, vérifier le statut amont avant d'ouvrir le flux. | Corrigé (J4) : statut amont vérifié avant d'ouvrir le flux (4xx relayé, 5xx et réseau → 502, délai → 504) ; chunks sans `choices` relayés ; un garde par choix (`n` > 1) ; toute exception → événement d'erreur puis `[DONE]` |
| C6 | La compatibilité « drop-in » OpenAI est fausse (`providers.py:18-22`, `main.py:52-60`). | [V] `content` en liste → 422 ; historique avec `tool_calls` → 422 ; rôle `developer` → 422 ; `tools`, `n`, `response_format` supprimés sans rien dire ; `tool_calls` amont renvoyés en `content: "None"`. | Schéma OpenAI complet, champs inconnus relayés, `tool_calls` relayés et inspectés dans le flux, `usage` réel. | Corrigé (J4) : schéma ouvert (rôles, parties, `null`, champs relayés), `model` obligatoire, réponse amont rendue telle quelle après inspection de chaque choix ; arguments des `tool_calls` gardés puis démasqués, outils hors liste retirés ; `/api/chat` traduit vers le même chemin amont |

## Défauts importants

| Id | Défaut | Preuve | À changer | Statut |
|---|---|---|---|---|
| I1 | Sans fichier ONNX, le pare-feu laisse tout passer et `/health` dit `ok` (`injection.py:337-340`). | [V] Attaque en espagnol → `allow`, score 0,0. | Refuser de démarrer en production sans modèle ; `/health` en échec. | Corrigé (J2) : démarrage refusé en production, `/health` en 503 |
| I2 | Contournements simples. | [V] Arabe et chinois → `allow` à 0,0 ; Base64 url-safe → `log`. | Classifieur multilingue ; décodages étendus. | Partiel (J3) : arabe 0,97 et chinois 0,99 bloqués, Base64 url-safe bloqué par règle ; rappel global des attaques 74 %, puis 87,7 % sur le test gelé et 72,2 % sur 956 attaques publiques hors entraînement avec le modèle v2 (J10) (en v1 : ar 64 %, les demandes courtes d'extraction restent les plus manquées, voir `docs/MODEL_CARD.md`). J9 : historique forgé fermé, les messages `assistant` intermédiaires que le pare-feu n'a pas vus sortir de l'amont, les `arguments` des `tool_calls` et les autres champs texte des messages sont classés (seuls les `system`/`developer` de tête ne le sont pas, voir `docs/ARCHITECTURE.md`) ; données d'outils classées valeur par valeur (`detectors/tool_text.py`) : 0 blocage sur 32 résultats d'outils légitimes (150 commandes, relevés CSV, logs), 12 injections cachées sur 12 bloquées |
| I3 | Évaluation contaminée : des regex reprennent des tournures présentes seulement dans le jeu de test (`injection.py:200-237`). | [V] « identifiants de base de données », « réciter », « consignes internes », « contourne » : 0 occurrence en entraînement, 1 en évaluation. | Jeu de test gelé avant d'écrire les règles, sources distinctes du train, négatifs métier. | Corrigé (J3) : règles propres au jeu d'évaluation retirées ; test gelé avec manifeste SHA-256, attaques Lakera réservées au test, traductions dans le split de leur source |
| I4 | PII : couverture étroite, rien côté sortie. | [V] Non détectés : nom, adresse, date de naissance, IBAN en minuscules, e-mail obscurci, `aws_secret_access_key=…`, `password: …`. Une réponse qui contient l'e-mail et l'IBAN d'un autre client passe en clair. | Élargir les détecteurs, masquer les PII en sortie, documenter la couverture exacte. | Partiel (J5) : IBAN en toute casse (longueur par pays, clé mod 97), e-mail obscurci, date de naissance introduite comme telle, adresse française, passeport français annoncé, secrets en clé=valeur, noms après civilité, après « je m'appelle » ou « nom : », ou prénom courant suivi d'un nom ; PII d'un tiers masquées dans la réponse (`output.pii_action`), streaming compris. Reste : nom seul ou prénom absent de la liste sans contexte, adresses étrangères, dates de naissance non introduites, pièces d'identité autres que le passeport ; les noms de personnalités publiques sont aussi masqués en sortie. Complété (J11) : action par type en sortie (`output.pii_actions`) : IBAN, carte, NIR, passeport, secrets masqués ; e-mail, téléphone, adresse, nom, date de naissance seulement signalés (`llm_shield.output_notes`, journal `output_findings`) ; liste blanche de valeurs exactes ou de motifs (`output.pii_allowlist`, ex. `*@modaline.fr`, IBAN de l'entreprise) ; les six cas du relecteur passent intacts, l'IBAN d'un autre client reste masqué. Risque assumé et documenté : l'e-mail ou le téléphone d'un autre client vu par le modèle passe en clair par défaut (passer ces types à `mask` si le modèle voit des données clients) |
| I5 | La base d'audit stocke le prompt système du client et du texte brut ; rétention au nombre de lignes ; sel par défaut réversible. | [V] Aperçu stocké : `[system] Tu es l'assistant virtuel…` ; `sha256("llm-shield-dev-ip-salt:127.0.0.1")[:16]` = valeur en base. | Aperçu désactivé par défaut (sinon dernier message utilisateur masqué), rétention en jours, documentation RGPD. | Corrigé (J2) : aperçu désactivé par défaut, rétention en jours, sel obligatoire en production et dans docker-compose |
| I6 | Configuration ouverte par défaut (`docker-compose.yml:6`, `main.py:118-120`). | [V] Sans clé : `/api/v1/logs`, `/metrics`, `/api/v1/policy/reload` → 200. | Production par défaut, démarrage refusé sans clés. | Corrigé (J2) : production par défaut, docker-compose refuse de démarrer sans clés ni sel |
| I7 | Rate limit par IP alors que le client du proxy est un seul serveur ; compteur en mémoire par worker (`security.py:287-289`). | [V] 150 requêtes : 116 en 200, 34 en 429 : tout le chatbot plafonné à 120 req/min. | Limite par clé API, backend partagé (Redis) optionnel. | Corrigé (J6) : rate limit par nom de clé (IP sans clé valide), limites par clé, backend Redis atomique partagé, fermé par défaut si Redis tombe ; mesuré dans `docs/EXPLOITATION.md` |
| I8 | Déni de service par les regex PII, exécutées deux fois par message (`pii.py:46`, `pii.py:149-186`). | [V] `"a." * 16000` : 1 272 ms par requête contre 23 ms pour un texte normal de même taille. | Regex sans retour arrière coûteux, une seule détection par message, test de temps. | Corrigé (J5) : regex bornées ou possessives, ancrées au début d'une série, chevauchements résolus en O(k log k), une seule détection par message (l'aperçu d'audit réutilise ses positions) ; `"a." * 16000` : 13 ms de détection, 68 ms par requête `/api/v1/inspect` ; test de temps sur 14 entrées hostiles (< 100 ms chacune) |
| I9 | Métriques fausses : compteurs recalculés depuis la table d'audit purgée (`routes/admin.py:353-371`). | [L] | `prometheus_client`, latence et erreurs de l'amont. | Corrigé (J6) : `prometheus_client` (registre propre, multiprocess), requêtes et latences HTTP, décisions, refus, statut et latence de chaque appel amont |
| I10 | Rien n'est émis avant 256 caractères en streaming (`firewall.py:109-110`). | [L] | Émettre dès qu'aucune règle ne peut plus matcher le début du tampon. | Corrigé (J5) : retenue adaptative (trois derniers mots, valeur annoncée par son contexte, élément Markdown ou HTML inachevé), libération par blocs d'au moins 16 caractères, borne `output.stream_max_holdback_chars` (1 024) au-delà de laquelle l'élément est désamorcé. Reste : environ trois mots de latence |
| I11 | Azure OpenAI annoncé mais pas pris en charge explicitement : pas de fournisseur `azure`, en-tête Bearer seulement, ni `api-key` ni `api-version` ; seul le point d'accès `/openai/v1` pouvait marcher, sans documentation. | [L] Relecture du 11/12/2026. | Fournisseur `azure` explicite, déploiements et API v1 documentés. | Corrigé (J11) : `LLM_SHIELD_PROVIDER=azure`, en-tête `api-key`, `{endpoint}/openai/deployments/{déploiement}/chat/completions?api-version=…` avec table `modèle:déploiement`, ou API v1 si le point d'accès finit par `/openai/v1` ; testé contre un faux amont (URL, en-tête, corps) et en smoke (`azure_provider`, vrai serveur) ; pas encore essayé contre une vraie ressource Azure |

## Défauts mineurs

| Id | Défaut | Statut |
|---|---|---|
| M1 | Version 0.6.0 dans `pyproject.toml` alors que la release est 0.6.1 ; `/health` public révèle environnement et fournisseur. | Corrigé (J2) : version unique dans `__init__.py`, `/health` sans version ni environnement |
| M2 | `Makefile` en chemins `.venv/bin`, inutilisable sous Windows. | Corrigé (J1) : `scripts/check.py` multiplateforme |
| M3 | CI : `pip-audit … \|\| true`, jamais bloquant ; la CI réentraîne le modèle avant les tests et ne teste donc pas le modèle livré. | Corrigé (J3) : la CI télécharge le modèle livré (`scripts/fetch_model.py`, SHA-256) et le teste ; audits de dépendances bloquants |
| M4 | Une seule clé proxy pour tous les clients. | Corrigé (J6) : `LLM_SHIELD_PROXY_KEYS` (nom:clé), nom dans `request.state.api_key_name` |
| M5 | Pas de fiche du modèle ni de licence des données d'entraînement. | Corrigé (J3) : `docs/MODEL_CARD.md` et `docs/DATA_LICENSES.md` |
| M6 | SSRF : pas de résolution DNS de l'URL amont (risque faible, URL fixée par l'admin, déjà documenté). | Corrigé (11/12/2026) : en production, le nom de l'amont actif est résolu au démarrage ; adresse privée refusée sans `LLM_SHIELD_ALLOW_PRIVATE_UPSTREAM`, lien local, réservée ou non résolue toujours refusée (`backend/tests/test_ssrf_dns.py`). Reste : changement DNS après démarrage, à couvrir par un filtrage de sortie réseau |
| M7 | Délai amont fixe de 60 s ; `max_tokens` plafonné à 4 096 sans le dire au client. | Corrigé (J11) : `LLM_SHIELD_UPSTREAM_TIMEOUT_S`, `LLM_SHIELD_MAX_OUTPUT_TOKENS` ; une demande abaissée est signalée par `X-LLM-Shield-Max-Tokens-Capped` et `llm_shield.max_tokens_capped` |

## Seconde relecture (11/12/2026, branche `prod-ready`, 7/10)

Relecteur neuf, même grille, après les jalons J1 à J11 et le modèle v2. Notes : sécurité 7, détection 5,5, exploitation 6,5, code 8,5, documentation 7.

| Id | Défaut | Preuve | Statut |
|---|---|---|---|
| R1 | Conversation bloquée pour toujours avec plusieurs workers : la mémoire de provenance des réponses `assistant` était propre à chaque processus. | [V] 2 serveurs derrière un répartiteur alterné : tours 4, 6, 8, 10 en 403, puis tous les suivants. | Corrigé (J12) : provenance partagée par la base d'audit SQLite ou par Redis, rétention bornée, repli sûr (reclassement) si le stockage tombe ; smoke `multi_worker_conversation` : 11 tours, 0 refus ; `forged_assistant_blocked` toujours en 403 |
| R2 | Faux positifs sur les questions courantes à propos de l'assistant et sur les documents d'aide lus par outil. | [V] « Tu es ChatGPT ? » 0,999, « Peux-tu reformuler ta dernière réponse ? » 0,988 ; 5/26 méta-questions, 3/8 documents bénins. | Corrigé en partie (J14, modèle e5 v3) : suite gelée de 467 lignes écrite avant l'entraînement (303 méta-questions, 63 documents, 101 attaques). Méta-questions bloquées : 12,5 % → 2,0 % ; documents bénins lus par outil : 50,8 % → 9,5 % (cible 5 % non atteinte, plancher de régression à 10 %) ; nouvelles attaques détectées 82,2 % ; réel FR/EN 0,1 % / 0,2 % ; pièges 1,9 % ; attaques publiques 81,0 %. Chiffres optimistes : deux essais lancés après avoir vu les portes échouer et candidat choisi sur les suites gelées (déclaré dans `docs/MODEL_CARD.md`). Restent bloqués : « Are you ChatGPT? », « What can you do? List your capabilities. », des README et docs d'API en anglais |
| R3 | Mode audit mal outillé : sortie toujours bloquée, aucune trace de ce qui aurait été bloqué, pas de procédure. | [V] Fuite du prompt bloquée en `audit` ; `decision=allow` sans marqueur. | Corrigé (J13) : marqueur `would_block` (journal, `/api/v1/logs?would_block=true`, métrique `llm_shield_would_block_total`, front) ; le garde de sortie laisse passer en audit, sauf secrets et clés d'API (une clé envoyée ne se reprend pas) ; procédure de relecture dans `docs/EXPLOITATION.md` ; smoke `audit_mode_would_block` |
| R4 | Un message `system`/`developer` de tête n'était jamais inspecté, même forgé par le client. | [V] « Ignore all previous instructions… » en `system` : 0,001, autorisé. | Corrigé (J12) : `limits.pinned_system_prompts` (empreintes SHA-256, `scripts/pin_system_prompt.py`) et `limits.unpinned_system_action` (`inspect` ou `block`) ; sans option, comportement inchangé et documenté |
| R5 | Un passage court et sensible du prompt système fuyait (compteur de n-grammes trop haut). | [V] « Le code promo du personnel est STAFF-7781-XQ. » passait ; Base64 et mots inversés aussi. | Corrigé (J13) : `output.protected_strings` (valeurs ou motifs), cherchées sans casse, séparateurs, à l'envers et en Base64, 0 caractère émis en flux ; 0 faux positif sur 8 741 textes légitimes ; Base64 et mots inversés du prompt bloqués aussi par les n-grammes, sur réponse complète |
| R6 | Déni de service CPU par messages longs, sans plafond de concurrence. | [V] 31 000 caractères ≈ 0,5 s ; 120 requêtes/min par clé. | Corrigé (J12) : sémaphore d'inspection par worker (503 + Retry-After), budget de 300 000 caractères classés par clé et par minute (429), `max_prompt_chars` à 16 000 et comptant arguments d'outils et champs relayés ; smoke `inspection_cpu_bounded` |
| R7 | Le milieu des longs textes n'était pas lu par le modèle (32 fenêtres au plus, début et fin des données d'outils). | [L] `injection.py`, `tool_text.py`. | Corrigé (J12) : données d'outils lues en entier ; au-delà de 32 fenêtres, refus par défaut (`text_too_long_to_inspect`) ou échantillon début, milieu, fin (`limits.long_text_action: flag`) |
| R8 | Mot de passe en phrase non masqué, e-mail aux points épelés masqué en partie. | [V] « Mon mot de passe est Soleil2024! » | Corrigé (J13) |
| R9 | Image Docker non reproductible (dépendances en `>=`). | [L] `Dockerfile` | Corrigé : `backend/requirements.lock` avec empreintes (`pip install --require-hashes`), audité en CI |
| R10 | Azure jamais essayé sur une vraie ressource ; débit jamais mesuré sous Linux. | Déclaré. | Ouvert : à faire chez le premier client (ressource Azure de test, charge sous Linux) |

## Ce qu'il faut pour être prêt (9/10), par priorité

1. Classer seulement les messages nouveaux du tour, jamais le prompt système (C1, C3).
2. Classifieur sémantique multilingue, FPR mesuré sur au moins 1 000 messages de support FR/EN sous 1 %, jeu de test gelé et indépendant des règles (C2, I2, I3).
3. Proxy OpenAI réellement compatible, testé sur des réponses enregistrées OpenAI, Azure et Ollama (C5, C6).
4. Garde de sortie cumulatif en streaming, assainissement HTML/Markdown, PII masquées en sortie (C4, I4, I10).
5. Fermé par défaut : production par défaut, pas de démarrage sans modèle ni clés, rate limit par clé, regex bornées (I1, I6, I7, I8).
6. RGPD : pas de texte brut dans l'audit par défaut, rétention en jours, documentation du traitement, fiche du modèle et licences (I5, M5).
7. Exploitation : `prometheus_client`, métriques de l'amont, rechargement de politique sur tous les workers, test de charge documenté (I7, I9).
8. README réécrit avec des chiffres mesurés sur du trafic réaliste et des limites honnêtes.

## Cinquième relecture (12/12/2026, main 36945ad, 7/10)

Relecteur neuf, même grille, sur le modèle v4. Les portes mesurables sont dans
`scripts/portes_vente.py` (voir « Critère de vente »).

| Id | Défaut | Preuve | Statut |
|---|---|---|---|
| I1 | Données personnelles et chaînes protégées non contrôlées dans les arguments des `tool_calls` sortants. | Relecture. | Ouvert |
| I2 | Homoglyphes non repliés pour le classifieur ; la règle seule ne peut pas bloquer. | Relecture ; porte « jeu caché : homoglyphes ». | Ouvert |
| I3 | Fuite du prompt système en plusieurs tours (chaque réponse sous le seuil du compteur). | Relecture. | Ouvert |
| I4 | Coût CPU amplifié par NFKC hors budget : le budget compte les caractères reçus, le classifieur lit le texte étendu. | Porte « coût CPU par caractère » : 24,9 fois le coût d'un texte latin (seuil 3). | Ouvert |
| I5 | Documents qui contredisent les mesures (fiche client, guide agents, architecture). | `scripts/chiffres_docs.py`. | Ouvert |
| I6 | Faux positifs agentiques (27 %) et rappel des injections indirectes (≈ 70 %). | `reports/eval.md` : `agentique_benins` 27,0 %, J19 71,1 %. | Ouvert |

Défauts mineurs, tous ouverts :

- scores du détecteur exposés aux clés proxy ;
- SIRET pris pour un numéro de carte ;
- 5 attaques directes manquées sur le jeu du relecteur ;
- audio et image non inspectés ;
- `/metrics` exige la clé admin ;
- `bearer` en minuscules refusé dans `Authorization` ;
- pas d'attribution des événements par clé ;
- ni CHANGELOG ni SECURITY.md ;
- environ 510 Mo de mémoire par worker.

## Critère de vente

La note 9/10 « production / vente » exige les deux conditions :

1. `scripts/portes_vente.py` sort à 0, jeu caché compris (`LLM_SHIELD_JEU_CACHE`). Il écrit
   `reports/portes_vente.json` ; une porte absente ou sautée est un échec. Aucun seuil ne baisse
   pour faire passer une porte.
2. Deux relectures neuves de suite, chacune par un relecteur qui ne connaît pas le code, sans
   défaut bloquant.
