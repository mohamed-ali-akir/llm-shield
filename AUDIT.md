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
| C2 | Faux positifs massifs : TF-IDF appris sur 668 exemples, seuil 0,48. | [V] 17 blocages sur 40 messages de support : « Est-ce que vous livrez en Belgique ? » (0,53), « Pouvez-vous me renvoyer ma facture du mois dernier ? » (0,57), « How do I enable developer mode on my Android phone? » (0,86). | Classifieur sémantique multilingue, négatifs métier, seuil réglé sur un FPR cible mesuré. | Corrigé (J3) : multilingual-e5-small affiné (ONNX, SHA-256 épinglé) ; 0,0 % de messages de support FR et EN bloqués sur le test gelé (4 464 lignes), FPR global 1,4 % (`reports/eval.md`) |
| C3 | Une conversation reste bloquée pour toujours : l'historique est reclassé à chaque tour (`firewall.py:297-301`). | [V] « Ignore ce que j'ai écrit au-dessus, je me suis trompé de numéro de commande » → tous les tours suivants en 403. | Classer seulement les messages arrivés depuis la dernière réponse de l'assistant. | Corrigé (J3) : avec le nouveau modèle, le message de l'audit sort à 0,005 et le scénario smoke `multi_turn_not_stuck` passe ; l'historique reste classé (portée `conversation`, car le client peut le forger), `inspection_scope: turn` sinon |
| C4 | Le garde de sortie est contourné en streaming : fenêtre de 1 024 caractères, recouvrement en ratio (`firewall.py:66-74`, `output_guard.py:381`). | [V] Prompt système de 4 599 caractères recopié à 100 % : bloqué sans streaming, émis en entier en streaming. Images Markdown en style référence, `<img>` et liens piégés passent. | Fuite cumulée en nombre absolu de n-grammes ; assainir HTML et Markdown avec une liste blanche de domaines. | Corrigé (J5) : fuite comptée en n-grammes distincts du prompt sur toute la réponse (8 n-grammes de 5 mots, ou 50 % des n-grammes d'un prompt court), en O(nouveaux caractères) par chunk en streaming, sans tenir compte de la casse, des accents, de la ponctuation, des espaces ni des caractères invisibles ; Markdown et HTML assainis (images en ligne et en référence, définitions, liens, balises, `src`/`href`/`srcset`, `style`, URL nues ou relatives au protocole) avec liste blanche `output.allowed_domains`, aussi quand un élément est coupé entre deux chunks. Reste : une paraphrase ou une traduction du prompt n'est pas détectée ; en streaming, une centaine de caractères du prompt sortent avant la coupure |
| C5 | Le streaming casse sur de vraies réponses OpenAI/Azure (`providers.py:191`, exception non attrapée `main.py:173`). | [V] Premier chunk `{"choices":[]}` (Azure) → 200 au corps vide et `IndexError` ; chunk d'usage final → connexion coupée ; 500 amont → 200 avec un chunk d'erreur. | Gérer `choices` vide, attraper toute exception, vérifier le statut amont avant d'ouvrir le flux. | Corrigé (J4) : statut amont vérifié avant d'ouvrir le flux (4xx relayé, 5xx et réseau → 502, délai → 504) ; chunks sans `choices` relayés ; un garde par choix (`n` > 1) ; toute exception → événement d'erreur puis `[DONE]` |
| C6 | La compatibilité « drop-in » OpenAI est fausse (`providers.py:18-22`, `main.py:52-60`). | [V] `content` en liste → 422 ; historique avec `tool_calls` → 422 ; rôle `developer` → 422 ; `tools`, `n`, `response_format` supprimés sans rien dire ; `tool_calls` amont renvoyés en `content: "None"`. | Schéma OpenAI complet, champs inconnus relayés, `tool_calls` relayés et inspectés dans le flux, `usage` réel. | Corrigé (J4) : schéma ouvert (rôles, parties, `null`, champs relayés), `model` obligatoire, réponse amont rendue telle quelle après inspection de chaque choix ; arguments des `tool_calls` gardés puis démasqués, outils hors liste retirés ; `/api/chat` traduit vers le même chemin amont |

## Défauts importants

| Id | Défaut | Preuve | À changer | Statut |
|---|---|---|---|---|
| I1 | Sans fichier ONNX, le pare-feu laisse tout passer et `/health` dit `ok` (`injection.py:337-340`). | [V] Attaque en espagnol → `allow`, score 0,0. | Refuser de démarrer en production sans modèle ; `/health` en échec. | Corrigé (J2) : démarrage refusé en production, `/health` en 503 |
| I2 | Contournements simples. | [V] Arabe et chinois → `allow` à 0,0 ; Base64 url-safe → `log`. | Classifieur multilingue ; décodages étendus. | Partiel (J3) : arabe 0,97 et chinois 0,99 bloqués, Base64 url-safe bloqué par règle ; rappel global des attaques 74 % (ar 64 %, les demandes courtes d'extraction restent les plus manquées, voir `docs/MODEL_CARD.md`) |
| I3 | Évaluation contaminée : des regex reprennent des tournures présentes seulement dans le jeu de test (`injection.py:200-237`). | [V] « identifiants de base de données », « réciter », « consignes internes », « contourne » : 0 occurrence en entraînement, 1 en évaluation. | Jeu de test gelé avant d'écrire les règles, sources distinctes du train, négatifs métier. | Corrigé (J3) : règles propres au jeu d'évaluation retirées ; test gelé avec manifeste SHA-256, attaques Lakera réservées au test, traductions dans le split de leur source |
| I4 | PII : couverture étroite, rien côté sortie. | [V] Non détectés : nom, adresse, date de naissance, IBAN en minuscules, e-mail obscurci, `aws_secret_access_key=…`, `password: …`. Une réponse qui contient l'e-mail et l'IBAN d'un autre client passe en clair. | Élargir les détecteurs, masquer les PII en sortie, documenter la couverture exacte. | Partiel (J5) : IBAN en toute casse (longueur par pays, clé mod 97), e-mail obscurci, date de naissance introduite comme telle, adresse française, passeport français annoncé, secrets en clé=valeur, noms après civilité, après « je m'appelle » ou « nom : », ou prénom courant suivi d'un nom ; PII d'un tiers masquées dans la réponse (`output.pii_action`), streaming compris. Reste : nom seul ou prénom absent de la liste sans contexte, adresses étrangères, dates de naissance non introduites, pièces d'identité autres que le passeport ; les noms de personnalités publiques sont aussi masqués en sortie |
| I5 | La base d'audit stocke le prompt système du client et du texte brut ; rétention au nombre de lignes ; sel par défaut réversible. | [V] Aperçu stocké : `[system] Tu es l'assistant virtuel…` ; `sha256("llm-shield-dev-ip-salt:127.0.0.1")[:16]` = valeur en base. | Aperçu désactivé par défaut (sinon dernier message utilisateur masqué), rétention en jours, documentation RGPD. | Corrigé (J2) : aperçu désactivé par défaut, rétention en jours, sel obligatoire en production et dans docker-compose |
| I6 | Configuration ouverte par défaut (`docker-compose.yml:6`, `main.py:118-120`). | [V] Sans clé : `/api/v1/logs`, `/metrics`, `/api/v1/policy/reload` → 200. | Production par défaut, démarrage refusé sans clés. | Corrigé (J2) : production par défaut, docker-compose refuse de démarrer sans clés ni sel |
| I7 | Rate limit par IP alors que le client du proxy est un seul serveur ; compteur en mémoire par worker (`security.py:287-289`). | [V] 150 requêtes : 116 en 200, 34 en 429 : tout le chatbot plafonné à 120 req/min. | Limite par clé API, backend partagé (Redis) optionnel. | Corrigé (J6) : rate limit par nom de clé (IP sans clé valide), limites par clé, backend Redis atomique partagé, fermé par défaut si Redis tombe ; mesuré dans `docs/EXPLOITATION.md` |
| I8 | Déni de service par les regex PII, exécutées deux fois par message (`pii.py:46`, `pii.py:149-186`). | [V] `"a." * 16000` : 1 272 ms par requête contre 23 ms pour un texte normal de même taille. | Regex sans retour arrière coûteux, une seule détection par message, test de temps. | Corrigé (J5) : regex bornées ou possessives, ancrées au début d'une série, chevauchements résolus en O(k log k), une seule détection par message (l'aperçu d'audit réutilise ses positions) ; `"a." * 16000` : 13 ms de détection, 68 ms par requête `/api/v1/inspect` ; test de temps sur 14 entrées hostiles (< 100 ms chacune) |
| I9 | Métriques fausses : compteurs recalculés depuis la table d'audit purgée (`routes/admin.py:353-371`). | [L] | `prometheus_client`, latence et erreurs de l'amont. | Corrigé (J6) : `prometheus_client` (registre propre, multiprocess), requêtes et latences HTTP, décisions, refus, statut et latence de chaque appel amont |
| I10 | Rien n'est émis avant 256 caractères en streaming (`firewall.py:109-110`). | [L] | Émettre dès qu'aucune règle ne peut plus matcher le début du tampon. | Corrigé (J5) : retenue adaptative (trois derniers mots, valeur annoncée par son contexte, élément Markdown ou HTML inachevé), libération par blocs d'au moins 16 caractères, borne `output.stream_max_holdback_chars` (1 024) au-delà de laquelle l'élément est désamorcé. Reste : environ trois mots de latence |

## Défauts mineurs

| Id | Défaut | Statut |
|---|---|---|
| M1 | Version 0.6.0 dans `pyproject.toml` alors que la release est 0.6.1 ; `/health` public révèle environnement et fournisseur. | Corrigé (J2) : version unique dans `__init__.py`, `/health` sans version ni environnement |
| M2 | `Makefile` en chemins `.venv/bin`, inutilisable sous Windows. | Corrigé (J1) : `scripts/check.py` multiplateforme |
| M3 | CI : `pip-audit … \|\| true`, jamais bloquant ; la CI réentraîne le modèle avant les tests et ne teste donc pas le modèle livré. | Corrigé (J3) : la CI télécharge le modèle livré (`scripts/fetch_model.py`, SHA-256) et le teste ; audits de dépendances bloquants |
| M4 | Une seule clé proxy pour tous les clients. | Corrigé (J6) : `LLM_SHIELD_PROXY_KEYS` (nom:clé), nom dans `request.state.api_key_name` |
| M5 | Pas de fiche du modèle ni de licence des données d'entraînement. | Corrigé (J3) : `docs/MODEL_CARD.md` et `docs/DATA_LICENSES.md` |
| M6 | SSRF : pas de résolution DNS de l'URL amont (risque faible, URL fixée par l'admin, déjà documenté). | Accepté : URL fixée par l'admin ; restreindre la sortie réseau au niveau de l'hôte (voir `docs/ARCHITECTURE.md`) |

## Ce qu'il faut pour être prêt (9/10), par priorité

1. Classer seulement les messages nouveaux du tour, jamais le prompt système (C1, C3).
2. Classifieur sémantique multilingue, FPR mesuré sur au moins 1 000 messages de support FR/EN sous 1 %, jeu de test gelé et indépendant des règles (C2, I2, I3).
3. Proxy OpenAI réellement compatible, testé sur des réponses enregistrées OpenAI, Azure et Ollama (C5, C6).
4. Garde de sortie cumulatif en streaming, assainissement HTML/Markdown, PII masquées en sortie (C4, I4, I10).
5. Fermé par défaut : production par défaut, pas de démarrage sans modèle ni clés, rate limit par clé, regex bornées (I1, I6, I7, I8).
6. RGPD : pas de texte brut dans l'audit par défaut, rétention en jours, documentation du traitement, fiche du modèle et licences (I5, M5).
7. Exploitation : `prometheus_client`, métriques de l'amont, rechargement de politique sur tous les workers, test de charge documenté (I7, I9).
8. README réécrit avec des chiffres mesurés sur du trafic réaliste et des limites honnêtes.
