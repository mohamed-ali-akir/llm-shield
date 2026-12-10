# Apprendre avec LLM-Shield

Ce document résume, jalon par jalon, les choix techniques majeurs, les leçons d'architecture et des questions de test / entretien pour maîtriser tout le projet.

---

## J1 — Socle et outillage

### Choix techniques et alternatives écartées
1. **Commande unique `make check` + hook git `pre-commit`**
   - *Choix* : centraliser `ruff` (format + lint), `mypy --strict`, `pytest`, `tsc --noEmit`, `vitest` et `vite build` dans une seule commande `make check`, déclenchée automatiquement à chaque commit via `.githooks/pre-commit`.
   - *Alternative écartée* : lancer chaque outil à la main ou compter uniquement sur la CI distante. Le blocage local empêche d'introduire une régression ou une erreur de typage dès la source.
2. **Backend FastAPI servant le frontend React buildé (mono-conteneur)**
   - *Choix* : compiler le frontend Vite/React/Tailwind dans `frontend/dist/` et le servir directement depuis FastAPI en production, tout en gardant un dev server Vite indépendant.
   - *Alternative écartée* : déployer un reverse-proxy Nginx séparé + 2 conteneurs. Pour un outil open-source de sécurité qu'un développeur veut tester en une commande, le mono-conteneur réduit drastiquement la friction.
3. **Configuration strictement typée dès J1 (`pyproject.toml` + `tsconfig.json`)**
   - *Choix* : activer `mypy --strict` et TypeScript `strict: true` avant d'écrire la moindre logique métier.
   - *Alternative écartée* : ajouter le typage à la fin (ce qui coûte souvent 5× plus cher et laisse passer des bugs de `None`/null).

### Leçon clé
Ce qui ne doit jamais arriver (secrets commités, code qui ne compile pas, tests cassés) doit être bloqué par un **mécanisme automatique** (`.gitignore`, hook `pre-commit`, CI), pas seulement par une consigne écrite.

### Questions d'entretien / auto-test (J1)
1. **Pourquoi configurer `core.hooksPath .githooks` plutôt que de laisser le hook dans `.git/hooks/` ?**
   - *Piste de réponse* : `.git/hooks/` n'est pas versionné par Git. Mettre le hook dans `.githooks/` permet de le partager dans le dépôt avec toute l'équipe et d'avoir le même garde-fou partout.
2. **Quelle différence y a-t-il entre `ruff` (linter/formatter), `mypy` (vérificateur de types statique) et `pytest` (tests dynamiques), et pourquoi les trois sont-ils complémentaires ?**
   - *Piste de réponse* : `ruff` attrape style, imports inutilisés et anti-patterns syntaxiques ; `mypy` vérifie la cohérence des contrats de types sans exécuter le code ; `pytest` vérifie le comportement réel à l'exécution sur des scénarios et cas limites.

---

## J2 — Détection & masquage PII réversible + politiques YAML

### Choix techniques et alternatives écartées
1. **Validations mathématiques en plus des regex (ISO 13616 mod 97 pour IBAN, Luhn pour CB, clé mod 97 pour NIR)**
   - *Choix* : filtrer chaque candidat numérique par sa somme de contrôle officielle avant de le déclarer comme PII.
   - *Alternative écartée* : regex pure sur 15–16 chiffres. Une regex seule déclenche des faux positifs constants sur les numéros de commande, timestamps ou IDs techniques.
2. **Séparation stricte entre `_RawSpan` (interne) et `PIIMatch` (public)**
   - *Choix* : le modèle Pydantic `PIIMatch` ne possède même pas de champ pour la valeur brute ; seule la position, le type, la confiance et le placeholder (`[EMAIL_1]`) peuvent sortir du module.
   - *Alternative écartée* : stocker la valeur brute dans le modèle et penser à la filtrer avant de logger. En l'excluant du schéma de données, on rend la fuite structurellement impossible.
3. **Résolution de chevauchements par priorité métier**
   - *Choix* : classer les entités par priorité (`api_key` > `iban` > `credit_card` > `nir` > `email` > `phone` > `ipv4`) puis longueur décroissante.
   - *Alternative écartée* : remplacer les regex les unes après les autres sur la chaîne (ce qui casserait un IBAN contenant une sous-séquence ressemblant à un numéro de téléphone).

### Leçon clé
Un masqueur PII utile en production doit être **déterministe par requête** (`alice@example.fr` → toujours `[EMAIL_1]` dans tout le prompt) pour que le LLM conserve la cohérence coréférentielle, puis **réversible** (`unmask`) afin de restituer une réponse exploitable à l'utilisateur final sans jamais avoir envoyé la donnée sensible au fournisseur cloud.

### Questions d'entretien / auto-test (J2)
1. **Pourquoi l'algorithme de Luhn ne suffit-il pas à lui seul à éviter tous les faux positifs sur les numéros de carte bancaire ?**
   - *Piste de réponse* : environ 1 nombre aléatoire sur 10 passe Luhn (modulo 10) ; on rejette donc aussi les suites identiques (`0000...`), on vérifie la longueur (13–19 chiffres) et on donne priorité aux entités plus structurées (IBAN, NIR).
2. **Pourquoi stocker la correspondance `[EMAIL_1] ↔ valeur brute` uniquement en mémoire par requête plutôt que dans SQLite ?**
   - *Piste de réponse* : stocker la table de correspondance en base reviendrait à créer un coffre de données personnelles (RGPD, durée de conservation, chiffrement au repos, surface d'attaque) alors qu'elle n'est utile que pendant la durée de vie de la requête HTTP.

---

## J3 — Détection de prompt injection (heuristiques + ONNX CPU) & inspecteur de sortie

### Choix techniques et alternatives écartées
1. **Détection hybride (heuristiques explicables + classifieur ML exporté en ONNX)**
   - *Choix* : combiner des règles explicables (délimiteurs `</system>`, base64, caractères invisibles zero-width, homoglyphes, patterns FR/EN) avec un classifieur `TF-IDF + LogisticRegression` exporté en **ONNX** (`~332 Ko` sur 668 échantillons, inférence `< 0,5 ms` p95 sur CPU).
   - *Alternative écartée* : utiliser un second LLM (« LLM-as-a-judge ») sur chaque requête entrante (latence 500–2000 ms, coût ×2, et lui-même vulnérable aux injections) ou un gros transformer PyTorch (lourd en RAM et lent sans GPU).
2. **Normalisation explicite `normalize_for_ml` + séparateur espace pour la parité sklearn / ONNX**
   - *Choix* : normaliser le texte en tokens alphanumériques séparés par des espaces avant `TfidfVectorizer` et passer `options={id(tfidf): {"separators": [" "]}, id(clf): {"zipmap": False}}` à `skl2onnx`.
   - *Piège réel rencontré* : avec la tokenisation par défaut et `max_features` actif, l'écart entre scikit-learn et ONNX montait à `1,1e-2` (pruning des unigrammes avant formation des bigrammes dans ONNX). En fixant `max_features=None` et `separators=[" "]`, l'écart tombe à `7,63e-8` (précision float32).
3. **Séparation stricte `train` vs `redteam_eval` vérifiée par test**
   - *Choix* : deux fichiers JSONL disjoints, avec des *hard negatives* (questions légitimes parlant de sécurité/prompt injection) dans l'évaluation, et un test pytest qui échoue en cas de doublon.

### Leçon clé
Exporter un modèle vers **ONNX** ne suffit pas : il faut toujours écrire un **test de parité numérique** entre le framework d'entraînement (`scikit-learn`) et le runtime d'inférence (`onnxruntime`) pour détecter les écarts silencieux de prétraitement ou de tokenisation.

### Questions d'entretien / auto-test (J3)
1. **Pourquoi inclure des « hard negatives » (prompts légitimes contenant les mots « prompt injection » ou « system prompt ») dans le jeu d'évaluation ?**
   - *Piste de réponse* : un détecteur naïf basé uniquement sur des mots-clés bloquerait des utilisateurs légitimes (ex. un développeur qui demande comment sécuriser son app). Les *hard negatives* mesurent la vraie capacité de généralisation et le taux de faux positifs.
2. **Pourquoi utiliser `onnxruntime` en production plutôt que de sérialiser le pipeline `scikit-learn` avec `pickle` / `joblib` ?**
   - *Piste de réponse* : `pickle` présente un risque d'exécution de code arbitraire au chargement et dépend de la version exacte de Python/scikit-learn. ONNX est un format portable, sûr, indépendant du langage et optimisé pour l'inférence CPU.

---

## J4 — Proxy HTTP asynchrone (OpenAI & Ollama, streaming SSE) & audit SQLite

### Choix techniques et alternatives écartées
1. **API drop-in compatible OpenAI (`/v1/chat/completions`) et Ollama (`/api/chat`)**
   - *Choix* : respecter exactement le format de requête/réponse (y compris le streaming Server-Sent Events `data: {...}\n\ndata: [DONE]\n\n`) pour que n'importe quelle application existante s'intègre en changeant une seule ligne (`base_url`).
   - *Alternative écartée* : inventer un SDK propriétaire obligeant les développeurs à réécrire leurs appels LLM.
2. **`StreamingUnmasker` avec tampon glissant sur `[` pour le streaming SSE**
   - *Choix* : lorsqu'un LLM renvoie `[EMAIL_1]` découpé sur plusieurs chunks (`"[EMA"` puis `"IL_1]"`), le tampon retient uniquement la fin à partir du dernier `[` (jusqu'à 32 caractères) avant de démasquer et flusher.
   - *Alternative écartée* : désactiver le streaming ou tout mettre en mémoire jusqu'à la fin (ce qui détruirait le temps au premier token / TTFT).
3. **Double masquage pour le journal d'audit SQLite (mode WAL)**
   - *Choix* : même lorsqu'une entité est en mode `block` (ex. `api_key`) ou `log` (ex. `ipv4`), l'aperçu enregistré dans SQLite passe par un masqueur complet (`mask_types=None`).
   - *Alternative écartée* : réutiliser le prompt destiné au LLM pour le log (qui contiendrait encore les entités `block` ou `log` en clair).

### Leçon clé
Sur un pare-feu de sécurité, le journal d'audit est souvent la **première source de fuite accidentelle** : il doit être testé explicitement en ouvrant directement le fichier SQLite pour vérifier qu'aucune PII ni clé API n'y figure en clair.

### Questions d'entretien / auto-test (J4)
1. **Quel problème pose le démasquage PII sur un flux SSE (Server-Sent Events) et comment le résoudre sans casser la latence ?**
   - *Piste de réponse* : un placeholder `[IBAN_1]` peut être coupé entre deux tokens/chunks réseau. Il faut un petit tampon qui ne retient le flux que lorsqu'un `[` ouvert sans `]` fermé apparaît en fin de chunk, tout en flushant le reste immédiatement.
2. **Pourquoi activer `PRAGMA journal_mode=WAL` sur SQLite dans une API FastAPI ?**
   - *Piste de réponse* : le mode Write-Ahead Logging permet aux lecteurs (ex. le dashboard qui interroge `/api/v1/logs` et `/api/v1/stats`) de lire sans bloquer les écrivains (les requêtes proxy qui insèrent des événements), tout en protégeant les écritures concurrentes par un verrou.

---

## J5 — Banc de Red-Teaming CLI & métriques reproductibles

### Choix techniques et alternatives écartées
1. **Évaluation complète avec seuils bloquants en CI (`min_f1`, `max_fpr`, `max_p95_ms`)**
   - *Choix* : traiter la sécurité IA comme des tests de non-régression quantitatifs (matrice de confusion, Précision, Rappel, F1, taux de faux positifs, latences p50/p95/p99, code retour 1 si un seuil échoue).
   - *Alternative écartée* : tester manuellement 3 prompts dans le navigateur à chaque changement (non reproductible et aveugle aux régressions sur les faux positifs).
2. **Warmup ONNX avant mesure des percentiles de latence**
   - *Choix* : exécuter une inférence de chauffe avant la boucle de benchmark afin que `p95` et `p99` reflètent la latence réelle en régime permanent sur CPU (et non l'initialisation unique de la session ONNX).
3. **Export double JSON + Markdown**
   - *Choix* : `redteam_report.json` alimente l'API `/api/v1/redteam/latest` (et le Dashboard React), tandis que `redteam_report.md` peut être lu directement sur GitHub ou joint dans une PR.

### Leçon clé
Sur un système de sécurité, **Précision** et **Rappel** sont en tension permanente : un pare-feu qui bloque tout a un Rappel de 100 % mais un taux de faux positifs (FPR) catastrophique qui le rend inutilisable. Piloter à la fois `F1`, `FPR` et `p95` oblige à équilibrer sécurité, UX et performance.

### Questions d'entretien / auto-test (J5)
1. **Pourquoi mesurer la latence p95 et p99 plutôt que seulement la latence moyenne ?**
   - *Piste de réponse* : la moyenne masque les pics de latence (garbage collector, entrées longues, décodage base64). En production sur un proxy synchrone devant un LLM, le p95/p99 indique ce que subissent les 5 % ou 1 % de requêtes les plus lentes.
2. **Si un recruteur te demande comment réduire les faux positifs de `LLM-Shield` sans casser le rappel, quelle démarche suis-tu ?**
   - *Piste de réponse* : inspecter les faux positifs par catégorie dans le rapport Red-Team, ajouter des *hard negatives* représentatifs dans le jeu d'entraînement, réentraîner et exporter le modèle ONNX, puis comparer la courbe Précision/Rappel en ajustant `block_threshold` dans `config/policy.yaml`.

---

## J6 — Dashboard & Playground React, Docker, CI et clôture

### Choix techniques et alternatives écartées
1. **Build Docker multi-stage (Node 22 → Python 3.12-slim) avec utilisateur non-root**
   - *Choix* : compiler le bundle React/Vite/Tailwind dans une première image Node puis ne copier que `frontend/dist/` dans l'image Python finale exécutée sous `appuser` (non-root) avec `HEALTHCHECK`.
   - *Alternative écartée* : installer Node.js dans l'image Python finale ou tourner en `root` (image beaucoup plus lourde et surface d'attaque inutile).
2. **UI orientée preuve directe (Playground + Audit + Red-Team)**
   - *Choix* : afficher côte à côte le **prompt anonymisé** (ce que le LLM reçoit) et la **réponse finale démasquée** (ce que l'utilisateur voit), plus la décomposition du score (`heuristique` vs `ONNX CPU`).
   - *Alternative écartée* : un simple chat sans transparence sur les décisions internes du pare-feu.

### Leçon clé
Un projet technique de portfolio ou d'entreprise se joue aussi sur la **première minute d'essai** : un mode démo sans clé API (`mock`), un `docker compose up` et un playground pré-rempli permettent à n'importe qui de constater la valeur du système en 30 secondes.

### Questions d'entretien / auto-test (J6)
1. **Pourquoi utiliser un `Dockerfile` multi-stage et un utilisateur non-root (`USER appuser`) ?**
   - *Piste de réponse* : le multi-stage évite d'embarquer Node.js, `node_modules` et les outils de build dans l'image de production (image plus légère, moins de CVE). Exécuter le conteneur en non-root limite l'impact en cas de compromission du processus applicatif.
2. **Comment présenterais-tu `LLM-Shield` en 1 minute lors d'un entretien d'alternance IA / dev ?**
   - *Piste de réponse* : partir du problème réel en entreprise (fuites RGPD/PII et prompt injections devant les LLM), expliquer l'architecture drop-in (proxy OpenAI/Ollama + streaming SSE `O(1)` + fusion Noisy-OR pondérée avec ONNX CPU `< 1 ms` et prétraitement `prepare_for_ml` sans *train/serve skew* + SQLite WAL sans PII ni IP brute), et terminer par les chiffres vérifiés sur 189 échantillons held-out dont `deepset/prompt-injections:test` (F1 = 0,8973, ROC-AUC = 0,9599, FPR = 4,4 %, étude d'ablation 3 stratégies et CI automatisée).

---

## J7 — Durcissement OWASP Top 10 & Benchmark public `deepset/prompt-injections`

### Choix techniques et alternatives écartées
1. **Fusion probabiliste Noisy-OR pondérée au lieu de la moyenne arithmétique**
   - *Choix* : `1 - (1 - w_h * h) * (1 - w_ml * ml)` (avec poids normalisés par `max(w_h, w_ml)`).
   - *Pourquoi* : une règle heuristique absente (`h = 0`) signifie « aucun motif connu déclenché », pas « probabilité d'attaque nulle ». La moyenne 50/50 divisait par deux le score ONNX sur les paraphrases naturelles de `deepset/prompt-injections` (faisant chuter le F1 de `0,89` à `0,73`). Même lorsque l'ONNX seul atteint le même F1 (`0,8973`), la couche heuristique reste utile pour l'explicabilité (`matched_rules`), la défense déterministe hors distribution et le mode dégradé sans ONNX.
2. **Sécurité en profondeur OWASP Web + LLM**
   - *Choix* : middleware ASGI `MaxBodySizeMiddleware` (chunked-safe `413`) encapsulé dans `SecurityMiddleware` (headers CSP/XFO/nosniff y compris sur `413` et `429` + `X-Request-ID` sanitisé + rate limiter IP borné), RBAC distinct Proxy vs Admin + `ip_hash_salt` fail-closed en mode `production`, `SHA-256` ONNX fail-closed, `client_ip_hash` salé dans SQLite et `SafeStreamProcessor` en `O(1)` (fenêtre 256 chars + détection dynamique de fuite de prompt système par n-grammes).
3. **Zéro *train/serve skew*, latences mesurées par stratégie et seuil calibré sur CV**
   - *Choix* : partager une fonction unique `prepare_for_ml()` entre `train_classifier.py` et `InjectionDetector.predict_ml_score()` (sans altérer les nombres purs comme `2.0` ou `2023`), calibrer le seuil de décision sur validation croisée 5-fold (`0,48`) et mesurer séparément sur CPU le p95 de « Heuristiques seules » (`0,339 ms`), « ONNX seul » (`0,454 ms`) et « Hybride Noisy-OR » (`0,753 ms`) sur 189 échantillons held-out (`redteam_eval.jsonl` + `deepset/prompt-injections:test`), avec couverture pytest imposée `>= 85 %` (`92,7 %` atteints).

### Questions d'entretien / auto-test (J7)
1. **Pourquoi la moyenne arithmétique échoue-t-elle pour fusionner un détecteur par règles et un classifieur ML, et pourquoi Noisy-OR est-il meilleur ?**
   - *Piste de réponse* : les règles ont une forte précision mais un faible rappel (souvent `0.0`). Une moyenne arithmétique pénalise injustement le ML quand aucune règle ne matche. Noisy-OR modélise l'union probabiliste de deux détecteurs indépendants : un signal fort d'un côté suffit à déclencher, et deux signaux moyens se renforcent.
2. **Comment empêcher un attaquant de contourner une limite de taille de requête `413` en HTTP/1.1 ?**
   - *Piste de réponse* : ne pas se fier uniquement à l'en-tête `Content-Length` (absent en `Transfer-Encoding: chunked`). Il faut un middleware ASGI qui compte les octets réellement reçus au fil des chunks `http.request` et coupe dès que le plafond est dépassé.
