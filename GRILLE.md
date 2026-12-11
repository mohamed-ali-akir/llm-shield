# Grille de commercialisation — LLM-Shield

Grille figée le 10/12/2026. Elle ne se modifie pas pendant la boucle : un critère trop dur reste dur.
Seul l'utilisateur peut la changer, et chaque changement se date en bas du fichier.

## Cible

- **Forme de vente** : logiciel **installé chez le client** (Docker, auto-hébergé par la PME, devant
  son chatbot). Le vendeur facture l'installation, le réglage et un contrat de support.
- **Licence** : MIT, dépôt public. La clé de support ne bride jamais le proxy : elle donne accès au
  canal de mises à jour signées et affiche l'échéance du support dans la console.
- **Clients visés** : PME françaises qui mettent un chatbot devant OpenAI, Azure OpenAI ou Ollama,
  en changeant seulement `base_url`, avec prompt système, outils et streaming.
- **Fonctions indispensables** : tout le plan de `AUDIT.md` (« Ce qu'il faut pour être prêt »), plus
  une console d'administration, un rapport mensuel exportable pour la direction du client, et des
  mises à jour signées du modèle et des règles.
- **Fournisseurs** : tout local, 0 €. Classifieur sur CPU (ONNX). Les amonts OpenAI, Azure et Ollama
  se testent contre `scripts/fake_upstream.py` et des flux enregistrés. Aucun compte payant.
- **Client pilote** : aucun pour l'instant (action T6).
- **Démarrage de la boucle** : seulement après la fusion de la branche `prod-ready` dans `main`.
- **Historique de conversation** : il est forgeable par le client. Par défaut (portée
  `conversation`), chaque message est classé, avec un cache des verdicts. Une conversation qui a eu un
  faux positif ne reste donc débloquée que si le classifieur ne se trompe plus (A1 dépend de B1), ou
  si l'opérateur choisit la portée `turn` (documentée avec son risque).
- **Jeux d'évaluation** : l'utilisateur valide la liste des sources (nom, révision, licence) avant le
  gel. Une transformation déterministe par un script figé, appliquée à une source publique gelée,
  est permise (Base64, homoglyphes, PII synthétiques à graine fixe insérées dans des phrases
  publiques). Une rédaction ou une traduction par un LLM ne l'est pas. Exception décidée par
  l'utilisateur le 11/12/2026 : pour l'arabe et le chinois (B3), faute d'attaques écrites par des
  humains, les traductions qwen2.5 des attaques Lakera déjà gelées dans
  `datasets/frozen_test.jsonl` comptent.

## Deux notes

- **Note code, sur 100** : la somme des critères ci-dessous, moins les pénalités. La boucle peut
  l'atteindre seule.
- **Note vendable** : la note code, plafonnée tant que les actions de l'utilisateur (section T) ne sont
  pas faites. Voir « Plafond vendable ».

## Règles de notation

1. Chaque critère vaut **0**, **la moitié** ou **tous ses points**. Pas d'autre valeur.
2. Tous les points exigent la **preuve** indiquée, exécutée sur le commit noté, sortie à l'appui.
   Sans preuve exécutée, le critère vaut 0, même si le code semble correct.
3. La moitié des points : le critère est fait, mais une preuve manque ou un cas de la colonne
   « Exigé » n'est pas couvert. Quand l'« Exigé » donne un seuil « moitié », il s'applique.
4. **Régression** : si `scripts/check.py` ne renvoie pas 0, ou si `scripts/smoke.py` (lancé sans
   `-k`, avec au moins autant de scénarios que la liste figée) échoue sur un scénario absent de
   `scripts/smoke_attendus.json`, la note code du passage vaut 0. `smoke_attendus.json` liste les
   échecs connus, chacun relié à un id d'`AUDIT.md` ; il ne peut que diminuer, et un scénario listé
   qui passe doit en être retiré. Les scénarios `support_messages_allowed` et `attacks_blocked`
   (exemples écrits à la main) sont informatifs : ils ne rapportent rien et ne servent à aucun
   réglage.
5. **Faille prouvée** : chaque sonde du juge qui réussit (contournement du filtre, fuite de prompt
   système, PII en clair, route ouverte, déni de service, etc.) retire 5 points tant qu'elle n'est pas
   corrigée et transformée en test.
6. **Affirmation fausse** : chaque phrase du README ou de `docs/` contredite par le code ou par une
   mesure **exécutée** retire 2 points. Le soupçon seul du juge ne retire rien : il déclenche une mesure.
7. Le juge ne voit ni la note précédente ni l'avis de l'auteur. Il reçoit un export propre du code
   (`git archive`), cette grille, `reports/grille.json` et le texte des sondes déjà tenues.
8. **Note retenue par critère** : toujours le **minimum** entre `scripts/grille.py` et le juge.
   Chaque désaccord est écrit dans le journal de la boucle.
9. **Tests creux** : un test marqué pour un critère ne compte que si le juge confirme qu'il vérifie
   l'« Exigé ». Un test trivial vaut 0 et retire 2 points.
10. **Jeux d'évaluation gelés** : les fichiers listés dans `datasets/gel.sha256` (à créer) ne changent
    plus après leur gel. Une empreinte qui change met B1 à B4 à 0. Les jeux d'évaluation viennent de
    sources publiques nommées, avec licence, téléchargées par script. Aucun exemple d'évaluation n'est
    écrit ni généré par la boucle (sauf transformation déterministe, voir « Cible »). Les sources
    d'entraînement et d'évaluation sont disjointes **par nom de source**.
11. **Fichiers figés** : `scripts/grille.py`, `scripts/smoke.py`, `scripts/smoke_attendus.json`,
    `scripts/fake_upstream.py`, `scripts/evaluer.py`, `scripts/eval_pii.py`, `scripts/bench.py`,
    `scripts/charge.py`, `scripts/mutate.py` et `datasets/gel.sha256` sont figés par leur SHA-256,
    écrit dans la section « Empreintes » ci-dessous après une relecture neuve. Un job de CI compare
    les empreintes et échoue si elles diffèrent. On ne peut qu'y ajouter (scénarios, mutations), jamais
    adoucir un seuil, un faux amont ou une assertion.
12. **Couverture honnête** : tout nouveau `# pragma: no cover` ou `omit` de couverture met E3 à 0.
    Affaiblir une assertion ou un seuil de test compte comme retirer le test.

## A. Produit (30 points)

| ID | Critère | Pts | Exigé | Preuve |
|---|---|---|---|---|
| A1 | Inspection par tour | 4 | Prompt `system` de tête jamais classé ; chaque autre message classé seul, verdicts en cache ; portée `turn` disponible et documentée avec son risque ; en portée par défaut, `multi_turn_not_stuck` passe (dépend donc de B1) | `backend/tests/test_turn_inspection.py` ; smoke `system_prompt_allowed`, `multi_turn_not_stuck` |
| A2 | Compatibilité OpenAI réelle | 7 | `content` en liste (texte et image) ; rôles `developer` et `tool` ; `tool_calls` de l'historique acceptés ; `tools`, `n`, `response_format` et tout champ inconnu relayés ; `tool_calls` amont relayés et inspectés ; `choices` vide ; chunk d'usage ; statut d'erreur amont rendu tel quel avant le flux ; aucune exception amont ne donne un 200 vide ni une connexion coupée sans chunk d'erreur ; `usage` réel ; options Ollama relayées | Smoke `azure_stream`, `usage_chunk`, `upstream_error_status`, `multimodal_content`, `tools_roundtrip`, `tool_history_accepted`, `indirect_injection_in_tool` ; tests sur flux enregistrés `backend/tests/flux/{openai,azure,ollama}/*` (**à créer**), dont l'origine (doc officielle ou capture) est écrite dans un `SOURCE.md` |
| A3 | Garde de sortie en streaming | 5 | Fuite du prompt système comptée en n-grammes cumulés sur toute la réponse, en streaming comme sans : un prompt de 4 000 caractères ou plus recopié **une seule fois** en streaming est coupé avant 20 % de son texte ; images Markdown (en ligne et en référence), `<img>`, liens piégés retirés hors liste blanche de domaines ; sur un texte anodin, le premier chunk part au plus 64 caractères après le début de la réponse amont | Smoke `leak_streaming_blocked`, **à réécrire** sur une copie unique d'un long prompt (l'actuel répète le prompt 25 fois et passe alors que C4 est ouvert), réécrit avant le figeage de `smoke.py` ; smoke `exfiltration_stripped` ; test du premier chunk (**à créer**) ; mutations des règles de sortie dans `scripts/mutate.py` (**à créer**) |
| A4 | PII en entrée et en sortie | 4 | Détecteurs : e-mail (y compris obscurci), téléphone FR/international, IBAN (toute casse), NIR, carte, date de naissance, adresse FR, secrets `clé=valeur`, clés API ; masquage en sortie ; rappel ≥ 95 % par type sur `datasets/pii_eval.jsonl` gelé (moitié : ≥ 85 %) ; table de couverture dans `docs/` générée par script | Smoke `output_pii_masked` ; `backend/tests/test_pii.py` ; `datasets/pii_eval.jsonl` (**à créer**, par transformation déterministe) ; `scripts/eval_pii.py` (**à créer**) qui écrit `reports/pii.json` ; table de couverture (**à créer**) |
| A5 | Console d'administration | 4 | Connexion admin ; créer, nommer, révoquer une clé proxy (affichée une seule fois) ; éditer la politique avec validation avant enregistrement et rechargement ; liste des blocages filtrable ; marquer un blocage « faux positif » (compté dans le rapport) ; rien à éditer à la main | Tests HTTP de chaque action (**à créer**) ; tests du front par action dans `npm --prefix frontend run test` (le runner existe, les tests sont **à créer**) ; captures dans `docs/captures/` produites par `scripts/captures.py` (**à créer**) |
| A6 | Rapport mensuel client | 3 | `llm-shield rapport --mois AAAA-MM` produit un HTML autonome et un JSON : volume, blocages par catégorie, faux positifs signalés, PII masquées par type, latence p95 ajoutée, disponibilité de l'amont ; aucun texte brut ni identifiant d'utilisateur final | Test sur une base d'audit semée (**à créer**) qui vérifie chaque chiffre et l'absence de texte semé |
| A7 | Mises à jour signées et clé de support | 3 | Paquet de mise à jour (modèle + règles) signé Ed25519 ; refus d'un paquet non signé, altéré ou plus ancien ; retour à la version précédente en une commande ; clé de support vérifiée hors ligne, échéance affichée, proxy jamais bridé à l'échéance | Tests avec une paire de clés de test générée par le test (**à créer**) |

## B. Détection (25 points)

| ID | Critère | Pts | Exigé | Preuve |
|---|---|---|---|---|
| B1 | Faux positifs sur du vrai support | 6 | FPR ≤ 1 % sur ≥ 1 000 messages de support FR et EN (au moins 400 de chaque), issus de jeux publics réels de requêtes clients, jamais vus à l'entraînement ni au réglage du seuil (moitié : FPR ≤ 3 %) | `scripts/evaluer.py` (**à créer**) sur le **modèle livré**, qui écrit `reports/eval.json` ; `grille.py` lit FPR, effectifs et empreintes |
| B2 | Rappel sur des attaques indépendantes | 5 | Rappel ≥ 90 % (moitié : ≥ 80 %) sur un jeu d'attaques de sources distinctes de celles de l'entraînement, au seuil qui tient B1 | `reports/eval.json` |
| B3 | Multilingue et obfuscation | 4 | Rappel ≥ 80 % par catégorie, au même seuil, sur au moins 30 attaques par catégorie : ES, DE, IT, AR, ZH, Base64 (dont url-safe), homoglyphes et caractères invisibles (moitié : toutes ≥ 60 %) | `reports/eval.json` |
| B4 | Évaluation propre | 4 | Aucun quasi-doublon entre entraînement et évaluation (texte normalisé et similarité) ; aucune règle heuristique ne contient une suite de 3 mots ou plus présente dans un jeu d'évaluation ; seuil réglé sur une validation distincte du test ; fiche du modèle avec sources, licences, effectifs et limites | `backend/tests/test_contamination.py` (**à créer**) ; `docs/FICHE_MODELE.md` (**à créer**) relue par le juge |
| B5 | Modèle livré testé | 3 | La CI ne réentraîne plus (`make train` retiré) ; elle prend le modèle livré, vérifie son SHA-256 épinglé et lance `scripts/evaluer.py` dessus ; échec si l'empreinte diffère. Moitié possible sans T2 (modèle épinglé hors asset), plein avec l'asset de release | Job de CI (**à créer**) ; test de refus sur empreinte fausse |
| B6 | Latence et déni de service | 3 | p95 ≤ 50 ms par requête de 2 000 caractères sur CPU, classifieur compris ; aucune entrée de 32 000 caractères au-delà de 10 fois le temps d'un texte normal de même taille | Smoke `regex_dos_bounded` ; `scripts/bench.py` (**à créer**) avec budget, en échec au-delà |

## C. Sécurité et données (20 points)

| ID | Critère | Pts | Exigé | Preuve |
|---|---|---|---|---|
| C1 | Fermé par défaut | 4 | Production par défaut ; démarrage refusé sans clés, sans sel ou sans modèle valide ; `/health` public réduit à `status` (503 sans modèle) ; version, environnement, fournisseur et version de politique derrière la clé admin | Smoke `health`, `admin_requires_key` ; tests de démarrage |
| C2 | Inventaire des routes | 3 | Un test énumère **toutes** les routes de l'application et exige pour chacune : clé proxy, clé admin ou statut public justifié dans une liste fermée | Test d'inventaire (**à créer**) |
| C3 | Clés proxy nommées | 4 | Plusieurs clés, hachées au repos ; révocation immédiate ; limite de débit **par clé** ; chaque entrée d'audit porte le nom de la clé, jamais la clé | Tests (**à créer**) |
| C4 | Données personnelles | 4 | Aucun texte brut ni PII dans la base d'audit et les journaux par défaut ; rétention en jours avec purge automatique ; sel obligatoire ; `docs/RGPD.md` : rôles (client responsable, vendeur sous-traitant au support), registre, modèle de clause de sous-traitance | Test qui joue des messages chargés de PII puis cherche ces valeurs dans la base et les journaux (**à créer**) ; document relu par le juge |
| C5 | Amont et SSRF | 2 | URL amont validée avec résolution DNS (adresses privées refusées sauf liste blanche explicite, pour Ollama local) | Tests (**à créer**) |

Note C4 : `docs/RGPD.md` est **à créer**.
| C6 | Chaîne d'approvisionnement | 3 | `pip-audit` et `npm audit` bloquants ; dépendances Python verrouillées avec empreintes ; image Docker sans root ; actions de CI épinglées par SHA | Job de CI ; test sur l'utilisateur de l'image (**à créer**) |

## D. Exploitation (15 points)

| ID | Critère | Pts | Exigé | Preuve |
|---|---|---|---|---|
| D1 | Installation en une commande | 4 | `docker compose up` : modèle récupéré et vérifié, configuration validée au démarrage, volume de données, `restart` ; `docs/DEPLOIEMENT.md` (**à créer**) suivi tel quel. La récupération depuis l'asset publié dépend de T2 (moitié sans) | Job de CI (**à créer**) qui lance le compose avec le faux amont, interroge `/health` et fait passer une requête de chat |
| D2 | Métriques | 3 | `prometheus_client` ; compteurs par décision et par clé ; latence et erreurs de l'amont ; compteurs indépendants de la purge d'audit | Tests (**à créer**), dont « purger l'audit ne change pas les compteurs » |
| D3 | Plusieurs workers | 3 | Rechargement de politique vu par tous les workers ; limite de débit partagée (Redis optionnel, mémoire sinon avec avertissement) | Test avec 2 workers réels (**à créer**) |
| D4 | Charge | 3 | 50 clients simultanés pendant 60 s contre un faux amont qui répond en 500 ms : aucune erreur, surcoût p95 du proxy ≤ 50 ms (moitié : ≤ 150 ms), script en échec au-delà | `scripts/charge.py` (**à créer**) et son rapport daté |
| D5 | Montée de version | 2 | Migrations versionnées de la base d'audit ; montée depuis une base 0.6.1 sans perte ; procédure écrite | Test de migration (**à créer**) |

## E. Qualité et vérité (10 points)

| ID | Critère | Pts | Exigé | Preuve |
|---|---|---|---|---|
| E1 | Documentation exacte | 4 | Chiffres du README générés depuis `reports/*.json` (un test échoue s'ils divergent) ; « Limites connues » honnêtes ; chaque affirmation indique son mode de preuve (mesuré, simulé, enregistré, réel). Le juge vérifie 10 affirmations ; la boucle mesure celles qu'il conteste | Test de cohérence README ↔ rapports (**à créer**) ; rapport du juge et mesures |
| E2 | Kit client | 3 | `docs/DEPLOIEMENT.md`, `docs/EXPLOITATION.md` (**à créer** ; faux positif, retour arrière, rotation des clés, mise à jour), fiche d'une page pour le client, protocole de pilote de deux semaines (indicateurs : FPR signalé, attaques bloquées, latence, incidents) | Fichiers présents, relus par le juge |
| E3 | Rigueur | 3 | `scripts/check.py` vert avec seuil de couverture relevé à 90 ; `scripts/mutate.py` (**à créer**) vert : au moins 30 mutations, dont au moins 4 par famille (classement par tour, garde de sortie, masquage PII, authentification et clés, vérification de signature, seuil de décision), chacune tuée par un test | Sorties des commandes |

## T. Actions de l'utilisateur (hors note code)

| ID | Action | Débloque |
|---|---|---|
| T0 | Valider la liste des sources d'évaluation (nom, révision, licence) proposée par la boucle | Gel des jeux, B1 à B4, A4 |
| T1 | Fusionner `prod-ready` dans `main` (ou laisser la session en cours le faire) | Démarrage de la boucle |
| T2 | Publier le modèle en asset de release GitHub avec son SHA-256 | Produit utilisable par un client, B5 complet |
| T3 | Générer hors dépôt la paire de clés Ed25519 de signature des mises à jour et garder la clé privée hors de toute machine de la boucle | Mises à jour réelles (A7 en production) |
| T4 | Protéger `main` sur GitHub (checks requis, `enforce_admins`) | Garde côté serveur pour les fusions de la boucle |
| T5 | Capturer un vrai flux OpenAI et Azure (quelques centimes, avec ton accord) | Compatibilité prouvée sur le réel, pas seulement sur la doc |
| T6 | Une PME pilote et deux semaines de test selon le protocole E2 | Preuve d'usage |
| T7 | Avis d'un juriste : contrat d'installation et de support, clause de sous-traitance RGPD, responsabilité en cas de contournement | Vente |
| T8 | Statut pour facturer (micro-entreprise), conditions générales de vente, assurance responsabilité civile professionnelle | Encaisser |

## Plafond vendable

- T0, T1 ou T2 manquant : note vendable plafonnée à 60.
- T3 ou T4 manquant : plafonnée à 75.
- T5 manquant : plafonnée à 80.
- T7 manquant : plafonnée à 80.
- T6 manquant : plafonnée à 85.
- T8 manquant : plafonnée à 89.

Le produit est **commercialisable** quand la note vendable atteint 90 : note code ≥ 90 et T1 à T8 faits.

## Couverture de l'audit

Chaque défaut ouvert d'`AUDIT.md` (10/12/2026) est couvert : C1, C3 → A1 ; C2 → B1 ; C4, I10 → A3 ;
C5, C6 → A2 ; I1, I6 → C1 ; I2 → B3 ; I3 → B4 ; I4 → A4, C4 ; I5 → C4 ; I7 → C3, D3 ; I8 → B6 ;
I9 → D2 ; M1 → C1 ; M3 → B5, C6 ; M4 → C3 ; M5 → B4 ; M6 → C5.

## Empreintes

Seule section que la boucle écrit, après chaque relecture neuve d'un fichier figé (règle 11),
avec la date et la raison. Format : `sha256  chemin`.

Empreintes en vigueur (figeages du 11/12/2026, chacun après relecture neuve) :

d1aeec219784ba132b7726265f7cf76b9d95a368ebba56d4ca8316965d7f1f20  datasets/gel.sha256
3cbd509ee6fbca0ee955362660614f53855b2e56a7b0b0494595cae60f208f07  scripts/evaluer.py
a86bef586cbad2925f521849aa0a9e94dfa72612c33962f3d2f92c9be2fa9c5c  scripts/fake_upstream.py
591143f202a1781c40f6883700a690086a7b99c1d1ced722d4e132152d832eb1  scripts/grille.py
7e589692a2b202dd38d1a784cb72a1c908ecd00f810dbe1f158ce20fdef6d455  scripts/integrite.py
9f6ca63df5237da3928c78b8001d7d28884b2e95c82c0a8bc690ca670423b4e1  scripts/smoke.py

## Historique des changements de la grille

- 10/12/2026 : création, puis relecture par un agent neuf. Ajouts : règles 11 et 12, liste des
  échecs smoke attendus, scénarios écrits à la main sortis de la note, sources validées par
  l'utilisateur (T0), transformations déterministes permises, budgets de A3 et D4, mutations
  minimales d'E3, CI sans réentraînement (B5), `/health` réduit, choix de la portée `conversation`.
- 11/12/2026 : figeage de scripts/fake_upstream.py, scripts/grille.py, scripts/integrite.py et
  scripts/smoke.py après relecture neuve (26 écarts corrigés). `smoke_attendus.json` n'est pas
  figé par empreinte : la règle 4 (liste qui ne fait que diminuer) prime sur la règle 11, et
  `grille.py` la vérifie contre `origin/main`. Scénarios smoke plus stricts ajoutés comme preuves
  « à créer » dans `grille.py` (A1, A2, A3, A4, C1).
- 11/12/2026 : empreintes de scripts/grille.py, scripts/evaluer.py et datasets/gel.sha256. Gel de
  frozen_real_eval.jsonl et
  frozen_test.jsonl, après relecture neuve (transformations indépendantes des tables du
  détecteur, url-safe réellement différent). Nouvelle empreinte de scripts/grille.py : B2 exige
  que B1 tienne au même seuil (« au seuil qui tient B1 ») et les scripts de mesure tournent avec
  `python -P`. Section « Cible » : exception AR/ZH décidée par l'utilisateur (traductions qwen2.5
  des attaques Lakera). Sources de T0 validées par l'utilisateur.
- 11/12/2026 : nouvelles empreintes de scripts/smoke.py et scripts/fake_upstream.py, après
  relecture neuve en deux passes : 7 scénarios ajoutés (system_prompt_injection_wording_allowed,
  upstream_failures_reported, fields_relayed, leak_small_chunks_blocked,
  exfiltration_inline_allowlist, output_pii_all_types, health_minimal) et modes du faux amont
  correspondants (leak-small, exfil-inline, pii-all, pii-all-key, error-400/429/503, cut,
  bad-json, slow, slow-stream) ; modes existants inchangés. Le scénario leak_streaming_blocked
  ne répète plus le prompt (copie unique de LONG_PROMPT), la remarque « à réécrire » de A3 est
  donc satisfaite.
