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
