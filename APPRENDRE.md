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
