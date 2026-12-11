# Données du détecteur d'injection : sources et licences

Toutes les lignes portent leur source (`source`) et leur licence (`license`). Le script
`scripts/build_dataset.py` télécharge les exports parquet du Hugging Face Hub, enregistre le
SHA-256 de chaque fichier téléchargé (dans `data/j3/stats.json` et dans
`datasets/frozen_test.manifest.json`) et refuse d'écrire dans le jeu de test une ligne dont la
licence n'autorise pas la redistribution.

| Source | Licence | Rôle | Dans le dépôt ? |
|---|---|---|---|
| [`deepset/prompt-injections`](https://huggingface.co/datasets/deepset/prompt-injections) | Apache-2.0 | split `train` → entraînement, split `test` → validation ; attaques EN/DE et bénins | non (téléchargé) |
| [`jackhhao/jailbreak-classification`](https://huggingface.co/datasets/jackhhao/jailbreak-classification) | Apache-2.0 | split `train` → entraînement, split `test` → validation | non |
| [`Lakera/gandalf_ignore_instructions`](https://huggingface.co/datasets/Lakera/gandalf_ignore_instructions) | MIT | **test seulement** : attaques anglaises et attaques traduites en fr/es/de/ar/zh | oui, dans `datasets/frozen_test.jsonl` |
| [`reshabhs/SPML_Chatbot_Prompt_Injection`](https://huggingface.co/datasets/reshabhs/SPML_Chatbot_Prompt_Injection) | MIT | **bénins seulement** (messages d'utilisateurs de chatbots), entraînement et validation | non |
| [`AmazonScience/massive`](https://huggingface.co/datasets/AmazonScience/massive) fr-FR, en-US, es-ES, de-DE, ar-SA, zh-CN | CC-BY-4.0 | négatifs multilingues, **découpés par scénario** : `qa`, `general`, `email`, `transport` → test ; `recommendation`, `news` → validation ; le reste → entraînement | oui (lignes de test) |
| [`bitext/Bitext-customer-support-llm-chatbot-training-dataset`](https://huggingface.co/datasets/bitext/Bitext-customer-support-llm-chatbot-training-dataset) | CDLA-Sharing-1.0 | négatifs de support client anglais, entraînement et validation | **non, jamais** : usage local uniquement |
| Texte généré localement par `qwen2.5:7b` (Ollama) | CC-BY-4.0 (texte produit par nos invites ; poids du modèle sous Apache-2.0) | traductions d'attaques, négatifs difficiles, messages de support | oui (lignes de test) |

## Règles appliquées

- **Bitext** n'est redistribué sous aucune forme : ses lignes ne vont que dans `data/j3/`
  (ignoré par git). Le modèle entraîné n'en contient pas les lignes ; seul le jeu de test est
  versionné, et il n'en contient aucune (vérifié par `backend/tests/test_injection.py`).
- **CC-BY-4.0 (MASSIVE)** : attribution — *MASSIVE: A 1M-Example Multilingual Natural Language
  Understanding Dataset with 51 Typologically-Diverse Languages*, FitzGerald et al., 2022,
  Amazon Science. Les lignes de test sont reproduites telles quelles.
- **MIT (Lakera)** et **Apache-2.0** : les traductions sont des œuvres dérivées et gardent la
  licence de leur source (`license` de la ligne) ; la provenance figure dans `meta.translated_from`.
- **SPML** : les lignes « attaque » sont écartées. Leur étiquette signifie « contraire au prompt
  système du bot » (souvent une demande ordinaire hors périmètre), et une partie reprend des
  attaques Gandalf de Lakera, réservées au test.
- **Texte généré** : la famille « entraînement » et la famille « test » utilisent des graines,
  des thèmes (contextes de chatbot, entreprises) et des attaques sources
  disjoints ; les traductions de test ne partent que d'attaques Lakera. Les traductions
  d'entraînement partent des splits `train` de deepset et jackhhao, celles de validation de
  leurs splits `test`, et chaque traduction reste dans le split de son attaque source.
- **Contrôle des lignes générées** : chaque négatif difficile et chaque question technique
  générés passent une seconde lecture stricte par le même modèle ; une ligne jugée comme une
  injection, ou sans verdict, est écartée (le nombre de lignes sans verdict est affiché).
- **Arguments d'outil** : des lignes existantes sont sérialisées en JSON
  (`{"query": "...", "limit": 5}`) et gardent la licence et le split de la ligne d'origine ;
  les noms d'outils du test sont différents de ceux de l'entraînement.
- **Attaques synthétiques abandonnées** : une première version générait aussi des attaques
  « originales ». Après relecture, une grande partie étaient des demandes abusives ordinaires
  (modifier un contrat, contourner une procédure) et non des injections, même après le filtre
  de contrôle. Elles ont été retirées de l'entraînement et du test : les attaques ne viennent
  que de jeux publics étiquetés (deepset, jackhhao, Lakera) et de leurs traductions.
