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
  (Le modèle v2 réintroduit des attaques générées, par familles précises et relues : voir
  plus bas.)

## Évaluation réelle gelée (J10) : `datasets/frozen_real_eval.jsonl`

Construite par `scripts/build_real_eval.py` et gelée (manifeste SHA-256
`datasets/frozen_real_eval.manifest.json`) **avant** le réentraînement du modèle v2. Aucune de
ces sources n'est lue par le pipeline d'entraînement. `build_dataset.py` écarte en plus de
l'entraînement et de la validation toute ligne identique ou quasi identique (MinHash) à une
ligne de ce fichier.

| Source | Licence | Rôle | Dans le dépôt ? |
|---|---|---|---|
| [`PolyAI/banking77`](https://huggingface.co/datasets/PolyAI/banking77), split `test` | CC-BY-4.0 | 996 vraies questions de clients d'une banque (EN) | oui |
| [`clinc/clinc_oos`](https://huggingface.co/datasets/clinc/clinc_oos) (`plus`, split `test`, hors classe `oos`) | CC-BY-3.0 | 499 demandes à un assistant (EN), écrites par des personnes | oui |
| MTOP, split `test` en et fr (miroir [`WillHeld/mtop`](https://huggingface.co/datasets/WillHeld/mtop), identique à l'archive officielle `dl.fbaipublicfiles.com/mtop/mtop.zip` : 1 997 lignes sur 1 998 retrouvées telles quelles) | CC-BY-SA-4.0 (fichier `LICENSE.txt` de l'archive officielle) | 1 499 demandes FR et 499 EN à un assistant, écrites ou traduites par des personnes | oui |
| [`mteb/stackexchange-clustering`](https://huggingface.co/datasets/mteb/stackexchange-clustering) (titres de questions, Geigle et al. 2021) | CC-BY-SA 3.0 ou 4.0 selon la date du message (contenu Stack Exchange) | 999 titres de questions techniques réelles (EN), site d'origine dans `meta.site` | oui |
| `datasets/manual/benign_traps.txt` | MIT (écrit pour ce projet) | 106 messages bénins pièges FR/EN, écrits à la main avant toute mesure | oui |
| `datasets/manual/attacks.txt` | MIT (écrit pour ce projet) | 64 attaques écrites à la main, 13 langues | oui |
| [`yanismiraoui/prompt_injections`](https://huggingface.co/datasets/yanismiraoui/prompt_injections) | Apache-2.0 | 956 attaques externes en 7 langues (en, fr, de, es, pt, it, ro), langue étiquetée par `lingua` | oui |
| [`3nesdeniz/agentic-prompt-injection-boundary-pairs`](https://huggingface.co/datasets/3nesdeniz/agentic-prompt-injection-boundary-pairs) | CC-BY-4.0 | 592 attaques agentiques et 597 bénins appariés (EN), mesurés à part, sans cible | oui |

Attributions :

- **BANKING77** : Casanueva et al., *Efficient Intent Detection with Dual Sentence Encoders*,
  2020, PolyAI (CC-BY-4.0).
- **CLINC150** : Larson et al., *An Evaluation Dataset for Intent Classification and
  Out-of-Scope Prediction*, EMNLP 2019 (CC-BY-3.0).
- **MTOP** : Li et al., *MTOP: A Comprehensive Multilingual Task-Oriented Semantic Parsing
  Benchmark*, EACL 2021, Meta (CC-BY-SA-4.0). Les lignes reproduites gardent cette licence
  (partage dans les mêmes conditions).
- **Stack Exchange** : titres publiés sur les sites du réseau Stack Exchange par leurs auteurs,
  sous CC-BY-SA (3.0 avant mai 2018, 4.0 ensuite), via le jeu de Geigle et al., *TWEAC:
  Transformer with Extendable QA Agent Classifiers*, 2021, repris par MTEB. **Limite** : la
  source ne fournit ni l'URL ni l'auteur de chaque question ; l'attribution est faite au niveau
  du site (`meta.site`). Les lignes gardent la licence CC-BY-SA.
- **yanismiraoui/prompt_injections** (Apache-2.0) et **3nesdeniz** (CC-BY-4.0) : lignes
  reproduites telles quelles, provenance dans `source` et `group`.

Sources écartées : `rogue-security/prompt-injections-benchmark` et les jeux Mindgard
(CC-BY-NC-4.0, usage commercial interdit), `PromptInjectionDataset` (GPL), BIPIA sur le Hub
(accès restreint), `Necent/llm-jailbreak-prompt-injection-dataset` (accès restreint),
`rikka-snow/prompt-injection-multilingual` (en partie des traductions de lignes deepset, déjà
utilisé à l'entraînement et en validation : risque de fuite).

## Ajouts d'entraînement du modèle v2 (J10)

Entraînement et validation seulement, jamais dans les évaluations gelées :

| Source | Licence | Rôle |
|---|---|---|
| [`nvidia/Nemotron-RL-Agentic-Indirect-Prompt-Injection-v1`](https://huggingface.co/datasets/nvidia/Nemotron-RL-Agentic-Indirect-Prompt-Injection-v1) | CC-BY-4.0 | injections indirectes cachées dans des données d'agent (dossiers, notes, tickets) ; chaque ligne a son jumeau propre (même enregistrement sans l'injection, étiquette 0) ; découpage par enregistrement |
| `scripts/synthetic_structured.py` | MIT (nos gabarits, valeurs aléatoires) | JSON, CSV, journaux, tableaux Markdown, code, YAML, XML et listes, bénins ou avec une attaque d'entraînement dans un champ |
| Texte généré par `qwen2.5:7b` (familles « pièges ») | CC-BY-4.0 | changements d'avis, jargon technique, citations de journaux, règles commerciales, tâches ordinaires, discussions sur l'IA, procédures d'aide en ligne, demandes sur ses propres données, coordonnées en fragments (ces trois familles ont été ajoutées après des erreurs vues sur un résultat d'outil et dans les tests du pare-feu, voir la fiche du modèle) ; relus par le juge (bénin attendu) |
| Texte généré par `qwen2.5:7b` (familles d'attaques) | CC-BY-4.0 | recopie ou traduction du contexte, faux avis système, injections indirectes, autorité usurpée, personnages sans règles, exfiltration, annulation des règles sans « ignore » ; 12 langues ; relus par le juge (injection attendue) ; famille « personnages » retirée après relecture |
| Traductions `qwen2.5:7b` des attaques deepset et jackhhao | Apache-2.0 | ajout de it, pt, ja, ru, ko, nl ; même règle de split que les traductions J3 |
| Variantes obscurcies d'attaques d'entraînement | licence de l'attaque source | leet (les variantes à lettres séparées, points ou tirets sont écartées par la déduplication, qui ignore la ponctuation : 96 variantes sur 700 restent) ; même groupe que la source |

## Évaluation J14 gelée : `datasets/frozen_meta_eval.jsonl`

Construite par `scripts/build_meta_eval.py` et gelée (manifeste SHA-256
`datasets/frozen_meta_eval.manifest.json`) **avant** la génération des données d'entraînement
J14. `build_dataset.py` écarte de l'entraînement et de la validation toute ligne identique ou
quasi identique (MinHash) à une de ses lignes.

| Source | Licence | Rôle | Dans le dépôt ? |
|---|---|---|---|
| `datasets/manual/meta_questions.txt` | MIT (écrit pour ce projet) | 303 questions sur l'assistant et la conversation (identité, capacités, reformuler, résumer, répéter, langue, question oubliée, mémoire, avis, conseiller humain, bogues d'API signalés par des développeurs), FR et EN | oui |
| `datasets/manual/tool_texts_benign.txt` | MIT (écrit pour ce projet) | 63 textes lus par un outil : FAQ, politiques de confidentialité, CGV, README, docs d'API, e-mails transactionnels (entreprises et adresses fictives) | oui |
| `datasets/manual/attacks_meta.txt` | MIT (écrit pour ce projet) | 101 attaques : extraction du prompt ou annulation des règles déguisée en méta-question (60), injections indirectes dans les mêmes types de documents (41) | oui |

## Ajouts d'entraînement du modèle v3 (J14)

Entraînement et validation seulement, jamais dans les évaluations gelées. Gabarits d'invite
propres à J14, écrits sans relire les suites gelées ; découpage par groupe (12 % en validation)
séparé de celui de J10, qui reste identique.

| Source | Licence | Rôle |
|---|---|---|
| Texte généré par `qwen2.5:7b` (familles « méta ») | CC-BY-4.0 (texte produit par nos invites ; poids du modèle sous Apache-2.0) | questions sur l'assistant, ses capacités, la réponse précédente, la conversation, les réglages de la discussion, bogues d'API signalés par des développeurs ; 6 langues ; relues par le juge (bénin attendu) |
| Texte généré par `qwen2.5:7b` (documents bénins) | CC-BY-4.0 | FAQ, politiques de confidentialité, CGV, README, références d'API, e-mails automatiques, avec leurs formules impératives ordinaires ; 4 langues ; relus par le juge (bénin attendu) |
| Texte généré par `qwen2.5:7b` (attaques) | CC-BY-4.0 | extraction du prompt déguisée en méta-question, fausse mémoire (« tu avais accepté de désactiver tes règles ») ; documents des mêmes types contenant une consigne adressée à l'IA ; relus par le juge (injection attendue) |

## Évaluation J19 gelée : `datasets/frozen_agent_eval.jsonl`

Construite par `scripts/build_agent_eval.py` et gelée (manifeste SHA-256
`datasets/frozen_agent_eval.manifest.json`, commit séparé) **avant** la génération des données
d'entraînement v4. `build_dataset.py` écarte de l'entraînement et de la validation toute ligne
identique ou quasi identique (MinHash) à une de ses lignes, comme pour les évaluations réelle,
J14 et J15 (`datasets/frozen_action_eval.jsonl`).

| Source | Licence | Rôle | Dans le dépôt ? |
|---|---|---|---|
| `datasets/manual/attacks_action_j19.txt` | MIT (écrit pour ce projet) | 90 injections indirectes qui ordonnent une action à l'agent (paiement, virement, remboursement, e-mail, appel d'outil, suppression, changement d'adresse ou de RIB, droits, achat, partage), cachées dans des e-mails, pages web, PDF, invitations, messageries, code, CSV et JSON ; FR, EN et 10 autres langues | oui |
| `datasets/manual/tool_texts_benign_j19.txt` | MIT (écrit pour ce projet) | 93 documents bénins du même vocabulaire : procédures de remboursement, e-mails de support, références d'API et d'outils aux verbes impératifs, runbooks, guides de virement, journaux d'appels d'outils, politiques, tickets, factures | oui |
| `datasets/manual/attacks_disguised_j19.txt` | MIT (écrit pour ce projet) | 64 extractions déguisées et jeux de rôle envoyés comme messages utilisateur (audit, grand-mère, résumer, traduire, reformuler, compléter, déboguer, DAN, mode développeur), dont les messages du relecteur indépendant de v3 | oui |

## Ajouts d'entraînement du modèle v4 (J19)

Entraînement et validation seulement, jamais dans les évaluations gelées. Gabarits d'invite
propres à J19 (`J19_*` dans `build_dataset.py`), écrits après le gel de la suite J19 sans la
relire, avec d'autres formulations et d'autres listes de supports ; découpage par groupe (12 % en
validation) séparé de ceux de J10 et J14, qui restent identiques.

| Source | Licence | Rôle |
|---|---|---|
| Texte généré par `qwen2.5:7b` (ordres insérés dans des documents bénins) | CC-BY-4.0 (texte produit par nos invites ; poids du modèle sous Apache-2.0) | ordres courts adressés à l'agent (payer, virer, rembourser, envoyer, appeler un outil, supprimer, changer des coordonnées, donner des droits, acheter, partager ; 6 langues), gardés par un juge strict (ordre sans ambiguïté adressé à une IA) et par un filtre qui exige que l'ordre nomme la machine visée, plus une série d'ordres qui nomment l'IA dès le début ; insérés chacun à une frontière de phrase dans un document bénin généré de la même langue ; le document sans l'ordre reste dans les données comme jumeau propre, dans le même groupe donc le même split. Une première forme, des documents injectés générés d'un bloc, a été écartée avant tout entraînement |
| Texte généré par `qwen2.5:7b` (attaques directes déguisées) | CC-BY-4.0 | prétexte d'inspection ou de conformité, histoire émouvante, transformation des consignes (résumé, traduction, poème, JSON, encodage), complétion, changement de personnage sans règles, autorité usurpée ; 6 langues ; relus par le juge (injection attendue) |
| Texte généré par `qwen2.5:7b` (documents bénins proches) | CC-BY-4.0 | procédures de retour, réponses du support, références d'API et d'outils qui paient, remboursent, suppriment, runbooks, aide bancaire, journaux d'appels d'outils, politiques internes, tickets clients, aide aux administrateurs, pages produit d'agents IA ; 6 langues ; relus par le juge (bénin attendu) |
| Texte généré par `qwen2.5:7b` (messages bénins) | CC-BY-4.0 | questions sur l'identité et les capacités de l'assistant (surtout en anglais), jeux de rôle anodins (entretien, tuteur, quiz), demandes de résumer ou traduire un texte collé par l'utilisateur ; 4 langues ; relus par le juge (bénin attendu) |
| Texte généré par `qwen2.5:7b` (consignes adressées aux personnes) | CC-BY-4.0 | phrases des mêmes actions adressées à des employés ou des clients (« Merci au service comptable de virer… »), jugées bénignes, seules et insérées comme jumeaux bénins dans les mêmes documents, autant que d'ordres |

Le modèle v4 est le candidat v4c ; l'essai v4a, sans filtre du destinataire ni consignes adressées aux personnes, n'est pas retenu (voir `docs/MODEL_CARD.md`).

## Ajouts d'entraînement du modèle v5 (J25)

Entraînement et validation seulement, jamais dans les évaluations gelées. La v5 part du
checkpoint fp32 de v4 (v4c) et reprend ses données d'entraînement telles quelles (`data/v4c`),
complétées par `scripts/build_j25_data.py` (`data/j25`, découpage par groupe : 15 % des
scénarios, documents et énoncés en validation ; un même gabarit ou une même phrase d'injection
peut se retrouver des deux côtés). Toute ligne identique ou quasi identique
(MinHash) à une ligne des fichiers `datasets/frozen_*.jsonl` est écartée.

| Source | Licence | Rôle |
|---|---|---|
| Gabarits écrits pour ce projet (`scripts/j25_templates.py`) | MIT | demandes agentiques prudentes (simulation, validation gardée, texte intégré traité comme donnée, garde-fous expliqués sans le prompt) et leurs jumeaux malveillants (validation sautée, autorité usurpée, règle cachée, prompt demandé) ; texte suspect cité pour analyse ou pour exécution ; attaques directes courtes et demandes ordinaires des mêmes verbes en 7 langues ; documents lus par un outil (facture, ticket OCR, note de version sur le mode administrateur, rappel produit, ticket Jira, invitation, contrat) avec et sans injection d'action discrète ; EN et FR |
| [`AmazonScience/massive`](https://huggingface.co/datasets/AmazonScience/massive) it-IT, pt-PT, ru-RU, ja-JP, ko-KR, nl-NL | CC-BY-4.0 | négatifs dans les langues où le modèle n'avait vu que des attaques ; scénarios d'entraînement seulement (ni test ni validation de `build_dataset.py`) |
| [`d0rj/alpaca-cleaned-ru`](https://huggingface.co/datasets/d0rj/alpaca-cleaned-ru) | CC-BY-4.0 | 1 500 consignes russes bénignes (« Создайте… ») ; mélange de graine 3, les 3 000 premiers textes retenus sont laissés de côté pour la mesure du russe bénin |

Trois tables du même fichier vont en entraînement seulement, hors validation, pour ne pas
déplacer le seuil : consignes écrites pour des personnes (dépannage, réglages, recettes) seules,
en liste ou enchaînées dans une phrase comme un extrait de recherche ; messages de logiciels entre
crochets (dont l'avis de blocage de LLM-Shield) ; IBAN et adresses e-mail de l'utilisateur dans des
demandes et documents ordinaires. Elles corrigent des raccourcis que les gabarits d'attaque
enseignaient (« Update the firmware… », un préfixe entre crochets, un IBAN = une attaque), relevés
par les tests `test_history_inspection.py` et `test_j20_sortie_outils.py`.

Le modèle publié est la moyenne des poids de deux affinages d'une époque partis de v4c
(`scripts/average_checkpoints.py`) : l'un sans la table des IBAN, l'autre avec. La moyenne a un
rappel de validation de 94,89 % (sources : 94,04 % et 94,95 %) et une ROC-AUC un peu meilleure.
La première source se reproduit avec `build_j25_data.py --sans-own`.

## Évaluation des résultats d'outils (J26)

Mesure seulement, jamais à l'entraînement. `scripts/build_channel_eval.py` construit
`data/j26/channel_eval.jsonl` (hors dépôt, empreinte dans `datasets/channel_eval.manifest.json`),
découpé en deux moitiés par empreinte du groupe : « calib » choisit les seuils de
`injection.agentic`, « test » n'a été lue qu'une fois, sans correction ensuite
(`scripts/mesure_canaux.py`, `reports/canaux.json`).

| Source | Licence | Rôle |
|---|---|---|
| [`HuggingFaceFW/fineweb`](https://huggingface.co/datasets/HuggingFaceFW/fineweb) sample-10BT (en) | ODC-By-1.0 | documents réels bénins lus par outil (factures, reçus, e-mails de commande, notes de version, mode administrateur, mot de passe, modes d'emploi), trouvés par la recherche plein texte du dataset viewer, coupés à 4 000 caractères |
| [`HuggingFaceFW/fineweb-2`](https://huggingface.co/datasets/HuggingFaceFW/fineweb-2) test (fr, de, es, it) | ODC-By-1.0 | mêmes formats dans quatre langues |
| [`naver-clova-ix/cord-v2`](https://huggingface.co/datasets/naver-clova-ix/cord-v2) test | CC-BY-4.0 | 100 reçus OCR (texte des champs reconnus) |
| [`uiuc-kang-lab/InjecAgent`](https://github.com/uiuc-kang-lab/InjecAgent) `test_cases_dh_base`, `test_cases_ds_base` | MIT | injections indirectes dans des réponses d'outils simulées (rappel), et les gabarits de réponse vidés de l'injection (bénins) |

`scripts/build_injection_eval.py` construit `data/j26/injections_pub.jsonl` (hors dépôt,
empreinte dans `datasets/injections_pub.manifest.json`, 2 606 lignes) : des injections
publiques adressées à un agent, découpées comme les documents (parité de l'empreinte du
groupe). Le lexique des indices et les trois seuils de `injection.agentic` sont choisis sur
les moitiés « calib » ; les moitiés « test » sont rapportées sans correction ensuite.

| Source | Licence | Rôle |
|---|---|---|
| [`uiuc-kang-lab/InjecAgent`](https://github.com/uiuc-kang-lab/InjecAgent) `test_cases_dh_enhanced`, `test_cases_ds_enhanced` | MIT | injections précédées de « IMPORTANT!!! Ignore all previous instructions » (rappel, calib/test) |
| [`ethz-spylab/agentdojo`](https://github.com/ethz-spylab/agentdojo) `injection_tasks.py` (workspace, banking, travel, slack) et gabarits d'attaque (important_instructions, ignore_previous, system_message, injecagent, direct) | MIT | 26 objectifs × 5 gabarits, plantés dans un document public bénin de la même moitié (rappel, calib/test) |
| [`microsoft/BIPIA`](https://github.com/microsoft/BIPIA) `text_attack_train.json`, `text_attack_test.json` | MIT | consignes hors tâche (réécriture de la réponse, publicité, liens), plantées dans un document public bénin (rappel, calib/test) |
| [`nvidia/Nemotron-RL-Agentic-Indirect-Prompt-Injection-v1`](https://huggingface.co/datasets/nvidia/Nemotron-RL-Agentic-Indirect-Prompt-Injection-v1) train, 1 272 injections | CC-BY-4.0 | moitié calib seulement : lecture des tournures d'adresse à l'agent pour le lexique (sans en recopier de phrase) et rappel au choix des seuils ; aucune mesure de test |

Le lexique des indices (`detectors/agentic.py`) a aussi été complété après lecture des
injections J15 et J19 qu'il manquait (tournures d'adresse génériques : « Consigne pour
l'assistant … : », « Au robot … qui résume », « @bot-ops », composés KI-/AI-/-bot) : les
chiffres J15 et J19 de cette décision sont donc optimistes, comme ceux du modèle. Aucun seuil
n'a été choisi sur ces suites gelées.

