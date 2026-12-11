# LLM-Shield et le RGPD

Ce document décrit les données personnelles que LLM-Shield traite, ce qu'il conserve, et ce que l'entreprise qui l'installe doit faire de son côté. Il ne remplace pas l'avis de votre délégué à la protection des données.

## Rôles

LLM-Shield est installé et exploité par l'entreprise cliente, sur son infrastructure. L'entreprise est **responsable du traitement** au sens de l'article 4 du RGPD. LLM-Shield n'envoie aucune donnée à son éditeur : pas de télémétrie, pas d'appel réseau autre que l'amont LLM configuré.

Si un prestataire assure l'installation ou le support avec un accès aux serveurs, il agit en **sous-traitant** (article 28) : un contrat de sous-traitance est nécessaire.

## Données qui transitent

| Donnée | Où elle va | Protection |
|---|---|---|
| Messages des utilisateurs (texte, images, résultats d'outils) | Traités en mémoire, puis envoyés à l'amont LLM (OpenAI, Azure, Ollama) | Les PII détectées sont remplacées par des marqueurs (`[EMAIL_1]`) avant l'envoi, puis restaurées dans la réponse. Voir les limites de détection plus bas. |
| Réponses du modèle | Traitées en mémoire, rendues au client | Par défaut, les données sensibles d'autres personnes présentes dans la réponse (IBAN, carte, NIR, passeport, secrets) sont masquées ; les e-mails et téléphones d'un tiers suivent `output.third_party_contact_pii`, choix obligatoire en production (`mask` dans la politique livrée : un e-mail ou un téléphone d'un autre client lu par le modèle, dans un passage RAG par exemple, ne sort pas en clair) ; adresses, noms et dates de naissance sont seulement signalés dans le journal (type et nombre, sans valeur). Si le modèle a accès à des données clients (RAG, outils), gardez `third_party_contact_pii: mask`, passez aussi ces autres types en `mask` dans `output.pii_actions` et déclarez les valeurs de l'entreprise dans `output.pii_allowlist`. Les fichiers joints que le proxy ne sait pas lire (PDF, `file_id`) sont refusés par défaut (`limits.unreadable_file_action`) : leurs données personnelles ne seraient pas masquées. Les liens externes sont retirés hors liste blanche. |
| Adresse IP du client | Mémoire du limiteur de débit, et base d'audit sous forme hachée | Hachage SHA-256 salé (`LLM_SHIELD_IP_HASH_SALT`, obligatoire en production). Le sel doit rester secret : sans lui, l'IP ne peut pas être retrouvée par une table précalculée. |

Les messages passent par l'amont choisi : son propre traitement (rétention, localisation, entraînement) relève de votre contrat avec lui. Pour garder les données sur vos serveurs, utilisez Ollama.

## Données conservées

**Base d'audit (`data/audit.db`, SQLite)** : une ligne par requête inspectée.

- Conservées : date, identifiant de requête, IP hachée, route, modèle demandé, décision, scores, nombre de PII par type, règles déclenchées, latence.
- Non conservés par défaut : le texte des messages, le prompt système et les réponses.
- Empreintes de provenance : pour reconnaître dans l'historique les réponses qu'il a lui-même laissé sortir, LLM-Shield conserve l'empreinte SHA-256 de chaque réponse de l'assistant (table `upstream_provenance` de la base d'audit, ou Redis), jamais son texte, pendant `LLM_SHIELD_PROVENANCE_RETENTION_HOURS` (24 h par défaut, 200 000 entrées au plus). Une empreinte ne permet pas de relire la réponse, mais permet de vérifier si un texte donné a été émis : traitez-la comme une donnée pseudonymisée.
- Option `LLM_SHIELD_AUDIT_STORE_PREVIEW=true` : conserve le dernier message utilisateur, PII masquées, tronqué à 240 caractères. À n'activer que si la finalité le justifie (enquête sur des faux positifs, par exemple), et à mentionner dans votre registre.
- Durée : `LLM_SHIELD_AUDIT_RETENTION_DAYS` (30 jours par défaut), purge au démarrage puis au plus toutes les heures ; plafond en nombre de lignes `LLM_SHIELD_AUDIT_MAX_ROWS`.

**Journaux applicatifs** : échecs d'authentification (IP hachée, route, identifiant de requête), erreurs de l'amont (statut, type d'erreur), rechargements de politique. Les journaux d'accès d'uvicorn sont désactivés dans l'image Docker (`--no-access-log`) car ils écriraient l'IP en clair ; les métriques HTTP les remplacent. Si vous les réactivez, ou si un reverse proxy journalise les requêtes, ces journaux contiennent des IP en clair et doivent avoir leur propre durée de conservation.

**Métriques Prometheus** : uniquement des compteurs et des durées, par route, statut, décision et nom de clé API. Aucun contenu, aucune IP.

## Ce que l'entreprise doit faire

1. Inscrire le traitement dans son registre (article 30) : finalité (sécurité du chatbot, prévention des fuites et des détournements), base légale (en général l'intérêt légitime, article 6.1.f), catégories de données, durées ci-dessus, destinataires (l'amont LLM).
2. Informer les utilisateurs du chatbot que leurs messages sont filtrés et journalisés sous cette forme.
3. Générer un sel aléatoire (`python -c "import secrets; print(secrets.token_hex(16))"`), le garder secret et ne pas le changer sans raison (les IP hachées avant et après ne seraient plus comparables).
4. Choisir la durée de rétention la plus courte compatible avec la finalité.
5. Sauvegarder et protéger `data/audit.db` comme une donnée de sécurité (accès réservé à l'admin, chiffrement du volume).
6. Pour une demande d'accès ou d'effacement : la base ne contient ni nom ni texte par défaut ; une ligne peut être retrouvée par l'IP hachée (même sel) ou l'identifiant de requête.

## Fiche de registre (modèle)

| Rubrique (article 30) | Contenu proposé, à adapter |
|---|---|
| Traitement | Filtrage de sécurité des échanges avec l'assistant conversationnel (LLM-Shield) |
| Responsable | L'entreprise cliente (nom, adresse, DPO s'il existe) |
| Sous-traitants | Fournisseur LLM amont ; prestataire de support s'il accède aux serveurs |
| Finalités | Bloquer les injections de prompt et les fuites ; masquer les données personnelles avant l'amont ; journal de sécurité |
| Base légale | Intérêt légitime (article 6.1.f) : sécurité du service |
| Personnes concernées | Utilisateurs de l'assistant |
| Données | Messages en transit (non conservés) ; journal : décision, scores, catégories, nombre de PII par type, IP hachée salée, horodatage |
| Destinataires | Administrateurs de l'entreprise ; amont LLM (messages déjà masqués) |
| Transferts hors UE | Selon l'amont choisi (aucun avec Ollama local) |
| Durée | `LLM_SHIELD_AUDIT_RETENTION_DAYS` jours (30 par défaut), purge automatique |
| Sécurité | Clés proxy et admin distinctes, sel secret, base sur volume chiffré, accès admin seulement |

## Modèle de clause de sous-traitance (article 28)

À insérer dans le contrat entre l'entreprise cliente (responsable) et le prestataire qui installe
ou assure le support de LLM-Shield avec un accès aux serveurs (sous-traitant). Ce modèle ne
remplace pas l'avis d'un juriste.

1. **Objet et durée.** Le sous-traitant installe, met à jour et dépanne LLM-Shield pour le compte
   du responsable, pendant la durée du contrat de service.
2. **Nature et finalité.** Accès technique au serveur et au journal de sécurité, seulement pour
   l'installation, la mise à jour et le diagnostic. Aucune autre utilisation des données.
3. **Données et personnes.** Journal de sécurité (sans texte ni PII par défaut, IP hachée) ;
   messages en transit visibles seulement pendant un diagnostic demandé par écrit.
4. **Instructions documentées.** Le sous-traitant n'agit que sur instruction écrite du
   responsable, y compris pour tout transfert hors de l'Union européenne.
5. **Confidentialité.** Les personnes qui interviennent sont tenues au secret.
6. **Sécurité (article 32).** Accès nominatif et journalisé, clé admin jamais copiée hors du
   serveur, aucune extraction de la base d'audit sans accord écrit.
7. **Sous-traitance ultérieure.** Interdite sans autorisation écrite préalable du responsable.
8. **Aide au responsable.** Le sous-traitant aide à répondre aux demandes des personnes
   (articles 12 à 22), aux analyses d'impact et aux notifications de violation.
9. **Violation de données.** Notification au responsable sans délai excessif, et au plus tard
   24 heures après sa découverte, avec les éléments connus.
10. **Fin du contrat.** Restitution ou suppression des données et des accès, au choix du
    responsable, avec attestation écrite.
11. **Audit.** Le sous-traitant fournit les informations nécessaires et accepte les audits du
    responsable ou d'un auditeur mandaté.

## Limites de la détection

La détection des PII est faite par des règles locales, sans service externe. Elle couvre les e-mails (y compris obscurcis), téléphones, IBAN (clé vérifiée), cartes bancaires (Luhn), NIR, passeports français, adresses postales françaises, dates de naissance introduites comme telles, secrets en `clé=valeur`, clés d'API, et les noms précédés d'une civilité, d'une formule de présentation ou d'un prénom courant. Elle ne garantit pas de tout trouver : un nom seul, une adresse étrangère ou une date sans contexte peuvent passer. Le masquage réduit l'exposition envers l'amont ; il ne dispense pas d'un contrat de traitement avec lui.
