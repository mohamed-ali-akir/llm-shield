# LLM-Shield en une page

**Ce que c'est.** Un pare-feu installé chez vous, entre votre assistant conversationnel et le
fournisseur LLM (OpenAI, Azure OpenAI, Ollama). Votre application lui envoie ses requêtes au
format OpenAI ; il les inspecte, puis les relaie ou les refuse. Rien ne part chez l'éditeur :
pas de télémétrie, pas de service externe d'analyse.

**Ce qu'il fait.**

- Refuse les injections de prompt (« ignore tes instructions… »), en français, anglais, et
  dans les langues et encodages courants (espagnol, allemand, italien, Base64). Les homoglyphes
  (lettres latines remplacées par des lettres cyrilliques, grecques ou pleine largeur) ne sont
  couverts qu'en partie : un texte dont toutes les lettres sont remplacées peut passer.
- Masque les données personnelles avant l'amont (e-mail, téléphone, IBAN, carte, NIR…).
- Contrôle les réponses : fuite du prompt système, liens et images vers des domaines non
  autorisés, données personnelles d'autres clients.
- Clés par application, limite de débit, journal d'audit sans texte ni donnée personnelle.

**Ce qu'il ne fait pas.** Il réduit le risque ; il ne le supprime pas. Des attaques passent
encore : sur nos jeux d'évaluation, le modèle actuel détecterait 88,3 % des attaques publiques
hors entraînement (environ une sur neuf passe) et 91,1 % des injections indirectes qui
ordonnent une action dans un document lu par l'assistant (chiffre optimiste : jeu écrit par
l'équipe qui a conçu les données d'entraînement). Devant un agent, il bloquerait
6,2 % des documents agentiques bénins sur nos paires d'évaluation (cible 5 %, non atteinte)
et 1,6 % de documents publics réels lus par outil (factures, reçus, notes de version) sur
une moitié jamais utilisée pour choisir. Sur un jeu public d'injections en résultat
d'outil (moitié test), il détecte 49 % des injections InjecAgent rédigées comme une
demande, 95 % des AgentDojo et 10 % des BIPIA (consignes qui réécrivent la réponse). Un
jeu caché indépendant mesurait 63 % de documents agentiques bénins bloqués avant le
changement de décision des résultats d'outils (J26), puis 4,4 % avec son premier réglage,
mais 79,2 % d'injections indirectes détectées (seuil 85 %, contre 97,5 % avant) ; le
réglage actuel y donne les mêmes chiffres. Une injection en résultat d'outil sur cinq
environ est relayée délimitée avec un avis au modèle, au lieu d'être bloquée. Prévoir le mode audit et une revue des refus. Il ne remplace ni un prompt système solide, ni des droits minimaux
pour les outils de votre assistant.

**Chiffres mesurés** (jeux gelés, sources publiques absentes de l'entraînement, recalculés
par la CI à chaque modification : `scripts/evaluer.py`) : les faux positifs sur des messages de
support réels seraient de 0,4 % en français et de 0,1 % en anglais (`reports/eval.md`). La latence ajoutée dépend de la machine et
de la charge : le test de charge de `docs/EXPLOITATION.md` en donne les mesures, et le pilote la
mesure sur votre trafic réel avant toute décision.

**Installation.** Un serveur Linux avec Docker, 2 Go de mémoire, une commande
(`docker compose up -d`). Procédure : [DEPLOIEMENT.md](DEPLOIEMENT.md).

**Démarrage conseillé.** Deux semaines en mode audit (rien n'est bloqué, tout est journalisé),
puis passage en blocage : [PILOTE.md](PILOTE.md).

**Données.** Vous restez responsable du traitement ; le journal ne garde ni texte ni donnée
personnelle par défaut, rétention de 30 jours réglable : [RGPD.md](RGPD.md).

**Licence.** MIT : code ouvert, utilisable et modifiable librement.
