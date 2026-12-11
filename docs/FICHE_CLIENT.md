# LLM-Shield en une page

**Ce que c'est.** Un pare-feu installé chez vous, entre votre assistant conversationnel et le
fournisseur LLM (OpenAI, Azure OpenAI, Ollama). Votre application lui envoie ses requêtes au
format OpenAI ; il les inspecte, puis les relaie ou les refuse. Rien ne part chez l'éditeur :
pas de télémétrie, pas de service externe d'analyse.

**Ce qu'il fait.**

- Refuse les injections de prompt (« ignore tes instructions… »), en français, anglais, et
  dans les langues et encodages courants (espagnol, allemand, italien, Base64, homoglyphes).
- Masque les données personnelles avant l'amont (e-mail, téléphone, IBAN, carte, NIR…).
- Contrôle les réponses : fuite du prompt système, liens et images vers des domaines non
  autorisés, données personnelles d'autres clients.
- Clés par application, limite de débit, journal d'audit sans texte ni donnée personnelle.

**Ce qu'il ne fait pas.** Il réduit le risque ; il ne le supprime pas. Des attaques passent
encore (environ une sur cinq sur nos jeux d'évaluation), surtout les injections indirectes
cachées dans des documents. Il ne remplace ni un prompt système solide, ni des droits minimaux
pour les outils de votre assistant.

**Chiffres mesurés** (jeux gelés, sources publiques absentes de l'entraînement, recalculés
par la CI à chaque modification : `scripts/evaluer.py`) : faux positifs sur des messages de
support réels sous 0,2 % en français et en anglais. La latence ajoutée dépend de la machine et
de la charge : le test de charge de `docs/EXPLOITATION.md` en donne les mesures, et le pilote la
mesure sur votre trafic réel avant toute décision.

**Installation.** Un serveur Linux avec Docker, 2 Go de mémoire, une commande
(`docker compose up -d`). Procédure : [DEPLOIEMENT.md](DEPLOIEMENT.md).

**Démarrage conseillé.** Deux semaines en mode audit (rien n'est bloqué, tout est journalisé),
puis passage en blocage : [PILOTE.md](PILOTE.md).

**Données.** Vous restez responsable du traitement ; le journal ne garde ni texte ni donnée
personnelle par défaut, rétention de 30 jours réglable : [RGPD.md](RGPD.md).

**Licence.** MIT : code ouvert, utilisable et modifiable librement.
