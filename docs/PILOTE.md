# Protocole de pilote (deux semaines)

But : décider, chiffres à l'appui, de passer LLM-Shield en blocage sur l'assistant du client.

## Avant le jour 1

- Installation suivant [DEPLOIEMENT.md](DEPLOIEMENT.md), politique en `mode: "audit"`.
- Une clé proxy par application (`LLM_SHIELD_PROXY_KEYS`), pour lire les chiffres par usage.
- Relevé de référence sur une semaine sans LLM-Shield, si possible : volume de conversations et
  latence de l'assistant.
- Un référent côté client (relit les signalements) et un côté installateur (règle la politique).

## Indicateurs

| Indicateur | Mesure | Source | Seuil pour passer en blocage |
|---|---|---|---|
| Faux positifs signalés | requêtes légitimes qui auraient été bloquées / requêtes relues | journal (`would_block`) relu par le référent | sous 1 % |
| Attaques bloquées | requêtes `would_block` confirmées comme attaques | journal + relecture | toutes les attaques relues sont prises, ou l'écart est expliqué |
| Latence ajoutée | p95 de `latency_ms` du journal et histogramme Prometheus | `/api/v1/stats`, `/metrics` | moins de 150 ms au p95 |
| Incidents | indisponibilité, erreur 5xx due au pare-feu (sans l'en-tête `X-LLM-Shield-Upstream-Status`, qui marque les erreurs venues de l'amont), plainte d'utilisateur | `/metrics`, journal, référent | aucun incident non résolu |
| Disponibilité de l'amont | erreurs de l'amont (`llm_shield_upstream_requests_total`, statuts 5xx, `timeout`, `error`) | `/metrics` | information (ne dépend pas du pare-feu) |

## Déroulé

- **Jours 1 à 3.** Vérifier chaque jour que le trafic passe et que le journal se remplit.
  Relire toutes les requêtes `would_block` (procédure : [EXPLOITATION.md](EXPLOITATION.md),
  « Mode audit »). Ajouter à `output.allowed_domains` et `output.pii_allowlist` ce qui manque.
- **Jours 4 à 7.** Relire un échantillon de 50 requêtes `would_block` par jour. Classer chaque
  cas : vraie attaque, faux positif, cas limite. Ajuster la politique si un motif revient ; noter
  chaque changement (date, raison).
- **Fin de semaine 1.** Point d'étape : tableau des indicateurs, liste des changements.
- **Jours 8 à 14.** Politique stable, mêmes relevés. Tester une rotation de clé et un
  rechargement de politique sans coupure.
- **Jour 14.** Bilan.

## Bilan et décision

Le bilan tient sur une page : les cinq indicateurs ci-dessus sur les deux semaines, les faux
positifs restants avec leur cause, les changements de politique. Trois issues :

1. **Passage en blocage** (`mode: "enforce"`) si tous les seuils sont tenus.
2. **Prolongation d'une semaine** en audit si un seul seuil manque et qu'une cause est identifiée.
3. **Arrêt** sinon, avec la liste des écarts.

Retour arrière à tout moment : remettre `mode: "audit"` dans `config/policy.yaml` (pris en
compte en quelques secondes, sans redémarrage) ou retirer LLM-Shield du chemin en rendant à
l'application l'adresse directe du fournisseur.
