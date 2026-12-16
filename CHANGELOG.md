# Historique des versions

[Accueil](README.md) · [Guide utilisateur](docs/guide-utilisateur.md)

La version déclarée dans [pyproject.toml](pyproject.toml) est `0.1.0`.
Les entrées ci-dessous suivent les dates de fusion dans `main`. Les dates
et numéros de demandes de fusion ne désignent pas des versions publiées.

## 16 décembre 2026 — Documentation

- Ajout du [guide utilisateur](docs/guide-utilisateur.md) et de six essais HTTPS pour comprendre la priorité des règles.
- Ajout des [schémas d’architecture](docs/architecture.md) et du [diagnostic Ubuntu](docs/depannage-ubuntu.md).
- Mise à jour des résultats de vérification du README.

## 16 décembre 2026 — Assistant et simulation

[PR nº 3](https://github.com/tonygloaguen/Nftables_GUI/pull/3) · [Différences depuis la fusion précédente](https://github.com/tonygloaguen/Nftables_GUI/compare/8722c90...5882986)

- Modes Débutant et Expert, assistant en six étapes, raccourcis de services et résumé en français.
- Avertissements sur la portée des règles, les doublons potentiels et les décisions antérieures.
- Simulation locale IPv4 et IPv6 sur une chaîne avec trace animée, pause, pas à pas et relecture.
- Diagnostic de certains refus de permissions de `unshare` et téléchargement d’une copie non vérifiée pour un contrôle séparé.
- Passage de 25 à 39 tests JavaScript. Le contrôle externe ne permet pas de confirmer une validation dans l’application.

## 27 novembre 2026 — Intégration continue

[PR nº 2](https://github.com/tonygloaguen/Nftables_GUI/pull/2)

- Fixation des versions du système Ubuntu, des actions GitHub et des interpréteurs Python et Node.js utilisés par la CI.

## 27 novembre 2026 — Première intégration de l’éditeur

[PR nº 1](https://github.com/tonygloaguen/Nftables_GUI/pull/1)

- Interface locale, API FastAPI, édition et génération de règles, imports et exports.
- Catalogue de 31 modèles expliqués, sauvegardes et transactions temporaires.
- Tests automatisés et contrôles de sécurité des dépendances.
