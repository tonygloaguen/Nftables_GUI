# Architecture de Nftables GUI

[Accueil](../README.md) · [Guide utilisateur](guide-utilisateur.md) · [Dépannage Ubuntu](depannage-ubuntu.md)

## Du brouillon à la décision

```mermaid
flowchart TD
    UI["Navigateur · app.js"] --> D["Brouillon local"]
    D --> S["Simulation · model.js"]
    S --> T["Trace animée"]
    D --> API["API locale FastAPI"]
    API --> IR["Modèles Pydantic et import"]
    IR --> G["Génération ou source conservée"]
    G --> V["Contrôle natif · NftExecutor"]
    V -->|Échec| E["Diagnostic dans le navigateur"]
    V -->|Succès et demande explicite| TX["Transaction et sauvegarde"]
    TX --> F["Mode fichier · stockage privé"]
    TX --> L["Mode réel · pare-feu hôte"]
```

L’interface est servie par FastAPI sur `127.0.0.1:8420` par défaut. Le
navigateur conserve le brouillon. Le serveur gère séparément les données
persistantes, les sauvegardes et le journal. Le dossier par défaut est
`~/.local/share/nft-gui`. Utilisez un répertoire distinct par backend.

| Composant | Responsabilité |
| --- | --- |
| [app.js](../nft_gui/api/static/app.js) | Formulaires, modes, appels API, affichage et lecture de la trace |
| [model.js](../nft_gui/api/static/model.js) | Construction et décodage des règles, avertissements, simulation |
| [API](../nft_gui/api/) | Contrôle des requêtes, authentification selon configuration, routes |
| [Modèles](../nft_gui/models/) et [analyseur](../nft_gui/parser/) | Représentation structurée et conservation des sources complexes |
| [Générateur](../nft_gui/generator/) | Production du script à partir des objets |
| [Exécuteur](../nft_gui/executor/) | Contrôle des sources et appels à nftables |
| [Transactions](../nft_gui/transactions/) et [stockage](../nft_gui/storage.py) | Sauvegardes, surveillance, écritures et audit |

## Trois résultats à distinguer

- **Simulation**. Le navigateur évalue les règles de la chaîne sélectionnée. L’animation rejoue la trace déjà calculée. Sa mise en pause n’affecte aucun service.
- **Validation**. L’API vérifie la configuration avec nftables. En mode fichier, le contrôle utilise un espace réseau isolé. Si sa création échoue, l’application conserve le brouillon et bloque l’application. Un contrôle lancé manuellement dans un terminal ne change pas cet état.
- **Application**. Le serveur contrôle à nouveau le fichier temporaire destiné à l’opération. En mode réel, le remplacement concerne tout le jeu de règles. Les modes Débutant et Expert changent les formulaires et ne déterminent aucun privilège.

## Cycle d’une modification temporaire

```mermaid
flowchart TD
    A["Sauvegarde de l’état précédent"] --> B["Application temporaire"]
    B --> C{"Décision avant échéance"}
    C -->|Confirmer| D["Nouvel état conservé"]
    C -->|Annuler ou délai expiré| E["Tentative de restauration"]
    E -->|Succès| F["État précédent restauré"]
    E -->|Échec| G["Échec journalisé et nouvelle tentative"]
```

Le surveillant fonctionne indépendamment du serveur API. Il ne garantit pas
la récupération après une panne complète de la machine. En cas d’échec,
examinez la transaction et le journal avant toute nouvelle modification.
Les paramètres d’exploitation et les routes sont décrits dans le
[README](../README.md#configuration).
