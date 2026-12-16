# Guide utilisateur de Nftables GUI

[Accueil](../README.md) · [Dépannage Ubuntu](depannage-ubuntu.md) · [Architecture](architecture.md) · [Historique](../CHANGELOG.md)

## 1. Ouvrir un espace de travail

Depuis le dossier du projet, lancez `bash lancer.sh` sans sudo. Ouvrez
[127.0.0.1:8420](http://127.0.0.1:8420). Pour ce guide, vérifiez que le
bandeau indique **Mode fichier**. Si vous voyez **Mode réel**, interrompez
l’exercice et relancez une instance en mode fichier avec un répertoire de
données distinct. Voir la [configuration](../README.md#configuration).

**Avant un exercice**, choisissez **Exporter → Brouillon visuel .json** et
conservez le fichier. Le navigateur enregistre les modifications localement.
Changer de navigateur, de profil ou de port peut faire disparaître ce brouillon
de la vue. L’export permet de le récupérer avec **Importer**.

| Besoin | Où aller |
| --- | --- |
| Partir d’un exemple | **Modèles expliqués**, puis recherche par service ou usage |
| Créer une règle simple | **Règles → Débutant → Assistant pas à pas** |
| Définir les chaînes, les interfaces ou les états de connexion | **Règles → Expert** |
| Réutiliser des groupes d’adresses | **Ensembles & objets** |
| Relire la syntaxe ou préserver une règle avancée | **Éditeur de code** |
| Retrouver un état antérieur ou comprendre une opération | **Sauvegardes** ou **Journal d’activité** |

## 2. Construire une règle

Dans **Modèles expliqués**, lisez les prérequis, adaptez les paramètres et
relisez l’aperçu. **Créer le brouillon** remplace le brouillon courant.
Le [catalogue](modeles-expliques.md) détaille les modèles disponibles.

Dans **Règles**, choisissez une table puis une chaîne. Le point de passage
(hook) détermine le trafic examiné, même si la chaîne porte un autre nom.

| Hook | Question à se poser | Exemple |
| --- | --- | --- |
| input | Le paquet arrive-t-il sur cette machine ? | Un client contacte son serveur web |
| output | Cette machine envoie-t-elle le paquet ? | Le serveur interroge un DNS |
| forward | Le paquet traverse-t-il cette machine ? | Un routeur transfère un paquet entre deux réseaux |

### Débutant

Le sélecteur conserve votre préférence dans le navigateur si le stockage local
est disponible. Pour une nouvelle règle, ouvrez **Assistant pas à pas**.

1. Choisissez **Autoriser**, **Bloquer sans réponse** ou **Refuser avec une réponse**.
2. Choisissez un service ou saisissez un port TCP ou UDP personnalisé.
3. Renseignez la source. Une adresse seule vise une machine. Un préfixe comme `192.0.2.0/24` vise un réseau.
4. Précisez la destination si nécessaire. Un champ d’adresse vide accepte toute adresse compatible pour ce critère.
5. Activez les journaux si nécessaire. L’assistant active déjà le compteur.
6. Relisez le résumé et les avertissements. **Précédent** conserve les réponses. **Ajouter au brouillon** place la règle en fin de chaîne.

L’édition d’une règle existante ouvre le formulaire complet. Si l’assistant
est indisponible, sélectionnez une chaîne de filtrage IP visuelle. Un import
conservé en code ne peut pas être simulé directement.

### Expert

Le mode initial est **Expert**. Un raccourci de service remplit le protocole et
le port destination. Pour un serveur HTTPS, choisissez TCP et le port
**destination** 443. Le port source du client est généralement variable.
Les champs acceptent par exemple `80, 443` ou `8000-8010`. Pour DNS,
utilisez deux règles si vous souhaitez traiter UDP et TCP.

Les avertissements signalent notamment une source très large en entrée,
des critères identiques, des décisions contradictoires ou une règle placée
après une décision inconditionnelle. Ils ne détectent pas tous les recouvrements
de réseaux. Vérifiez l’ordre avec les flèches et simulez les exceptions.

## 3. Atelier de simulation HTTPS

**Restez dans le brouillon.** Cette chaîne bloque par défaut et ne contient
aucune règle d’administration. Ne l’appliquez pas sur un serveur.

En mode **Expert**, créez une nouvelle table `atelier` de famille `inet`.
Sélectionnez-la et ajoutez une chaîne nommée `input`. Choisissez le hook
`input`, le type **Filtrage**, la priorité `0` et la politique **Bloquer le
trafic non traité**. Vérifiez que cette chaîne est vide.

Passez en mode **Débutant** et ajoutez les deux règles suivantes dans cet ordre.
Laissez la destination vide et la journalisation désactivée.

| Ordre | Décision | Service | Source |
| --- | --- | --- | --- |
| 1 | Bloquer sans réponse | HTTPS · TCP 443 | `192.0.2.50` |
| 2 | Autoriser | HTTPS · TCP 443 | `192.0.2.0/24` |

Cliquez sur **Simuler un paquet**. Conservez pour chaque essai la destination
`198.51.100.20`, le port source `50000`, l’état **Nouvelle**, l’entrée
`eth0` et la sortie vide. Renseignez chaque ligne puis cliquez sur **Simuler**.

| Source | Protocole | Port destination | Parcours attendu | Verdict |
| --- | --- | ---: | --- | --- |
| 192.0.2.10 | TCP | 443 | 1 écartée, 2 retenue | Autorisé |
| 192.0.2.50 | TCP | 443 | 1 retenue, arrêt immédiat | Bloqué |
| 203.0.113.10 | TCP | 443 | 1 et 2 écartées, politique par défaut | Bloqué |
| 192.0.2.10 | TCP | 22 | Port incompatible avec les deux règles | Bloqué |
| 192.0.2.10 | UDP | 443 | Protocole incompatible avec les deux règles | Bloqué |

**Sixième essai.** Fermez la simulation et remontez l’autorisation du réseau
au-dessus du blocage individuel. Rejouez le deuxième essai avec TCP 443.
Le paquet de `192.0.2.50` est maintenant **autorisé** dès la première règle,
car cette adresse appartient au réseau autorisé. Rétablissez l’ordre initial.
Pour retrouver votre travail, réimportez le brouillon sauvegardé.

### Lire la trace

Le gris indique une règle écartée, le vert une autorisation, le rouge un
blocage ou un refus et l’ambre une décision indéterminée. Chaque ligne explique
le résultat. **Pause**, **Étape suivante**, **Reprendre** et **Rejouer**
permettent de revoir le parcours. Toute modification d’un champ efface la trace.
Si le système réduit les animations, le résultat complet apparaît immédiatement.

Le simulateur examine **une seule chaîne**. Il n’envoie aucun paquet.
L’état de connexion et les interfaces sont ceux que vous renseignez.
Une interface manquante, un ensemble nommé ou un saut de chaîne peuvent rendre
le résultat indéterminé. Le routage, les autres chaînes et le NAT restent hors
du calcul. Une autorisation locale ne garantit pas qu’un service réponde.

## 4. Vérifier, sauvegarder et restaurer

1. **Vérifier la configuration** lance le contrôle natif. Après une modification, vérifiez à nouveau. Si le système refuse `unshare`, consultez le [diagnostic Ubuntu](depannage-ubuntu.md).
2. **Appliquer** ouvre la relecture et le choix du délai de confirmation, de 15 à 300 secondes, 60 par défaut. En mode fichier, seul le fichier privé est concerné. En mode réel, la configuration complète du pare-feu est remplacée. Consultez les [précautions du projet](../README.md) avant toute opération réelle.
3. Contrôlez le résultat puis cliquez sur **Confirmer** avant l’échéance ou demandez le retour arrière. En l’absence de confirmation, le surveillant tente de restaurer la sauvegarde. Contrôlez le résultat dans le journal.
4. Dans **Sauvegardes**, examinez l’état choisi avant de restaurer. La restauration crée une nouvelle sauvegarde et demande aussi confirmation.

Pour conserver un travail inachevé, exportez le brouillon visuel JSON.
L’export normal du script `.nft` exige une vérification. La copie de dépannage
porte explicitement la mention **non vérifié**. Arrêtez le serveur avec
`Ctrl+C` après avoir terminé toute transaction.
