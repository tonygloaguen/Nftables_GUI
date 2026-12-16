# Dépannage Ubuntu

[Accueil](../README.md) · [Guide utilisateur](guide-utilisateur.md) · [Architecture](architecture.md)

## Le serveur démarre mais la vérification échoue

Sur Ubuntu 26.04.1 LTS, le message suivant a été observé lors de la
vérification d’un brouillon en mode fichier.

```text
unshare: write failed /proc/self/uid_map: Operation not permitted
```

Le processus a échoué pendant la création du réseau isolé. La validité du
brouillon reste inconnue. Les formulaires et le simulateur restent disponibles.
Conservez votre travail avec **Exporter → Brouillon visuel .json**.

### 1. Identifier la cause dans un second terminal

```bash
cat /etc/os-release
command -v nft
command -v unshare
sysctl kernel.apparmor_restrict_unprivileged_userns
unshare --user --map-root-user --net true
echo $?
sudo journalctl -k --since "10 minutes ago" | grep -i apparmor | grep unshare
```

- Si une commande manque, installez les paquets nécessaires avec `sudo apt install nftables util-linux python3-venv`. L’installation seule ne nécessite pas d’activer le service nftables pour cet exercice.
- Le code `0` après `unshare` indique que le test d’isolation a réussi. Vérifiez ensuite le diagnostic de nftables et la ligne de source indiquée.
- La valeur `1` du paramètre AppArmor indique une restriction active. Pour attribuer le refus à AppArmor, cherchez une entrée `DENIED` concernant `comm="unshare"` à l’heure du test. Le cas observé indiquait `profile="unprivileged_userns"` et `capname="sys_admin"`.
- Sans entrée correspondante, la cause reste à établir. Vérifiez notamment les restrictions d’un éventuel conteneur. Conservez les protections système et lancez le serveur sans sudo.

### 2. Tester nftables sur un fichier ordinaire

Ce test facultatif vérifie le fonctionnement de la commande privilégiée dans
un réseau temporaire. Il utilise une table vide et ne charge aucune règle.

```bash
(
  fichier=$(mktemp) || exit 1
  trap 'rm -f -- "$fichier"' EXIT
  printf '%s\n' 'table inet test { }' > "$fichier" || exit 1
  sudo unshare --net nft -c -f "$fichier"
)
echo $?
```

Un retour `0` concerne uniquement ce fichier de test. L’erreur
`Not a regular file: "/dev/null"` indique que cette version de nft exige
un fichier ordinaire. Utilisez le fichier temporaire ci-dessus.

### 3. Contrôler votre brouillon de confiance

En **mode fichier**, cliquez sur **Vérifier la configuration**. Pour un
brouillon visuel et un refus reconnu de `unshare`, la fenêtre permet de
relire et télécharger **le brouillon non vérifié**. Laissez cette fenêtre
ouverte pour retrouver la commande.

Ouvrez un terminal dans le dossier du téléchargement. Contrôlez le nom exact,
surtout si le navigateur ajoute un numéro. Relisez le fichier avant de passer
à la commande privilégiée. Utilisez uniquement votre propre source de confiance.

```bash
cat -- ./brouillon-non-verifie.nft
```

```bash
sudo unshare --net nft -c -f ./brouillon-non-verifie.nft
echo $?
```

Gardez les options `--net` et `-c`. Un retour `0` confirme le contrôle
de cette copie dans le réseau temporaire. Des interfaces ou objets présents
sur l’hôte peuvent manquer dans ce réseau. Si nft signale une erreur,
corrigez le brouillon puis téléchargez sa nouvelle version.

**Appliquer reste désactivé** après le contrôle externe. L’interface ne peut
pas associer le résultat du terminal à la révision du brouillon. Pour retrouver
le parcours intégré, utilisez un environnement autorisant l’isolation sans
privilèges, puis relancez la vérification depuis l’interface.

## Autres incidents

| Symptôme | Action |
| --- | --- |
| Git affiche « n’est pas un dépôt git » | Conservez le dossier extrait du ZIP. Clonez le dépôt dans un nouveau dossier avec les commandes du [README](../README.md). |
| Le port 8420 est occupé | Repérez le processus avec `ss -ltnp 'sport = :8420'`. Arrêtez votre ancienne instance avec Ctrl+C ou utilisez `NFT_GUI_PORT=8421 bash lancer.sh`. Le nouveau port a son propre stockage navigateur. |
| Les boutons récents sont absents | Exportez le brouillon, confirmez le dossier lancé et la branche avec `git status -sb`, redémarrez le serveur puis utilisez Ctrl+F5. |
| Le simulateur est grisé | Sélectionnez une chaîne de filtrage visuelle de famille inet, ip ou ip6. |
| Résultat indéterminé | Renseignez les interfaces et ports nécessaires. Une règle complexe peut arrêter la simulation. |
| L’animation apparaît immédiatement | Vérifiez la préférence de réduction des animations de votre système. |
