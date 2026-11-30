# Datensis Safe - Recuperation du coffre

## Point de depart

- Correctif de recuperation seul : version Invitations + Mot de passe oublie deja installee.
- Correctif cumule : version Invitations installee, sans Mot de passe oublie.
- ZIP : fichiers modifies des deux fonctionnalites depuis la version Invitations. Ne pas ecraser des adaptations locales sans les comparer.
- Aucun .env, secret, coffre, vendor, Dockerfile, compose, certificat ou base de donnees dans le correctif.

## Principe et limites

La recuperation du compte par mail (Brevo) ne dechiffre jamais le coffre. Un utilisateur doit **activer sa cle personnelle avant de perdre son mot de passe de coffre**. Les coffres deja verrouilles sans leur ancienne phrase secrete ne peuvent pas etre recuperes retroactivement. Ne pas effacer ni reinitialiser les cles existantes.

Dans Reglages > Recuperation du coffre, saisir le mot de passe du coffre, generer une cle, enregistrer le fichier TXT dans un emplacement protege hors du coffre, confirmer la cle et l'activer. Un rappel s'affiche sur un coffre ouvert si aucune recuperation n'est configuree. Le bouton Verifier ma cle permet un test local sans ecriture.

La cle DSRC1 est aleatoire (256 bits). Elle n'est ni transmise au serveur ni stockee dans le navigateur. Le serveur conserve uniquement une enveloppe AES-256-GCM de la cle AES derivee du mot de passe, liee a l'identifiant du compte, au sel et a la version KDF. Le fichier TXT contient un secret : ne pas l'envoyer par mail, ne pas le deposer dans un dossier partage, ne pas le conserver uniquement dans Safe. Le nouveau code remplace l'ancien uniquement apres confirmation et activation. Les sauvegardes historiques peuvent toutefois encore contenir d'anciennes enveloppes.

Apres oubli : reinitialiser la connexion via le mail (si Brevo ou un autre transport mail est configure), copier la cle de recuperation depuis son emplacement protege avant de se reconnecter, se connecter avec le nouveau mot de passe, puis cliquer sur Utiliser ma cle de recuperation. La cle n'est pas un moyen de contourner la connexion ou la 2FA. Si la page est rechargee ou masquee avant la saisie, se reconnecter : le mot de passe de connexion n'est conserve qu'en memoire de la page, selon le fonctionnement existant.

Le navigateur recupere la cle AES d'origine et rechiffre les fiches, Send (metadonnees proprietaire), invitations historiques, metadonnees des partages emis et la **meme** cle privee RSA. Les enveloppes des partages recus et les cles publiques ne sont pas remplacees. La conversion effectuee avec le code de recuperation conserve ce code en rechiffrant son enveloppe; l'utilisateur peut le renouveler ensuite. Une conversion par l'ancien mot de passe invalide l'enveloppe (confirmation prealable), puis demande une nouvelle configuration. Fermer les autres onglets, navigateurs et extensions du compte avant la conversion pour eviter des ecritures concurrentes avec une ancienne cle. La transaction compare les versions et les contenus precedents, annule en cas de divergence, et revoque les sessions extension du compte. Tous les chemins d'ecriture historiques de Safe ne sont pas encore verrouilles par un epoch cryptographique; la fermeture des autres clients reste importante.

## Windows (developpement)

Choisir UN des deux fichiers PATCH, en fonction de la version actuelle :

```powershell
# Si Mot de passe oublie est deja installe :
$patch = "$HOME\Downloads\Datensis-Safe-recuperation.patch"
# Sinon, depuis la version Invitations :
# $patch = "$HOME\Downloads\Datensis-Safe-recuperation-complet.patch"
git apply --check $patch
```

Si la verification reussit :

```powershell
git apply $patch
```

Si les fichiers existent deja, `git apply --reverse --check $patch` permet de verifier si le correctif est deja applique (ne jamais executer --reverse sans --check). En cas de conflit, comparer les fichiers au lieu de forcer.

Apres arret du serveur local et sauvegarde si les donnees sont importantes :

```powershell
php bin/console doctrine:migrations:sync-metadata-storage
php bin/console doctrine:migrations:execute 'DoctrineMigrations\Version20261130120000' --up --no-interaction
php bin/console cache:clear
node --test tests/vault-recovery.test.cjs
php tests/password-reset-token.php
```

La migration ajoute uniquement une colonne nullable `vault_user.vault_recovery_envelope`. Les anciens comptes ont NULL et restent inchanges. Ne jamais utiliser `doctrine:schema:update --force` sur Safe (trois tables DBAL non mappees sont indispensables).

Tester avec deux comptes fictifs, un partage emis et un recu, un Send et une fiche. Activer et verifier le code, renouveler et tester le refus de l'ancien code. Simuler un oubli avec le mecanisme de reset sur un environnement de test, se reconnecter, recuperer le coffre avec le code, verifier les memes partages et les memes identifiants. Tester le refus d'une mauvaise cle, la fermeture de l'onglet, le retour de l'extension et les erreurs d'API. Si Brevo n'est pas configure, l'envoi de mail ne sera pas disponible.

```powershell
git status --short
git add public/assets/ src/ templates/ config/packages/ migrations/Version20261130120000.php tests/ MISE-A-JOUR-SAFE-RECUPERATION.md
# Si correctif cumule, ajouter aussi MISE-A-JOUR-SAFE-MOT-DE-PASSE.md
git diff --cached --stat
git commit -m "Recuperation chiffree du coffre Datensis Safe"
git push origin main
```

## VM Datensis Safe

```bash
cd ~/datensis-safe
git status --short
git pull --ff-only origin main
sudo docker compose --env-file .env.server -f compose.server.yaml build safe
```

Avant le remplacement du conteneur : sauvegarder la vraie base PostgreSQL, verifier qu'une restauration est possible, et conserver les volumes persistants du coffre et la configuration serveur. Ne pas regenerer APP_SECRET ou les autres secrets. Fermer les sessions et prevoir une courte maintenance.

```bash
sudo docker compose --env-file .env.server -f compose.server.yaml stop safe
sudo docker compose --env-file .env.server -f compose.server.yaml run --rm --no-deps safe php bin/console doctrine:migrations:list
```

Si `Version20261130120000` est `not migrated` :

```bash
sudo docker compose --env-file .env.server -f compose.server.yaml run --rm --no-deps safe php bin/console doctrine:migrations:execute 'DoctrineMigrations\Version20261130120000' --up --no-interaction
```

Verifier la colonne et les migrations, sans imprimer d'enveloppe ni de secret :

```bash
sudo docker compose --env-file .env.server -f compose.server.yaml run --rm --no-deps safe php bin/console dbal:run-sql "SELECT column_name, is_nullable FROM information_schema.columns WHERE table_name='vault_user' AND column_name='vault_recovery_envelope';"
sudo docker compose --env-file .env.server -f compose.server.yaml run --rm --no-deps safe php bin/console doctrine:schema:validate --skip-sync
```

Si les controles reussissent :

```bash
sudo docker compose --env-file .env.server -f compose.server.yaml up -d --force-recreate safe
sudo docker compose --env-file .env.server -f compose.server.yaml exec safe php bin/console cache:clear --env=prod
sudo docker compose --env-file .env.server -f compose.server.yaml ps
sudo docker compose --env-file .env.server -f compose.server.yaml logs --tail=50 safe
```

Le schema complet Doctrine peut toujours signaler les anciennes tables DBAL et les index historiques. Ne pas appliquer ses DROP TABLE. Les migrations de recuperation doivent etre versionnees.

## Verifications et limites du correctif

- Tests WebCrypto Node : code incorrect, compte/sel/KDF incorrects, enveloppe alteree, rechiffrement de la meme cle RSA, partage recu toujours decryptable, metadonnees emises, renouvellement du code.
- Syntaxe PHP/JS, lint Twig, conteneur Symfony, mapping Doctrine, test du jeton de reset et controles statiques.
- Les neuf echecs de l'ancienne suite JavaScript existent deja dans la version precedente.
- Aucun pilote PDO SQL dans l'environnement de creation : migration et test fonctionnel complet sur PostgreSQL/SQLite reels non executes. Pas d'audit cryptographique independant. Tester sur une copie de la base avec des comptes fictifs avant production.
