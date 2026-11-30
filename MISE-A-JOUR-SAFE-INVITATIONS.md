# Datensis Safe : invitations client et partage direct

Correctif construit sur l'archive bitwarden(2).zip. Ne contient ni base de données, ni .env, ni vendor, ni configuration Docker de production. Appliquer le patch OU copier les fichiers du ZIP, pas les deux.

## Windows (PowerShell)

Dans le dépôt local Safe :

```powershell
git apply --check "$HOME\Downloads\Datensis-Safe-invitations.patch"
git apply "$HOME\Downloads\Datensis-Safe-invitations.patch"
```

Si le contrôle échoue, essayer `git apply --reverse --check` sur le même patch pour savoir si le ZIP a déjà été copié. Ne pas forcer. Arrêter le serveur local. Sauvegarder la base si elle contient des données utiles.

```powershell
php bin/console doctrine:migrations:sync-metadata-storage
php bin/console doctrine:migrations:list
php bin/console doctrine:migrations:execute 'DoctrineMigrations\Version20261130110000' --up --no-interaction
php bin/console cache:clear
```

Exécuter la migration seulement si elle n'est pas déjà enregistrée. Elle suppose les tables Safe existantes, notamment vault_user et vault_share. Si les anciennes tables manquent, installer d'abord le schéma normal du projet. Ne pas lancer un schema:update --force sur une base de production.

Utiliser localhost ou 127.0.0.1 pour les essais HTTP locaux, avec DEFAULT_URI correspondant à l'adresse et au port locaux. Le navigateur doit permettre Web Crypto. Avec une IP réseau ou un domaine, HTTPS est obligatoire pour les invitations. Utiliser uniquement des identifiants fictifs pour les essais.

```powershell
git add config/ public/assets/ src/ templates/ migrations/Version20261130110000.php tests/ MISE-A-JOUR-SAFE-INVITATIONS.md
git diff --cached --stat
git commit -m "Invitations clients et partage direct Safe"
git push origin main
```

## Serveur Docker

Adapter le répertoire si nécessaire. Sur la VM Safe, sauvegarder PostgreSQL et les éventuels volumes avant la recréation. Confirmer le fichier compose et le nom du service ; ils ne sont pas inclus dans l'archive. Les commandes suivantes supposent compose.server.yaml et .env.server :

```bash
cd ~/datensis-safe
git pull --ff-only origin main
sudo docker compose --env-file .env.server -f compose.server.yaml config --services
```

Remplacer `safe` par le vrai nom du service applicatif si différent. Vérifier également DEFAULT_URI dans .env.server : URL publique HTTPS de Safe, sans chemin. Symfony doit reconnaître HTTPS derrière le reverse proxy ; configurer uniquement les IP réelles de proxies de confiance et X-Forwarded-Proto si nécessaire. Ne pas faire confiance à toutes les IP ni désactiver HTTPS.

```bash
sudo docker compose --env-file .env.server -f compose.server.yaml build safe
sudo docker compose --env-file .env.server -f compose.server.yaml stop safe
sudo docker compose --env-file .env.server -f compose.server.yaml run --rm --no-deps safe php bin/console doctrine:migrations:sync-metadata-storage
sudo docker compose --env-file .env.server -f compose.server.yaml run --rm --no-deps safe php bin/console doctrine:migrations:list
sudo docker compose --env-file .env.server -f compose.server.yaml run --rm --no-deps safe php bin/console doctrine:migrations:execute 'DoctrineMigrations\Version20261130110000' --up --no-interaction
```

Si la migration est déjà exécutée, ne pas la relancer. Si une commande échoue, ne pas recréer le conteneur avant diagnostic. Sinon :

```bash
sudo docker compose --env-file .env.server -f compose.server.yaml up -d --force-recreate safe
sudo docker compose --env-file .env.server -f compose.server.yaml exec safe php bin/console cache:clear --env=prod
sudo docker compose --env-file .env.server -f compose.server.yaml ps
```

## Brevo (plus tard)

Symfony Mailer et symfony/brevo-mailer existent déjà dans composer.json. Définir les variables dans le fichier d'environnement privé utilisé par le conteneur, jamais dans Git :

```dotenv
MAILER_DSN=brevo+api://CLE_API@default
MAILER_FROM=adresse-expediteur-verifiee@exemple.fr
DEFAULT_URI=https://votre-domaine-safe
```

Encoder la clé API dans l'URI si nécessaire. Vérifier l'expéditeur dans Brevo et recréer le conteneur si les variables sont injectées au démarrage. Sans Brevo API configuré, le bouton crée une invitation et affiche un lien à copier, sans prétendre avoir envoyé de mail. Le mode SMTP n'est pas activé dans cette version. Le statut « Mail transmis » signifie accepté par le transport, pas reçu par le client. Le réglage 2FA existant n'est pas modifié.

## Fonctionnement

Depuis un coffre utilisateur déverrouillé : Demandes d’identifiants > adresse client > objet > destinataire existant (recherche par mail ou Moi-même) > validité 1/7/30 jours. Le destinataire doit avoir initialisé ses clés de partage. Le lien contient un jeton aléatoire ; seul son hash est enregistré. Il est lié à une adresse client précise, et sa régénération invalide l'ancien lien. Renouveler ne prolonge pas l'expiration initiale. Un lien expiré nécessite une nouvelle demande. Transmettre le lien en privé et éviter de journaliser son jeton dans le proxy ou dans les outils d'analyse.

Le client ouvre le lien, crée un compte si nécessaire ou se connecte avec l'adresse invitée, déverrouille son coffre, puis sélectionne Renseigner les identifiants. Le formulaire de fiche existant fournit les champs de connexion et les notes. Le destinataire est imposé par l'invitation et visible avant consentement. La fiche est chiffrée dans le navigateur, et le partage utilise les clés existantes RSA/AES. Le destinataire accepte le partage dans Partages entre comptes. Une demande correspond à un destinataire et une fiche ; pas de formulaire de champs personnalisables ni d'envoi automatique d'un mail de notification au destinataire dans cette version. Le destinataire voit le partage entrant dans l'application. Les clients créés par invitation ne peuvent pas émettre de demandes et leur recherche de destinataires est restreinte.

Le formulaire normal d'ajout/modification offre aussi une recherche de destinataire et une case de consentement. Si l'enregistrement fonctionne mais que le partage échoue, la fiche reste dans le coffre et le formulaire permet de réessayer. Annuler une demande ne révoque pas un partage déjà effectué : utiliser la révocation habituelle du partage.

## Tests et limites

- PHP lint, lint:container, lint:twig (11 templates), mapping Doctrine sans contrôle SQL : OK.
- Tests nouveaux : lecteur JSON (réponses valides, HTML, JSON invalide) et contrôles statiques du contrat d'invitation : OK.
- Suite Node d'origine : 36/45 ; suite modifiée avant ajout des 2 tests : 36/45, mêmes neuf échecs. Les tests existants de sécurité n'ont pas été supprimés ; trois ont été adaptés au nouveau lecteur JSON/version des assets.
- Pas de pilote PDO SQLite/PostgreSQL disponible dans l'environnement de travail. Les migrations réelles, les tests navigateur de bout en bout et l'envoi Brevo ne sont pas validés. Tester avec deux comptes fictifs, un client invité, un lien expiré/annulé, un mauvais compte, puis vérifier que le destinataire ne reçoit que la fiche voulue. Ne pas utiliser de vrais secrets clients avant validation du parcours, HTTPS de confiance et revue de sécurité. Ce correctif n'est pas un audit de sécurité du coffre existant.
