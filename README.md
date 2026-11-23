# Datensis Safe

Coffre Symfony pour organiser les identifiants, générer des mots de passe et les utiliser depuis une extension de navigateur. Le projet source peut encore se trouver dans le dossier `bitwarden`.

## Fonctionnalités

- Coffre personnel chiffré et générateur de mots de passe.
- Partage temporaire via Send et partage de comptes avec des utilisateurs autorisés.
- Extension Chrome et Edge en panneau latéral, avec remplissage et propositions d’enregistrement déclenchées avec consentement.
- Gestion des comptes et outils d’administration du coffre.

Le projet distingue l’authentification serveur et le déchiffrement côté client. Le README technique du dépôt documente Argon2id et AES-GCM pour les nouveaux coffres et la compatibilité avec les anciens coffres PBKDF2. Avant un changement lié au mot de passe principal, vérifier le parcours de récupération propre au coffre.

## Installation locale

Prérequis : PHP 8.2+ selon Composer, Composer, OpenSSL, extensions PHP du verrou et pilote PDO de la base. Paramétrer `APP_SECRET`, `DATABASE_URL`, `DEFAULT_URI` et, si nécessaire, `ALLOW_REGISTRATION` dans `.env.local`.

```bash
composer install
php bin/console doctrine:migrations:migrate --no-interaction
php -S 127.0.0.1:8001 -t public public/router.php
```

Depuis la gestion des extensions de Chrome ou Edge, charger le dossier `chrome-extension` en mode développeur, configurer l’URL du coffre si nécessaire, puis vérifier le panneau latéral. `php bin/console app:extension:doctor` permet de contrôler la configuration côté application.

## E-mails, déploiement et données

La 2FA par e-mail est désactivée dans la configuration de développement de l’archive. Pour un environnement qui l’active, vérifier `app.vault_2fa_enabled`, `MAILER_DSN` et `MAILER_FROM`, puis tester la réception avant ouverture aux utilisateurs.

Conserver la base, les secrets d’environnement et les données persistantes du projet pendant les mises à jour. Utiliser HTTPS pour le coffre distant. Vérifier la connexion au coffre, le verrouillage de l’extension et l’expiration des Send.
