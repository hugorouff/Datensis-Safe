# Récupération administrative sans Brevo

Prérequis : correctif de récupération personnelle et mot de passe oublié déjà installé (migration Version20261130120000), HTTPS reconnu par Symfony. Sauvegarder PostgreSQL avant déploiement. Ne jamais utiliser doctrine:schema:update --force.

Appliquer Datensis-Safe-recuperation-admin.patch avec git apply --check puis git apply. Ajouter les fichiers modifiés et nouveaux, commit, push. Sur la VM, git pull --ff-only, build safe, stop safe, puis exécuter la migration DoctrineMigrations\Version20261130130000 avec docker compose --env-file .env.server -f compose.server.yaml run --rm --no-deps safe php bin/console doctrine:migrations:execute 'DoctrineMigrations\Version20261130130000' --up --no-interaction. Redémarrer avec up -d --force-recreate safe.

Créer un compte administrateur distinct (adresse proposée, à adapter) :

    sudo docker compose --env-file .env.server -f compose.server.yaml exec safe php bin/console app:admin:create admin-safe@datensis.com

Choisir un mot de passe de 20 caractères minimum, 3 familles de caractères, le confirmer. Aucun mot de passe sur la ligne de commande. Ne pas modifier le compte personnel existant. L'adresse choisie doit être réservée à l'entreprise et unique.

Sans service mail configuré : utilisateur → Mot de passe oublié → demande. Administrateur → Demandes de récupération → vérification indépendante de l'identité, saisie du mot de passe administrateur → popup avec code long signé, valable 15 minutes. Transmettre uniquement par canal sûr. L'utilisateur ouvre « J'ai déjà un code de récupération » et saisit le code et son nouveau mot de passe. Le code est invalidé après changement du mot de passe. Les demandes expirent après une heure. Les comptes administrateurs et suspendus sont exclus. Aucune popup publique, même en développement. HTTPS obligatoire. Aucune clé du coffre n'est modifiée. Les anciennes données restent inaccessibles si ni l'ancien mot de passe ni une clé personnelle déjà activée ne sont disponibles.

Contrôles effectués : syntaxe PHP/Twig/JS, compilation du conteneur Symfony, route, tests existants de jetons, SQL SQLite isolé. Pas de test navigateur ni PostgreSQL réel : pilote PDO indisponible dans cet environnement. Effectuer un test avec un compte fictif avant usage réel.
