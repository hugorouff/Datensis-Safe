# Datensis Safe — limites et validation du correctif

## Périmètre

Correctif établi sur l'archive du 3 décembre 2026 fournie par l'utilisateur. Il ne contient aucun corpus HIBP, aucune base, aucun secret de déploiement. La configuration Docker de production réelle n'était pas fournie. Les contrôles effectués ici ne sont pas un audit indépendant et ne certifient pas la sécurité du produit.

| Chantier | État |
|---|---|
| SQLite | Normaliseur transactionnel avec sauvegarde et vérification, testé sur fixture ; base réelle non testée |
| PostgreSQL/HIBP | Migrations, import COPY par lots, reprise initiale et contrôle de disponibilité ; 75,68 Gio non importés |
| Corpus PHP | Support fichiers/PostgreSQL ; refuse un contrôle indisponible en prod ; test sur corpus fictif |
| MFA | Codes aléatoires de 128 bits, HMAC, consommation atomique, réauthentification et notification ; tests DBAL réels à exécuter |
| Brevo | Rapport et contrôles étendus, envoi réservé au serveur ; réception non testée |
| Docker | Image adaptée, script d'audit et timer systemd fournis ; build et timer non exécutés |
| Zéro connaissance | Séparation du mot de passe de connexion et de la phrase de coffre dans le site et l'extension ; conservation des anciens coffres, aucune garantie cryptographique globale |
| WebAuthn | Module de second facteur ajouté, bibliothèque à installer, désactivé par défaut ; pas de test réel ni d'intégration extension |
| Audit indépendant | Non effectué |

## Risques et limites

- Les anciens coffres qui utilisaient le mot de passe de connexion comme secret ont une exposition historique possible ; aucune correction automatique ne peut l'annuler. La migration/rechiffrement des données, des clés de partage et la récupération cryptographique ne sont pas terminés.
- Un serveur web compromis peut fournir du JavaScript malveillant. L'absence de transmission de la phrase dans le parcours corrigé ne prouve pas une architecture zéro connaissance complète. Vérifier aussi les journaux, les extensions installées, les sauvegardes et les échanges réseau.
- Le corpus vérifie les mots de passe de connexion dans les parcours raccordés, pas tous les secrets enregistrés dans le coffre. Ne jamais envoyer les secrets du coffre au serveur pour une analyse HIBP. Les mises à jour du corpus doivent être planifiées et testées séparément.
- WebAuthn n'est pas activé. Composer/registre indisponibles ici ; la résolution des dépendances et la compatibilité des API restent à vérifier. Tester notamment le stockage/chargement du CredentialRecord, les signatures, l'origine/RP ID, les compteurs, les challenges à usage unique et les attaques de rejeu. Ne pas activer avant ces tests.
- Les tests d'extension existants comportent des échecs ; certains sont des assertions statiques ou des fixtures anciennes, d'autres touchent des parcours fonctionnels. Ils ne doivent pas être considérés comme anodins avant examen.
- Les migrations et sauvegardes doivent être vérifiées sur les vrais moteurs SQLite/PostgreSQL et avec une restauration. Ne jamais utiliser schema:update --force sur la base métier.
- Les sessions/appareils de confiance, les codes MFA, l'extension et les partages doivent être vérifiés de bout en bout avec deux comptes et des données fictives. L'audit automatique ne remplace pas ces essais.

## Résultats effectivement obtenus dans cet environnement

- Syntaxe PHP : tous les fichiers src et migrations analysés avec PHP 8.4.24 (pas PHP 8.5).
- Python : 2 tests réussis, notamment copie SQLite avec références conservées et validation des plages HIBP.
- PHP : test de lecture du corpus fictif et refus en production réussi.
- JavaScript : 36/47 tests réussis, 11 échecs déjà présents dans l’archive originale (34/47 réussis, 13 échecs). Ils restent bloquants pour une validation complète. Les quatre fichiers de tests ajustés reflètent la séparation du mot de passe de connexion et du coffre.
- Composer, Symfony complet, drivers PDO nécessaires, Docker et authentificateurs physiques indisponibles ici : tests MFA DBAL, migrations réelles, build, Brevo et WebAuthn non exécutés.


## Complément V2 — 3 décembre 2026

- Audit quotidien : fuseau Europe/Paris, génération d’un rapport d’erreur neuf si le générateur échoue, indication explicite des alertes Composer inconnues en cas d’indisponibilité, et contrôle de préparation WebAuthn. Trois tests d’orchestration réussis avec un transport simulé (aucun mail réellement envoyé). Le timer et Brevo restent à tester sur le serveur.
- Récupération : kit facultatif chiffré localement (AES-GCM, clé aléatoire 256 bits, métadonnées authentifiées) lié au compte et au KDF/sel actuels. Deux tests Node réussis : aller-retour, clés distinctes, refus de mauvaise clé, de métadonnées et de ciphertext modifiés. Ce kit ne permet pas de retrouver une phrase déjà perdue. Il ne remplace pas la sauvegarde du coffre ni une migration cryptographique des coffres historiques. Essais de l’interface et revue indépendante indispensables.
- Passkeys : origine effective exacte exigée et commande de prévalidation des API, de la sérialisation et de la table. Les signatures de validation sont cohérentes avec la branche 5.3.x consultée (https://github.com/web-auth/webauthn-lib/blob/5.3.x/src/AuthenticatorAttestationResponseValidator.php et https://fossies.org/linux/www/mediawiki-1.46.3.tar.gz/mediawiki-1.46.3/vendor/web-auth/webauthn-lib/src/AuthenticatorAssertionResponseValidator.php). Dépendances non résolues ici, aucun authentificateur testé. Désactivées par défaut.
- Suite Node après ajout : 38/49 tests réussis, les 11 échecs préexistants subsistent. Python : 5 tests réussis (2 corpus/SQLite, 3 orchestration). Test PHP de corpus fictif réussi. Aucune certification de sécurité.
