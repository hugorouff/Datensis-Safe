<?php

declare(strict_types=1);

namespace DoctrineMigrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\DBAL\Platforms\PostgreSQLPlatform;
use Doctrine\Migrations\AbstractMigration;

final class Version20261203123000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Synchronisation du schema PostgreSQL Datensis Safe';
    }

    public function up(Schema $schema): void
    {
        if (!$this->connection->getDatabasePlatform() instanceof PostgreSQLPlatform) {
            return;
        }

        $invalid = (int) $this->connection->fetchOne(
            "SELECT COUNT(*) FROM vault_user
             WHERE recovery_codes IS NOT NULL
             AND NOT pg_input_is_valid(recovery_codes, 'json')"
        );

        $this->abortIf(
            $invalid !== 0,
            'Des codes de recuperation ne sont pas au format JSON.'
        );

        $this->addSql(
            'ALTER TABLE vault_user ALTER COLUMN recovery_codes
             TYPE JSON USING recovery_codes::json'
        );

        $this->addSql(
            'ALTER INDEX vault_contribution_invitation_id_key
             RENAME TO UNIQ_BA61FFA5A35D7AF0'
        );

        $this->addSql(
            'ALTER INDEX vault_invitation_token_hash_key
             RENAME TO UNIQ_BF912B93B3BC57DA'
        );

        $this->addSql(
            'ALTER INDEX uniq_secure_send_token
             RENAME TO UNIQ_A56D8A9FB3BC57DA'
        );

        $this->addSql(
            'ALTER INDEX idx_secure_send_owner
             RENAME TO IDX_A56D8A9F7E3C61F9'
        );
    }

    public function down(Schema $schema): void
    {
        if (!$this->connection->getDatabasePlatform() instanceof PostgreSQLPlatform) {
            return;
        }

        $this->addSql(
            'ALTER TABLE vault_user ALTER COLUMN recovery_codes
             TYPE TEXT USING recovery_codes::text'
        );

        $this->addSql(
            'ALTER INDEX UNIQ_BA61FFA5A35D7AF0
             RENAME TO vault_contribution_invitation_id_key'
        );

        $this->addSql(
            'ALTER INDEX UNIQ_BF912B93B3BC57DA
             RENAME TO vault_invitation_token_hash_key'
        );

        $this->addSql(
            'ALTER INDEX UNIQ_A56D8A9FB3BC57DA
             RENAME TO uniq_secure_send_token'
        );

        $this->addSql(
            'ALTER INDEX IDX_A56D8A9F7E3C61F9
             RENAME TO idx_secure_send_owner'
        );
    }
}
