<?php

declare(strict_types=1);
namespace DoctrineMigrations;
use Doctrine\DBAL\Platforms\PostgreSQLPlatform;
use Doctrine\DBAL\Platforms\SqlitePlatform;
use Doctrine\DBAL\Schema\Schema;
use Doctrine\Migrations\AbstractMigration;

final class Version20261130110000 extends AbstractMigration
{
    public function getDescription(): string { return 'Demandes nominatives de partage par invitation, sans secret en clair.'; }
    public function up(Schema $schema): void
    {
        $p = $this->connection->getDatabasePlatform();
        $this->abortIf(!$p instanceof SqlitePlatform && !$p instanceof PostgreSQLPlatform, 'SQLite et PostgreSQL uniquement.');
        $date = $p instanceof PostgreSQLPlatform ? 'TIMESTAMP(0) WITHOUT TIME ZONE' : 'DATETIME';
        $this->addSql("CREATE TABLE vault_credential_request (id VARCHAR(36) NOT NULL PRIMARY KEY, sender_id VARCHAR(36) NOT NULL REFERENCES vault_user(id) ON DELETE CASCADE, recipient_id VARCHAR(36) NOT NULL REFERENCES vault_user(id) ON DELETE CASCADE, client_email VARCHAR(180) NOT NULL, token_hash VARCHAR(64) NOT NULL, title VARCHAR(200) NOT NULL, created_at $date NOT NULL, expires_at $date NOT NULL, completed_at $date DEFAULT NULL, revoked_at $date DEFAULT NULL, sent_at $date DEFAULT NULL)");
        $this->addSql('CREATE UNIQUE INDEX uniq_credential_request_token ON vault_credential_request (token_hash)');
        $this->addSql('CREATE INDEX idx_credential_request_sender ON vault_credential_request (sender_id)');
        $this->addSql('CREATE INDEX idx_credential_request_recipient ON vault_credential_request (recipient_id)');
    }
    public function down(Schema $schema): void { $this->abortIf(true, 'Suppression des demandes interdite automatiquement.'); }
}
