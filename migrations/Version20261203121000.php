<?php
declare(strict_types=1);
namespace DoctrineMigrations;
use Doctrine\DBAL\Schema\Schema;
use Doctrine\Migrations\AbstractMigration;
final class Version20261203121000 extends AbstractMigration
{
    public function getDescription(): string { return 'Codes de secours MFA a consommation atomique, separes du coffre.'; }
    public function up(Schema $schema): void
    {
        $date = $this->connection->getDatabasePlatform() instanceof \Doctrine\DBAL\Platforms\PostgreSQLPlatform ? 'TIMESTAMP(0) WITHOUT TIME ZONE' : 'DATETIME';
        $this->addSql('CREATE TABLE vault_mfa_recovery (digest VARCHAR(64) NOT NULL PRIMARY KEY, owner_id VARCHAR(36) NOT NULL, created_at '.$date.' NOT NULL, FOREIGN KEY (owner_id) REFERENCES vault_user (id) ON DELETE CASCADE)');
        $this->addSql('CREATE INDEX idx_mfa_recovery_owner ON vault_mfa_recovery (owner_id)');
    }
    public function down(Schema $schema): void { $this->abortIf(true, 'Conserver les codes de secours.'); }
}
