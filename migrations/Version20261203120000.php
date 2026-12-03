<?php
declare(strict_types=1);
namespace DoctrineMigrations;
use Doctrine\DBAL\Platforms\PostgreSQLPlatform;
use Doctrine\DBAL\Platforms\SQLitePlatform;
use Doctrine\DBAL\Schema\Schema;
use Doctrine\Migrations\AbstractMigration;

final class Version20261203120000 extends AbstractMigration
{
    public function getDescription(): string { return 'Index explicites et stockage HIBP PostgreSQL dans le schema pwned.'; }
    public function up(Schema $schema): void
    {
        $platform = $this->connection->getDatabasePlatform();
        $this->abortIf(!$platform instanceof PostgreSQLPlatform && !$platform instanceof SQLitePlatform, 'Plateforme non supportee.');
        if ($platform instanceof SQLitePlatform) {
            $this->addSql('CREATE UNIQUE INDEX IF NOT EXISTS UNIQ_BA61FFA5A35D7AF0 ON vault_contribution (invitation_id)');
            $this->addSql('CREATE UNIQUE INDEX IF NOT EXISTS UNIQ_BF912B93B3BC57DA ON vault_invitation (token_hash)');
        }
        if ($platform instanceof PostgreSQLPlatform) {
            $this->addSql('CREATE SCHEMA IF NOT EXISTS pwned');
            $this->addSql("CREATE TABLE IF NOT EXISTS pwned.ranges (prefix VARCHAR(5) PRIMARY KEY CHECK (prefix ~ '^[0-9A-F]{5}$'), hashes BYTEA NOT NULL CHECK (octet_length(hashes) BETWEEN 1 AND 2000000), updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW())");
            $this->addSql('CREATE TABLE IF NOT EXISTS pwned.status (id INTEGER PRIMARY KEY CHECK (id = 1), ready BOOLEAN NOT NULL DEFAULT FALSE, completed_at TIMESTAMPTZ)');
            $this->addSql('INSERT INTO pwned.status (id) VALUES (1) ON CONFLICT (id) DO NOTHING');
        }
    }
    public function down(Schema $schema): void { $this->abortIf(true, 'Conserver les donnees et les index de securite.'); }
}
