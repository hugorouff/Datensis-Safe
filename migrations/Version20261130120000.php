<?php

declare(strict_types=1);
namespace DoctrineMigrations;
use Doctrine\DBAL\Platforms\PostgreSQLPlatform;
use Doctrine\DBAL\Platforms\SqlitePlatform;
use Doctrine\DBAL\Schema\Schema;
use Doctrine\Migrations\AbstractMigration;

final class Version20261130120000 extends AbstractMigration
{
    public function getDescription(): string { return 'Enveloppe chiffree de recuperation personnelle du coffre (aucune cle en clair).'; }
    public function up(Schema $schema): void
    {
        $p=$this->connection->getDatabasePlatform();
        $this->abortIf(!$p instanceof SqlitePlatform && !$p instanceof PostgreSQLPlatform,'SQLite et PostgreSQL uniquement.');
        $this->addSql('ALTER TABLE vault_user ADD COLUMN vault_recovery_envelope TEXT DEFAULT NULL');
    }
    public function down(Schema $schema): void { $this->abortIf(true,'Ne pas supprimer les enveloppes de recuperation.'); }
}
