<?php

declare(strict_types=1);
namespace DoctrineMigrations;
use Doctrine\DBAL\Schema\Schema;
use Doctrine\Migrations\AbstractMigration;

final class Version20261130140000 extends AbstractMigration
{
    public function getDescription(): string { return 'Compteur de connexions incorrectes partage entre le site et extension.'; }
    public function up(Schema $schema): void
    {
        $this->addSql('CREATE TABLE vault_login_attempt (identity_hash VARCHAR(64) NOT NULL PRIMARY KEY, failures INT NOT NULL, updated_at BIGINT NOT NULL, blocked_until BIGINT NOT NULL)');
    }
    public function down(Schema $schema): void { $this->addSql('DROP TABLE vault_login_attempt'); }
}
