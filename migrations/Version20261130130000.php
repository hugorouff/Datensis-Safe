<?php

declare(strict_types=1);
namespace DoctrineMigrations;
use Doctrine\DBAL\Schema\Schema;
use Doctrine\Migrations\AbstractMigration;

final class Version20261130130000 extends AbstractMigration
{
    public function getDescription(): string { return 'Demandes de recuperation administrative de connexion, sans secret.'; }
    public function up(Schema $schema): void
    {
        $this->addSql('CREATE TABLE vault_password_reset_request (user_id VARCHAR(36) NOT NULL PRIMARY KEY, requested_at BIGINT NOT NULL, CONSTRAINT fk_reset_request_user FOREIGN KEY (user_id) REFERENCES vault_user (id) ON DELETE CASCADE)');
    }
    public function down(Schema $schema): void { $this->addSql('DROP TABLE vault_password_reset_request'); }
}
