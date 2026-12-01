<?php

declare(strict_types=1);
namespace DoctrineMigrations;
use Doctrine\DBAL\Schema\Schema;
use Doctrine\Migrations\AbstractMigration;

final class Version20261201090000 extends AbstractMigration
{
    public function getDescription(): string { return 'Message personnalisé des demandes de partage.'; }
    public function up(Schema $schema): void
    {
        $this->addSql('ALTER TABLE vault_credential_request ADD COLUMN message TEXT DEFAULT NULL');
    }
    public function down(Schema $schema): void
    {
        $this->abortIf(true, 'Conservation des messages des invitations.');
    }
}
