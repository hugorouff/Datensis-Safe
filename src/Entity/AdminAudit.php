<?php

declare(strict_types=1);

namespace App\Entity;

use Doctrine\ORM\Mapping as ORM;

#[ORM\Entity]
#[ORM\Table(name: 'vault_admin_audit')]
#[ORM\Index(name: 'idx_vault_audit_created', columns: ['created_at'])]
class AdminAudit
{
    #[ORM\Id]
    #[ORM\Column(length: 36)]
    private string $id;

    #[ORM\Column(length: 180)]
    private string $actorEmail;

    #[ORM\Column(length: 180)]
    private string $subjectEmail;

    #[ORM\Column(length: 48)]
    private string $action;

    #[ORM\Column(type: 'text')]
    private string $details;

    #[ORM\Column(type: 'datetime_immutable')]
    private \DateTimeImmutable $createdAt;
}