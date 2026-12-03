<?php
declare(strict_types=1);
namespace App\Entity;
use Doctrine\ORM\Mapping as ORM;

/** Managed through atomic DBAL operations, never exposed by the ORM UI. */
#[ORM\Entity]
#[ORM\Table(name: 'vault_mfa_recovery')]
#[ORM\Index(name: 'idx_mfa_recovery_owner', columns: ['owner_id'])]
class MfaRecoveryCode
{
    #[ORM\Id]
    #[ORM\Column(length: 64)]
    private string $digest;
    #[ORM\ManyToOne(targetEntity: User::class)]
    #[ORM\JoinColumn(name: 'owner_id', nullable: false, onDelete: 'CASCADE')]
    private User $owner;
    #[ORM\Column(type: 'datetime_immutable')]
    private \DateTimeImmutable $createdAt;
}
