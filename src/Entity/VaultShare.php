<?php

declare(strict_types=1);

namespace App\Entity;

use Doctrine\ORM\Mapping as ORM;

#[ORM\Entity]
#[ORM\Table(name: 'vault_share')]
#[ORM\Index(name: 'idx_vault_share_owner', columns: ['owner_id'])]
#[ORM\Index(name: 'idx_vault_share_recipient', columns: ['recipient_id'])]
#[ORM\Index(name: 'idx_vault_share_status', columns: ['recipient_id', 'accepted_at', 'revoked_at'])]
class VaultShare
{
    #[ORM\Id]
    #[ORM\Column(length: 36)]
    private string $id;

    #[ORM\ManyToOne(targetEntity: User::class)]
    #[ORM\JoinColumn(name: 'owner_id', nullable: false, onDelete: 'CASCADE')]
    private User $owner;

    #[ORM\ManyToOne(targetEntity: User::class)]
    #[ORM\JoinColumn(name: 'recipient_id', nullable: false, onDelete: 'CASCADE')]
    private User $recipient;

    #[ORM\Column(length: 12)]
    private string $scopeType;

    #[ORM\Column(type: 'text')]
    private string $ownerMetadata;

    #[ORM\Column(type: 'text')]
    private string $encryptedBundle;

    #[ORM\Column(type: 'datetime_immutable')]
    private \DateTimeImmutable $createdAt;

    #[ORM\Column(type: 'datetime_immutable')]
    private \DateTimeImmutable $updatedAt;

    #[ORM\Column(type: 'datetime_immutable', nullable: true)]
    private ?\DateTimeImmutable $acceptedAt = null;

    #[ORM\Column(length: 20, nullable: true)]
    private ?string $consentVersion = null;

    #[ORM\Column(type: 'datetime_immutable', nullable: true)]
    private ?\DateTimeImmutable $declinedAt = null;

    #[ORM\Column(type: 'datetime_immutable', nullable: true)]
    private ?\DateTimeImmutable $revokedAt = null;
}