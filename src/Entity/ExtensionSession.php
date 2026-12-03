<?php

declare(strict_types=1);

namespace App\Entity;

use Doctrine\ORM\Mapping as ORM;

#[ORM\Entity]
#[ORM\Table(name: 'vault_extension_session')]
#[ORM\UniqueConstraint(name: 'uniq_vault_ext_token', columns: ['token_hash'])]
#[ORM\Index(name: 'idx_vault_ext_owner', columns: ['owner_id'])]
#[ORM\Index(name: 'idx_vault_ext_expiration', columns: ['expires_at'])]
class ExtensionSession
{
    #[ORM\Id]
    #[ORM\Column(length: 36)]
    private string $id;

    #[ORM\ManyToOne(targetEntity: User::class)]
    #[ORM\JoinColumn(name: 'owner_id', nullable: false, onDelete: 'CASCADE')]
    private User $owner;

    #[ORM\Column(length: 64)]
    private string $tokenHash;

    #[ORM\Column(type: 'integer')]
    private int $expiresAt;
}