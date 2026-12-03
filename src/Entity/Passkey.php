<?php
declare(strict_types=1);
namespace App\Entity;
use Doctrine\ORM\Mapping as ORM;

#[ORM\Entity]
#[ORM\Table(name: 'vault_passkey')]
#[ORM\Index(name: 'idx_passkey_owner', columns: ['owner_id'])]
class Passkey
{
    #[ORM\Id]
    #[ORM\Column(length: 64)]
    private string $id;
    #[ORM\ManyToOne(targetEntity: User::class)]
    #[ORM\JoinColumn(name: 'owner_id', nullable: false, onDelete: 'CASCADE')]
    private User $owner;
    #[ORM\Column(type: 'text')]
    private string $credentialRecord;
    #[ORM\Column(type: 'integer', options: ['default'=>0])]
    private int $version = 0;
    #[ORM\Column(type: 'datetime_immutable')]
    private \DateTimeImmutable $createdAt;
}
