<?php

declare(strict_types=1);
namespace App\Entity;

use Doctrine\ORM\Mapping as ORM;

#[ORM\Entity]
#[ORM\Table(name: 'vault_credential_request')]
#[ORM\Index(name: 'idx_credential_request_sender', columns: ['sender_id'])]
#[ORM\Index(name: 'idx_credential_request_recipient', columns: ['recipient_id'])]
#[ORM\UniqueConstraint(name: 'uniq_credential_request_token', columns: ['token_hash'])]
class CredentialRequest
{
    public const DEFAULT_MESSAGE = "Bonjour,\n\nAfin de faciliter notre collaboration, je vous invite à partager les accès professionnels nécessaires à mon intervention via Datensis Safe, lorsque vous êtes autorisé à le faire.\n\nMerci pour votre collaboration.";


    #[ORM\Column(type: 'text', nullable: true)]
    public ?string $message = null;

    public function invitationMessage(): string { return $this->message ?? self::DEFAULT_MESSAGE; }

    #[ORM\Id, ORM\Column(length: 36)]
    public string $id;
    #[ORM\ManyToOne(targetEntity: User::class), ORM\JoinColumn(name: 'sender_id', nullable: false, onDelete: 'CASCADE')]
    public User $sender;
    #[ORM\ManyToOne(targetEntity: User::class), ORM\JoinColumn(name: 'recipient_id', nullable: false, onDelete: 'CASCADE')]
    public User $recipient;
    #[ORM\Column(length: 180)]
    public string $clientEmail;
    #[ORM\Column(length: 64)]
    public string $tokenHash;
    #[ORM\Column(length: 200)]
    public string $title;
    #[ORM\Column(type: 'datetime_immutable')]
    public \DateTimeImmutable $createdAt;
    #[ORM\Column(type: 'datetime_immutable')]
    public \DateTimeImmutable $expiresAt;
    #[ORM\Column(type: 'datetime_immutable', nullable: true)]
    public ?\DateTimeImmutable $completedAt = null;
    #[ORM\Column(type: 'datetime_immutable', nullable: true)]
    public ?\DateTimeImmutable $revokedAt = null;
    #[ORM\Column(type: 'datetime_immutable', nullable: true)]
    public ?\DateTimeImmutable $sentAt = null;

    public function usable(): bool
    {
        return !$this->completedAt && !$this->revokedAt && $this->expiresAt > new \DateTimeImmutable('now', new \DateTimeZone('UTC'))
            && !$this->sender->isDisabled() && !$this->recipient->isDisabled()
            && !in_array('ROLE_ADMIN', $this->sender->getRoles(), true)
            && !in_array('ROLE_ADMIN', $this->recipient->getRoles(), true);
    }
}
