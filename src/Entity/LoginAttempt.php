<?php

declare(strict_types=1);

namespace App\Entity;

use Doctrine\ORM\Mapping as ORM;

#[ORM\Entity]
#[ORM\Table(name: 'vault_login_attempt')]
class LoginAttempt
{
    #[ORM\Id]
    #[ORM\Column(length: 64)]
    private string $identityHash;

    #[ORM\Column(type: 'integer')]
    private int $failures;

    #[ORM\Column(type: 'bigint')]
    private int|string $updatedAt;

    #[ORM\Column(type: 'bigint')]
    private int|string $blockedUntil;
}