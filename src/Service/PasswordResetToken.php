<?php

declare(strict_types=1);
namespace App\Service;

use App\Entity\User;
use Symfony\Component\DependencyInjection\Attribute\Autowire;

final class PasswordResetToken
{
    public function __construct(#[Autowire('%kernel.secret%')] private readonly string $secret) {}

    public function issue(User $user, int $now): string
    {
        $payload = $user->getId().'.'.($now + 900).'.'.bin2hex(random_bytes(32));
        return $payload.'.'.$this->signature($payload, $user);
    }

    public function userId(string $token): ?string
    {
        return preg_match('/\A([a-f0-9-]{36})\.[0-9]{1,12}\.[a-f0-9]{64}\.[a-f0-9]{64}\z/D', $token, $m) ? $m[1] : null;
    }

    public function valid(string $token, User $user, int $now): bool
    {
        if ($this->userId($token) !== $user->getId()) return false;
        [$id, $expiry, $nonce, $signature] = explode('.', $token);
        if ((int)$expiry <= $now || (int)$expiry > $now + 900) return false;
        return hash_equals($this->signature($id.'.'.$expiry.'.'.$nonce, $user), $signature);
    }

    private function signature(string $payload, User $user): string
    {
        return hash_hmac('sha256', "datensis-safe/password-reset/v1\0".$payload."\0".$user->getEmail()."\0".$user->getPassword(), $this->secret);
    }
}
