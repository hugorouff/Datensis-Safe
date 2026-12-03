<?php

declare(strict_types=1);

namespace App\Security;

use App\Entity\User;
use Symfony\Component\DependencyInjection\Attribute\Autowire;

final class TrustedDevice
{
    public const TTL = 8 * 3600;
    public const COOKIE = '__Host-datensis-safe-2fa';

    public function __construct(#[Autowire('%kernel.secret%')] private readonly string $secret) {}

    private function mac(User $user, string $scope, string $payload): string
    {
        return hash_hmac('sha256', json_encode(['safe-2fa-v3', $scope, $user->getId(), $user->getEmail(), $user->getPassword(), $user->getRoles(), $user->getVaultSalt(), $payload], JSON_THROW_ON_ERROR), $this->secret);
    }

    public function issue(User $user, string $scope, ?int $now = null): string
    {
        $payload = (($now ?? time()) + self::TTL).'.'.bin2hex(random_bytes(24));
        return $payload.'.'.$this->mac($user, $scope, $payload);
    }

    public function valid(User $user, string $scope, mixed $token, ?int $now = null): bool
    {
        $now ??= time();
        if (!is_string($token) || !preg_match('/^(\d{1,12})\.([a-f0-9]{48})\.([a-f0-9]{64})$/D', $token, $m)) return false;
        if ((int) $m[1] <= $now || (int) $m[1] > $now + self::TTL) return false;
        return hash_equals($this->mac($user, $scope, $m[1].'.'.$m[2]), $m[3]);
    }

    public function challengeHash(User $user, string $challenge, string $code): string
    {
        return $this->mac($user, 'extension-otp', $challenge.'.'.$code);
    }
}
