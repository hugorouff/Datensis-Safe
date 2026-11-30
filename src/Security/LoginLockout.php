<?php

declare(strict_types=1);
namespace App\Security;
use Doctrine\DBAL\Connection;
use Symfony\Component\DependencyInjection\Attribute\Autowire;

final class LoginLockout
{
    public const TTL = 3600;
    public const MAX_FAILURES = 5;
    public function __construct(private readonly Connection $db, #[Autowire('%kernel.secret%')] private readonly string $secret) {}
    private function key(string $email): string { return hash_hmac('sha256', strtolower(trim($email)), $this->secret); }
    public function remaining(string $email, ?int $now = null): int
    {
        $now ??= time();
        return max(0, (int) $this->db->fetchOne('SELECT blocked_until FROM vault_login_attempt WHERE identity_hash = ?', [$this->key($email)]) - $now);
    }
    public function failure(string $email, ?int $now = null): int
    {
        $now ??= time();
        $this->db->executeStatement('INSERT INTO vault_login_attempt (identity_hash, failures, updated_at, blocked_until) VALUES (:id, 1, :now, 0) ON CONFLICT (identity_hash) DO UPDATE SET failures = CASE WHEN vault_login_attempt.blocked_until > :now THEN vault_login_attempt.failures WHEN vault_login_attempt.blocked_until > 0 OR vault_login_attempt.updated_at <= :cutoff THEN 1 ELSE vault_login_attempt.failures + 1 END, blocked_until = CASE WHEN vault_login_attempt.blocked_until > :now THEN vault_login_attempt.blocked_until WHEN vault_login_attempt.blocked_until > 0 OR vault_login_attempt.updated_at <= :cutoff THEN 0 WHEN vault_login_attempt.failures >= :threshold THEN :until ELSE 0 END, updated_at = CASE WHEN vault_login_attempt.blocked_until > :now THEN vault_login_attempt.updated_at ELSE :now END', ['id'=>$this->key($email), 'now'=>$now, 'cutoff'=>$now-self::TTL, 'threshold'=>self::MAX_FAILURES-1, 'until'=>$now+self::TTL]);
        return $this->remaining($email, $now);
    }
    public function success(string $email): void
    {
        // Never erase a block issued by a parallel failing request.
        $this->db->executeStatement('DELETE FROM vault_login_attempt WHERE identity_hash = ? AND blocked_until <= ?', [$this->key($email), time()]);
    }
}
