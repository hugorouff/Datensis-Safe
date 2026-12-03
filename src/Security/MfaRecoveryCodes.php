<?php
declare(strict_types=1);
namespace App\Security;
use App\Entity\User;
use Doctrine\DBAL\Connection;
use Doctrine\DBAL\Platforms\PostgreSQLPlatform;
use Symfony\Component\DependencyInjection\Attribute\Autowire;

final class MfaRecoveryCodes
{
    public function __construct(private readonly Connection $db, #[Autowire('%kernel.secret%')] private readonly string $secret) {}

    public static function normalize(string $code): ?string
    {
        $code = strtoupper(str_replace('-', '', trim($code)));
        return preg_match('/\A[0-9A-F]{32}\z/D', $code) === 1 ? $code : null;
    }

    private function digest(User $user, string $normalized): string
    {
        return hash_hmac('sha256', json_encode(['safe-mfa-recovery-v1', $user->getId(), $user->getPassword(), $user->getEmail(), $user->getRoles(), $normalized], JSON_THROW_ON_ERROR), $this->secret);
    }

    public function count(User $user): int
    {
        return (int)$this->db->fetchOne('SELECT COUNT(*) FROM vault_mfa_recovery WHERE owner_id = :id', ['id'=>$user->getId()]);
    }

    public function regenerate(User $user): array
    {
        return $this->db->transactional(function () use ($user): array {
            // Serialize regenerations and account updates on both supported databases.
            if (!$this->db->getDatabasePlatform() instanceof PostgreSQLPlatform) {
                $this->db->executeStatement('UPDATE vault_user SET id=id WHERE id=:id', ['id'=>$user->getId()]);
            }
            $row = $this->db->fetchAssociative('SELECT password_hash, disabled_at, email FROM vault_user WHERE id=:id'.($this->db->getDatabasePlatform() instanceof PostgreSQLPlatform ? ' FOR UPDATE' : ''), ['id'=>$user->getId()]);
            if (!$row || $row['disabled_at'] !== null || !hash_equals((string)$row['password_hash'], (string)$user->getPassword()) || $row['email'] !== $user->getEmail()) throw new \RuntimeException('Account changed');
            $this->db->executeStatement('DELETE FROM vault_mfa_recovery WHERE owner_id=:id', ['id'=>$user->getId()]);
            $codes = [];
            for ($i=0; $i<10; ++$i) {
                $raw = strtoupper(bin2hex(random_bytes(16)));
                $this->db->insert('vault_mfa_recovery', ['digest'=>$this->digest($user,$raw), 'owner_id'=>$user->getId(), 'created_at'=>gmdate('Y-m-d H:i:s')]);
                $codes[] = implode('-', str_split($raw, 8));
            }
            return $codes;
        });
    }

    public function consume(User $user, string $code): bool
    {
        $normalized = self::normalize($code);
        if ($normalized === null || $user->isDisabled()) return false;
        // DELETE is atomic: concurrent attempts cannot both consume the same code.
        return $this->db->executeStatement('DELETE FROM vault_mfa_recovery WHERE digest=:digest AND owner_id=:id AND EXISTS (SELECT 1 FROM vault_user WHERE id=:owner AND disabled_at IS NULL AND password_hash=:password AND email=:email)', [
            'digest'=>$this->digest($user,$normalized), 'id'=>$user->getId(), 'owner'=>$user->getId(), 'password'=>$user->getPassword(), 'email'=>$user->getEmail(),
        ]) === 1;
    }
}
