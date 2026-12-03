<?php

declare(strict_types=1);
namespace App\Security;

use Doctrine\DBAL\Connection;
use Doctrine\DBAL\Platforms\PostgreSQLPlatform;
use Doctrine\DBAL\Platforms\SQLitePlatform;

/** Offline maintenance only. Never receives a vault phrase or plaintext. */
final class VaultRotation
{
    public const FORMAT = 'datensis-vault-rotation-v1';
    public const MAX_BYTES = 268435456;
    private const TABLES = [
        'entries' => ['vault_entry', 'encrypted_payload'],
        'sends' => ['secure_send', 'owner_payload'],
        'invitations' => ['vault_invitation', 'encrypted_private_key'],
        'shares' => ['vault_share', 'owner_metadata'],
    ];

    public function __construct(private readonly Connection $db) {}

    public static function encode(array $data): string
    {
        return json_encode($data, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
    }

    public static function envelope(mixed $value): string
    {
        if (!is_string($value) || strlen($value) > 2_000_000) throw new \RuntimeException('Enveloppe invalide.');
        $e = json_decode($value, true, 4, JSON_THROW_ON_ERROR);
        if (!is_array($e) || count($e) !== 3 || ($e['v'] ?? null) !== 1 || !is_string($e['iv'] ?? null) || !is_string($e['data'] ?? null)) throw new \RuntimeException('Format de chiffrement non pris en charge.');
        $iv = base64_decode($e['iv'], true); $data = base64_decode($e['data'], true);
        if ($iv === false || strlen($iv) !== 12 || base64_encode($iv) !== $e['iv'] || $data === false || strlen($data) < 16 || base64_encode($data) !== $e['data']) throw new \RuntimeException('Enveloppe invalide.');
        return $value;
    }

    private static function salt(mixed $salt): string
    {
        if (!is_string($salt) || strlen($salt) !== 24 || strlen((string)base64_decode($salt, true)) !== 16 || base64_encode(base64_decode($salt, true)) !== $salt) throw new \RuntimeException('Sel invalide.');
        return $salt;
    }

    /** Exact raw ciphertext, ordered by immutable ID; no list API limits. */
    public function snapshot(string $id): array
    {
        $u = $this->db->fetchAssociative('SELECT id, vault_salt, vault_check, vault_kdf_version, sharing_private_key, sharing_public_key, vault_recovery_envelope FROM vault_user WHERE id = :id', ['id'=>$id]);
        if (!$u || $u['vault_salt'] === null || $u['vault_check'] === null) throw new \RuntimeException('Coffre absent ou non initialise.');
        if ($u['vault_recovery_envelope'] !== null) throw new \RuntimeException('Ancienne enveloppe de recuperation presente : migration specifique necessaire.');
        if (($u['sharing_private_key'] === null) !== ($u['sharing_public_key'] === null)) throw new \RuntimeException('Paire de partage incomplete.');
        $kdf = (int)$u['vault_kdf_version'];
        if (!in_array($kdf, [1,2], true)) throw new \RuntimeException('Version KDF non prise en charge.');
        $snapshot = ['format'=>self::FORMAT, 'account'=>(string)$u['id'], 'salt'=>self::salt($u['vault_salt']), 'kdf'=>$kdf, 'check'=>self::envelope($u['vault_check']), 'sharingPrivateKey'=>$u['sharing_private_key'] === null ? null : self::envelope($u['sharing_private_key']), 'sharingPublicKeyHash'=>$u['sharing_public_key'] === null ? null : hash('sha256',$u['sharing_public_key']), 'groups'=>[]];
        foreach (self::TABLES as $group => [$table,$column]) {
            $rows = $this->db->fetchAllAssociative("SELECT id, $column AS payload FROM $table WHERE owner_id = :id ORDER BY id", ['id'=>$id]);
            $snapshot['groups'][$group] = array_map(static fn(array $r): array => ['id'=>(string)$r['id'], 'payload'=>self::envelope($r['payload'])], $rows);
        }
        $serialized = self::encode($snapshot);
        if (strlen($serialized) > self::MAX_BYTES) throw new \RuntimeException('Coffre trop volumineux pour cet outil.');
        $snapshot['revision'] = hash('sha256', $serialized);
        return $snapshot;
    }

    public function apply(string $id, array $package): array
    {
        return $this->db->transactional(function () use ($id,$package): array {
            $platform = $this->db->getDatabasePlatform();
            if ($platform instanceof PostgreSQLPlatform) {
                // Maintenance is mandatory even with these locks: old clients must not write after commit.
                $this->db->executeStatement('LOCK TABLE vault_user, vault_entry, secure_send, vault_invitation, vault_share, vault_extension_session IN SHARE ROW EXCLUSIVE MODE');
            } elseif (!$platform instanceof SQLitePlatform) {
                throw new \RuntimeException('SGBD non pris en charge.');
            }
            $old = $this->snapshot($id);
            if (($package['format'] ?? null) !== self::FORMAT || ($package['account'] ?? null) !== $id || !is_string($package['revision'] ?? null) || !hash_equals($old['revision'], $package['revision']) || ($package['kdf'] ?? null) !== 2) throw new \RuntimeException('Paquet obsolete ou compte incorrect. Reexporter sans ecraser.');
            $salt = self::salt($package['salt'] ?? null);
            if ($salt === $old['salt']) throw new \RuntimeException('Nouveau sel obligatoire.');
            $check = self::envelope($package['check'] ?? null);
            $private = $package['sharingPrivateKey'] ?? null;
            if (($private === null) !== ($old['sharingPrivateKey'] === null)) throw new \RuntimeException('Cle de partage manquante ou inattendue.');
            if ($private !== null) $private = self::envelope($private);
            $groups = $package['groups'] ?? null;
            if (!is_array($groups) || array_keys($groups) !== array_keys(self::TABLES)) throw new \RuntimeException('Groupes incomplets.');
            foreach (self::TABLES as $group=>[$table,$column]) {
                $rows = $groups[$group];
                if (!is_array($rows) || !array_is_list($rows) || count($rows) !== count($old['groups'][$group])) throw new \RuntimeException('Elements manquants ou inattendus.');
                foreach ($old['groups'][$group] as $i=>$previous) {
                    $row = $rows[$i];
                    if (!is_array($row) || ($row['id'] ?? null) !== $previous['id']) throw new \RuntimeException('Identifiants modifies.');
                    $new = self::envelope($row['payload'] ?? null);
                    if ($new === $previous['payload']) throw new \RuntimeException('Element non rechiffre.');
                    if ($this->db->executeStatement("UPDATE $table SET $column = :new WHERE id = :id AND owner_id = :owner AND $column = :old", ['new'=>$new,'id'=>$previous['id'],'owner'=>$id,'old'=>$previous['payload']]) !== 1) throw new \RuntimeException('Modification concurrente.');
                }
            }
            if ($check === $old['check'] || ($private !== null && $private === $old['sharingPrivateKey'])) throw new \RuntimeException('Cle non rechiffree.');
            if ($this->db->executeStatement('UPDATE vault_user SET vault_salt=:salt,vault_check=:check,vault_kdf_version=2,sharing_private_key=:private WHERE id=:id AND vault_salt=:oldSalt AND vault_check=:oldCheck', ['salt'=>$salt,'check'=>$check,'private'=>$private,'id'=>$id,'oldSalt'=>$old['salt'],'oldCheck'=>$old['check']]) !== 1) throw new \RuntimeException('Compte modifie.');
            $revoked = $this->db->executeStatement('DELETE FROM vault_extension_session WHERE owner_id=:id', ['id'=>$id]);
            $actual = $this->snapshot($id);
            if ($actual['salt'] !== $salt || $actual['check'] !== $check || $actual['kdf'] !== 2 || $actual['sharingPrivateKey'] !== $private || $actual['sharingPublicKeyHash'] !== $old['sharingPublicKeyHash'] || $actual['groups'] !== $groups) throw new \RuntimeException('Verification de la transaction impossible.');
            return ['counts'=>array_map('count',$groups),'revokedExtensionSessions'=>$revoked,'revision'=>$actual['revision']];
        });
    }
}
