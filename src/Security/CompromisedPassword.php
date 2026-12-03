<?php
declare(strict_types=1);
namespace App\Security;

use Doctrine\DBAL\Connection;
use Symfony\Component\DependencyInjection\Attribute\Autowire;

/** SHA-1 is exclusively a lookup index, never a password storage hash. */
final class CompromisedPassword
{
    private const UNAVAILABLE = 'Controle de securite indisponible. Reessayez plus tard.';
    public function __construct(
        #[Autowire('%env(SAFE_PWNED_CORPUS_DIR)%')] private readonly string $directory,
        private readonly ?Connection $connection = null,
        #[Autowire('%env(SAFE_PWNED_MODE)%')] private readonly string $mode = 'files',
        #[Autowire('%kernel.environment%')] private readonly string $environment = 'dev',
    ) {}

    public function rejection(string $password): ?string
    {
        $hash = strtoupper(sha1($password));
        $prefix = substr($hash, 0, 5);
        $suffix = substr($hash, 5);
        try {
            if ($this->mode === 'postgresql') {
                if (!$this->connection) return self::UNAVAILABLE;
                $data = $this->connection->fetchOne("SELECT convert_from(r.hashes, 'UTF8') FROM pwned.ranges r CROSS JOIN pwned.status s WHERE s.id = 1 AND s.ready = TRUE AND r.prefix = :prefix", ['prefix' => $prefix]);
            } elseif ($this->mode === 'files') {
                if ($this->directory === '') return $this->environment === 'prod' ? self::UNAVAILABLE : null;
                $file = rtrim($this->directory, '/\\').DIRECTORY_SEPARATOR.$prefix.'.txt';
                $data = is_file($file) && is_readable($file) ? @file_get_contents($file, false, null, 0, 2000001) : false;
            } else {
                return self::UNAVAILABLE;
            }
        } catch (\Throwable) { return self::UNAVAILABLE; }
        if (!is_string($data) || $data === '' || strlen($data) > 2000000) return self::UNAVAILABLE;
        $found = false;
        foreach (explode("\n", rtrim($data, "\r\n")) as $line) {
            if (!preg_match('/\A([0-9A-Fa-f]{35}):([0-9]{1,15})\z/D', rtrim($line, "\r"), $m)) return self::UNAVAILABLE;
            if (hash_equals($suffix, strtoupper($m[1])) && (int)$m[2] > 0) $found = true;
        }
        return $found ? 'Ce mot de passe figure dans une liste de mots de passe compromis. Choisissez-en un autre.' : null;
    }
}
