<?php

declare(strict_types=1);
require dirname(__DIR__).'/vendor/autoload.php';
use App\Security\LoginLockout;
use Doctrine\DBAL\DriverManager;

if (!in_array('sqlite', PDO::getAvailableDrivers(), true)) {
    fwrite(STDERR, "SKIP: PDO SQLite is unavailable.\n");
    exit(77);
}
$db = DriverManager::getConnection(['driver'=>'pdo_sqlite','memory'=>true]);
$db->executeStatement('CREATE TABLE vault_login_attempt (identity_hash VARCHAR(64) NOT NULL PRIMARY KEY, failures INT NOT NULL, updated_at BIGINT NOT NULL, blocked_until BIGINT NOT NULL)');
$lock = new LoginLockout($db, 'test-secret-only');
function check(bool $ok, string $label): void { if (!$ok) throw new RuntimeException($label); echo "OK: $label\n"; }
$email = 'test@example.invalid'; $now = time();
for ($i=0; $i<4; $i++) check($lock->failure($email, $now)===0, 'failure '.($i+1).' not blocked');
check($lock->failure($email, $now)===3600, 'fifth failure blocks for one hour');
check($lock->remaining(strtoupper($email), $now+1)===3599, 'same account regardless of case');
check($lock->failure($email, $now+10)===3590, 'further failures do not extend block');
check($lock->remaining('other@example.invalid', $now)===0, 'other accounts unaffected');
$lock->success($email);
check($lock->remaining($email, $now)===3600, 'success cannot cancel a current block');
check($lock->remaining($email, $now+3600)===0, 'automatic expiry');
check($lock->failure($email, $now+3600)===0, 'fresh count after expiry');
$other = 'fresh@example.invalid';
$lock->failure($other, $now); $lock->success($other);
for ($i=0; $i<4; $i++) check($lock->failure($other, $now)===0, 'success resets count');
check($lock->failure($other, $now)===3600, 'new fifth failure blocks');
