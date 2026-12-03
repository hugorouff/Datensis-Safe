<?php
declare(strict_types=1);
require dirname(__DIR__).'/vendor/autoload.php';
use App\Entity\User;
use App\Security\MfaRecoveryCodes;
use Doctrine\DBAL\DriverManager;
$db=DriverManager::getConnection(['driver'=>'pdo_sqlite','memory'=>true]);
$db->executeStatement('CREATE TABLE vault_user (id VARCHAR(36) PRIMARY KEY, email TEXT NOT NULL, password_hash TEXT NOT NULL, disabled_at TEXT NULL)');
$db->executeStatement('CREATE TABLE vault_mfa_recovery (digest VARCHAR(64) PRIMARY KEY, owner_id VARCHAR(36) NOT NULL, created_at TEXT NOT NULL)');
$a=new User('00000000-0000-4000-8000-000000000001','a@example.test');
$b=new User('00000000-0000-4000-8000-000000000002','b@example.test');
foreach ([$a,$b] as $u) { $u->setPasswordHash('dummy-hash'); $db->insert('vault_user',['id'=>$u->getId(),'email'=>$u->getEmail(),'password_hash'=>$u->getPassword()]); }
$s=new MfaRecoveryCodes($db,bin2hex(random_bytes(32)));
function check(bool $ok): void { if (!$ok) throw new RuntimeException('MFA test failed'); }
$codes=$s->regenerate($a);
check(count($codes)===10 && count(array_unique($codes))===10 && $s->count($a)===10);
check(!$s->consume($b,$codes[0]));
check($s->consume($a,$codes[0]) && !$s->consume($a,$codes[0]));
$new=$s->regenerate($a);
check(!$s->consume($a,$codes[1]) && $s->consume($a,$new[0]));
$a->setPasswordHash('changed-hash');
$db->update('vault_user',['password_hash'=>$a->getPassword()],['id'=>$a->getId()]);
check(!$s->consume($a,$new[1]));
echo "MFA smoke test passed\n";
