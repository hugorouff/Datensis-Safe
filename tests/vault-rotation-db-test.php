<?php
/** Integration against isolated SQLite; never connects to configured application database. */
declare(strict_types=1);
require dirname(__DIR__).'/vendor/autoload.php';
use App\Security\VaultRotation;
use Doctrine\DBAL\DriverManager;

function ensure(bool $condition, string $message): void { if (!$condition) throw new RuntimeException($message); }
function rejected(callable $action): void { try { $action(); } catch (Throwable) { return; } throw new RuntimeException('Unexpected acceptance'); }
function envl(string $tag): string {return json_encode(['v'=>1,'iv'=>base64_encode(str_repeat('i',12)),'data'=>base64_encode(hash('sha256',$tag,true))],JSON_THROW_ON_ERROR);}
$db=DriverManager::getConnection(['driver'=>'pdo_sqlite','memory'=>true]);
$id='00000000-0000-4000-8000-000000000001';$other='00000000-0000-4000-8000-000000000002';
$db->executeStatement('CREATE TABLE vault_user (id TEXT PRIMARY KEY, vault_salt TEXT, vault_check TEXT, vault_kdf_version INTEGER, sharing_private_key TEXT, sharing_public_key TEXT, vault_recovery_envelope TEXT)');
$tables=['entries'=>['vault_entry','encrypted_payload'],'sends'=>['secure_send','owner_payload'],'invitations'=>['vault_invitation','encrypted_private_key'],'shares'=>['vault_share','owner_metadata']];
foreach($tables as $group=>[$table,$column]) {
    $db->executeStatement("CREATE TABLE $table (id TEXT PRIMARY KEY, owner_id TEXT, $column TEXT, independent_ciphertext TEXT)");
    $db->insert($table,['id'=>$group.'1','owner_id'=>$id,$column=>envl($group.'old'),'independent_ciphertext'=>'unchanged']);
    $db->insert($table,['id'=>$group.'2','owner_id'=>$other,$column=>envl($group.'other'),'independent_ciphertext'=>'other']);
}
$db->executeStatement('CREATE TABLE vault_extension_session (id TEXT PRIMARY KEY, owner_id TEXT)');
$db->insert('vault_extension_session',['id'=>'session1','owner_id'=>$id]);$db->insert('vault_extension_session',['id'=>'session2','owner_id'=>$other]);
$db->insert('vault_user',['id'=>$id,'vault_salt'=>base64_encode(str_repeat('s',16)),'vault_check'=>envl('old-check'),'vault_kdf_version'=>1,'sharing_private_key'=>envl('private-old'),'sharing_public_key'=>'unchanged-public','vault_recovery_envelope'=>null]);
$service=new VaultRotation($db);$snapshot=$service->snapshot($id);
$groups=$snapshot['groups'];foreach($groups as $g=>&$rows)$rows[0]['payload']=envl($g.'new');unset($rows);
$package=['format'=>VaultRotation::FORMAT,'account'=>$id,'revision'=>$snapshot['revision'],'salt'=>base64_encode(str_repeat('n',16)),'kdf'=>2,'check'=>envl('new-check'),'sharingPrivateKey'=>envl('private-new'),'groups'=>$groups];
$bad=$package;$bad['groups']['shares'][0]['payload']='invalid';
rejected(fn()=>$service->apply($id,$bad));ensure($service->snapshot($id)===$snapshot,'Rollback of early updates failed');
$bad=$package;$bad['groups']['shares']=[];rejected(fn()=>$service->apply($id,$bad));ensure($service->snapshot($id)===$snapshot,'Missing row changed data');
$bad=$package;$bad['account']=$other;rejected(fn()=>$service->apply($id,$bad));
$db->executeStatement('UPDATE vault_entry SET encrypted_payload=:x WHERE id=:id',['x'=>envl('concurrent'),'id'=>'entries1']);
rejected(fn()=>$service->apply($id,$package));
$db->executeStatement('UPDATE vault_entry SET encrypted_payload=:x WHERE id=:id',['x'=>$snapshot['groups']['entries'][0]['payload'],'id'=>'entries1']);
$db->executeStatement('UPDATE vault_user SET vault_recovery_envelope=:x WHERE id=:id',['x'=>'unknown-format','id'=>$id]);
rejected(fn()=>$service->apply($id,$package));$db->executeStatement('UPDATE vault_user SET vault_recovery_envelope=NULL WHERE id=:id',['id'=>$id]);
$result=$service->apply($id,$package);$after=$service->snapshot($id);
ensure($after['groups']===$groups && $after['kdf']===2 && $after['salt']===$package['salt'],'Incorrect result');
ensure($after['sharingPublicKeyHash']===$snapshot['sharingPublicKeyHash'],'Public key changed');
ensure($result['revokedExtensionSessions']===1 && (int)$db->fetchOne('SELECT COUNT(*) FROM vault_extension_session')===1,'Session revocation failed');
foreach($tables as $g=>[$table,$column]){ensure($db->fetchOne("SELECT $column FROM $table WHERE id=:id",['id'=>$g.'2'])===envl($g.'other'),'Other account changed');ensure($db->fetchOne("SELECT independent_ciphertext FROM $table WHERE id=:id",['id'=>$g.'1'])==='unchanged','Independent ciphertext changed');}
rejected(fn()=>$service->apply($id,$package));
echo "OK: isolated SQLite rotation, rollback, stale snapshot, account isolation, all ciphertext groups, session revocation\n";
