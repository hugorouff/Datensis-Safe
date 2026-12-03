const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const root=path.join(__dirname,'..');
const user=fs.readFileSync(path.join(root,'src/Entity/User.php'),'utf8');
const cli=fs.readFileSync(path.join(root,'src/Command/CreateAdminAccountCommand.php'),'utf8');
const api=fs.readFileSync(path.join(root,'src/Controller/VaultApiController.php'),'utf8');
assert(user.includes('adminPasswordHash"] = $this->adminPasswordHash === null'));
assert(cli.includes('setHidden(true)'));
assert(cli.includes('setHiddenFallback(false)'));
assert(cli.includes('strlen($password) < 20'));
assert(cli.includes('compromisedPassword->rejection'));
assert(api.includes("'invitations' => array_map"));
const rotation=fs.readFileSync(path.join(root,'src/Security/VaultRotation.php'),'utf8');
assert(rotation.includes("'invitations' => ['vault_invitation', 'encrypted_private_key']"));
assert(rotation.includes("'shares' => ['vault_share', 'owner_metadata']"));
assert(api.includes('rotation hors ligne en maintenance'));

console.log('Administration: mot de passe masqué, hash session neutralisé, rekey des clés privées d’invitation présent.');
