'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const {createHash,randomBytes}=require('node:crypto');
const {rotate,verify,keyFor,encrypt,decrypt}=require('../tools/security/rotate-vault.cjs');
const old='Ancienne phrase de test uniquement';
const next='Nouvelle phrase de test uniquement';
const account='00000000-0000-4000-8000-000000000001';
const raw=Buffer.from('{"unicode":"é 🔐","value":9007199254740993,"spacing": [1, 2]}');
function revision(s){delete s.revision;s.revision=createHash('sha256').update(JSON.stringify(s)).digest('hex');return s;}
async function fixture(kdf=1){
  const salt=randomBytes(16).toString('base64'),key=await keyFor(old,salt,kdf);
  const groups={};for(const group of ['entries','sends','invitations','shares'])groups[group]=[{id:group+'-id',payload:await encrypt(raw,key)}];
  return revision({format:'datensis-vault-rotation-v1',account,salt,kdf,check:await encrypt(Buffer.from('"vault-ready-v1"'),key),sharingPrivateKey:await encrypt(raw,key),sharingPublicKeyHash:'a'.repeat(64),groups});
}
function resultSnapshot(s,p){return revision({...s,salt:p.salt,kdf:p.kdf,check:p.check,sharingPrivateKey:p.sharingPrivateKey,groups:p.groups});}
test('PBKDF2 migration: all four groups and sharing key keep exact bytes, fresh salt and Argon2id',async()=>{
  const s=await fixture(); const original=JSON.stringify(s); const pkg=await rotate(s,old,next);
  assert.equal(JSON.stringify(s),original);assert.equal(pkg.kdf,2);assert.notEqual(pkg.salt,s.salt);assert.equal(pkg.revision,s.revision);
  const migrated=resultSnapshot(s,pkg);const key=await keyFor(next,migrated.salt,2);
  for(const rows of Object.values(pkg.groups)){assert.equal(rows.length,1);assert.deepEqual(await decrypt(rows[0].payload,key),raw);}
  assert.deepEqual(await decrypt(pkg.sharingPrivateKey,key),raw);
  assert.deepEqual(await verify(migrated,next),{entries:1,sends:1,invitations:1,shares:1});
  await assert.rejects(verify(migrated,old));
});
test('Argon2id phrase change and empty groups preserve existing format',async()=>{
  const s=await fixture(2);s.groups.entries=[];s.sharingPrivateKey=null;s.sharingPublicKeyHash=null;revision(s);
  const p=await rotate(s,old,next);assert.equal(p.sharingPrivateKey,null);assert.deepEqual(p.groups.entries,[]);
  assert.equal((await verify(resultSnapshot(s,p),next)).entries,0);
});
test('wrong phrase, weak or reused new phrase, corrupt revision and corrupt late ciphertext are refused',async()=>{
  const s=await fixture();await assert.rejects(rotate(s,'incorrect phrase for test',next));
  await assert.rejects(rotate(s,old,old));await assert.rejects(rotate(s,old,'weak'));
  const altered=structuredClone(s);altered.groups.shares[0].id='changed';await assert.rejects(rotate(altered,old,next));
  const damaged=structuredClone(s);const p=JSON.parse(damaged.groups.shares[0].payload);const bytes=Buffer.from(p.data,'base64');bytes[0]^=1;p.data=bytes.toString('base64');damaged.groups.shares[0].payload=JSON.stringify(p);revision(damaged);
  await assert.rejects(rotate(damaged,old,next));assert.notEqual(JSON.stringify(damaged),JSON.stringify(s));
});
