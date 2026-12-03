const {test}=require('node:test');
const assert=require('node:assert/strict');
const kit=require('../public/assets/vault-recovery-kit.js');
const m={account:'test-account',salt:'AAAAAAAAAAAAAAAAAAAAAA==',kdf:2};
test('local recovery kit round trip and randomized key',async()=>{
 const phrase='une phrase test indépendante 2026';
 const a=await kit.create(phrase,m),b=await kit.create(phrase,m);
 assert.equal(a.code.length,64);assert.notEqual(a.code,b.code);assert.notEqual(a.file,b.file);
 assert.ok(!a.file.includes(phrase));assert.ok(!a.file.includes(a.code));
 assert.equal(await kit.restore(a.file,a.code,m),phrase);
});
test('reject wrong key, changed metadata and modified ciphertext',async()=>{
 const a=await kit.create('phrase test',m);
 await assert.rejects(kit.restore(a.file,'00'.repeat(32),m));
 await assert.rejects(kit.restore(a.file,a.code,{...m,account:'other'}));
 await assert.rejects(kit.restore(a.file,a.code,{...m,kdf:1}));
 const d=JSON.parse(a.file);d.ciphertext=(d.ciphertext[0]==='0'?'1':'0')+d.ciphertext.slice(1);
 await assert.rejects(kit.restore(JSON.stringify(d),a.code,m));
});
