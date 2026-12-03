'use strict';
// Run only on a trusted USER workstation, offline. Never on the application server.
const fs = require('node:fs');
const {webcrypto, timingSafeEqual, createHash} = require('node:crypto');
const {Writable} = require('node:stream');
const readline = require('node:readline');
const {argon2id} = require('../../public/assets/hash-wasm-argon2id-4.12.0.min.js');
const subtle = webcrypto.subtle;
const FORMAT = 'datensis-vault-rotation-v1';
const GROUPS = ['entries','sends','invitations','shares'];
const MAX = 268435456;
function strictB64(value, length) {
  if (typeof value !== 'string') throw Error('Base64 invalide.');
  const b = Buffer.from(value,'base64');
  if (b.toString('base64') !== value || (length !== undefined && b.length !== length)) throw Error('Base64 invalide.');
  return b;
}
async function keyFor(phrase,salt,kdf) {
  const input = Buffer.from(phrase,'utf8');
  try {
    if (kdf === 1) {
      const base = await subtle.importKey('raw',input,'PBKDF2',false,['deriveKey']);
      return await subtle.deriveKey({name:'PBKDF2',salt:strictB64(salt,16),iterations:600000,hash:'SHA-256'},base,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
    }
    if (kdf !== 2) throw Error('KDF inconnue.');
    const raw = await argon2id({password:input,salt:strictB64(salt,16),parallelism:1,iterations:3,memorySize:65536,hashLength:32,outputType:'binary'});
    try { return await subtle.importKey('raw',raw,{name:'AES-GCM',length:256},false,['encrypt','decrypt']); }
    finally {raw.fill(0);}
  } finally { input.fill(0); }
}
async function decrypt(payload,key) {
  if (typeof payload !== 'string' || payload.length > 2000000) throw Error('Enveloppe invalide.');
  const e = JSON.parse(payload);
  if (!e || e.v !== 1 || Object.keys(e).length !== 3) throw Error('Format inconnu.');
  const cipher = strictB64(e.data);
  if (cipher.length < 16) throw Error('Enveloppe invalide.');
  const bytes = Buffer.from(await subtle.decrypt({name:'AES-GCM',iv:strictB64(e.iv,12)},key,cipher));
  try { JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes)); return bytes; }
  catch (e) { bytes.fill(0); throw e; }
}
async function encrypt(bytes,key) {
  const iv = webcrypto.getRandomValues(new Uint8Array(12));
  const data = await subtle.encrypt({name:'AES-GCM',iv},key,bytes);
  return JSON.stringify({v:1,iv:Buffer.from(iv).toString('base64'),data:Buffer.from(data).toString('base64')});
}
function snapshotShape(s) {
  if (!s || s.format !== FORMAT || typeof s.account !== 'string' || !/^[0-9a-f-]{36}$/.test(s.account) || !/^[a-f0-9]{64}$/.test(s.revision) || ![1,2].includes(s.kdf) || !s.groups || Object.keys(s.groups).join(',') !== GROUPS.join(',')) throw Error('Export invalide.');
  strictB64(s.salt,16);
  const {revision,...content}=s;
  if(createHash('sha256').update(JSON.stringify(content)).digest('hex')!==revision)throw Error('Empreinte de l export incorrecte.');
  for(const g of GROUPS){
    if(!Array.isArray(s.groups[g])) throw Error('Groupe invalide.');
    const ids=new Set();
    for(const row of s.groups[g]){if(!row||typeof row.id!=='string'||ids.has(row.id)||typeof row.payload!=='string')throw Error('Element invalide.');ids.add(row.id);}
  }
  if((s.sharingPrivateKey===null)!==(s.sharingPublicKeyHash===null))throw Error('Paire de partage incomplete.');
}
async function checkPhrase(s,key) {
  const bytes = await decrypt(s.check,key);
  try { if (JSON.parse(bytes.toString('utf8')) !== 'vault-ready-v1') throw Error('Phrase incorrecte.'); }
  finally {bytes.fill(0);}
}
async function rotate(s,oldPhrase,newPhrase) {
  snapshotShape(s);
  if(typeof oldPhrase!=='string'||typeof newPhrase!=='string'||Buffer.byteLength(oldPhrase)>4096||Buffer.byteLength(newPhrase)>4096||[...newPhrase].length<16||oldPhrase===newPhrase)throw Error('Nouvelle phrase distincte de 16 caracteres minimum requise.');
  const oldKey=await keyFor(oldPhrase,s.salt,s.kdf);
  await checkPhrase(s,oldKey);
  const salt=Buffer.from(webcrypto.getRandomValues(new Uint8Array(16))).toString('base64');
  const newKey=await keyFor(newPhrase,salt,2);
  async function convert(payload){
    const plain=await decrypt(payload,oldKey);
    try {
      const result=await encrypt(plain,newKey);
      const roundTrip=await decrypt(result,newKey);
      try {if(!timingSafeEqual(plain,roundTrip))throw Error('Verification de rechiffrement echouee.');}
      finally {roundTrip.fill(0);}
      return result;
    } finally {plain.fill(0);}
  }
  const groups={};
  for(const g of GROUPS){groups[g]=[];for(const row of s.groups[g])groups[g].push({id:row.id,payload:await convert(row.payload)});}
  return {format:FORMAT,account:s.account,revision:s.revision,salt,kdf:2,check:await convert(s.check),sharingPrivateKey:s.sharingPrivateKey===null?null:await convert(s.sharingPrivateKey),groups};
}
async function verify(s,phrase){
  snapshotShape(s);const key=await keyFor(phrase,s.salt,s.kdf);await checkPhrase(s,key);
  for(const payload of [s.sharingPrivateKey,...GROUPS.flatMap(g=>s.groups[g].map(r=>r.payload))]){if(payload!==null)(await decrypt(payload,key)).fill(0);}
  return Object.fromEntries(GROUPS.map(g=>[g,s.groups[g].length]));
}
function ask(label){
  if(!process.stdin.isTTY||!process.stdout.isTTY)throw Error('Terminal interactif requis; aucune phrase en argument ou fichier.');
  return new Promise((resolve,reject)=>{
    const muted=new Writable({write(_chunk,_encoding,callback){callback();}});
    const rl=readline.createInterface({input:process.stdin,output:muted,terminal:true,historySize:0});
    process.stdout.write(label);
    let completed=false;
    rl.once('SIGINT',()=>{rl.close();reject(Error('Annule.'));});
    rl.once('close',()=>{if(!completed)reject(Error('Saisie interrompue.'));});
    rl.question('',answer=>{completed=true;rl.close();process.stdout.write('\n');resolve(answer);});
  });
}
function readSnapshot(file){const stat=fs.statSync(file);if(!stat.isFile()||stat.size>MAX)throw Error('Fichier trop volumineux ou invalide.');return JSON.parse(fs.readFileSync(file,'utf8'));}
async function main(){
  const [action,input,output,...extra]=process.argv.slice(2);
  if(extra.length||!input||!['rotate','verify'].includes(action)||(action==='rotate'?!output:!!output))throw Error('Usage: node rotate-vault.cjs rotate export.json paquet.json | verify export.json');
  const snapshot=readSnapshot(input);
  let oldPhrase=await ask('Phrase actuelle du coffre (masquee) : ');
  if(action==='verify'){console.log(JSON.stringify(await verify(snapshot,oldPhrase)));return;}
  let phrase=await ask('Nouvelle phrase du coffre, differente du mot de passe de connexion : ');
  let confirmation=await ask('Confirmer la nouvelle phrase : ');
  if(phrase!==confirmation)throw Error('Confirmation incorrecte.');
  const pkg=await rotate(snapshot,oldPhrase,phrase);
  oldPhrase=phrase=confirmation=''; // JS strings cannot be reliably zeroized.
  const json=JSON.stringify(pkg);if(Buffer.byteLength(json)>MAX)throw Error('Paquet trop volumineux.');
  fs.writeFileSync(output,json,{flag:'wx',mode:0o600});
  console.log('Paquet chiffre cree. Aucun secret en clair enregistre.');
  console.log('SHA256: '+createHash('sha256').update(json).digest('hex'));
}
module.exports={rotate,verify,keyFor,encrypt,decrypt};
if(require.main===module)main().catch(()=>{console.error('Operation interrompue. Verifier la phrase, le format, la confirmation et les fichiers.');process.exitCode=1;});
