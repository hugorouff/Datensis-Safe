const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
const path=require('node:path');
const read=p=>fs.readFileSync(path.join(__dirname,'..',p),'utf8');
const ctx={};vm.runInNewContext(read('public/assets/json-response.js'),ctx);
const response=(type,status,body,redirected=false)=>({headers:{get:()=>type},status,redirected,json:async()=>JSON.parse(body)});
test('JSON response reader handles valid JSON and rejects HTML and malformed JSON',async()=>{
  assert.equal((await ctx.DatensisReadJson(response('application/json',200,'{"ok":true}'))).ok,true);
  await assert.rejects(ctx.DatensisReadJson(response('text/html',200,'<!DOCTYPE html>',true)),/Session expir/);
  await assert.rejects(ctx.DatensisReadJson(response('text/html',502,'<!DOCTYPE html>')), /HTTP 502/);
  await assert.rejects(ctx.DatensisReadJson(response('application/json',200,'<html>')), /JSON invalide/);
});
test('invitation binding, expiry and encrypted share transaction are present (static contract)',()=>{
  const controller=read('src/Controller/CredentialRequestController.php');
  const sharing=read('src/Controller/AccountShareController.php');
  const registration=read('src/Controller/AuthController.php');
  assert.match(controller,/random_bytes\(32\)/);assert.match(controller,/hash\('sha256',\$token\)/);
  assert.match(controller,/completed_at IS NULL AND revoked_at IS NULL AND expires_at>:now/);
  assert.match(registration,/\$email !== \$invitation->clientEmail/);
  assert.match(sharing,/\$invitation->recipient->getEmail\(\)!==\$email/);
  assert.match(sharing,/\$conn->beginTransaction\(\)/);assert.match(sharing,/\$conn->commit\(\)/);
  assert.match(sharing,/CAST\(roles AS TEXT\)/);
  const js=read('public/assets/vault.js');assert.match(js,/shareCrypto.seal\(content,recipient.publicKey\)/);
  assert.match(js,/requestId,consent:true/);
});
