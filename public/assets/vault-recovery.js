/* Datensis Safe - recovery key never sent to the server. */
'use strict';
(function(root){
  const encoder=new TextEncoder();
  const b64=bytes=>btoa(String.fromCharCode(...new Uint8Array(bytes)));
  const fromB64=value=>Uint8Array.from(atob(value),c=>c.charCodeAt(0));
  const url64=bytes=>b64(bytes).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
  const subtle=()=>root.crypto.subtle;
  const aad=ctx=>{
    if(typeof ctx.accountId!=='string'||!ctx.accountId||typeof ctx.salt!=='string'||fromB64(ctx.salt).length!==16||![1,2].includes(ctx.kdfVersion))throw Error('Contexte de récupération invalide.');
    return encoder.encode(JSON.stringify(['datensis-safe-recovery-v1',ctx.accountId,ctx.salt,ctx.kdfVersion]));
  };
  function generate(){
    const bytes=root.crypto.getRandomValues(new Uint8Array(32));
    try{return 'DSRC1-'+url64(bytes);}finally{bytes.fill(0);}
  }
  function decodeCode(code){
    const normalized=String(code).trim();
    if(!/^DSRC1-[A-Za-z0-9_-]{43}$/.test(normalized))throw Error('Format de clé de récupération invalide.');
    const encoded=normalized.slice(6),raw=fromB64(encoded.replace(/-/g,'+').replace(/_/g,'/')+'=');
    if(raw.length!==32||url64(raw)!==encoded){raw.fill(0);throw Error('Format de clé de récupération invalide.');}
    return raw;
  }
  async function wrap(code,exportableKey,ctx){
    const secret=decodeCode(code);
    let raw;
    try{
      const recovery=await subtle().importKey('raw',secret,{name:'AES-GCM'},false,['encrypt']);
      raw=new Uint8Array(await subtle().exportKey('raw',exportableKey));
      if(raw.length!==32)throw Error('Clé du coffre invalide.');
      const iv=root.crypto.getRandomValues(new Uint8Array(12));
      const ciphertext=await subtle().encrypt({name:'AES-GCM',iv,additionalData:aad(ctx),tagLength:128},recovery,raw);
      return {v:1,iv:b64(iv),data:b64(ciphertext)};
    }finally{secret.fill(0);if(raw)raw.fill(0);}
  }
  async function unwrap(code,envelope,ctx){
    if(envelope?.v!==1||typeof envelope.iv!=='string'||typeof envelope.data!=='string')throw Error('Aucune récupération configurée pour ce coffre.');
    const iv=fromB64(envelope.iv),cipher=fromB64(envelope.data);
    if(iv.length!==12||cipher.length!==48)throw Error('Enveloppe de récupération invalide.');
    const secret=decodeCode(code);
    let raw;
    try{
      const recovery=await subtle().importKey('raw',secret,{name:'AES-GCM'},false,['decrypt']);
      raw=new Uint8Array(await subtle().decrypt({name:'AES-GCM',iv,additionalData:aad(ctx),tagLength:128},recovery,cipher));
      if(raw.length!==32)throw Error('Clé du coffre invalide.');
      return await subtle().importKey('raw',raw,{name:'AES-GCM'},false,['encrypt','decrypt']);
    }finally{secret.fill(0);if(raw)raw.fill(0);}
  }
  const api=Object.freeze({generate,wrap,unwrap});
  root.DatensisVaultRecovery=api;
  if(typeof module!=='undefined'&&module.exports)module.exports=api;
})(globalThis);
