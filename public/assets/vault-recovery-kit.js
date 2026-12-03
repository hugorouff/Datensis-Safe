/* Optional local recovery kit: no network or persistent browser storage. */
'use strict';
(function(root){
  const enc=new TextEncoder(), dec=new TextDecoder('utf-8',{fatal:true});
  const hex=b=>Array.from(b,x=>x.toString(16).padStart(2,'0')).join('');
  const unhex=(s,n)=>{if(typeof s!=='string'||s.length!==2*n||!/^[a-f0-9]+$/i.test(s))throw Error('Format de recuperation invalide.');return Uint8Array.from(s.match(/../g),x=>parseInt(x,16));};
  const metadata=m=>{
    if(!m||typeof m.account!=='string'||!m.account||m.account.length>128||typeof m.salt!=='string'||!m.salt||m.salt.length>64||![1,2].includes(m.kdf))throw Error('Metadonnees du coffre invalides.');
    return {account:m.account,salt:m.salt,kdf:m.kdf};
  };
  const aad=m=>enc.encode(JSON.stringify(['datensis-safe-recovery-kit',1,metadata(m)]));
  async function create(phrase,meta){
    if(typeof phrase!=='string'||!phrase||enc.encode(phrase).length>4096)throw Error('Phrase invalide.');
    const m=metadata(meta),raw=crypto.getRandomValues(new Uint8Array(32)),iv=crypto.getRandomValues(new Uint8Array(12));
    const bytes=enc.encode(phrase);
    try{
      const key=await crypto.subtle.importKey('raw',raw,'AES-GCM',false,['encrypt']);
      const cipher=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:aad(m),tagLength:128},key,bytes);
      return {code:hex(raw),file:JSON.stringify({format:'datensis-safe-recovery-kit',v:1,...m,iv:hex(iv),ciphertext:hex(new Uint8Array(cipher))})};
    }finally{raw.fill(0);bytes.fill(0);}
  }
  async function restore(file,code,meta){
    if(typeof file!=='string'||file.length>12000)throw Error('Fichier invalide.');
    const data=JSON.parse(file),m=metadata(meta);
    if(data.format!=='datensis-safe-recovery-kit'||data.v!==1||JSON.stringify(metadata(data))!==JSON.stringify(m))throw Error('Kit incompatible avec ce coffre ou sa cle actuelle.');
    if(typeof data.ciphertext!=='string'||data.ciphertext.length<34||data.ciphertext.length>8224||data.ciphertext.length%2)throw Error('Fichier invalide.');
    const raw=unhex(code.trim(),32);
    let clear;
    try{
      const key=await crypto.subtle.importKey('raw',raw,'AES-GCM',false,['decrypt']);
      clear=new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:unhex(data.iv,12),additionalData:aad(m),tagLength:128},key,unhex(data.ciphertext,data.ciphertext.length/2)));
      return dec.decode(clear);
    }finally{raw.fill(0);if(clear)clear.fill(0);}
  }
  const api=Object.freeze({create,restore});
  if(typeof module==='object'&&module.exports)module.exports=api;else root.DatensisRecoveryKit=api;
})(globalThis);
