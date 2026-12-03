'use strict';
(() => {
  const form=document.getElementById('otp-page-form');if(!form)return;
  const token=document.querySelector('meta[name="twofa-csrf"]')?.content;
  const error=document.getElementById('otp-page-error');
  const status=document.getElementById('otp-send-status');
  async function post(path,body={}){
    const res=await fetch(path,{method:'POST',credentials:'same-origin',cache:'no-store',
      headers:{'Content-Type':'application/json','X-CSRF-Token':token},body:JSON.stringify(body)});
    if(res.status===401||res.redirected){location.replace('/login');throw Error('Reconnectez-vous pour continuer.');}
    const data=await globalThis.DatensisReadJson(res);if(!res.ok)throw Error(data.error||'Une erreur est survenue.');return data;
  }
  async function send(){error.hidden=true;const btn=document.getElementById('otp-page-resend');btn.disabled=true;
    try{const data=await post('/2fa/send');status.textContent=data.message||'Un code a été envoyé.';}
    catch(e){error.textContent=e.message;error.hidden=false;status.textContent='Envoi non effectué.';}
    finally{btn.disabled=false;}
  }
  document.getElementById('otp-page-resend').addEventListener('click',send);
  form.addEventListener('submit',async e=>{
    e.preventDefault();error.hidden=true;
    try{await post('/2fa/verify',{code:document.getElementById('otp-page-code').value.trim()});location.replace(document.querySelector('meta[name="twofa-reauth"]')?.content==='1'?'/account/recovery-codes':'/');}
    catch(err){error.textContent=err.message;error.hidden=false;}
  });
  send();
})();
