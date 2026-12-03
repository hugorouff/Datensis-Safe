/* Authentication only; vault encryption secret never enters this form. */
'use strict';
(() => {
  const form=document.getElementById('login-form');if(!form)return;
  const error=document.getElementById('login-js-error');
  let pending=false;
  window.addEventListener('pageshow',event=>{if(event.persisted)location.reload();});
  // Dans Edge normal, une page de connexion de l'historique peut garder une
  // ancienne session Symfony. Lors d'une NOUVELLE saisie volontaire, fermer
  // cette session et recuperer un jeton CSRF frais avant d'authentifier le compte.
  async function ensureFreshLogin() {
    const r=await fetch('/auth/session',{credentials:'same-origin',cache:'no-store',headers:{Accept:'application/json'}});
    if(!r.ok)throw Error('Impossible de vérifier la session actuelle. Rechargez la page.');
    const status=await globalThis.DatensisReadJson(r);
    if(status.authenticated){
    if(!status.logoutCsrf)throw Error('Impossible de fermer l’ancienne session.');
    const result=await fetch('/logout',{method:'POST',credentials:'same-origin',cache:'no-store',redirect:'follow',
      body:new URLSearchParams({'_csrf_token':status.logoutCsrf})});
    if(!result.ok||new URL(result.url).pathname!=='/login')throw Error('Ancienne session non fermée. Utilisez « Se déconnecter ».');
    }
    const refreshed=await fetch('/login',{credentials:'same-origin',cache:'no-store'});
    if(!refreshed.ok||new URL(refreshed.url).pathname!=='/login')throw Error('Impossible de réinitialiser la connexion.');
    const page=new DOMParser().parseFromString(await refreshed.text(),'text/html');
    const token=page.querySelector('form#login-form input[name="_csrf_token"]')?.value;
    if(!token)throw Error('Jeton de connexion manquant, actualisez la page.');
    form.elements['_csrf_token'].value=token;
  }
  form.addEventListener('submit',async e=>{
    e.preventDefault();if(pending)return;pending=true;error.hidden=true;
    const button=form.querySelector('button[type="submit"]');button.disabled=true;
    try {
      await ensureFreshLogin();
      const response=await fetch(form.action,{method:'POST',credentials:'same-origin',body:new FormData(form),redirect:'follow',cache:'no-store'});
      form.elements['_password'].value='';
      const destination=new URL(response.url);
      if(!response.ok||destination.origin!==location.origin||destination.pathname==='/login')throw Error('Identifiants invalides ou tentative limitee.');
      if(!['/2fa','/vault','/admin','/account/activate','/'].includes(destination.pathname))throw Error('Destination de connexion inattendue.');
      location.replace(destination.pathname);
    } catch(e) { error.textContent=e.message;error.hidden=false; }
    finally {form.elements['_password'].value='';pending=false;button.disabled=false;}
  });
})();
