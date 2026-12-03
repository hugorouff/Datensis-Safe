(() => {
  'use strict';
  const decode = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - s.length % 4) % 4)), c => c.charCodeAt(0));
  const encode = b => b == null ? null : btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const token = document.querySelector('meta[name="passkey-csrf"]')?.content;
  async function post(url, body = {}) {
    const response = await fetch(url, {method: 'POST', credentials: 'same-origin', headers: {'Content-Type':'application/json','X-CSRF-Token':token}, body:JSON.stringify(body), cache:'no-store'});
    if (!response.ok) throw new Error('Verification unavailable');
    return response.json();
  }
  document.querySelectorAll('[data-passkey]').forEach(button => button.addEventListener('click', async () => {
    const status = document.getElementById('passkey-status');
    button.disabled = true;
    try {
      if (!window.isSecureContext || !window.PublicKeyCredential || !token) throw new Error('Unavailable');
      const {publicKey} = await post(button.dataset.options);
      publicKey.challenge = decode(publicKey.challenge);
      if (publicKey.user) publicKey.user.id = decode(publicKey.user.id);
      for (const field of ['allowCredentials','excludeCredentials']) for (const item of publicKey[field] || []) item.id = decode(item.id);
      const credential = button.dataset.passkey === 'create' ? await navigator.credentials.create({publicKey}) : await navigator.credentials.get({publicKey});
      if (!credential) throw new Error('Cancelled');
      const r = credential.response;
      const data = typeof credential.toJSON === 'function' ? credential.toJSON() : {id:credential.id, rawId:encode(credential.rawId), type:credential.type, clientExtensionResults:credential.getClientExtensionResults(), response:{clientDataJSON:encode(r.clientDataJSON), ...(r.attestationObject ? {attestationObject:encode(r.attestationObject),transports:r.getTransports?.() || []} : {authenticatorData:encode(r.authenticatorData), signature:encode(r.signature),userHandle:encode(r.userHandle)})}};
      const result = await post(button.dataset.finish, data);
      if (result.ok && typeof result.redirect === 'string' && result.redirect.startsWith('/') && !result.redirect.startsWith('//')) location.assign(result.redirect);
      else throw new Error('Verification failed');
    } catch { if (status) status.textContent = 'Clé d’accès indisponible ou vérification refusée. Réessayez ou utilisez le code par e-mail.'; }
    finally {button.disabled = false;}
  }));
})();
