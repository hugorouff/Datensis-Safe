'use strict';
(() => {
  globalThis.DatensisReadJson = async response => {
    const type = (response.headers.get('content-type') || '').toLowerCase();
    const status = response.status;
    if (!type.includes('json')) {
      if (response.redirected || status === 401 || status === 403) throw Error('Session expirée ou accès refusé. Reconnectez-vous.');
      throw Error('Réponse serveur non JSON (HTTP ' + status + '). Vérifiez le serveur, le reverse proxy et les journaux Symfony.');
    }
    try { return await response.json(); }
    catch { throw Error('Réponse JSON invalide (HTTP ' + status + ').'); }
  };
})();
