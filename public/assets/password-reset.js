'use strict';
(() => {
    const token = document.getElementById('password-reset-token');
    if (!token) return;
    // Fragment non transmis au serveur par le navigateur lors du GET.
    const value = location.hash.slice(1);
    if (!/^[a-f0-9-]{36}\.[0-9]{1,12}\.[a-f0-9]{64}\.[a-f0-9]{64}$/.test(value)) {
        const error = document.getElementById('password-reset-error');
        error.textContent = 'Ouvrez le lien complet reçu par e-mail. En cas d’erreur, demandez un nouveau lien.';
        error.hidden = false;
        return;
    }
    token.value = value;
    // En cas d'erreur POST, le lien original doit être rouvert depuis le mail.
    history.replaceState(null, '', location.pathname);
    document.getElementById('password-reset-submit').disabled = false;
})();
