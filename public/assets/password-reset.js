'use strict';
(() => {
    const token = document.getElementById('password-reset-token');
    if (!token) return;
    const value = location.hash.slice(1);
    if (/^[a-f0-9-]{36}\.[0-9]{1,12}\.[a-f0-9]{64}\.[a-f0-9]{64}$/.test(value)) {
        token.value = value;
    }
    if (location.hash) history.replaceState(null, '', location.pathname);
})();
