'use strict';
(() => {
    const dialog = document.getElementById('manual-recovery-code');
    if (!dialog) return;
    dialog.showModal();
    dialog.addEventListener('cancel', (event) => { event.preventDefault(); location.replace(location.pathname); });
    window.addEventListener('pagehide', () => { const field = dialog.querySelector('textarea'); if (field) field.value = ''; });
})();
