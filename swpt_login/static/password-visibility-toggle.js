(() => {
    document.querySelectorAll('.password-visibility-toggle').forEach((toggle) => {
        const password = document.getElementById(toggle.getAttribute('aria-controls'));
        if (!password) {
            return;
        }

        // Keep focus (and the mobile keyboard) when toggling while typing.
        toggle.addEventListener('pointerdown', (event) => {
            if (document.activeElement === password) {
                event.preventDefault();
            }
        });

        toggle.addEventListener('click', () => {
            const visible = password.type === 'password';
            password.type = visible ? 'text' : 'password';
            const label = visible ? toggle.dataset.hideLabel : toggle.dataset.showLabel;
            toggle.setAttribute('aria-label', label);
            toggle.title = label;
            toggle.classList.toggle('password-visible', visible);
        });

        toggle.title = toggle.dataset.showLabel;
        // Without JavaScript, the normal masked password fields remain usable.
        toggle.hidden = false;
    });
})();
