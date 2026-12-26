(() => {
  const copyText = async (text) => {
    try {
      await navigator.clipboard.writeText(text);
    } catch (_) {
      const area = document.createElement('textarea');
      area.value = text;
      area.style.position = 'fixed';
      area.style.opacity = '0';
      document.body.appendChild(area);
      area.select();
      document.execCommand('copy');
      area.remove();
    }
  };

  document.querySelectorAll('[data-copy], [data-copy-target]').forEach((button) => {
    button.addEventListener('click', async () => {
      const target = button.dataset.copyTarget
        ? document.querySelector(button.dataset.copyTarget)
        : null;
      const value = target ? target.value || target.textContent : button.dataset.copy;
      if (!value) return;
      await copyText(value);
      const old = button.textContent;
      button.textContent = button.dataset.copiedLabel || '✓';
      button.classList.add('copied');
      window.setTimeout(() => { button.textContent = old; button.classList.remove('copied'); }, 1400);
    });
  });

  document.querySelectorAll('form[data-confirm]').forEach((form) => {
    form.addEventListener('submit', (event) => {
      if (!window.confirm(form.dataset.confirm || 'Are you sure?')) event.preventDefault();
    });
  });

  const menuButton = document.querySelector('[data-menu-toggle]');
  const sidebar = document.querySelector('#sidebar');
  if (menuButton && sidebar) {
    menuButton.addEventListener('click', () => sidebar.classList.toggle('open'));
    sidebar.querySelectorAll('a').forEach((link) => link.addEventListener('click', () => sidebar.classList.remove('open')));
  }

  document.querySelectorAll('.flash').forEach((flash) => {
    window.setTimeout(() => flash.classList.add('flash-leave'), 5000);
  });

  // Keep the page responsive while making long form submissions visibly busy.
  document.querySelectorAll('form').forEach((form) => {
    form.addEventListener('submit', (event) => {
      if (event.defaultPrevented || !form.checkValidity()) return;
      document.body.classList.add('is-loading');
      form.setAttribute('aria-busy', 'true');
    });
  });
  window.addEventListener('pageshow', () => {
    document.body.classList.remove('is-loading');
    document.querySelectorAll('form[aria-busy]').forEach((form) => form.removeAttribute('aria-busy'));
  });
})();
