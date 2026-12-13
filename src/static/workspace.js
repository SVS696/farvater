'use strict';
(() => {
  const bar = document.querySelector('[data-operation]');
  const messages = {
    draft: 'Черновик отличается от действующей политики.',
    pending: 'Настройки действуют временно. Проверьте доступ и подтвердите или верните их.',
    prepared: 'Подготовка не завершена. Проверьте операцию.',
    rollback_failed: 'Не удалось вернуть предыдущие настройки.',
    unknown: 'Не удалось подтвердить состояние политики.'
  };
  function show(state) {
    bar.dataset.operation = state;
    bar.hidden = state === 'same' || state === 'offline';
    bar.querySelector('[data-operation-text]').textContent = messages[state] || messages.unknown;
  }
  async function check() {
    try {
      const response = await fetch(bar.dataset.statusUrl, {credentials: 'same-origin', cache: 'no-store', redirect: 'error'});
      if (!response.ok) throw new Error();
      const result = await response.json();
      show(result.state);
    } catch { show('unknown'); }
  }
  if (bar) {
    if (bar.dataset.operation === 'loading') check();
    window.addEventListener('pageshow', event => { if (event.persisted) check(); });
  }
  function followHash() {
    if (!location.hash) return;
    let id;
    try { id = decodeURIComponent(location.hash.slice(1)); } catch { return; }
    const target = document.getElementById(id);
    if (!target || !target.closest('details')) return;
    for (let item = target; item; item = item.parentElement) {
      if (item.tagName === 'DETAILS') item.open = true;
    }
    target.scrollIntoView({block: 'start'});
  }
  followHash();
  window.addEventListener('hashchange', followHash);
  const search = document.querySelector('[data-list-search="routes-list"]');
  if (search) {
    const move = document.querySelectorAll('#routes-list [data-drag-handle], #routes-list [name="direction"]');
    const original = Array.from(move, button => button.disabled);
    search.addEventListener('input', () => {
      const filtered = Boolean(search.value.trim());
      move.forEach((button, index) => { button.disabled = filtered || original[index]; });
      document.querySelector('[data-order-hint]').hidden = !filtered;
    });
  }
})();
