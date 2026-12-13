'use strict';

document.addEventListener('DOMContentLoaded', () => {
  const help = document.querySelector('.context-help');
  if (help) {
    document.addEventListener('keydown', event => {
      if (event.key === 'Escape' && help.open) {
        help.open = false;
        help.querySelector('summary').focus();
      }
    });
    const closeOutside = event => {
      if (help.open && !help.contains(event.target)) help.open = false;
    };
    document.addEventListener('click', closeOutside);
    document.addEventListener('focusin', closeOutside);
  }

  // panel.js owns the toggle. Only move the original links into a native modal
  // on narrow screens, so keyboard focus and the Escape key work like a dialog.
  const menu = document.querySelector('.menu-toggle');
  const sidebar = document.querySelector('.app-navigation');
  if (!menu || !sidebar || !window.HTMLDialogElement) return;
  const mobile = window.matchMedia('(max-width: 760px)');
  const drawer = document.createElement('dialog');
  drawer.className = 'harbor-drawer';
  drawer.setAttribute('aria-label', 'Разделы панели');
  sidebar.before(drawer);
  document.body.classList.add('has-drawer');
  menu.addEventListener('click', () => {
    if (mobile.matches && menu.getAttribute('aria-expanded') === 'true') {
      drawer.append(sidebar);
      drawer.showModal();
    }
  });
  sidebar.querySelector('.drawer-close').addEventListener('click', () => drawer.close());
  drawer.addEventListener('click', event => {
    if (event.target === drawer && event.clientX >= drawer.getBoundingClientRect().right) drawer.close();
  });
  drawer.addEventListener('close', () => {
    drawer.after(sidebar);
    if (menu.getAttribute('aria-expanded') === 'true') menu.click();
    if (mobile.matches) menu.focus();
  });
  mobile.addEventListener('change', () => {
    if (drawer.open) drawer.close();
  });
});
