// LDAP Explorer — progressive enhancement only. Every link and form also
// works without JavaScript. No inline scripts (CSP: default-src 'self').
(function () {
  'use strict';

  async function fragment(url) {
    const res = await fetch(url, { headers: { 'X-Fragment': '1' }, credentials: 'same-origin' });
    if (res.status === 401) { window.location.href = '/'; return null; }
    return res.text();
  }

  function parse(html) {
    const t = document.createElement('template');
    t.innerHTML = html; // server-rendered, already escaped
    return t.content;
  }

  async function toggle(link) {
    const li = link.closest('li');
    const open = link.getAttribute('aria-expanded') === 'true';
    let sub = li.querySelector(':scope > ul, :scope > .alert');
    if (open) {
      if (sub) sub.hidden = true;
      link.setAttribute('aria-expanded', 'false');
      return;
    }
    if (sub) {
      sub.hidden = false;
      link.setAttribute('aria-expanded', 'true');
      return;
    }
    link.classList.add('is-loading');
    try {
      const html = await fragment(link.dataset.children);
      if (html === null) return;
      li.appendChild(parse(html));
      link.setAttribute('aria-expanded', 'true');
    } finally {
      link.classList.remove('is-loading');
    }
  }

  async function openEntry(label, push) {
    const pane = document.getElementById('entry-pane');
    const html = await fragment('/entry?dn=' + encodeURIComponent(label.dataset.dn));
    if (html === null) return;
    pane.replaceChildren(parse(html));
    document.querySelectorAll('.node-row.is-selected').forEach((r) => r.classList.remove('is-selected'));
    const row = label.closest('.node-row');
    if (row) row.classList.add('is-selected');
    const refresh = document.getElementById('tree-refresh');
    if (refresh) refresh.href = label.href;
    const h1 = pane.querySelector('h1');
    if (h1) document.title = h1.textContent + ' · LDAP Explorer';
    if (push) history.pushState({ dn: label.dataset.dn }, '', label.href);
    pane.scrollTop = 0;
  }

  document.addEventListener('click', (ev) => {
    if (ev.defaultPrevented || ev.button !== 0 || ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey) return;
    const t = ev.target.closest('a.tree-toggle');
    if (t) { ev.preventDefault(); toggle(t); return; }
    const l = ev.target.closest('a.tree-label');
    if (l && document.getElementById('entry-pane')) { ev.preventDefault(); openEntry(l, true); }
  });

  window.addEventListener('popstate', () => window.location.reload());

  // Forms that need a typed confirmation (delete): enable submit only when it matches.
  document.addEventListener('input', (ev) => {
    const input = ev.target.closest('[data-confirm-match]');
    if (!input) return;
    const btn = input.form && input.form.querySelector('[data-confirm-submit]');
    if (btn) btn.disabled = input.value.trim() !== input.dataset.confirmMatch;
  });

  // Create/edit forms: add another empty attribute row.
  document.addEventListener('click', (ev) => {
    const add = ev.target.closest('[data-add-row]');
    if (!add) return;
    ev.preventDefault();
    const tpl = document.getElementById(add.dataset.addRow);
    if (tpl) tpl.parentNode.insertBefore(tpl.content.cloneNode(true), tpl);
  });
})();
