// Kosh — progressive enhancement only. Every link and form also
// works without JavaScript. No inline scripts (CSP: default-src 'self').
(function () {
  'use strict';

  // Progress bar along the top of the window: shown while a fragment loads
  // and while the browser waits for the next page (link or form). Its CSS
  // delays it slightly so instant responses do not flash it.
  const progress = (() => {
    let bar = null;
    let pending = 0;
    let leaving = false;
    const sync = () => {
      if (!bar) {
        bar = document.createElement('div');
        bar.className = 'progress-bar';
        bar.setAttribute('role', 'progressbar');
        bar.setAttribute('aria-label', 'Loading');
        document.body.appendChild(bar);
      }
      const on = leaving || pending > 0;
      bar.classList.toggle('is-active', on);
      document.documentElement.toggleAttribute('aria-busy', on);
    };
    return {
      start() { pending += 1; sync(); },
      stop() { pending = Math.max(0, pending - 1); sync(); },
      leave() { leaving = true; sync(); },
      reset() { leaving = false; pending = 0; sync(); },
    };
  })();

  async function fragment(url) {
    progress.start();
    try {
      const res = await fetch(url, { headers: { 'X-Fragment': '1' }, credentials: 'same-origin' });
      if (res.status === 401) { window.location.href = '/'; return null; }
      return await res.text();
    } finally {
      progress.stop();
    }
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
    const row = link.closest('.node-row');
    link.classList.add('is-loading');
    if (row) row.classList.add('is-loading');
    try {
      const html = await fragment(link.dataset.children);
      if (html === null) return;
      li.appendChild(parse(html));
      link.setAttribute('aria-expanded', 'true');
    } finally {
      link.classList.remove('is-loading');
      if (row) row.classList.remove('is-loading');
    }
  }

  async function openEntry(label, push) {
    const pane = document.getElementById('entry-pane');
    const row = label.closest('.node-row');
    pane.classList.add('is-loading');
    pane.setAttribute('aria-busy', 'true');
    if (row) row.classList.add('is-loading');
    const note = document.createElement('div');
    note.className = 'pane-loading';
    note.setAttribute('role', 'status');
    const spin = document.createElement('span');
    spin.className = 'spinner';
    spin.setAttribute('aria-hidden', 'true');
    note.append(spin, document.createTextNode('Loading ' + (label.textContent || '').trim() + '…'));
    pane.prepend(note);
    let html;
    try {
      html = await fragment('/entry?dn=' + encodeURIComponent(label.dataset.dn));
    } finally {
      note.remove();
      pane.classList.remove('is-loading');
      pane.removeAttribute('aria-busy');
      if (row) row.classList.remove('is-loading');
    }
    if (html === null) return;
    pane.replaceChildren(parse(html));
    document.querySelectorAll('.node-row.is-selected').forEach((r) => r.classList.remove('is-selected'));
    if (row) row.classList.add('is-selected');
    const refresh = document.getElementById('tree-refresh');
    if (refresh) refresh.href = label.href;
    const h1 = pane.querySelector('h1');
    if (h1) document.title = h1.textContent + ' · Kosh';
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

  // Saved connections. After a successful bind, the URL, bind DN and base DN
  // (never the password) are kept in localStorage; the login page offers them
  // in a picker. "Successful" means an authenticated page loaded after the
  // login form was submitted from this tab.
  const SAVED_KEY = 'kosh.connections';
  const PENDING_KEY = 'kosh.pendingLogin';
  const MAX_SAVED = 10;

  function loadSaved() {
    try {
      const list = JSON.parse(localStorage.getItem(SAVED_KEY) || '[]');
      return Array.isArray(list)
        ? list.filter((c) => c && typeof c.url === 'string' && typeof c.bindDn === 'string')
        : [];
    } catch (_) { return []; }
  }
  function storeSaved(list) {
    try { localStorage.setItem(SAVED_KEY, JSON.stringify(list.slice(0, MAX_SAVED))); } catch (_) { /* storage off */ }
  }
  function sameConn(a, b) {
    return a.url.toLowerCase() === b.url.toLowerCase() && a.bindDn.toLowerCase() === b.bindDn.toLowerCase();
  }

  const conn = document.querySelector('.conn[data-conn-url]');
  if (conn) {
    let pending = null;
    try { pending = sessionStorage.getItem(PENDING_KEY); } catch (_) { /* storage off */ }
    // Wait for a base DN: right after login the user may still be choosing one.
    if (pending && conn.dataset.connBase) {
      const entry = { url: conn.dataset.connUrl, bindDn: conn.dataset.connBind, baseDn: conn.dataset.connBase };
      storeSaved([entry].concat(loadSaved().filter((c) => !sameConn(c, entry))));
      try { sessionStorage.removeItem(PENDING_KEY); } catch (_) { /* storage off */ }
    }
  }

  const loginForm = document.querySelector('form[data-remember-login]');
  if (loginForm) {
    loginForm.addEventListener('submit', () => {
      try { sessionStorage.setItem(PENDING_KEY, '1'); } catch (_) { /* storage off */ }
    });

    const group = document.getElementById('saved-group');
    const select = document.getElementById('saved-connections');
    const forget = document.getElementById('saved-forget');
    const field = (name) => loginForm.elements.namedItem(name);

    const describe = (c) => {
      const host = c.url.replace(/^ldap:\/\//i, '');
      return c.bindDn + ' @ ' + host + (c.baseDn ? ' · ' + c.baseDn : '');
    };

    const render = () => {
      const list = loadSaved();
      select.length = 1; // keep the placeholder option
      const current = { url: field('url').value.trim(), bindDn: field('bind_dn').value.trim() };
      list.forEach((c, i) => {
        const opt = new Option(describe(c), String(i)); // text, never HTML
        opt.title = describe(c);
        select.add(opt);
        if (current.url && sameConn(c, current)) select.value = String(i);
      });
      group.hidden = list.length === 0;
      forget.hidden = select.value === '';
      return list;
    };

    let saved = render();
    if (saved.length && !field('url').value) select.focus();

    select.addEventListener('change', () => {
      const c = saved[Number(select.value)];
      forget.hidden = !c;
      if (!c) return;
      field('url').value = c.url;
      field('bind_dn').value = c.bindDn;
      field('base_dn').value = c.baseDn || '';
      field('password').value = '';
      field('password').focus();
    });

    forget.addEventListener('click', () => {
      const c = saved[Number(select.value)];
      if (!c) return;
      storeSaved(saved.filter((x) => !sameConn(x, c)));
      select.value = '';
      saved = render();
      if (saved.length) select.focus(); else field('url').focus();
    });
  }

  // Appearance (Settings). theme.js applies the saved choice before paint.
  const picker = document.querySelector('[data-theme-picker]');
  if (picker) {
    let current = 'system';
    try { current = localStorage.getItem('kosh.theme') || 'system'; } catch (_) { /* storage off */ }
    const radio = picker.querySelector('input[value="' + current + '"]');
    if (radio) radio.checked = true;
    picker.addEventListener('change', (ev) => {
      const v = ev.target.value;
      try {
        if (v === 'system') localStorage.removeItem('kosh.theme'); else localStorage.setItem('kosh.theme', v);
      } catch (_) { /* storage off */ }
      if (v === 'system') delete document.documentElement.dataset.theme;
      else document.documentElement.dataset.theme = v;
    });
  }

  // Search history, per connection: every search that ran is kept (newest
  // first, up to 20) and can be loaded back into the form from "Recent".
  const searchForm = document.querySelector('form[data-search-history]');
  if (searchForm && conn) {
    const HISTORY_KEY = 'kosh.searchHistory:' + (conn.dataset.connUrl + '|' + conn.dataset.connBind).toLowerCase();
    const FIELDS = ['attr', 'match', 'value', 'filter', 'base', 'scope', 'limit'];
    const MAX_HISTORY = 20;
    const box = document.getElementById('recent-searches');
    const select = document.getElementById('recent-select');
    const clear = document.getElementById('recent-clear');

    const load = () => {
      try {
        const list = JSON.parse(localStorage.getItem(HISTORY_KEY) || '[]');
        return Array.isArray(list) ? list.filter((q) => typeof q === 'string') : [];
      } catch (_) { return []; }
    };
    const store = (list) => {
      try { localStorage.setItem(HISTORY_KEY, JSON.stringify(list.slice(0, MAX_HISTORY))); } catch (_) { /* storage off */ }
    };
    const normalise = (params) => {
      const out = new URLSearchParams();
      FIELDS.forEach((f) => { const v = (params.get(f) || '').trim(); if (v) out.set(f, v); });
      return out;
    };
    const describe = (p) => {
      const what = p.get('filter') || ((p.get('attr') || 'any') + ' ' + (p.get('match') || 'contains') + ' "' + (p.get('value') || '') + '"');
      const scope = { base: 'base', one: 'one level', sub: 'subtree' }[p.get('scope')] || 'subtree';
      return what + ' · ' + scope + (p.get('base') ? ' · ' + p.get('base') : '');
    };

    // Record the search this page just ran.
    const ran = normalise(new URLSearchParams(window.location.search));
    if (ran.get('value') || ran.get('filter')) {
      const q = ran.toString();
      store([q].concat(load().filter((x) => x !== q)));
    }

    let history = [];
    const render = () => {
      history = load();
      select.length = 1;
      history.forEach((q, i) => {
        const text = describe(new URLSearchParams(q));
        const opt = new Option(text, String(i)); // text, never HTML
        opt.title = text;
        select.add(opt);
      });
      box.hidden = history.length === 0;
    };
    render();

    select.addEventListener('change', () => {
      const q = history[Number(select.value)];
      if (q === undefined) return;
      const p = new URLSearchParams(q);
      FIELDS.forEach((f) => {
        const el = searchForm.elements.namedItem(f);
        if (!el) return;
        const v = p.get(f) || '';
        if (el instanceof RadioNodeList) {
          const want = v || 'sub';
          Array.from(el).forEach((r) => { r.checked = r.value === want; });
        } else if (el.tagName === 'SELECT') {
          el.value = v || el.options[0].value;
        } else if ((f !== 'limit' && f !== 'base') || v) {
          el.value = v;
        }
      });
      select.value = '';
      const value = searchForm.elements.namedItem(p.get('filter') ? 'filter' : 'value');
      if (value) value.focus();
    });

    clear.addEventListener('click', () => {
      try { localStorage.removeItem(HISTORY_KEY); } catch (_) { /* storage off */ }
      render();
    });
  }

  // Membership pages: live search for users or groups to add. Ticking a
  // result moves it to "To add"; unticking it there drops it. Without
  // JavaScript the Search button reloads the page with the same choices.
  const memberSearch = document.querySelector('[data-member-search]');
  if (memberSearch) {
    const results = document.getElementById('member-results');
    const selected = document.getElementById('member-selected');
    let timer = 0;
    let seq = 0;
    const run = async () => {
      const mine = ++seq;
      results.classList.add('is-loading');
      results.setAttribute('aria-busy', 'true');
      try {
        const html = await fragment(memberSearch.dataset.memberSearch + '&q=' + encodeURIComponent(memberSearch.value.trim()));
        if (html === null || mine !== seq) return;
        const frag = parse(html);
        const picked = new Set(Array.from(selected.querySelectorAll('[data-pick-value]'), (r) => r.dataset.pickValue));
        frag.querySelectorAll('[data-pick-value]').forEach((r) => { if (picked.has(r.dataset.pickValue)) r.remove(); });
        results.replaceChildren(frag);
      } finally {
        if (mine === seq) {
          results.classList.remove('is-loading');
          results.removeAttribute('aria-busy');
        }
      }
    };
    memberSearch.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(run, 250); });
    memberSearch.addEventListener('keydown', (ev) => {
      if (ev.key !== 'Enter') return;
      ev.preventDefault();
      clearTimeout(timer);
      run();
    });
    results.addEventListener('change', (ev) => {
      const box = ev.target.closest('input[name=add]');
      if (!box || !box.checked) return;
      selected.appendChild(box.closest('.pick-row'));
      selected.hidden = false;
    });
    selected.addEventListener('change', (ev) => {
      const box = ev.target.closest('input[name=add]');
      if (!box || box.checked) return;
      box.closest('.pick-row').remove();
      selected.hidden = !selected.querySelector('.pick-row');
    });
  }

  // Every form submit shows progress: the progress bar, and a spinner on the
  // button that was pressed (with its data-busy-label text, e.g. "Connecting…",
  // if it has one). Double submits are ignored; everything resets if the page
  // comes back from the back/forward cache.
  document.addEventListener('submit', (ev) => {
    const form = ev.target;
    if (ev.defaultPrevented) return;
    if (form.dataset.submitting) { ev.preventDefault(); return; }
    form.dataset.submitting = '1';
    progress.leave();
    const btn = ev.submitter || form.querySelector('button[type=submit]');
    if (!btn || btn.tagName !== 'BUTTON') return;
    btn.dataset.idleHtml = btn.innerHTML;
    btn.classList.add('is-busy');
    btn.setAttribute('aria-busy', 'true');
    const spin = document.createElement('span');
    spin.className = 'spinner';
    spin.setAttribute('aria-hidden', 'true');
    if (btn.dataset.busyLabel) btn.replaceChildren(spin, document.createTextNode(btn.dataset.busyLabel));
    else btn.prepend(spin);
  });

  // Links to other pages show the progress bar until the next page arrives.
  // Downloads and new-tab links do not navigate away, so they are skipped.
  document.addEventListener('click', (ev) => {
    if (ev.defaultPrevented || ev.button !== 0 || ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey) return;
    const a = ev.target.closest('a[href]');
    if (!a || a.target || a.hasAttribute('download')) return;
    const url = new URL(a.href, window.location.href);
    if (url.origin !== window.location.origin || url.pathname === '/entry/binary') return;
    if (url.pathname === window.location.pathname && url.search === window.location.search && url.hash) return;
    progress.leave();
    if (a.classList.contains('btn') && !a.classList.contains('is-busy')) {
      a.dataset.idleHtml = a.innerHTML;
      a.classList.add('is-busy');
      a.setAttribute('aria-busy', 'true');
      const spin = document.createElement('span');
      spin.className = 'spinner';
      spin.setAttribute('aria-hidden', 'true');
      a.prepend(spin);
    }
  });

  window.addEventListener('pageshow', () => {
    progress.reset();
    document.querySelectorAll('form[data-submitting]').forEach((f) => { delete f.dataset.submitting; });
    document.querySelectorAll('.is-busy[data-idle-html]').forEach((btn) => {
      btn.innerHTML = btn.dataset.idleHtml; // our own earlier markup
      btn.classList.remove('is-busy');
      btn.removeAttribute('aria-busy');
    });
  });
})();
