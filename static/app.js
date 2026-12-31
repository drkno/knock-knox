'use strict';
// Everything here is optional: pages work without it. Text only ever goes in through textContent.
(() => {
  const $ = id => document.getElementById(id);
  const el = (tag, cls, text) => {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  };

  const root = document.documentElement;
  let saved = null;
  try { saved = localStorage.getItem('theme'); } catch { /* Storage may be blocked. */ }
  if (saved === 'light' || saved === 'dark') root.dataset.theme = saved;
  const theme = $('theme');
  theme.hidden = false;
  theme.addEventListener('click', () => {
    const dark = root.dataset.theme ? root.dataset.theme === 'dark' : matchMedia('(prefers-color-scheme: dark)').matches;
    root.dataset.theme = dark ? 'light' : 'dark';
    try { localStorage.setItem('theme', root.dataset.theme); } catch { /* As above. */ }
  });

  const tip = $('tip');
  document.querySelectorAll('.hit').forEach(r => {
    r.addEventListener('pointermove', ev => {
      tip.replaceChildren(el('b', '', r.dataset.t));
      for (const line of r.dataset.v.split('\n').filter(Boolean)) {
        const [g, name, n] = line.split('|');
        const d = el('div');
        d.append(el('i', 'dot g' + Number(g)), el('span', '', name), el('i', '', n));
        tip.append(d);
      }
      const total = el('div');
      total.append(el('b', '', 'Total'), el('i', '', r.dataset.n));
      tip.append(total);
      tip.style.display = 'block';
      tip.style.left = Math.max(4, Math.min(ev.clientX + 14, innerWidth - tip.offsetWidth - 8)) + 'px';
      tip.style.top = Math.max(4, Math.min(ev.clientY + 14, innerHeight - tip.offsetHeight - 8)) + 'px';
    });
    r.addEventListener('pointerleave', () => { tip.style.display = 'none'; });
  });

  const live = $('live');
  if (live) {
    const own = live.dataset.own === 'true';
    const es = new EventSource('/live');
    es.onmessage = m => {
      const e = JSON.parse(m.data);
      if (e.own && !own) return;
      $('waiting').hidden = true;
      const tr = el('tr');
      const t = el('td', 'nw t2', e.time);
      const ip = el('td', 'm');
      const a = el('a', '', e.ip);
      a.href = '/source/' + encodeURIComponent(e.ip);
      ip.append(a);
      const p = el('td', 'm p');
      const b = el('a', '', e.method + ' ' + e.path);
      b.href = '/request/' + Number(e.id);
      p.append(b);
      const w = el('td');
      w.append(el('i', 'dot g' + Number(e.grp)), ' ' + e.what);
      tr.append(t, ip, p, w);
      live.prepend(tr);
      while (live.rows.length > 12) live.deleteRow(-1);
    };
  }

  const check = $('check');
  if (check) check.addEventListener('submit', async ev => {
    ev.preventDefault();
    const out = $('answer'), input = check.querySelector('input'), v = input.value.trim();
    if (!v) { out.textContent = 'Paste a token first.'; return; }
    if (!crypto.subtle) { out.textContent = 'Open this page over https to use the check.'; return; }
    const d = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(v)));
    const fp = [...d].map(x => x.toString(16).padStart(2, '0')).join('');
    input.value = '';
    try {
      const r = await fetch('/token/find?fp=' + fp);
      if (!r.ok) throw new Error();
      const id = Number(await r.text());
      if (!id) {
        out.textContent = v.length < 16
          ? 'Not found, but masked tokens under 16 characters can’t be matched. Compare it with the lists by eye.'
          : 'No. This token has not reached the honeypot.';
      } else {
        const a = el('a', '', 'See details');
        a.href = '/token/' + id;
        out.replaceChildren('Yes, this token reached the honeypot. ', a);
      }
    } catch { out.textContent = 'The check failed. Try again.'; }
  });
})();
