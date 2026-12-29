'use strict';
const $ = s => document.querySelector(s);
const STORE = 'dash-pw';
function el(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') e.className = v;
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (k === 'href') {
      if (v.startsWith('#')) e.href = v;
      else if (/^https:\/\//.test(v)) { e.href = v; e.target = '_blank'; e.rel = 'noopener noreferrer'; }
    }
    else e.setAttribute(k, v);
  }
  for (const c of kids.flat()) if (c != null && c !== false) e.append(c);
  return e;
}
async function open_(pw) {
  const res = await fetch('data.enc?t=' + Date.now(), {cache: 'no-store'});
  if (!res.ok) throw new Error('nodata');
  const b = new Uint8Array(await res.arrayBuffer());
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveKey']);
  const key = await crypto.subtle.deriveKey({name: 'PBKDF2', hash: 'SHA-256', salt: b.slice(0, 16), iterations: 600000},
    base, {name: 'AES-GCM', length: 256}, false, ['decrypt']);
  const gz = await crypto.subtle.decrypt({name: 'AES-GCM', iv: b.slice(16, 28)}, key, b.slice(28));
  return JSON.parse(await new Response(new Blob([gz]).stream().pipeThrough(new DecompressionStream('gzip'))).text());
}
const when = s => s ? new Date(s).toLocaleString(undefined, {day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit'}) : '';
function ago(s) {
  const m = Math.max(0, (Date.now() - new Date(s)) / 60000);
  return m < 60 ? Math.round(m) + ' min ago' : m < 2880 ? Math.round(m / 60) + ' h ago' : Math.round(m / 1440) + ' days ago';
}
const num = (v, label, cls) => el('div', null, el('b', {class: cls}, String(v)), el('span', null, label));
function spark(days) {
  const keys = Object.keys(days).filter(Boolean).sort().slice(-14);
  const vals = keys.map(k => Object.values(days[k]).reduce((a, b) => a + b, 0));
  const max = Math.max(1, ...vals);
  return el('div', null, el('div', {class: 'spark'}, keys.map((k, i) => {
    const bar = el('i', {title: k + ': ' + vals[i] + ' reviewed'});
    bar.style.height = (100 * vals[i] / max) + '%';
    return bar;
  })), el('div', {class: 'mut'}, keys.length ? 'Reviewed per day: ' + keys.map((k, i) => k.slice(5) + ' (' + vals[i] + ')').slice(-4).join(', ') : ''));
}
function table(cols, rows, cls) {
  let sort = null, dir = 1;
  const body = el('tbody');
  const draw = () => {
    const r = sort == null ? rows : [...rows].sort((a, b) => {
      const x = cols[sort][2](a), y = cols[sort][2](b);
      return dir * (x > y ? 1 : x < y ? -1 : 0);
    });
    body.replaceChildren(...r.map(row => el('tr', null, cols.map(c => el('td', {class: c[3]}, c[1](row))))));
  };
  const head = el('tr', null, cols.map((c, i) => el('th', {onclick: () => {
    if (!c[2]) return;
    dir = sort === i ? -dir : -1; sort = i; draw();
  }}, c[0])));
  draw();
  return el('div', {class: 'scroll'}, el('table', {class: cls}, el('thead', null, head), body));
}
function counts(l) {
  const n = l.counts;
  return [el('div', {class: 'nums'}, num(l.total, 'rows added'), num(l.reviewed, 'reviewed'),
    num(n.PURSUE || 0, 'PURSUE', 'PURSUE'), num(n.HOLD || 0, 'HOLD', 'HOLD'), num(n.REJECT || 0, 'REJECT', 'REJECT'),
    num(l.waiting, 'waiting for review')),
  el('div', {class: 'bar'}, ['PURSUE', 'HOLD', 'REJECT'].map(v => {
    const i = el('i', {class: v}); i.style.width = (100 * (n[v] || 0) / Math.max(1, l.reviewed)) + '%'; return i;
  }))];
}
function laneSection(l, d) {
  const s = el('section', {class: 'card', id: 'lane-' + l.id}, el('h2', null, el('a', {href: l.url}, l.title)));
  if (l.error) { s.append(el('p', null, l.error)); return s; }
  const last = l.commits[0];
  if (last) s.append(el('div', {class: 'mut'}, 'Last update ' + ago(last.at) + ': '), el('a', {href: last.url}, last.msg));
  if (l.kind === 'render') {
    s.append(el('div', {class: 'nums'}, num(l.published, 'on published list'), num(l.built, 'cuts built')),
      el('details', null, el('summary', null, 'Recently published'), table([
        ['Date', r => r.date || ''], ['Video', r => el('a', {href: r.url}, r.title || ''), null, 'wide']], l.recent)));
  } else {
    s.append(...counts(l), spark(l.days));
    const mine = d.changes.filter(c => c.lane === l.title && Date.now() - new Date(c.at) < 48 * 3600e3).reverse().slice(0, 60);
    if (mine.length) s.append(el('details', {open: ''}, el('summary', null, 'New in the last 48 hours (' + mine.length + (mine.length === 60 ? '+' : '') + ')'), table([
      ['Seen', r => when(r.at)], ['What', r => r.what], ['Company', r => r.company, null, 'wide'],
      ['Verdict', r => el('b', {class: r.verdict}, r.verdict || 'waiting')]], mine, 'stack')));
    s.append(el('details', {open: ''}, el('summary', null, 'Latest review verdicts'), table([
      ['Company', r => el('div', null, r.company, el('div', {class: 'mut'}, r.domain + ' · ' + r.date))],
      ['Verdict', r => el('b', {class: r.verdict}, r.verdict)],
      ['Why', r => el('div', null, r.reason, r.next ? el('div', {class: 'mut'}, 'Next: ' + r.next) : null), null, 'wide']], l.latest, 'stack')));
    if (l.feedback) s.append(el('details', null, el('summary', null, 'Reviewer feedback to the sourcer'), el('pre', null, l.feedback)));
    if (l.status) s.append(el('details', null, el('summary', null, 'Sourcer status note'), el('pre', null, l.status)));
  }
  s.append(el('details', null, el('summary', null, 'Latest commits'), table([
    ['When', r => when(r.at)], ['Change', r => el('a', {href: r.url}, r.msg), null, 'wide']], l.commits, 'stack')));
  return s;
}
function summaryCard(l) {
  const c = el('a', {class: 'card', href: '#lane-' + l.id}, el('b', null, l.title));
  if (l.error) { c.append(el('div', null, l.error)); return c; }
  if (l.commits[0]) c.append(el('div', {class: 'mut'}, 'Updated ' + ago(l.commits[0].at)));
  if (l.kind === 'render') c.append(el('div', {class: 'nums'}, num(l.published, 'published'), num(l.built, 'built')));
  else c.append(...counts(l));
  return c;
}
function render(d) {
  const app = $('#app');
  const stale = Date.now() - new Date(d.at) > 4 * 3600e3;
  app.replaceChildren(
    el('h1', null, 'Agent progress'),
    el('div', {class: stale ? 'HOLD' : 'mut'}, 'Data from ' + when(d.at) + ' (' + ago(d.at) + '). Refreshes about hourly.'),
    el('nav', null, d.lanes.map(l => el('a', {href: '#lane-' + l.id}, l.title)), el('a', {href: '#repos'}, 'All repos')),
    el('div', {class: 'grid'}, d.lanes.map(summaryCard)),
    ...d.lanes.map(l => laneSection(l, d)));
  const search = el('input', {type: 'search', placeholder: 'Filter repos'}), list = el('div');
  const saved = r => Object.values(d.traffic[r.name] || {}).reduce((a, x) => a + (x.views || 0), 0);
  const draw = () => list.replaceChildren(table([
    ['Repo', r => el('div', null, el('a', {href: r.url}, r.name), el('div', {class: 'mut'}, r.msg || '')), r => r.name, 'wide'],
    ['Last push', r => r.pushed ? ago(r.pushed) : '', r => r.pushed || ''],
    ['Commits 24h', r => String(r.day), r => r.day], ['7d', r => String(r.week), r => r.week],
    ['Issues', r => String(r.issues), r => r.issues], ['PRs', r => String(r.prs), r => r.prs],
    ['Stars / forks', r => r.stars + ' / ' + r.forks, r => r.stars],
    ['Views 14d', r => r.views == null ? '?' : r.views + ' (' + r.views_unique + ')', r => r.views || 0],
    ['Clones 14d', r => r.clones == null ? '?' : r.clones + ' (' + r.clones_unique + ')', r => r.clones || 0],
    ['Views saved', r => String(saved(r)), saved],
    ['Last Action', r => r.run ? el('a', {href: r.run.url}, r.run.result) : '', r => r.run ? r.run.result : '']],
    d.repos.filter(r => r.name.toLowerCase().includes(search.value.toLowerCase()))));
  search.addEventListener('input', draw);
  draw();
  app.append(el('section', {class: 'card', id: 'repos'}, el('h2', null, 'All private repos (' + d.repos.length + ')'), search, list,
    el('p', {class: 'mut'}, 'Traffic shows total (unique). Clones include automated checkouts. "Views saved" adds up daily views kept since tracking began.')));
  $('#lock').hidden = true; app.hidden = false;
}
async function tryOpen(pw, keep) {
  $('#msg').textContent = 'Opening...';
  try {
    const d = await open_(pw);
    if (keep) localStorage.setItem(STORE, pw);
    render(d); $('#msg').textContent = '';
  } catch (e) {
    if (e.name === 'OperationError') { localStorage.removeItem(STORE); $('#msg').textContent = 'Wrong password.'; }
    else $('#msg').textContent = 'Could not load the data. Try again in a few minutes.';
  }
}
$('#lock').addEventListener('submit', e => { e.preventDefault(); tryOpen($('#pw').value.trim(), $('#keep').checked); });
if (localStorage.getItem(STORE)) tryOpen(localStorage.getItem(STORE), false);
