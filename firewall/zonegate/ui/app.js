/* Firewall web interface.  Plain JavaScript, no dependencies.
 * Every edit changes the draft configuration on the server; nothing reaches
 * the firewall until the administrator applies it. */
'use strict';

const S = { csrf: '', user: '', status: {}, cand: null, running: null, counters: {}, ifaces: [], timer: null };
const $ = (sel, el = document) => el.querySelector(sel);

/* Colours: a choice of this browser, kept in it, not part of the firewall's configuration. */
const THEMES = [['indigo', 'Indigo'], ['ocean', 'Ocean'], ['emerald', 'Emerald'], ['sunset', 'Sunset'], ['violet', 'Violet'], ['plain', 'Plain']];
const MODES = [['auto', 'Same as this device'], ['light', 'Light'], ['dark', 'Dark']];
const look = {
  get(key, allowed) {
    let v = '';
    try { v = localStorage.getItem('zg-' + key) || ''; } catch (e) { /* storage switched off: use the defaults */ }
    return allowed.some(a => a[0] === v) ? v : allowed[0][0];
  },
  set(key, value) {
    try { localStorage.setItem('zg-' + key, value); } catch (e) { /* lasts until the page is closed */ }
    look.apply(key === 'theme' ? value : null, key === 'mode' ? value : null);
  },
  apply(theme, mode) {
    const root = document.documentElement;
    root.dataset.theme = theme || root.dataset.theme || look.get('theme', THEMES);
    root.dataset.mode = mode || root.dataset.mode || look.get('mode', MODES);
  },
};
look.apply();

function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === false || v == null) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k in el && k !== 'list') el[k] = v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const kid of kids.flat(Infinity)) {
    if (kid == null || kid === false) continue;
    el.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
  }
  return el;
}

// Replace an element's children. Unlike the browser's own replaceChildren,
// this skips null and false instead of printing them as text.
function fill(el, ...kids) {
  el.replaceChildren(...kids.flat(Infinity).filter(k => k != null && k !== false));
}

async function api(method, path, body) {
  const opts = { method, headers: { 'X-ZG-CSRF': S.csrf }, credentials: 'same-origin' };
  if (body !== undefined) {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  let res;
  try {
    res = await fetch('/api/' + path, opts);
  } catch (e) {
    throw new Error('The firewall did not answer. Check your connection to the management address.');
  }
  let data = {};
  try { data = await res.json(); } catch (e) { /* empty body */ }
  if (res.status === 401 && path !== 'login') { showLogin(); throw new Error('Signed out'); }
  if (!res.ok) {
    const err = new Error(data.error || ('Request failed (' + res.status + ')'));
    err.errors = data.errors || [];
    err.data = data;
    throw err;
  }
  return data;
}

function toast(msg, bad) {
  const el = $('#toast');
  el.textContent = msg;
  el.className = 'toast' + (bad ? ' bad' : '');
  clearTimeout(toast.t);
  toast.t = setTimeout(() => el.classList.add('hidden'), bad ? 6000 : 2500);
}
const fail = e => { if (e.message !== 'Signed out') toast(e.message, true); };

/* ---------- session ---------- */
function showLogin() {
  clearInterval(S.timer);
  $('#app').classList.add('hidden');
  $('#login').classList.remove('hidden');
  $('#login-pass').value = '';
  $('#login-code').value = '';
  $('#login-code-row').classList.add('hidden');
  $('#login-pass').focus();
}

$('#login-form').addEventListener('submit', async ev => {
  ev.preventDefault();
  $('#login-error').textContent = '';
  try {
    const r = await api('POST', 'login', { username: $('#login-user').value.trim().toLowerCase(),
      password: $('#login-pass').value, code: $('#login-code').value });
    S.csrf = r.csrf; S.user = r.user; S.role = r.role;
    await start();
  } catch (e) {
    $('#login-error').textContent = e.message;
    if (e.data && e.data.need_code) { $('#login-code-row').classList.remove('hidden'); $('#login-code').focus(); }
  }
});
$('#logout').addEventListener('click', async () => { try { await api('POST', 'logout'); } catch (e) {} showLogin(); });
$('#nav-toggle').addEventListener('click', () => $('#nav').classList.toggle('open'));
window.addEventListener('hashchange', route);

async function brand() {
  try {
    const b = await (await fetch('/api/brand')).json();
    S.product = b.product;
    document.title = b.product + ' Firewall';
    document.querySelectorAll('.product-name').forEach(el => { el.textContent = b.product; });
  } catch (e) { /* keep the built-in name */ }
}

async function boot() {
  await brand();
  try {
    const r = await api('GET', 'session');
    S.csrf = r.csrf; S.user = r.user; S.role = r.role;
    await start();
  } catch (e) { showLogin(); }
}

async function start() {
  $('#login').classList.add('hidden');
  $('#app').classList.remove('hidden');
  await reload();
  clearInterval(S.timer);
  S.timer = setInterval(() => refreshStatus().catch(() => {}), 3000);
  route();
}

async function reload() {
  const [cand, running, ifs] = await Promise.all([
    api('GET', 'config?which=candidate'), api('GET', 'config?which=running'), api('GET', 'interfaces'),
  ]);
  S.cand = cand; S.running = running; S.ifaces = ifs.interfaces;
  await refreshStatus();
}

async function refreshStatus() {
  const before = S.status.provisional_seconds_left;
  S.status = await api('GET', 'status');
  $('#host').textContent = S.status.hostname;
  $('#mode-badge').classList.toggle('hidden', !S.status.dry_run);
  $('#role-badge').classList.toggle('hidden', S.role !== 'readonly');
  $('#pending').classList.toggle('hidden', !S.status.pending);
  const banner = $('#banner');
  const left = S.status.provisional_seconds_left;
  fill(banner);
  if (left != null) {
    banner.className = 'banner';
    banner.append(
      h('span', {}, 'The new rules are active on trial. They roll back in ' + left + ' s unless you confirm.'),
      h('button', { class: 'btn primary small', onclick: confirmCommit }, 'Keep changes'));
  } else if (S.status.last_error) {
    banner.className = 'banner bad';
    banner.append(h('span', {}, S.status.last_error));
  } else {
    banner.className = 'banner hidden';
  }
  if (before != null && left == null) { await reloadConfigs(); route(); }
}

async function reloadConfigs() {
  [S.cand, S.running] = await Promise.all([api('GET', 'config?which=candidate'), api('GET', 'config?which=running')]);
}

async function confirmCommit() {
  try { await api('POST', 'commit/confirm'); toast('Changes kept'); await reload(); route(); } catch (e) { fail(e); }
}

async function saveCand() {
  try {  // callers may await this to act after the save
    const r = await api('PUT', 'config/candidate', S.cand);
    S.cand = r.config;
    await refreshStatus();
  } catch (e) {
    fail(e);
    try { await reloadConfigs(); } catch (e2) { /* signed out */ }  // drop the edit the server refused
  }
  route();
}

/* ---------- small building blocks ---------- */
const chips = list => (list || []).map(v => h('span', { class: 'chip' }, v));
const actionBadge = a => h('span', { class: 'badge ' + a }, a);
const fmt = n => (n || 0).toLocaleString();

function pageHead(title, sub, ...buttons) {
  return h('div', { class: 'page-head' },
    h('div', { class: 'grow' }, h('h1', {}, title), sub && h('p', { class: 'muted' }, sub)),
    h('div', { class: 'row' }, buttons));
}

function table(cols, rows, empty) {
  if (!rows.length) return h('div', { class: 'empty' }, empty || 'Nothing here yet.');
  return h('div', { class: 'table-wrap' }, h('table', {},
    h('thead', {}, h('tr', {}, cols.map(c => h('th', {}, c)))),
    h('tbody', {}, rows)));
}

function issues(errors, warnings) {
  const items = [
    ...(errors || []).map(i => h('li', { class: 'err' }, h('b', {}, i.where + ': '), i.message)),
    ...(warnings || []).map(i => h('li', { class: 'wrn' }, h('b', {}, i.where + ': '), i.message)),
  ];
  return items.length ? h('ul', { class: 'issues' }, items) : null;
}

/* Token field: pick names from a list or type literals such as 10.0.0.0/24. */
function tokenField(values, options, placeholder) {
  const state = [...(values || [])];
  const listId = 'dl' + Math.random().toString(36).slice(2);
  const row = h('div', { class: 'row' });
  const input = h('input', { list: listId, placeholder: placeholder || 'type and press Enter' });
  const box = h('div', { class: 'tokens' }, row,
    h('datalist', { id: listId }, options.map(o => h('option', { value: o }))));
  const draw = () => {
    fill(row, 
      ...state.map((v, i) => h('span', { class: 'chip' }, v,
        h('button', { type: 'button', 'aria-label': 'Remove ' + v, onclick: () => { state.splice(i, 1); draw(); } }, '×'))),
      input);
  };
  const add = () => {
    for (const part of input.value.split(',')) {
      const v = part.trim();
      if (v && !state.includes(v)) {
        if (v === 'any') state.length = 0;
        else if (state.includes('any')) state.splice(state.indexOf('any'), 1);
        state.push(v);
      }
    }
    input.value = '';
    draw();
  };
  input.addEventListener('keydown', ev => {
    if (ev.key === 'Enter' || ev.key === ',') { ev.preventDefault(); add(); }
    else if (ev.key === 'Backspace' && !input.value && state.length) { state.pop(); draw(); }
  });
  input.addEventListener('change', add);
  input.addEventListener('blur', add);
  draw();
  box.getValue = () => { add(); return state.length ? [...state] : ['any']; };
  return box;
}

/* Generic edit dialog.  fields: [{key,label,type,options,hint,wide,placeholder}] */
function openForm(title, fields, values, onSave) {
  const dlg = $('#dialog');
  const controls = {};
  const grid = h('div', { class: 'form-grid' });
  for (const f of fields) {
    const val = values[f.key];
    let ctl;
    if (f.type === 'tokens') ctl = tokenField(val, f.options || [], f.placeholder);
    else if (f.type === 'select') {
      ctl = h('select', {}, f.options.map(o => h('option', { value: o.value ?? o, selected: (o.value ?? o) === val }, o.label ?? o)));
    } else if (f.type === 'check') ctl = h('input', { type: 'checkbox', checked: !!val });
    else if (f.type === 'lines') ctl = h('textarea', { value: (val || []).join('\n'), placeholder: f.placeholder || '', spellcheck: false });
    else ctl = h('input', { type: f.type || 'text', value: val ?? '', placeholder: f.placeholder || '' });
    controls[f.key] = ctl;
    const wrap = f.type === 'check'
      ? h('label', { class: 'check' + (f.wide ? ' wide' : '') }, ctl, f.label)
      : h('label', { class: f.wide ? 'wide' : '' }, f.label, ctl, f.hint && h('span', { class: 'hint' }, f.hint));
    grid.append(wrap);
  }
  const error = h('p', { class: 'error-text' });
  const form = h('form', { method: 'dialog' }, h('h2', {}, title), grid, error,
    h('div', { class: 'dialog-foot' },
      h('button', { class: 'btn', type: 'button', onclick: () => dlg.close() }, 'Cancel'),
      h('button', { class: 'btn primary', type: 'submit' }, 'Save')));
  form.addEventListener('submit', ev => {
    ev.preventDefault();
    const out = {};
    for (const f of fields) {
      const c = controls[f.key];
      out[f.key] = f.type === 'tokens' ? c.getValue() : f.type === 'check' ? c.checked
        : f.type === 'lines' ? c.value.split('\n').map(l => l.trim()).filter(Boolean) : c.value.trim();
    }
    const problem = onSave(out);
    if (problem) { error.textContent = problem; return; }
    dlg.close();
    saveCand();
  });
  fill(dlg, form);
  dlg.showModal();
}

const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,30}$/;
function nameProblem(list, name, original) {
  if (!NAME_RE.test(name) || name === 'any') return 'Name: 1-31 letters, digits, dot, dash or underscore.';
  if (name !== original && list.some(x => x.name === name)) return 'That name is already used.';
  return '';
}

/* Keep rules pointing at an object after it is renamed. */
function renameRefs(kind, from, to) {
  if (!from || from === to) return;
  const swap = arr => arr.map(v => (v === from ? to : v));
  const c = S.cand;
  if (kind === 'zone') {
    for (const r of [...c.security_rules, ...c.nat_rules]) { r.from = swap(r.from); r.to = swap(r.to); }
    c.system.mgmt.allow_zones = swap(c.system.mgmt.allow_zones);
  } else if (kind === 'address') {
    for (const r of [...c.security_rules, ...c.nat_rules]) { r.source = swap(r.source); r.destination = swap(r.destination); }
    for (const g of c.address_groups) g.members = swap(g.members);
    c.system.mgmt.allow_sources = swap(c.system.mgmt.allow_sources);
  } else if (kind === 'service') {
    for (const r of [...c.security_rules, ...c.nat_rules]) r.service = swap(r.service);
  } else if (kind === 'application') {
    for (const r of c.security_rules) r.applications = swap(r.applications);
    c.dns.filter.block_apps = swap(c.dns.filter.block_apps);
  } else if (kind === 'user') {
    for (const r of c.security_rules) r.users = swap(r.users);
  } else if (kind === 'schedule') {
    for (const r of c.security_rules) if (r.schedule === from) r.schedule = to;
  }
}

function upsert(list, original, item) {
  const i = original == null ? -1 : list.findIndex(x => x.name === original);
  if (i >= 0) list[i] = { ...list[i], ...item }; else list.push(item);
}
function removeItem(list, name) {
  if (!confirm('Delete "' + name + '"?')) return;
  list.splice(list.findIndex(x => x.name === name), 1);
  saveCand();
}
function move(list, i, delta) {
  const j = i + delta;
  if (j < 0 || j >= list.length) return;
  [list[i], list[j]] = [list[j], list[i]];
  saveCand();
}
const rowActions = (...btns) => h('td', { class: 'actions' }, h('div', { class: 'row' }, btns));
const sbtn = (label, onclick, cls) => h('button', { class: 'btn small ' + (cls || ''), onclick }, label);

const zoneNames = () => S.cand.zones.map(z => z.name);
// Interfaces on the machine plus those the draft is about to create.
const ifaceNames = () => [...new Set([...S.ifaces.map(i => i.name), ...S.cand.network.interfaces.map(e => e.name)])];
const addrNames = () => [...S.cand.addresses, ...S.cand.address_groups].map(a => a.name);
const svcNames = () => S.cand.services.map(s => s.name);
const appNames = () => S.cand.applications.map(a => a.name);
const peopleNames = () => [...new Set([...S.cand.users.map(u => u.name), ...S.cand.users.flatMap(u => u.groups)])];
const noAny = list => (list || []).filter(v => v !== 'any');
const bytes = n => { const u = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0; while (n >= 1024 && i < 4) { n /= 1024; i++; } return (i ? n.toFixed(1) : n) + ' ' + u[i]; };

/* ---------- pages ---------- */
const pages = {};

pages.dashboard = async main => {
  const c = S.running;
  let counters = {};
  try { counters = (await api('GET', 'counters')).counters; } catch (e) {}
  const zoneOf = {};
  for (const z of c.zones) for (const i of z.interfaces) zoneOf[i] = z.name;
  let health = null;
  try { health = await api('GET', 'health'); } catch (e) {}
  const pct = (a, b) => (b ? Math.round(100 * a / b) + '%' : '-');
  const span = s => (s >= 86400 ? Math.floor(s / 86400) + ' d ' : '') + Math.floor(s % 86400 / 3600) + ' h ' + Math.floor(s % 3600 / 60) + ' min';
  const top = Object.entries(counters).filter(([k]) => k.startsWith('rule:') || k.startsWith('sys:'))
    .sort((a, b) => b[1].packets - a[1].packets).slice(0, 8);
  main.append(
    pageHead('Dashboard', 'What this firewall is enforcing right now.'),
    c.zones.length ? null : h('div', { class: 'card' }, h('h2', {}, 'This firewall is not set up yet'),
      h('p', { class: 'muted' }, 'Right now it blocks everything passing through it. Quick setup builds a standard office rule set in one step.'),
      h('a', { class: 'btn primary', href: '#setup' }, 'Start quick setup')),
    h('div', { class: 'cards' },
      h('div', { class: 'stat' }, h('b', {}, S.status.dry_run ? 'Dry run' : 'Enforcing'), h('span', {}, 'Mode')),
      h('div', { class: 'stat' }, h('b', {}, c.zones.length), h('span', {}, 'Zones')),
      h('div', { class: 'stat' }, h('b', {}, c.security_rules.filter(r => r.enabled).length), h('span', {}, 'Active access rules')),
      h('div', { class: 'stat' }, h('b', {}, c.nat_rules.filter(r => r.enabled).length), h('span', {}, 'Active NAT rules'))),
    (S.status.errors.length || S.status.warnings.length) ? h('div', { class: 'card' },
      h('h2', {}, 'Draft configuration checks'), issues(S.status.errors, S.status.warnings)) : null,
    health ? h('div', { class: 'card' }, h('h2', {}, 'System health'),
      kv([['Running for', span(health.uptime)],
        ['Processor load', health.load.toFixed(2) + ' on ' + health.cpus + ' core' + (health.cpus > 1 ? 's' : '')],
        ['Memory', pct(health.memory_used, health.memory_total) + ' of ' + bytes(health.memory_total)],
        ['Storage', pct(health.disk_used, health.disk_total) + ' of ' + bytes(health.disk_total)],
        ['Open connections', fmt(health.connections) + (health.connections_max ? ' of ' + fmt(health.connections_max) + ' possible' : '')]]),
      health.interfaces.length ? table(['Interface', 'Zone', 'Link', 'Received', 'Sent'], health.interfaces.map(i => h('tr', {},
        h('td', { class: 'mono' }, i.name), h('td', {}, h('span', { class: 'chip' }, i.zone)),
        h('td', {}, h('span', { class: 'badge ' + (i.state === 'up' ? 'ok' : 'warn') }, i.state)),
        h('td', { class: 'num' }, bytes(i.rx_bytes)), h('td', { class: 'num' }, bytes(i.tx_bytes))))) : null) : null,
    h('div', { class: 'card' }, h('h2', {}, 'Interfaces'),
      table(['Interface', 'State', 'Addresses', 'Zone'], S.ifaces.map(i => h('tr', {},
        h('td', { class: 'mono' }, i.name), h('td', {}, i.state || '-'),
        h('td', { class: 'mono' }, i.addresses.join(', ') || '-'),
        h('td', {}, zoneOf[i.name] ? h('span', { class: 'chip' }, zoneOf[i.name]) : h('span', { class: 'muted' }, 'none (traffic blocked)')))),
      'No network interfaces found.')),
    h('div', { class: 'card' }, h('h2', {}, 'Busiest rules since changes were last applied'),
      table(['Rule', 'Packets', 'Bytes'], top.map(([k, v]) => h('tr', {},
        h('td', {}, k.replace(/^rule:/, '').replace(/^sys:/, 'built-in: ')),
        h('td', { class: 'num' }, fmt(v.packets)), h('td', { class: 'num' }, fmt(v.bytes)))),
      S.status.dry_run ? 'Counters are not available in dry-run mode.' : 'No traffic counted yet.')));
};

/* Quick setup: one form that builds a complete, sensible office policy. */
pages.setup = main => {
  const ifs = S.ifaces;
  if (ifs.length < 2) {
    main.append(pageHead('Quick setup', 'Build a working office firewall in one step.'),
      h('div', { class: 'card empty' }, 'Quick setup needs two network interfaces: one to the internet and one to the office. This machine has ' + ifs.length + '.'));
    return;
  }
  const label = i => i.name + (i.addresses.length ? ' (' + i.addresses.join(', ') + ')' : ' (no address)');
  const wan = h('select', {}, ifs.map(i => h('option', { value: i.name }, label(i))));
  const lan = h('select', {}, ifs.map((i, n) => h('option', { value: i.name, selected: n === 1 }, label(i))));
  const dhcp = h('input', { type: 'checkbox', checked: true });
  const dns = h('input', { type: 'checkbox', checked: true });
  const lock = h('input', { type: 'checkbox', checked: true });
  const note = h('p', { class: 'error-text' });
  const build = () => {
    note.textContent = '';
    if (wan.value === lan.value) { note.textContent = 'Choose two different interfaces.'; return; }
    const lanIf = ifs.find(i => i.name === lan.value);
    const m = lanIf.addresses.length && lanIf.addresses[0].match(/^(\d+\.\d+\.\d+)\.(\d+)\/(\d+)$/);
    if (dhcp.checked && !(m && Number(m[3]) <= 24)) {
      note.textContent = 'To hand out addresses, the office interface first needs an address with a /24 or larger network, for example 192.168.10.1/24.';
      return;
    }
    if (S.cand.zones.length && !confirm('This replaces the zones, rules and services in your draft configuration. Continue?')) return;
    const c = S.cand;
    c.zones = [{ name: 'outside', interfaces: [wan.value], description: 'Internet' },
               { name: 'inside', interfaces: [lan.value], description: 'Office network' }];
    c.security_rules = [{ name: 'office-to-internet', from: ['inside'], to: ['outside'], source: ['any'], destination: ['any'],
      service: ['any'], action: 'allow', log: true, enabled: true, description: 'Office devices may reach the internet' }];
    c.nat_rules = [{ name: 'internet', type: 'source', from: ['inside'], to: ['outside'], source: ['any'], destination: ['any'],
      service: ['any'], translation: { mode: 'interface', address: '', port: null }, enabled: true, description: 'Hide office addresses behind the firewall' }];
    c.dhcp = dhcp.checked ? [{ interface: lan.value, enabled: true, start: m[1] + '.100', end: m[1] + '.199', lease_hours: 12,
      gateway: '', dns: [], domain: '', reservations: [] }] : [];
    c.dns.enabled = dns.checked;
    c.dns.zones = dns.checked ? ['inside'] : [];
    if (lock.checked) c.system.mgmt.allow_zones = ['inside'];
    saveCand().then(() => { toast('Configuration built. Review it, then apply it.'); location.hash = '#commit'; });
  };
  const check = (el, text) => h('label', { class: 'check wide' }, el, text);
  main.append(
    pageHead('Quick setup', 'Build a working office firewall in one step. You can change everything afterwards.'),
    h('div', { class: 'card' },
      h('div', { class: 'form-grid' },
        h('label', {}, 'Interface connected to the internet', wan), h('label', {}, 'Interface connected to the office network', lan),
        check(dhcp, 'Hand out addresses to office devices (DHCP)'),
        check(dns, 'Resolve names for office devices (DNS), ready for the web filter'),
        check(lock, 'Only allow this management page from the office network')),
      note,
      h('p', { class: 'muted' }, 'This creates two zones (inside and outside), lets the office reach the internet, hides office addresses behind the firewall, and blocks everything coming in from the internet. Nothing changes until you apply it.'),
      h('button', { class: 'btn primary', onclick: build }, 'Build configuration')));
};

pages.zones = main => {
  const list = S.cand.zones;
  const edit = z => openForm(z ? 'Edit zone' : 'New zone', [
    { key: 'name', label: 'Name' },
    { key: 'description', label: 'Description' },
    { key: 'interfaces', label: 'Interfaces', type: 'tokens', wide: true, options: ifaceNames(),
      hint: 'Each interface belongs to one zone. Interfaces in no zone pass no traffic.' },
  ], z ? { ...z } : { name: '', description: '', interfaces: [] }, v => {
    const p = nameProblem(list, v.name, z && z.name);
    if (p) return p;
    if (v.interfaces.length === 1 && v.interfaces[0] === 'any') v.interfaces = [];
    renameRefs('zone', z && z.name, v.name);
    upsert(list, z && z.name, v);
  });
  main.append(
    pageHead('Zones', 'A zone groups interfaces that share a trust level. Rules are written between zones.',
      h('button', { class: 'btn primary', onclick: () => edit(null) }, 'Add zone')),
    h('div', { class: 'card' }, table(['Name', 'Interfaces', 'Description', ''], list.map(z => h('tr', {},
      h('td', {}, h('b', {}, z.name)), h('td', {}, z.interfaces.length ? chips(z.interfaces) : h('span', { class: 'muted' }, 'none')),
      h('td', {}, z.description),
      rowActions(sbtn('Edit', () => edit(z)), sbtn('Delete', () => removeItem(list, z.name), 'danger')))),
    'No zones yet. Add one for each side of the firewall, for example inside and outside.')));
};

/* ---------- network: interfaces and routes ---------- */
const NET_MODES = [
  { value: 'static', label: 'Fixed address' },
  { value: 'dhcp', label: 'Automatic (DHCP), from your provider or another router' },
  { value: 'none', label: 'No address (only carries VLANs or a PPPoE connection)' },
];
const NET_KINDS = { ethernet: 'Port', vlan: 'VLAN', pppoe: 'PPPoE' };
const emptyNet = { interfaces: [], routes: [], route_errors: {}, dns: [], os_manager: '', tools: {} };

pages.interfaces = async main => {
  const net = S.cand.network;
  let st = emptyNet;
  try { st = await api('GET', 'network?which=candidate'); } catch (e) { /* the table shows the draft only */ }
  const cfgOf = name => net.interfaces.find(e => e.name === name);
  const zoneOf = name => (S.cand.zones.find(z => z.interfaces.includes(name)) || {}).name || '';
  const setZone = (name, zone) => {
    S.cand.zones.forEach(z => { z.interfaces = z.interfaces.filter(i => i !== name); });
    const target = S.cand.zones.find(z => z.name === zone);
    if (target) target.interfaces.push(name);
  };
  const zoneField = { key: 'zone', label: 'Zone', type: 'select', options: [{ value: '', label: '(none yet)' }, ...zoneNames()],
    hint: 'Rules are written between zones. An interface in no zone passes no traffic.' };
  const live = name => st.interfaces.find(i => i.name === name) || {};
  const applied = name => S.running.network.interfaces.some(e => e.name === name);
  const put = entry => { const i = net.interfaces.findIndex(e => e.name === entry.name); if (i >= 0) net.interfaces[i] = entry; else net.interfaces.push(entry); };
  const number = (text, fallback) => (String(text).trim() === '' ? fallback : Number(text));

  // A port or a VLAN: where its address comes from.
  const editLink = (entry, link) => {
    const isNew = !entry;
    const vlan = entry ? entry.type === 'vlan' : !link;
    const ports = net.interfaces.filter(e => e.type === 'ethernet').map(e => e.name);
    const defaultGw = link ? ((st.routes.find(r => r.destination === '0.0.0.0/0' && r.interface === link.name && !link.dynamic) || {}).gateway || '') : '';
    const start = entry ? { ...entry, zone: zoneOf(entry.name), mtu: entry.mtu || '' }
      : vlan ? { name: '', parent: ports[0] || '', vlan: '', mode: 'static', addresses: [], gateway: '', default_route: false, metric: 0, mtu: '', zone: '', description: '' }
        : { name: link.name, mode: link.dynamic ? 'dhcp' : 'static', addresses: link.dynamic ? [] : link.addresses, gateway: defaultGw,
          default_route: !!link.dynamic, metric: 0, mtu: '', zone: zoneOf(link.name), description: '' };
    openForm(isNew ? (vlan ? 'New VLAN' : 'Configure port ' + link.name) : 'Edit ' + entry.name, [
      ...(vlan && isNew ? [
        { key: 'parent', label: 'On port', type: 'select', options: ports },
        { key: 'vlan', label: 'VLAN number (1-4094)', type: 'number' },
        { key: 'name', label: 'Interface name', placeholder: 'empty = port.number, for example ' + (ports[0] || 'eth0') + '.20' },
      ] : []),
      { key: 'mode', label: 'Address', type: 'select', options: NET_MODES, wide: true },
      { key: 'addresses', label: 'Fixed addresses, one per line, with the network size', type: 'lines', placeholder: '192.168.1.1/24' },
      { key: 'gateway', label: 'Gateway to the internet (fixed address only)', placeholder: 'empty on office networks',
        hint: 'Fill this in only on the interface that leads to the internet.' },
      { key: 'default_route', label: 'Send internet traffic through this connection (automatic address only)', type: 'check', wide: true },
      zoneField,
      { key: 'description', label: 'Description' },
      { key: 'metric', label: 'Priority among internet connections', type: 'number', hint: 'The lowest number is used first. Leave 0 with a single connection.' },
      { key: 'mtu', label: 'Largest packet size (MTU)', type: 'number', placeholder: 'empty = leave as it is' },
    ], start, v => {
      const name = isNew && vlan ? (v.name || v.parent + '.' + v.vlan) : start.name;
      if (isNew && vlan) {
        if (!v.parent) return 'Configure the port first: a VLAN sits on a port this page manages.';
        if (cfgOf(name) || st.interfaces.some(i => i.name === name)) return 'An interface called ' + name + ' already exists.';
        if (name.length > 15) return 'The interface name is limited to 15 characters. Enter a shorter one.';
      }
      if (v.mode === 'static' && !v.addresses.length) return 'Enter at least one address, for example 192.168.1.1/24.';
      put({ name, type: vlan ? 'vlan' : 'ethernet', enabled: true, parent: vlan ? (entry ? entry.parent : v.parent) : '',
        vlan: vlan ? Number(entry ? entry.vlan : v.vlan) : 0, mode: v.mode, addresses: v.addresses, gateway: v.gateway,
        default_route: v.default_route, metric: number(v.metric, 0), mtu: number(v.mtu, 0), username: '', description: v.description });
      setZone(name, v.zone);
    });
  };

  // An internet connection that signs in with a user name and password.
  const editPppoe = entry => {
    const parents = net.interfaces.filter(e => e.type !== 'pppoe').map(e => e.name);
    const start = entry ? { ...entry, password: '', zone: zoneOf(entry.name), mtu: entry.mtu || '' }
      : { name: 'internet', parent: parents[0] || '', username: '', password: '', default_route: true, metric: 0, mtu: '', zone: '', description: '' };
    openForm(entry ? 'Edit ' + entry.name : 'New PPPoE connection', [
      ...(entry ? [] : [{ key: 'name', label: 'Connection name', hint: 'Used as the interface name in zones.' },
        { key: 'parent', label: 'On port or VLAN', type: 'select', options: parents }]),
      { key: 'username', label: 'User name from your provider' },
      { key: 'password', label: 'Password', type: 'password', placeholder: entry ? 'empty = keep the saved password' : '' },
      { key: 'default_route', label: 'Send internet traffic through this connection', type: 'check', wide: true },
      zoneField,
      { key: 'description', label: 'Description' },
      { key: 'metric', label: 'Priority among internet connections', type: 'number', hint: 'The lowest number is used first.' },
      { key: 'mtu', label: 'Largest packet size (MTU)', type: 'number', placeholder: 'empty = 1492, the usual PPPoE size' },
    ], start, v => {
      const name = entry ? entry.name : v.name;
      if (!entry) {
        if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$/.test(name)) return 'The name can have up to 15 letters, digits, dots, dashes or underscores.';
        if (cfgOf(name) || st.interfaces.some(i => i.name === name)) return 'An interface called ' + name + ' already exists.';
        if (!v.parent) return 'Configure the port first: the connection runs over a port this page manages.';
        if (!v.password) return 'Enter the password from your provider.';
      }
      if (!v.username) return 'Enter the user name from your provider.';
      if (v.password) api('POST', 'network/password', { name, password: v.password }).catch(fail);
      put({ name, type: 'pppoe', enabled: true, parent: entry ? entry.parent : v.parent, vlan: 0, mode: 'none', addresses: [], gateway: '',
        default_route: v.default_route, metric: number(v.metric, 0), mtu: number(v.mtu, 0), username: v.username, description: v.description });
      setZone(name, v.zone);
    });
  };

  const release = entry => {
    const users = net.interfaces.filter(e => e.parent === entry.name).map(e => e.name);
    if (users.length) { toast('Remove ' + users.join(', ') + ' first: it runs over this interface.', true); return; }
    const what = entry.type === 'ethernet'
      ? 'Stop configuring ' + entry.name + ' here? The operating system takes it back; its current addresses stay until then.'
      : 'Delete ' + entry.name + '?';
    if (!confirm(what)) return;
    net.interfaces = net.interfaces.filter(e => e.name !== entry.name);
    S.cand.network = net;
    if (entry.type !== 'ethernet') setZone(entry.name, '');
    saveCand();
  };

  const describe = (entry, l) => {
    if (!entry) return l.addresses && l.addresses.length ? l.addresses.join(', ') : h('span', { class: 'muted' }, 'none');
    if (entry.type === 'pppoe') return l.lease ? l.lease.ip : h('span', { class: 'muted' }, 'from the provider');
    if (entry.mode === 'dhcp') return l.lease ? l.lease.ip + '/' + l.lease.prefix + ' (automatic)' : h('span', { class: 'muted' }, 'automatic');
    if (entry.mode === 'none') return h('span', { class: 'muted' }, 'none');
    return entry.addresses.join(', ');
  };
  const state = (entry, l) => {
    if (entry && !applied(entry.name)) return h('span', { class: 'badge info' }, 'Not applied yet');
    if (l.error) return [h('span', { class: 'badge bad' }, 'Problem'), ' ', h('span', { class: 'error-text' }, l.error)];
    if (l.present === false) return h('span', { class: 'badge bad' }, 'Missing');
    if (entry && entry.type === 'pppoe') return h('span', { class: 'badge ' + (l.lease ? 'ok' : 'info') }, l.lease ? 'Connected' : 'Connecting');
    if (entry && entry.mode === 'dhcp' && !l.lease) return h('span', { class: 'badge info' }, 'Waiting for an address');
    return h('span', { class: 'badge ' + (l.carrier ? 'ok' : 'warn') }, l.carrier ? 'Up' : 'No link');
  };

  const shown = st.interfaces.filter(i => ['ethernet', 'vlan', 'pppoe'].includes(i.kind) || cfgOf(i.name));
  for (const e of net.interfaces) if (!shown.some(i => i.name === e.name)) shown.push({ name: e.name, kind: e.type, present: false, addresses: [] });
  const order = { ethernet: 0, vlan: 1, pppoe: 2 };
  shown.sort((a, b) => (order[a.kind] ?? 3) - (order[b.kind] ?? 3) || a.name.localeCompare(b.name));
  const hasPorts = net.interfaces.some(e => e.type === 'ethernet');

  main.append(
    pageHead('Interfaces', 'Addresses of the network ports, VLANs, and how the firewall connects to the internet.',
      h('button', { class: 'btn', disabled: !hasPorts, title: hasPorts ? '' : 'Configure a port here first', onclick: () => editLink(null, null) }, 'Add VLAN'),
      h('button', { class: 'btn', disabled: !hasPorts, title: hasPorts ? '' : 'Configure a port here first', onclick: () => editPppoe(null) }, 'Add PPPoE connection')),
    h('div', { class: 'card' },
      h('p', { class: 'muted' }, 'A change to the port you are connected through can cut you off. Apply on trial, which is the default: ' +
        'if you cannot reach the firewall afterwards, the previous settings return by themselves.'),
      st.tools.dhcp === false || st.tools.pppoe === false ? h('p', { class: 'error-text' },
        'Not installed on this machine: ' + [st.tools.dhcp === false ? 'automatic addresses (package udhcpc)' : '', st.tools.pppoe === false ? 'PPPoE (package ppp)' : ''].filter(Boolean).join(', ') +
        '. Run the installer again to add them.') : null),
    h('div', { class: 'card' }, table(['Interface', 'Type', 'Zone', 'Address', 'State', 'Configured by', ''], shown.map(l => {
      const entry = cfgOf(l.name);
      return h('tr', {},
        h('td', {}, h('b', {}, l.name), entry && entry.description ? h('div', { class: 'muted' }, entry.description) : (l.mac ? h('div', { class: 'muted mono' }, l.mac) : null)),
        h('td', {}, (NET_KINDS[entry ? entry.type : l.kind] || l.kind) + (entry && entry.type === 'vlan' ? ' ' + entry.vlan + ' on ' + entry.parent : entry && entry.type === 'pppoe' ? ' on ' + entry.parent : '')),
        h('td', {}, zoneOf(l.name) ? chips([zoneOf(l.name)]) : h('span', { class: 'muted' }, 'none')),
        h('td', { class: 'mono' }, describe(entry, l)),
        h('td', {}, state(entry, l)),
        h('td', {}, entry ? h('span', { class: 'badge ok' }, 'Firewall') : h('span', { class: 'badge' }, st.os_manager || 'Operating system')),
        entry ? rowActions(sbtn('Edit', () => (entry.type === 'pppoe' ? editPppoe(entry) : editLink(entry, l))),
          sbtn(entry.type === 'ethernet' ? 'Hand back' : 'Delete', () => release(entry), 'danger'))
          : rowActions(l.kind === 'ethernet' ? sbtn('Configure here', () => editLink(null, l)) : null));
    }), 'No network ports were found on this machine.')),
    st.dns && st.dns.length ? h('div', { class: 'card' }, h('h2', {}, 'DNS servers the firewall itself uses'),
      h('p', { class: 'mono' }, st.dns.join(', ')),
      h('p', { class: 'muted' }, 'Taken from the internet connection. Devices on your networks use the servers set under DNS & web filter.')) : null);
};

pages.routes = async main => {
  const net = S.cand.network;
  let st = emptyNet;
  try { st = await api('GET', 'network?which=candidate'); } catch (e) { /* draft only */ }
  const edit = r => openForm(r ? 'Edit route' : 'New route', [
    { key: 'destination', label: 'Network to reach', placeholder: '10.20.0.0/16' },
    { key: 'gateway', label: 'Through this gateway', placeholder: '192.168.1.254', hint: 'The router on one of your networks that leads there.' },
    { key: 'interface', label: 'Interface', type: 'select', options: [{ value: '', label: '(automatic)' }, ...ifaceNames()] },
    { key: 'metric', label: 'Metric', type: 'number', hint: 'Only matters with two routes to the same network; the lower number wins.' },
    { key: 'description', label: 'Description', wide: true },
    { key: 'enabled', label: 'Enabled', type: 'check' },
  ], r ? { ...r } : { destination: '', gateway: '', interface: '', metric: 0, description: '', enabled: true }, v => {
    if (!/^\d+\.\d+\.\d+\.\d+\/\d+$/.test(v.destination)) return 'Enter the network with its size, for example 10.20.0.0/16.';
    if (!v.gateway && !v.interface) return 'Enter the gateway address.';
    const item = { ...v, metric: Number(v.metric) || 0 };
    const i = r ? net.routes.indexOf(r) : -1;
    if (i >= 0) net.routes[i] = item; else net.routes.push(item);
  });
  const sourceName = r => (r.ours ? 'Firewall' : r.source === 'kernel' ? 'Connected network' : 'Operating system');
  main.append(
    pageHead('Routes', 'Networks that lie behind another router. The route to the internet comes from the internet-facing interface.',
      h('button', { class: 'btn primary', onclick: () => edit(null) }, 'Add route')),
    h('div', { class: 'card' }, table(['Network', 'Gateway', 'Interface', 'Metric', 'Description', 'Status', ''], net.routes.map(r => {
      const problem = st.route_errors[r.destination + ' ' + r.metric];
      return h('tr', { class: r.enabled ? '' : 'off' },
        h('td', { class: 'mono' }, r.destination), h('td', { class: 'mono' }, r.gateway || '-'), h('td', { class: 'mono' }, r.interface || 'automatic'),
        h('td', { class: 'num' }, r.metric), h('td', {}, r.description),
        h('td', {}, !r.enabled ? onOff(false) : problem ? [h('span', { class: 'badge bad' }, 'Not in use'), ' ', h('span', { class: 'error-text' }, problem)] : onOff(true)),
        rowActions(sbtn('Edit', () => edit(r)), sbtn('Delete', () => { if (confirm('Delete this route?')) { net.routes.splice(net.routes.indexOf(r), 1); saveCand(); } }, 'danger')));
    }), 'No extra routes. You only need one when a network sits behind another router.')),
    h('div', { class: 'card' }, h('h2', {}, 'Routes in use right now'),
      table(['Network', 'Gateway', 'Interface', 'Metric', 'From'], st.routes.map(r => h('tr', {},
        h('td', { class: 'mono' }, r.destination === '0.0.0.0/0' ? 'everything else (internet)' : r.destination),
        h('td', { class: 'mono' }, r.gateway || 'directly connected'), h('td', { class: 'mono' }, r.interface),
        h('td', { class: 'num' }, r.metric), h('td', {}, sourceName(r)))),
      'The routing table could not be read.')));
};

pages.addresses = main => {
  const objs = S.cand.addresses, groups = S.cand.address_groups;
  const all = () => [...objs, ...groups];
  const editObj = a => openForm(a ? 'Edit address' : 'New address', [
    { key: 'name', label: 'Name' },
    { key: 'value', label: 'Value', placeholder: '10.1.0.10, 10.1.0.0/24 or 10.1.0.5-10.1.0.9' },
    { key: 'description', label: 'Description', wide: true },
  ], a ? { ...a } : { name: '', value: '', description: '' }, v => {
    const p = nameProblem(all(), v.name, a && a.name);
    if (p) return p;
    if (!v.value) return 'Enter an IP address, network or range.';
    renameRefs('address', a && a.name, v.name);
    upsert(objs, a && a.name, v);
  });
  const editGroup = g => openForm(g ? 'Edit address group' : 'New address group', [
    { key: 'name', label: 'Name' },
    { key: 'description', label: 'Description' },
    { key: 'members', label: 'Members', type: 'tokens', wide: true, options: addrNames().filter(n => !g || n !== g.name) },
  ], g ? { ...g } : { name: '', description: '', members: [] }, v => {
    const p = nameProblem(all(), v.name, g && g.name);
    if (p) return p;
    if (v.members.includes('any')) return 'Add at least one member.';
    renameRefs('address', g && g.name, v.name);
    upsert(groups, g && g.name, v);
  });
  main.append(
    pageHead('Addresses', 'Named hosts, networks and ranges that rules can refer to.',
      h('button', { class: 'btn primary', onclick: () => editObj(null) }, 'Add address'),
      h('button', { class: 'btn', onclick: () => editGroup(null) }, 'Add group')),
    h('div', { class: 'card' }, h('h2', {}, 'Addresses'), table(['Name', 'Value', 'Description', ''], objs.map(a => h('tr', {},
      h('td', {}, h('b', {}, a.name)), h('td', { class: 'mono' }, a.value), h('td', {}, a.description),
      rowActions(sbtn('Edit', () => editObj(a)), sbtn('Delete', () => removeItem(objs, a.name), 'danger')))))),
    h('div', { class: 'card' }, h('h2', {}, 'Address groups'), table(['Name', 'Members', 'Description', ''], groups.map(g => h('tr', {},
      h('td', {}, h('b', {}, g.name)), h('td', {}, chips(g.members)), h('td', {}, g.description),
      rowActions(sbtn('Edit', () => editGroup(g)), sbtn('Delete', () => removeItem(groups, g.name), 'danger')))))));
};

pages.services = main => {
  const list = S.cand.services;
  const edit = s => openForm(s ? 'Edit service' : 'New service', [
    { key: 'name', label: 'Name' },
    { key: 'protocol', label: 'Protocol', type: 'select', options: ['tcp', 'udp', 'icmp'] },
    { key: 'ports', label: 'Destination ports', placeholder: '443 or 80,443 or 8000-8100', hint: 'Leave empty for all ports. Not used for ICMP.' },
    { key: 'description', label: 'Description' },
  ], s ? { ...s } : { name: '', protocol: 'tcp', ports: '', description: '' }, v => {
    const p = nameProblem(list, v.name, s && s.name);
    if (p) return p;
    renameRefs('service', s && s.name, v.name);
    upsert(list, s && s.name, v);
  });
  main.append(
    pageHead('Services', 'Named protocol and port combinations.',
      h('button', { class: 'btn primary', onclick: () => edit(null) }, 'Add service')),
    h('div', { class: 'card' }, table(['Name', 'Protocol', 'Ports', 'Description', ''], list.map(s => h('tr', {},
      h('td', {}, h('b', {}, s.name)), h('td', {}, s.protocol), h('td', { class: 'mono' }, s.protocol === 'icmp' ? '-' : (s.ports || 'all')),
      h('td', {}, s.description),
      rowActions(sbtn('Edit', () => edit(s)), sbtn('Delete', () => removeItem(list, s.name), 'danger')))))));
};

pages.security = async main => {
  const list = S.cand.security_rules;
  let counters = {};
  try { counters = (await api('GET', 'counters')).counters; } catch (e) {}
  const edit = (r, clone) => openForm(r && !clone ? 'Edit access rule' : 'New access rule', [
    { key: 'name', label: 'Name' },
    { key: 'action', label: 'Action', type: 'select', options: [
      { value: 'allow', label: 'Allow' }, { value: 'deny', label: 'Deny (drop silently)' }, { value: 'reject', label: 'Reject (refuse immediately)' }] },
    { key: 'from', label: 'From zone', type: 'tokens', options: ['any', ...zoneNames()] },
    { key: 'to', label: 'To zone', type: 'tokens', options: ['any', ...zoneNames()] },
    { key: 'source', label: 'Source address', type: 'tokens', options: ['any', ...addrNames()], placeholder: 'object name or 10.0.0.0/24' },
    { key: 'destination', label: 'Destination address', type: 'tokens', options: ['any', ...addrNames()], placeholder: 'object name or 10.0.0.0/24',
      hint: 'For traffic using destination NAT, enter the real (translated) server address.' },
    { key: 'service', label: 'Service', type: 'tokens', wide: true, options: ['any', ...svcNames()], placeholder: 'service name or tcp/8443' },
    { key: 'users', label: 'Users or groups', type: 'tokens', options: ['any', ...peopleNames()], placeholder: 'any',
      hint: 'Only people identified by sign-in, VPN or a fixed address.' },
    { key: 'applications', label: 'Applications', type: 'tokens', options: ['any', ...appNames()], placeholder: 'any',
      hint: 'Matches the addresses an application was seen at. Needs the firewall to be the DNS server.' },
    { key: 'schedule', label: 'Active', type: 'select', options: [{ value: '', label: 'Always' }, ...S.cand.schedules.map(s => ({ value: s.name, label: 'During ' + s.name }))] },
    { key: 'expires', label: 'Stops working on', type: 'date', hint: 'Optional. For temporary access that should end by itself.' },
    { key: 'description', label: 'Description', wide: true },
    { key: 'log', label: 'Log connections that match', type: 'check' },
    { key: 'enabled', label: 'Enabled', type: 'check' },
  ], r ? { ...r, name: clone ? r.name + '-copy' : r.name }
       : { name: '', action: 'allow', from: ['any'], to: ['any'], source: ['any'], destination: ['any'], service: ['any'],
           users: ['any'], applications: ['any'], schedule: '', expires: '', description: '', log: true, enabled: true },
  v => {
    const original = r && !clone ? r.name : null;
    const p = nameProblem(list, v.name, original);
    if (p) return p;
    upsert(list, original, v);
  });
  const rows = list.map((r, i) => {
    const hit = counters['rule:' + r.name];
    return h('tr', { class: r.enabled ? '' : 'off' },
      h('td', { class: 'num' }, i + 1),
      h('td', {}, h('b', {}, r.name), r.description && h('div', { class: 'hint' }, r.description),
        (noAny(r.users).length || noAny(r.applications).length || r.schedule || r.expires) ? h('div', { class: 'hint' },
          [noAny(r.users).length && 'users: ' + r.users.join(', '), noAny(r.applications).length && 'apps: ' + r.applications.join(', '),
            r.schedule && 'during ' + r.schedule, r.expires && 'until ' + r.expires].filter(Boolean).join(' · ')) : null),
      h('td', {}, chips(r.from)), h('td', {}, chips(r.to)), h('td', {}, chips(r.source)),
      h('td', {}, chips(r.destination)), h('td', {}, chips(r.service)),
      h('td', {}, actionBadge(r.action), r.log ? h('div', { class: 'hint' }, 'logged') : null),
      h('td', { class: 'num' }, hit ? fmt(hit.packets) : '-'),
      rowActions(sbtn('↑', () => move(list, i, -1)), sbtn('↓', () => move(list, i, 1)),
        sbtn(r.enabled ? 'Disable' : 'Enable', () => { r.enabled = !r.enabled; saveCand(); }),
        sbtn('Edit', () => edit(r)), sbtn('Copy', () => edit(r, true)), sbtn('Delete', () => removeItem(list, r.name), 'danger')));
  });
  const sys = (name, from, to, action, key) => h('tr', { class: 'system' },
    h('td', {}), h('td', {}, name), h('td', {}, from), h('td', {}, to), h('td', {}, 'any'), h('td', {}, 'any'), h('td', {}, 'any'),
    h('td', {}, actionBadge(action)), h('td', { class: 'num' }, counters[key] ? fmt(counters[key].packets) : '-'), h('td', {}));
  rows.push(sys('same-zone-default', 'same zone', 'same zone', 'allow', 'sys:same-zone-default'),
            sys('cross-zone-default', 'any', 'any other zone', 'deny', 'sys:cross-zone-default'));
  main.append(
    pageHead('Access rules', 'Rules are checked from the top; the first match decides. Replies to allowed connections pass automatically.',
      h('button', { class: 'btn primary', onclick: () => edit(null) }, 'Add rule')),
    h('div', { class: 'card' }, table(['#', 'Name', 'From', 'To', 'Source', 'Destination', 'Service', 'Action', 'Hits', ''], rows)));
};

pages.nat = main => {
  const list = S.cand.nat_rules;
  const edit = r => {
    const flat = r ? { ...r, mode: r.translation.mode, address: r.translation.address, port: r.translation.port || '' }
      : { name: '', type: 'source', from: ['any'], to: ['any'], source: ['any'], destination: ['any'], service: ['any'],
          mode: 'interface', address: '', port: '', description: '', enabled: true };
    openForm(r ? 'Edit NAT rule' : 'New NAT rule', [
      { key: 'name', label: 'Name' },
      { key: 'type', label: 'Type', type: 'select', options: [
        { value: 'source', label: 'Source NAT (hide internal addresses)' }, { value: 'destination', label: 'Destination NAT (publish a server)' }] },
      { key: 'from', label: 'From zone', type: 'tokens', options: ['any', ...zoneNames()] },
      { key: 'to', label: 'To zone (source NAT only)', type: 'tokens', options: ['any', ...zoneNames()] },
      { key: 'source', label: 'Source address', type: 'tokens', options: ['any', ...addrNames()] },
      { key: 'destination', label: 'Original destination', type: 'tokens', options: ['any', ...addrNames()],
        hint: 'Destination NAT: the public address clients connect to.' },
      { key: 'service', label: 'Service', type: 'tokens', wide: true, options: ['any', ...svcNames()], placeholder: 'service name or tcp/8080' },
      { key: 'mode', label: 'Translation', type: 'select', options: [
        { value: 'interface', label: 'Egress interface address (source NAT)' }, { value: 'static', label: 'Fixed address' }, { value: 'none', label: 'No translation (exception)' }] },
      { key: 'address', label: 'Translated address', placeholder: 'e.g. 10.2.0.10' },
      { key: 'port', label: 'Translated port (destination NAT, optional)', placeholder: 'e.g. 80' },
      { key: 'description', label: 'Description' },
      { key: 'enabled', label: 'Enabled', type: 'check' },
    ], flat, v => {
      const p = nameProblem(list, v.name, r && r.name);
      if (p) return p;
      if (v.type === 'destination' && v.mode === 'interface') v.mode = 'static';
      const item = { name: v.name, type: v.type, from: v.from, to: v.to, source: v.source, destination: v.destination,
        service: v.service, description: v.description, enabled: v.enabled,
        translation: { mode: v.mode, address: v.address, port: v.port ? Number(v.port) : null } };
      upsert(list, r && r.name, item);
    });
  };
  const describe = r => {
    const t = r.translation;
    if (t.mode === 'none') return 'no translation';
    if (t.mode === 'interface') return 'egress interface address';
    return t.address + (t.port ? ':' + t.port : '');
  };
  main.append(
    pageHead('NAT rules', 'Address translation. Checked from the top; the first match decides.',
      h('button', { class: 'btn primary', onclick: () => edit(null) }, 'Add NAT rule')),
    h('div', { class: 'card' }, table(['#', 'Name', 'Type', 'From', 'To', 'Source', 'Destination', 'Service', 'Translate to', ''],
      list.map((r, i) => h('tr', { class: r.enabled ? '' : 'off' },
        h('td', { class: 'num' }, i + 1), h('td', {}, h('b', {}, r.name)),
        h('td', {}, h('span', { class: 'badge info' }, r.type)),
        h('td', {}, chips(r.from)), h('td', {}, r.type === 'source' ? chips(r.to) : '-'),
        h('td', {}, chips(r.source)), h('td', {}, chips(r.destination)), h('td', {}, chips(r.service)),
        h('td', { class: 'mono' }, describe(r)),
        rowActions(sbtn('↑', () => move(list, i, -1)), sbtn('↓', () => move(list, i, 1)),
          sbtn(r.enabled ? 'Disable' : 'Enable', () => { r.enabled = !r.enabled; saveCand(); }),
          sbtn('Edit', () => edit(r)), sbtn('Delete', () => removeItem(list, r.name), 'danger')))),
      'No NAT rules. Add a source NAT rule so internal networks can reach the internet.')));
};

/* ---------- network services ---------- */
const when = t => (t ? new Date(t * 1000).toLocaleString() : 'never');
const kv = pairs => h('dl', { class: 'kv' }, pairs.map(([k, v]) => [h('dt', {}, k), h('dd', {}, v)]));
const onOff = v => h('span', { class: 'badge ' + (v ? 'ok' : 'warn') }, v ? 'On' : 'Off');

async function feedCard(kind, title) {
  let data = { feeds: [], updating: false };
  try { data = await api('GET', 'feeds'); } catch (e) {}
  const rows = data.feeds.filter(f => f.kind === kind);
  const update = async () => { try { await api('POST', 'feeds/update'); toast('Downloading lists in the background...'); } catch (e) { fail(e); } };
  return h('div', { class: 'card' }, h('h2', {}, title),
    h('p', { class: 'muted' }, 'Lists in the live configuration. They are downloaded once a day; after you apply a change to the lists, the download follows within 15 minutes.'),
    table(['List', 'Entries', 'Last downloaded', 'Problem'], rows.map(f => h('tr', {},
      h('td', {}, h('b', {}, f.name), h('div', { class: 'hint' }, f.url)), h('td', { class: 'num' }, fmt(f.entries)),
      h('td', {}, when(f.updated)), h('td', { class: 'error-text' }, f.error))), 'No lists are active.'),
    h('p', {}), h('button', { class: 'btn', onclick: update, disabled: data.updating || !rows.length }, data.updating ? 'Downloading...' : 'Download now'));
}

/* Free lists that can be added with one click. */
async function catalogCard(kind, feeds, enable) {
  let catalog = [];
  try { catalog = (await api('GET', 'feeds/catalog')).catalog.filter(c => c.kind === kind); } catch (e) {}
  const add = c => { feeds.push({ name: c.name, url: c.url, enabled: true }); enable(); saveCand(); };
  return h('div', { class: 'card' }, h('h2', {}, 'Free lists'),
    h('p', { class: 'muted' }, 'Maintained by security researchers and updated on this firewall every day, at no cost. Adding one also switches this feature on. Apply changes to start using it.'),
    table(['Blocks', 'Published by', 'Licence', ''], catalog.map(c => h('tr', {},
      h('td', {}, h('b', {}, c.title)), h('td', {}, c.publisher),
      h('td', {}, h('span', { class: 'badge ' + (c.commercial === 'yes' ? 'ok' : 'warn') }, c.commercial === 'yes' ? 'OK to sell with' : 'Check terms'),
        h('div', { class: 'hint' }, c.terms)),
      rowActions(feeds.some(f => f.name === c.name || f.url === c.url) ? h('span', { class: 'muted' }, 'Added') : sbtn('Add', () => add(c)))))));
}

const parseFeeds = lines => lines.map(l => { const [name, url] = l.split(/\s+/); return { name: name || '', url: url || '', enabled: true }; });
const feedLines = feeds => feeds.map(f => f.name + ' ' + f.url);

pages.dhcp = async main => {
  const list = S.cand.dhcp;
  let leases = [];
  try { leases = (await api('GET', 'dhcp/leases')).leases; } catch (e) {}
  const ifaceOptions = [...new Set([...S.cand.zones.flatMap(z => z.interfaces), ...ifaceNames()])];
  const edit = d => openForm(d ? 'Edit DHCP scope' : 'New DHCP scope', [
    { key: 'interface', label: 'Interface', type: 'select', options: d ? [d.interface] : ifaceOptions.filter(i => !list.some(x => x.interface === i)) },
    { key: 'lease_hours', label: 'Lease time (hours)', type: 'number' },
    { key: 'start', label: 'First address', placeholder: '10.1.0.100' },
    { key: 'end', label: 'Last address', placeholder: '10.1.0.200' },
    { key: 'gateway', label: 'Gateway (empty = this firewall)' },
    { key: 'dns', label: 'DNS servers (empty = automatic)', type: 'tokens', options: [] },
    { key: 'domain', label: 'Domain name (optional)', placeholder: 'office.lan' },
    { key: 'enabled', label: 'Enabled', type: 'check' },
    { key: 'reservations', label: 'Fixed addresses, one per line: MAC address, IP address, name', type: 'lines', wide: true,
      placeholder: 'aa:bb:cc:dd:ee:ff 10.1.0.50 printer' },
  ], d ? { ...d, reservations: d.reservations.map(r => [r.mac, r.ip, r.name].join(' ').trim()) }
       : { interface: '', lease_hours: 12, start: '', end: '', gateway: '', dns: [], domain: '', enabled: true, reservations: [] },
  v => {
    if (!v.interface) return 'Choose an interface. Add interfaces to a zone first.';
    const item = { ...v, lease_hours: Number(v.lease_hours) || 12, dns: noAny(v.dns),
      reservations: v.reservations.map(l => { const [mac, ip, name] = l.split(/[\s,]+/); return { mac: mac || '', ip: ip || '', name: name || '' }; }) };
    const i = d ? list.indexOf(d) : -1;
    if (i >= 0) list[i] = item; else list.push(item);
  });
  main.append(
    pageHead('DHCP', 'Hand out addresses to devices on your networks.',
      h('button', { class: 'btn primary', onclick: () => edit(null) }, 'Add scope')),
    h('div', { class: 'card' }, table(['Interface', 'Address pool', 'Lease', 'Fixed addresses', 'Status', ''], list.map(d => h('tr', { class: d.enabled ? '' : 'off' },
      h('td', { class: 'mono' }, d.interface), h('td', { class: 'mono' }, d.start + ' - ' + d.end), h('td', {}, d.lease_hours + ' h'),
      h('td', { class: 'num' }, d.reservations.length), h('td', {}, onOff(d.enabled)),
      rowActions(sbtn('Edit', () => edit(d)), sbtn('Delete', () => { if (confirm('Delete this DHCP scope?')) { list.splice(list.indexOf(d), 1); saveCand(); } }, 'danger')))),
      'No DHCP scopes. Add one for each network whose devices should get addresses automatically.')),
    h('div', { class: 'card' }, h('h2', {}, 'Current leases'),
      table(['Address', 'MAC address', 'Name', 'Expires'], leases.map(l => h('tr', {},
        h('td', { class: 'mono' }, l.ip), h('td', { class: 'mono' }, l.mac), h('td', {}, l.name || '-'), h('td', {}, when(l.expires)))),
      'No devices have taken an address yet.')));
};

pages.dns = async main => {
  const d = S.cand.dns, f = d.filter;
  const editDns = () => openForm('DNS service', [
    { key: 'enabled', label: 'Answer DNS queries for my networks', type: 'check', wide: true },
    { key: 'zones', label: 'Zones that may use it', type: 'tokens', options: zoneNames(), wide: true },
    { key: 'upstream', label: 'Upstream DNS servers', type: 'tokens', options: ['1.1.1.1', '9.9.9.9', '8.8.8.8'], wide: true,
      hint: 'Tip: 9.9.9.9 already blocks known malware domains.' },
    { key: 'records', label: 'Local names, one per line: name, IP address', type: 'lines', wide: true, placeholder: 'nas.office.lan 10.1.0.5' },
  ], { ...d, records: d.records.map(r => r.name + ' ' + r.ip) }, v => {
    Object.assign(d, { enabled: v.enabled, zones: noAny(v.zones), upstream: noAny(v.upstream),
      records: v.records.map(l => { const [name, ip] = l.split(/[\s,]+/); return { name: name || '', ip: ip || '' }; }) });
  });
  const editFilter = () => openForm('Web filter', [
    { key: 'enabled', label: 'Block listed domains', type: 'check', wide: true },
    { key: 'block', label: 'Always block (one domain per line)', type: 'lines', placeholder: 'badsite.example' },
    { key: 'allow', label: 'Never block (one domain per line)', type: 'lines', placeholder: 'partner.example' },
    { key: 'block_apps', label: 'Blocked applications', type: 'tokens', wide: true, options: appNames(), placeholder: 'none',
      hint: 'Every domain of these applications is refused. Add applications under Library first.' },
    { key: 'feeds', label: 'Downloaded block lists, one per line: name, address', type: 'lines', wide: true,
      placeholder: 'malware https://urlhaus.abuse.ch/downloads/hostfile/',
      hint: 'Hosts files and plain domain lists both work. Check each list’s licence before reselling it as part of a product.' },
  ], { ...f, feeds: feedLines(f.feeds) }, v => {
    Object.assign(f, { enabled: v.enabled, block: v.block, allow: v.allow, block_apps: noAny(v.block_apps), feeds: parseFeeds(v.feeds) });
  });
  main.append(
    pageHead('DNS & web filter', 'Resolve names for your networks and block unwanted sites by domain.'),
    h('div', { class: 'card' }, h('h2', {}, 'DNS service ', onOff(d.enabled)),
      kv([['Zones', d.zones.length ? chips(d.zones) : 'none'], ['Upstream servers', chips(d.upstream)], ['Local names', d.records.length]]),
      h('button', { class: 'btn', onclick: editDns }, 'Edit')),
    h('div', { class: 'card' }, h('h2', {}, 'Web filter ', onOff(f.enabled)),
      h('p', { class: 'muted' }, 'Devices that use this firewall for DNS get no address for a blocked domain, so the site does not load. Devices using another DNS server bypass it; block outbound DNS with an access rule to prevent that.'),
      kv([['Always block', f.block.length + ' domains'], ['Never block', f.allow.length + ' domains'], ['Downloaded lists', f.feeds.length ? chips(f.feeds.map(x => x.name)) : 'none']]),
      h('button', { class: 'btn', onclick: editFilter }, 'Edit')),
    await catalogCard('domains', f.feeds, () => { f.enabled = true; }),
    await feedCard('domains', 'Downloaded domain lists'));
};

pages.blocklist = async main => {
  const b = S.cand.blocklist;
  const edit = () => openForm('IP blocklist', [
    { key: 'enabled', label: 'Drop all traffic to and from listed addresses', type: 'check', wide: true },
    { key: 'log', label: 'Log blocked traffic', type: 'check', wide: true },
    { key: 'block', label: 'Always block (address, network or range per line)', type: 'lines', placeholder: '198.51.100.7\n203.0.113.0/24' },
    { key: 'allow', label: 'Never block', type: 'lines', placeholder: '198.51.100.20' },
    { key: 'countries', label: 'Blocked countries (two-letter codes)', type: 'tokens', options: [], wide: true, placeholder: 'e.g. kp' },
    { key: 'feeds', label: 'Downloaded threat lists, one per line: name, address', type: 'lines', wide: true,
      placeholder: 'spamhaus-drop https://www.spamhaus.org/drop/drop.txt',
      hint: 'Private address ranges inside a downloaded list are ignored, so a list can never cut off your own network. Check each list’s licence before reselling it.' },
  ], { ...b, feeds: feedLines(b.feeds) }, v => {
    Object.assign(b, { enabled: v.enabled, log: v.log, block: v.block, allow: v.allow,
      countries: noAny(v.countries).map(c => c.toLowerCase()), feeds: parseFeeds(v.feeds) });
  });
  main.append(
    pageHead('IP blocklist', 'Cut off known-bad addresses and whole countries before any other rule is checked.'),
    h('div', { class: 'card' }, h('h2', {}, 'Blocklist ', onOff(b.enabled)),
      kv([['Always block', b.block.length + ' entries'], ['Never block', b.allow.length + ' entries'],
          ['Countries', b.countries.length ? chips(b.countries.map(c => c.toUpperCase())) : 'none'],
          ['Threat lists', b.feeds.length ? chips(b.feeds.map(x => x.name)) : 'none'], ['Logging', b.log ? 'on' : 'off']]),
      h('button', { class: 'btn', onclick: edit }, 'Edit')),
    await catalogCard('addresses', b.feeds, () => { b.enabled = true; }),
    await feedCard('addresses', 'Downloaded address lists'));
};

pages.vpn = async main => {
  const v = S.cand.vpn;
  let live = { users: [], public_key: '' };
  try { live = await api('GET', 'vpn/status'); } catch (e) {}
  const liveBy = Object.fromEntries(live.users.map(u => [u.name, u]));
  const editSettings = () => openForm('VPN settings', [
    { key: 'enabled', label: 'Let remote users connect', type: 'check', wide: true },
    { key: 'endpoint', label: 'Public address of this firewall', placeholder: 'vpn.mycompany.com or 203.0.113.1',
      hint: 'What remote devices connect to. It goes into every user profile.' },
    { key: 'port', label: 'UDP port', type: 'number' },
    { key: 'address', label: 'VPN network (firewall address/size)', placeholder: '10.99.0.1/24' },
    { key: 'client_dns', label: 'DNS server for VPN users (optional)', placeholder: '10.99.0.1' },
    { key: 'client_routes', label: 'Networks sent through the VPN', type: 'tokens', options: ['0.0.0.0/0'], wide: true,
      hint: '0.0.0.0/0 sends all of the user\u2019s traffic through the firewall. List only your office networks to send just those.' },
    { key: 'interface', label: 'Interface name' },
  ], { ...v }, out => {
    Object.assign(v, { ...out, port: Number(out.port) || 51820, client_routes: noAny(out.client_routes).length ? noAny(out.client_routes) : ['0.0.0.0/0'] });
  });
  const addUser = async () => {
    const name = prompt('Name for the new VPN user (letters, digits, dash):');
    if (!name) return;
    try {
      const r = await api('POST', 'vpn/users', { name: name.trim() });
      await reloadConfigs(); await refreshStatus(); route();
      const dlg = $('#dialog');
      const save = () => h('a', { href: URL.createObjectURL(new Blob([r.profile], { type: 'text/plain' })), download: r.name + '.conf' }).click();
      fill(dlg, h('form', { method: 'dialog' }, h('h2', {}, 'VPN profile for ' + r.name),
        h('p', {}, 'Scan this with the WireGuard app on a phone, or download the file for a computer. ',
          h('b', {}, 'It is shown only once'), ' and the user can connect after you apply changes.'),
        r.qr ? h('img', { class: 'qr', alt: 'QR code of the VPN profile', src: 'data:image/svg+xml;base64,' + btoa(r.qr) })
             : h('p', { class: 'muted' }, 'Install the qrencode package on the firewall to get a QR code here.'),
        h('pre', { class: 'mono' }, r.profile),
        h('div', { class: 'dialog-foot' }, h('button', { class: 'btn', type: 'button', onclick: save }, 'Download ' + r.name + '.conf'),
          h('button', { class: 'btn primary', type: 'submit' }, 'Done'))));
      dlg.showModal();
    } catch (e) { fail(e); }
  };
  const zoned = S.cand.zones.some(z => z.interfaces.includes(v.interface));
  const ago = t => (t ? Math.max(0, Math.round((Date.now() / 1000 - t) / 60)) + ' min ago' : 'never');
  main.append(
    pageHead('VPN', 'Let staff reach the office network securely from anywhere (WireGuard).',
      h('button', { class: 'btn primary', onclick: addUser }, 'Add user')),
    h('div', { class: 'card' }, h('h2', {}, 'Remote access ', onOff(v.enabled)),
      kv([['Public address', (v.endpoint || 'not set') + ', UDP port ' + v.port], ['VPN network', v.address],
          ['Sent through the VPN', chips(v.client_routes)], ['Interface', h('span', { class: 'mono' }, v.interface)],
          ['Firewall public key', h('span', { class: 'mono' }, live.public_key || '-')]]),
      zoned ? null : h('ul', { class: 'issues' }, h('li', { class: 'wrn' }, 'Add the interface "' + v.interface +
        '" to a zone (for example a new zone called vpn), then write access rules from that zone. Until then VPN users can connect but reach nothing.')),
      h('p', {}), h('button', { class: 'btn', onclick: editSettings }, 'Edit')),
    h('div', { class: 'card' }, h('h2', {}, 'Users'),
      table(['Name', 'VPN address', 'Last connected', 'Connects from', 'Received / sent', 'Status', ''], v.peers.map(p => {
        const l = liveBy[p.name] || {};
        return h('tr', { class: p.enabled ? '' : 'off' }, h('td', {}, h('b', {}, p.name)), h('td', { class: 'mono' }, p.address),
          h('td', {}, ago(l.handshake)), h('td', { class: 'mono' }, l.endpoint || '-'),
          h('td', { class: 'num' }, fmt(l.rx) + ' / ' + fmt(l.tx) + ' B'), h('td', {}, onOff(p.enabled)),
          rowActions(sbtn(p.enabled ? 'Disable' : 'Enable', () => { p.enabled = !p.enabled; saveCand(); }),
            sbtn('Delete', () => removeItem(v.peers, p.name), 'danger')));
      }), 'No VPN users yet. Add one to get a profile for their phone or laptop.')));
};

pages.test = main => {
  const zones = zoneNames();
  if (zones.length < 1) {
    main.append(pageHead('Rule tester', 'See which rule a connection would hit.'), h('div', { class: 'card empty' }, 'Create zones first.'));
    return;
  }
  const f = {
    from: h('select', {}, zones.map(z => h('option', {}, z))),
    to: h('select', {}, zones.map((z, i) => h('option', { selected: i === Math.min(1, zones.length - 1) }, z))),
    source: h('input', { placeholder: '10.1.0.10' }), destination: h('input', { placeholder: '203.0.113.50' }),
    protocol: h('select', {}, ['tcp', 'udp', 'icmp'].map(p => h('option', {}, p))),
    port: h('input', { type: 'number', value: 443, min: 0, max: 65535 }),
    user: h('select', {}, h('option', { value: '' }, 'Not identified'), S.cand.users.map(u => h('option', {}, u.name))),
    application: h('select', {}, h('option', { value: '' }, 'Not a listed application'), appNames().map(a => h('option', {}, a))),
    which: h('select', {}, h('option', { value: 'candidate' }, 'Draft (your edits)'), h('option', { value: 'running' }, 'Live (in effect now)')),
  };
  const out = h('div', {});
  const run = async ev => {
    ev.preventDefault();
    try {
      const r = await api('POST', 'test', Object.fromEntries(Object.entries(f).map(([k, el]) => [k, el.value])));
      fill(out, h('div', { class: 'card' },
        h('h2', {}, 'Result: ', actionBadge(r.verdict), ' by ', h('b', {}, r.rule)),
        h('ol', { class: 'steps' }, r.steps.map(s => h('li', {}, s))),
        r.notes.length ? h('ul', { class: 'issues' }, r.notes.map(n => h('li', { class: 'wrn' }, n))) : null));
    } catch (e) { fill(out, h('div', { class: 'card' }, h('p', { class: 'error-text' }, e.message), issues(e.errors))); }
  };
  const lab = (t, el) => h('label', {}, t, el);
  main.append(
    pageHead('Rule tester', 'Describe a connection and see which NAT and access rules it would hit, before you apply anything.'),
    h('form', { class: 'card', onsubmit: run },
      h('div', { class: 'form-grid' }, lab('From zone', f.from), lab('To zone', f.to), lab('Source IP', f.source),
        lab('Destination IP', f.destination), lab('Protocol', f.protocol), lab('Destination port', f.port),
        lab('User', f.user), lab('Application', f.application), lab('Test against', f.which)),
      h('p', {}), h('button', { class: 'btn primary', type: 'submit' }, 'Test')),
    out);
};

pages.logs = main => {
  const q = h('input', { placeholder: 'Filter: rule name, address, port, action...' });
  const body = h('div', { class: 'nowrap' });
  let shown = false;   // the page is attached to the document only after this function returns
  const draw = async () => {
    if (document.body.contains(body)) shown = true;
    else if (shown) return;   // the user moved to another page: stop refreshing
    try {
      const r = await api('GET', 'logs?limit=300&q=' + encodeURIComponent(q.value));
      fill(body, 
        r.error ? h('p', { class: 'error-text' }, r.error) : null,
        table(['Time', 'Action', 'Rule', 'Protocol', 'Source', 'User', 'Destination', 'In', 'Out'], r.records.map(x => h('tr', {},
          h('td', { class: 'mono' }, new Date(x.time * 1000).toLocaleTimeString()),
          h('td', {}, actionBadge(x.action)), h('td', {}, x.rule), h('td', {}, x.proto),
          h('td', { class: 'mono' }, x.src + (x.sport != null ? ':' + x.sport : '')), h('td', {}, x.user || '-'),
          h('td', { class: 'mono' }, x.dst + (x.dport != null ? ':' + x.dport : '')),
          h('td', { class: 'mono' }, x.in), h('td', { class: 'mono' }, x.out))),
        'No log entries yet. Rules with logging enabled record each new connection here.'));
    } catch (e) { /* keep the last view */ }
    clearTimeout(draw.t); draw.t = setTimeout(draw, 3000);
  };
  q.addEventListener('input', () => { clearTimeout(q.t); q.t = setTimeout(draw, 300); });
  main.append(pageHead('Traffic log', 'One entry per new connection that matched a logging rule. Refreshes automatically.'),
    h('div', { class: 'card' }, q, h('p', {}), body));
  draw();
};

/* Intrusion prevention: the inspection engine, its level and its exceptions. */
const IPS_LEVELS = [
  { value: 'monitor', label: 'Monitor only: report threats, block nothing' },
  { value: 'critical', label: 'Block threats rated critical' },
  { value: 'major', label: 'Block threats rated critical or major' },
];
const IPS_STATES = { off: ['Off', 'warn'], starting: ['Starting', 'info'], running: ['Running', 'ok'], failed: ['Stopped', 'bad'] };

pages.ips = async main => {
  const c = S.cand.ips;
  const live = S.running.ips;
  let st = null;
  let counters = {};
  try { st = await api('GET', 'ips'); } catch (e) { /* shown below */ }
  try { counters = (await api('GET', 'counters')).counters; } catch (e) { /* not available */ }
  const sig = (st && st.signatures) || {};
  const state = IPS_STATES[st ? st.state : 'off'];
  const levelName = v => (IPS_LEVELS.find(l => l.value === v) || IPS_LEVELS[0]).label;

  const edit = () => openForm('Intrusion prevention', [
    { key: 'enabled', label: 'Inspect the traffic that passes through this firewall', type: 'check', wide: true },
    { key: 'level', label: 'Protection level', type: 'select', options: IPS_LEVELS, wide: true,
      hint: 'Start with Monitor only for a week or two. Blocking can stop legitimate traffic that happens to look like an attack; the threat log lets you make exceptions first.' },
    { key: 'zones', label: 'Only inspect traffic entering or leaving these zones', type: 'tokens', options: zoneNames(), placeholder: 'empty = all zones' },
    { key: 'on_failure', label: 'While the engine is not running', type: 'select', options: [
      { value: 'allow', label: 'Let traffic through uninspected' }, { value: 'block', label: 'Block all traffic through the firewall' }],
      hint: 'The engine takes up to a minute to start.' },
    { key: 'home', label: 'Networks being protected (one per line)', type: 'lines', placeholder: '192.168.0.0/16' },
    { key: 'informational', label: 'Also load and report low-value informational signatures (noisy)', type: 'check' },
    { key: 'rules_url', label: 'Signature download address', wide: true, hint: '{version} is replaced by the engine version. Signatures are checked for once a day.' },
    { key: 'custom', label: 'Your own signatures, one per line (Suricata rule format)', type: 'lines', wide: true,
      placeholder: 'alert http any any -> any any (msg:"Example"; http.uri; content:"/secret"; sid:9000001; rev:1;)' },
  ], { ...c, zones: c.zones, custom: c.custom ? c.custom.split('\n') : [] }, v => {
    Object.assign(c, { enabled: v.enabled, level: v.level, zones: noAny(v.zones), on_failure: v.on_failure, home: v.home,
      informational: v.informational, rules_url: v.rules_url, custom: v.custom.join('\n') });
  });

  const addException = kind => openForm(kind === 'ignore' ? 'Ignore a signature' : 'Always block a signature', [
    { key: 'sid', label: 'Signature number', type: 'number', hint: 'Shown in the threat log.' },
    { key: 'note', label: 'Why (for your own records)' },
  ], { sid: '', note: '' }, v => {
    const sid = Number(v.sid);
    if (!Number.isInteger(sid) || sid < 1) return 'Enter the signature number from the threat log.';
    if ([...c.ignore, ...c.block].some(e => e.sid === sid)) return 'That signature is already listed.';
    c[kind].push({ sid, note: v.note });
  });
  const exceptionTable = (kind, empty) => table(['Signature', 'Note', ''], c[kind].map(e => h('tr', {},
    h('td', { class: 'mono' }, e.sid), h('td', {}, e.note || '-'),
    rowActions(sbtn('Remove', () => { c[kind] = c[kind].filter(x => x.sid !== e.sid); saveCand(); }, 'danger')))), empty);

  const update = async () => {
    try { await api('POST', 'ips/update'); toast('Downloading signatures. This page shows the result in a minute.'); setTimeout(route, 4000); }
    catch (e) { fail(e); }
  };
  const inspected = counters['sys:inspect'];
  const changed = JSON.stringify(c) !== JSON.stringify(live);

  main.append(
    pageHead('Intrusion prevention', 'Looks inside the traffic your access rules allowed, and reports or blocks what matches a known attack.'),
    changed ? h('div', { class: 'card' }, h('p', { class: 'muted' }, 'You have changes here that are not applied yet. ',
      h('a', { href: '#commit' }, 'Apply changes'))) : null,
    h('div', { class: 'card' }, h('h2', {}, 'Inspection engine ', h('span', { class: 'badge ' + state[1] }, state[0])),
      S.status.dry_run ? h('p', { class: 'muted' }, 'Dry-run mode: the engine is not started and nothing is inspected.') : null,
      st && !st.installed && !S.status.dry_run ? h('p', { class: 'error-text' }, 'The suricata package is not installed on this machine. Run the installer again, or install it with: apt install suricata') : null,
      st && st.state === 'starting' ? h('p', { class: 'muted' }, 'Loading signatures. This takes up to a minute; traffic ' +
        (live.on_failure === 'block' ? 'is blocked' : 'flows uninspected') + ' until it finishes.') : null,
      st && st.error ? h('p', { class: 'error-text' }, st.error) : null,
      st && st.memory_total && st.memory_total < 1.5e9 ? h('p', { class: 'error-text' }, 'This machine has ' + bytes(st.memory_total) +
        ' of memory. The engine needs about half a gigabyte for the full signature set; give the firewall at least 2 GB.') : null,
      st && st.download_error ? h('p', { class: 'error-text' }, 'Signature download failed: ' + st.download_error) : null,
      st ? kv([
        ['Engine', st.version ? 'Suricata ' + st.version : (st.installed ? 'Suricata' : 'not installed')],
        ['Protection level', live.enabled ? levelName(live.level) : 'off'],
        ['Signatures loaded', fmt(sig.loaded) + (sig.loaded ? ' (' + fmt(sig.blocking) + ' set to block, ' + fmt(sig.skipped) + ' informational left out)' : '')],
        ['Last signature download', when(st.updated)],
        ['Packets inspected', inspected ? fmt(inspected.packets) : '-'],
        ['Runs as', st.account === 'root' ? 'administrator (root)' : 'its own restricted account'],
      ]) : h('p', { class: 'error-text' }, 'The engine status could not be read.'),
      h('div', { class: 'row' },
        h('button', { class: 'btn', onclick: update, disabled: !live.enabled || (st && st.updating) }, st && st.updating ? 'Downloading…' : 'Download signatures now'))),
    h('div', { class: 'card' }, h('h2', {}, 'Settings ', onOff(c.enabled)),
      kv([['Protection level', levelName(c.level)],
        ['Inspected zones', c.zones.length ? chips(c.zones) : 'all'],
        ['While the engine is not running', c.on_failure === 'block' ? 'block all traffic' : 'let traffic through uninspected'],
        ['Protected networks', chips(c.home)],
        ['Informational signatures', c.informational ? 'loaded and reported' : 'left out'],
        ['Your own signatures', c.custom ? c.custom.split('\n').filter(l => l.trim() && !l.trim().startsWith('#')).length : 'none']]),
      h('button', { class: 'btn', onclick: edit }, 'Edit')),
    h('div', { class: 'card' }, h('h2', {}, 'Check that it works'),
      h('p', {}, 'From a device behind the firewall, open any plain ', h('b', {}, 'http://'), ' site with this path added:'),
      h('p', { class: 'mono' }, 'http://neverssl.com' + ((st && st.self_test_path) || '/firewall-inspection-test')),
      h('p', { class: 'muted' }, 'It appears in the threat log as “Self-test”. At a blocking level the page does not load; at Monitor only it loads normally.')),
    h('div', { class: 'card' }, h('h2', {}, 'Ignored signatures'),
      h('p', { class: 'muted' }, 'False alarms: these are never reported or blocked.'),
      exceptionTable('ignore', 'None. You can ignore a signature straight from the threat log.'),
      h('button', { class: 'btn', onclick: () => addException('ignore') }, 'Add')),
    h('div', { class: 'card' }, h('h2', {}, 'Always-blocked signatures'),
      h('p', { class: 'muted' }, 'Blocked whatever the protection level.'),
      exceptionTable('block', 'None.'),
      h('button', { class: 'btn', onclick: () => addException('block') }, 'Add')),
    h('div', { class: 'card' }, h('h2', {}, 'What it can and cannot see'),
      h('ul', { class: 'plain' },
        h('li', {}, 'It sees everything in unencrypted traffic, and in encrypted traffic the site name, the certificate and the pattern of the connection. It does not decrypt HTTPS.'),
        h('li', {}, 'Applications you block are also stopped here by the site name inside the connection, so a device that uses another DNS server is still blocked.'),
        h('li', {}, 'Signatures are the free Emerging Threats Open set (BSD licence, a few under GPLv2). Keep their notices if you redistribute them.'))));
};

/* Threat log: what the inspection engine reported. */
pages.threats = main => {
  const q = h('input', { placeholder: 'Filter: signature, address, action…' });
  const stats = h('div', { class: 'cards' });
  const body = h('div', { class: 'nowrap' });
  let shown = false;
  const except = (kind, r) => {
    const c = S.cand.ips;
    if ([...c.ignore, ...c.block].some(e => e.sid === r.sid)) { toast('Signature ' + r.sid + ' is already listed under Intrusion prevention.', true); return; }
    if (!confirm((kind === 'ignore' ? 'Stop reporting and blocking' : 'Always block') + ' this signature?\n\n' + r.signature + '\n\nIt takes effect when you apply changes.')) return;
    c[kind].push({ sid: r.sid, note: r.signature.slice(0, 100) });
    saveCand();
  };
  const draw = async () => {
    if (document.body.contains(body)) shown = true;
    else if (shown) return;
    try {
      const r = await api('GET', 'threats?limit=300&q=' + encodeURIComponent(q.value));
      const s = r.summary;
      fill(stats,
        h('div', { class: 'stat' }, h('b', {}, fmt(s.total)), h('span', {}, 'Threats reported')),
        h('div', { class: 'stat' }, h('b', {}, fmt(s.blocked)), h('span', {}, 'Blocked')),
        h('div', { class: 'stat' }, h('b', {}, fmt(s.detected)), h('span', {}, 'Detected only')));
      fill(body, table(['Time', 'Action', 'Severity', 'Threat', 'Source', 'User', 'Destination', ''], r.records.map(x => h('tr', {},
        h('td', { class: 'mono' }, new Date(x.time * 1000).toLocaleString()),
        h('td', {}, h('span', { class: 'badge ' + (x.action === 'blocked' ? 'deny' : 'warn') }, x.action)),
        h('td', {}, x.severity),
        h('td', {}, h('b', {}, x.signature), h('div', { class: 'hint' }, [x.detail, 'signature ' + x.sid].filter(Boolean).join(' · '))),
        h('td', { class: 'mono' }, x.src + (x.sport != null ? ':' + x.sport : '')), h('td', {}, x.user || '-'),
        h('td', { class: 'mono' }, x.dst + (x.dport != null ? ':' + x.dport : '')),
        rowActions(x.sid >= 9900000 ? null : sbtn('Ignore', () => except('ignore', x)),
          x.sid >= 9900000 || x.action === 'blocked' ? null : sbtn('Always block', () => except('block', x), 'danger')))),
        S.running.ips.enabled ? 'Nothing reported yet.' : 'Intrusion prevention is off. Turn it on under Protection > Intrusion prevention.'));
    } catch (e) { /* keep the last view */ }
    clearTimeout(draw.t); draw.t = setTimeout(draw, 4000);
  };
  q.addEventListener('input', () => { clearTimeout(q.t); q.t = setTimeout(draw, 300); });
  main.append(pageHead('Threat log', 'What the inspection engine reported or blocked. Refreshes automatically.'),
    stats, h('div', { class: 'card' }, q, h('p', {}), body));
  draw();
};

pages.commit = async main => {
  const [diff, versions] = await Promise.all([api('GET', 'diff'), api('GET', 'versions')]);
  const comment = h('input', { placeholder: 'What changed and why (optional)' });
  const trial = h('select', {},
    h('option', { value: 60 }, 'Trial for 60 seconds, then ask me to keep it (safest)'),
    h('option', { value: 300 }, 'Trial for 5 minutes'),
    h('option', { value: 0 }, 'Apply permanently right away'));
  const blocked = S.status.errors.length > 0 || S.status.provisional_seconds_left != null;
  const doCommit = async () => {
    try {
      const r = await api('POST', 'commit', { comment: comment.value, confirm_seconds: Number(trial.value) });
      toast(r.provisional ? 'The rules are live on trial. Confirm to keep them.' : 'Applied');
      await reload(); route();
    } catch (e) { fail(e); }
  };
  const kinds = { added: 'ok', removed: 'bad', changed: 'info', reordered: 'warn' };
  main.append(
    pageHead('Apply & history', 'Edits stay in a draft until you apply them to the firewall.',
      h('button', { class: 'btn', disabled: !S.status.pending, onclick: async () => {
        if (!confirm('Discard all draft changes?')) return;
        try { await api('POST', 'revert'); await reload(); route(); } catch (e) { fail(e); } } }, 'Discard changes')),
    issues(S.status.errors, S.status.warnings) && h('div', { class: 'card' }, h('h2', {}, 'Checks'), issues(S.status.errors, S.status.warnings)),
    h('div', { class: 'card' }, h('h2', {}, 'Pending changes'),
      diff.changes.length ? h('div', {}, diff.changes.map(c => h('div', {}, h('span', { class: 'badge ' + kinds[c.kind] }, c.kind), ' ', c.what, c.name ? ' ' : '', h('b', {}, c.name))))
        : h('p', { class: 'muted' }, 'The draft matches the live configuration.'),
      diff.nft ? h('details', {}, h('summary', {}, 'Show the exact kernel rule changes'),
        h('pre', { class: 'mono' }, diff.nft.split('\n').map(l => h('div', { class: l.startsWith('+') ? 'diff-add' : l.startsWith('-') ? 'diff-del' : '' }, l || ' ')))) : null),
    h('div', { class: 'card' }, h('h2', {}, 'Apply changes'),
      h('div', { class: 'form-grid' }, h('label', {}, 'Comment', comment), h('label', {}, 'How to apply', trial)),
      h('p', { class: 'hint' }, 'Applying on trial protects you from locking yourself out: if this page cannot reach the firewall to confirm, the previous rules return by themselves.'),
      h('button', { class: 'btn primary', disabled: blocked || !S.status.pending, onclick: doCommit }, 'Apply to firewall')),
    h('div', { class: 'card' }, h('h2', {}, 'Saved versions'),
      table(['#', 'When', 'By', 'Comment', ''], versions.versions.map(v => h('tr', {},
        h('td', { class: 'num' }, v.id), h('td', {}, new Date(v.time * 1000).toLocaleString()), h('td', {}, v.user), h('td', {}, v.comment),
        rowActions(sbtn('Load into draft', async () => {
          try { await api('POST', 'versions/load', { id: v.id }); toast('Loaded into the draft. Review it, then apply.'); await reload(); route(); } catch (e) { fail(e); } })))),
      'Nothing has been applied yet.')));
};

/* ---------- library: applications, users, schedules ---------- */
pages.applications = async main => {
  const list = S.cand.applications;
  let catalog = [];
  try { catalog = (await api('GET', 'apps/catalog')).catalog; } catch (e) {}
  const edit = a => openForm(a ? 'Edit application' : 'New application', [
    { key: 'name', label: 'Name' }, { key: 'description', label: 'Description' },
    { key: 'domains', label: 'Domains it uses, one per line', type: 'lines', wide: true, placeholder: 'example.com',
      hint: 'A domain covers everything under it: example.com includes www.example.com.' },
  ], a ? { ...a } : { name: '', description: '', domains: [] }, v => {
    const p = nameProblem(list, v.name, a && a.name);
    if (p) return p;
    if (!v.domains.length) return 'List at least one domain.';
    renameRefs('application', a && a.name, v.name);
    upsert(list, a && a.name, v);
  });
  const used = name => S.cand.security_rules.filter(r => r.applications.includes(name)).length
    + (S.cand.dns.filter.block_apps.includes(name) ? 1 : 0);
  const blocked = name => S.cand.dns.filter.block_apps.includes(name);
  const toggleBlock = name => {
    const f = S.cand.dns.filter;
    if (blocked(name)) f.block_apps = f.block_apps.filter(n => n !== name);
    else { f.block_apps.push(name); f.enabled = true; }
    saveCand();
  };
  const groups = {};
  for (const c of catalog) (groups[c.category] = groups[c.category] || []).push(c);
  main.append(
    pageHead('Applications', 'Name the internet services you care about, then allow, block or log them.',
      h('button', { class: 'btn primary', onclick: () => edit(null) }, 'Add application')),
    h('div', { class: 'card' }, table(['Name', 'Domains', 'Used by', 'Blocked for everyone', ''], list.map(a => h('tr', {},
      h('td', {}, h('b', {}, a.name), a.description && h('div', { class: 'hint' }, a.description)),
      h('td', {}, chips(a.domains.slice(0, 4)), a.domains.length > 4 ? ' +' + (a.domains.length - 4) : ''),
      h('td', {}, used(a.name) ? used(a.name) + ' setting' + (used(a.name) > 1 ? 's' : '') : '-'),
      h('td', {}, blocked(a.name) ? h('span', { class: 'badge deny' }, 'blocked') : '-'),
      rowActions(sbtn(blocked(a.name) ? 'Unblock' : 'Block', () => toggleBlock(a.name)), sbtn('Edit', () => edit(a)),
        sbtn('Delete', () => { if (used(a.name)) return toast('Remove it from rules and the web filter first.', true); removeItem(list, a.name); }, 'danger')))),
      'No applications yet. Add your own or pick from the list below.')),
    h('div', { class: 'card' }, h('h2', {}, 'How blocking works'),
      h('p', { class: 'muted' }, 'Block refuses to look up the application\'s names for every device that uses this firewall for DNS. It needs the DNS service and web filter switched on. To treat people differently, use the application in an access rule instead: the rule matches the addresses the application was last seen at. Services that share addresses with others (many large providers do) cannot be separated that way.')),
    h('div', { class: 'card' }, h('h2', {}, 'Ready-made applications'),
      Object.entries(groups).map(([cat, items]) => h('p', {}, h('b', {}, cat + ': '), items.map(c =>
        list.some(a => a.name === c.name) ? h('span', { class: 'chip' }, c.name + ' ✓')
          : h('button', { class: 'btn small', onclick: () => { list.push({ name: c.name, domains: c.domains, description: c.category }); saveCand(); } }, '+ ' + c.name))))));
};

pages.users = async main => {
  const list = S.cand.users, portal = S.cand.identity.portal;
  let st = { users: [], portal_port: 8444 }, problem = '';
  try { st = await api('GET', 'users/status'); } catch (e) { problem = e.message; }
  const live = Object.fromEntries(st.users.map(u => [u.name, u]));
  const edit = u => openForm(u ? 'Edit user' : 'New user', [
    { key: 'name', label: 'User name', hint: 'Lower-case. Give a VPN user the same name to treat them as this person.' },
    { key: 'groups', label: 'Groups', placeholder: 'staff, finance', hint: 'Separate with commas. Rules can name a group.' },
    { key: 'addresses', label: 'Fixed addresses (one per line)', type: 'lines', placeholder: '10.1.0.50',
      hint: 'Devices that always belong to this person, such as a desktop with a reserved address.' },
    { key: 'description', label: 'Description' },
    { key: 'enabled', label: 'Enabled', type: 'check' },
  ], u ? { ...u, groups: u.groups.join(', ') } : { name: '', groups: '', addresses: [], description: '', enabled: true }, v => {
    v.name = v.name.toLowerCase();
    if (!/^[a-z0-9][a-z0-9_.-]{0,30}$/.test(v.name) || v.name === 'any') return 'Name: 1-31 lower-case letters, digits, dot, dash or underscore.';
    if (v.name !== (u && u.name) && list.some(x => x.name === v.name)) return 'That name is already used.';
    v.groups = v.groups.split(',').map(g => g.trim().toLowerCase()).filter(Boolean);
    renameRefs('user', u && u.name, v.name);
    upsert(list, u && u.name, v);
  });
  const setPw = async u => {
    const pw = prompt('New sign-in password for ' + u.name + ' (10 or more characters):');
    if (!pw) return;
    try { await api('POST', 'users/password', { name: u.name, password: pw }); toast('Password set'); route(); } catch (e) { fail(e); }
  };
  const signOut = async ip => { try { await api('POST', 'users/sign-out', { ip }); route(); } catch (e) { fail(e); } };
  const editPortal = () => openForm('Sign-in page', [
    { key: 'enabled', label: 'Let people sign in at the firewall', type: 'check', wide: true },
    { key: 'zones', label: 'Offer the page to these zones', type: 'tokens', options: zoneNames(), placeholder: 'choose zones' },
    { key: 'hours', label: 'A sign-in lasts (hours)', type: 'number' },
  ], portal, v => {
    const hours = Number(v.hours);
    if (!Number.isInteger(hours) || hours < 1 || hours > 720) return 'Hours must be between 1 and 720.';
    Object.assign(portal, { enabled: v.enabled, zones: noAny(v.zones), hours });
  });
  main.append(
    pageHead('Users', 'Write rules for people instead of addresses.',
      h('button', { class: 'btn primary', onclick: () => edit(null) }, 'Add user')),
    h('div', { class: 'card' }, table(['User', 'Groups', 'Fixed addresses', 'Sign-in password', 'Signed in from', ''], list.map(u => {
      const l = live[u.name] || { has_password: false, signed_in: [] };
      return h('tr', { class: u.enabled ? '' : 'off' },
        h('td', {}, h('b', {}, u.name), u.description && h('div', { class: 'hint' }, u.description)),
        h('td', {}, chips(u.groups)), h('td', { class: 'mono' }, u.addresses.join(', ') || '-'),
        h('td', {}, l.has_password ? 'set' : h('span', { class: 'muted' }, 'not set')),
        h('td', {}, l.signed_in.length ? l.signed_in.map(s => h('div', {}, h('span', { class: 'mono' }, s.ip), ' ',
          sbtn('Sign out', () => signOut(s.ip)))) : '-'),
        rowActions(sbtn('Set password', () => setPw(u)), sbtn('Edit', () => edit(u)),
          sbtn('Delete', () => {
            if (S.cand.security_rules.some(r => r.users.includes(u.name))) return toast('Remove this user from access rules first.', true);
            removeItem(list, u.name);
          }, 'danger')));
    }), 'No users yet.'), problem && h('p', { class: 'error-text' }, problem)),
    h('div', { class: 'card' }, h('h2', {}, 'Sign-in page ', onOff(portal.enabled)),
      kv([['Offered to', portal.zones.length ? chips(portal.zones) : 'no zones'], ['A sign-in lasts', portal.hours + ' hours'],
        ['Address to give people', 'https://<firewall address>:' + st.portal_port + '/']]),
      h('p', { class: 'muted' }, 'A person signs in once from their device; the firewall then treats that device\'s address as theirs until the time runs out or they sign out. Apply a new user before setting their password. The page uses this firewall\'s certificate, so browsers warn until you install a trusted one.'),
      h('button', { class: 'btn', onclick: editPortal }, 'Edit')),
    h('div', { class: 'card' }, h('h2', {}, 'How a person is recognised'),
      h('ol', { class: 'steps' }, h('li', {}, 'A fixed address listed on the user.'),
        h('li', {}, 'A VPN user with the same name.'), h('li', {}, 'A sign-in at the page above.'))));
};

pages.schedules = main => {
  const list = S.cand.schedules;
  const DAYS = ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun'];
  const edit = s => openForm(s ? 'Edit schedule' : 'New schedule', [
    { key: 'name', label: 'Name' }, { key: 'description', label: 'Description' },
    { key: 'days', label: 'Days', type: 'tokens', wide: true, options: DAYS, placeholder: 'every day',
      hint: 'mon tue wed thu fri sat sun. Leave empty for every day.' },
    { key: 'start', label: 'From', type: 'time' }, { key: 'end', label: 'Until', type: 'time', hint: 'An end before the start runs past midnight.' },
  ], s ? { ...s } : { name: '', description: '', days: ['mon', 'tue', 'wed', 'thu', 'fri'], start: '08:00', end: '18:00' }, v => {
    const p = nameProblem(list, v.name, s && s.name);
    if (p) return p;
    v.days = noAny(v.days).map(d => d.toLowerCase().slice(0, 3));
    if (v.days.some(d => !DAYS.includes(d))) return 'Days must be chosen from: ' + DAYS.join(' ');
    if (!v.start || !v.end || v.start === v.end) return 'Choose a start and a different end time.';
    renameRefs('schedule', s && s.name, v.name);
    upsert(list, s && s.name, v);
  });
  main.append(
    pageHead('Schedules', 'Times of the week a rule is active, by this firewall\'s clock.',
      h('button', { class: 'btn primary', onclick: () => edit(null) }, 'Add schedule')),
    h('div', { class: 'card' }, table(['Name', 'Days', 'Hours', 'Used by', ''], list.map(s => {
      const used = S.cand.security_rules.filter(r => r.schedule === s.name).length;
      return h('tr', {}, h('td', {}, h('b', {}, s.name), s.description && h('div', { class: 'hint' }, s.description)),
        h('td', {}, s.days.length ? chips(s.days) : 'every day'), h('td', { class: 'mono' }, s.start + ' - ' + s.end),
        h('td', {}, used ? used + ' rule' + (used > 1 ? 's' : '') : '-'),
        rowActions(sbtn('Edit', () => edit(s)), sbtn('Delete', () => {
          if (used) return toast('Remove it from access rules first.', true);
          removeItem(list, s.name);
        }, 'danger')));
    }), 'No schedules yet. Add one, then pick it in an access rule.')));
};

/* ---------- insights: who and what is busiest ---------- */
pages.insights = async main => {
  const s = await api('GET', 'insights');
  const card = (title, rows, label, empty) => h('div', { class: 'card' }, h('h2', {}, title),
    table([label, 'Connections', ''], rows.map(r => h('tr', {}, h('td', { class: 'mono' }, r.name), h('td', { class: 'num' }, fmt(r.count)),
      h('td', { style: 'width:45%' }, h('div', { class: 'bar', style: 'width:' + Math.max(2, Math.round(100 * r.count / rows[0].count)) + '%' })))), empty));
  main.append(
    pageHead('Insights', s.total ? 'From the last ' + fmt(s.total) + ' logged connections, since ' + when(s.since) + '.' : 'Built from the traffic log.'),
    h('div', { class: 'cards' },
      h('div', { class: 'stat' }, h('b', {}, fmt(s.total)), h('span', {}, 'Logged connections')),
      h('div', { class: 'stat' }, h('b', {}, fmt(s.allowed)), h('span', {}, 'Allowed')),
      h('div', { class: 'stat' }, h('b', {}, fmt(s.blocked)), h('span', {}, 'Blocked'))),
    card('Most blocked sources', s.blocked_sources, 'Address', 'Nothing has been blocked yet.'),
    card('Busiest sources', s.sources, 'Address', 'No logged connections yet. Rules with logging switched on feed this page.'),
    card('Busiest destinations', s.destinations, 'Address', 'No logged connections yet.'),
    card('Most used services', s.services, 'Service', 'No logged connections yet.'),
    card('Busiest users', s.users, 'User', 'No connections from identified users yet.'),
    card('Busiest rules', s.rules, 'Rule', 'No logged connections yet.'));
};

/* Updates: the software itself, plus the daily threat lists. */
pages.updates = async main => {
  let u = null, problem = '';
  try { u = await api('GET', 'update'); } catch (e) { problem = e.message; }
  const lists = (await api('GET', 'feeds').catch(() => ({ feeds: [] }))).feeds || [];
  const up = S.cand.system.updates;
  const admin = S.role !== 'readonly';
  const act = (path, done) => async ev => {
    ev.target.disabled = true;
    try {
      const r = await api('POST', path);
      toast(done(r));
      if (r.restarting) { setTimeout(() => location.reload(), 8000); return; }
    } catch (e) { fail(e); }
    route();
  };
  const edit = () => openForm('Automatic updates', [
    { key: 'auto_check', label: 'Look for a new version every day', type: 'check', wide: true },
    { key: 'auto_install', label: 'Install new versions automatically', type: 'check', wide: true },
    { key: 'hour', label: 'Install at this hour (0-23)', type: 'number', hint: 'Pick a quiet time. Connections stay up; the web interface restarts.' },
  ], up, v => {
    const hour = Number(v.hour);
    if (!Number.isInteger(hour) || hour < 0 || hour > 23) return 'Hour must be between 0 and 23.';
    Object.assign(up, { auto_check: v.auto_check, auto_install: v.auto_install, hour });
  });
  main.append(pageHead('Updates', 'Keep the firewall software and its threat lists current.'));
  if (!u) {
    main.append(h('div', { class: 'card' }, h('h2', {}, 'Software'), h('p', { class: 'muted' }, problem)));
  } else {
    const a = u.available;
    main.append(h('div', { class: 'card' }, h('h2', {}, 'Software ',
        h('span', { class: 'badge ' + (a ? 'warn' : 'ok') }, a ? 'Version ' + a.version + ' available' : 'Up to date')),
      kv([['Installed version', u.version],
        ['Update source', u.configured ? u.source : 'Not set. The vendor adds the update address and signing key before shipping.'],
        ['Last checked', when(u.checked)],
        ['Automatic', (up.auto_check ? 'checks daily' : 'no daily check') + (up.auto_install ? ', installs at ' + up.hour + ':00' : ', installs only when you press Install')]]),
      a && h('p', {}, h('b', {}, 'What is new in ' + a.version + ': '), a.notes || 'No notes were published.'),
      u.error && h('p', { class: 'error-text' }, u.error),
      h('p', { class: 'muted' }, 'An update is installed only if it carries the vendor\'s signature and passes a self-test. The previous version is kept and returns by itself if the new one does not start.'),
      h('div', { class: 'row' },
        h('button', { class: 'btn', disabled: !admin || !u.configured, onclick: act('update/check', r => (r.available ? 'Version ' + r.available.version + ' is available' : 'This is the newest version')) }, 'Check now'),
        h('button', { class: 'btn primary', disabled: !admin || !a, onclick: act('update/install', r => 'Version ' + r.installed + ' installed. Restarting...') }, 'Install'),
        h('button', { class: 'btn', disabled: !admin, onclick: edit }, 'Automatic updates'))),
      h('div', { class: 'card' }, h('h2', {}, 'Update history'),
        table(['When', 'Event', 'Detail'], u.history.map(x => h('tr', {},
          h('td', {}, when(x.time)), h('td', {}, x.event), h('td', {}, x.detail))), 'No updates have been installed.')));
  }
  main.append(h('div', { class: 'card' }, h('h2', {}, 'Threat lists'),
    h('p', { class: 'muted' }, 'Downloaded every day without any action from you. Add lists on the IP blocklist and DNS & web filter pages.'),
    table(['List', 'Entries', 'Last download', ''], lists.map(f => h('tr', {},
      h('td', {}, f.name), h('td', { class: 'num' }, fmt(f.entries)), h('td', {}, when(f.updated)),
      h('td', { class: 'error-text' }, f.error))), 'No lists are switched on.')));
};

pages.settings = async main => {
  const sys = S.cand.system, m = sys.mgmt;
  const editSys = () => openForm('System settings', [
    { key: 'hostname', label: 'Host name' },
    { key: 'log_default_deny', label: 'Log traffic blocked by the default deny rule', type: 'check' },
    { key: 'allow_zones', label: 'Zones that may reach this management interface', type: 'tokens', wide: true, options: ['any', ...zoneNames()],
      hint: '"any" also covers interfaces that are in no zone.' },
    { key: 'allow_sources', label: 'Source addresses that may reach it', type: 'tokens', wide: true, options: ['any', ...addrNames()] },
    { key: 'ssh', label: 'Also allow SSH (port 22) from there', type: 'check' },
    { key: 'ping', label: 'Answer ping from there', type: 'check' },
  ], { hostname: sys.hostname, log_default_deny: sys.log_default_deny, ...m }, v => {
    sys.hostname = v.hostname || 'zonegate';
    sys.log_default_deny = v.log_default_deny;
    Object.assign(m, { allow_zones: v.allow_zones, allow_sources: v.allow_sources, ssh: v.ssh, ping: v.ping });
  });
  const prot = sys.protection;
  const editProt = () => openForm('Attack protection', [
    { key: 'anti_spoof', label: 'Drop packets with a forged source address', type: 'check', wide: true },
    { key: 'enabled', label: 'Limit new connections per source address', type: 'check', wide: true },
    { key: 'zones', label: 'For traffic arriving from these zones', type: 'tokens', options: zoneNames(), placeholder: 'choose zones',
      hint: 'Usually the internet-facing zone.' },
    { key: 'new_per_second', label: 'New connections per second, per address', type: 'number',
      hint: 'Short bursts of twice this are let through.' },
  ], { anti_spoof: prot.anti_spoof, ...prot.flood }, v => {
    const rate = Number(v.new_per_second);
    if (!Number.isInteger(rate) || rate < 1) return 'Enter a whole number of connections per second.';
    prot.anti_spoof = v.anti_spoof;
    prot.flood = { enabled: v.enabled, zones: noAny(v.zones), new_per_second: rate };
  });
  const oldPw = h('input', { type: 'password', autocomplete: 'current-password' });
  const newPw = h('input', { type: 'password', autocomplete: 'new-password' });
  const changePw = async ev => {
    ev.preventDefault();
    try { await api('POST', 'password', { old: oldPw.value, new: newPw.value }); toast('Password changed. Sign in again.'); showLogin(); } catch (e) { fail(e); }
  };
  const file = h('input', { type: 'file', accept: '.json,application/json' });
  file.addEventListener('change', async () => {
    if (!file.files[0]) return;
    try { S.cand = JSON.parse(await file.files[0].text()); await saveCand(); toast('Imported into the draft. Review it, then apply.'); }
    catch (e) { toast('That file is not a valid configuration.', true); }
  });
  const exportCfg = () => {
    const a = h('a', { href: URL.createObjectURL(new Blob([JSON.stringify(S.running, null, 2)], { type: 'application/json' })), download: sys.hostname + '-config.json' });
    a.click();
  };
  let ruleset = '';
  try { ruleset = (await api('GET', 'ruleset')).text; } catch (e) {}

  // Two-factor sign-in for the signed-in account.
  let account = { two_factor: false };
  try { account = await api('GET', 'account'); } catch (e) {}
  const twoFactor = h('div', { class: 'card' }, h('h2', {}, 'Two-factor sign-in ', onOff(account.two_factor)));
  if (account.two_factor) {
    const pw = h('input', { type: 'password', autocomplete: 'current-password' });
    twoFactor.append(h('p', { class: 'muted' }, 'Signing in needs your password and a code from your authenticator app.'),
      h('form', { class: 'row', onsubmit: async ev => { ev.preventDefault();
        try { await api('POST', 'account/two-factor/disable', { password: pw.value }); toast('Two-factor sign-in turned off'); route(); } catch (e) { fail(e); } } },
        h('label', {}, 'Password to turn it off', pw), h('button', { class: 'btn danger', type: 'submit' }, 'Turn off')));
  } else {
    twoFactor.append(h('p', { class: 'muted' }, 'Protect this account with a second step: a six-digit code from an authenticator app on your phone.'),
      h('button', { class: 'btn', onclick: async () => {
        try {
          const r = await api('POST', 'account/two-factor/begin');
          const code = h('input', { inputmode: 'numeric', maxlength: 7, placeholder: '123456' });
          fill(twoFactor, h('h2', {}, 'Set up two-factor sign-in'),
            h('p', {}, '1. Scan this with an authenticator app (or type the key in by hand).'),
            r.qr ? h('img', { class: 'qr', alt: 'QR code for the authenticator app', src: 'data:image/svg+xml;base64,' + btoa(r.qr) }) : null,
            h('p', { class: 'mono' }, 'Key: ' + r.secret),
            h('form', { class: 'row', onsubmit: async ev => { ev.preventDefault();
              try { await api('POST', 'account/two-factor/enable', { code: code.value }); toast('Two-factor sign-in is on'); route(); } catch (e) { fail(e); } } },
              h('label', {}, '2. Enter the code the app shows', code), h('button', { class: 'btn primary', type: 'submit' }, 'Turn on')));
        } catch (e) { fail(e); } } }, 'Set up'));
  }

  // Other administrator accounts (administrators only).
  let adminsCard = null;
  if (S.role === 'admin') {
    let admins = [];
    try { admins = (await api('GET', 'admins')).admins; } catch (e) {}
    const send = async (path, body, done) => { try { await api('POST', path, body); toast(done); route(); } catch (e) { fail(e); } };
    const roles = [{ value: 'admin', label: 'Administrator (full control)' }, { value: 'readonly', label: 'Read-only (can look, cannot change)' }];
    const accountForm = a => {
      const dlg = $('#dialog');
      const name = h('input', { value: a ? a.name : '', disabled: !!a, placeholder: 'e.g. priya' });
      const role = h('select', {}, roles.map(r => h('option', { value: r.value, selected: a && a.role === r.value }, r.label)));
      const pw = h('input', { type: 'password', autocomplete: 'new-password', placeholder: a ? 'leave empty to keep the current one' : '10+ characters' });
      const reset = h('input', { type: 'checkbox' });
      const form = h('form', { method: 'dialog' }, h('h2', {}, a ? 'Edit account ' + a.name : 'New account'),
        h('div', { class: 'form-grid' }, h('label', {}, 'User name', name), h('label', {}, 'Role', role),
          h('label', { class: 'wide' }, a ? 'New password' : 'Password', pw),
          a && a.two_factor ? h('label', { class: 'check wide' }, reset, 'Remove their two-factor set-up (lost phone)') : null),
        h('div', { class: 'dialog-foot' }, h('button', { class: 'btn', type: 'button', onclick: () => dlg.close() }, 'Cancel'),
          h('button', { class: 'btn primary', type: 'submit' }, 'Save')));
      form.addEventListener('submit', ev => { ev.preventDefault(); dlg.close();
        if (a) send('admins/update', { name: a.name, role: role.value, password: pw.value, reset_two_factor: reset.checked }, 'Account updated');
        else send('admins', { name: name.value, role: role.value, password: pw.value }, 'Account created'); });
      fill(dlg, form); dlg.showModal();
    };
    adminsCard = h('div', { class: 'card' }, h('h2', {}, 'Accounts'),
      table(['User', 'Role', 'Two-factor', ''], admins.map(a => h('tr', {}, h('td', {}, h('b', {}, a.name), a.name === S.user ? ' (you)' : ''),
        h('td', {}, a.role === 'admin' ? 'Administrator' : 'Read-only'), h('td', {}, onOff(a.two_factor)),
        rowActions(sbtn('Edit', () => accountForm(a)),
          a.name === S.user ? null : sbtn('Delete', () => { if (confirm('Delete the account "' + a.name + '"?')) send('admins/delete', { name: a.name }, 'Account deleted'); }, 'danger'))))),
      h('p', {}), h('button', { class: 'btn', onclick: () => accountForm(null) }, 'Add account'));
  }
  // Colours of this web interface, remembered by this browser.
  const swatches = h('div', { class: 'swatches' });
  const drawSwatches = () => fill(swatches, THEMES.map(([id, name]) => h('button', {
    class: 'swatch' + (document.documentElement.dataset.theme === id ? ' on' : ''), type: 'button', 'data-theme': id,
    'aria-pressed': document.documentElement.dataset.theme === id ? 'true' : 'false',
    onclick: () => { look.set('theme', id); drawSwatches(); } }, name)));
  drawSwatches();
  const modeSel = h('select', { onchange: () => look.set('mode', modeSel.value) },
    MODES.map(([id, name]) => h('option', { value: id, selected: document.documentElement.dataset.mode === id }, name)));
  const appearance = h('div', { class: 'card' }, h('h2', {}, 'Appearance'),
    h('p', { class: 'muted' }, 'Colours of this web interface. The choice is remembered by this browser only and changes nothing on the firewall.'),
    swatches, h('p', {}),
    h('div', { class: 'form-grid' }, h('label', {}, 'Light or dark', modeSel)));

  main.append(
    pageHead('Settings', 'Firewall name, management access, colours and backups.'),
    h('div', { class: 'card' }, h('h2', {}, 'Name and management access'),
      h('p', {}, 'Host name: ', h('b', {}, sys.hostname)),
      h('p', {}, 'Management allowed from zones: ', chips(m.allow_zones), ' sources: ', chips(m.allow_sources)),
      h('p', { class: 'muted' }, (m.ssh ? 'SSH allowed. ' : 'SSH blocked. ') + (m.ping ? 'Ping answered.' : 'Ping ignored.')),
      h('button', { class: 'btn', onclick: editSys }, 'Edit')),
    h('form', { class: 'card', onsubmit: changePw }, h('h2', {}, 'Change password (' + S.user + ')'),
      h('div', { class: 'form-grid' }, h('label', {}, 'Current password', oldPw), h('label', {}, 'New password (10+ characters)', newPw)),
      h('p', {}), h('button', { class: 'btn', type: 'submit' }, 'Change password')),
    twoFactor, adminsCard, appearance,
    h('div', { class: 'card' }, h('h2', {}, 'Attack protection'),
      kv([['Forged source addresses', prot.anti_spoof ? 'dropped' : 'not checked'],
        ['Connection floods', prot.flood.enabled && prot.flood.zones.length
          ? 'limited to ' + prot.flood.new_per_second + ' new connections a second per address from ' + prot.flood.zones.join(', ')
          : 'not limited']]),
      h('button', { class: 'btn', onclick: editProt }, 'Edit')),
    h('div', { class: 'card' }, h('h2', {}, 'Backup and restore'),
      h('div', { class: 'row' }, h('button', { class: 'btn', onclick: exportCfg }, 'Download live configuration'),
        h('label', {}, 'Import a configuration into the draft', file))),
    h('div', { class: 'card' }, h('h2', {}, 'Live kernel ruleset'),
      h('p', { class: 'muted' }, 'The nftables rules generated from the live configuration.'),
      h('pre', { class: 'mono' }, ruleset || 'Not available.')));
};

async function route() {
  const name = (location.hash || '#dashboard').slice(1);
  const page = pages[name] || pages.dashboard;
  for (const a of document.querySelectorAll('.nav a')) a.classList.toggle('active', a.getAttribute('href') === '#' + name);
  $('#nav').classList.remove('open');
  const main = h('main', { id: 'main', class: 'main' });
  // Pages pass null for parts they leave out; the browser would print it as text.
  main.append = (...kids) => fill.call(null, main, ...main.childNodes, ...kids);
  try { await page(main); } catch (e) { main.append(h('div', { class: 'card' }, h('p', { class: 'error-text' }, e.message))); }
  $('#main').replaceWith(main);
  // A different page starts at its top; the same page redrawn after a change stays where it was.
  if (route.shown !== name) window.scrollTo(0, 0);
  route.shown = name;
}

boot();
