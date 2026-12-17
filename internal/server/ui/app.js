// skylark panel: hash-routed pages over the JSON API, redrawn when the
// server says a capture changed.
import { spectrum, timeline, signalBar } from './spectrum.js';

const $ = (sel) => document.querySelector(sel);
const page = $('#page');
const tip = $('#tip');

const state = {
  token: '',
  meta: null,
  captures: [],
  cid: sessionStorage.getItem('skylark.capture') || '',
  view: null,
  viewKey: '',
  checks: null,
  netUI: { q: '', band: '', flood: false },
  cliUI: { q: '', only: '' },
  findUI: { level: '', open: new Set() },
  checkText: '',
  checkResult: null,
};

// --- DOM helper; text is always set as text ----------------------------------
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k === 'style') {
      // Through the CSSOM: the page's CSP refuses style attributes.
      for (const decl of v.split(';')) {
        const i = decl.indexOf(':');
        if (i > 0) el.style.setProperty(decl.slice(0, i).trim(), decl.slice(i + 1).trim());
      }
    } else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const k of kids.flat(Infinity)) {
    if (k == null || k === false) continue;
    el.append(k instanceof Node ? k : String(k));
  }
  return el;
}

// --- API -------------------------------------------------------------------------
function withToken(path) {
  if (!state.token) return path;
  return path + (path.includes('?') ? '&' : '?') + 'token=' + encodeURIComponent(state.token);
}

class Unauthorized extends Error {}

async function api(path, opts) {
  const res = await fetch(withToken(path), { cache: 'no-store', ...(opts || {}) });
  if (res.status === 401) throw new Unauthorized();
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(body.error || res.statusText);
  return body;
}

const current = () => state.captures.find((c) => c.id === state.cid) || null;

async function view() {
  const c = current();
  if (!c) return null;
  const key = c.id + ':' + c.version;
  if (state.view && state.viewKey === key) return state.view;
  state.view = await api(`/api/captures/${c.id}`);
  state.viewKey = key;
  return state.view;
}

async function checks() {
  if (!state.checks) state.checks = await api('/api/checks');
  return state.checks;
}

const checkFor = (code) => (state.checks || []).find((c) => c.code === code) || { code, level: 'warn', title: code, why: '', fix: '' };

// --- formatting --------------------------------------------------------------------
const num = (n) => Number(n || 0).toLocaleString('en');
const plural = (n, noun) => `${num(n)} ${noun}${n === 1 ? '' : 's'}`;
const clock = (iso) => (iso && !iso.startsWith('0001') ? new Date(iso).toISOString().slice(11, 19) : '–');
const dbm = (sig) => (sig && sig.n ? `${Math.round(sig.avg)} dBm` : '–');
const mono = (t) => h('span', { class: 'mono' }, t);

function fmtSecs(sec) {
  if (!(sec > 0)) return '0 s';
  if (sec >= 60) sec = Math.round(sec);
  if (sec < 60) return `${sec.toFixed(1)} s`;
  if (sec < 3600) return `${Math.floor(sec / 60)} min ${Math.round(sec % 60)} s`;
  return `${Math.floor(sec / 3600)} h ${Math.floor((sec % 3600) / 60)} min`;
}

function fmtBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1 << 20) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / (1 << 20)).toFixed(1)} MiB`;
}

function showTip(e, ...lines) {
  tip.replaceChildren(...lines);
  tip.hidden = false;
  const pad = 14;
  let x = e.clientX + pad;
  let y = e.clientY + pad;
  if (x + tip.offsetWidth > innerWidth - 8) x = e.clientX - tip.offsetWidth - pad;
  if (y + tip.offsetHeight > innerHeight - 8) y = e.clientY - tip.offsetHeight - pad;
  tip.style.left = `${x}px`;
  tip.style.top = `${y}px`;
}

function hideTip() { tip.hidden = true; }

// --- pieces ------------------------------------------------------------------------
function head(title, sub, ...right) {
  return h('div', { class: 'head' },
    h('div', {}, h('h1', {}, title), sub ? h('p', { class: 'sub' }, sub) : null),
    right.length ? h('div', { class: 'head-right' }, right) : null);
}

function noCapture() {
  page.replaceChildren(head('No capture yet', 'Load one on the Captures page, or start skylark with a file.'),
    h('p', {}, h('a', { class: 'btn', href: '#/captures' }, 'Go to Captures')));
}

const LEVEL = { bad: 'serious', warn: 'warning', info: 'note' };

function level(lv) {
  return h('span', { class: `lv ${lv || 'none'}` }, LEVEL[lv] || 'ok');
}

function security(sec) {
  const label = securityLabel(sec);
  const cls = sec.level === 'open' || sec.level === 'wep' ? 'sec weak' : sec.level === 'wpa' ? 'sec meh' : 'sec';
  return h('span', { class: cls }, label);
}

function securityLabel(sec) {
  const auth = (sec.auth || '').toUpperCase();
  switch (sec.level) {
    case 'open': return 'Open';
    case 'wep': return 'WEP';
    case 'owe': return 'OWE';
    case 'wpa2-wpa3': return `WPA2/WPA3-${auth}`;
    default: return `${sec.level.toUpperCase()}-${auth}`;
  }
}

const POLICY = { ours: 'ours', rogue: 'not listed' };

function policyTag(p) {
  if (!p) return h('span', { class: 'muted' }, '–');
  return h('span', { class: `pol ${p}` }, POLICY[p] || p);
}

function netName(n) { return n.ssid || '(hidden)'; }

function netLink(bssid, label) {
  return h('a', { href: `#/network/${encodeURIComponent(bssid)}` }, label || bssid);
}

function clientLink(mac) {
  return h('a', { class: 'mono', href: `#/client/${encodeURIComponent(mac)}` }, mac);
}

function subjectOf(f) {
  if (f.kind === 'network') return [netLink(f.subject, f.label), ' ', mono(f.subject)];
  if (f.kind === 'client') return clientLink(f.subject);
  if (f.kind === 'channel') return h('a', { href: '#/channels' }, f.label);
  return f.label;
}

function table(cols, rows, cls) {
  return h('div', { class: 'table-wrap' }, h('table', { class: cls || '' },
    h('thead', {}, h('tr', {}, cols.map((c) => h('th', { class: c.num ? 'num' : '' }, c.label)))),
    h('tbody', {}, rows.length ? rows : h('tr', {}, h('td', { class: 'empty', colspan: cols.length }, 'Nothing here.')))));
}

function td(content, cls) { return h('td', { class: cls || '' }, content); }

function facts(list) {
  return h('dl', { class: 'facts' }, list.filter(Boolean).map(([k, v]) => h('div', {}, h('dt', {}, k), h('dd', {}, v))));
}

function netTip(e, n) {
  showTip(e,
    h('strong', {}, netName(n)),
    h('div', { class: 'mono' }, n.bssid),
    h('div', {}, `${n.band} GHz · channel ${n.channel} · ${n.width} MHz`),
    h('div', {}, `${securityLabel(n.security)} · PMF ${n.security.pmf}`),
    h('div', {}, `${dbm(n.signal)} · ${plural(n.clients, 'client')}`),
    n.worst ? h('div', { class: `tip-lv ${n.worst}` }, LEVEL[n.worst]) : null);
}

function chanTip(e, c) {
  showTip(e,
    h('strong', {}, `Channel ${c.number} · ${c.band} GHz`),
    h('div', {}, `${c.utilization.toFixed(1)}% of the air busy`),
    h('div', {}, `${plural(c.frames, 'frame')}, ${num(c.badFcs)} damaged`),
    h('div', {}, plural(c.networks, 'access point')));
}

const openNet = (n) => { location.hash = `#/network/${encodeURIComponent(n.bssid)}`; };

function spectrumBlock(v) {
  const strips = spectrum(v.networks, v.channels, { tip: netTip, chanTip, hide: hideTip, open: openNet });
  if (!strips.length) return h('p', { class: 'muted' }, 'No access point beaconed in this capture.');
  return h('div', { class: 'strips' }, strips.map((st) => h('figure', { class: 'strip' },
    h('figcaption', {}, h('strong', {}, st.label), h('span', { class: 'muted' }, plural(st.count, 'access point'))),
    st.svg, st.bars)));
}

function legend() {
  return h('div', { class: 'legend' },
    h('span', {}, h('i', { class: 'k arc-k' }), 'access point, height is signal'),
    h('span', {}, h('i', { class: 'k arc-k ours' }), 'ours by the policy'),
    h('span', {}, h('i', { class: 'k arc-k bad' }), 'serious'),
    h('span', {}, h('i', { class: 'k arc-k warn' }), 'warning'),
    h('span', {}, h('i', { class: 'k bar-k' }), 'channel use'));
}

// --- Air ---------------------------------------------------------------------------
const VERDICT = { bad: 'Under attack or badly exposed', warn: 'Needs attention', '': 'Clean' };

async function airPage() {
  setNav('air');
  const v = await view();
  if (!v) return noCapture();
  await checks();
  const s = v.summary;
  const bad = v.findings.filter((f) => f.level === 'bad');
  const stats = h('div', { class: 'stats' },
    stat(s.networks - s.floodNetworks, 'access points', s.floodNetworks ? `+${num(s.floodNetworks)} from floods` : `${plural(s.ssids, 'network name')}`),
    stat(s.clients, 'clients', `${num(v.findings.filter((f) => f.code === 'probe-leak').length)} leaking names`),
    stat(s.channels, 'channels', s.badFcs ? `${num(s.badFcs)} damaged frames` : 'no damaged frames'),
    stat(s.bad, 'serious', `${num(s.warn)} warnings, ${num(s.info)} notes`, s.bad ? 'bad' : ''));
  const verdict = h('div', { class: `verdict ${s.worst || 'clean'}` },
    h('strong', {}, VERDICT[s.worst || '']),
    h('span', {}, `${v.info.name} · ${plural(v.info.frames, 'frame')} over ${fmtSecs(s.seconds)}${v.info.live ? ' · live' : ''}`));
  const tl = timeline(v.timeline, {
    tip: (e, b) => showTip(e, h('strong', {}, clock(b.start)), h('div', {}, `${num(b.deauth)} deauthentications`), h('div', {}, `${num(b.auth)} authentication requests`), h('div', { class: 'muted' }, `${num(b.beacons)} beacons`)),
    hide: hideTip,
  });
  page.replaceChildren(
    head('The air', 'Every access point heard, laid over the channels it uses.'),
    verdict, stats,
    h('section', {}, h('div', { class: 'sec-head' }, h('h2', {}, 'Spectrum'), legend()), spectrumBlock(v)),
    h('section', {}, h('div', { class: 'sec-head' }, h('h2', {}, 'Over time'),
      h('div', { class: 'legend' }, h('span', {}, h('i', { class: 'k deauth-k' }), 'deauthentication'), h('span', {}, h('i', { class: 'k auth-k' }), 'authentication request'))), tl),
    h('section', {}, h('div', { class: 'sec-head' }, h('h2', {}, 'Serious'), h('a', { href: '#/findings' }, 'All findings')),
      bad.length ? h('ul', { class: 'flist' }, bad.map((f) => h('li', {},
        h('span', { class: 'when mono' }, clock(f.first)),
        h('div', {}, h('strong', {}, f.title), ' ', h('span', { class: 'muted' }, '·'), ' ', subjectOf(f), h('p', { class: 'muted' }, f.detail)))))
        : h('p', { class: 'muted' }, 'None seen.')));
}

function stat(n, label, sub, cls) {
  return h('div', { class: `stat ${cls || ''}` }, h('b', {}, num(n)), h('span', {}, label), h('small', {}, sub));
}

// --- Networks ------------------------------------------------------------------------
async function networksPage() {
  setNav('networks');
  const v = await view();
  if (!v) return noCapture();
  const ui = state.netUI;
  const bands = [...new Set(v.networks.map((n) => n.band))];
  const floods = v.networks.filter((n) => n.flood).length;
  const rowsOf = () => v.networks.filter((n) => {
    if (n.flood && !ui.flood) return false;
    if (ui.band && n.band !== ui.band) return false;
    const q = ui.q.toLowerCase();
    return !q || (n.ssid || '').toLowerCase().includes(q) || n.bssid.includes(q);
  }).map((n) => h('tr', { class: n.flood ? 'dim' : '' },
    td([netLink(n.bssid, netName(n)), n.revealed ? h('span', { class: 'chip' }, 'revealed') : n.hidden ? h('span', { class: 'chip' }, 'hidden') : null]),
    td(mono(n.bssid)),
    td(`${n.band} · ${n.channel}`),
    td(`${n.width}`, 'num'),
    td(security(n.security)),
    td(n.security.pmf),
    td(h('span', { class: 'sigcell' }, n.signal.n ? signalBar(n.signal.avg) : null, dbm(n.signal))),
    td(num(n.clients), 'num'),
    td(policyTag(n.policy)),
    td(level(n.worst))));
  const body = h('div');
  const draw = () => body.replaceChildren(table([
    { label: 'Name' }, { label: 'BSSID' }, { label: 'Band · ch' }, { label: 'MHz', num: true }, { label: 'Security' },
    { label: 'PMF' }, { label: 'Signal' }, { label: 'Clients', num: true }, { label: 'Policy' }, { label: 'State' }], rowsOf()));
  const search = h('input', { type: 'search', placeholder: 'name or BSSID', value: ui.q, 'aria-label': 'Filter', oninput: (e) => { ui.q = e.target.value; draw(); } });
  const seg = h('div', { class: 'mini-seg', role: 'group', 'aria-label': 'Band' }, ['', ...bands].map((b) => h('button', {
    class: ui.band === b ? 'on' : '', onclick: () => { ui.band = b; networksPage(); },
  }, b ? `${b} GHz` : 'All')));
  const flood = floods ? h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: ui.flood, onchange: (e) => { ui.flood = e.target.checked; draw(); } }), `show ${num(floods)} flood networks`) : null;
  draw();
  page.replaceChildren(head('Networks', `${plural(v.networks.length - floods, 'access point')} broadcasting ${plural(v.summary.ssids, 'name')}.`),
    h('div', { class: 'toolbar' }, search, seg, flood), body);
}

async function networkPage(bssid) {
  setNav('networks');
  const c = current();
  if (!c) return noCapture();
  await checks();
  const n = await api(`/api/captures/${c.id}/networks/${encodeURIComponent(bssid)}`);
  const sec = n.security;
  page.replaceChildren(
    h('p', { class: 'crumb' }, h('a', { href: '#/networks' }, 'Networks'), ' / ', mono(n.bssid)),
    head(netName(n), `${n.bssid} · ${n.band} GHz channel ${n.channel}`, policyTag(n.policy), level(n.worst)),
    h('div', { class: 'cols' },
      h('section', {}, h('h2', {}, 'Radio'), facts([
        ['Band', `${n.band} GHz`], ['Channel', `${n.channel}, ${n.width} MHz wide`],
        ['Standards', (n.standards || []).map((x) => `802.11${x}`).join(', ') || '–'],
        ['Signal', n.signal.n ? `${Math.round(n.signal.avg)} dBm (${n.signal.min} to ${n.signal.max})` : '–'],
        ['Beacon interval', `${n.interval} TU`], ['Country', n.country || '–'],
        ['Heard', `${clock(n.first)} to ${clock(n.last)}`],
        ['Frames', `${plural(n.beacons, 'beacon')}, ${plural(n.probeResps, 'probe response')}, ${num(n.data)} data`],
      ])),
      h('section', {}, h('h2', {}, 'Security'), facts([
        ['Level', security(sec)], ['Ciphers', (sec.ciphers || []).join(', ') || '–'], ['Key management', (sec.akms || []).join(', ') || '–'],
        ['Frame protection', sec.pmf], ['WPS', n.wps ? 'on' : 'off'],
        ['Name', n.hidden ? (n.revealed ? 'hidden, but revealed' : 'hidden') : 'broadcast'],
        n.answered && n.answered.length ? ['Answered as', n.answered.join(', ')] : null,
      ]))),
    h('section', {}, h('h2', {}, `Clients (${num(n.clientList.length)})`), table([{ label: 'MAC' }, { label: 'Signal' }, { label: 'Frames', num: true }, { label: 'Data', num: true }, { label: 'Deauths', num: true }, { label: 'Last' }],
      n.clientList.map((cl) => h('tr', {}, td(clientLink(cl.mac)), td(dbm(cl.signal)), td(num(cl.frames), 'num'), td(fmtBytes(cl.bytes), 'num'), td(num(cl.deauths), 'num'), td(clock(cl.last)))))),
    h('section', {}, h('h2', {}, 'Findings'), findingList(n.findingList)));
}

function findingList(fs) {
  if (!fs.length) return h('p', { class: 'muted' }, 'None.');
  return h('ul', { class: 'flist' }, fs.map((f) => h('li', {},
    level(f.level),
    h('div', {}, h('strong', {}, f.title), h('span', { class: 'code' }, f.code), h('p', {}, f.detail),
      h('p', { class: 'muted small' }, `${plural(f.count, 'time')}, ${clock(f.first)} to ${clock(f.last)}. `, checkFor(f.code).fix)))));
}

// --- Clients -----------------------------------------------------------------------------
async function clientsPage() {
  setNav('clients');
  const c = current();
  if (!c) return noCapture();
  const list = await api(`/api/captures/${c.id}/clients`);
  const ui = state.cliUI;
  const body = h('div');
  const draw = () => body.replaceChildren(table([{ label: 'MAC' }, { label: 'Joined' }, { label: 'Signal' }, { label: 'Frames', num: true }, { label: 'Deauths', num: true }, { label: 'Asked for' }, { label: 'State' }],
    list.filter((cl) => {
      if (ui.only === 'probing' && !(cl.probes || []).length) return false;
      if (ui.only === 'random' && !cl.random) return false;
      const q = ui.q.toLowerCase();
      return !q || cl.mac.includes(q) || (cl.ssid || '').toLowerCase().includes(q) || (cl.probes || []).some((p) => p.toLowerCase().includes(q));
    }).map((cl) => h('tr', {},
      td([clientLink(cl.mac), cl.random ? h('span', { class: 'chip' }, 'random') : null]),
      td(cl.bssid && cl.bssid !== '00:00:00:00:00:00' ? netLink(cl.bssid, cl.ssid || cl.bssid) : h('span', { class: 'muted' }, '–')),
      td(dbm(cl.signal)), td(num(cl.frames), 'num'), td(cl.deauths ? h('b', { class: 'bad-text' }, num(cl.deauths)) : '0', 'num'),
      td((cl.probes || []).length ? h('span', { class: 'probes' }, cl.probes.map((p) => h('span', { class: 'chip probe' }, p))) : h('span', { class: 'muted' }, '–')),
      td(level(cl.worst))))));
  const seg = h('div', { class: 'mini-seg', role: 'group', 'aria-label': 'Show' }, [['', 'All'], ['probing', 'Asking by name'], ['random', 'Random MAC']].map(([k, l]) => h('button', {
    class: ui.only === k ? 'on' : '', onclick: () => { ui.only = k; clientsPage(); },
  }, l)));
  draw();
  page.replaceChildren(head('Clients', 'Stations heard probing, joining or sending data. Names they ask for travel with them.'),
    h('div', { class: 'toolbar' }, h('input', { type: 'search', placeholder: 'MAC or network', value: ui.q, 'aria-label': 'Filter', oninput: (e) => { ui.q = e.target.value; draw(); } }), seg), body);
}

async function clientPage(mac) {
  setNav('clients');
  const c = current();
  if (!c) return noCapture();
  await checks();
  const cl = await api(`/api/captures/${c.id}/clients/${encodeURIComponent(mac)}`);
  const joined = cl.bssid && cl.bssid !== '00:00:00:00:00:00';
  page.replaceChildren(
    h('p', { class: 'crumb' }, h('a', { href: '#/clients' }, 'Clients'), ' / ', mono(cl.mac)),
    head(cl.mac, cl.random ? 'A locally administered, random address.' : 'A fixed hardware address.', level(cl.worst)),
    h('section', {}, facts([
      ['Access point', joined ? [netLink(cl.bssid, cl.ssid || cl.bssid), cl.associated ? '' : h('span', { class: 'muted' }, ' (left or was pushed off)')] : '–'],
      ['Signal', cl.signal.n ? `${Math.round(cl.signal.avg)} dBm (${cl.signal.min} to ${cl.signal.max})` : '–'],
      ['Frames', `${num(cl.frames)}, ${fmtBytes(cl.bytes)}`],
      ['Deauthentications received', num(cl.deauths)],
      ['Heard', `${clock(cl.first)} to ${clock(cl.last)}`],
      ['Asked for', (cl.probes || []).join(', ') || '–'],
    ])),
    h('section', {}, h('h2', {}, 'Findings'), findingList(cl.findingList)));
}

// --- Channels ---------------------------------------------------------------------------
async function channelsPage() {
  setNav('channels');
  const v = await view();
  if (!v) return noCapture();
  if (!v.channels.length) {
    page.replaceChildren(head('Channels', 'This capture has no radiotap header, so it does not say which channel a frame was heard on.'));
    return;
  }
  const rows = v.channels.map((c) => {
    const pct = Math.min(100, c.utilization);
    const bad = c.frames ? (c.badFcs * 100) / c.frames : 0;
    return h('div', { class: `chrow ${c.worst || ''}` },
      h('div', { class: 'chname' }, h('b', {}, c.number), h('span', { class: 'muted' }, `${c.band} GHz · ${c.freq} MHz`)),
      h('div', { class: 'meter', title: `${c.utilization.toFixed(1)}% busy` }, h('span', { class: 'fill', style: `width:${pct}%` }), h('span', { class: 'mark', style: 'left:50%' })),
      h('div', { class: 'chnum' }, `${c.utilization.toFixed(1)}%`),
      h('div', { class: 'chmeta muted' }, `${plural(c.networks, 'AP')} · ${plural(c.frames, 'frame')} · ${bad ? bad.toFixed(1) + '% damaged' : 'none damaged'} · ${dbm(c.signal)}`));
  });
  page.replaceChildren(head('Channels', 'Share of the air frames took on each channel, estimated from their size and rate. The tick marks half.'),
    h('div', { class: 'chlist' }, rows),
    h('section', {}, h('h2', {}, 'Spectrum'), spectrumBlock(v)));
}

// --- Findings -----------------------------------------------------------------------------
async function findingsPage(query) {
  setNav('findings');
  const v = await view();
  if (!v) return noCapture();
  await checks();
  const ui = state.findUI;
  const q = new URLSearchParams(query || '');
  if (q.has('level')) ui.level = q.get('level');
  const counts = { bad: 0, warn: 0, info: 0 };
  for (const f of v.findings) counts[f.level]++;
  const list = v.findings.filter((f) => !ui.level || f.level === ui.level);
  const seg = h('div', { class: 'mini-seg', role: 'group', 'aria-label': 'Level' }, [['', `All ${num(v.findings.length)}`], ['bad', `Serious ${num(counts.bad)}`], ['warn', `Warnings ${num(counts.warn)}`], ['info', `Notes ${num(counts.info)}`]].map(([k, l]) => h('button', {
    class: ui.level === k ? 'on' : '', onclick: () => { ui.level = k; findingsPage(); },
  }, l)));
  const items = list.map((f) => {
    const key = f.code + '|' + f.subject;
    const c = checkFor(f.code);
    const open = ui.open.has(key);
    return h('li', { class: `finding ${f.level}` },
      h('button', { class: 'frow', 'aria-expanded': String(open), onclick: () => { if (open) ui.open.delete(key); else ui.open.add(key); findingsPage(); } },
        level(f.level), h('span', { class: 'ftitle' }, f.title), h('span', { class: 'fsub' }, f.label, f.kind === 'network' && f.label !== f.subject ? h('span', { class: 'mono muted' }, ' ' + f.subject) : null), h('span', { class: 'fcount mono' }, `×${num(f.count)}`), h('span', { class: 'fwhen mono' }, clock(f.last))),
      open ? h('div', { class: 'fbody' },
        h('p', {}, subjectOf(f), ': ', f.detail),
        h('p', { class: 'muted' }, c.why),
        h('p', {}, h('b', {}, 'What to do. '), c.fix),
        h('p', { class: 'muted small' }, `Code ${f.code} · first ${clock(f.first)}, last ${clock(f.last)}`)) : null);
  });
  page.replaceChildren(head('Findings', 'Attacks and broken security first, then weak settings, then things worth knowing. Open one for what it means.'),
    h('div', { class: 'toolbar' }, seg),
    items.length ? h('ul', { class: 'findings' }, items) : h('p', { class: 'muted' }, 'No findings at this level.'));
}

// --- Policy -------------------------------------------------------------------------------
async function copyText(btn, text) {
  try {
    await navigator.clipboard.writeText(text);
    btn.textContent = 'Copied';
  } catch {
    btn.textContent = 'Copy failed';
  }
  setTimeout(() => { btn.textContent = 'Copy'; }, 1500);
}

async function policyPage() {
  setNav('policy');
  const pv = await api('/api/policy');
  const c = current();
  const v = c ? await view() : null;
  const p = pv.policy;
  const heard = new Map((v ? v.networks : []).map((n) => [n.bssid, n]));
  const inForce = p ? h('section', {},
    h('h2', {}, `In force: ${p.source}`),
    table([{ label: 'Network' }, { label: 'Security' }, { label: 'PMF' }, { label: 'Name' }],
      p.networks.map((n) => h('tr', {}, td(h('b', {}, n.ssid)), td(n.security), td(n.pmf), td(n.hidden ? 'hidden' : 'broadcast')))),
    table([{ label: 'Access point' }, { label: 'BSSID' }, { label: 'Network' }, { label: 'Channel' }, { label: 'In this capture' }],
      p.aps.map((a) => {
        const n = heard.get(a.bssid);
        const moved = n && a.channel && n.channel !== a.channel;
        return h('tr', {}, td(a.name || '–'), td(netLink(a.bssid, a.bssid)), td(a.ssid), td(a.channel || 'any'),
          td(n ? (moved ? h('span', { class: 'warn-text' }, `heard on ${n.channel}`) : h('span', { class: 'ok-text' }, `heard, ${dbm(n.signal)}`)) : h('span', { class: 'muted' }, 'not heard')));
      })))
    : h('section', {}, h('h2', {}, 'No policy'), h('p', { class: 'muted' }, 'Without a policy skylark compares networks only with each other. Start it with -policy, or draft one below.'));

  const area = h('textarea', { rows: 9, spellcheck: 'false', 'aria-label': 'Policy to check', placeholder: 'network "Corp Wi-Fi" security wpa2 pmf capable\nap 00:00:5e:00:53:01 ssid "Corp Wi-Fi" channel 1' });
  area.value = state.checkText;
  const out = h('p', { class: 'status-line' });
  const show = () => {
    const r = state.checkResult;
    if (!r) return;
    out.className = r.ok ? 'status-line ok-text' : 'status-line bad-text';
    out.textContent = r.ok ? `Reads fine: ${plural(r.policy.networks.length, 'network')}, ${plural(r.policy.aps.length, 'access point')}.` : r.error;
  };
  const run = async () => {
    state.checkText = area.value;
    state.checkResult = await api('/api/policy/check', { method: 'POST', body: area.value });
    show();
  };
  area.addEventListener('keydown', (e) => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); run(); } });
  show();

  let draft = null;
  if (c) {
    const d = await api(`/api/captures/${c.id}/learn`);
    const pre = h('pre', { class: 'code-block' }, d.text);
    const copy = h('button', { class: 'btn small', onclick: () => copyText(copy, d.text) }, 'Copy');
    draft = h('section', {}, h('div', { class: 'sec-head' }, h('h2', {}, `Drafted from ${c.name}`), h('div', {}, copy, ' ', h('button', { class: 'btn small', onclick: () => { area.value = d.text; state.checkText = d.text; area.focus(); } }, 'Edit below'))),
      h('p', { class: 'muted' }, 'Every network heard, the neighbours’ too. Keep only your own.'), pre,
      d.skipped.length ? h('details', {}, h('summary', {}, `Left out ${plural(d.skipped.length, 'access point')}`),
        h('ul', { class: 'plain' }, d.skipped.map((s) => h('li', {}, mono(s.bssid), ' ', s.ssid || '(hidden)', h('span', { class: 'muted' }, ` · ${s.reason}`))))) : null);
  }
  page.replaceChildren(head('Policy', 'Which networks are ours, how they must be secured and which access points may broadcast them.'),
    inForce, draft,
    h('section', {}, h('h2', {}, 'Check a policy'), area, h('div', { class: 'row' }, h('button', { class: 'btn primary', onclick: run }, 'Check'), h('span', { class: 'muted small' }, 'Ctrl+Enter')), out));
}

// --- Captures -------------------------------------------------------------------------------
async function capturesPage() {
  setNav('captures');
  const statusLine = h('p', { class: 'status-line' });
  const input = h('input', { type: 'file', accept: '.pcap,.pcapng,.cap', hidden: true });
  const drop = h('div', { class: 'drop' },
    h('strong', {}, 'Drop a monitor-mode pcap or pcapng here'),
    h('span', {}, 'or ', h('button', { class: 'linkish', onclick: () => input.click() }, 'choose one'), '. It is read in memory; nothing leaves this machine.'));
  const upload = async (file) => {
    if (!file) return;
    statusLine.className = 'status-line';
    statusLine.textContent = `Reading ${file.name}…`;
    try {
      const info = await api(`/api/captures?name=${encodeURIComponent(file.name)}`, { method: 'POST', body: file });
      pick(info.id);
      statusLine.textContent = `${info.name}: ${plural(info.frames, 'frame')} (${info.link}).`;
      await refreshCaptures();
      location.hash = '#/air';
    } catch (e) {
      if (e instanceof Unauthorized) throw e;
      statusLine.className = 'status-line bad-text';
      statusLine.textContent = e.message;
    }
  };
  input.addEventListener('change', () => upload(input.files[0]));
  drop.addEventListener('dragover', (e) => { e.preventDefault(); drop.classList.add('over'); });
  drop.addEventListener('dragleave', () => drop.classList.remove('over'));
  drop.addEventListener('drop', (e) => { e.preventDefault(); drop.classList.remove('over'); upload(e.dataTransfer.files[0]); });

  const rows = state.captures.map((c) => {
    const skipped = Object.values(c.skipped || {}).reduce((a, b) => a + b, 0);
    return h('tr', {},
      td([h('a', { href: '#/air', onclick: () => pick(c.id) }, c.name), h('div', { class: 'muted small' }, c.source)]),
      td(c.format ? `${c.format} · ${c.link}` : '–'),
      td(num(c.frames), 'num'),
      td(skipped ? h('span', { title: Object.entries(c.skipped).map(([k, n]) => `${k}: ${n}`).join(', ') }, num(skipped)) : '–', 'num'),
      td(c.live ? h('span', { class: 'pol ours' }, 'live') : c.error ? h('span', { class: 'pol rogue', title: c.error }, 'stopped early') : h('span', { class: 'muted' }, 'read')),
      td(h('div', { class: 'actions' }, ['markdown', 'json', 'table'].map((f) => h('a', { class: 'btn small', href: withToken(`/api/captures/${c.id}/report?format=${f}`) }, f === 'table' ? 'text' : f)))));
  });
  page.replaceChildren(head('Captures', 'Files this panel has read. Reports carry the summary and every finding.'),
    table([{ label: 'Name' }, { label: 'Format' }, { label: 'Frames', num: true }, { label: 'Skipped', num: true }, { label: 'State' }, { label: 'Report' }], rows),
    h('section', {}, h('h2', {}, 'Add a capture'),
      state.meta && state.meta.uploads ? [drop, input, statusLine] : h('p', { class: 'muted' }, 'Uploads are turned off for this panel (-max-upload 0). Start it with the files instead.')));
}

// --- About -----------------------------------------------------------------------------------
async function aboutPage() {
  setNav('about');
  const m = state.meta || {};
  const all = await checks();
  page.replaceChildren(head('About', `skylark ${m.version || ''} · ${m.mode || ''} mode`),
    h('div', { class: 'prose' },
      h('p', {}, 'skylark reads captures taken with a wireless card in monitor mode and audits the air: the access points that beacon and how they are secured, the stations that probe for and join them, how busy each channel is, and the attacks the management frames give away. It never sends a frame and never touches the card.'),
      h('h2', {}, 'Why it matters'),
      h('p', {}, 'Most 802.11 management frames are not authenticated. Without management frame protection anyone in range can disconnect a station, announce a network under a familiar name, answer for networks a phone remembers or copy an access point’s address. The frames that do this are plain to see in a capture.'),
      h('h2', {}, 'Policy'),
      h('p', {}, 'A policy names our networks, the security they must use and the access points allowed to broadcast them. Without one, skylark compares access points that share a name with each other. ', h('code', {}, 'skylark learn'), ' drafts a policy from a capture.'),
      h('h2', {}, 'What it checks'),
      h('table', { class: 'kv checks' }, h('tbody', {}, all.map((c) => h('tr', {}, h('th', {}, level(c.level)), h('td', {}, h('strong', {}, c.title), h('span', { class: 'code' }, c.code), h('p', {}, c.why)))))),
      h('h2', {}, 'Privacy'),
      h('p', {}, 'A capture shows every network, device and name asked for nearby. It stays in this process; the panel listens on loopback unless started with ', h('code', {}, '-listen-any'), ', which needs a token.')));
}

// --- token prompt ----------------------------------------------------------------------------------
function askToken() {
  const input = h('input', { type: 'password', placeholder: 'token', 'aria-label': 'API token' });
  const form = h('form', { class: 'token-form', onsubmit: (e) => { e.preventDefault(); state.token = input.value; sessionStorage.setItem('skylark.token', state.token); boot(); } },
    input, h('button', { class: 'btn primary', type: 'submit' }, 'Open'));
  page.replaceChildren(head('Token needed', 'This panel was started with a token. Paste it to continue.'), form);
  input.focus();
}

// --- picker and navigation ---------------------------------------------------------------------------
function pick(id) {
  state.cid = id;
  sessionStorage.setItem('skylark.capture', id);
  renderPicker();
}

function renderPicker() {
  const sel = $('#capture-pick');
  sel.replaceChildren(...(state.captures.length
    ? state.captures.map((c) => h('option', { value: c.id, selected: c.id === state.cid }, `${c.name}${c.live ? ' · live' : ''}`))
    : [h('option', { value: '' }, 'no capture')]));
}

$('#capture-pick').addEventListener('change', (e) => { pick(e.target.value); route(); });

function setNav(name) {
  for (const a of document.querySelectorAll('.seg a')) {
    if (a.dataset.page === name) a.setAttribute('aria-current', 'page');
    else a.removeAttribute('aria-current');
  }
}

let busy = false;
let again = false;

async function route(keep) {
  if (busy) { again = true; return; }
  busy = true;
  hideTip();
  const [path, query] = (location.hash || '#/air').split('?');
  const [, name, ...rest] = path.split('/');
  const arg = decodeURIComponent(rest.join('/'));
  const y = keep ? window.scrollY : 0;
  try {
    switch (name) {
      case 'networks': await networksPage(); break;
      case 'network': await networkPage(arg); break;
      case 'clients': await clientsPage(); break;
      case 'client': await clientPage(arg); break;
      case 'channels': await channelsPage(); break;
      case 'findings': await findingsPage(keep ? '' : query); break;
      case 'policy': await policyPage(); break;
      case 'captures': await capturesPage(); break;
      case 'about': await aboutPage(); break;
      default: await airPage();
    }
    if (keep) window.scrollTo(0, y);
  } catch (e) {
    if (e instanceof Unauthorized) askToken();
    else page.replaceChildren(head('Something went wrong', e.message));
  } finally {
    busy = false;
    if (again) { again = false; route(true); }
  }
}

window.addEventListener('hashchange', () => { route(); page.focus({ preventScroll: true }); window.scrollTo(0, 0); });

async function refreshCaptures() {
  state.captures = await api('/api/captures');
  if (!current() && state.captures.length) state.cid = state.captures[0].id;
  renderPicker();
}

let lastRefresh = 0;
let pending = null;

function onCaptures(list) {
  const before = current();
  state.captures = list;
  if (!current() && list.length) state.cid = list[0].id;
  renderPicker();
  const now = current();
  if (!now || (before && before.version === now.version && before.id === now.id)) return;
  // Redraw at most every two seconds while a capture grows, and never
  // under someone typing.
  clearTimeout(pending);
  const wait = Math.max(0, 2000 - (Date.now() - lastRefresh));
  pending = setTimeout(() => {
    const name = (location.hash || '').split('/')[1];
    const active = document.activeElement;
    if (name === 'about' || name === 'policy' || (active && (active.tagName === 'INPUT' || active.tagName === 'TEXTAREA'))) return;
    lastRefresh = Date.now();
    route(true);
  }, wait);
}

function stream() {
  const conn = $('#conn');
  const es = new EventSource(withToken('/api/stream'));
  es.addEventListener('hello', (e) => { conn.className = 'conn on'; conn.title = 'connected'; onCaptures(JSON.parse(e.data)); });
  es.addEventListener('captures', (e) => onCaptures(JSON.parse(e.data)));
  es.onerror = () => { conn.className = 'conn off'; conn.title = 'reconnecting'; };
}

async function boot() {
  const params = new URLSearchParams(location.search);
  state.token = params.get('token') || sessionStorage.getItem('skylark.token') || state.token;
  if (params.get('token')) {
    sessionStorage.setItem('skylark.token', state.token);
    history.replaceState(null, '', location.pathname + location.hash);
  }
  try {
    state.meta = await api('/api/meta');
  } catch (e) {
    if (e instanceof Unauthorized) return askToken();
    page.replaceChildren(head('Cannot reach skylark', e.message));
    return;
  }
  state.captures = state.meta.captures;
  if (!current() && state.captures.length) state.cid = state.captures[0].id;
  renderPicker();
  stream();
  route();
}

boot();
