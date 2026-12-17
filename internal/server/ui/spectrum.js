// The spectrum: each access point is an arc over the frequencies its
// channel covers, as tall as its signal is strong; under each band, how
// busy each channel was. And the time line of deauthentications and
// authentication requests.

const NS = 'http://www.w3.org/2000/svg';

export function s(tag, attrs, ...kids) {
  const el = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v);
  }
  for (const k of kids.flat(Infinity)) {
    if (k == null || k === false) continue;
    el.append(k instanceof Node ? k : document.createTextNode(String(k)));
  }
  return el;
}

const BANDS = {
  '2.4': { lo: 2400, hi: 2486, ticks: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14], freq: (c) => (c === 14 ? 2484 : 2407 + 5 * c), label: '2.4 GHz' },
  '5': { lo: 5160, hi: 5895, ticks: [36, 44, 52, 60, 100, 108, 116, 124, 132, 140, 149, 157, 165], freq: (c) => 5000 + 5 * c, label: '5 GHz' },
  '6': { lo: 5945, hi: 7125, ticks: [1, 33, 65, 97, 129, 161, 193, 225], freq: (c) => 5950 + 5 * c, label: '6 GHz' },
};

// centre works out the middle of a bonded channel from its primary
// channel and width, the way channels pair up in each band.
export function centre(band, ch, width) {
  const b = BANDS[band];
  if (!b) return 0;
  if (band === '2.4') {
    const f = b.freq(ch);
    if (width >= 40) return ch <= 7 ? f + 10 : f - 10;
    return f;
  }
  if (width <= 20) return b.freq(ch);
  const base = band === '5' && ch >= 149 ? 149 : band === '5' ? 36 : 1;
  const span = width / 5; // channel numbers covered
  const first = base + Math.floor((ch - base) / span) * span;
  return b.freq(first) + (width / 2) - 10;
}

const strength = (dbm) => Math.max(0.06, Math.min(1, (dbm + 95) / 65));

const COLOR = { bad: 'arc bad', warn: 'arc warn', info: 'arc', '': 'arc' };

/**
 * spectrum draws one strip per band that has access points or channels.
 * opts.tip(e, net) and opts.open(net) handle hover and click.
 */
export function spectrum(networks, channels, opts) {
  const bands = ['2.4', '5', '6'].filter((b) => networks.some((n) => n.band === b) || channels.some((c) => c.band === b));
  const W = 1000;
  const H = 168;
  const BAR = 34;
  const strips = bands.map((band) => {
    const b = BANDS[band];
    const x = (f) => ((f - b.lo) / (b.hi - b.lo)) * W;
    const base = H - 22;
    const nets = networks.filter((n) => n.band === band && n.channel);
    const floods = nets.filter((n) => n.flood);
    const real = nets.filter((n) => !n.flood).sort((a, c) => (a.signal.avg || -99) - (c.signal.avg || -99));
    const grid = b.ticks.map((t) => s('g', {},
      s('line', { x1: x(b.freq(t)), x2: x(b.freq(t)), y1: 10, y2: base, class: 'grid' }),
      s('text', { x: x(b.freq(t)), y: base + 15, class: 'tick', 'text-anchor': 'middle' }, t)));
    const arc = (n, cls) => {
      const c = centre(band, n.channel, n.width || 20);
      const half = (n.width || 20) / 2 + (band === '2.4' ? 1 : 0);
      const x0 = x(c - half);
      const x1 = x(c + half);
      const top = base - strength(n.signal.n ? n.signal.avg : -90) * (base - 16);
      const k = (x1 - x0) * 0.22;
      const d = `M${x0},${base} C${x0 + k},${top} ${x1 - k},${top} ${x1},${base}`;
      return { d, top, mid: (x0 + x1) / 2, cls };
    };
    const shapes = [];
    for (const n of floods) {
      const a = arc(n);
      shapes.push(s('path', { d: a.d, class: 'arc flood' }));
    }
    const labels = [];
    for (const n of real) {
      const a = arc(n);
      shapes.push(s('path', {
        d: a.d, class: COLOR[n.worst || ''] + (n.policy === 'ours' ? ' ours' : ''), tabindex: 0, role: 'button',
        'aria-label': `${n.ssid || 'hidden'} ${n.bssid}, channel ${n.channel}, ${n.signal.n ? Math.round(n.signal.avg) + ' dBm' : 'no signal'}`,
        onmousemove: (e) => opts.tip(e, n), onmouseleave: opts.hide, onclick: () => opts.open(n),
        onkeydown: (e) => { if (e.key === 'Enter') opts.open(n); },
      }));
      labels.push({ x: a.mid, y: a.top - 6, text: n.ssid || '(hidden)', n });
    }
    // Labels from the strongest down, skipping ones that would overlap.
    const placed = [];
    const text = [];
    for (const l of labels.sort((p, q) => p.y - q.y)) {
      const w = l.text.length * 6.4;
      if (placed.some((p) => Math.abs(p.x - l.x) < (p.w + w) / 2 + 4 && Math.abs(p.y - l.y) < 13)) continue;
      placed.push({ x: l.x, y: l.y, w });
      text.push(s('text', { x: l.x, y: Math.max(11, l.y), class: 'arc-label' + (l.n.worst === 'bad' ? ' bad' : ''), 'text-anchor': 'middle' }, l.text));
    }
    const floodNote = floods.length ? s('text', { x: W - 4, y: 14, class: 'flood-note', 'text-anchor': 'end' }, `${floods.length} flood networks in grey`) : null;
    const chans = channels.filter((c) => c.band === band);
    const bars = chans.map((c) => {
      const f = BANDS[band].freq(c.number);
      const bw = Math.max(5, Math.min(26, x(f + 2) - x(f - 2)));
      const hgt = Math.max(1.5, (Math.min(100, c.utilization) / 100) * (BAR - 6));
      return s('g', { onmousemove: (e) => opts.chanTip(e, c), onmouseleave: opts.hide },
        s('rect', { x: x(f) - bw / 2, y: 2, width: bw, height: BAR - 6, class: 'bar-bg' }),
        s('rect', { x: x(f) - bw / 2, y: BAR - 4 - hgt, width: bw, height: hgt, class: 'bar' + (c.worst === 'warn' || c.worst === 'bad' ? ' hot' : '') }));
    });
    return { band, label: b.label,
      svg: s('svg', { viewBox: `0 0 ${W} ${H}`, class: 'spectrum', role: 'img', 'aria-label': `${b.label} spectrum` },
        s('line', { x1: 0, x2: W, y1: base, y2: base, class: 'axis' }), grid, shapes, text, floodNote),
      bars: s('svg', { viewBox: `0 0 ${W} ${BAR}`, class: 'busy', role: 'img', 'aria-label': `${b.label} channel use` }, bars),
      count: real.length };
  });
  return strips;
}

/** timeline draws deauthentications and authentication requests over the capture. */
export function timeline(bins, opts) {
  const W = 1000;
  const H = 120;
  const base = H - 18;
  const max = Math.max(4, ...bins.map((b) => b.deauth + b.auth));
  const bw = W / Math.max(1, bins.length);
  const cols = bins.map((b, i) => {
    const hd = (b.deauth / max) * (base - 8);
    const ha = (b.auth / max) * (base - 8);
    return s('g', { onmousemove: (e) => opts.tip(e, b), onmouseleave: opts.hide },
      s('rect', { x: i * bw, y: 0, width: bw, height: base, class: 'hit' }),
      ha ? s('rect', { x: i * bw + 1, y: base - ha, width: Math.max(1, bw - 2), height: ha, class: 'auth' }) : null,
      hd ? s('rect', { x: i * bw + 1, y: base - ha - hd, width: Math.max(1, bw - 2), height: hd, class: 'deauth' }) : null);
  });
  const ticks = [];
  if (bins.length > 1) {
    const t0 = Date.parse(bins[0].start);
    const step = Math.max(1, Math.round(bins.length / 6));
    for (let i = 0; i < bins.length; i += step) {
      const sec = Math.round((Date.parse(bins[i].start) - t0) / 1000);
      ticks.push(s('text', { x: i * bw + 2, y: H - 4, class: 'tick' }, sec >= 60 ? `${Math.floor(sec / 60)}m${String(sec % 60).padStart(2, '0')}` : `${sec}s`));
    }
  }
  return s('svg', { viewBox: `0 0 ${W} ${H}`, class: 'timeline', role: 'img', 'aria-label': 'Deauthentications and authentication requests over time' },
    s('line', { x1: 0, x2: W, y1: base, y2: base, class: 'axis' }), cols, ticks,
    s('text', { x: W - 4, y: 12, class: 'tick', 'text-anchor': 'end' }, `peak ${max} a bin`));
}

/** signalBar is a short horizontal bar for a dBm value. */
export function signalBar(dbm) {
  const w = 60;
  const f = strength(dbm);
  return s('svg', { viewBox: `0 0 ${w} 8`, class: 'sig', width: w, height: 8, 'aria-hidden': 'true' },
    s('rect', { x: 0, y: 2, width: w, height: 4, rx: 2, class: 'bar-bg' }),
    s('rect', { x: 0, y: 2, width: Math.max(3, f * w), height: 4, rx: 2, class: 'bar' }));
}
