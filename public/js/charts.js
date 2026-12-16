/* Graphiques SVG sans dépendance : courbe (réticule + infobulle), colonnes empilées, barres horizontales. */

export const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

const tip = () => document.getElementById('tooltip');

export function showTip(html, x, y) {
  const t = tip();
  t.innerHTML = html;
  t.hidden = false;
  const { width, height } = t.getBoundingClientRect();
  let left = x + 14;
  let top = y + 14;
  if (left + width > window.innerWidth - 8) left = x - width - 14;
  if (top + height > window.innerHeight - 8) top = y - height - 14;
  t.style.left = `${Math.max(8, left)}px`;
  t.style.top = `${Math.max(8, top)}px`;
}
export function hideTip() { tip().hidden = true; }

function niceMax(v) {
  if (v <= 4) return 4;
  const pow = 10 ** Math.floor(Math.log10(v));
  for (const m of [1, 2, 2.5, 4, 5, 6, 8, 10]) if (m * pow >= v) return m * pow;
  return 10 * pow;
}

const fmtDay = (iso) => { const [, m, d] = iso.split('-'); return `${d}/${m}`; };

function colPath(x, y, w, h, r = 4) {
  r = Math.min(r, w / 2, h);
  if (h <= 0) return '';
  return `M${x},${y + h}V${y + r}a${r},${r} 0 0 1 ${r},${-r}h${w - 2 * r}a${r},${r} 0 0 1 ${r},${r}V${y + h}Z`;
}
function hbarPath(x, y, w, h, r = 4) {
  r = Math.min(r, h / 2, w);
  if (w <= 0) return '';
  return `M${x},${y}h${w - r}a${r},${r} 0 0 1 ${r},${r}v${h - 2 * r}a${r},${r} 0 0 1 ${-r},${r}h${-(w - r)}Z`;
}

/**
 * Courbe de l'indice météo (0-100) avec lignes de seuil nommées.
 * @param {HTMLElement} el
 * @param {Array<{date:string,index:number,level:string,open:number}>} data
 * @param {{levels: Record<string,string>, thresholds: Array<{value:number,label:string}>}} opts
 */
export function lineChart(el, data, opts) {
  const W = el.clientWidth || 600;
  const H = el.clientHeight || 230;
  const m = { l: 30, r: 96, t: 10, b: 24 };
  const iw = W - m.l - m.r;
  const ih = H - m.t - m.b;
  if (!data.length) { el.innerHTML = `<svg viewBox="0 0 ${W} ${H}"><text class="empty" x="${W / 2}" y="${H / 2}" text-anchor="middle">Aucune donnée</text></svg>`; return; }
  const x = (i) => m.l + (data.length === 1 ? iw / 2 : (i / (data.length - 1)) * iw);
  const y = (v) => m.t + ih - (v / 100) * ih;

  const pts = data.map((d, i) => `${x(i).toFixed(1)},${y(d.index).toFixed(1)}`);
  const line = `M${pts.join('L')}`;
  const area = `${line}L${x(data.length - 1).toFixed(1)},${y(0)}L${x(0).toFixed(1)},${y(0)}Z`;
  const ticks = [0, 25, 50, 75, 100];
  const xticks = [];
  const step = Math.max(1, Math.round(data.length / 6));
  for (let i = 0; i < data.length; i += step) xticks.push(i);
  const last = data[data.length - 1];

  el.innerHTML = `
  <svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Indice météo quotidien sur ${data.length} jours ; valeur actuelle ${last.index} sur 100 (${esc(opts.levels[last.level])}).">
    <g class="grid">${ticks.filter((t) => t === 100).map((t) => `<line x1="${m.l}" x2="${m.l + iw}" y1="${y(t)}" y2="${y(t)}"/>`).join('')}</g>
    ${ticks.map((t) => `<text x="${m.l - 8}" y="${y(t) + 3.5}" text-anchor="end">${t}</text>`).join('')}
    ${opts.thresholds.map((t) => `<line class="ref" x1="${m.l}" x2="${m.l + iw}" y1="${y(t.value)}" y2="${y(t.value)}"/>
      <text class="ref-label" x="${m.l + iw + 8}" y="${y(t.value) + 3.5}">${esc(t.label)} ${t.value}</text>`).join('')}
    <line class="baseline" x1="${m.l}" x2="${m.l + iw}" y1="${y(0)}" y2="${y(0)}"/>
    ${xticks.map((i) => `<text x="${x(i)}" y="${H - 6}" text-anchor="middle">${fmtDay(data[i].date)}</text>`).join('')}
    <path class="area" d="${area}"/>
    <path class="line" d="${line}"/>
    <circle class="end-dot" cx="${x(data.length - 1)}" cy="${y(last.index)}" r="4.5"/>
    <text class="end-label" x="${x(data.length - 1) + 8}" y="${y(last.index) - 8}">${last.index}</text>
    <g class="hover" visibility="hidden">
      <line class="crosshair" y1="${m.t}" y2="${m.t + ih}"/>
      <circle class="hover-dot" r="4.5"/>
    </g>
    <rect class="hit" x="${m.l}" y="${m.t}" width="${iw}" height="${ih}"/>
  </svg>`;

  const svg = el.querySelector('svg');
  const hover = svg.querySelector('.hover');
  const hit = svg.querySelector('.hit');
  hit.addEventListener('mousemove', (ev) => {
    const r = svg.getBoundingClientRect();
    const px = ((ev.clientX - r.left) / r.width) * W;
    const i = Math.max(0, Math.min(data.length - 1, Math.round(((px - m.l) / iw) * (data.length - 1))));
    const d = data[i];
    hover.setAttribute('visibility', 'visible');
    hover.querySelector('line').setAttribute('x1', x(i));
    hover.querySelector('line').setAttribute('x2', x(i));
    hover.querySelector('circle').setAttribute('cx', x(i));
    hover.querySelector('circle').setAttribute('cy', y(d.index));
    showTip(`<div class="tt-title">${new Date(d.date).toLocaleDateString('fr-FR', { weekday: 'short', day: 'numeric', month: 'long' })}</div>
      <div class="tt-row"><span>Indice météo</span><b>${d.index} / 100</b></div>
      <div class="tt-row"><span>Niveau</span><b>${esc(opts.levels[d.level])}</b></div>
      <div class="tt-row"><span>CVE ouvertes</span><b>${d.open}</b></div>`, ev.clientX, ev.clientY);
  });
  hit.addEventListener('mouseleave', () => { hover.setAttribute('visibility', 'hidden'); hideTip(); });
}

/**
 * Colonnes empilées (une colonne par semaine, segments par niveau).
 * @param {{keys:string[], labels:Record<string,string>, onClick?:Function}} opts
 */
export function stackedColumns(el, data, opts) {
  const W = el.clientWidth || 400;
  const H = el.clientHeight || 230;
  const m = { l: 28, r: 8, t: 10, b: 24 };
  const iw = W - m.l - m.r;
  const ih = H - m.t - m.b;
  const totals = data.map((d) => opts.keys.reduce((s, k) => s + d[k], 0));
  const max = niceMax(Math.max(1, ...totals));
  const band = iw / data.length;
  const bw = Math.min(24, band * 0.62);
  const y = (v) => m.t + ih - (v / max) * ih;
  const ticks = [0, max / 4, max / 2, (3 * max) / 4, max].filter((t) => Number.isInteger(t));
  const gap = 2;

  const cols = data.map((d, i) => {
    const cx = m.l + band * i + (band - bw) / 2;
    let acc = 0;
    const present = opts.keys.filter((k) => d[k] > 0);
    const segs = present.map((k, j) => {
      const y0 = y(acc);
      acc += d[k];
      const y1 = y(acc);
      const top = j === present.length - 1;
      const h = Math.max(0, y0 - y1 - (j > 0 ? gap : 0));
      const yy = y1;
      return top
        ? `<path class="seg seg-${k}" d="${colPath(cx, yy, bw, h)}"/>`
        : `<rect class="seg seg-${k}" x="${cx}" y="${yy}" width="${bw}" height="${h}"/>`;
    }).join('');
    return `<g class="col" data-i="${i}"><rect class="hit" x="${m.l + band * i}" y="${m.t}" width="${band}" height="${ih}"/>${segs}</g>`;
  }).join('');

  const every = data.length > 8 ? 2 : 1;
  el.innerHTML = `
  <svg viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(opts.aria ?? 'Nouvelles détections par semaine')} sur ${data.length} semaines, total ${totals.reduce((a, b) => a + b, 0)}.">
    <g class="grid">${ticks.filter((t) => t > 0).map((t) => `<line x1="${m.l}" x2="${m.l + iw}" y1="${y(t)}" y2="${y(t)}"/>`).join('')}</g>
    ${ticks.map((t) => `<text x="${m.l - 6}" y="${y(t) + 3.5}" text-anchor="end">${t.toLocaleString('fr-FR')}</text>`).join('')}
    <line class="baseline" x1="${m.l}" x2="${m.l + iw}" y1="${y(0)}" y2="${y(0)}"/>
    ${data.map((d, i) => (i % every === (data.length - 1) % every ? `<text x="${m.l + band * i + band / 2}" y="${H - 6}" text-anchor="middle">${fmtDay(d.start)}</text>` : '')).join('')}
    ${cols}
  </svg>`;

  el.querySelectorAll('.col').forEach((g) => {
    const d = data[Number(g.dataset.i)];
    const total = opts.keys.reduce((s, k) => s + d[k], 0);
    g.addEventListener('mousemove', (ev) => showTip(`<div class="tt-title">Semaine du ${fmtDay(d.start)} au ${fmtDay(d.end)}</div>
      ${opts.keys.map((k) => `<div class="tt-row"><span><i class="dot ${k}"></i>${esc(opts.labels[k])}</span><b>${d[k]}</b></div>`).join('')}
      <div class="tt-row"><span>${esc(opts.totalLabel ?? 'Total détectées')}</span><b>${total}</b></div>
      ${d.resolved == null ? '' : `<div class="tt-row"><span>Résolues dans la semaine</span><b>${d.resolved}</b></div>`}`, ev.clientX, ev.clientY));
    g.addEventListener('mouseleave', hideTip);
  });
}

/** Colonnes d'une seule série ; seuls le maximum et la dernière valeur sont étiquetés. */
export function columns(el, rows, opts) {
  const W = el.clientWidth || 320;
  const H = el.clientHeight || 170;
  const m = { l: 4, r: 4, t: 22, b: 22 };
  const fmt = new Intl.NumberFormat('fr-FR');
  const max = Math.max(1, ...rows.map((r) => r.value));
  const peak = rows.findIndex((r) => r.value === max);
  const band = (W - m.l - m.r) / rows.length;
  const bw = Math.min(24, band * 0.66);
  const ih = H - m.t - m.b;
  el.innerHTML = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(opts.label)} : ${rows.map((r) => `${esc(r.title)} ${r.value}`).join(', ')}">
    <line class="baseline" x1="${m.l}" x2="${W - m.r}" y1="${m.t + ih}" y2="${m.t + ih}"/>
    ${rows.map((r, i) => {
      const x = m.l + band * i;
      const h = (r.value / max) * ih;
      const shown = i === rows.length - 1 || (i === peak && rows.length - 1 - i > 2);
      return `<g class="col" data-i="${i}"><rect class="hit" x="${x}" y="0" width="${band}" height="${H}"/><path class="bar" d="${colPath(x + (band - bw) / 2, m.t + ih - h, bw, h)}"/>
        ${shown ? `<text class="bar-label" x="${i === rows.length - 1 ? W - m.r : x + band / 2}" y="${m.t + ih - h - 6}" text-anchor="${i === rows.length - 1 ? 'end' : 'middle'}">${fmt.format(r.value)}</text>` : ''}
        ${(rows.length - 1 - i) % 3 === 0 ? `<text x="${x + band / 2}" y="${H - 5}" text-anchor="middle">${esc(r.label)}</text>` : ''}</g>`;
    }).join('')}</svg>`;
  el.querySelectorAll('.col').forEach((g) => {
    const r = rows[Number(g.dataset.i)];
    g.addEventListener('mousemove', (ev) => showTip(`<div class="tt-title">${esc(r.title)}</div><div class="tt-row"><span>${esc(opts.label)}</span><b>${fmt.format(r.value)}</b></div>`, ev.clientX, ev.clientY));
    g.addEventListener('mouseleave', hideTip);
  });
}

/** Barres horizontales (une série), étiquette de valeur en bout de barre. */
export function hbars(el, rows, opts = {}) {
  const W = el.clientWidth || 400;
  const H = el.clientHeight || 230;
  if (!rows.length) { el.innerHTML = `<svg viewBox="0 0 ${W} ${H}"><text class="empty" x="${W / 2}" y="${H / 2}" text-anchor="middle">Aucune CVE ouverte</text></svg>`; return; }
  const labelW = Math.min(150, W * 0.38);
  const m = { l: labelW, r: 32, t: 4, b: 4 };
  const iw = W - m.l - m.r;
  const band = Math.min(28, (H - m.t - m.b) / rows.length);
  const bh = Math.min(16, band * 0.62);
  const max = Math.max(1, ...rows.map((r) => r.value));
  const trunc = (s, n) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);
  const maxChars = Math.floor(labelW / 7);

  el.innerHTML = `
  <svg viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(opts.ariaLabel ?? '')}">
    <line class="baseline" x1="${m.l}" x2="${m.l}" y1="${m.t}" y2="${m.t + band * rows.length}"/>
    ${rows.map((r, i) => {
      const yy = m.t + band * i + (band - bh) / 2;
      const w = (r.value / max) * iw;
      return `<g class="row" data-i="${i}">
        <rect class="hit" x="0" y="${m.t + band * i}" width="${W}" height="${band}"/>
        <text class="cat-label" x="${m.l - 8}" y="${yy + bh / 2 + 4}" text-anchor="end">${esc(trunc(r.label, maxChars))}</text>
        <path class="bar" d="${hbarPath(m.l, yy, w, bh)}"/>
        <text class="bar-label" x="${m.l + w + 6}" y="${yy + bh / 2 + 4}">${r.value}</text>
      </g>`;
    }).join('')}
  </svg>`;

  el.querySelectorAll('.row').forEach((g) => {
    const r = rows[Number(g.dataset.i)];
    g.addEventListener('mousemove', (ev) => showTip(opts.tooltip(r), ev.clientX, ev.clientY));
    g.addEventListener('mouseleave', hideTip);
    if (opts.onClick) g.addEventListener('click', () => { hideTip(); opts.onClick(r); });
  });
}

/* ------------------------------ Icônes météo ------------------------------ */
const CLOUD = 'M18 50h29a10 10 0 0 0 1.5-19.9A14 14 0 0 0 21.5 27 11.5 11.5 0 0 0 18 50z';
export function weatherIcon(level) {
  const c = `var(--w-${level})`;
  switch (level) {
    case 'unknown':
      return `<svg class="weather-icon" viewBox="0 0 64 64" aria-hidden="true"><path d="${CLOUD}" fill="var(--text-2)"/></svg>`;
    case 'storm':
      return `<svg class="weather-icon" viewBox="0 0 64 64" aria-hidden="true">
        <path d="${CLOUD}" fill="var(--text-2)" opacity=".9"/>
        <path d="M34 42l-8 12h7l-4 10 12-15h-7l4-7z" fill="${c}" stroke="var(--surface)" stroke-width="1.5" stroke-linejoin="round"/></svg>`;
    case 'alert':
      return `<svg class="weather-icon" viewBox="0 0 64 64" aria-hidden="true">
        <path d="${CLOUD}" transform="translate(0,-4)" fill="var(--text-2)" opacity=".85"/>
        <g stroke="${c}" stroke-width="3" stroke-linecap="round"><path d="M22 52l-3 7M32 52l-3 7M42 52l-3 7"/></g></svg>`;
    case 'moderate':
      return `<svg class="weather-icon" viewBox="0 0 64 64" aria-hidden="true">
        <g transform="translate(10,-6)"><circle cx="32" cy="24" r="10" fill="${c}"/>
        <g stroke="${c}" stroke-width="3" stroke-linecap="round"><path d="M32 7v4M47 24h4M44 12l-3 3M20 12l3 3M44 36l-3-3"/></g></g>
        <path d="${CLOUD}" transform="translate(-4,4)" fill="var(--text-2)" opacity=".8"/></svg>`;
    default:
      return `<svg class="weather-icon" viewBox="0 0 64 64" aria-hidden="true">
        <circle cx="32" cy="32" r="12" fill="${c}"/>
        <g stroke="${c}" stroke-width="3.5" stroke-linecap="round"><path d="M32 8v6M32 50v6M8 32h6M50 32h6M15 15l4 4M45 45l4 4M49 15l-4 4M19 45l-4 4"/></g></svg>`;
  }
}
