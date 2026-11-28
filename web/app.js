/* CyberShield dashboard - vanilla JS, no build step. All server data is rendered with
   textContent / DOM nodes (never innerHTML) so complaint data cannot inject markup. */
'use strict';

const S = {
  token: null, user: null, meta: null, map: null, heat: null, dLayer: null, miniMap: null,
  charts: {}, alerts: [], selectedAlert: null, selectedCase: null, drill: null, es: null,
  filters: { layer: 'forecast', category: '', state: '', district: '', range: '7', start: '', end: '' },
  netTab: 'clusters', mapTimer: null, bellTimer: null,
};

// ------------------------------------------------------------------ helpers
const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

function el(tag, attrs, ...kids) {
  const n = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v == null || v === false) continue;
      if (k === 'class') n.className = v;
      else if (k === 'text') n.textContent = v;
      else if (k === 'style') n.style.cssText = v;
      else if (k.startsWith('on') && typeof v === 'function') n.addEventListener(k.slice(2), v);
      else n.setAttribute(k, v === true ? '' : v);
    }
  }
  for (const k of kids.flat(Infinity)) {
    if (k == null || k === false) continue;
    n.append(k instanceof Node ? k : document.createTextNode(String(k)));
  }
  return n;
}
const clear = (node, ...kids) => { node.replaceChildren(...kids.flat(Infinity).filter(Boolean)); return node; };

const store = {
  get(k) { try { return sessionStorage.getItem(k); } catch { return null; } },
  set(k, v) { try { v == null ? sessionStorage.removeItem(k) : sessionStorage.setItem(k, v); } catch { /* private mode */ } },
};

async function api(path, { method = 'GET', body, form, raw } = {}) {
  const headers = {};
  if (S.token) headers.Authorization = 'Bearer ' + S.token;
  let payload;
  if (form) payload = form;
  else if (body !== undefined) { headers['Content-Type'] = 'application/json'; payload = JSON.stringify(body); }
  const r = await fetch(path, { method, headers, body: payload });
  if (r.status === 401 && S.token) { logout(); throw new Error('Session expired - please sign in again'); }
  if (!r.ok) {
    let msg = r.statusText;
    try { const j = await r.json(); msg = typeof j.detail === 'string' ? j.detail : JSON.stringify(j.detail); } catch { /* not json */ }
    throw new Error(msg || `HTTP ${r.status}`);
  }
  if (raw) return r;
  return (r.headers.get('content-type') || '').includes('json') ? r.json() : r.text();
}

const IST = { timeZone: 'Asia/Kolkata' };
function fmtTime(ts, withDate = true) {
  if (ts == null) return '-';
  const o = withDate ? { day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit', hour12: false } : { hour: '2-digit', minute: '2-digit', hour12: false };
  return new Date(ts * 1000).toLocaleString('en-IN', { ...IST, ...o });
}
function ago(ts) {
  const s = Date.now() / 1000 - ts;
  if (s < 0) return 'in ' + dur(-s);
  if (s < 60) return 'just now';
  return dur(s) + ' ago';
}
function dur(s) {
  if (s < 3600) return Math.round(s / 60) + 'm';
  if (s < 86400) return (s / 3600).toFixed(s < 36000 ? 1 : 0) + 'h';
  return (s / 86400).toFixed(1) + 'd';
}
const nf = new Intl.NumberFormat('en-IN');
const num = (x, d = 0) => (x == null ? '-' : Number(x).toLocaleString('en-IN', { maximumFractionDigits: d, minimumFractionDigits: d }));
const pct = (x, d = 0) => (x == null ? '-' : (x * 100).toFixed(d) + '%');
function inr(x) {
  if (x == null) return '-';
  if (x >= 1e7) return '₹' + (x / 1e7).toFixed(2) + ' Cr';
  if (x >= 1e5) return '₹' + (x / 1e5).toFixed(1) + ' L';
  return '₹' + nf.format(Math.round(x));
}
const cssVar = (n) => getComputedStyle(document.documentElement).getPropertyValue(n).trim();
const lvlColor = (lvl) => cssVar({ LOW: '--st-low', MEDIUM: '--st-medium', HIGH: '--st-high', CRITICAL: '--st-critical' }[lvl] || '--st-low');
const lvl = (level) => el('span', { class: 'lvl ' + level }, el('i'), level.charAt(0) + level.slice(1).toLowerCase());
const chip = (text, attrs = {}) => el('span', { class: 'chip ' + (attrs.class || ''), title: attrs.title, onclick: attrs.onclick }, text);
const districtName = (code) => (S.meta.districts.find((d) => d.code === code) || { name: code }).name;
const stateName = (code) => (S.meta.states.find((s) => s.code === code) || { name: code }).name;
const bankName = (code) => (S.meta.banks.find((b) => b.code === code) || { name: code }).name;
const catLabel = (code) => (S.meta.categories.find((c) => c.code === code) || { label: code }).label;
const isAdmin = () => S.user && S.user.role === 'i4c_admin';
const isBank = () => S.user && S.user.role === 'bank_officer';
const statusLabel = (s) => (s || '').replace(/_/g, ' ').toLowerCase().replace(/^\w/, (c) => c.toUpperCase());
const WINDOW_TEXT = { IMMINENT: 'Cash-out imminent', OPEN: 'Window open', LIKELY_PASSED: 'Likely already withdrawn' };
const FEATURE_LABELS = {
  acct_share: "Account's past cash-out locations", acct_n: 'Account history volume', net_share: 'Device-network cash-out locations',
  net_n: 'Device-network history volume', phone_share: 'Phone-linked cash-out locations', phone_n: 'Phone-linked history volume',
  bank_share: "Bank's cash-out pattern", cat_share: 'Crime-category pattern', glob_share: 'National hotspot share',
  is_branch: 'Account home-branch district', branch_km: 'Distance from home branch', victim_km: 'Distance from victim',
  center_km: 'Distance from network centre', category: 'Crime category', payment_mode: 'Payment mode', log_amount: 'Amount',
  log_delay_h: 'Reporting delay', fraud_hour: 'Hour of fraud',
};

function toast(title, body, cls = '', onclick = null) {
  const t = el('div', { class: 'toast ' + cls, role: 'status', onclick: () => { onclick && onclick(); t.remove(); } }, el('b', { text: title }), body);
  $('#toasts').append(t);
  setTimeout(() => t.remove(), 7000);
}
const fail = (e) => toast('Something went wrong', e.message || String(e), 'error');

function bar(frac, color) {
  return el('div', { class: 'bar' }, el('span', { style: `width:${Math.max(2, Math.min(100, frac * 100))}%;${color ? 'background:' + color : ''}` }));
}

function selectFill(sel, items, { value = (x) => x.code, label = (x) => x.name, keepFirst = true } = {}) {
  const first = keepFirst ? sel.options[0] : null;
  clear(sel, first, items.map((x) => el('option', { value: value(x) }, label(x))));
}

function toLocalInput(ts) {
  const d = new Date(ts * 1000);
  return new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
}
const fromLocalInput = (v) => (v ? new Date(v).getTime() / 1000 : null);

async function openHtml(path) {
  const r = await api(path, { raw: true });
  const blob = new Blob([await r.text()], { type: 'text/html' });
  const url = URL.createObjectURL(blob);
  const w = window.open(url, '_blank', 'noopener');
  if (!w) toast('Pop-up blocked', 'Allow pop-ups to view the report.');
  setTimeout(() => URL.revokeObjectURL(url), 60000);
}

// ------------------------------------------------------------------ charts
function baseChart(extra = {}) {
  const ink2 = cssVar('--ink-2');
  return {
    responsive: true, maintainAspectRatio: false, animation: false,
    interaction: { mode: 'index', intersect: false },
    plugins: { legend: { display: false, labels: { color: ink2, boxWidth: 10, boxHeight: 10, useBorderRadius: true, borderRadius: 2 } },
      tooltip: { backgroundColor: cssVar('--surface'), titleColor: cssVar('--ink'), bodyColor: cssVar('--ink'), borderColor: cssVar('--line-strong'), borderWidth: 1, padding: 8, boxPadding: 4 } },
    scales: {
      x: { grid: { display: false }, ticks: { color: ink2, maxRotation: 0, autoSkipPadding: 8 }, border: { color: cssVar('--axis') } },
      y: { beginAtZero: true, grid: { color: cssVar('--grid') }, ticks: { color: ink2, precision: 0 }, border: { display: false } },
    },
    ...extra,
  };
}
function mkChart(canvas, cfg) {
  const key = canvas.id;
  if (S.charts[key]) S.charts[key].destroy();
  S.charts[key] = new Chart(canvas, cfg);
}
const barDs = (data, color, label) => ({ label, data, backgroundColor: color || cssVar('--series-1'), borderRadius: 4, borderSkipped: 'start', maxBarThickness: 22, categoryPercentage: 0.8, barPercentage: 0.9 });

// ------------------------------------------------------------------ boot & auth
async function boot() {
  try { S.meta = await (await fetch('/api/meta')).json(); } catch (e) { document.body.textContent = 'CyberShield API unreachable.'; return; }
  S.token = store.get('cs_token');
  if (S.token) {
    try { S.user = await api('/api/auth/me'); return enterApp(); } catch { S.token = null; store.set('cs_token', null); }
  }
  showLogin();
}

function showLogin() {
  $('#app-view').classList.add('hidden');
  $('#login-view').classList.remove('hidden');
  if (S.meta && S.meta.demo_mode) {
    $('#demo-users').classList.remove('hidden');
    const demo = [['admin', 'I4C national'], ['jh.cyber', 'Jharkhand state'], ['jamtara.io', 'Jamtara district'], ['rj.cyber', 'Rajasthan state'], ['nuh.io', 'Nuh district'], ['bk03.nodal', 'Bank BK03']];
    clear($('#demo-chips'), demo.map(([u, l]) => chip(`${u} · ${l}`, { class: 'clickable', onclick: () => { $('#username').value = u; $('#password').value = $('#demo-pw').textContent; } })));
  }
  $('#username').focus();
}

$('#login-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const err = $('#login-error');
  err.classList.add('hidden');
  try {
    const out = await api('/api/auth/login', { method: 'POST', body: { username: $('#username').value.trim(), password: $('#password').value } });
    S.token = out.access_token;
    S.user = out.user;
    store.set('cs_token', S.token);
    $('#password').value = '';
    enterApp();
  } catch (e) { err.textContent = e.message; err.classList.remove('hidden'); }
});

function logout() {
  if (S.es) S.es.close();
  S.es = null; S.token = null; S.user = null; S.currentView = null;
  S.selectedAlert = null; S.selectedCase = null; S.drill = null; S.alerts = [];  // never leak selection across sessions
  store.set('cs_token', null);
  location.hash = '';
  showLogin();
}
$('#logout').addEventListener('click', logout);
$('#bell').addEventListener('click', () => { $('#a-status').value = 'OPEN'; location.hash = '#/alerts'; });

function jurisdiction(u) {
  if (u.role === 'i4c_admin') return 'National';
  if (u.role === 'state_officer') return stateName(u.state_code);
  if (u.role === 'district_officer') return `${districtName(u.district_code)}, ${u.state_code}`;
  if (u.role === 'bank_officer') return bankName(u.bank_code);
  return '';
}

let appInitialised = false;
function enterApp() {
  $('#login-view').classList.add('hidden');
  $('#app-view').classList.remove('hidden');
  $('#who-name').textContent = S.user.full_name || S.user.username;
  $('#who-role').textContent = `${S.user.role_label} · ${jurisdiction(S.user)}`;
  $$('.admin-only').forEach((n) => n.classList.toggle('hidden', !isAdmin()));
  $$('.lea-only').forEach((n) => n.classList.toggle('hidden', isBank()));
  $('#nav-foot').classList.toggle('hidden', !S.meta.demo_mode);
  if (isBank()) S.netTab = 'suspects';
  if (!appInitialised) { initControls(); appInitialised = true; }
  startStream();
  refreshBell();
  route();
}

// ------------------------------------------------------------------ routing
const LOADERS = { map: loadMap, alerts: loadAlerts, predict: initPredict, networks: loadNetworks, cases: loadCases, model: loadModel, ops: loadOps };
function route() {
  if (!S.user) return;
  const parts = location.hash.replace(/^#\/?/, '').split('/');
  let view = parts[0] || 'map';
  if (!LOADERS[view] || (view === 'ops' && !isAdmin())) view = 'map';
  const id = parts[1] ? Number(parts[1]) : null;
  if (view === S.currentView && id && (view === 'alerts' || view === 'cases')) {  // same view: just open the item
    (view === 'alerts' ? openAlert : openCase)(id);
    return;
  }
  S.currentView = view;
  $$('.view').forEach((v) => v.classList.toggle('active', v.id === 'view-' + view));
  $$('#nav a').forEach((a) => a.classList.toggle('active', a.dataset.view === view));
  LOADERS[view](id);
  if (view === 'map' && S.map) setTimeout(() => S.map.invalidateSize(), 50);
}
window.addEventListener('hashchange', route);

function initControls() {
  const m = S.meta;
  selectFill($('#f-category'), m.categories, { value: (c) => c.code, label: (c) => c.label });
  selectFill($('#f-state'), m.states);
  fillDistricts();
  $('#layer-seg').addEventListener('click', (e) => {
    const b = e.target.closest('button'); if (!b) return;
    S.filters.layer = b.dataset.layer;
    $$('#layer-seg button').forEach((x) => x.classList.toggle('on', x === b));
    $$('.obs-only').forEach((n) => n.classList.toggle('hidden', S.filters.layer !== 'observed'));
    syncCustom();
    loadMap();
  });
  $('#f-category').addEventListener('change', (e) => { S.filters.category = e.target.value; loadMap(); });
  $('#f-state').addEventListener('change', (e) => { S.filters.state = e.target.value; S.filters.district = ''; fillDistricts(); loadMap(true); });
  $('#f-district').addEventListener('change', (e) => { S.filters.district = e.target.value; if (e.target.value) openDrill(e.target.value); else { S.drill = null; loadMap(true); } });
  $('#f-range').addEventListener('change', (e) => { S.filters.range = e.target.value; syncCustom(); loadMap(); });
  $('#f-start').addEventListener('change', (e) => { S.filters.start = e.target.value; loadMap(); });
  $('#f-end').addEventListener('change', (e) => { S.filters.end = e.target.value; loadMap(); });
  $('#map-refresh').addEventListener('click', () => loadMap());

  selectFill($('#a-sev'), m.severities, { value: (s) => s, label: (s) => statusLabel(s) + ' and above' });
  selectFill($('#a-type'), Object.entries(m.alert_types), { value: ([k]) => k, label: ([k]) => statusLabel(k) });
  const st = $('#a-status');
  m.alert_statuses.forEach((s) => st.append(el('option', { value: s }, statusLabel(s))));
  ['#a-status', '#a-sev', '#a-type'].forEach((id) => $(id).addEventListener('change', () => loadAlerts()));
  let qTimer;
  $('#a-q').addEventListener('input', () => { clearTimeout(qTimer); qTimer = setTimeout(() => loadAlerts(), 300); });
  $('#net-seg').addEventListener('click', (e) => {
    const b = e.target.closest('button'); if (!b) return;
    S.netTab = b.dataset.tab;
    loadNetworks();
  });
  $('#c-new').addEventListener('click', newCaseForm);
}

function fillDistricts() {
  const ds = S.meta.districts.filter((d) => !S.filters.state || d.state_code === S.filters.state);
  selectFill($('#f-district'), ds, { label: (d) => `${d.name} (${d.state_code})` });
  $('#f-district').value = S.filters.district;
}
function syncCustom() {
  $$('.custom-only').forEach((n) => n.classList.toggle('hidden', S.filters.layer !== 'observed' || S.filters.range !== 'custom'));
}

// ------------------------------------------------------------------ live stream
function setLive(on, text) {
  const n = $('#live-status');
  n.classList.toggle('on', on);
  n.querySelector('span').textContent = text || (on ? 'Live' : 'Reconnecting…');
}
async function startStream() {
  if (S.es) S.es.close();
  try {
    const { token } = await api('/api/auth/stream-token', { method: 'POST' });
    S.es = new EventSource('/api/v1/alerts/stream?token=' + encodeURIComponent(token));
  } catch { setLive(false); setTimeout(() => S.user && startStream(), 8000); return; }
  S.es.addEventListener('hello', () => setLive(true));
  ['alert.created', 'alert.updated', 'alert.outcome'].forEach((t) =>
    S.es.addEventListener(t, (ev) => { try { onAlertEvent(t, JSON.parse(ev.data).alert); } catch (e) { console.error(e); } }));
  S.es.onerror = () => { setLive(false); S.es.close(); setTimeout(() => S.user && startStream(), 5000); };
}

function onAlertEvent(type, a) {
  const i = S.alerts.findIndex((x) => x.id === a.id);
  if (i >= 0) S.alerts[i] = a; else if (type === 'alert.created') S.alerts.unshift(a);
  if ($('#view-alerts').classList.contains('active')) renderAlertList(a.id);
  if (S.selectedAlert === a.id && $('#view-alerts').classList.contains('active')) openAlert(a.id, false);
  if (type === 'alert.created' && (a.severity === 'CRITICAL' || a.severity === 'HIGH')) {
    toast(`${a.severity} · ${a.ref}`, a.title, a.severity, () => { location.hash = '#/alerts/' + a.id; });
  }
  if (type === 'alert.outcome' && a.outcome) {
    toast(`Bank feed · ${a.ref}`, a.outcome.top3_hit ? 'Cash-out observed inside the predicted top-3 locations.' : 'Cash-out observed outside the predicted list.', '', () => { location.hash = '#/alerts/' + a.id; });
  }
  clearTimeout(S.bellTimer);
  S.bellTimer = setTimeout(refreshBell, 800);
  if ($('#view-map').classList.contains('active')) { clearTimeout(S.mapTimer); S.mapTimer = setTimeout(() => loadMap(), 8000); }
}
async function refreshBell() {
  try {
    const s = await api('/api/v1/alerts/summary');
    S.summary = s;
    $('#bell-count').textContent = s.unacknowledged > 999 ? '999+' : s.unacknowledged;
  } catch { /* ignore */ }
}

// ------------------------------------------------------------------ risk map
// leaflet.heat draws via getImageData, which throws on a 0x0 canvas (map container hidden while
// another view is shown). Skip those frames; the next moveend after invalidateSize redraws.
if (L.HeatLayer) {
  const redraw = L.HeatLayer.prototype._redraw;
  L.HeatLayer.prototype._redraw = function () {
    if (!this._map || !this._heat._width || !this._heat._height) { this._frame = null; return undefined; }
    return redraw.call(this);
  };
}

function initMap() {
  S.map = L.map('map', { preferCanvas: true, zoomSnap: 0.5 }).setView([23.2, 80.5], 5);
  L.tileLayer(S.meta.tile_url, { maxZoom: 13, attribution: '&copy; OpenStreetMap contributors' }).addTo(S.map);
  S.heat = L.heatLayer([], { radius: 26, blur: 22, maxZoom: 9, minOpacity: 0.3,
    gradient: { 0.15: '#fde6d4', 0.35: '#f9b27e', 0.55: '#f47230', 0.8: '#c2410c', 1.0: '#7c2d12' } }).addTo(S.map);
  S.dLayer = L.layerGroup().addTo(S.map);
  const legend = L.control({ position: 'bottomright' });
  legend.onAdd = () => {
    S.legendEl = el('div', { class: 'legend' });
    return S.legendEl;
  };
  legend.addTo(S.map);
}
// Always-visible names for the districts that matter (useful without basemap tiles too).
// Greedy placement in screen space: highest risk first, try right then left, skip on collision.
function placeLabels() {
  if (!S.labelLayer) { S.labelLayer = L.layerGroup().addTo(S.map); S.map.on('zoomend', placeLabels); }
  S.labelLayer.clearLayers();
  const placed = [];
  const hits = (a) => placed.some((b) => a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h);
  for (const { r, radius } of [...(S.labelRows || [])].sort((a, b) => b.v - a.v)) {
    const pt = S.map.latLngToContainerPoint([r.lat, r.lon]);
    const w = r.name.length * 7 + 12, h = 17, gap = radius + 4;
    const options = [{ dir: 'right', box: { x: pt.x + gap, y: pt.y - h / 2, w, h }, off: [gap, 0] },
      { dir: 'left', box: { x: pt.x - gap - w, y: pt.y - h / 2, w, h }, off: [-gap, 0] }];
    const pick = options.find((o) => !hits(o.box));
    if (!pick) continue;
    placed.push(pick.box);
    L.tooltip({ permanent: true, direction: pick.dir, className: 'map-label', offset: pick.off, interactive: false })
      .setLatLng([r.lat, r.lon]).setContent(el('span', { text: r.name })).addTo(S.labelLayer);
  }
}

function renderLegend() {
  const forecast = S.filters.layer === 'forecast';
  clear(S.legendEl,
    el('b', { text: forecast ? 'Predicted cash-out intensity' : 'Observed cash-outs' }),
    el('div', { class: 'ramp' }), el('div', { class: 'ends' }, el('span', { text: 'low' }), el('span', { text: 'high' })),
    forecast ? el('div', { style: 'margin-top:6px' }, el('b', { text: 'District risk' }), el('br'),
      ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((l) => el('div', null, lvl(l)))) : null);
}

function mapQuery() {
  const f = S.filters, q = new URLSearchParams({ layer: f.layer });
  if (f.category) q.set('category', f.category);
  if (f.state) q.set('state', f.state);
  if (f.layer === 'observed') {
    const now = Date.now() / 1000;
    if (f.range === 'custom') {
      if (f.start) q.set('start', new Date(f.start + 'T00:00:00+05:30').getTime() / 1000);
      if (f.end) q.set('end', new Date(f.end + 'T23:59:59+05:30').getTime() / 1000);
    } else { q.set('start', now - Number(f.range) * 86400); q.set('end', now); }
  }
  return q;
}

async function loadMap(fit = false) {
  // Lazy: Leaflet (and the heat canvas) must be created while the container is visible,
  // otherwise the 0x0 canvas makes the heat layer throw on its first draw.
  if (!S.map) initMap();
  renderLegend();
  const f = S.filters;
  $('#map-sub').textContent = f.layer === 'forecast'
    ? 'Predicted cash-out hotspots for the next 24 hours (forecast + exposure from open complaints)'
    : 'Cash withdrawals reported by banks for complaint-linked accounts';
  try {
    const data = await api('/api/v1/risk/heatmap?' + mapQuery());
    S.mapData = data;
    S.heat.setOptions({ max: 1 });
    S.heat.setLatLngs(data.points);
    S.dLayer.clearLayers();
    const rows = data.districts;
    const top = Math.max(1e-9, ...rows.map((r) => (f.layer === 'forecast' ? r.risk_score : r.observed_cashouts)));
    for (const r of rows) {
      const v = f.layer === 'forecast' ? r.risk_score : r.observed_cashouts;
      if (!v) continue;
      const color = f.layer === 'forecast' ? lvlColor(r.risk_level) : cssVar('--series-1');
      const m = L.circleMarker([r.lat, r.lon], { radius: 5 + 15 * Math.sqrt(v / top), color: cssVar('--surface'), weight: 2, fillColor: color, fillOpacity: 0.92 });
      const tip = f.layer === 'forecast'
        ? el('div', null, el('b', { text: `${r.name}, ${r.state_code}` }), el('br'), lvl(r.risk_level), ` index ${num(r.risk_index)}`, el('br'),
          `Forecast ${num(r.forecast_24h, 1)} · open-complaint exposure ${num(r.pending_exposure, 1)}`, el('br'), `${inr(r.amount_at_risk)} at risk`)
        : el('div', null, el('b', { text: `${r.name}, ${r.state_code}` }), el('br'), `${num(r.observed_cashouts)} cash-outs · ${inr(r.observed_amount)}`);
      m.bindTooltip(tip, { direction: 'top', offset: [0, -4] });
      m.on('click', () => openDrill(r.code));
      m.addTo(S.dLayer);
    }
    S.labelRows = rows.map((r) => ({ r, v: f.layer === 'forecast' ? r.risk_score : r.observed_cashouts }))
      .filter((x) => (f.layer === 'forecast' ? ['HIGH', 'CRITICAL'].includes(x.r.risk_level) : x.v >= top * 0.25))
      .map((x) => ({ ...x, radius: 5 + 15 * Math.sqrt(x.v / top) }));
    placeLabels();
    renderMapKpis(data);
    $('#map-updated').textContent = 'Updated ' + fmtTime(data.generated_at, false) + ' IST';
    if (S.drill) openDrill(S.drill, false); else renderRanking(rows);
    if (fit && f.state && rows.length) S.map.flyToBounds(L.latLngBounds(rows.map((r) => [r.lat, r.lon])).pad(0.4), { duration: 0.6 });
    if (fit && !f.state) S.map.flyTo([23.2, 80.5], 5, { duration: 0.6 });
  } catch (e) { fail(e); }
}

function kpi(label, value, note) {
  return el('div', { class: 'card kpi' }, el('div', { class: 'label', text: label }), el('div', { class: 'value num', text: value }), note ? el('div', { class: 'note', text: note }) : null);
}
function renderMapKpis(data) {
  const rows = data.districts;
  if (S.filters.layer === 'forecast') {
    const sum = (k) => rows.reduce((a, r) => a + (r[k] || 0), 0);
    const hc = rows.filter((r) => r.risk_level === 'HIGH' || r.risk_level === 'CRITICAL');
    const open = S.summary ? Object.values(S.summary.open_by_severity).reduce((a, b) => a + b, 0) : null;
    clear($('#map-kpis'),
      kpi('Predicted cash-outs, next 24h', num(sum('forecast_24h'), 0), 'spatio-temporal forecast'),
      kpi('Expected from open complaints', num(sum('pending_exposure'), 1), 'not yet withdrawn, last 48h'),
      kpi('Amount at risk', inr(sum('amount_at_risk')), 'probability-weighted'),
      kpi('High / critical districts', num(hc.length), hc.slice(0, 3).map((r) => r.name).join(', ')),
      kpi('Open alerts (your scope)', open == null ? '-' : num(open)));
  } else {
    const n = rows.reduce((a, r) => a + r.observed_cashouts, 0);
    const amt = rows.reduce((a, r) => a + r.observed_amount, 0);
    clear($('#map-kpis'),
      kpi('Cash-outs reported', num(n)), kpi('Amount withdrawn', inr(amt)),
      kpi('Districts affected', num(rows.length)), kpi('Top district', rows[0] ? rows[0].name : '-', rows[0] ? `${num(rows[0].observed_cashouts)} cash-outs` : ''));
  }
}

function renderRanking(rows) {
  const forecast = S.filters.layer === 'forecast';
  const top = Math.max(1e-9, ...rows.map((r) => (forecast ? r.risk_index : r.observed_cashouts)));
  const body = rows.slice(0, 25).map((r, i) => el('tr', { class: 'clickable', onclick: () => openDrill(r.code) },
    el('td', { class: 'faint num', text: i + 1 }),
    el('td', null, el('div', { style: 'font-weight:600', text: r.name }), el('div', { class: 'faint', text: r.state })),
    forecast ? el('td', null, lvl(r.risk_level), bar(r.risk_index / 100, lvlColor(r.risk_level))) : el('td', null, bar(r.observed_cashouts / top)),
    forecast ? el('td', { class: 'r num', text: num(r.forecast_24h, 1) }) : el('td', { class: 'r num', text: num(r.observed_cashouts) }),
    el('td', { class: 'r num', text: forecast ? inr(r.amount_at_risk) : inr(r.observed_amount) })));
  clear($('#side-panel'),
    el('div', { class: 'head' }, el('b', { text: forecast ? 'Districts ranked by predicted risk' : 'Districts ranked by observed cash-outs' }),
      el('div', { class: 'faint', text: 'Click a district to drill down' })),
    el('div', { class: 'scroll' }, rows.length ? el('table', { class: 'data' },
      el('thead', null, el('tr', null, el('th', { text: '#' }), el('th', { text: 'District' }), el('th', { text: forecast ? 'Risk' : 'Share' }),
        el('th', { class: 'r', text: forecast ? 'Forecast' : 'Cash-outs' }), el('th', { class: 'r', text: forecast ? 'At risk' : 'Amount' }))),
      el('tbody', null, body)) : el('div', { class: 'empty', text: 'No data for these filters.' })));
}

async function openDrill(code, fly = true) {
  S.drill = code;
  $('#f-district').value = S.meta.districts.some((d) => d.code === code && (!S.filters.state || d.state_code === S.filters.state)) ? code : '';
  const q = new URLSearchParams();
  if (S.filters.category) q.set('category', S.filters.category);
  const mq = mapQuery();
  if (S.filters.layer === 'observed') { mq.get('start') && q.set('start', mq.get('start')); mq.get('end') && q.set('end', mq.get('end')); }
  try {
    const d = await api(`/api/v1/risk/districts/${code}?` + q);
    if (fly) S.map.flyTo([d.district.lat, d.district.lon], 8, { duration: 0.6 });
    renderDrill(d);
  } catch (e) { fail(e); }
}

function renderDrill(d) {
  const r = d.risk || {};
  const back = el('button', { class: 'btn small', onclick: () => { S.drill = null; S.filters.district = ''; $('#f-district').value = ''; renderRanking(S.mapData.districts); S.map.flyTo([23.2, 80.5], 5, { duration: 0.6 }); } }, '← All districts');
  const total = d.daily.reduce((a, x) => a + x.count, 0);
  const totalAmt = d.daily.reduce((a, x) => a + (x.amount || 0), 0);
  const days = Math.max(1, Math.round((d.end - d.start) / 86400));
  const body = el('div', { class: 'scroll' }, el('div', { class: 'card-pad stack' },
    el('div', { class: 'grid-2' },
      el('div', null, el('div', { class: 'faint', text: 'Risk next 24h' }), r.risk_level ? el('div', { style: 'font-size:20px;font-weight:700' }, lvl(r.risk_level), ' ', num(r.risk_index)) : '-'),
      el('div', null, el('div', { class: 'faint', text: 'Forecast / open exposure' }), el('div', { style: 'font-size:20px;font-weight:700', class: 'num', text: `${num(r.forecast_24h, 1)} / ${num(r.pending_exposure, 1)}` })),
      el('div', null, el('div', { class: 'faint', text: `Cash-outs, last ${days} days` }), el('div', { style: 'font-size:20px;font-weight:700', class: 'num', text: num(total) })),
      el('div', null, el('div', { class: 'faint', text: 'Amount withdrawn' }), el('div', { style: 'font-size:20px;font-weight:700', text: inr(totalAmt) }))),
    el('div', null, el('h4', { text: 'Cash-outs by hour of day (IST)' }), el('div', { class: 'chart-box' }, el('canvas', { id: 'ch-hour', 'aria-label': 'Cash-outs by hour', role: 'img' }))),
    el('div', null, el('h4', { text: 'Daily cash-outs' }), el('div', { class: 'chart-box' }, el('canvas', { id: 'ch-daily', 'aria-label': 'Daily cash-outs', role: 'img' }))),
    el('div', null, el('h4', { text: 'By crime category' }), el('div', { class: 'chart-box', style: `height:${40 + 26 * Math.max(1, d.categories.length)}px` }, el('canvas', { id: 'ch-cat', role: 'img', 'aria-label': 'Cash-outs by category' }))),
    el('div', null, el('h4', { text: 'Most-used cash points' }), d.top_points.length ? el('table', { class: 'data' },
      el('thead', null, el('tr', null, el('th', { text: 'Point' }), el('th', { text: 'Type' }), el('th', { class: 'r', text: 'Cash-outs' }), el('th', { class: 'r', text: 'Amount' }))),
      el('tbody', null, d.top_points.map((p) => el('tr', { class: 'clickable', onclick: () => S.map.flyTo([p.lat, p.lon], 12, { duration: 0.6 }) },
        el('td', { class: 'mono', text: p.point_id }), el('td', { text: S.meta.cash_point_kinds[p.channel] || p.channel }),
        el('td', { class: 'r num', text: num(p.n) }), el('td', { class: 'r num', text: inr(p.amount) }))))) : el('div', { class: 'faint', text: 'No cash-outs in this period.' })),
    el('div', null, el('h4', { text: 'Beneficiary banks' }), el('div', { class: 'row' }, d.banks.map((b) => chip(`${b.bank} · ${b.n}`)))),
    el('div', null, el('h4', { text: 'Recent alerts for this district' }), d.alerts.length ? d.alerts.map(alertItem) : el('div', { class: 'faint', text: 'No alerts in your scope.' })),
    d.recent_cashouts.length ? el('div', null, el('h4', { text: 'Latest reported cash-outs' }), el('div', { class: 'table-wrap', style: 'max-height:260px' }, el('table', { class: 'data' },
      el('thead', null, el('tr', null, el('th', { text: 'When' }), el('th', { text: 'Point' }), el('th', { text: 'Complaint' }), el('th', { class: 'r', text: 'Amount' }))),
      el('tbody', null, d.recent_cashouts.map((w) => el('tr', null, el('td', { class: 'nowrap', text: fmtTime(w.withdrawal_time) }),
        el('td', { class: 'mono', text: w.point_id || '-' }), el('td', { class: 'mono', text: w.complaint_id }), el('td', { class: 'r num', text: inr(w.amount) })))))) ) : null));
  clear($('#side-panel'), el('div', { class: 'head spread' }, el('div', null, el('b', { style: 'font-size:15px', text: `${d.district.name}, ${d.district.state}` }),
    el('div', { class: 'faint', text: S.filters.category ? catLabel(S.filters.category) : 'All categories' })), back), body);

  mkChart($('#ch-hour'), { type: 'bar', data: { labels: [...Array(24).keys()].map((h) => String(h).padStart(2, '0')), datasets: [barDs(d.hourly_ist, null, 'Cash-outs')] },
    options: baseChart({ plugins: { ...baseChart().plugins, tooltip: { ...baseChart().plugins.tooltip, callbacks: { title: (i) => `${i[0].label}:00-${i[0].label}:59 IST` } } } }) });
  const dl = d.daily.map((x) => new Date(x.day * 1000).toLocaleDateString('en-IN', { ...IST, day: '2-digit', month: 'short' }));
  mkChart($('#ch-daily'), { type: 'line', data: { labels: dl, datasets: [{ label: 'Cash-outs', data: d.daily.map((x) => x.count), borderColor: cssVar('--series-1'), backgroundColor: cssVar('--series-1'), borderWidth: 2, pointRadius: 0, pointHoverRadius: 5, pointHitRadius: 12, tension: 0.25 }] },
    options: baseChart() });
  mkChart($('#ch-cat'), { type: 'bar', data: { labels: d.categories.map((c) => catLabel(c.category)), datasets: [barDs(d.categories.map((c) => c.n), null, 'Cash-outs')] },
    options: baseChart({ indexAxis: 'y', interaction: { mode: 'nearest', axis: 'y', intersect: false },
      scales: { x: { beginAtZero: true, grid: { color: cssVar('--grid') }, ticks: { color: cssVar('--ink-2'), precision: 0 }, border: { display: false } }, y: { grid: { display: false }, ticks: { color: cssVar('--ink-2') }, border: { color: cssVar('--axis') } } } }) });
}

// ------------------------------------------------------------------ alerts
function alertItem(a) {
  const meta = [chip(statusLabel(a.type)), chip(statusLabel(a.status))];
  if (a.window_status) meta.push(chip(WINDOW_TEXT[a.window_status] || a.window_status));
  if (a.complaints > 1) meta.push(chip(`${a.complaints} complaints`));
  if (a.outcome) meta.push(el('span', { class: 'chip ' + (a.outcome.top3_hit ? 'hit' : 'miss') }, a.outcome.top3_hit ? '✓ cash-out in top-3' : '✗ cash-out elsewhere'));
  return el('div', { class: `alert-item ${a.severity}${S.selectedAlert === a.id ? ' selected' : ''}`, 'data-id': a.id, tabindex: 0, role: 'button',
    onclick: () => { location.hash = '#/alerts/' + a.id; }, onkeydown: (e) => { if (e.key === 'Enter') location.hash = '#/alerts/' + a.id; } },
    el('div', { class: 'spread' }, el('span', null, lvl(a.severity), ' ', el('span', { class: 'mono faint', text: a.ref })), el('span', { class: 'faint', title: fmtTime(a.created_at), text: ago(a.created_at) })),
    el('div', { class: 't', text: a.title }), el('div', { class: 's', text: a.summary }), el('div', { class: 'meta' }, meta));
}

async function loadAlerts(selectId) {
  const q = new URLSearchParams({ limit: 200 });
  const st = $('#a-status').value, sev = $('#a-sev').value, ty = $('#a-type').value, text = $('#a-q').value.trim();
  if (st) q.set('status', st);
  if (sev) q.set('min_severity', sev);
  if (ty) q.set('type', ty);
  if (text) q.set('q', text);
  try {
    const { alerts } = await api('/api/v1/alerts?' + q);
    S.alerts = alerts;
    renderAlertList();
    const id = selectId || S.selectedAlert || (alerts[0] && alerts[0].id);
    if (id) openAlert(id); else clear($('#alert-detail'), el('div', { class: 'empty', text: 'No alerts match these filters.' }));
  } catch (e) { fail(e); }
}

function renderAlertList(flashId) {
  const box = $('#alert-list');
  if (!S.alerts.length) { clear(box, el('div', { class: 'empty', text: 'No alerts match these filters.' })); return; }
  clear(box, S.alerts.map((a) => {
    const n = alertItem(a);
    if (a.id === flashId) n.classList.add('flash');
    return n;
  }));
}

async function openAlert(id, scroll = true) {
  S.selectedAlert = id;
  $$('#alert-list .alert-item').forEach((n) => n.classList.toggle('selected', Number(n.dataset.id) === id));
  try {
    const a = await api('/api/v1/alerts/' + id);
    renderAlertDetail(a);
    if (scroll && window.innerWidth < 1180) $('#alert-detail').scrollIntoView({ behavior: 'smooth' });
  } catch (e) { clear($('#alert-detail'), el('div', { class: 'empty', text: e.message })); }
}

function predictionBlock(pred, mapId) {
  const top = pred.districts;
  return el('div', null,
    el('div', { class: 'row', style: 'margin-bottom:4px' },
      chip(WINDOW_TEXT[pred.window.status] || pred.window.status, { class: pred.window.status === 'IMMINENT' ? 'miss' : '' }),
      el('span', { class: 'muted', text: pred.window.status === 'LIKELY_PASSED'
        ? 'Cash-out probably already happened - prioritise trail tracing and freezing onward transfers.'
        : `Median cash-out ${fmtTime(pred.window.median_at)} IST · 90% by ${fmtTime(pred.window.p90_at)} IST` })),
    el('div', { class: 'faint', style: 'margin-bottom:6px', text: `Top-3 cover ${pct(pred.top3_probability)} of probability · basis: ${statusLabel(pred.context.basis)} · ${pred.context.linked_accounts} linked accounts` }),
    top.map((d) => el('div', { class: 'pred-row' },
      el('div', { class: 'rank', text: d.rank }),
      el('div', null, el('div', { class: 'name', text: `${d.name}, ${d.state}` }),
        el('ul', null, d.drivers.map((x) => el('li', { text: x }))),
        d.cash_points.length ? el('div', { class: 'points' }, d.cash_points.map((p) => chip(`${p.point_id} · ${S.meta.cash_point_kinds[p.kind] || p.kind}`, { title: `${p.bank} · ${p.lat}, ${p.lon}` }))) : null),
      el('div', null, el('div', { class: 'prob num', text: pct(d.probability) }), bar(d.probability)))),
    el('div', { id: mapId, class: 'mini-map', style: 'margin-top:12px' }));
}

function drawMiniMap(id, districts, observed = []) {
  if (S.miniMap) { S.miniMap.remove(); S.miniMap = null; }
  const node = document.getElementById(id);
  if (!node) return;
  const m = L.map(node, { zoomControl: true, attributionControl: false, scrollWheelZoom: false });
  L.tileLayer(S.meta.tile_url, { maxZoom: 13 }).addTo(m);
  const pts = [];
  districts.forEach((d) => {
    L.circleMarker([d.lat, d.lon], { radius: 6 + 18 * Math.sqrt(d.probability), color: cssVar('--surface'), weight: 2, fillColor: cssVar('--series-1'), fillOpacity: 0.85 })
      .bindTooltip(`#${d.rank} ${d.name} ${pct(d.probability)}`).addTo(m);
    pts.push([d.lat, d.lon]);
    (d.cash_points || []).forEach((p) => {
      L.circleMarker([p.lat, p.lon], { radius: 4, color: cssVar('--surface'), weight: 1.5, fillColor: cssVar('--series-2'), fillOpacity: 1 }).bindTooltip(`${p.point_id} (${p.kind})`).addTo(m);
      pts.push([p.lat, p.lon]);
    });
  });
  observed.forEach((o) => {
    const dd = S.meta.districts.find((x) => x.code === o.district);
    if (!dd) return;
    L.circleMarker([dd.lat, dd.lon], { radius: 9, color: cssVar('--st-critical'), weight: 3, fill: false }).bindTooltip(`Observed cash-out: ${dd.name}`).addTo(m);
    pts.push([dd.lat, dd.lon]);
  });
  if (pts.length) m.fitBounds(L.latLngBounds(pts).pad(0.3), { maxZoom: 9 }); else m.setView([23, 80], 4);
  S.miniMap = m;
}

function renderAlertDetail(a) {
  const pay = a.payload || {};
  const pred = pay.prediction;
  const note = el('textarea', { placeholder: 'Note for the action log (optional)', rows: 2, maxlength: 2000 });
  const status = el('select', null, S.meta.alert_statuses.map((s) => el('option', { value: s, selected: s === a.status }, statusLabel(s))));
  const update = el('button', { class: 'btn primary small', onclick: async () => {
    try { await api(`/api/v1/alerts/${a.id}/status`, { method: 'POST', body: { status: status.value, note: note.value } }); toast('Alert updated', `${a.ref} → ${statusLabel(status.value)}`); openAlert(a.id, false); refreshBell(); } catch (e) { fail(e); }
  } }, 'Update status');
  const ack = a.status === 'NEW' ? el('button', { class: 'btn small', onclick: async () => {
    try { await api(`/api/v1/alerts/${a.id}/status`, { method: 'POST', body: { status: 'ACKNOWLEDGED', note: note.value } }); openAlert(a.id, false); refreshBell(); } catch (e) { fail(e); }
  } }, 'Acknowledge') : null;
  const caseBtn = a.cases.length
    ? el('button', { class: 'btn small', onclick: () => { location.hash = '#/cases/' + a.cases[0].id; } }, `Open ${a.cases[0].ref}`)
    : el('button', { class: 'btn small', onclick: async () => {
      try { const c = await api('/api/v1/cases', { method: 'POST', body: { title: a.title.slice(0, 200), alert_id: a.id } }); toast('Case opened', c.ref); location.hash = '#/cases/' + c.id; } catch (e) { fail(e); }
    } }, 'Open case');
  const report = el('button', { class: 'btn small', onclick: () => openHtml(`/api/v1/alerts/${a.id}/report`).catch(fail) }, 'Intelligence report');

  const audiences = isAdmin() ? ['lea', 'bank', 'i4c'] : isBank() ? ['bank'] : ['lea', 'i4c'];
  const actions = Object.entries(pay.recommended_actions || {}).filter(([k]) => audiences.includes(k));
  const c = pay.complaint;
  const sections = [
    el('div', { class: 'detail-head' },
      el('div', null, el('div', { class: 'row' }, lvl(a.severity), chip(statusLabel(a.type)), chip(statusLabel(a.status)), el('span', { class: 'mono faint', text: a.ref })),
        el('h3', { text: a.title }), el('div', { class: 'faint', text: `Raised ${fmtTime(a.created_at)} IST (${ago(a.created_at)})${a.acknowledged_by ? ` · acknowledged by ${a.acknowledged_by}` : ''}` })),
      el('div', { class: 'row' }, ack, caseBtn, report)),
    el('p', { text: a.summary }),
  ];
  if (c) {
    sections.push(el('div', { class: 'grid-3', style: 'margin:8px 0' },
      [['Complaint', c.complaint_id], ['Category', catLabel(c.category)], ['Amount', inr(c.amount)], ['Beneficiary a/c', a.account_no], ['Bank', bankName(c.beneficiary_bank)],
        ['Victim district', c.victim_district ? districtName(c.victim_district) : 'withheld'], ['Fraud time', fmtTime(c.fraud_time)], ['Filed', fmtTime(c.complaint_time)],
        ['Linked complaints', a.complaint_ids.length]].map(([k, v]) => el('div', null, el('div', { class: 'faint', text: k }), el('div', { class: k === 'Beneficiary a/c' || k === 'Complaint' ? 'mono' : '', text: v })))));
    if (pay.combined_amount) sections.push(el('div', { class: 'callout', text: `${a.complaint_ids.length} complaints point to this account and location - combined ${inr(pay.combined_amount)}.` }));
  }
  if (pred) sections.push(el('h4', { text: 'Predicted cash-out locations' }), predictionBlock(pred, 'alert-map'));
  if (pay.risk) {
    const r = pay.risk;
    sections.push(el('div', { class: 'kpis', style: 'margin-top:8px' }, kpi('Risk index', num(r.risk_index), r.risk_level), kpi('Forecast cash-outs (24h)', num(r.forecast_24h, 1)),
      kpi('Open-complaint exposure', num(r.pending_exposure, 1)), kpi('Amount at risk', inr(r.amount_at_risk))));
    if (pay.top_cash_points && pay.top_cash_points.length) sections.push(el('h4', { text: 'Cash points to watch' }), el('div', { class: 'points' }, pay.top_cash_points.map((p) => chip(`${p.point_id} · ${S.meta.cash_point_kinds[p.kind] || p.kind}`))));
  }
  if (pay.z_score != null) sections.push(el('div', { class: 'kpis' }, kpi('Last 24h cash-outs', num(pay.last24)), kpi('28-day daily baseline', num(pay.baseline_daily, 1)), kpi('Surge z-score', num(pay.z_score, 1))));
  if (pay.accounts) {
    sections.push(el('h4', { text: `Linked unreported accounts (${pay.total})` }), el('div', { class: 'table-wrap', style: 'max-height:300px' }, el('table', { class: 'data' },
      el('thead', null, el('tr', null, el('th', { text: 'Account' }), el('th', { text: 'Score' }), el('th', { text: 'Linked via device' }), el('th', { text: 'Linked via phone' }), el('th', { class: 'r', text: 'Linked complaints' }))),
      el('tbody', null, pay.accounts.map((s) => el('tr', null, el('td', { class: 'mono', text: s.account_no }), el('td', null, num(s.score, 2), bar(s.score)),
        el('td', { class: 'mono', text: s.linked_via_device.join(', ') || '-' }), el('td', { class: 'mono', text: s.linked_via_phone.join(', ') || '-' }), el('td', { class: 'r num', text: s.linked_complaints })))))));
  }
  if (actions.length) sections.push(el('h4', { text: 'Recommended actions' }), actions.map(([aud, items]) => el('div', null, el('b', { text: aud.toUpperCase() }), el('ul', { class: 'tight' }, items.map((i) => el('li', { text: i }))))));
  if (a.outcome) {
    sections.push(el('h4', { text: 'Bank feedback - observed cash-outs' }), el('table', { class: 'data' },
      el('thead', null, el('tr', null, el('th', { text: 'When' }), el('th', { text: 'District' }), el('th', { text: 'Point' }), el('th', { text: 'Predicted rank' }), el('th', { text: 'Timing' }))),
      el('tbody', null, a.outcome.observed.map((o) => el('tr', null, el('td', { class: 'nowrap', text: fmtTime(o.withdrawal_time) }), el('td', { text: districtName(o.district) }),
        el('td', { class: 'mono' }, o.point_id || '-', o.point_predicted ? el('span', { class: 'hit', text: ' ✓' }) : null),
        el('td', { class: o.predicted_rank && o.predicted_rank <= 3 ? 'hit' : 'miss', text: o.predicted_rank ? `#${o.predicted_rank}` : 'not listed' }),
        el('td', { class: 'faint', text: o.before_alert ? 'before alert' : 'after alert' }))))));
  }
  sections.push(el('h4', { text: 'Update' }), el('div', { class: 'stack' }, note, el('div', { class: 'row' }, status, update)));
  sections.push(el('h4', { text: 'Action log' }), a.actions.length ? el('ul', { class: 'timeline' }, a.actions.map((x) => el('li', null, el('b', { text: statusLabel(x.action) }), ` · ${x.username} · ${fmtTime(x.created_at)}`, x.note ? el('div', { class: 'muted', text: x.note }) : null))) : el('div', { class: 'faint', text: 'No actions yet.' }));
  if (a.deliveries.length) {
    sections.push(el('h4', { text: isAdmin() ? 'Notifications sent' : 'Notifications to you' }), el('div', { class: 'row' },
      a.deliveries.map((d) => chip(`${d.channel.toUpperCase()} → ${d.recipient} · ${statusLabel(d.status)}`, { title: d.provider || '' }))));
  }
  clear($('#alert-detail'), sections);
  if (pred) drawMiniMap('alert-map', pred.districts.slice(0, 3), a.outcome ? a.outcome.observed : []);
}

// ------------------------------------------------------------------ predict
let predictReady = false;
function initPredict() {
  if (predictReady) return;
  predictReady = true;
  const f = $('#predict-form');
  selectFill(f.victim_district, S.meta.districts, { keepFirst: false, label: (d) => `${d.name} (${d.state_code})` });
  f.victim_district.value = 'DL-NDL';
  selectFill(f.category, S.meta.categories, { keepFirst: false, value: (c) => c.code, label: (c) => c.label });
  selectFill(f.payment_mode, S.meta.payment_modes.map((m) => ({ code: m, name: m })), { keepFirst: false });
  selectFill(f.beneficiary_bank, S.meta.banks, { keepFirst: false, label: (b) => `${b.code} · ${b.name}` });
  selectFill(f.beneficiary_branch_district, S.meta.districts, { label: (d) => `${d.name} (${d.state_code})` });
  const now = Date.now() / 1000;
  f.fraud_time.value = toLocalInput(now - 3600);
  f.complaint_time.value = toLocalInput(now);
  f.addEventListener('submit', async (e) => { e.preventDefault(); runPredict(false); });
  $('#p-ingest').addEventListener('click', () => runPredict(true));
  $('#p-sample').addEventListener('click', fillSample);
}
function predictBody() {
  const f = $('#predict-form');
  const b = {
    victim_district: f.victim_district.value, category: f.category.value, amount: Number(f.amount.value), payment_mode: f.payment_mode.value,
    beneficiary_account: f.beneficiary_account.value.trim(), beneficiary_bank: f.beneficiary_bank.value,
    beneficiary_branch_district: f.beneficiary_branch_district.value || null, suspect_phone: f.suspect_phone.value.trim() || null,
    fraud_time: fromLocalInput(f.fraud_time.value), complaint_time: fromLocalInput(f.complaint_time.value),
  };
  return b;
}
async function runPredict(ingest) {
  const out = $('#predict-result');
  try {
    if (ingest) {
      const r = await api('/api/v1/complaints', { method: 'POST', body: predictBody() });
      toast(`Complaint ${r.complaint.complaint_id} ingested`, `${r.alert_created ? 'Alert' : 'Merged into alert'} ${r.alert.ref} (${r.alert.severity})`, r.alert.severity, () => { location.hash = '#/alerts/' + r.alert.id; });
      renderPrediction(r.prediction, r.alert);
    } else {
      const r = await api('/api/v1/predict', { method: 'POST', body: predictBody() });
      renderPrediction(r.prediction);
    }
  } catch (e) { clear(out, el('div', { class: 'empty miss', text: e.message })); }
}
function renderPrediction(pred, alert) {
  clear($('#predict-result'),
    el('div', { class: 'spread' }, el('h3', { style: 'margin:0', text: 'Likely cash-out locations' }), alert ? el('a', { href: '#/alerts/' + alert.id, text: `View ${alert.ref}` }) : el('span', { class: 'faint', text: 'what-if · not stored' })),
    el('p', { class: 'faint', text: `Model ${pred.model_version} · ${pred.context.known_account ? 'account known to registry' : 'new account'} · ${num(pred.context.account_history_events, 1)} account / ${num(pred.context.network_history_events, 1)} network history events` }),
    predictionBlock(pred, 'predict-map'));
  drawMiniMap('predict-map', pred.districts.slice(0, 3));
}
async function fillSample() {
  try {
    const { alerts } = await api('/api/v1/alerts?type=WITHDRAWAL_FORECAST&limit=30');
    if (!alerts.length) { toast('No recent complaints', 'Nothing in your scope yet.'); return; }
    const a = await api('/api/v1/alerts/' + alerts[Math.floor(Math.random() * alerts.length)].id);
    const c = a.payload.complaint, f = $('#predict-form');
    f.victim_district.value = c.victim_district || 'DL-NDL';
    f.category.value = c.category; f.amount.value = Math.round(c.amount); f.payment_mode.value = c.payment_mode || 'UPI';
    f.beneficiary_account.value = a.account_no; f.beneficiary_bank.value = c.beneficiary_bank; f.suspect_phone.value = '';
    const now = Date.now() / 1000;
    f.fraud_time.value = toLocalInput(now - 3600); f.complaint_time.value = toLocalInput(now);
    toast('Form filled', `Beneficiary account from ${a.ref}; times set to now.`);
  } catch (e) { fail(e); }
}

// ------------------------------------------------------------------ networks
async function loadNetworks() {
  $$('#net-seg button').forEach((b) => b.classList.toggle('on', b.dataset.tab === S.netTab));
  const body = $('#net-body');
  try {
    if (S.netTab === 'clusters' && !isBank()) {
      const d = await api('/api/v1/network/clusters?limit=100');
      const cl = d.clusters;
      clear($('#net-kpis'), kpi('Active mule networks', num(d.total)), kpi('Emerging (velocity ≥ 2×)', num(d.emerging)),
        kpi('Accounts in networks', num(cl.reduce((a, c) => a + c.accounts, 0))), kpi('Unreported linked accounts', num(cl.reduce((a, c) => a + c.unreported_accounts, 0))));
      clear(body, el('div', { class: 'table-wrap', style: 'max-height:calc(100vh - 300px)' }, el('table', { class: 'data' },
        el('thead', null, el('tr', null, ['Network', 'Accounts', 'Reported', 'Devices / phones', 'Complaints', 'Last 7d', 'Velocity', 'Amount', 'Main cash-out districts', 'Categories', 'Banks'].map((h) => el('th', { text: h })))),
        el('tbody', null, cl.map((c) => el('tr', null,
          el('td', null, el('span', { class: 'mono', text: c.cluster_id }), c.emerging ? el('div', null, chip('emerging', { class: 'miss' })) : null),
          el('td', { class: 'num', text: c.accounts }), el('td', { class: 'num', text: `${c.reported_accounts} (${c.unreported_accounts} unreported)` }),
          el('td', { class: 'num', text: `${c.devices} / ${c.phones}` }), el('td', { class: 'num', text: num(c.complaints) }), el('td', { class: 'num', text: num(c.complaints_7d) }),
          el('td', { class: 'num', text: `${num(c.velocity_ratio, 1)}×` }), el('td', { class: 'num nowrap', text: inr(c.amount) }),
          el('td', null, c.top_cashout_districts.map((x) => chip(`${districtName(x.district)} · ${x.count}`, { class: 'clickable', onclick: () => { location.hash = '#/map'; setTimeout(() => openDrill(x.district), 300); } }))),
          el('td', null, c.top_categories.map((x) => el('div', { class: 'faint', text: catLabel(x.category) }))),
          el('td', null, c.banks.map((b) => chip(`${b.bank} · ${b.accounts}`)))))))));
    } else {
      const d = await api('/api/v1/network/suspects?limit=300');
      const s = d.suspects;
      clear($('#net-kpis'), kpi('Unreported linked accounts', num(s.length), isBank() ? `at ${bankName(S.user.bank_code)}` : 'opened in the last 90 days'),
        kpi('Score ≥ 0.8', num(s.filter((x) => x.score >= 0.8).length)), kpi('Device-linked', num(s.filter((x) => x.linked_via_device.length).length)));
      clear(body, el('div', { class: 'card-pad' }, el('div', { class: 'callout', text: 'These accounts have not appeared in any complaint yet but share device fingerprints or phone numbers with reported mule accounts. Banks can apply enhanced monitoring and cash-withdrawal limits before victim money arrives.' })),
        el('div', { class: 'table-wrap', style: 'max-height:calc(100vh - 360px)' }, el('table', { class: 'data' },
          el('thead', null, el('tr', null, ['Account', 'Bank', 'Score', 'Linked complaints', 'Via device', 'Via phone', 'Opened'].map((h) => el('th', { text: h })))),
          el('tbody', null, s.map((x) => el('tr', null, el('td', { class: 'mono', text: x.account_no }), el('td', { text: x.bank }),
            el('td', null, num(x.score, 2), bar(x.score, x.score >= 0.8 ? cssVar('--st-critical') : null)), el('td', { class: 'num', text: x.linked_complaints }),
            el('td', { class: 'mono', text: x.linked_via_device.length ? `${x.linked_via_device.length} accounts` : '-' }),
            el('td', { class: 'mono', text: x.linked_via_phone.length ? `${x.linked_via_phone.length} accounts` : '-' }),
            el('td', { class: 'nowrap', text: x.opened_at ? fmtTime(x.opened_at) : '-' })))))));
    }
  } catch (e) { clear(body, el('div', { class: 'empty', text: e.message })); }
}

// ------------------------------------------------------------------ cases
async function loadCases(selectId) {
  try {
    const { cases } = await api('/api/v1/cases');
    const box = $('#case-list');
    clear(box, cases.length ? cases.map((c) => el('div', { class: `alert-item${S.selectedCase === c.id ? ' selected' : ''}`, 'data-id': c.id, tabindex: 0, onclick: () => { location.hash = '#/cases/' + c.id; } },
      el('div', { class: 'spread' }, el('span', { class: 'mono faint', text: c.ref }), el('span', { class: 'faint', text: ago(c.updated_at) })),
      el('div', { class: 't', text: c.title }),
      el('div', { class: 'meta' }, chip(statusLabel(c.status)), chip(c.district_code ? districtName(c.district_code) : c.state_code ? stateName(c.state_code) : c.bank_code || 'National'), chip(`by ${c.created_by}`)))) : el('div', { class: 'empty', text: 'No cases yet. Open one from an alert.' }));
    const id = selectId || S.selectedCase || (cases[0] && cases[0].id);
    if (id) openCase(id);
  } catch (e) { fail(e); }
}
function newCaseForm() {
  const title = el('input', { type: 'text', placeholder: 'Case title', maxlength: 200, style: 'width:100%' });
  clear($('#case-detail'), el('h3', { text: 'New case' }), el('div', { class: 'stack' }, title, el('div', { class: 'row' },
    el('button', { class: 'btn primary', onclick: async () => {
      try { const c = await api('/api/v1/cases', { method: 'POST', body: { title: title.value } }); location.hash = '#/cases/' + c.id; } catch (e) { fail(e); }
    } }, 'Create'), el('span', { class: 'faint', text: 'Tip: opening a case from an alert links its intelligence automatically.' }))));
  title.focus();
}
async function openCase(id) {
  S.selectedCase = id;
  $$('#case-list .alert-item').forEach((n) => n.classList.toggle('selected', Number(n.dataset.id) === id));
  try { renderCase(await api('/api/v1/cases/' + id)); } catch (e) { clear($('#case-detail'), el('div', { class: 'empty', text: e.message })); }
}
function renderCase(c) {
  const status = el('select', null, S.meta.case_statuses.map((s) => el('option', { value: s, selected: s === c.status }, statusLabel(s))));
  const note = el('textarea', { placeholder: 'Investigation note…', rows: 3, maxlength: 10000 });
  const file = el('input', { type: 'file' });
  const desc = el('input', { type: 'text', placeholder: 'Description (e.g. ATM CCTV still, bank statement)', maxlength: 2000, style: 'flex:1;min-width:200px' });
  clear($('#case-detail'),
    el('div', { class: 'detail-head' }, el('div', null, el('div', { class: 'row' }, chip(statusLabel(c.status)), el('span', { class: 'mono faint', text: c.ref })),
      el('h3', { text: c.title }), el('div', { class: 'faint', text: `Opened ${fmtTime(c.created_at)} by ${c.created_by} · jurisdiction ${c.district_code ? districtName(c.district_code) : c.state_code ? stateName(c.state_code) : c.bank_code || 'National'}` })),
    el('div', { class: 'row' }, c.alert_id ? el('button', { class: 'btn small', onclick: () => { location.hash = '#/alerts/' + c.alert_id; } }, 'Source alert') : null,
      el('button', { class: 'btn small', onclick: () => openHtml(`/api/v1/cases/${c.id}/report`).catch(fail) }, 'Case file report'))),
    el('h4', { text: 'Status' }), el('div', { class: 'row' }, status, el('button', { class: 'btn small', onclick: async () => {
      try { await api(`/api/v1/cases/${c.id}/status`, { method: 'POST', body: { status: status.value } }); toast('Case updated', `${c.ref} → ${statusLabel(status.value)}`); loadCases(c.id); } catch (e) { fail(e); }
    } }, 'Save')),
    el('h4', { text: 'Evidence' }),
    el('form', { class: 'row', onsubmit: async (e) => {
      e.preventDefault();
      if (!file.files.length) { toast('Choose a file first', ''); return; }
      const fd = new FormData(); fd.append('file', file.files[0]); fd.append('description', desc.value);
      try { const ev = await api(`/api/v1/cases/${c.id}/evidence`, { method: 'POST', form: fd }); toast('Evidence registered', `SHA-256 ${ev.sha256.slice(0, 16)}…`); openCase(c.id); } catch (er) { fail(er); }
    } }, file, desc, el('button', { class: 'btn primary small', type: 'submit' }, 'Upload')),
    c.evidence.length ? el('table', { class: 'data', style: 'margin-top:8px' },
      el('thead', null, el('tr', null, ['File', 'SHA-256', 'Uploaded', ''].map((h) => el('th', { text: h })))),
      el('tbody', null, c.evidence.map((e) => el('tr', null,
        el('td', null, el('b', { text: e.filename }), el('div', { class: 'faint', text: `${num(e.size)} bytes · ${e.description || 'no description'}` }),
          el('details', null, el('summary', { class: 'faint', text: `Chain of custody (${e.custody.length})` }), el('ul', { class: 'timeline' }, e.custody.map((x) => el('li', { text: `${fmtTime(x.created_at)} · ${x.action} · ${x.actor} · ${x.detail}` }))))),
        el('td', { class: 'mono', title: e.sha256, text: e.sha256.slice(0, 20) + '…' }),
        el('td', { class: 'nowrap', text: `${fmtTime(e.uploaded_at)} · ${e.uploaded_by}` }),
        el('td', { class: 'nowrap' }, el('button', { class: 'btn small', onclick: async () => {
          try { const v = await api(`/api/v1/evidence/${e.id}/verify`, { method: 'POST' }); toast(v.intact ? 'Integrity verified' : 'INTEGRITY FAILURE', v.intact ? 'Stored file matches the registered SHA-256.' : 'Stored file does not match its hash.', v.intact ? '' : 'error'); openCase(c.id); } catch (er) { fail(er); }
        } }, 'Verify'), ' ', el('button', { class: 'btn small', onclick: async () => {
          try {
            const r = await api(`/api/v1/evidence/${e.id}/download`, { raw: true });
            const url = URL.createObjectURL(await r.blob());
            el('a', { href: url, download: e.filename }).click();
            setTimeout(() => URL.revokeObjectURL(url), 30000);
            openCase(c.id);
          } catch (er) { fail(er); }
        } }, 'Download')))))) : el('div', { class: 'faint', style: 'margin-top:6px', text: 'No evidence registered yet.' }),
    el('h4', { text: 'Investigation notes' }),
    c.notes.length ? el('ul', { class: 'timeline' }, c.notes.map((n) => el('li', null, el('b', { text: n.author }), ` · ${fmtTime(n.created_at)}`, el('div', { style: 'white-space:pre-wrap', text: n.body })))) : el('div', { class: 'faint', text: 'No notes yet.' }),
    el('div', { class: 'stack', style: 'margin-top:8px' }, note, el('div', null, el('button', { class: 'btn small', onclick: async () => {
      if (!note.value.trim()) return;
      try { await api(`/api/v1/cases/${c.id}/notes`, { method: 'POST', body: { body: note.value } }); openCase(c.id); } catch (e) { fail(e); }
    } }, 'Add note'))));
}

// ------------------------------------------------------------------ model
async function loadModel() {
  const box = $('#model-body');
  try {
    const { offline: m, live, engine } = await api('/api/v1/model/metrics');
    const r = m.location_ranker, t = m.cashout_timing || {}, h = m.hotspot_forecast || {}, p = m.pattern_detection || {}, cal = r.calibration || {};
    const series = [['CyberShield ranker', r.model, '--series-1'], ['Network heuristic', r.baselines.heuristic_network_blend, '--series-2'],
      ['Bank history', r.baselines.bank_history, '--series-3'], ['National hotspot list', r.baselines.national_hotspot_list, '--series-4']];
    const metricsKeys = [['top1', 'Top-1'], ['top3', 'Top-3'], ['top5', 'Top-5'], ['mrr', 'MRR']];
    clear(box,
      el('div', { class: 'callout', style: 'margin-bottom:12px', text: `Offline metrics use a strict temporal holdout (last ${m.holdout_days} days) on ${num(m.complaints)} synthetic complaints and ${num(m.cashouts)} cash-outs. Features are replayed point-in-time, so no future information leaks into a prediction. Live metrics come from bank-reported cash-outs matched to alerts. Retrain on real NCRP / CFCFRMS data before operational use.` }),
      el('div', { class: 'kpis' },
        kpi('Top-3 location accuracy', pct(r.model.top3, 1), `vs ${pct(r.baselines.national_hotspot_list.top3)} for a national hotspot list`),
        kpi('Top-1 location accuracy', pct(r.model.top1, 1), `${num(r.model.n)} holdout complaints`),
        kpi('Live top-3 hit rate', live.alerts_with_feedback ? pct(live.top3_hit_rate, 1) : '-', live.alerts_with_feedback ? `${num(live.alerts_with_feedback)} alerts with bank feedback` : 'awaiting feedback'),
        kpi('Cash-out window coverage', pct(t.p90_coverage), 'actual cash-outs inside the 90% window'),
        kpi('Hotspot top-10 capture', pct(h.top10_capture), `of next-day cash-outs in the top-10 districts`),
        kpi('Mule flag precision@100', p.precision_at_100 != null ? pct(p.precision_at_100) : '-', `recall ${pct(p.recall_of_unreported_recent_mules)}`)),
      el('div', { class: 'grid-2' },
        el('div', { class: 'card card-pad' }, el('h3', { text: 'Location ranking vs baselines (holdout)' }),
          el('div', { class: 'chart-box tall' }, el('canvas', { id: 'ch-rank', role: 'img', 'aria-label': 'Ranking accuracy compared with baselines' })),
          el('table', { class: 'data', style: 'margin-top:10px' }, el('thead', null, el('tr', null, el('th', { text: 'Method' }), metricsKeys.map(([, l]) => el('th', { class: 'r', text: l })))),
            el('tbody', null, series.map(([name, s, c]) => el('tr', null, el('td', null, el('span', { class: 'lvl' }, el('i', { style: `background:${cssVar(c)}` }), name)), metricsKeys.map(([k]) => el('td', { class: 'r num', text: k === 'mrr' ? num(s[k], 3) : pct(s[k], 1) }))))))),
        el('div', { class: 'card card-pad' }, el('h3', { text: 'What drives the prediction (permutation importance)' }),
          el('div', { class: 'chart-box tall' }, el('canvas', { id: 'ch-imp', role: 'img', 'aria-label': 'Feature importance' })),
          el('p', { class: 'faint', text: 'Drop in holdout top-3 accuracy when a feature is shuffled between complaints.' }))),
      el('div', { class: 'grid-3', style: 'margin-top:12px' },
        el('div', { class: 'card card-pad' }, el('h3', { text: 'Accuracy by evidence available' }), el('table', { class: 'data' },
          el('thead', null, el('tr', null, ['Segment', 'Share', 'Top-1', 'Top-3'].map((x, i) => el('th', { class: i ? 'r' : '', text: x })))),
          el('tbody', null, [['Known account', r.segments.known_account], ['Network-linked only', r.segments.network_only], ['Cold start', r.segments.cold_start], ['Actionable (cash-out after complaint)', r.actionable]]
            .map(([n, s]) => el('tr', null, el('td', { text: n }), el('td', { class: 'r num', text: pct(s.share, 1) }), el('td', { class: 'r num', text: s.n ? pct(s.top1, 1) : '-' }), el('td', { class: 'r num', text: s.n ? pct(s.top3, 1) : '-' })))))),
        el('div', { class: 'card card-pad' }, el('h3', { text: 'Timing & hotspot forecast' }), el('table', { class: 'data' }, el('tbody', null,
          [['Cash-out time: median abs. error', `${num(t.median_abs_error_h, 1)} h (baseline ${num(t.baseline_median_abs_error_h, 1)} h)`],
            ['Cash-out time: 90% window coverage', pct(t.p90_coverage, 1)],
            ['Hotspot MAE (cash-outs/district/day)', `${num(h.mae, 2)} (7-day avg ${num(h.baseline_roll7_mae, 2)}, yesterday ${num(h.baseline_yesterday_mae, 2)})`],
            ['Top-10 district capture', `${pct(h.top10_capture, 1)} (7-day avg ${pct(h.baseline_roll7_top10_capture, 1)})`],
            ['Calibration (top-1 prob vs accuracy)', `${pct(cal.mean_top1_probability, 1)} vs ${pct(cal.observed_top1_accuracy, 1)} · ECE ${num(cal.expected_calibration_error, 3)}`]]
            .map(([k, v]) => el('tr', null, el('td', { class: 'muted', text: k }), el('td', { class: 'r', text: v })))))),
        el('div', { class: 'card card-pad' }, el('h3', { text: 'Pattern detection & live' }), el('table', { class: 'data' }, el('tbody', null,
          [['Mule networks found', `${num(p.clusters)} (purity ${pct(p.mean_cluster_purity, 1)})`], ['Syndicates recovered', `${num(p.syndicates_recovered)} / ${num(p.syndicates_total)}`],
            ['Unreported mules flagged (precision@100)', pct(p.precision_at_100, 1)], ['Recall of unreported recent mules', pct(p.recall_of_unreported_recent_mules, 1)],
            ['Live top-1 / top-3 hit rate', live.alerts_with_feedback ? `${pct(live.top1_hit_rate, 1)} / ${pct(live.top3_hit_rate, 1)}` : '-'],
            ['Cash-outs after the alert was raised', live.alerts_with_feedback ? pct(live.cashouts_after_alert_share, 1) : '-'],
            ['Registry accounts / observed cash-outs', `${num(engine.registry_accounts)} / ${num(engine.observed_cashouts)}`]]
            .map(([k, v]) => el('tr', null, el('td', { class: 'muted', text: k }), el('td', { class: 'r', text: v })))))))
    );
    const ds = series.map(([name, s, c]) => ({ ...barDs(metricsKeys.map(([k]) => s[k]), cssVar(c), name), borderColor: cssVar('--surface'), borderWidth: 1 }));
    mkChart($('#ch-rank'), { type: 'bar', data: { labels: metricsKeys.map(([, l]) => l), datasets: ds },
      options: baseChart({ plugins: { ...baseChart().plugins, legend: { ...baseChart().plugins.legend, display: true, position: 'bottom' },
        tooltip: { ...baseChart().plugins.tooltip, callbacks: { label: (i) => ` ${i.dataset.label}: ${i.label === 'MRR' ? i.raw.toFixed(3) : (i.raw * 100).toFixed(1) + '%'}` } } },
      scales: { ...baseChart().scales, y: { ...baseChart().scales.y, max: 1, ticks: { color: cssVar('--ink-2'), callback: (v) => Math.round(v * 100) + '%' } } } }) });
    const imp = (m.feature_importance || []).slice(0, 10);
    mkChart($('#ch-imp'), { type: 'bar', data: { labels: imp.map((x) => FEATURE_LABELS[x.feature] || x.feature), datasets: [barDs(imp.map((x) => Math.max(0, x.top3_drop)), null, 'Top-3 accuracy drop')] },
      options: baseChart({ indexAxis: 'y', interaction: { mode: 'nearest', axis: 'y', intersect: false },
        plugins: { ...baseChart().plugins, tooltip: { ...baseChart().plugins.tooltip, callbacks: { label: (i) => ` ${(i.raw * 100).toFixed(1)} pp drop` } } },
        scales: { x: { beginAtZero: true, grid: { color: cssVar('--grid') }, ticks: { color: cssVar('--ink-2'), callback: (v) => (v * 100).toFixed(0) + ' pp' }, border: { display: false } },
          y: { grid: { display: false }, ticks: { color: cssVar('--ink-2') }, border: { color: cssVar('--axis') } } } }) });
  } catch (e) { clear(box, el('div', { class: 'empty', text: e.message })); }
}

// ------------------------------------------------------------------ ops (admin)
async function loadOps() {
  const box = $('#ops-body');
  try {
    const [demo, del, aud] = await Promise.all([api('/api/v1/admin/demo-stream'), api('/api/v1/admin/deliveries?limit=150'), api('/api/v1/admin/audit?limit=150')]);
    const n = el('input', { type: 'number', min: 1, max: 200, value: 5, style: 'width:80px' });
    const toggle = el('button', { class: 'btn small ' + (demo.enabled ? 'danger' : 'primary'), disabled: !demo.available, onclick: async () => {
      try { await api('/api/v1/admin/demo-stream', { method: 'POST', body: { enabled: !demo.enabled } }); loadOps(); } catch (e) { fail(e); }
    } }, demo.enabled ? 'Stop live demo stream' : 'Start live demo stream');
    const stats = {};
    del.stats.forEach((s) => { stats[s.channel] = stats[s.channel] || {}; stats[s.channel][s.status] = s.n; });
    const verifyOut = el('span', { class: 'faint' });
    clear(box,
      el('div', { class: 'grid-2' },
        el('div', { class: 'card card-pad' }, el('h3', { text: 'Demo & scans' }),
          el('p', { class: 'muted', text: demo.available ? `The live stream injects synthetic complaints every ${demo.interval_s}s and replays the simulated bank feed (cash-outs) with compressed time. ${demo.pending_bank_feed} cash-outs pending in the bank feed.` : 'No synthetic world loaded - demo stream unavailable.' }),
          el('div', { class: 'row' }, toggle, n, el('button', { class: 'btn small', disabled: !demo.available, onclick: async () => {
            try { const r = await api('/api/v1/admin/simulate', { method: 'POST', body: { n: Number(n.value) } }); toast(`${r.created.length} complaints simulated`, `${r.pending_bank_feed} cash-outs queued in the bank feed`); } catch (e) { fail(e); }
          } }, 'Simulate complaints'), el('button', { class: 'btn small', onclick: async () => {
            try { const r = await api('/api/v1/admin/bank-feed/release', { method: 'POST' }); toast('Bank feed released', `${r.released} cash-outs reported`); } catch (e) { fail(e); }
          } }, 'Release due bank feed'), el('button', { class: 'btn small', onclick: async () => {
            try { const r = await api('/api/v1/admin/scan', { method: 'POST', body: { kind: 'all' } }); toast('Scans complete', `${r.hotspot.length} hotspot/surge, ${r.mule.length} mule-network alerts`); loadOps(); } catch (e) { fail(e); }
          } }, 'Run hotspot + mule scans'))),
        el('div', { class: 'card card-pad' }, el('h3', { text: 'Delivery channels' }),
          el('table', { class: 'data' }, el('thead', null, el('tr', null, ['Channel', 'Outbox (simulated)', 'Sent', 'Queued', 'Failed'].map((h, i) => el('th', { class: i ? 'r' : '', text: h })))),
            el('tbody', null, ['sms', 'email', 'webhook'].map((c) => el('tr', null, el('td', { text: c.toUpperCase() }), ['OUTBOX', 'SENT', 'QUEUED', 'FAILED'].map((s) => el('td', { class: 'r num', text: num((stats[c] || {})[s] || 0) })))))),
          el('p', { class: 'faint', text: 'Configure CYBERSHIELD_SMS_GATEWAY_URL, CYBERSHIELD_SMTP_HOST and CYBERSHIELD_WEBHOOKS_ENABLED to switch channels from the outbox to real delivery. Webhooks are HMAC-SHA256 signed.' }))),
      el('div', { class: 'card', style: 'margin-top:12px' }, el('div', { class: 'card-pad spread' }, el('h3', { style: 'margin:0', text: 'Notification outbox' }), el('span', { class: 'faint', text: 'latest 150 · click a row for the message' })),
        el('div', { class: 'table-wrap', style: 'max-height:380px' }, el('table', { class: 'data' },
          el('thead', null, el('tr', null, ['When', 'Alert', 'Channel', 'Recipient', 'Address', 'Status', 'Provider'].map((h) => el('th', { text: h })))),
          el('tbody', null, del.deliveries.map((d) => {
            const tr = el('tr', { class: 'clickable' }, el('td', { class: 'nowrap', text: fmtTime(d.created_at) }), el('td', null, lvl(d.severity), ' ', el('span', { class: 'mono', text: d.ref })),
              el('td', { text: d.channel.toUpperCase() }), el('td', { text: d.recipient }), el('td', { class: 'mono', text: d.address }), el('td', { text: statusLabel(d.status) }), el('td', { class: 'faint', text: d.provider || '-' }));
            tr.addEventListener('click', () => {
              const next = tr.nextElementSibling;
              if (next && next.classList.contains('msg')) { next.remove(); return; }
              tr.after(el('tr', { class: 'msg' }, el('td', { colspan: 7 }, d.subject ? el('b', { text: d.subject }) : null, el('pre', { class: 'mono', style: 'white-space:pre-wrap;margin:4px 0', text: d.body }))));
            });
            return tr;
          }))))),
      el('div', { class: 'card', style: 'margin-top:12px' }, el('div', { class: 'card-pad spread' }, el('h3', { style: 'margin:0', text: 'Audit trail (hash-chained)' }),
        el('div', { class: 'row' }, verifyOut, el('button', { class: 'btn small', onclick: async () => {
          try { const v = await api('/api/v1/admin/audit/verify'); verifyOut.textContent = v.intact ? `✓ chain intact · ${num(v.checked)} entries` : `✗ chain broken at entry ${v.broken_at_id}`; verifyOut.className = v.intact ? 'hit' : 'miss'; } catch (e) { fail(e); }
        } }, 'Verify chain'))),
        el('div', { class: 'table-wrap', style: 'max-height:380px' }, el('table', { class: 'data' },
          el('thead', null, el('tr', null, ['When', 'User', 'Role', 'Action', 'Resource', 'IP', 'Hash'].map((h) => el('th', { text: h })))),
          el('tbody', null, aud.entries.map((x) => el('tr', null, el('td', { class: 'nowrap', text: fmtTime(x.ts) }), el('td', { text: x.username }), el('td', { class: 'faint', text: x.role }),
            el('td', { text: x.action }), el('td', { class: 'mono', text: x.resource }), el('td', { class: 'faint', text: x.ip || '-' }), el('td', { class: 'mono faint', text: x.hash.slice(0, 12) }))))))));
  } catch (e) { clear(box, el('div', { class: 'empty', text: e.message })); }
}

window.addEventListener('unhandledrejection', (e) => { console.error(e.reason); fail(e.reason || 'Unexpected error'); });
window.addEventListener('error', (e) => { if (e.error) fail(e.error); });

boot();
