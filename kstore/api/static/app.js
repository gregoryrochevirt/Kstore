/* kstore 1.1 — SPA (JS vanilla, aucune dépendance externe).
   Socle : DOM, icônes (sprite Lucide embarqué), client API, gabarit (barre du haut, navigation latérale à un niveau,
   en-tête de section), liste d'objets + panneau de détail, assistants pas à pas, changements en attente
   (brouillon de l'état désiré → plan → apply avec retour arrière), suivi de tâche, confirmations destructives. */
'use strict';

const K = window.K = { pages: {}, me: null, setup: null, server: null, draft: null, host: null, upd: null };

/* ================================================================== langue (français / anglais, 2026-12-20)
   Méthode : les textes restent écrits en français dans le code ; K.t() les traduit à l'affichage avec le dictionnaire
   static/i18n/en.json indexé par le texte français (« exact ») et des motifs pour les phrases construites
   (« patterns », groupes repassés dans K.t). K.h l'applique à tous les textes et attributs lisibles : aucune page n'a
   à appeler K.t sauf pour textContent direct ou une phrase à variables (K.t('… {n} …', { n })). */
K.LANGS = [['fr', 'Français'], ['en', 'English']];
K.lang = 'fr';
let DICO = null, MOTIFS = [], CACHE = new Map();
K.locale = () => (K.lang === 'en' ? 'en-GB' : 'fr-FR');
function langInitiale() {
  try { const l = localStorage.getItem('kstore.lang'); if (l === 'fr' || l === 'en') return l; } catch (_) { /* stockage indisponible */ }
  const nav = (navigator.languages && navigator.languages[0]) || navigator.language || 'fr';
  return /^fr\b/i.test(nav) ? 'fr' : 'en';
}
async function chargeDico() {
  if (DICO) return;
  const r = await fetch('/static/i18n/en.json?v=' + (document.body.dataset.v || ''), { credentials: 'same-origin' });
  const d = await r.json();
  DICO = d.exact || {};
  MOTIFS = (d.patterns || []).map(([src, out]) => { try { return [new RegExp('^(?:' + src + ')$'), out]; } catch (_) { return null; } }).filter(Boolean);
}
function traduit(c, prof) {
  if (Object.prototype.hasOwnProperty.call(DICO, c)) return DICO[c];
  if (prof > 3 || !/[A-Za-zÀ-ÿ]/.test(c)) return null;
  for (const [re, out] of MOTIFS) {
    const m = re.exec(c);
    if (m) return out.replace(/\{(\d+)\}/g, (_, i) => { const g = m[+i]; if (g === undefined) return ''; const t = traduit(g.trim(), prof + 1); return t === null ? g : g.replace(g.trim(), t); });
  }
  return null;
}
/* K.t(texte[, variables]) : traduction du texte français (inchangé en français ou si absent du dictionnaire). */
K.t = function (s, vars) {
  if (typeof s !== 'string') return s;
  let r = s;
  if (K.lang !== 'fr' && DICO && s) {
    if (CACHE.has(s)) r = CACHE.get(s);
    else {
      const c = s.trim();
      const t = c ? traduit(c, 0) : null;
      r = t === null ? s : s.replace(c, () => t);
      if (CACHE.size > 5000) CACHE.clear();
      CACHE.set(s, r);
    }
  }
  if (vars) r = r.replace(/\{(\w+)\}/g, (m, k) => (vars[k] === undefined ? m : String(vars[k])));
  return r;
};
/* Change la langue : dictionnaire chargé, préférence gardée (navigateur + profil de l'utilisateur), page redessinée
   sans la quitter. */
K.setLang = async function (l, opts = {}) {
  if (l !== 'fr' && l !== 'en') return;
  if (l === 'en') { try { await chargeDico(); } catch (_) { l = 'fr'; } }
  K.lang = l; CACHE = new Map();
  document.documentElement.lang = l;
  try { localStorage.setItem('kstore.lang', l); } catch (_) { /* stockage indisponible */ }
  // choix fait sur la page de connexion : il l'emporte sur la préférence du profil à l'ouverture de session
  if (opts.save !== false && !K.me) { try { sessionStorage.setItem('kstore.lang.choisie', l); } catch (_) { /* ignoré */ } }
  if (opts.save !== false && K.me && K.me.lang !== l) {
    K.me.lang = l;
    try { await K.put('/api/me/lang', { lang: l }); } catch (_) { /* préférence gardée dans le navigateur */ }
  }
  if (opts.redraw !== false) {
    document.querySelectorAll('.modal-back:not(.sticky)').forEach((m) => m.remove());
    K.route(true);
  }
};
/* Sélecteur de thème Automatique / Clair / Sombre (barre du haut, page de connexion, assistant) : static/theme.js. */
K.THEMES = [['auto', 'Automatique'], ['light', 'Clair'], ['dark', 'Sombre']];
K.themeSelect = function (cls) {
  const T = window.kstoreTheme;
  const p = T ? T.pref() : 'auto';
  const s = K.h('select', { class: 'input lang-select theme-select' + (cls ? ' ' + cls : ''), 'aria-label': 'Thème', title: 'Thème' },
    K.THEMES.map(([v, l]) => K.h('option', { value: v, selected: v === p }, l)));
  s.addEventListener('change', () => { if (T) T.choisir(s.value); });
  return s;
};
/* Sélecteur de langue (barre du haut, page de connexion). */
K.langSelect = function (cls) {
  const s = K.h('select', { class: 'input lang-select' + (cls ? ' ' + cls : ''), 'aria-label': 'Langue', title: 'Langue' },
    K.LANGS.map(([v, l]) => K.h('option', { value: v, selected: v === K.lang, lang: v }, l)));
  s.addEventListener('change', () => K.setLang(s.value));
  return s;
};

/* ================================================================== DOM */
const SVGNS = 'http://www.w3.org/2000/svg';
K.h = function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === undefined || v === null || v === false) continue;
      if (k === 'class') el.className = v;
      else if (k === 'text') el.textContent = K.t(v);
      else if (k === 'title' || k === 'aria-label' || k === 'placeholder' || k === 'alt') el.setAttribute(k, K.t(String(v)));
      else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
      else if (k === 'value') el.value = v;
      else if (k === 'checked') el.checked = !!v;
      else if (k === 'dataset') Object.assign(el.dataset, v);
      else if (k === 'vars') for (const [n, x] of Object.entries(v)) el.style.setProperty(n, x);
      else if (v === true) el.setAttribute(k, '');
      else el.setAttribute(k, String(v));
    }
  }
  for (const c of kids.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(typeof c === 'string' ? K.t(c) : String(c)));
  }
  return el;
};
const h = K.h;
K.clear = (el) => { while (el.firstChild) el.removeChild(el.firstChild); return el; };
/* Ajout d'enfants sans piège : tableaux aplatis, null/undefined/false ignorés (Element.append écrirait « null »). */
K.add = (el, ...kids) => { for (const c of kids.flat(Infinity)) if (c !== null && c !== undefined && c !== false) el.append(c instanceof Node ? c : document.createTextNode(typeof c === 'string' ? K.t(c) : String(c))); return el; };

/* Icône du sprite local : K.icon('hard-drive', 'ico-lg'). */
K.icon = function (name, cls) {
  const s = document.createElementNS(SVGNS, 'svg');
  s.setAttribute('class', 'ico' + (cls ? ' ' + cls : ''));
  s.setAttribute('aria-hidden', 'true');
  const u = document.createElementNS(SVGNS, 'use');
  u.setAttribute('href', '/static/icons.svg?v=' + (document.body.dataset.v || '') + '#i-' + name);
  s.append(u);
  return s;
};

/* ================================================================== sections : icône, couleur, groupe */
/* Palette des icônes de catégorie NSX (toutes lisibles ≥ 4,5:1 sur les cartes #21333b) ; identique à styles.css (--c-*). */
K.SEC_RGB = { dashboard: '73, 175, 217', disks: '240, 160, 60', volumes: '60, 196, 176', snapshots: '165, 140, 240',
  shares: '124, 193, 66', block: '239, 127, 98', identity: '229, 194, 79', network: '240, 111, 184', system: '181, 195, 204' };
K.SEC_HEX = { dashboard: '#49afd9', disks: '#f0a03c', volumes: '#3cc4b0', snapshots: '#a58cf0', shares: '#7cc142', block: '#ef7f62',
  identity: '#e5c24f', network: '#f06fb8', system: '#b5c3cc' };
K.SECTIONS = [
  { key: 'dashboard', label: 'Tableau de bord', icon: 'layout-dashboard', group: 'Vue d\'ensemble', sec: 'dashboard' },
  { key: 'disks', label: 'Disques', icon: 'hard-drive', group: 'Stockage', sec: 'disks' },
  { key: 'volumes', label: 'Volumes', icon: 'database', group: 'Stockage', sec: 'volumes' },
  { key: 'snapshots', label: 'Snapshots', icon: 'history', group: 'Stockage', sec: 'snapshots' },
  { key: 'repl', label: 'Réplication', icon: 'cloud-download', group: 'Stockage', sec: 'snapshots' },
  { key: 'shares', label: 'Partages NFS / SMB', icon: 'folder-tree', group: 'Partages', sec: 'shares' },
  { key: 'block', label: 'iSCSI / NVMe', icon: 'target', group: 'Partages', sec: 'block' },
  { key: 's3', label: 'Stockage objet S3', icon: 'boxes', group: 'Partages', sec: 'shares' },
  { key: 'identity', label: 'Utilisateurs & groupes', icon: 'users', group: 'Identités', sec: 'identity' },
  { key: 'directory', label: 'Active Directory', icon: 'building-2', group: 'Identités', sec: 'identity' },
  { key: 'network', label: 'Réseau', icon: 'network', group: 'Infrastructure', sec: 'network' },
  { key: 'ha', label: 'Haute disponibilité', icon: 'split', group: 'Infrastructure', sec: 'network' },
  { key: 'agregat', label: 'Agrégation', icon: 'combine', group: 'Infrastructure', sec: 'network' },
  { key: 'system', label: 'Système', icon: 'server-cog', group: 'Administration', sec: 'system' },
  { key: 'updates', label: 'Mises à jour', icon: 'circle-arrow-up', group: 'Administration', sec: 'system' },
  { key: 'access', label: 'Accès & sécurité', icon: 'shield-check', group: 'Administration', sec: 'system', admin: true },
  { key: 'config', label: 'Configuration', icon: 'archive', group: 'Administration', sec: 'system', admin: true },
  { key: 'logs', label: 'Journaux', icon: 'file-text', group: 'Administration', sec: 'system', admin: true },
  { key: 'alerts', label: 'Alertes', icon: 'bell', group: 'Administration', sec: 'system', admin: true },
  { key: 'ports', label: 'Ports', icon: 'ethernet-port', group: 'Administration', sec: 'system' },
  { key: 'hardware', label: 'Matériel', icon: 'thermometer', group: 'Administration', sec: 'system', qnap: true },
  { key: 'audit', label: 'Journal d\'audit', icon: 'scroll-text', group: 'Administration', sec: 'system' },
];
K.section = (key) => K.SECTIONS.find((s) => s.key === key) || K.SECTIONS[0];
/* Couleur d'un élément (tuile d'objet, élément de menu) = couleur d'une section. */
K.tone = function (el, sec, prefix = '--t') {
  // variable de la feuille de style (--c-<section>) : la couleur suit le thème clair / sombre
  el.style.setProperty(prefix, K.SEC_HEX[sec] ? 'var(--c-' + sec + ')' : 'var(--c-dashboard)');
  el.style.setProperty(prefix + '-rgb', K.SEC_RGB[sec] || K.SEC_RGB.dashboard);
  return el;
};
K.tile = (icon, sec, cls) => { const t = h('span', { class: 'otile' + (cls ? ' ' + cls : '') }, K.icon(icon)); if (sec) K.tone(t, sec); return t; };

/* ================================================================== formats */
/* Nombre décimal selon la langue (virgule en français, point en anglais). */
K.num = (n, d = 0) => Number(n).toFixed(d).replace('.', K.lang === 'fr' ? ',' : '.');
K.UNITS = { fr: ['o', 'Kio', 'Mio', 'Gio', 'Tio', 'Pio'], en: ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'] };
K.bytes = function (n) {
  if (n === null || n === undefined || isNaN(n)) return '—';
  const u = K.UNITS[K.lang] || K.UNITS.fr; let i = 0; n = Number(n);
  while (Math.abs(n) >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return K.num(n, i ? (n < 10 ? 2 : 1) : 0) + ' ' + u[i];
};
K.gib = (n) => (n === null || n === undefined) ? '—' : K.num(n / 2 ** 30, 1) + ' ' + K.UNITS[K.lang === 'en' ? 'en' : 'fr'][3];
K.date = function (ts) {
  if (!ts) return '—';
  const d = typeof ts === 'number' ? new Date(ts * 1000) : new Date(ts);
  if (isNaN(d)) return String(ts);
  return d.toLocaleString(K.locale(), { timeZone: 'Europe/Paris', dateStyle: 'short', timeStyle: 'medium' });
};
K.ago = function (ts) {
  if (!ts) return '—';
  const t = typeof ts === 'number' ? ts * 1000 : Date.parse(ts);
  const s = Math.round((Date.now() - t) / 1000);
  if (isNaN(s)) return '—';
  const rtf = new Intl.RelativeTimeFormat(K.lang, { numeric: 'auto', style: 'short' });
  if (s < 60) return K.lang === 'fr' ? 'à l\'instant' : 'just now';
  if (s < 3600) return rtf.format(-Math.floor(s / 60), 'minute');
  if (s < 86400) return rtf.format(-Math.floor(s / 3600), 'hour');
  return rtf.format(-Math.floor(s / 86400), 'day');
};
K.gmtTs = function (stamp) {
  const m = /^(\d{4})\.(\d{2})\.(\d{2})-(\d{2})\.(\d{2})\.(\d{2})$/.exec(stamp || '');
  return m ? Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]) / 1000 : null;
};
K.gmt = (stamp) => { const t = K.gmtTs(stamp); return t ? K.date(t) : (stamp || '—'); };
K.duree = function (s) {
  s = Math.floor(s || 0); const j = Math.floor(s / 86400), hh = Math.floor((s % 86400) / 3600), mm = Math.floor((s % 3600) / 60);
  return (j ? j + (K.lang === 'fr' ? ' j ' : ' d ') : '') + hh + ' h ' + String(mm).padStart(2, '0');
};
K.pct = (a, b) => (b ? Math.round((a / b) * 100) : 0);
/* « 3 changements » : règles de pluriel de la langue (Intl.PluralRules : 0 et 1 au singulier en français, 1 seul en
   anglais) ; en anglais le nom est traduit (pluriel irrégulier pris dans le dictionnaire, sinon + s). */
K.plural = function (n, one, many) {
  const un = new Intl.PluralRules(K.lang).select(n) === 'one';
  if (K.lang === 'fr') return n + ' ' + (un ? one : (many || one + 's'));
  const frPl = many || one + 's';
  const pl = DICO && Object.prototype.hasOwnProperty.call(DICO, frPl) ? DICO[frPl] : K.t(one) + 's';
  return n + ' ' + (un ? K.t(one) : pl);
};
K.short = (byid) => (byid || '').replace('/dev/disk/by-id/', '');

/* ================================================================== API */
class ApiError extends Error { constructor(status, detail) { super(detail); this.status = status; this.detail = detail; } }
K.ApiError = ApiError;
function detailText(d) {
  if (d === null || d === undefined) return '';
  if (typeof d === 'string') return d;
  if (Array.isArray(d)) return d.map((x) => (x.loc ? x.loc.join('.') + ' : ' : '') + (x.msg || JSON.stringify(x))).join(' ; ');
  if (typeof d === 'object') return d.message || JSON.stringify(d);
  return String(d);
}
K.api = async function api(method, url, body, opts = {}) {
  const headers = { Accept: 'application/json' };
  const init = { method, credentials: 'same-origin', headers };
  if (method !== 'GET' && method !== 'HEAD') {
    headers['X-CSRF-Token'] = (K.me && K.me.csrf) || '';
    if (body !== undefined) { headers['Content-Type'] = 'application/json'; init.body = JSON.stringify(body); }
  }
  let r;
  try { r = await fetch(url, init); } catch (e) { throw new ApiError(0, 'serveur injoignable : ' + e.message); }
  let data = null;
  const ct = r.headers.get('content-type') || '';
  if (ct.includes('json')) { try { data = await r.json(); } catch (_) { data = null; } } else if (opts.text) { data = await r.text(); }
  if (!r.ok) {
    const d = detailText(data && data.detail !== undefined ? data.detail : data) || ('HTTP ' + r.status);
    if (r.status === 401 && !opts.noAuthRedirect) {
      if (/Keycloak/i.test(d)) {
        location.href = '/auth/login?reauth=1&next=' + encodeURIComponent('/' + location.hash);
        throw new ApiError(401, d);
      }
      if (!/TOTP/.test(d)) { K.me = null; K.go('login'); }
    }
    throw new ApiError(r.status, d);
  }
  return data;
};
K.get = (u) => K.api('GET', u);
K.post = (u, b) => K.api('POST', u, b === undefined ? {} : b);
K.put = (u, b) => K.api('PUT', u, b);
K.del = (u) => K.api('DELETE', u);
K.can = function (role) {
  const rang = { reader: 1, operator: 2, admin: 3 };
  return !!K.me && (rang[K.me.role] || 0) >= rang[role];
};

/* ================================================================== toasts */
K.toast = function (msg, kind = 'info', ms = 5000, action) {
  let box = document.getElementById('toasts');
  if (!box) { box = h('div', { id: 'toasts', class: 'toasts', 'aria-live': 'polite' }); document.body.append(box); }
  const ico = { ok: 'circle-check', error: 'circle-x', warn: 'triangle-alert', info: 'info' }[kind] || 'info';
  const t = h('div', { class: 'toast toast-' + kind, role: 'status' }, K.icon(ico),
    h('div', { class: 't-body' }, msg, action ? h('div', { class: 't-act' }, h('button', { class: 'btn btn-sm', type: 'button',
      onclick: () => { t.remove(); action.run(); } }, action.label)) : null));
  box.append(t);
  setTimeout(() => t.classList.add('out'), ms);
  setTimeout(() => t.remove(), ms + 400);
};
K.err = (e) => K.toast(e && (e.detail || e.message) ? (e.detail || e.message) : String(e), 'error', 9000);

/* ================================================================== modale */
K.modal = function (title, body, buttons = [], opts = {}) {
  const back = h('div', { class: 'modal-back' + (opts.sticky ? ' sticky' : '') });
  const close = () => { back.remove(); document.removeEventListener('keydown', onKey); if (opts.onClose) opts.onClose(); };
  const onKey = (e) => { if (e.key === 'Escape' && !opts.sticky) close(); };
  const foot = h('div', { class: 'modal-foot' });
  for (const b of buttons) {
    foot.append(h('button', {
      class: 'btn ' + (b.kind || '') + (b.left ? ' left' : ''), type: 'button', onclick: async (ev) => {
        if (b.action) {
          const btn = ev.currentTarget; btn.disabled = true;
          try { const keep = await b.action(close, btn); if (keep !== true && b.close !== false) close(); } catch (e) { K.err(e); } finally { btn.disabled = false; }
        } else close();
      }
    }, b.icon ? K.icon(b.icon) : null, b.label));
  }
  const icon = opts.icon ? K.tile(opts.icon, opts.tone || document.body.dataset.section) : null;
  const box = h('div', { class: 'modal ' + (opts.wide ? 'modal-wide' : ''), role: 'dialog', 'aria-modal': 'true', 'aria-label': title },
    h('div', { class: 'modal-head' }, icon, h('h2', { text: title }),
      opts.sticky ? null : h('button', { class: 'modal-x', type: 'button', 'aria-label': 'Fermer', onclick: close }, K.icon('x'))),
    opts.raw ? body : h('div', { class: 'modal-body' }, body), buttons.length ? foot : null);
  back.append(box);
  back.addEventListener('mousedown', (e) => { if (e.target === back && !opts.sticky) close(); });
  document.body.append(back);
  document.addEventListener('keydown', onKey);
  const first = box.querySelector('.modal-body input:not([type=checkbox]):not([type=radio]):not([disabled]), .modal-body select, .modal-body textarea, .wiz-main input:not([type=checkbox]):not([type=radio]):not([disabled])');
  if (first && !opts.noFocus) setTimeout(() => first.focus(), 40);
  return { close, box, foot };
};

/* ================================================================== formulaires */
K.field = function (label, input, hint) {
  return h('label', { class: 'field' }, h('span', { class: 'field-label' }, label), input, hint ? h('span', { class: 'field-hint' }, hint) : null);
};
K.input = (attrs = {}) => h('input', Object.assign({ type: 'text', class: 'input' }, attrs));
K.select = function (options, value, attrs = {}) {
  const s = h('select', Object.assign({ class: 'input' }, attrs));
  for (const o of options) {
    const [v, l] = Array.isArray(o) ? o : [o, o];
    s.append(h('option', { value: v, selected: String(v) === String(value) }, l));
  }
  return s;
};
K.check = (label, checked, attrs = {}, hint) => {
  const i = h('input', Object.assign({ type: 'checkbox', checked }, attrs));
  return { el: h('label', { class: 'check' }, i, h('span', {}, label, hint ? h('span', { class: 'hint' }, hint) : null)), input: i };
};
K.radios = function (name, options, value) {
  const wrap = h('div', { class: 'radios' });
  for (const [v, l] of options) {
    wrap.append(h('label', { class: 'check' }, h('input', { type: 'radio', name, value: v, checked: v === value }), h('span', {}, l)));
  }
  wrap.val = () => { const c = wrap.querySelector('input:checked'); return c ? c.value : null; };
  return wrap;
};
/* Choix en cartes : [{value, icon, title, text, tone, disabled}] → élément avec .val() et onchange. */
K.choices = function (items, value, onchange) {
  const wrap = h('div', { class: 'choices', role: 'radiogroup' });
  let cur = value;
  const draw = () => wrap.querySelectorAll('.choice').forEach((b) => { b.classList.toggle('on', b.dataset.v === String(cur)); b.setAttribute('aria-checked', b.dataset.v === String(cur)); });
  for (const it of items) {
    wrap.append(h('button', { type: 'button', class: 'choice', role: 'radio', dataset: { v: it.value }, disabled: !!it.disabled,
      onclick: () => { cur = it.value; draw(); if (onchange) onchange(cur); } },
    it.icon ? K.tile(it.icon, it.tone) : null, h('div', {}, h('b', {}, it.title), it.text ? h('span', {}, it.text) : null)));
  }
  draw();
  wrap.val = () => cur;
  return wrap;
};
/* Options avancées repliées par défaut. */
K.advanced = (title, ...kids) => h('details', { class: 'adv' }, h('summary', {}, K.icon('chevron-right', 'chev'), K.icon('sliders-horizontal'), title || 'Options avancées'),
  h('div', { class: 'adv-body' }, kids));
K.lines = (txt) => String(txt || '').split(/[\n,;]+/).map((s) => s.trim()).filter(Boolean);
K.form = (...rows) => h('div', { class: 'form' }, rows);
K.row = (...cells) => h('div', { class: 'form-row' }, cells);
K.note = (txt, kind = 'info') => h('div', { class: 'note note-' + kind },
  K.icon({ warn: 'triangle-alert', ok: 'circle-check', danger: 'circle-x' }[kind] || 'info'), h('div', { class: 'note-body' }, txt));

/* ================================================================== éléments d'affichage */
K.table = function (cols, rows, opts = {}) {
  const t = h('table', { class: 'tbl' + (opts.compact ? ' tbl-compact' : '') });
  t.append(h('thead', {}, h('tr', {}, cols.map((c) => h('th', { class: c.cls || '' }, c.label)))));
  const tb = h('tbody');
  if (!rows.length) tb.append(h('tr', {}, h('td', { colspan: cols.length, class: 'vide' }, opts.empty || 'Aucun élément.')));
  for (const r of rows) {
    const tr = h('tr');
    for (const c of cols) {
      const v = c.render ? c.render(r) : r[c.key];
      tr.append(h('td', { class: c.cls || '' }, v === undefined || v === null || v === '' ? '—' : v));
    }
    tb.append(tr);
  }
  t.append(tb);
  return h('div', { class: 'tbl-wrap' }, t);
};
K.card = (title, body, actions, icon) => h('section', { class: 'card' },
  h('div', { class: 'card-head' }, icon ? K.icon(icon) : null, h('h3', { class: 'card-title' }, title), actions ? h('div', { class: 'card-actions' }, actions) : null),
  h('div', { class: 'card-body' }, body));
/* Bouton : K.btn(libellé, action, classes, attributs, icône). L'action asynchrone désactive le bouton pendant son exécution. */
K.btn = (label, onclick, kind = '', attrs = {}, icon) => h('button', Object.assign({ class: 'btn ' + kind, type: 'button', onclick: async (e) => {
  const b = e.currentTarget; b.disabled = true; try { await onclick(e); } catch (er) { K.err(er); } finally { b.disabled = false; }
} }, attrs), icon ? K.icon(icon) : null, label);
K.dot = (state) => h('span', { class: 'dot dot-' + (state === 'ok' || state === 'active' || state === true ? 'ok' : state === 'warn' ? 'warn' : state === 'info' ? 'info' : state === 'off' || state === 'inactive' ? 'off' : 'ko') });
K.badge = (txt, kind = '') => h('span', { class: 'badge ' + (kind ? 'badge-' + kind : '') }, txt);
/* Pastille d'état avec icône : kind = ok | warn | danger | info | off | acc | pending. */
K.pill = function (txt, kind = 'off', icon) {
  const ico = icon === false ? null : (icon || { ok: 'circle-check', warn: 'triangle-alert', danger: 'circle-x', info: 'info', off: 'circle-minus', pending: 'clock', acc: 'circle-dot' }[kind]);
  return h('span', { class: 'pill pill-' + kind }, ico ? K.icon(ico) : null, txt);
};
K.bar = function (p, kind) {
  p = Math.max(0, Math.min(100, Math.round(p || 0)));
  const k = kind || (p >= 90 ? 'danger' : p >= 80 ? 'warn' : 'ok');
  const fill = h('span', { class: 'bar-fill bar-' + k }); fill.style.width = p + '%';
  return h('span', { class: 'bar', role: 'meter', 'aria-valuenow': p, 'aria-valuemin': 0, 'aria-valuemax': 100 }, fill);
};
/* Jauge circulaire SVG (capacité). */
K.gauge = function (p, label, sub, opts = {}) {
  p = Math.max(0, Math.min(100, Math.round(p || 0)));
  const r = 52, c = 2 * Math.PI * r;
  const svg = document.createElementNS(SVGNS, 'svg'); svg.setAttribute('viewBox', '0 0 132 132');
  const tr = document.createElementNS(SVGNS, 'circle'); tr.setAttribute('class', 'g-track');
  const v = document.createElementNS(SVGNS, 'circle'); v.setAttribute('class', 'g-val');
  for (const x of [tr, v]) { x.setAttribute('cx', 66); x.setAttribute('cy', 66); x.setAttribute('r', r); }
  v.setAttribute('stroke', p >= 90 ? '#c9705f' : p >= 80 ? '#e8b04f' : (opts.color || '#4fc0a7'));
  v.setAttribute('stroke-dasharray', c.toFixed(1));
  v.setAttribute('stroke-dashoffset', c.toFixed(1));
  requestAnimationFrame(() => requestAnimationFrame(() => v.setAttribute('stroke-dashoffset', (c * (1 - p / 100)).toFixed(1))));
  svg.append(tr, v);
  return h('div', { class: 'gauge' + (opts.small ? ' gauge-sm' : ''), role: 'meter', 'aria-valuenow': p, 'aria-label': label || 'occupation' },
    svg, h('div', { class: 'g-lbl' }, h('span', { class: 'g-pct' }, label !== undefined ? label : p + ' %'), sub ? h('span', { class: 'g-sub' }, sub) : null));
};
K.loading = (txt) => h('div', { class: 'loading' }, h('span', { class: 'spin' }), txt || 'Chargement…');
K.kv = (pairs) => h('dl', { class: 'kv' }, pairs.filter(Boolean).map(([k, v]) => [h('dt', {}, k), h('dd', {}, v === null || v === undefined || v === '' ? '—' : v)]));
/* État vide soigné : icône, titre, texte, actions. */
K.empty = (icon, title, text, actions, small) => h('div', { class: 'empty' + (small ? ' empty-sm' : '') },
  h('div', { class: 'empty-ico' }, K.icon(icon)), h('h3', {}, title), text ? h('p', {}, text) : null,
  actions && [].concat(actions).filter(Boolean).length ? h('div', { class: 'btn-row' }, actions) : null);
K.summary = (rows) => h('dl', { class: 'summary' }, rows.filter(Boolean).map(([k, v]) => h('div', { class: 'sum-row' }, h('dt', {}, k), h('dd', {}, v === null || v === undefined || v === '' ? '—' : v))));
K.rel = (icon, main, sub, href) => h(href ? 'a' : 'div', { class: 'rel', href }, K.icon(icon), h('div', { class: 'r-main' }, main, sub ? h('div', { class: 'r-sub' }, sub) : null),
  href ? K.icon('chevron-right', 'ico-sm') : null);
K.dsection = (title, icon, ...kids) => h('div', { class: 'detail-section' }, h('h4', {}, icon ? K.icon(icon) : null, title), kids);

/* ================================================================== en-tête de page (identité de la section) */
K.pageHead = function (title, sub, actions, opts = {}) {
  const s = K.section(K.cur);
  const head = h('header', { class: 'ph' },
    h('div', { class: 'ph-icon' }, K.icon(opts.icon || s.icon)),
    h('div', { class: 'ph-txt' },
      h('nav', { class: 'crumbs', 'aria-label': 'Fil d\'Ariane' }, h('a', { href: '#/dashboard' }, 'kstore'), K.icon('chevron-right'),
        h('span', {}, s.group), K.icon('chevron-right'), h('span', { class: 'here' }, s.label),
        (opts.crumbs || []).map((c) => [K.icon('chevron-right'), h('span', {}, c)])),
      h('h1', {}, title || s.label), sub ? h('div', { class: 'sub' }, sub) : null),
    actions && [].concat(actions).filter(Boolean).length ? h('div', { class: 'ph-actions' }, actions) : null,
    // bandeau de chiffres clés à la NSX : libellé au-dessus, valeur en dessous (l'icône n'est plus affichée)
    opts.stats && opts.stats.length ? h('div', { class: 'ph-stats' }, opts.stats.filter(Boolean).map(([, val, lbl]) =>
      h('span', { class: 'stat-chip' }, h('span', { class: 's-lbl' }, lbl), h('b', {}, val)))) : null);
  return head;
};

/* ================================================================== liste d'objets + panneau de détail
   K.master(el, { groups: [{ key, title, icon, items, cols, id(item), row(item) → { icon, tone, name, sub, cols: [[k, v]], end: [..],
   deleted }, empty: node, actions: [..] }], detail(item, group) → { icon, tone, title, sub, status, body, actions },
   search: true, filters: [{ key, label, icon, test(item, group) }], tools: [..] })
   La sélection est gardée dans l'URL (« sel=<groupe>:<id> »). */
K.master = function (el, o) {
  const q = K.params().q;
  let filtre = q.get('f') || 'all', texte = '';
  let sel = q.get('sel') || '';
  const split = h('div', { class: 'split' });
  const list = h('div', { class: 'olist' });
  const pane = h('aside', { class: 'detail-wrap' });
  split.append(list, pane);
  const setUrl = () => {
    const { path, q: qq } = K.params();
    if (sel) qq.set('sel', sel); else qq.delete('sel');
    if (filtre !== 'all') qq.set('f', filtre); else qq.delete('f');
    const s = qq.toString();
    history.replaceState(null, '', '#/' + path + (s ? '?' + s : ''));
  };
  const findSel = () => {
    if (!sel) return null;
    const i = sel.indexOf(':'); const gk = sel.slice(0, i), id = sel.slice(i + 1);
    const g = o.groups.find((x) => x.key === gk);
    const it = g && g.items.find((x) => String(g.id(x)) === id);
    return it ? { g, it } : null;
  };
  const drawDetail = () => {
    K.clear(pane);
    const f = findSel();
    split.classList.toggle('has-detail', !!f);
    list.querySelectorAll('.orow').forEach((r) => r.classList.toggle('sel', r.dataset.sel === sel));
    if (!f) return;
    const d = o.detail(f.it, f.g);
    const tile = K.tile(d.icon, d.tone, 'otile-lg');
    pane.append(h('section', { class: 'detail', 'aria-label': 'Détail' },
      h('div', { class: 'detail-head' }, tile, h('div', { class: 'dh-txt' }, h('h2', {}, d.title), d.sub ? h('div', { class: 'dh-sub' }, d.sub) : null,
        d.status ? h('div', { class: 'btn-row' }, d.status) : null),
      h('button', { class: 'modal-x', type: 'button', 'aria-label': 'Fermer le détail', onclick: () => { sel = ''; setUrl(); drawDetail(); } }, K.icon('x'))),
      h('div', { class: 'detail-body' }, d.body),
      d.actions && [].concat(d.actions).filter(Boolean).length ? h('div', { class: 'detail-foot' }, d.actions) : null));
  };
  const match = (it, g) => {
    if (filtre !== 'all') { const f = (o.filters || []).find((x) => x.key === filtre); if (f && !f.test(it, g)) return false; }
    if (texte) return JSON.stringify(it).toLowerCase().includes(texte);
    return true;
  };
  const drawList = () => {
    K.clear(list);
    for (const g of o.groups) {
      const items = g.items.filter((it) => match(it, g));
      if (g.hideIfEmpty && !g.items.length) continue;
      const box = h('section', { class: 'ogroup' });
      box.append(h('div', { class: 'ogroup-head' }, K.icon(g.icon), h('h3', {}, g.title, h('span', { class: 'count' }, '(' + items.length + (items.length !== g.items.length ? '/' + g.items.length : '') + ')')),
        g.actions ? h('div', { class: 'btn-row' }, g.actions) : null));
      if (!g.items.length) box.append(g.empty || K.empty(g.icon, 'Aucun élément', '', null, true));
      else if (!items.length) box.append(K.empty('search', 'Aucun résultat', 'Aucun élément ne correspond au filtre.', null, true));
      for (const it of items) {
        const r = g.row(it);
        const key = g.key + ':' + g.id(it);
        const row = h('div', { class: 'orow' + (r.deleted ? ' deleted' : ''), tabindex: 0, role: 'button', dataset: { sel: key },
          vars: { '--cols': String(g.cols || (r.cols || []).length) },
          onclick: () => { sel = sel === key ? '' : key; setUrl(); drawDetail(); },
          onkeydown: (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); row.click(); } } },
        K.tile(r.icon, r.tone),
        h('div', { class: 'o-main' }, h('div', { class: 'o-name', title: r.name }, r.name), r.sub ? h('div', { class: 'o-sub', title: typeof r.sub === 'string' ? r.sub : '' }, r.sub) : null),
        (r.cols || []).map(([k, v]) => h('div', { class: 'o-col' }, h('span', { class: 'k' }, k), h('span', { class: 'v' }, v === null || v === undefined || v === '' ? '—' : v))),
        h('div', { class: 'o-end' }, r.end || []), K.icon('chevron-right', 'chev'));
        box.append(row);
      }
      list.append(box);
    }
    drawDetail();
  };
  if (o.search !== false || (o.filters && o.filters.length) || o.tools) {
    const tb = h('div', { class: 'toolbar' });
    if (o.search !== false) {
      const inp = K.input({ type: 'search', 'aria-label': 'Filtrer la liste', title: 'Filtrer la liste' });
      inp.addEventListener('input', () => { texte = inp.value.trim().toLowerCase(); drawList(); });
      tb.append(h('div', { class: 'search' }, K.icon('search'), inp));
    }
    if (o.filters && o.filters.length) {
      const all = [{ key: 'all', label: 'Tout', icon: 'list' }].concat(o.filters);
      const chips = h('div', { class: 'chips' }, all.map((f) => {
        const n = f.key === 'all' ? o.groups.reduce((a, g) => a + g.items.length, 0) : o.groups.reduce((a, g) => a + g.items.filter((it) => f.test(it, g)).length, 0);
        return h('button', { type: 'button', class: 'chip' + (filtre === f.key ? ' on' : ''), dataset: { k: f.key },
          onclick: (e) => { filtre = f.key; chips.querySelectorAll('.chip').forEach((c) => c.classList.toggle('on', c === e.currentTarget)); setUrl(); drawList(); } },
        f.icon ? K.icon(f.icon) : null, f.label, h('span', { class: 'n' }, String(n)));
      }));
      tb.append(chips);
    }
    K.add(tb, h('div', { class: 'tb-spacer' }), o.tools || []);
    el.append(tb);
  }
  el.append(split);
  drawList();
  return { redraw: drawList };
};

/* ================================================================== assistant pas à pas
   K.wizard({ title, icon, tone, steps: [{ title, lead, render(ctx) → node, collect(ctx) → message d'erreur | undefined }],
   finish: [{ label, kind, icon, action(ctx) }] }) — le dernier pas est en général un récapitulatif. */
K.wizard = function (o) {
  const ctx = o.ctx || {};
  let i = 0;
  // pas sautés selon le contexte (skip(ctx) vrai) : ex. assistant HA, rôle « témoin » sans réseau ni disque
  const vis = () => o.steps.filter((s) => !s.skip || !s.skip(ctx));
  const steps = h('ol', { class: 'wiz-steps' });
  const main = h('div', { class: 'wiz-main' });
  const body = h('div', { class: 'wiz' }, steps, main);
  const btnPrev = h('button', { class: 'btn', type: 'button' }, K.icon('chevron-left'), 'Précédent');
  const btnNext = h('button', { class: 'btn btn-primary', type: 'button' }, 'Suivant', K.icon('chevron-right'));
  const finBtns = (o.finish || []).map((f) => h('button', { class: 'btn ' + (f.kind || 'btn-primary'), type: 'button' }, f.icon ? K.icon(f.icon) : null, f.label));
  const m = K.modal(o.title, body, [], { wide: true, raw: true, icon: o.icon, tone: o.tone, noFocus: true });
  const foot = h('div', { class: 'modal-foot' }, h('button', { class: 'btn btn-ghost left', type: 'button', onclick: () => m.close() }, 'Annuler'), btnPrev, btnNext, finBtns);
  m.box.append(foot);
  const draw = () => {
    K.add(K.clear(steps), vis().map((s, k) => h('li', { class: 'wiz-step' + (k === i ? ' cur' : k < i ? ' done' : '') },
      h('span', { class: 'n' }, k < i ? K.icon('check') : String(k + 1)), h('span', { class: 't' }, s.title))));
    const s = vis()[i];
    K.add(K.clear(main), h('h3', {}, s.title), s.lead ? h('p', { class: 'wiz-lead' }, s.lead) : null, s.render(ctx));
    btnPrev.hidden = i === 0;
    const last = i === vis().length - 1;
    btnNext.hidden = last;
    finBtns.forEach((b) => { b.hidden = !last; });
    const first = main.querySelector('input:not([type=checkbox]):not([type=radio]):not([disabled]), select, textarea');
    if (first) setTimeout(() => first.focus(), 30);
  };
  const collect = async () => {
    const s = vis()[i];
    if (!s.collect) return true;
    try {
      const err = await s.collect(ctx);
      if (err) { K.toast(err, 'error'); return false; }
    } catch (e) { K.err(e); return false; }
    return true;
  };
  btnPrev.addEventListener('click', () => { if (vis()[i].collect) { try { vis()[i].collect(ctx, true); } catch (_) { /* retour sans contrôle */ } } i--; draw(); });
  btnNext.addEventListener('click', async () => { if (await collect()) { i++; draw(); } });
  finBtns.forEach((b, k) => b.addEventListener('click', async () => {
    if (!(await collect())) return;
    b.disabled = true;
    try { const keep = await o.finish[k].action(ctx); if (keep !== true) m.close(); } catch (e) { K.err(e); } finally { b.disabled = false; }
  }));
  draw();
  return m;
};
/* Boutons de fin standard d'un assistant qui modifie l'état désiré. */
K.finishPending = (fn) => [
  { label: 'Ajouter aux changements', kind: '', icon: 'list-checks', action: (ctx) => fn(ctx, false) },
  { label: 'Ajouter et voir le plan', kind: 'btn-primary', icon: 'play', action: (ctx) => fn(ctx, true) },
];

/* ================================================================== ré-authentification
   Opérations destructives d'un compte local : code TOTP, ou mot de passe du compte quand la double authentification
   n'est pas activée (1.7.4, /api/me « totp »: false). Même champ « totp » de l'API dans les deux cas. */
K.sansTotp = () => !!(K.me && K.me.source === 'local' && K.me.totp === false);
K.reauthInput = () => K.sansTotp()
  ? K.input({ type: 'password', autocomplete: 'current-password', 'aria-label': 'mot de passe du compte' })
  : K.input({ inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: 6, 'aria-label': 'code TOTP à 6 chiffres' });
K.reauthLabel = () => K.sansTotp() ? 'Mot de passe du compte (ré-authentification)' : 'Code TOTP (ré-authentification)';
K.reauthVal = (inp) => (inp.type === 'password' ? inp.value : inp.value.trim()) || undefined;

/* ================================================================== confirmation destructive */
K.confirmDanger = function (title, message, name, onok) {
  const inp = K.input({ autocomplete: 'off', spellcheck: 'false' });
  const totp = K.reauthInput();
  const body = h('div', {}, K.note(message, 'danger'),
    K.field(h('span', {}, 'Saisir ', h('code', {}, name), ' pour confirmer'), inp),
    K.me && K.me.source === 'local' ? h('div', { class: 'form' }, h('div', { class: 'sep' }), K.field(K.reauthLabel(), totp)) : null);
  K.modal(title, body, [{ label: 'Annuler', kind: 'btn-ghost' }, { label: 'Confirmer', kind: 'btn-danger-fill', icon: 'triangle-alert', action: async () => {
    if (inp.value !== name) { K.toast('Le nom saisi ne correspond pas.', 'error'); return true; }
    await onok(inp.value, K.reauthVal(totp));
  } }], { icon: 'triangle-alert', tone: 'block' });
};

/* ================================================================== suivi de tâche */
K.watchJob = function (jid, title, opts = {}) {
  return new Promise((resolve) => {
    const log = h('pre', { class: 'joblog' });
    const status = h('div', { class: 'jobstatus' }, h('span', { class: 'spin' }), ' En cours…');
    const extra = h('div');
    let fini = false, timer = null;
    K.modal(title, h('div', {}, status, log, extra), [{ label: 'Fermer', action: () => { if (!fini) K.toast('La tâche continue en arrière-plan.'); } }],
      { wide: true, icon: opts.icon || 'activity', onClose: () => { clearTimeout(timer); if (!fini) resolve(null); } });
    let vus = 0;
    async function tick() {
      let j;
      try { j = await K.get('/api/jobs/' + encodeURIComponent(jid)); } catch (e) {
        if (opts.tolerateDown) { timer = setTimeout(tick, 2000); return; }
        K.clear(status).append(K.pill('Suivi impossible : ' + (e.detail || e.message), 'danger')); return;
      }
      const lines = j.log || [];
      if (lines.length > vus) { log.append(lines.slice(vus).map((x) => K.t(String(x))).join('\n') + '\n'); vus = lines.length; log.scrollTop = log.scrollHeight; }
      if (j.state === 'running') { timer = setTimeout(tick, 1000); return; }
      fini = true;
      const r = j.result || {};
      K.clear(status);
      if (j.state === 'done') status.append(K.pill('Terminé' + (r.duration ? ' en ' + String(r.duration).replace('.', ',') + ' s' : ''), 'ok'));
      else if (j.state === 'rolled_back') {
        status.append(K.pill('Échec — retour arrière effectué', 'warn', 'rotate-ccw'));
        extra.append(K.note('Erreur : ' + (r.error || '?'), 'warn'));
        if ((r.undone || []).length) extra.append(h('p', {}, 'Unités défaites : ' + r.undone.join(', ')));
        if ((r.undo_failed || []).length) extra.append(K.note('Retour arrière impossible : ' + r.undo_failed.join(' ; '), 'danger'));
      } else status.append(K.pill('Échec : ' + (r.error || j.state), 'danger'));
      if (opts.onDone) { try { opts.onDone(j, extra); } catch (_) { /* affichage seulement */ } }
      resolve(j);
    }
    tick();
  });
};

/* ================================================================== état désiré, changements en attente, plan, apply */
const DRAFT_KEY = 'kstore.draft';
K.loadState = async function () {
  const s = await K.get('/api/state');
  K.server = { desired: s.desired, revision: s.revision };
  return s;
};
/* État désiré vu par les pages : le brouillon s'il existe, sinon l'état enregistré (relu à chaque affichage). */
K.state = async function () {
  await K.loadState();
  return structuredClone(K.draft ? K.draft.desired : K.server.desired);
};
K.desired = async function () { await K.loadState(); return structuredClone(K.server.desired); };
function saveDraft() {
  try {
    if (!K.draft) { sessionStorage.removeItem(DRAFT_KEY); return; }
    if (Object.keys(K.draft.secrets).length) { sessionStorage.removeItem(DRAFT_KEY); return; }  // jamais de secret dans le navigateur
    sessionStorage.setItem(DRAFT_KEY, JSON.stringify({ base: K.draft.base, desired: K.draft.desired, changes: K.draft.changes, rev: K.draft.rev }));
  } catch (_) { /* stockage indisponible : brouillon en mémoire seulement */ }
}
function restoreDraft() {
  try {
    const d = JSON.parse(sessionStorage.getItem(DRAFT_KEY) || 'null');
    if (d && d.desired && Array.isArray(d.changes) && d.changes.length) K.draft = Object.assign(d, { secrets: {} });
  } catch (_) { K.draft = null; }
}
/* Ajoute un changement au brouillon. mutator(desired) modifie l'état ; false = abandon.
   opts : label (texte affiché dans la barre), icon, secrets, now (ouvrir le plan tout de suite). */
K.change = async function (mutator, opts = {}) {
  if (!K.server || !K.draft) await K.loadState();
  const base = structuredClone(K.draft ? K.draft.desired : K.server.desired);
  const r = mutator(base);
  if (r === false) return null;
  if (!K.draft) K.draft = { base: JSON.stringify(K.server.desired), rev: K.server.revision, desired: null, secrets: {}, changes: [] };
  K.draft.desired = base;
  Object.assign(K.draft.secrets, opts.secrets || {});
  K.draft.changes.push({ label: opts.label || opts.reason || 'modification', icon: opts.icon || K.section(K.cur).icon, sec: K.section(K.cur).sec });
  saveDraft();
  pendingBar(true);
  if (opts.now) return K.reviewPlan();
  K.toast('Ajouté aux changements en attente : ' + (opts.label || opts.reason || 'modification') + '.', 'info', 6000,
    { label: 'Voir le plan', run: () => K.reviewPlan() });
  K.refresh();
  return null;
};
K.discard = function () {
  K.modal('Abandonner les changements', K.note('Les ' + K.plural(K.draft.changes.length, 'changement') + ' en attente seront oubliés. Rien n\'a été appliqué sur la machine.', 'warn'),
    [{ label: 'Garder', kind: 'btn-ghost' }, { label: 'Abandonner', kind: 'btn-danger', icon: 'undo-2', action: () => { K.draft = null; saveDraft(); pendingBar(); K.refresh(); } }],
    { icon: 'undo-2' });
};
K.reviewPlan = async function () {
  if (!K.draft) return null;
  await K.loadState();
  const stale = JSON.stringify(K.server.desired) !== K.draft.base;
  const plan = await K.post('/api/plan', { desired: K.draft.desired, secrets: K.draft.secrets });
  const j = await K.showPlan(K.draft.desired, K.draft.secrets, plan, { reason: K.draft.changes.map((c) => c.label).join(' ; ').slice(0, 200), changes: K.draft.changes, stale });
  if (j && j.state === 'done') { K.draft = null; saveDraft(); pendingBar(); K.refresh(); }
  return j;
};
/* Plan d'un état désiré complet sans passer par le brouillon (rétablir un écart, revenir à une révision). */
K.planApply = async function (desired, secrets = {}, opts = {}) {
  const plan = await K.post('/api/plan', { desired, secrets });
  return K.showPlan(desired, secrets, plan, opts);
};
const DOMAIN_ICON = { storage: 'database', volumes: 'database', lvm: 'layers', raid: 'layers', zfs: 'layers', nfs: 'folder-tree', smb: 'folder-tree',
  iscsi: 'target', nvme: 'target', identity: 'users', users: 'user', groups: 'users', snapshots: 'history', quotas: 'gauge', services: 'server-cog', network: 'network' };
K.showPlan = function (desired, secrets, plan, opts = {}) {
  return new Promise((resolve) => {
    if (!plan.units || !plan.units.length) {
      // rien à changer sur la machine : l'état désiré est tout de même enregistré comme nouvelle révision
      K.post('/api/apply', { desired, hash: plan.hash, confirm: [], secrets, reason: opts.reason || 'état désiré enregistré (aucun changement réel)', plan })
        .then((r) => K.watchJob(r.job, 'Enregistrement de l\'état désiré', { icon: 'save' }))
        .then((j) => { K.toast('Aucun changement réel nécessaire : état désiré enregistré.', 'ok'); resolve(j); if (!opts.changes) K.refresh(); })
        .catch((e) => { K.err(e); resolve(null); });
      return;
    }
    let n = 0;
    const units = plan.units.map((u) => h('div', { class: 'plan-unit' },
      h('div', { class: 'plan-unit-head' }, K.icon(DOMAIN_ICON[u.domain] || 'list-checks'), h('b', {}, u.title || u.domain),
        u.reversible ? K.pill('réversible', 'ok', 'rotate-ccw') : K.pill('irréversible', 'warn'), u.impact ? K.pill(u.impact, 'info', 'info') : null),
      u.steps.map((s) => { n++; return h('div', { class: 'plan-step' }, h('span', { class: 'n' }, String(n)), h('span', { class: 'a' }, s.action),
        h('span', { class: 'o' }, s.object), h('span', { class: 'ba' }, s.before, h('span', { class: 'arrow' }, '→'), s.after)); })));
    const confirmInputs = (plan.confirm || []).map((name) => ({ name, input: K.input({ autocomplete: 'off', spellcheck: 'false' }) }));
    const totp = K.reauthInput();
    const reason = K.input({ value: opts.reason || '', maxlength: 200 });
    const body = h('div', {},
      opts.changes ? h('div', {}, h('div', { class: 'label-upper' }, 'Changements demandés'),
        opts.changes.map((c) => h('div', { class: 'plan-change' }, K.tile(c.icon, c.sec), c.label))) : null,
      opts.stale ? K.note('L\'état enregistré a changé depuis le début de ces modifications (autre session ou autre administrateur). Le plan ci-dessous part de vos changements : vérifiez-le.', 'warn') : null,
      h('div', { class: 'label-upper' }, 'Plan : ' + K.plural(n, 'étape') + ' sur la machine'),
      units,
      (plan.irreversible || []).length ? K.note('Étapes irréversibles (placées en fin de transaction) : ' + plan.irreversible.join(', ') +
        '. En cas d\'échec, les étapes réversibles déjà faites sont défaites automatiquement.', 'warn')
        : K.note('Toutes les étapes sont réversibles : en cas d\'échec, elles sont défaites automatiquement (retour arrière).', 'ok'),
      confirmInputs.length ? h('div', { class: 'confirm-box form' }, h('div', { class: 'label-upper' }, 'Confirmation des opérations destructives'),
        confirmInputs.map((c) => K.field(h('span', {}, 'Saisir ', h('code', {}, c.name)), c.input)),
        K.me && K.me.source === 'local' ? K.field(K.reauthLabel(), totp) : null) : null,
      h('div', { class: 'form' }, K.field('Motif (journal d\'audit)', reason)));
    K.modal('Aperçu du plan', body, [
      { label: 'Annuler', kind: 'btn-ghost', action: () => resolve(null) },
      { label: confirmInputs.length ? 'Appliquer (confirmation)' : 'Appliquer', kind: confirmInputs.length ? 'btn-danger-fill' : 'btn-primary', icon: 'play', action: async () => {
        for (const c of confirmInputs) if (c.input.value !== c.name) { K.toast('Confirmation incorrecte pour « ' + c.name + ' ».', 'error'); return true; }
        const r = await K.post('/api/apply', { desired, hash: plan.hash, confirm: confirmInputs.map((c) => c.name), secrets,
          reason: reason.value, plan, totp: K.reauthVal(totp) });
        const j = await K.watchJob(r.job, 'Application du plan', { icon: 'play' });
        resolve(j);
        if (!opts.changes) K.refresh();
      } }], { wide: true, icon: 'list-checks', onClose: () => resolve(null) });
  });
};
/* Repères « en attente » dans les listes : compare le brouillon à l'état enregistré. */
K.pendingOf = function (listKey, idFn, item) {
  if (!K.draft || !K.server) return null;
  const old = (K.server.desired[listKey] || []).find((x) => idFn(x) === idFn(item));
  if (!old) return 'new';
  return JSON.stringify(old) !== JSON.stringify(item) ? 'modified' : null;
};
K.deletedOf = function (listKey, idFn) {
  if (!K.draft || !K.server) return [];
  const now = new Set((K.draft.desired[listKey] || []).map(idFn));
  return (K.server.desired[listKey] || []).filter((x) => !now.has(idFn(x)));
};
K.pendingPill = (st) => st === 'new' ? K.pill('à créer', 'pending') : st === 'modified' ? K.pill('modifié', 'pending') : st === 'deleted' ? K.pill('suppression en attente', 'pending') : null;

function pendingBar(pulse) {
  let bar = document.getElementById('pending-bar');
  if (!K.draft || !K.draft.changes.length || !K.me) { if (bar) bar.remove(); return; }
  if (!bar) { bar = h('div', { id: 'pending-bar', class: 'pending-bar', role: 'region', 'aria-label': 'Changements en attente' }); document.body.append(bar); }
  const ch = K.draft.changes;
  K.clear(bar).append(K.icon('clipboard-list'),
    h('div', { class: 'pb-txt' }, h('div', { class: 'pb-title' }, K.plural(ch.length, 'changement') + ' en attente — rien n\'est encore appliqué'),
      h('div', { class: 'pb-list' }, ch.slice(-4).map((c) => h('span', { class: 'pb-item' }, K.icon(c.icon), c.label)),
        ch.length > 4 ? h('span', { class: 'pb-item' }, '+' + (ch.length - 4)) : null)),
    h('button', { class: 'btn btn-ghost', type: 'button', onclick: () => K.discard() }, K.icon('undo-2'), 'Abandonner'),
    K.btn('Aperçu du plan et appliquer', () => K.reviewPlan(), 'btn-primary', {}, 'play'));
  if (pulse) { bar.classList.remove('pulse'); void bar.offsetWidth; bar.classList.add('pulse'); }
}
K.pendingBar = pendingBar;

/* ================================================================== gabarit : barre du haut et navigation */
K.ALIASES = { storage: 'disks', bloc: 'block' };
K.go = (route) => { if (location.hash !== '#/' + route) location.hash = '#/' + route; else K.route(); };
K.params = function () {
  const hsh = location.hash.replace(/^#\/?/, '');
  const [path, qs] = hsh.split('?');
  return { path: path || '', q: new URLSearchParams(qs || '') };
};
function legacy(path, q) {   // anciennes adresses 1.0 (favoris, liens de la documentation)
  const tab = q.get('tab');
  if (path === 'system' && ['updates', 'access', 'config', 'audit'].includes(tab)) return tab;
  if (path === 'identity' && tab === 'ad') return 'directory';
  return K.ALIASES[path] || path;
}

function shell(bare) {
  const app = document.getElementById('app');
  let sh = app.querySelector('.shell');
  if (!sh) {
    sh = h('div', { class: 'shell' }, h('header', { class: 'topbar', id: 'topbar' }),
      h('nav', { class: 'subnav', id: 'subnav', 'aria-label': 'Rubriques' }), h('nav', { class: 'sidenav', id: 'sidenav', 'aria-label': 'Navigation principale' }),
      h('main', { class: 'main', id: 'main' }));
    app.append(sh);
  }
  sh.classList.toggle('bare', !!bare);
  return sh;
}

// Autres nœuds du cluster HA : une icône par nœud à côté du nom de la machine, lien vers son interface ()
function noeudsCluster() {
  K.get('/api/ha').then((st) => {
    const place = document.getElementById('tb-noeuds');
    const a = (st || {}).agent || {}, dm = (st || {}).daemon || {};
    if (!place || !a.enabled) return;
    let autres;
    if (a.mode === 'n3') {
      autres = (a.nodes || []).filter((n) => n.name !== a.node).map((n) => ({ nom: n.name, mgmt: n.mgmt_ip,
        vivant: !!(dm.peers_alive || {})[n.name], maint: ((dm.peers || {})[n.name] || {}).maint }));
    } else {
      autres = [{ nom: a.peer, mgmt: a.peer_mgmt, vivant: !!dm.peer_alive, maint: (dm.peer || {}).maint }];
    }
    K.clear(place);
    autres.filter((n) => n.nom && n.mgmt).forEach((n) => {
      const [lib, ton] = !n.vivant ? ['injoignable', 'danger'] : n.maint ? ['en maintenance', 'warn'] : ['en ligne', 'ok'];
      place.append(h('a', { class: 'tb-btn tb-noeud ' + ton, href: 'https://' + n.mgmt + '/', target: '_blank', rel: 'noopener',
        title: 'Ouvrir ' + n.nom + ' (' + n.mgmt + ', ' + lib + ')', 'aria-label': 'Ouvrir ' + n.nom }, K.icon('server', 'ico-sm'), h('span', { class: 'pt' })));
    });
  }).catch(() => {});
}

function topbar() {
  const tb = document.getElementById('topbar');
  K.clear(tb);
  const host = (K.setup && K.setup.hostname) || '';
  tb.append(...[
    K.me ? h('button', { class: 'tb-btn btn-icon nav-toggle', type: 'button', 'aria-label': 'Menu', onclick: () => document.body.classList.toggle('nav-open') }, K.icon('menu')) : null,
    h('a', { class: 'brand', href: '#/dashboard', 'aria-label': 'kstore — tableau de bord' }, h('img', { src: '/static/logo.svg?v=' + document.body.dataset.v, alt: '' }),
      h('span', { class: 'word' }, h('b', {}, 'k'), 'store')),
    host ? h('span', { class: 'host-chip', title: 'Nom de la machine' }, K.icon('server', 'ico-sm'), host) : null,
    K.me ? h('span', { class: 'tb-noeuds', id: 'tb-noeuds' }) : null,
    h('div', { class: 'topbar-spacer' })].filter(Boolean));
  if (!K.me) return;
  noeudsCluster();
  const u = K.upd || {};
  const apt = (u.apt && u.apt.count) || 0, ks = u.kstore && u.kstore.available;
  if (apt || ks) {
    tb.append(h('a', { class: 'tb-btn tb-update', href: '#/updates', title: 'Mises à jour disponibles' }, K.icon('circle-arrow-up'),
      ks ? 'kstore ' + u.kstore.latest.version : '', apt && ks ? ' · ' : '', apt ? K.plural(apt, 'paquet') : ''));
  }
  tb.append(h('button', { class: 'tb-btn', type: 'button', title: 'Rafraîchir', 'aria-label': 'Rafraîchir', onclick: () => K.refresh() }, K.icon('refresh-cw')),
    h('span', { class: 'tb-lang' }, K.icon('globe', 'ico-sm'), K.langSelect('tb-lang-sel'), K.themeSelect('tb-lang-sel')),
    userMenu(),
    h('button', { class: 'tb-btn', type: 'button', title: 'Déconnexion', onclick: async () => {
      try { const r = await K.post('/api/logout'); K.draft = null; saveDraft(); location.href = r.redirect || '/'; } catch (e) { K.err(e); }
    } }, K.icon('log-out'), h('span', { class: 'txt' }, 'Déconnexion')));
}

/* Menu utilisateur (clic sur le nom) : « À propos de kstore » (2026-12-20). */
function userMenu() {
  const menu = h('div', { class: 'tb-menu', role: 'menu', hidden: true },
    h('button', { class: 'tb-menu-item', type: 'button', role: 'menuitem', onclick: () => { fermer(); K.about(); } }, K.icon('info'), 'À propos de kstore'));
  const btn = h('button', { class: 'tb-user', type: 'button', 'aria-haspopup': 'menu', 'aria-expanded': 'false', title: 'Menu utilisateur',
    onclick: (e) => { e.stopPropagation(); if (menu.hidden) ouvrir(); else fermer(); } },
  h('span', { class: 'avatar' }, (K.me.name || '?').slice(0, 1).toUpperCase()),
  h('span', { class: 'txt' }, h('span', { class: 'nm' }, K.me.name), h('span', { class: 'role' }, (K.me.role_label || K.me.role) + (K.me.source === 'local' ? ' · compte local' : ' · Keycloak'))),
  K.icon('chevron-down', 'ico-sm'));
  const ailleurs = (e) => { if (!menu.contains(e.target)) fermer(); };
  function ouvrir() { menu.hidden = false; btn.setAttribute('aria-expanded', 'true'); document.addEventListener('click', ailleurs); }
  function fermer() { menu.hidden = true; btn.setAttribute('aria-expanded', 'false'); document.removeEventListener('click', ailleurs); }
  return h('span', { class: 'tb-user-wrap' }, btn, menu);
}

/* Fenêtre « À propos de kstore » (sur le modèle de kcom) : version, auteurs, dépôt, source des mises à jour, et
   vérification des mises à jour par le mécanisme existant (POST /api/updates/check → tâche → /api/updates/last). */
K.about = async function () {
  const a = await K.get('/api/about');
  const res = h('div', { class: 'about-res' });
  const montre = (lc) => {
    K.clear(res);
    const k = (lc || {}).kstore;
    if (!k) { res.append(K.note('Aucune vérification des mises à jour faite pour l\'instant.', 'info')); return; }
    if (!k.ok) res.append(K.note('Vérification en échec : ' + (k.error || '?'), 'warn'));
    else if (k.available) res.append(K.note(h('span', {}, K.t('Version {v} disponible.', { v: k.latest.version }), ' ',
      h('a', { href: '#/updates' }, 'Ouvrir la page Mises à jour')), 'warn'));
    else res.append(K.note(K.t('kstore est à jour (version {v}).', { v: a.version }), 'ok'));
    const apt = (lc || {}).apt || {};
    if (apt.count) res.append(K.note(h('span', {}, K.plural(apt.count, 'paquet Debian') + ' ', 'à mettre à jour', ' — ', h('a', { href: '#/updates' }, 'Mises à jour')), 'info'));
    if (lc.ts) res.append(h('div', { class: 'about-ts' }, 'Dernière vérification : ', K.date(lc.ts)));
  };
  montre(a.last_check);
  const src = a.update_source || {};
  const body = h('div', { class: 'about' },
    h('div', { class: 'about-head' }, h('img', { src: '/static/logo.svg?v=' + document.body.dataset.v, alt: '' }),
      h('div', {}, h('div', { class: 'about-nom' }, h('b', {}, 'k'), 'store'), h('div', { class: 'about-ver' }, K.t('Version {v}', { v: a.version }), ' · ', a.base))),
    // slogan voulu par l'auteur (2026-12-20) : humour assumé, l'IA peut se tromper comme les humains
    h('blockquote', { class: 'about-slogan' }, h('p', {}, 'L\'intelligence artificielle est formidable, ne lui faites pas confiance.'),
      h('p', { class: 'about-slogan-2' }, 'kstore a été écrit avec l\'aide d\'une IA : malgré tous ses talents, elle se trompe parfois, exactement comme les humains. Vérifiez vos sauvegardes 😊')),
    K.kv([
      ['Auteurs', a.authors],
      ['Dépôt', h('a', { href: a.repository, target: '_blank', rel: 'noopener' }, a.repository)],
      a.license ? ['Licence', h('a', { href: a.license_url, target: '_blank', rel: 'noopener' }, a.license)] : null,
      ['Source des mises à jour', src.source === 'github' ? 'GitHub (releases)' : src.source === 'gitlab' ? 'GitLab (releases)' : src.source === 'http' ? h('span', {}, 'Serveur HTTP', ' · ', h('span', { class: 'mono' }, src.url || '—')) : 'Fichier déposé (.deb)'],
    ]),
    h('div', { class: 'label-upper' }, 'Mises à jour'), res);
  const verifier = async (close, btn) => {
    if (!K.can('admin')) { K.toast('Vérification réservée aux administrateurs.', 'warn'); return true; }
    K.clear(res).append(K.loading('Vérification des mises à jour…'));
    btn.disabled = true;
    try {
      const r = await K.post('/api/updates/check');
      for (;;) {   // suivi de la tâche, comme K.watchJob (une lecture par seconde)
        const j = await K.get('/api/jobs/' + encodeURIComponent(r.job));
        if (j.state !== 'running') break;
        await new Promise((ok) => setTimeout(ok, 1000));
      }
      const lc = await K.get('/api/updates/last');
      K.upd = lc; topbar();
      montre(lc);
    } catch (e) { K.clear(res).append(K.note('Erreur : ' + (e.detail || e.message), 'danger')); }
    return true;
  };
  K.modal('À propos de kstore', body, [
    { label: 'Fermer', kind: 'btn-ghost' },
    { label: 'Vérifier les mises à jour', kind: 'btn-primary', icon: 'refresh-cw', action: verifier },
  ], { icon: 'info', tone: 'system' });
};

/* Barre d'onglets sous la barre noire (comme NSX) : un onglet par groupe de la navigation, vers sa première page. */
function subnav(active) {
  const sn = document.getElementById('subnav');
  if (!sn) return;
  K.clear(sn);
  const cur = K.section(active).group;
  const vus = new Set();
  for (const s of K.SECTIONS) {
    if ((s.admin && !K.can('admin')) || (s.qnap && !(K.me && K.me.materiel)) || vus.has(s.group)) continue;
    vus.add(s.group);
    sn.append(h('a', { class: 'subnav-item' + (s.group === cur ? ' active' : ''), href: '#/' + s.key, 'aria-current': s.group === cur ? 'true' : null }, s.group));
  }
}

function sidenav(active) {
  subnav(active);
  const nav = document.getElementById('sidenav');
  K.clear(nav);
  let group = null, box = null;
  for (const s of K.SECTIONS) {
    if (s.admin && !K.can('admin')) continue;
    if (s.qnap && !(K.me && K.me.materiel)) continue;   // façade QNAP : menu seulement sur un QNAP reconnu
    if (s.group !== group) { group = s.group; box = h('div', { class: 'nav-group' }, h('div', { class: 'nav-group-title' }, group)); nav.append(box); }
    const a = h('a', { class: 'nav-item' + (s.key === active ? ' active' : ''), href: '#/' + s.key, 'aria-current': s.key === active ? 'page' : null,
      onclick: () => document.body.classList.remove('nav-open') }, K.icon(s.icon), h('span', {}, s.label));
    K.tone(a, s.sec, '--nav-c'); a.style.setProperty('--nav-rgb', K.SEC_RGB[s.sec]);
    box.append(a);
  }
  nav.append(h('div', { class: 'nav-foot' }, h('div', {}, h('b', {}, 'kstore ' + (document.body.dataset.v || '')), ' · Debian 13'),
    h('div', {}, 'Plan → apply avec retour arrière')));
}

K.refresh = function () { K.route(true); };
K.loadUpdates = async function () {
  try { K.upd = await K.get('/api/updates/last'); } catch (_) { /* indicateur seulement */ }
  topbar();
};

let routeSeq = 0;
K.route = async function (soft) {
  const seq = ++routeSeq;
  const { path: raw, q } = K.params();
  const path0 = raw.split('/')[0];
  const path = legacy(path0, q);
  if (path !== path0) { location.replace('#/' + path); return; }
  if (!K.setup) { try { K.setup = await K.get('/api/setup/status'); } catch (e) { K.setup = { needs_enrollment: false, hostname: '' }; } }
  if (K.setup.needs_enrollment && path !== 'setup') { location.hash = '#/setup'; return; }
  if (!K.me && path !== 'login' && path !== 'setup') {
    try { K.me = await K.api('GET', '/api/me', undefined, { noAuthRedirect: true }); } catch (_) { K.me = null; }
    if (!K.me) { location.hash = '#/login' + (path ? '?next=' + encodeURIComponent(raw) : ''); return; }
    // langue du profil (enregistrée côté serveur) ; sans préférence encore, celle du navigateur y est inscrite
    let choisie = null;
    try { choisie = sessionStorage.getItem('kstore.lang.choisie'); sessionStorage.removeItem('kstore.lang.choisie'); } catch (_) { /* ignoré */ }
    if (!choisie && K.me.lang && K.me.lang !== K.lang) await K.setLang(K.me.lang, { save: false, redraw: false });
    else if (K.me.lang !== K.lang) { K.me.lang = K.lang; K.put('/api/me/lang', { lang: K.lang }).catch(() => {}); }
    K.loadUpdates();
  }
  const name = path || (K.me ? 'dashboard' : 'login');
  const page = K.pages[name] || K.pages.dashboard;
  const bare = name === 'login' || name === 'setup';
  shell(bare);
  K.cur = K.pages[name] ? name : 'dashboard';
  document.body.dataset.section = bare ? 'dashboard' : K.section(K.cur).sec;
  topbar();
  if (!bare) sidenav(K.cur);
  pendingBar();
  const main = document.getElementById('main');
  if (!soft) { K.clear(main).append(K.loading()); window.scrollTo(0, 0); }
  try {
    const content = h('div', { class: bare ? 'page-bare' : 'page' });
    await page.render(content, q);
    if (seq !== routeSeq) return;
    // rafraîchissement automatique (page HA toutes les 5 s…) : la position de lecture ne bouge pas. Hauteur du contenu
    // gardée pendant l'échange (pas de page raccourcie un instant, que le navigateur ramènerait en haut), défilement
    // remis sans animation, puis encore une fois après la mise en page (2026-12-20 : « ça remonte la page »)
    const top = window.scrollY;
    if (soft) main.style.minHeight = main.offsetHeight + 'px';
    K.clear(main).append(content);
    if (soft) {
      window.scrollTo({ top, behavior: 'instant' });
      requestAnimationFrame(() => { main.style.minHeight = ''; if (window.scrollY !== top) window.scrollTo({ top, behavior: 'instant' }); });
    }
    document.title = K.t(bare ? (page.title || 'kstore') : K.section(K.cur).label) + ' · kstore' + (K.setup.hostname ? ' · ' + K.setup.hostname : '');
  } catch (e) {
    if (seq !== routeSeq) return;
    if (e.status === 401) return;
    K.clear(main).append(h('div', { class: 'page' }, K.pageHead(null, null), K.note('Erreur : ' + (e.detail || e.message), 'danger')));
  }
};

restoreDraft();
window.addEventListener('hashchange', () => {
  // changer de page ferme les fenêtres ouvertes (sauf une fenêtre « collante » : mise à jour de kstore en cours)
  document.querySelectorAll('.modal-back:not(.sticky)').forEach((m) => m.remove());
  K.route();
});
window.addEventListener('DOMContentLoaded', async () => {
  await K.setLang(langInitiale(), { save: false, redraw: false });
  K.route();
});
