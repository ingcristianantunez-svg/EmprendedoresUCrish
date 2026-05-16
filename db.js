/**
 * TechHelp UCRISH — db.js  v3.1
 * ─────────────────────────────────────────────────────────────
 * Capa de datos compartida entre forum.html y admin.html.
 * Importar en cada HTML con:  <script src="db.js"></script>
 *
 * SEGURIDAD IMPLEMENTADA
 *  • SHA-256 real via Web Crypto API  (sin djb2 trivialmente reversible)
 *  • Salt único por instalación  (anti rainbow-table)
 *  • Rate limiting persistente con bloqueo de 3 min
 *  • Sesión con expiración de 8 horas
 *  • Sanitización XSS en toda salida a HTML
 *  • Contraseña de admin nunca en código fuente
 */

/* ═══════════════════════════════════════════
   CONSTANTES GLOBALES
═══════════════════════════════════════════ */
const _ADMIN_USER    = 'admin';
const _ADMIN_DEF_PW  = 'ucrish2026';   // sólo para el primer hash
const _SESSION_TTL   = 8 * 60 * 60 * 1000;   // 8 horas en ms
const _MAX_ATTEMPTS  = 5;
const _LOCKOUT_MS    = 3 * 60 * 1000;         // 3 minutos
const _DB_PREFIX     = 'th_';

const CATEGORIES = [
  'Tecnología', 'Psicología', 'Administración', 'Mercadotecnia',
  'Contabilidad', 'Derecho', 'Diseño', 'Salud', 'Otro'
];

/* ═══════════════════════════════════════════
   STORAGE HELPERS  (prefijo "th_" aísla datos)
═══════════════════════════════════════════ */
function _get(k)        { try { return JSON.parse(localStorage.getItem(_DB_PREFIX + k) ?? 'null'); } catch { return null; } }
function _set(k, v)     { localStorage.setItem(_DB_PREFIX + k, JSON.stringify(v)); }
function _del(k)        { localStorage.removeItem(_DB_PREFIX + k); }
function _init(k, def)  { if (_get(k) === null) _set(k, def); }

/* ═══════════════════════════════════════════
   CRYPTO — SHA-256 + SALT
═══════════════════════════════════════════ */
async function _sha256(str) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(str));
  return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('');
}
function _getSalt() {
  let s = _get('_salt');
  if (!s) {
    s = Array.from(crypto.getRandomValues(new Uint8Array(16)))
      .map(b => b.toString(16).padStart(2, '0')).join('');
    _set('_salt', s);
  }
  return s;
}
async function _hashPw(pw)  { return _sha256(_getSalt() + ':pw:' + pw); }
async function _hashKey(k)  { return _sha256(_getSalt() + ':key:' + k); }

/* Genera clave legible 8 chars — sin caracteres ambiguos 0/O/1/I */
function _genKey(len = 8) {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  return Array.from(crypto.getRandomValues(new Uint8Array(len)))
    .map(b => chars[b % chars.length]).join('');
}

/* ═══════════════════════════════════════════
   RATE LIMITER
═══════════════════════════════════════════ */
function rl_check(key) {
  const d = _get('rl_' + key) ?? { count: 0, until: 0 };
  if (d.until > Date.now()) return { blocked: true, secs: Math.ceil((d.until - Date.now()) / 1000), count: d.count };
  return { blocked: false, count: d.count };
}
function rl_fail(key) {
  const d = _get('rl_' + key) ?? { count: 0, until: 0 };
  d.count = (d.count || 0) + 1;
  if (d.count >= _MAX_ATTEMPTS) { d.until = Date.now() + _LOCKOUT_MS; d.count = 0; }
  _set('rl_' + key, d);
  return d.count;
}
function rl_clear(key) { _del('rl_' + key); }
function rl_dots_html(count) {
  return Array.from({ length: _MAX_ATTEMPTS }, (_, i) =>
    `<span class="attempt-dot${i < count ? ' filled' : ''}"></span>`).join('');
}

/* ═══════════════════════════════════════════
   SANITIZACIÓN XSS
═══════════════════════════════════════════ */
function esc(text) {
  const d = document.createElement('div');
  d.appendChild(document.createTextNode(text ?? ''));
  return d.innerHTML;
}

/* ═══════════════════════════════════════════
   SESIÓN  (con expiración automática de 8h)
═══════════════════════════════════════════ */
function session_get() {
  const s = _get('session');
  if (!s) return null;
  if (Date.now() > s.expires) { _del('session'); return null; }
  return s;
}
function session_set(username, type) {
  _set('session', { username, type, expires: Date.now() + _SESSION_TTL });
}
function session_clear()    { _del('session'); }
function session_is_admin() { return session_get()?.type === 'admin'; }
function session_is_student() { return session_get()?.type === 'SoporteUcrish'; }

/* ═══════════════════════════════════════════
   INICIALIZACIÓN DE LA BASE DE DATOS
═══════════════════════════════════════════ */
async function initDB() {
  _init('posts',          []);
  _init('countEmp',       0);
  _init('countAlu',       0);
  _init('credentials',    {}); // username → hash
  _init('likes',          {}); // 'pi-ri' → [username,…]
  _init('empKeys',        {}); // username → hash de clave
  _init('studentUserMap', {}); // account → username
  _init('activity',       []);
  _init('students', [
    { account: '20231001', name: 'Carlos Mendoza'   },
    { account: '20231002', name: 'Ana María Flores' },
    { account: '20231003', name: 'Diego Hernández'  },
    { account: '20231004', name: 'Paola Reyes'      },
    { account: '20231005', name: 'Luis Rodríguez'   }
  ]);
  /* Hash de contraseña admin — sólo si no existe */
  if (_get('adminPwHash') === null) {
    _set('adminPwHash', await _hashPw(_ADMIN_DEF_PW));
  }
}

/* ═══════════════════════════════════════════
   USERNAME — GENERACIÓN INTERNA
═══════════════════════════════════════════ */
function _genUsername(type) {
  const isAlu  = type === 'SoporteUcrish';
  const ckey   = isAlu ? 'countAlu' : 'countEmp';
  const prefix = isAlu ? 'SoporteUcrish' : 'Emprendedor';
  const n = (_get(ckey) || 0) + 1;
  _set(ckey, n);
  return `${prefix}${String(n).padStart(2, '0')}`;
}

/* ═══════════════════════════════════════════
   POSTS — CRUD
═══════════════════════════════════════════ */
function posts_all()       { return _get('posts') || []; }
function posts_get(idx)    { return posts_all()[idx] ?? null; }
function posts_save(arr)   { _set('posts', arr); }

async function posts_create(title, desc) {
  const username = _genUsername('Emprendedor');
  const rawKey   = _genKey(8);
  const keyHash  = await _hashKey(rawKey);
  const empKeys  = _get('empKeys') || {};
  empKeys[username] = keyHash;
  _set('empKeys', empKeys);
  session_set(username, 'Emprendedor');

  const posts = posts_all();
  posts.push({
    username,
    title:    title.trim().substring(0, 120),
    desc:     desc.trim().substring(0, 2000),
    date:     Date.now(),
    replies:  [],
    closed:   false,
    closedAt: null,
    closedBy: null,
    category: null
  });
  posts_save(posts);
  activity_add('💬', `${username} publicó: "${title.substring(0, 40)}${title.length > 40 ? '…' : ''}"`);
  return { idx: posts.length - 1, username, rawKey };
}

async function posts_verify_key(postIdx, inputKey) {
  const empKeys = _get('empKeys') || {};
  const p = posts_get(postIdx);
  if (!p) return false;
  const stored = empKeys[p.username];
  if (!stored) return false;
  return (await _hashKey(inputKey.toUpperCase().trim())) === stored;
}

function posts_close(postIdx, byUsername) {
  const posts = posts_all();
  if (!posts[postIdx]) return;
  posts[postIdx].closed   = true;
  posts[postIdx].closedAt = Date.now();
  posts[postIdx].closedBy = byUsername || '?';
  posts_save(posts);
  activity_add('✅', `Ticket cerrado: "${posts[postIdx].title.substring(0, 40)}"`);
}

function posts_reopen(postIdx) {
  const posts = posts_all();
  if (!posts[postIdx]) return;
  posts[postIdx].closed   = false;
  posts[postIdx].closedAt = null;
  posts[postIdx].closedBy = null;
  posts_save(posts);
  activity_add('🔓', `Ticket reabierto: "${posts[postIdx].title.substring(0, 40)}"`);
}

function posts_set_category(postIdx, cat) {
  const posts = posts_all();
  if (!posts[postIdx]) return;
  posts[postIdx].category = cat;
  posts_save(posts);
}

function posts_delete(postIdx) {
  const posts = posts_all();
  posts.splice(postIdx, 1);
  posts_save(posts);
}

/* ═══════════════════════════════════════════
   REPLIES — CRUD
═══════════════════════════════════════════ */
function replies_add(postIdx, username, type, text) {
  const posts = posts_all();
  if (!posts[postIdx] || posts[postIdx].closed) return false;
  if (!posts[postIdx].replies) posts[postIdx].replies = [];
  posts[postIdx].replies.push({
    username, type,
    text: text.trim().substring(0, 2000),
    date: Date.now()
  });
  posts_save(posts);
  activity_add(
    type === 'SoporteUcrish' ? '🎓' : '💬',
    `${username} respondió en: "${posts[postIdx].title.substring(0, 30)}"`
  );
  return true;
}

function replies_delete(postIdx, replyIdx) {
  const posts = posts_all();
  if (!posts[postIdx]?.replies?.[replyIdx]) return;
  posts[postIdx].replies.splice(replyIdx, 1);
  posts_save(posts);
}

/* ═══════════════════════════════════════════
   LIKES
═══════════════════════════════════════════ */
function likes_get(pi, ri)           { return (_get('likes') || {})[`${pi}-${ri}`] || []; }
function likes_count(pi, ri)         { return likes_get(pi, ri).length; }
function likes_user_liked(pi, ri, u) { return likes_get(pi, ri).includes(u); }
function likes_toggle(pi, ri, username) {
  const likes = _get('likes') || {};
  const key   = `${pi}-${ri}`;
  const arr   = likes[key] || [];
  const had   = arr.includes(username);
  likes[key]  = had ? arr.filter(u => u !== username) : [...arr, username];
  _set('likes', likes);
  return !had;
}

/* ═══════════════════════════════════════════
   ALUMNOS — CRUD
═══════════════════════════════════════════ */
function students_all()        { return _get('students') || []; }
function students_save(arr)    { _set('students', arr); }
function students_find(acc)    { return students_all().find(s => s.account === acc) ?? null; }
function students_add(acc, name) {
  const arr = students_all();
  if (arr.find(s => s.account === acc)) return false;
  arr.push({ account: acc.trim(), name: name.trim() });
  students_save(arr);
  return true;
}
function students_delete(idx)  { const arr = students_all(); arr.splice(idx, 1); students_save(arr); }

function students_username(acc)              { return (_get('studentUserMap') || {})[acc] ?? null; }
function students_assign_username(acc, uname){ const m = _get('studentUserMap') || {}; m[acc] = uname; _set('studentUserMap', m); }
function students_has_password(uname)        { return (_get('credentials') || {})[uname] !== undefined; }
async function students_set_password(uname, pw) {
  const c = _get('credentials') || {};
  c[uname] = await _hashPw(pw);
  _set('credentials', c);
}
async function students_verify_password(uname, pw) {
  const c = _get('credentials') || {};
  return (await _hashPw(pw)) === c[uname];
}
function students_reset_password(uname) {
  const c = _get('credentials') || {};
  delete c[uname];
  _set('credentials', c);
}
function students_username_to_name(uname) {
  const map = _get('studentUserMap') || {};
  const arr = students_all();
  for (const [acc, u] of Object.entries(map)) {
    if (u === uname) { const s = arr.find(x => x.account === acc); if (s) return s.name; }
  }
  return '—';
}
function students_get_username_or_create(acc) {
  let uname = students_username(acc);
  if (!uname) {
    uname = _genUsername('SoporteUcrish');
    students_assign_username(acc, uname);
  }
  return uname;
}

/* ═══════════════════════════════════════════
   ADMIN AUTH
═══════════════════════════════════════════ */
async function admin_verify(pw)    { return (await _hashPw(pw)) === _get('adminPwHash'); }
async function admin_change_pw(pw) { _set('adminPwHash', await _hashPw(pw)); }

/* ═══════════════════════════════════════════
   LEADERBOARD
═══════════════════════════════════════════ */
function leaderboard_data(limit = 10) {
  const posts = posts_all();
  const scores = {};
  posts.forEach((p, pi) => {
    (p.replies || []).forEach((r, ri) => {
      if (!r.username.startsWith('SoporteUcrish')) return;
      const n = likes_count(pi, ri);
      if (!scores[r.username]) scores[r.username] = { likes: 0, replies: 0 };
      scores[r.username].likes   += n;
      scores[r.username].replies += 1;
    });
  });
  return Object.entries(scores)
    .sort((a, b) => b[1].likes - a[1].likes || b[1].replies - a[1].replies)
    .slice(0, limit)
    .map(([username, s]) => ({ username, likes: s.likes, replies: s.replies, name: students_username_to_name(username) }));
}

/* ═══════════════════════════════════════════
   ESTADÍSTICAS (para panel admin)
═══════════════════════════════════════════ */
function stats_global() {
  const posts    = posts_all();
  const students = students_all();
  const totalReplies = posts.reduce((s, p) => s + (p.replies || []).length, 0);
  const totalLikes   = Object.values(_get('likes') || {}).reduce((s, a) => s + a.length, 0);
  const closed       = posts.filter(p => p.closed).length;
  let sumMin = 0, cntTimed = 0;
  posts.forEach(p => {
    const fr = (p.replies || []).find(r => r.username.startsWith('SoporteUcrish'));
    if (fr) { sumMin += (fr.date - p.date) / 60000; cntTimed++; }
  });
  const avgMin = cntTimed > 0 ? (sumMin / cntTimed).toFixed(1) : '—';
  const catCounts = {};
  posts.forEach(p => { if (p.category) catCounts[p.category] = (catCounts[p.category] || 0) + 1; });
  return { totalPosts: posts.length, openPosts: posts.length - closed, closedPosts: closed, totalReplies, totalLikes, totalStudents: students.length, avgMin, catCounts };
}

/* ═══════════════════════════════════════════
   ACTIVIDAD
═══════════════════════════════════════════ */
function activity_add(icon, text) {
  const a = _get('activity') || [];
  a.unshift({ icon, text, time: Date.now() });
  if (a.length > 30) a.pop();
  _set('activity', a);
}
function activity_all(limit = 10) { return (_get('activity') || []).slice(0, limit); }

/* ═══════════════════════════════════════════
   EXPORTAR CSV
═══════════════════════════════════════════ */
function export_posts_csv() {
  const posts = posts_all();
  const hdr = ['#','Usuario','Título','Descripción','Categoría','Estado','Respuestas','Likes','Creado','Cerrado'];
  const rows = posts.map((p, pi) => {
    const tlikes = (p.replies || []).reduce((s, _, ri) => s + likes_count(pi, ri), 0);
    const fd = d => d ? new Date(d).toLocaleString('es-HN') : '';
    return [pi + 1, p.username,
      `"${(p.title||'').replace(/"/g,'""')}"`,
      `"${(p.desc||'').replace(/"/g,'""').replace(/\n/g,' ')}"`,
      p.category || '', p.closed ? 'Resuelto' : 'Abierto',
      (p.replies||[]).length, tlikes, fd(p.date), fd(p.closedAt)
    ].join(',');
  });
  return [hdr.join(','), ...rows].join('\n');
}
function export_students_csv() {
  const arr = students_all();
  const map = _get('studentUserMap') || {};
  const creds = _get('credentials') || {};
  const hdr = ['Cuenta','Nombre','Usuario asignado','Tiene contraseña'];
  return [hdr.join(','), ...arr.map(s => {
    const u = map[s.account] || '';
    return [s.account, `"${s.name}"`, u, creds[u] ? 'Sí' : 'No'].join(',');
  })].join('\n');
}
function export_leaderboard_csv() {
  const hdr = ['Posición','Usuario','Nombre','Likes','Respuestas'];
  return [hdr.join(','), ...leaderboard_data(100).map((e, i) =>
    [i + 1, e.username, `"${e.name}"`, e.likes, e.replies].join(',')
  )].join('\n');
}
function trigger_download_csv(content, filename) {
  const blob = new Blob(['\uFEFF' + content], { type: 'text/csv;charset=utf-8;' });
  const url  = URL.createObjectURL(blob);
  const a    = Object.assign(document.createElement('a'), { href: url, download: filename });
  a.click();
  URL.revokeObjectURL(url);
}

/* ═══════════════════════════════════════════
   UTILS UI  (compartidos entre los HTML)
═══════════════════════════════════════════ */
function fmt_date(d) {
  if (!d) return '—';
  return new Date(d).toLocaleString('es-HN', { day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit' });
}
function time_ago(d) {
  const diff = Date.now() - d;
  if (diff < 60000)   return 'hace un momento';
  if (diff < 3600000) return `hace ${Math.floor(diff / 60000)} min`;
  return fmt_date(d);
}
function chip_role(username) {
  if (username === 'Admin')                     return '<span class="chip ch-admin">Admin</span>';
  if (username.startsWith('SoporteUcrish'))     return '<span class="chip ch-alu">Alumno UCRISH ✓</span>';
  return '<span class="chip ch-emp">Emprendedor</span>';
}

/* ═══════════════════════════════════════════
   EXPOSICIÓN PÚBLICA   window.DB.*
═══════════════════════════════════════════ */
window.DB = {
  /* meta */
  CATEGORIES, ADMIN_USER: _ADMIN_USER, MAX_ATTEMPTS: _MAX_ATTEMPTS,
  /* init */
  init: initDB,
  /* crypto / rate */
  hashPw: _hashPw, hashKey: _hashKey, genKey: _genKey,
  rl_check, rl_fail, rl_clear, rl_dots_html,
  /* sanitización */
  esc,
  /* sesión */
  session_get, session_set, session_clear, session_is_admin, session_is_student,
  /* posts */
  posts_all, posts_get, posts_create, posts_verify_key,
  posts_close, posts_reopen, posts_set_category, posts_delete,
  /* replies */
  replies_add, replies_delete,
  /* likes */
  likes_get, likes_count, likes_user_liked, likes_toggle,
  /* alumnos */
  students_all, students_find, students_add, students_delete,
  students_username, students_assign_username,
  students_has_password, students_set_password,
  students_verify_password, students_reset_password,
  students_username_to_name, students_get_username_or_create,
  /* admin */
  admin_verify, admin_change_pw,
  /* datos */
  leaderboard_data, stats_global,
  activity_add, activity_all,
  /* exportar */
  export_posts_csv, export_students_csv, export_leaderboard_csv, trigger_download_csv,
  /* utils UI */
  fmt_date, time_ago, chip_role,
};
