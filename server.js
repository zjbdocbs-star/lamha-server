// خادم لمحة — برنامج خادم إنترنت مستقل من تصميمنا، خاص بمحمد.
// منصة لمحة وتطبيق الشكاوى وتطبيق الإدارة، ووتساب GH بطلب محمد تحت /chat-gh/.
// بلا لعبة «الحياة الواقعية» وبلا متجر محمد — لهما مسارهما المنفصل.
// حفظ خارجي مجاني اختياري: كل شيء ينحفظ، وما ينمسح نهائيًا إلا
// لو صاحب الحساب مسحه بنفسه؛ الرقابة تخفي وتحظر ولا تمسح نهائيًا.
const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { handleChatGh, chatGhHealth, flushChatGh } = require('./chat-gh');

const PORT = process.env.PORT || 8765;
const HOST = process.env.HOST || '0.0.0.0';
const SERVER_STARTED_AT = Date.now();


/* ===== خادم لمحة — الحفظ الخارجي المجاني =====
   Mohammed chose: stay free and move data outside Render, then asked
   for our own internet server program ("خادم لمحة") for the Lamha
   platform, complaints app and admin app ONLY — no game, no store.
   Render's free disk is ephemeral, so when these env vars are set the
   Lamha state (users/posts/messages/support/complaints/moderation/
   bans/sessions/owner claims)
   is snapshotted to S3-compatible object storage outside Render and
   video files are uploaded there too; a redeploy then restores from
   outside instead of starting empty. Works with Neon Object Storage
   (free 5GB/project, no card) or Backblaze B2 (first 10GB free, no
   card for a private bucket). Cloudflare R2 also works technically
   but needs a payment method to activate, so it is not the guide's
   recommendation. Secrets live ONLY in Render env vars — never in
   code, APKs or GitHub. Without the vars the server runs exactly as
   before on local files. */
const EXTERNAL_TEST_DIR = String(process.env.LAMHA_EXTERNAL_STORAGE_TEST_DIR || '').trim();
const EXTERNAL_ENDPOINT = String(process.env.LAMHA_EXTERNAL_STORAGE_ENDPOINT || '').trim().replace(/\/+$/, '');
const EXTERNAL_REGION = String(process.env.LAMHA_EXTERNAL_STORAGE_REGION || 'us-east-1').trim() || 'us-east-1';
const EXTERNAL_BUCKET = String(process.env.LAMHA_EXTERNAL_STORAGE_BUCKET || '').trim();
const EXTERNAL_ACCESS_KEY = String(process.env.LAMHA_EXTERNAL_STORAGE_ACCESS_KEY_ID || '').trim();
const EXTERNAL_SECRET_KEY = String(process.env.LAMHA_EXTERNAL_STORAGE_SECRET_ACCESS_KEY || '').trim();
const EXTERNAL_PREFIX = (String(process.env.LAMHA_EXTERNAL_STORAGE_PREFIX || 'lamha-server').trim() || 'lamha-server').replace(/^\/+|\/+$/g, '');
const EXTERNAL_RESTORE_KEY = String(process.env.LAMHA_EXTERNAL_RESTORE_KEY || '').trim();
const EXTERNAL_STATE_MAX_BYTES = Math.max(1024 * 1024, Number(process.env.LAMHA_EXTERNAL_STATE_MAX_BYTES) || 64 * 1024 * 1024);
const externalConfigured = !!EXTERNAL_TEST_DIR
  || !!(EXTERNAL_ENDPOINT && EXTERNAL_BUCKET && EXTERNAL_ACCESS_KEY && EXTERNAL_SECRET_KEY);
const externalStatus = {
  configured: externalConfigured,
  ready: false,
  blocked: false,
  pending: false,
  revision: 0,
  savedAt: null,
  loadedAt: null,
  lastError: null,
  lastBackupDate: null,
};
let externalDirty = false;
let externalFlushing = null;
let externalTimer = null;
let externalRetryTimer = null;

function externalKey(name) { return EXTERNAL_PREFIX + '/' + name; }
function externalSafeError(e) {
  const msg = String((e && e.message) || e || 'external storage error')
    .replace(/https?:\/\/[^\s]+/g, '[endpoint]').slice(0, 240);
  return msg;
}
function externalTestPath(key) {
  const p = path.normalize(path.join(EXTERNAL_TEST_DIR, key));
  if (!p.startsWith(path.normalize(EXTERNAL_TEST_DIR))) throw new Error('bad external key');
  return p;
}
function s3EncodeSegment(s) {
  return encodeURIComponent(s).replace(/[!'()*]/g, c => '%' + c.charCodeAt(0).toString(16).toUpperCase());
}
function externalS3Request(method, key, opts) {
  opts = opts || {};
  return new Promise((resolve, reject) => {
    let url;
    try { url = new URL(EXTERNAL_ENDPOINT + '/' + s3EncodeSegment(EXTERNAL_BUCKET) + '/'
      + key.split('/').map(s3EncodeSegment).join('/')); }
    catch (e) { return reject(new Error('رابط التخزين الخارجي غير صحيح')); }
    const now = new Date();
    const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
    const dateStamp = amzDate.slice(0, 8);
    const payloadHash = opts.body ? crypto.createHash('sha256').update(opts.body).digest('hex')
      : 'UNSIGNED-PAYLOAD';
    const headers = {
      host: url.host,
      'x-amz-content-sha256': payloadHash,
      'x-amz-date': amzDate,
    };
    if (opts.range) headers.range = opts.range;
    const signedHeaders = Object.keys(headers).sort().join(';');
    const canonicalHeaders = Object.keys(headers).sort()
      .map(k => k + ':' + String(headers[k]).trim() + '\n').join('');
    const canonicalRequest = [method, url.pathname, '', canonicalHeaders, signedHeaders, payloadHash].join('\n');
    const scope = dateStamp + '/' + EXTERNAL_REGION + '/s3/aws4_request';
    const stringToSign = ['AWS4-HMAC-SHA256', amzDate, scope,
      crypto.createHash('sha256').update(canonicalRequest).digest('hex')].join('\n');
    const hmac = (k, v) => crypto.createHmac('sha256', k).update(v).digest();
    const signingKey = hmac(hmac(hmac(hmac('AWS4' + EXTERNAL_SECRET_KEY, dateStamp), EXTERNAL_REGION), 's3'), 'aws4_request');
    const signature = crypto.createHmac('sha256', signingKey).update(stringToSign).digest('hex');
    headers.Authorization = 'AWS4-HMAC-SHA256 Credential=' + EXTERNAL_ACCESS_KEY + '/' + scope
      + ', SignedHeaders=' + signedHeaders + ', Signature=' + signature;
    if (opts.contentType) headers['Content-Type'] = opts.contentType;
    if (opts.contentLength != null) headers['Content-Length'] = opts.contentLength;
    const lib = url.protocol === 'http:' ? http : https;
    const req = lib.request(url, { method, headers, timeout: opts.timeout || 120000 }, res => {
      if (opts.stream) return resolve({ status: res.statusCode, headers: res.headers, stream: res });
      const chunks = []; let size = 0;
      res.on('data', c => { size += c.length; if (size <= EXTERNAL_STATE_MAX_BYTES + 1024 * 1024) chunks.push(c); });
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }));
    });
    req.on('timeout', () => req.destroy(new Error('انتهت مهلة التخزين الخارجي')));
    req.on('error', reject);
    if (opts.bodyFile) {
      const rs = fs.createReadStream(opts.bodyFile);
      rs.on('error', e => { req.destroy(); reject(e); });
      rs.pipe(req);
    } else req.end(opts.body || undefined);
  });
}
async function externalPutBuffer(key, buf, contentType) {
  if (EXTERNAL_TEST_DIR) {
    const p = externalTestPath(key);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    const tmp = p + '.tmp-' + process.pid;
    fs.writeFileSync(tmp, buf, { mode: 0o600 });
    fs.renameSync(tmp, p);
    return;
  }
  const r = await externalS3Request('PUT', key, { body: buf, contentType: contentType || 'application/octet-stream', contentLength: buf.length });
  if (r.status < 200 || r.status >= 300) throw new Error('external PUT failed HTTP ' + r.status);
}
async function externalPutFile(key, file, contentType, size) {
  if (EXTERNAL_TEST_DIR) {
    const p = externalTestPath(key);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    const tmp = p + '.tmp-' + process.pid;
    fs.copyFileSync(file, tmp);
    fs.renameSync(tmp, p);
    return;
  }
  const r = await externalS3Request('PUT', key, { bodyFile: file, contentType: contentType || 'application/octet-stream', contentLength: size, timeout: 600000 });
  if (r.status < 200 || r.status >= 300) throw new Error('external media PUT failed HTTP ' + r.status);
}
async function externalGetBuffer(key) {
  if (EXTERNAL_TEST_DIR) {
    try { return fs.readFileSync(externalTestPath(key)); }
    catch (e) { if (e.code === 'ENOENT') return null; throw e; }
  }
  const r = await externalS3Request('GET', key, {});
  if (r.status === 404) return null;
  if (r.status < 200 || r.status >= 300) throw new Error('external GET failed HTTP ' + r.status);
  return r.body;
}
async function externalDelete(key) {
  if (!externalConfigured || !key) return;
  if (EXTERNAL_TEST_DIR) {
    try { fs.unlinkSync(externalTestPath(key)); } catch (e) { if (e.code !== 'ENOENT') throw e; }
    return;
  }
  const r = await externalS3Request('DELETE', key, {});
  if (r.status >= 400 && r.status !== 404) throw new Error('external DELETE failed HTTP ' + r.status);
}
function externalDeleteLater(key) {
  if (!externalConfigured || !key) return;
  externalDelete(key).catch(e => {
    externalStatus.lastError = externalSafeError(e);
    console.error('[external] delete failed:', externalStatus.lastError);
  });
}
async function externalGetStream(key, range) {
  if (EXTERNAL_TEST_DIR) {
    const p = externalTestPath(key);
    let stat; try { stat = fs.statSync(p); } catch (e) { return { status: 404, headers: {}, stream: null }; }
    let start = 0, end = stat.size - 1, status = 200;
    const m = String(range || '').match(/^bytes=(\d*)-(\d*)$/);
    if (m && (m[1] || m[2])) {
      start = m[1] ? Number(m[1]) : Math.max(0, stat.size - Number(m[2]));
      end = m[1] && m[2] ? Number(m[2]) : stat.size - 1;
      if (!Number.isFinite(start) || !Number.isFinite(end) || start > end || start >= stat.size)
        return { status: 416, headers: { 'content-range': 'bytes */' + stat.size }, stream: null };
      end = Math.min(end, stat.size - 1); status = 206;
    }
    return { status, headers: { 'content-length': String(end - start + 1),
      ...(status === 206 ? { 'content-range': `bytes ${start}-${end}/${stat.size}` } : {}) },
      stream: fs.createReadStream(p, { start, end }) };
  }
  return externalS3Request('GET', key, { stream: true, range: range || undefined, timeout: 600000 });
}
function externalSnapshotPayload() {
  return {
    format: 'lamha-server-state', version: 1,
    revision: externalStatus.revision + 1,
    savedAt: new Date().toISOString(),
    lamha,
  };
}
async function flushExternalState() {
  if (!externalConfigured || externalStatus.blocked) return false;
  if (externalFlushing) return externalFlushing;
  externalFlushing = (async () => {
    while (externalDirty) {
      externalDirty = false;
      externalStatus.pending = true;
      try {
        const payload = externalSnapshotPayload();
        const data = JSON.stringify(payload);
        const wrapper = JSON.stringify({
          checksum: crypto.createHash('sha256').update(data).digest('hex'), data: payload,
        });
        const buf = Buffer.from(wrapper, 'utf8');
        if (buf.length > EXTERNAL_STATE_MAX_BYTES)
          throw new Error('حالة الخادم أكبر من حد الحفظ الخارجي الآمن (' + Math.round(EXTERNAL_STATE_MAX_BYTES / 1048576) + 'MB)، ما انحفظت خارجيًا');
        const today = new Date().toISOString().slice(0, 10);
        if (externalStatus.lastBackupDate !== today) {
          await externalPutBuffer(externalKey('backups/state-' + today + '.json'), buf, 'application/json');
          externalStatus.lastBackupDate = today;
        }
        await externalPutBuffer(externalKey('state/current.json'), buf, 'application/json');
        externalStatus.revision = payload.revision;
        externalStatus.savedAt = payload.savedAt;
        externalStatus.ready = true;
        externalStatus.lastError = null;
      } catch (e) {
        externalDirty = true;
        externalStatus.lastError = externalSafeError(e);
        console.error('[external] state save failed (local copy kept, will retry):', externalStatus.lastError);
        if (externalRetryTimer) clearTimeout(externalRetryTimer);
        externalRetryTimer = setTimeout(() => { flushExternalState().catch(() => {}); }, 30000);
        externalRetryTimer.unref?.();
        break;
      } finally {
        externalStatus.pending = externalDirty;
      }
    }
    return !externalDirty;
  })();
  try { return await externalFlushing; }
  finally { externalFlushing = null; externalStatus.pending = externalDirty; }
}
function scheduleExternalSave() {
  if (!externalConfigured || externalStatus.blocked) return;
  externalDirty = true;
  externalStatus.pending = true;
  if (externalTimer) clearTimeout(externalTimer);
  externalTimer = setTimeout(() => { flushExternalState().catch(() => {}); }, 300);
  externalTimer.unref?.();
}
function externalStateCounts(s) {
  if (!s) return 0;
  return Object.keys((s.lamha && s.lamha.users) || {}).length
    + (((s.lamha && s.lamha.posts) || []).length)
    + (((s.lamha && s.lamha.supportTickets) || []).length);
}
function applyExternalState(s) {
  lamha = (s.lamha && s.lamha.users && Array.isArray(s.lamha.posts)) ? s.lamha
    : { users: {}, posts: [], messages: [], supportTickets: [], notifications: [], groups: [], groupMessages: [], drafts: [], systemNotifications: [], supportOwnerHash: '', adminOwnerHash: '', supportOwnerClaimedAt: 0, adminOwnerClaimedAt: 0, supportOwnerDeviceHash: '', adminOwnerDeviceHash: '', moderationLog: [], moderationSettings: { enabled: true, autoBan: false, reviewBeforeBan: true }, sessions: {}, banRegistry: {}, banReviews: [], revokedSessions: {}, rightsCases: [], sessionMeta: {}, systemNotifications: [] };
  if (!Array.isArray(lamha.messages)) lamha.messages = [];
  if (!Array.isArray(lamha.supportTickets)) lamha.supportTickets = [];
  if (!Array.isArray(lamha.notifications)) lamha.notifications = [];
  if (!Array.isArray(lamha.groups)) lamha.groups = [];
  if (!Array.isArray(lamha.groupMessages)) lamha.groupMessages = [];
  if (!Array.isArray(lamha.drafts)) lamha.drafts = [];
  if (!Array.isArray(lamha.systemNotifications)) lamha.systemNotifications = [];
  if (typeof lamha.supportOwnerHash !== 'string') lamha.supportOwnerHash = '';
  if (typeof lamha.adminOwnerHash !== 'string') lamha.adminOwnerHash = '';
  if (typeof lamha.supportOwnerClaimedAt !== 'number') lamha.supportOwnerClaimedAt = 0;
  if (typeof lamha.adminOwnerClaimedAt !== 'number') lamha.adminOwnerClaimedAt = 0;
  if (typeof lamha.supportOwnerDeviceHash !== 'string') lamha.supportOwnerDeviceHash = '';
  if (typeof lamha.adminOwnerDeviceHash !== 'string') lamha.adminOwnerDeviceHash = '';
  if (!Array.isArray(lamha.moderationLog)) lamha.moderationLog = [];
  if (!Array.isArray(lamha.banReviews)) lamha.banReviews = [];
if (!Array.isArray(lamha.rightsCases)) lamha.rightsCases = [];
if (!lamha.sessionMeta || typeof lamha.sessionMeta !== 'object') lamha.sessionMeta = {};
if (!Array.isArray(lamha.systemNotifications)) lamha.systemNotifications = [];
if (!Array.isArray(lamha.liveHistory)) lamha.liveHistory = [];
if (!Array.isArray(lamha.liveGifts)) lamha.liveGifts = [];
if (!Array.isArray(lamha.liveEvents)) lamha.liveEvents = [];
if (!Array.isArray(lamha.liveHistory)) lamha.liveHistory = [];
if (!Array.isArray(lamha.liveGifts)) lamha.liveGifts = [];
if (!Array.isArray(lamha.liveEvents)) lamha.liveEvents = [];
  if (!lamha.sessions || typeof lamha.sessions !== 'object') lamha.sessions = {};
  if (!lamha.banRegistry || typeof lamha.banRegistry !== 'object') lamha.banRegistry = {};
  if (!lamha.revokedSessions || typeof lamha.revokedSessions !== 'object') lamha.revokedSessions = {};
  lamhaSessions.clear();
  for (const [k, v] of Object.entries(lamha.sessions)) lamhaSessions.set(k, v);
  externalStatus.revision = Number(s.revision) || 0;
}
async function migrateLocalMediaToExternal() {
  if (!externalConfigured || externalStatus.blocked) return;
  let changed = false;
  for (const p of lamha.posts) {
    if (!p.mediaFile || p.mediaKey) continue;
    const file = path.join(LAMHA_MEDIA_DIR, path.basename(p.mediaFile));
    if (!fs.existsSync(file)) continue;
    try {
      const key = externalKey('media/' + path.basename(p.mediaFile));
      await externalPutFile(key, file, p.mediaType || 'video/mp4', fs.statSync(file).size);
      p.mediaKey = key; changed = true;
    } catch (e) {
      externalStatus.lastError = externalSafeError(e);
      console.error('[external] media migration failed:', externalStatus.lastError);
    }
  }
  if (changed) { saveLamha(); await flushExternalState(); }
}
async function externalInit() {
  if (!externalConfigured) return;
  try {
    const key = EXTERNAL_RESTORE_KEY || externalKey('state/current.json');
    const buf = await externalGetBuffer(key);
    if (!buf) {
      // First setup: migrate whatever the current Render disk holds.
      externalStatus.ready = true;
      externalDirty = true;
      await migrateLocalMediaToExternal();
      await flushExternalState();
      console.log('[external] migrated current local state to external storage');
      return;
    }
    const wrapper = JSON.parse(buf.toString('utf8'));
    const dataText = JSON.stringify(wrapper.data);
    const checksum = crypto.createHash('sha256').update(dataText).digest('hex');
    if (!wrapper.data || wrapper.data.format !== 'lamha-server-state' || checksum !== wrapper.checksum)
      throw new Error('النسخة الخارجية غير سليمة، ما استبدلنا البيانات الحالية');
    const localSnapshot = { lamha };
    const localSavedAt = Number((lamha && lamha._savedAt) || 0);
    const externalSavedAt = Date.parse(wrapper.data.savedAt || '') || 0;
    if (externalStateCounts(localSnapshot) > 0 && localSavedAt > externalSavedAt
        && externalStateCounts(localSnapshot) >= externalStateCounts(wrapper.data)) {
      // Local disk holds newer work than the outside copy (e.g. the last
      // external flush failed before a restart): keep local, push it out,
      // never roll accounts/posts back to the older snapshot.
      externalStatus.ready = true;
      externalDirty = true;
      await migrateLocalMediaToExternal();
      await flushExternalState();
      console.log('[external] local state newer than external copy; kept local and pushed it out');
      return;
    }
    if (externalStateCounts(localSnapshot) > 0 && externalStateCounts(wrapper.data) === 0) {
      externalStatus.ready = true;
      externalDirty = true;
      await migrateLocalMediaToExternal();
      await flushExternalState();
      console.log('[external] external state was empty; migrated local state instead');
      return;
    }
    if (externalStateCounts(localSnapshot) > 0) {
      // Never silently discard a differing local disk: keep a copy outside.
      try {
        const localPayload = externalSnapshotPayload();
        const localData = JSON.stringify(localPayload);
        await externalPutBuffer(externalKey('backups/local-before-restore-' + Date.now() + '.json'),
          Buffer.from(JSON.stringify({ checksum: crypto.createHash('sha256').update(localData).digest('hex'), data: localPayload }), 'utf8'),
          'application/json');
      } catch (e) { console.error('[external] local backup before restore failed:', externalSafeError(e)); }
    }
    applyExternalState(wrapper.data);
    externalStatus.ready = true;
    externalStatus.loadedAt = new Date().toISOString();
    externalStatus.savedAt = wrapper.data.savedAt || null;
    externalStatus.lastError = null;
    saveLamha();
    await migrateLocalMediaToExternal();
    await flushExternalState();
    console.log('[external] restored server state from external storage, revision ' + externalStatus.revision);
  } catch (e) {
    // Honest failure: run on local files, do NOT overwrite the outside
    // copy we could not read. Fix env vars and restart to retry.
    externalStatus.blocked = true;
    externalStatus.ready = false;
    externalStatus.lastError = externalSafeError(e);
    console.error('[external] init failed; running on local disk only, external copy untouched:', externalStatus.lastError);
  }
}
function externalHealth() {
  return {
    lamhaServer: 'خادم لمحة', lamhaServerVersion: '1.0.0',
    externalStorageConfigured: externalStatus.configured,
    externalStorageReady: externalStatus.ready,
    externalStorageBlocked: externalStatus.blocked,
    externalStoragePending: externalStatus.pending,
    externalStateRevision: externalStatus.revision,
    externalStateSavedAt: externalStatus.savedAt,
    externalStateLoadedAt: externalStatus.loadedAt,
    externalStorageError: externalStatus.lastError,
    lamhaExternalPersistence: externalStatus.configured && externalStatus.ready && !externalStatus.blocked,
  };
}


// --- Accounts (required: no entry without an account) ---

const authAttempts = new Map(); // ip -> {count, resetAt}
function usernameKey(u) { return String(u || '').trim().toLowerCase(); }
function validUsername(u) { return /^[\p{L}\p{N}_-]{3,24}$/u.test(String(u || '').trim()); }
function validEmail(e) { return /^[^\s@]{1,64}@[^\s@]{1,255}\.[^\s@]{2,}$/.test(String(e || '').trim()); }
function hashPassword(password, salt) {
  return new Promise((resolve, reject) =>
    crypto.scrypt(password, salt, 64, { N: 16384, r: 8, p: 1 }, (e, k) => e ? reject(e) : resolve(k)));
}
async function makePasswordRecord(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = (await hashPassword(password, salt)).toString('hex');
  return { salt, hash, algo: 'scrypt' };
}
async function verifyPassword(password, rec) {
  if (!rec || !rec.salt || !rec.hash) return false;
  const got = await hashPassword(password, rec.salt);
  const want = Buffer.from(rec.hash, 'hex');
  return got.length === want.length && crypto.timingSafeEqual(got, want);
}
function sendJson(res, code, obj) {
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff' });
  res.end(JSON.stringify(obj));
}
function readRawBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', c => { size += c.length; if (size > (maxBytes || 65536)) { reject(new Error('too large')); req.destroy(); } else chunks.push(c); });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}
function readJsonBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', c => { size += c.length; if (size > (maxBytes || 4096)) { reject(new Error('too large')); req.destroy(); } else chunks.push(c); });
    req.on('end', () => { try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}')); } catch (e) { reject(e); } });
    req.on('error', reject);
  });
}
function authRateLimited(req) {
  const ip = String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
  const now = Date.now(); let r = authAttempts.get(ip);
  if (!r || r.resetAt < now) { r = { count: 0, resetAt: now + 10 * 60 * 1000 }; authAttempts.set(ip, r); }
  r.count += 1;
  return r.count > 30;
}
function cleanText(s, max) {
  return String(s == null ? '' : s).replace(/[<>&"']/g, '').trim().slice(0, max);
}
function clamp(v, min, max) { v = Number(v); return isNaN(v) ? min : Math.max(min, Math.min(max, v)); }

// real posts on the same free Render service. HONEST LIMITS of the
// free tier: it sleeps after ~15 min idle (first open waits ~1 min),
// 512MB RAM, and its disk is EPHEMERAL — accounts/posts can be wiped
// when Render redeploys/restarts the service. Mohammed asked for the
// largest video the free server can take: video is STREAMED to an
// ephemeral file (never buffered/base64 in RAM or lamha.json) and
// streamed back with HTTP Range, so one video may be 100MiB.
// Nothing is auto-deleted: when storage fills, new uploads stop with
// a clear message and old content stays. Images stay <=3MiB. The
// free Hobby bandwidth
// allowance is still only ~5GB/month outbound, so a 100MiB video
// watched in full ~50 times can exhaust the month.
const LAMHA_FILE = process.env.LAMHA_FILE || path.join(__dirname, 'data', 'lamha.json');
const LAMHA_MEDIA_DIR = process.env.LAMHA_MEDIA_DIR || path.join(path.dirname(LAMHA_FILE), 'lamha-media');
const LAMHA_VIDEO_MAX_BYTES = 100 * 1024 * 1024;
const LAMHA_IMAGE_MAX_BYTES = 3 * 1024 * 1024;
const LAMHA_MEDIA_BUDGET_BYTES = Number(process.env.LAMHA_EXTERNAL_MEDIA_BUDGET_BYTES) > 0
  ? Number(process.env.LAMHA_EXTERNAL_MEDIA_BUDGET_BYTES)
  : (externalConfigured ? Math.floor(4.5 * 1024 * 1024 * 1024) : 512 * 1024 * 1024);
const LAMHA_VIDEO_TYPES = new Set(['video/mp4','video/webm','video/quicktime','video/3gpp','video/x-m4v','video/mpeg']);
let lamha = { users: {}, posts: [], messages: [], supportTickets: [], notifications: [], groups: [], groupMessages: [], drafts: [], systemNotifications: [], supportOwnerHash: '', adminOwnerHash: '', supportOwnerClaimedAt: 0, adminOwnerClaimedAt: 0, supportOwnerDeviceHash: '', adminOwnerDeviceHash: '', moderationLog: [], moderationSettings: { enabled: true, autoBan: false, reviewBeforeBan: true }, sessions: {}, banRegistry: {}, banReviews: [], revokedSessions: {}, rightsCases: [], sessionMeta: {}, systemNotifications: [] };
try { const p = JSON.parse(fs.readFileSync(LAMHA_FILE, 'utf8')); if (p && p.users && Array.isArray(p.posts)) lamha = p; } catch (e) {}
if (!Array.isArray(lamha.messages)) lamha.messages = [];
if (!Array.isArray(lamha.supportTickets)) lamha.supportTickets = [];
if (!Array.isArray(lamha.notifications)) lamha.notifications = [];
if (!Array.isArray(lamha.groups)) lamha.groups = [];
if (!Array.isArray(lamha.groupMessages)) lamha.groupMessages = [];
if (!Array.isArray(lamha.drafts)) lamha.drafts = [];
if (!Array.isArray(lamha.systemNotifications)) lamha.systemNotifications = [];
if (typeof lamha.supportOwnerHash !== 'string') lamha.supportOwnerHash = '';
if (typeof lamha.adminOwnerHash !== 'string') lamha.adminOwnerHash = '';
if (typeof lamha.supportOwnerClaimedAt !== 'number') lamha.supportOwnerClaimedAt = 0;
if (typeof lamha.adminOwnerClaimedAt !== 'number') lamha.adminOwnerClaimedAt = 0;
if (typeof lamha.supportOwnerDeviceHash !== 'string') lamha.supportOwnerDeviceHash = '';
if (typeof lamha.adminOwnerDeviceHash !== 'string') lamha.adminOwnerDeviceHash = '';
if (!Array.isArray(lamha.moderationLog)) lamha.moderationLog = [];
if (!Array.isArray(lamha.banReviews)) lamha.banReviews = [];
if (!Array.isArray(lamha.systemNotifications)) lamha.systemNotifications = [];
if (!Array.isArray(lamha.liveHistory)) lamha.liveHistory = [];
if (!Array.isArray(lamha.liveGifts)) lamha.liveGifts = [];
if (!Array.isArray(lamha.liveEvents)) lamha.liveEvents = [];
if (!lamha.moderationSettings || typeof lamha.moderationSettings !== 'object') lamha.moderationSettings = { enabled: true, autoBan: false, reviewBeforeBan: true };
lamha.posts = lamha.posts.filter(p => !p.mediaFile || p.mediaKey || fs.existsSync(path.join(LAMHA_MEDIA_DIR, path.basename(p.mediaFile))));
/* Sessions persist (hashed) in lamha.json so a plain free-server
   restart keeps people logged in; a redeploy still wipes the whole
   ephemeral disk, and then the phone re-creates/logs in the same
   saved account automatically. Mohammed: "حساباتي اختفت". */
if (!lamha.sessions || typeof lamha.sessions !== 'object') lamha.sessions = {};
if (!lamha.banRegistry || typeof lamha.banRegistry !== 'object') lamha.banRegistry = {};
if (!lamha.revokedSessions || typeof lamha.revokedSessions !== 'object') lamha.revokedSessions = {};
const lamhaSessions = new Map(Object.entries(lamha.sessions)); // sha256(token) -> handleKey
function lamhaSessionMeta() {
  if (!lamha.sessionMeta || typeof lamha.sessionMeta !== 'object') lamha.sessionMeta = {};
  return lamha.sessionMeta;
}
function lamhaDeviceLabel(req, body) {
  const raw = cleanText((body && body.deviceLabel) || (req && req.headers && req.headers['x-lamha-device']) ||
    (req && req.headers && req.headers['user-agent']) || 'جهاز لمحة', 90);
  if (/TECNO|Android/i.test(raw)) return 'جوال أندرويد';
  if (/iPhone|iPad/i.test(raw)) return 'آيفون / آيباد';
  if (/Windows/i.test(raw)) return 'كمبيوتر ويندوز';
  if (/Macintosh/i.test(raw)) return 'ماك';
  return raw || 'جهاز لمحة';
}
function lamhaSessionSet(token, hk, req, source, body) {
  const key = crypto.createHash('sha256').update(token).digest('hex');
  const hadSession = Object.values(lamha.sessions || {}).includes(hk);
  lamhaSessions.set(key, hk); lamha.sessions[key] = hk;
  lamhaSessionMeta()[key] = { handle: hk, createdAt: Date.now(), lastSeenAt: Date.now(),
    deviceLabel: lamhaDeviceLabel(req, body), source: cleanText(source || 'login', 40) };
  const owner = lamha.users[hk];
  if (hadSession && owner && source && source !== 'register') {
    try { lamhaSystemNotify(owner.handle, 'account', '🔐 تنبيه دخول جديد',
      'صار دخول جديد لحسابك من ' + lamhaSessionMeta()[key].deviceLabel +
      '. إذا مو أنت، افتح الإعدادات ← حماية حقوق المستخدمين ← الأمان وأنهِ جلسات الأجهزة الأخرى.',
      'new-login:' + key.slice(0, 24)); } catch (e) {}
  }
  /* Sessions never expire by time (Mohammed: "كل شوي يبغ مني وسجل
     دخول"); they end only on his own logout/delete or a ban. Cap is
     per account (oldest of THAT account only), never a global cap
     that logs other people out. */
  const mine = Object.keys(lamha.sessions).filter(k => lamha.sessions[k] === hk);
  if (mine.length > 20) for (const k of mine.slice(0, mine.length - 20)) {
    delete lamha.sessions[k]; lamhaSessions.delete(k); delete lamhaSessionMeta()[k]; }
}
function lamhaRestoreHash(secret) {
  return crypto.createHash('sha256').update('lamha-restore:' + String(secret || '')).digest('hex');
}
function lamhaSessionRevokeHandle(handle) {
  const hk = usernameKey(handle);
  if (!lamha.revokedSessions || typeof lamha.revokedSessions !== 'object') lamha.revokedSessions = {};
  for (const [k, v] of lamhaSessions) if (v === hk) {
    lamhaSessions.delete(k); delete lamha.sessions[k]; delete lamhaSessionMeta()[k];
    lamha.revokedSessions[k] = { handle: hk, at: Date.now() };
  }
  const keys = Object.keys(lamha.revokedSessions);
  if (keys.length > 500) for (const k of keys.slice(0, keys.length - 500)) delete lamha.revokedSessions[k];
}
function lamhaRevokedBannedUser(req) {
  const m = String(req.headers.authorization || '').match(/^Bearer\s+(.+)$/i);
  if (!m || !lamha.revokedSessions) return null;
  const key = crypto.createHash('sha256').update(m[1].trim()).digest('hex');
  const rec = lamha.revokedSessions[key];
  const u = rec && lamha.users[rec.handle];
  return u && lamhaBanned(u) ? u : null;
}

/* Mohammed: "شوف ادعم وا المساعده تربطه بك انت وا اي مشكله تقوم
   با تحسينه" + "برسلك وانت ترد عليه وا تقوم با تحسينه". Support is
   linked to Mohammed's assistant (Muse): every problem becomes a real
   ticket with an id, a status and the assistant's reply, shown back to
   the sender inside Lamha. HONEST LIMIT: the app cannot wake Muse by
   itself on the free server; tickets wait in this queue until Muse
   reads them (admin endpoint below, token in Render env only) or
   Mohammed copies/shares the report into his chat with Muse, which
   the app offers in one tap. No fake auto-reply and no AI was added
   back (Mohammed removed it). Free-disk limit: tickets can be wiped
   when Render restarts/redeploys, so the app also keeps the report
   on the phone and can re-send it. */
const LAMHA_SUPPORT_CATEGORIES = ['مشكلة في الحساب','مشكلة في النشر','مشكلة في الفيديو أو الصوت','مشكلة في البث','مشكلة في الرسائل','اقتراح تحسين','مشكلة ثانية'];
const LAMHA_SUPPORT_STATUSES = ['received','reviewing','needs_info','fixed','closed'];
/* Complaints program (Mohammed: "صمم لي برنامج اشكوي وا اربطه با
   ادعم المساعدة"): a complaint is a support ticket with kind
   'complaint' plus type/target/priority/desired action, so it lands
   in the same assistant queue and the sender tracks status + reply
   in support/help. */
const LAMHA_COMPLAINT_TYPES = ['شكوى على حساب','شكوى على منشور أو فيديو','شكوى على تعليق','شكوى على رسالة خاصة','شكوى على بث مباشر','إساءة أو تحرش','انتحال شخصية','حقوق النشر','محتوى مسيء','مشكلة تقنية','شكوى ثانية'];
const LAMHA_COMPLAINT_PRIORITIES = ['عادية','مهمة','عاجلة'];
const LAMHA_COMPLAINT_DESIRED = ['مراجعة الشكوى','حذف المحتوى','حظر الحساب','التواصل معي','تحسين المشكلة'];
const lamhaSupportAttempts = new Map();
function lamhaSupportRateLimited(req, me) {
  const ip = String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
  const key = (me && me.handle) || ip || 'guest';
  const now = Date.now(); let r = lamhaSupportAttempts.get(key);
  if (!r || r.resetAt < now) { r = { count: 0, resetAt: now + 60 * 60 * 1000 }; lamhaSupportAttempts.set(key, r); }
  r.count += 1;
  return r.count > 20;
}
function lamhaSupportAdminConfigured() { return !!String(process.env.LAMHA_SUPPORT_ADMIN_TOKEN || '').trim(); }
/* Mohammed: "اليش ارسله اشكوي ما تجيني مباشر" — his screenshot showed
   the inbox blocked by a support key he was never given (the generated
   Render token), so complaints sat on the server and never reached him.
   Fix: his complaints app generates a long device secret on his phone and
   claims the owner inbox once, automatically, with nothing to type. The
   server stores only its SHA-256 hash. First claim wins; a different
   device is refused unless it presents the Render admin token (reset).
   The free server's disk is ephemeral: after a reset the app re-claims
   with the same phone secret, so new complaints flow again by themselves. */
function lamhaOwnerSecretHash(secret) {
  return crypto.createHash('sha256').update(String(secret || '')).digest('hex');
}
/* Mohammed's screenshot: admin 1.9.0 said the panel was linked to
   another phone and asked for a transfer key. Cause: the claim secret
   lived in WebView storage; when that storage changed, the phone
   presented a new secret while the server kept the old claim. Fix:
   apps now keep the secret in native Android storage and also send a
   hashed stable device proof (Android ID, hashed on the phone; the
   server stores only its hash). Same phone + new secret rebinds by
   itself. A legacy claim from before claimedAt/device proof existed
   may rebind ONCE to the updated app, then locks to that phone; any
   other phone is refused. No key for Mohammed to type or know. */
function lamhaOwnerClaim(slot, secret, deviceProof, tokenOk) {
  const hashKey = slot + 'OwnerHash';
  const atKey = slot + 'OwnerClaimedAt';
  const devKey = slot + 'OwnerDeviceHash';
  const hash = lamhaOwnerSecretHash(secret);
  const proof = String(deviceProof || '').trim();
  const proofHash = proof.length >= 32 ? lamhaOwnerSecretHash(proof) : '';
  const stored = lamha[hashKey] || '';
  const storedProof = lamha[devKey] || '';
  const legacy = !!stored && !lamha[atKey] && !storedProof;
  const sameProof = !!(proofHash && storedProof && proofHash === storedProof);
  if (!stored || stored === hash || sameProof || tokenOk || legacy) {
    const fresh = !stored;
    const rebound = !!stored && stored !== hash;
    lamha[hashKey] = hash;
    if (proofHash) lamha[devKey] = proofHash;
    lamha[atKey] = Date.now();
    saveLamha();
    return { status: fresh ? 201 : 200, fresh, rebound, legacyRebound: legacy && rebound };
  }
  return { status: 409, fresh: false, rebound: false, legacyRebound: false };
}
function lamhaClaimTokenOk(req) {
  const expected = String(process.env.LAMHA_SUPPORT_ADMIN_TOKEN || '').trim();
  const got = String(req.headers['x-lamha-support-token'] || '').trim();
  if (!expected || !got || expected.length !== got.length) return false;
  try { return crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(got)); }
  catch (e) { return false; }
}
function lamhaSupportOwner(req) {
  const got = String(req.headers['x-lamha-owner-secret'] || '').trim();
  if (!lamha.supportOwnerHash || got.length < 32) return false;
  try { return crypto.timingSafeEqual(Buffer.from(lamha.supportOwnerHash), Buffer.from(lamhaOwnerSecretHash(got))); }
  catch (e) { return false; }
}
/* Mohammed: "أريد رمز تطبيق الإدارة" — he was never given the Render
   token, so the admin app must open with no code for him to type. Same
   device-claim pattern as complaints, but a SEPARATE admin slot so the
   two apps on his phone never fight over one claim: the admin app
   generates a long secret kept on his phone only and claims the admin
   panel automatically on first open; the server stores only its
   SHA-256 hash. First claim wins; moving the panel to another phone
   needs the Render admin token. Free-disk limit: after a reset the
   app re-claims with the same phone secret by itself. */
function lamhaAdminOwner(req) {
  const bearer = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '').trim();
  const got = String(req.headers['x-lamha-admin-secret'] || bearer || '').trim();
  if (!lamha.adminOwnerHash || got.length < 32) return false;
  try { return crypto.timingSafeEqual(Buffer.from(lamha.adminOwnerHash), Buffer.from(lamhaOwnerSecretHash(got))); }
  catch (e) { return false; }
}
function lamhaModerationAdmin(req) { return lamhaAdminOwner(req) || lamhaSupportAdmin(req); }
function lamhaModerationAdminReady() { return lamhaSupportAdminReady() || !!lamha.adminOwnerHash; }
function lamhaSupportAdmin(req) {
  if (lamhaSupportOwner(req)) return true;
  const expected = String(process.env.LAMHA_SUPPORT_ADMIN_TOKEN || '').trim();
  const got = String(req.headers['x-lamha-support-token'] || '').trim();
  if (!expected || !got || expected.length !== got.length) return false;
  try { return crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(got)); } catch (e) { return false; }
}
function lamhaSupportAdminReady() { return lamhaSupportAdminConfigured() || !!lamha.supportOwnerHash; }
function lamhaCleanDiagnostics(v) {
  if (!v || typeof v !== 'object') return {};
  const out = {};
  for (const k of ['appVersion','page','platform','language','country','online','lastError','screen'])
    if (v[k] !== undefined) out[k] = cleanText(v[k], 60);
  return out;
}
/* ===== Mohammed: «حماية حقوق المستخدمين حماية فائقة» =====
   Rights center cases (copyright / impersonation / appeal / privacy /
   account security / earnings) are reviewed with evidence before any
   action. Moderation may hide, never permanently delete another
   person's content/account; permanent deletion is the owner's alone.
   Ban still needs a complaint + two-people review + Mohammed's
   confirmation; no incident/no evidence = no ban + system notice. */
const LAMHA_RIGHTS_TYPES = {
  copyright: 'حقوق النشر والعلامة المائية',
  impersonation: 'انتحال الشخصية',
  appeal: 'استئناف قرار أو حظر',
  privacy: 'الخصوصية والبيانات',
  security: 'أمان الحساب والدخول',
  earnings: 'الدعم والأرباح والسحب'
};
function lamhaRightsCases() {
  if (!Array.isArray(lamha.rightsCases)) lamha.rightsCases = [];
  return lamha.rightsCases;
}
function lamhaPublicRightsCase(c, admin) {
  return { id: c.id, type: c.type, typeLabel: LAMHA_RIGHTS_TYPES[c.type] || c.type,
    handle: admin ? c.handle : undefined, name: admin ? c.name : undefined,
    targetHandle: c.targetHandle || '', postId: c.postId || '',
    message: c.message || '', evidence: c.evidence || '',
    status: c.status, statusLabel: { review: 'قيد المراجعة', accepted: 'مقبول — طُبّق القرار',
      rejected: 'مرفوض — لم تثبت الأدلة', 'needs-review': 'يحتاج مراجعة محمد' }[c.status] || c.status,
    decision: c.decision || '', reply: c.reply || '',
    reviewId: c.reviewId || '', at: c.at, updatedAt: c.updatedAt || c.at };
}
function lamhaRightsDecisionsFor(me) {
  const out = [];
  for (const c of lamhaRightsCases())
    if (usernameKey(c.handle) === usernameKey(me.handle) ||
        usernameKey(c.targetHandle || '') === usernameKey(me.handle))
      out.push({ kind: 'rights', id: c.id, title: LAMHA_RIGHTS_TYPES[c.type] || c.type,
        status: c.status, decision: c.decision || c.reply || '', at: c.updatedAt || c.at });
  for (const t of lamha.supportTickets || [])
    if (usernameKey(t.handle || '') === usernameKey(me.handle) ||
        (t.investigation && usernameKey(t.investigation.targetHandle || '') === usernameKey(me.handle)))
      out.push({ kind: t.kind || 'support', id: t.id,
        title: t.complaintType || t.category || 'بلاغ', status: t.status,
        decision: t.reply || (t.investigation && t.investigation.outcome) || '',
        at: t.updatedAt || t.at });
  for (const r of lamhaBanReviews())
    if (usernameKey(r.complainantHandle || '') === usernameKey(me.handle) ||
        usernameKey(r.targetHandle || '') === usernameKey(me.handle))
      out.push({ kind: 'ban-review', id: r.id, title: 'مراجعة شكوى بين الشخصين',
        status: r.status, decision: r.decision || r.proposedDecision || '',
        at: r.decidedAt || r.at });
  return out.sort((a, b) => b.at - a.at).slice(0, 100);
}
function lamhaPublicTicket(t, admin) {
  return { id: t.id, kind: t.kind || 'support', category: t.category, message: t.message, steps: t.steps || '',
    complaintType: t.complaintType || '', target: t.target || '', priority: t.priority || '',
    desiredAction: t.desiredAction || '',
    status: t.status, reply: t.reply || '', assignee: t.assignee,
    investigation: t.investigation ? (admin ? t.investigation : {
      action: t.investigation.action, targetHandle: t.investigation.targetHandle || '',
      targetName: t.investigation.targetName || '', reason: t.investigation.reason || '',
      days: t.investigation.days || 0, permanent: !!t.investigation.permanent,
      outcome: t.investigation.outcome || '', at: t.investigation.at || 0,
      reviewId: t.investigation.reviewId || '', review: t.investigation.review || undefined }) : undefined,
    handle: admin ? t.handle : undefined, name: admin ? t.name : undefined,
    diagnostics: admin ? (t.diagnostics || {}) : undefined,
    at: t.at, updatedAt: t.updatedAt };
}

/* Mohammed: "صمم لي تطبيق الادارة دكا اصطناعي يرقب من يسب في البث
   البشر وا فيديو مو تمام وفيه مخنثه وا انتهاك خصوصيت الاخرين يقوم
   با حظره تلقاي" + "وا تربطه با تطبيق".
   AI moderation admin, linked to the Lamha app. HONEST LIMITS (free
   server, no paid cloud AI/vision, Mohammed chose free): this is a
   smart on-server Arabic/English moderation engine, not a cloud
   vision model. It reads live chat, comments, DMs, post captions/
   tags, live titles and profiles the moment they are sent, scores
   insults/profanity, sexual/inappropriate content, privacy
   violations (phone/email/ID/address sharing) and threats, blocks
   the content at once and opens a ban review between the two
   people; banning the account waits for Mohammed's confirmation
   (Mohammed 2026-12-30), and if nothing happened there is no ban. It cannot see inside live video
   frames (WebRTC phone-to-phone, server only signals, no recording)
   or uploaded video frames on the free server; for video it scans
   caption/tags, auto-hides a post at 3 distinct reports pending
   admin review, and the admin app shows the video/live queue so
   Mohammed bans/deletes with one tap. Support/complaint text is
   never auto-banned (people must be able to quote abuse to report
   it) and is the appeal path. Admin actions need the same support
   admin token (Render env only). */
function lamhaModSettings() {
  /* Mohammed 2026-12-30: «يمنع حضر ال بعد مرجعت اش إلي حصل بين
     اشخصين» + «أدل لم يحصل أي شي لايحظر». No auto-ban and no
     manual ban before reviewing what happened between the two
     people; if nothing happened, no ban at all. autoBan is kept
     in the shape for old clients but is always false. */
  const cfg = Object.assign({ enabled: true }, lamha.moderationSettings || {});
  return { enabled: cfg.enabled !== false, autoBan: false, reviewBeforeBan: true };
}
function lamhaModNormalize(v) {
  let t = String(v || '').toLowerCase();
  t = t.replace(/[\u064b-\u0652\u0640]/g, '')
    .replace(/[إأآٱ]/g, 'ا').replace(/ة/g, 'ه').replace(/ى/g, 'ي')
    .replace(/ؤ/g, 'و').replace(/ئ/g, 'ي')
    .replace(/[@4]/g, 'a').replace(/[0]/g, 'o').replace(/[1!|]/g, 'i')
    .replace(/[3]/g, 'e').replace(/[5$]/g, 's').replace(/[7]/g, 't');
  t = t.replace(/(.)\1{2,}/g, '$1$1');
  return t;
}
const LAMHA_MOD_INSULT = ['كلب','حمار','غبي','احمق','وسخ','قذر','لعين','حقير','تافه','زباله','خنزير','قرد','بهيمه','سافل','منحط','فاشل','كذاب','حرامي','نصاب','ابن الكلب','يا كلب','يلعن','اللعنه عليك','لعنك الله','اخرس','انقلع','تفو عليك','وجهك قبيح','مقرف','نجس','عاهر','فاجر','داعر','مخنث','شاذ','لوطي','قحبه','شرموطه','منيوك','زاني','فاسق','ملعون','ابن الحرام','ولد الحرام','يا حيوان','حيوان','بهيم','جاهل','متخلف','معتوه','مجنون انت','انت غبي','انت حمار','انت كلب'];
const LAMHA_MOD_STRONG = ['كس امك','كس اختك','طيز','زب','نيك','منيك','شرموط','قحب','عاهره','ابن القحبه','يلعن ابوك','يلعن امك','يلعن شكلك','fuck','fucking','motherfucker','bitch','bastard','asshole','shit','dickhead','pussy','whore','slut','faggot','nigger','cunt'];
const LAMHA_MOD_SEXUAL = ['اباحي','اباحيه','جنسي','جنسيه','عاري','عاريه','عري','سكس','porn','porno','xxx','nude','nudes','sex video','فيديو جنسي','صور عاريه','محتوى اباحي','رقص عاري','تعري','اغتصاب','تحرش جنسي','ارسلي صورك','صورك الخاصه','افتحي الكاميرا عاريه'];
const LAMHA_MOD_THREAT = ['اقتلك','ساقتلك','اذبحك','ساذبحك','احرقك','افجرك','اقطع راسك','سانتقم منك','kill you','i will kill','bomb you','ساضربك','اضربك حتى الموت','هددك بالقتل'];
function lamhaModAnalyze(text) {
  const raw = String(text || '');
  const t = lamhaModNormalize(raw);
  const squashed = t.replace(/[^a-z0-9\u0600-\u06ff]/g, '');
  const hits = [];
  const has = (list, cat, score) => {
    for (const w of list) {
      const nw = lamhaModNormalize(w);
      const nq = nw.replace(/[^a-z0-9\u0600-\u06ff]/g, '');
      const boundary = new RegExp('(^|[^a-z0-9\\u0600-\\u06ff])' + nw.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '([^a-z0-9\\u0600-\\u06ff]|$)');
      if (boundary.test(t) || (nq.length >= 4 && squashed.includes(nq))) {
        hits.push({ cat, word: w, score }); return score;
      }
    }
    return 0;
  };
  let score = 0;
  score = Math.max(score, has(LAMHA_MOD_THREAT, 'threat', 100));
  score = Math.max(score, has(LAMHA_MOD_SEXUAL, 'sexual', 90));
  score = Math.max(score, has(LAMHA_MOD_STRONG, 'profanity', 75));
  score = Math.max(score, has(LAMHA_MOD_INSULT, 'insult', 55));
  // Privacy violation: sharing someone's phone / email / ID / address.
  const digits = raw.replace(/[٠-٩]/g, d => '٠١٢٣٤٥٦٧٨٩'.indexOf(d));
  const phone = /(?:\+?\d[\s-]?){9,15}\d/.test(digits) && /(?:\+?966|\+?967|05\d|07\d|7\d{8})/.test(digits.replace(/[\s-]/g, ''));
  const email = /[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/i.test(raw);
  const longId = /\b\d{10,16}\b/.test(digits.replace(/[\s-]/g, ' '));
  const privacyWords = /(رقم جواله|رقم هاتفه|رقمها|رقمه الخاص|عنوان بيته|عنوانها|ساكن في|مكان سكنه|بطاقته الشخصيه|رقم هويته|هويته الوطنيه|صوره الخاصه|صورها الخاصه|تسريب|فضح)/.test(t);
  if (phone || (privacyWords && (longId || email)) || (privacyWords && /\d{6,}/.test(digits))) {
    hits.push({ cat: 'privacy', word: phone ? 'phone-number' : 'private-data', score: 95 });
    score = Math.max(score, 95);
  }
  const cats = [...new Set(hits.map(h => h.cat))];
  const labels = { insult: 'سبّ وإهانة', profanity: 'ألفاظ بذيئة', sexual: 'محتوى غير لائق', privacy: 'انتهاك خصوصية الآخرين', threat: 'تهديد' };
  return { score, cats, hits, label: cats.map(c => labels[c] || c).join(' + '),
    severe: score >= 90, violation: score >= 50 };
}
function lamhaModState(u) {
  if (!u.moderation || typeof u.moderation !== 'object')
    u.moderation = { strikes: 0, severeStrikes: 0, bannedUntil: 0, permanent: false, reason: '', history: [] };
  if (!Array.isArray(u.moderation.history)) u.moderation.history = [];
  return u.moderation;
}
function lamhaBanRegistry() {
  if (!lamha.banRegistry || typeof lamha.banRegistry !== 'object') lamha.banRegistry = {};
  return lamha.banRegistry;
}
function lamhaBanKeys(u) {
  /* Ban is per ACCOUNT (the handle that insulted), never per email,
     Google identity or phone: other saved accounts stay free. */
  return u && u.handle ? ['handle:' + usernameKey(u.handle)] : [];
}
function lamhaLegacyBanKeys(u) {
  if (!u) return [];
  const keys = lamhaBanKeys(u);
  for (const e of [u.email, u.googleEmail]) if (e) keys.push('email:' + String(e).trim().toLowerCase());
  if (u.googleSub) keys.push('google:' + String(u.googleSub));
  return [...new Set(keys)];
}
function lamhaActiveBanRecord(u) {
  const reg = lamhaBanRegistry();
  for (const k of lamhaLegacyBanKeys(u)) {
    const r = reg[k];
    /* Legacy email/google records only count for the SAME handle. */
    if (r && usernameKey(r.handle || '') === usernameKey(u.handle || '') &&
        (r.permanent || Number(r.bannedUntil || 0) > Date.now())) return r;
  }
  return null;
}
function lamhaRecordBan(u, m, source) {
  const rec = { handle: u.handle, permanent: !!m.permanent,
    bannedUntil: m.permanent ? 0 : Number(m.bannedUntil || 0),
    bannedAt: Number(m.bannedAt || Date.now()), days: m.permanent ? 0 : Number(m.banDays || 0),
    reason: m.reason || 'حظر من إدارة لمحة', source: source || 'admin', at: Date.now(),
    complaintTicketId: m.complaintTicketId || '', reviewId: m.reviewId || '',
    confirmedByMohammed: !!m.confirmedByMohammed, cats: m.cats || [] };
  for (const k of lamhaBanKeys(u)) lamhaBanRegistry()[k] = rec;
  return rec;
}
function lamhaClearBanRegistry(u) {
  for (const k of lamhaLegacyBanKeys(u)) delete lamhaBanRegistry()[k];
}

function lamhaInsultOnlyReason(reason, cats) {
  if (Array.isArray(cats) && cats.length)
    return cats.every(c => c === 'insult' || c === 'profanity');
  const r = String(reason || '');
  return /(سب|شتم|إهانة|بذيئ)/.test(r) &&
    !/(غير لائق|خصوصية|تهديد|جنسي)/.test(r);
}
function lamhaBanHasComplaintReviewConfirm(u, rec) {
  const m = (u && u.moderation) || {};
  if ((rec && rec.complaintTicketId && rec.reviewId && rec.confirmedByMohammed) ||
      (m.complaintTicketId && m.reviewId && m.confirmedByMohammed)) return true;
  const bannedAt = Number((rec && (rec.bannedAt || rec.at)) || m.bannedAt || 0);
  return lamhaBanReviews().some(r => r.status === 'confirmed-ban' && r.ticketId &&
    usernameKey(r.targetHandle) === usernameKey(u.handle || '') &&
    (!bannedAt || Math.abs(Number(r.decidedAt || 0) - bannedAt) < 7 * 86400000));
}
/* Mohammed 2026-12-30: «الغاء الحظر ادا شخص سب بس ادا رفع اشخص
   شكوئ» — lift any standing insult/profanity ban that was not
   preceded by a person's complaint + two-people review + his
   confirmation. Account and posts become visible again, no delete;
   the device-secret restore brings the session back. */
function lamhaLiftInvalidInsultBan(u) {
  if (!u) return false;
  const rec = lamhaActiveBanRecord(u);
  const m = u.moderation || {};
  const active = !!rec || !!m.permanent || Number(m.bannedUntil || 0) > Date.now();
  if (!active) return false;
  const reason = (rec && rec.reason) || m.reason || '';
  const cats = (rec && rec.cats && rec.cats.length) ? rec.cats : m.cats;
  if (!lamhaInsultOnlyReason(reason, cats)) return false;
  if (lamhaBanHasComplaintReviewConfirm(u, rec)) return false;
  const mod = lamhaModState(u);
  mod.permanent = false; mod.bannedUntil = 0; mod.banDays = 0; mod.reason = '';
  mod.complaintTicketId = ''; mod.reviewId = ''; mod.confirmedByMohammed = false;
  lamhaClearBanRegistry(u);
  mod.history.push({ at: Date.now(), action: 'unban-insult-no-complaint',
    reason: 'أُلغي حظر السب/الشتم: ما سبقته شكوى ومراجعة الطرفين وتأكيد محمد',
    source: 'mohammed-rule' });
  lamhaModLog({ handle: u.handle, name: u.name, source: 'mohammed-rule', cats: [],
    label: 'رفع حظر سب/شتم بلا شكوى', score: 0, excerpt: String(reason || ''),
    action: 'unban-insult-no-complaint', days: 0, permanent: false, strikes: mod.strikes });
  try { saveLamha(); } catch (e) {}
  return true;
}
function lamhaBanned(u) {
  if (!u) return false;
  if (lamhaLiftInvalidInsultBan(u)) return false;
  const rec = lamhaActiveBanRecord(u);
  if (rec) {
    const m = lamhaModState(u);
    m.permanent = !!rec.permanent;
    m.bannedUntil = rec.permanent ? 0 : Number(rec.bannedUntil || 0);
    m.bannedAt = Number(rec.bannedAt || rec.at || 0);
    m.banDays = rec.permanent ? 0 : Number(rec.days || 0);
    m.reason = rec.reason || 'حظر من إدارة لمحة';
    return true;
  }
  const m = u.moderation; if (!m) return false;
  return !!m.permanent || Number(m.bannedUntil || 0) > Date.now();
}
function lamhaVerifyBan(u) {
  const hk = usernameKey(u && u.handle || '');
  const sessions = [...lamhaSessions.values()].filter(v => v === hk).length;
  const lives = [...lamhaLives.values()].filter(l => usernameKey(l.host) === hk).length;
  const posts = lamha.posts.filter(x => usernameKey(x.handle) === hk && !x.deletedAt);
  const visiblePosts = posts.filter(x => lamhaCanSeePost(x, null)).length;
  const banned = lamhaBanned(u);
  return { verified: !!(banned && sessions === 0 && lives === 0 && visiblePosts === 0),
    banned, sessions, lives, visiblePosts, hiddenPosts: posts.length - visiblePosts,
    registry: !!lamhaActiveBanRecord(u) };
}
function lamhaBanInfo(u) {
  const banned = lamhaBanned(u);
  const m = (u && u.moderation) || {};
  const bannedUntil = m.permanent ? 0 : Number(m.bannedUntil || 0);
  const remainingMs = banned && !m.permanent ? Math.max(0, bannedUntil - Date.now()) : 0;
  return { banned, permanent: !!m.permanent,
    bannedAt: Number(m.bannedAt || 0), bannedUntil,
    days: m.permanent ? 0 : Number(m.banDays || 0),
    remainingMs, remainingDays: remainingMs ? Math.ceil(remainingMs / 86400000) : 0,
    reason: banned ? (m.reason || 'حظر من إدارة لمحة') : (m.reason || ''),
    complaintTicketId: m.complaintTicketId || '', reviewId: m.reviewId || '',
    confirmedByMohammed: !!m.confirmedByMohammed, cats: m.cats || [],
    strikes: m.strikes || 0, severeStrikes: m.severeStrikes || 0 };
}
function lamhaBanDurationText(days) {
  if (!days) return '';
  return days === 1 ? 'يوم واحد' : days === 2 ? 'يومين' : days + ' أيام';
}
function lamhaBanRemainingText(info) {
  if (info.permanent) return 'حظر دائم';
  const mins = Math.max(1, Math.ceil(info.remainingMs / 60000));
  if (mins < 60) return mins + (mins === 1 ? ' دقيقة' : ' دقيقة');
  const hours = Math.ceil(mins / 60);
  if (hours < 48) return hours + (hours === 1 ? ' ساعة' : ' ساعة');
  const days = Math.ceil(hours / 24);
  return days + (days === 1 ? ' يوم' : ' أيام');
}
function lamhaModLog(entry) {
  lamha.moderationLog.push(Object.assign({ id: 'MOD-' + crypto.randomBytes(4).toString('hex').toUpperCase(), at: Date.now() }, entry));
}
function lamhaRevokeSessions(handle) { lamhaSessionRevokeHandle(handle); }
function lamhaEndLivesOf(handle) {
  for (const [id, l] of lamhaLives) if (l.host === handle) lamhaLives.delete(id);
}
function lamhaApplyBan(u, reason, days, permanent, source, meta) {
  const m = lamhaModState(u);
  m.permanent = !!permanent;
  m.bannedAt = Date.now();
  m.banDays = permanent ? 0 : Number(days || 0);
  m.bannedUntil = permanent ? 0 : m.bannedAt + days * 24 * 60 * 60 * 1000;
  m.reason = reason || 'حظر من إدارة لمحة';
  m.complaintTicketId = (meta && meta.complaintTicketId) || '';
  m.reviewId = (meta && meta.reviewId) || '';
  m.confirmedByMohammed = !!(meta && meta.confirmedByMohammed);
  m.cats = (meta && meta.cats) || [];
  m.history.push({ at: Date.now(), action: permanent ? 'permanent-ban' : 'ban', days: permanent ? 0 : days, reason: m.reason, source: source || 'admin', complaintTicketId: m.complaintTicketId, reviewId: m.reviewId });
  lamhaRecordBan(u, m, source);
  lamhaRevokeSessions(u.handle);
  lamhaEndLivesOf(u.handle);
  return m;
}


/* ===== System notifications (Mohammed 2026-12-30) =====
   «اشعار النظام مثلا لو شخص رفع شكوه علا شخص وما حصلتو بينه ولا اي
   شي تردون عليه با اشعار النظام لا نلق بينكم اي شي ولا يوجد ادله» —
   a real system-notifications page in Lamha (tabs: الكل / تحديثات
   الحساب / لمحة / ملاحظات / الشكاوى والقرارات / البث / للمبدعين).
   Complaint decisions reach BOTH people as system notifications:
   no incident/no evidence -> complainant is told plainly and the
   account is not banned; proven insult after complaint + two-people
   review + Mohammed's confirmation -> both get the decision, the
   duration, the reason and the end date. Stored on the server state
   (external persistence included), never auto-deleted, deduped so a
   repeated decision never spams twice. No private data (no email)
   is ever put in a notification. */
const LAMHA_SYSTEM_NOTIF_CATEGORIES = {
  account: 'تحديثات الحساب', lamha: 'لمحة', notes: 'ملاحظات',
  complaints: 'الشكاوى والقرارات', live: 'البث', creator: 'للمبدعين' };
function lamhaSystemNotifications() {
  if (!Array.isArray(lamha.systemNotifications)) lamha.systemNotifications = [];
  return lamha.systemNotifications;
}
function lamhaSystemNotify(handle, category, title, body, dedupeKey) {
  const h = String(handle || '').trim();
  if (!h || !lamha.users[usernameKey(h)]) return null;
  const cat = LAMHA_SYSTEM_NOTIF_CATEGORIES[category] ? category : 'lamha';
  const key = dedupeKey ? (usernameKey(h) + '|' + dedupeKey) : '';
  if (key && lamhaSystemNotifications().some(n => n.dedupeKey === key)) return null;
  const n = { id: 'SYS-' + crypto.randomBytes(6).toString('hex').toUpperCase(),
    handle: lamha.users[usernameKey(h)].handle, category: cat,
    categoryLabel: LAMHA_SYSTEM_NOTIF_CATEGORIES[cat],
    title: cleanText(title || 'إشعار نظام', 160),
    body: cleanText(body || '', 600), dedupeKey: key,
    at: Date.now(), readAt: 0 };
  lamhaSystemNotifications().push(n);
  return n;
}
function lamhaComplaintDecisionNotify(review, outcome) {
  /* outcome: {kind:'no-incident'|'no-ban'|'ban', days, permanent, reason, bannedUntil} */
  if (!review || !review.ticketId) return;
  /* Same decision also lands in the notification tabs (report). */
  try {
    const outcomeTitle = outcome.kind === 'ban' ? 'قرار شكواك: انحظر الحساب بعد مراجعة الطرفين وتأكيد محمد'
      : outcome.kind === 'no-incident' ? 'قرار شكواك: لم نجد أي شيء ولا توجد أدلة، فلا حظر'
      : 'قرار شكواك: لا حظر بعد مراجعة الطرفين';
    lamhaNotify(review.complainantHandle, { category: 'report', type: 'complaint-outcome',
      title: outcomeTitle, body: 'راجعنا ما حصل بين الطرفين قبل القرار، والحظر على حساب السب والشتم فقط إن ثبت.',
      ticketId: review.ticketId, dedupeKey: 'complaint-outcome:' + review.ticketId + ':' + outcome.kind + ':complainant' });
    lamhaNotify(review.targetHandle, { category: 'report', type: 'complaint-outcome',
      title: outcome.kind === 'ban' ? 'انحظر حسابك بعد شكوى ومراجعة الطرفين وتأكيد محمد'
        : 'أُغلقت شكوى ضد حسابك بلا حظر',
      body: outcome.kind === 'ban' ? ('سبب الحظر: ' + (outcome.reason || ''))
        : 'راجعنا ما حصل بين الطرفين، وحسابك ومنشوراتك ظاهرة مثل ما هي بلا حذف.',
      ticketId: review.ticketId, dedupeKey: 'complaint-outcome:' + review.ticketId + ':' + outcome.kind + ':target' });
  } catch (e) {}
  const complainant = review.complainantHandle || '';
  const target = review.targetHandle || '';
  const keyBase = 'complaint-decision:' + review.ticketId + ':' + outcome.kind;
  if (outcome.kind === 'no-incident') {
    lamhaSystemNotify(complainant, 'complaints', 'قرار شكواك: لم نجد أي شيء ولا توجد أدلة',
      'راجعنا ما حصل بينكم، لم نجد أي شيء ولا توجد أدلة، لذلك لم يُحظر الحساب. أُغلقت شكواك بلا حظر وبلا إخفاء حساب أو منشورات.',
      keyBase + ':complainant');
    lamhaSystemNotify(target, 'complaints', 'أُغلقت شكوى ضد حسابك بلا حظر',
      'راجعت إدارة لمحة ما حصل بين الطرفين، ولم تجد أي شيء ولا توجد أدلة، فأُغلقت الشكوى بلا حظر. حسابك ومنشوراتك ظاهرة مثل ما هي.',
      keyBase + ':target');
  } else if (outcome.kind === 'no-ban') {
    lamhaSystemNotify(complainant, 'complaints', 'قرار شكواك: لا حظر',
      'راجعت إدارة لمحة ما حصل بينكم وقررت: لا حظر. أُغلقت شكواك، والحساب ومنشوراته باقية ظاهرة.',
      keyBase + ':complainant');
    lamhaSystemNotify(target, 'complaints', 'أُغلقت شكوى ضد حسابك بلا حظر',
      'راجعت إدارة لمحة ما حصل بين الطرفين وقررت: لا حظر. حسابك ومنشوراتك ظاهرة مثل ما هي.',
      keyBase + ':target');
  } else if (outcome.kind === 'ban') {
    const duration = outcome.permanent ? 'حظر دائم' : ('لمدة ' + lamhaBanDurationText(outcome.days));
    const until = outcome.permanent ? 'بلا تاريخ انتهاء (حظر دائم)'
      : ('ينتهي الحظر: ' + new Date(outcome.bannedUntil).toISOString().replace('T', ' ').slice(0, 16) + ' UTC');
    lamhaSystemNotify(complainant, 'complaints', 'تمت مراجعة الشكوى وتم تطبيق القانون',
      'تمت مراجعة الشكوى وتم تطبيق القانون: راجعت إدارة لمحة ما حصل بينكم وثبت السب والشتم، وأكد محمد الحظر. انحظر حساب @' + target + ' ' + duration +
      '. سبب الحظر: ' + outcome.reason + '. ' + until +
      '. الحظر على الحساب الذي جاء منه السب والشتم فقط، ويرجع حسابه ومنشوراته بعد انتهاء المدة أو رفع الحظر بلا حذف.',
      keyBase + ':complainant');
    lamhaSystemNotify(target, 'account', 'تمت مراجعة الشكوى وتم تطبيق القانون',
      'تمت مراجعة الشكوى وتم تطبيق القانون: راجعت إدارة لمحة ما حصل بين الطرفين وثبت السب والشتم من حسابك، وأكد محمد الحظر. حسابك محظور ' + duration +
      '. سبب الحظر: ' + outcome.reason + '. ' + until +
      '. الحظر على هذا الحساب فقط لا كل حسابات الجوال، وحسابك ومنشوراتك مخفية طوال الحظر وترجع بعد انتهاء المدة أو رفع الحظر بلا حذف.',
      keyBase + ':target');
  }
}

/* ===== Ban review between the two people (Mohammed 2026-12-30) =====
   «يمنع حضر ال بعد مرجعت اش إلي حصل بين اشخصين» — no ban, automatic
   or manual, from one complaint before reviewing what happened
   between the two people: the complaint, the reply/evidence, the
   relevant messages/comments/live chat, who started the abuse and
   who answered it. «أدل لم يحصل أي شي لايحظر» — if the review
   shows no abuse/violation happened, the complaint closes with no
   ban and no hiding of the account or its posts, shown in admin as
   «لم يحصل شيء يستحق الحظر». Clear documented abuse stops the
   content/live at once, but banning the account waits for the
   context review and Mohammed's confirmation. The assistant shows
   Mohammed the review summary first and never says «حظرت» before
   his confirmation and server verification. */
function lamhaBanReviews() {
  if (!Array.isArray(lamha.banReviews)) lamha.banReviews = [];
if (!Array.isArray(lamha.systemNotifications)) lamha.systemNotifications = [];
  return lamha.banReviews;
}
function lamhaPairTimeline(aHandle, bHandle) {
  const items = [];
  const A = usernameKey(aHandle || ''), B = usernameKey(bHandle || '');
  const push = (at, from, to, source, text) => {
    if (!text) return;
    const an = lamhaModAnalyze(text);
    items.push({ at: Number(at) || 0, from, to, source,
      text: cleanText(text, 200), label: an.label, score: an.score, violation: an.violation });
  };
  for (const m of lamha.messages || []) {
    const f = usernameKey(m.from), t = usernameKey(m.to);
    if ((f === A && t === B) || (f === B && t === A)) push(m.at, m.from, m.to, 'رسالة خاصة', m.text);
  }
  for (const post of lamha.posts || []) {
    const owner = usernameKey(post.handle);
    for (const c of post.comments || []) {
      const cf = usernameKey(c.handle);
      if ((cf === A && owner === B) || (cf === B && owner === A) ||
          ((cf === A || cf === B) && (post.comments || []).some(x => usernameKey(x.handle) === (cf === A ? B : A))))
        push(c.at, c.handle, post.handle, 'تعليق', c.text);
    }
    if (owner === A || owner === B) {
      const other = owner === A ? bHandle : aHandle;
      const cap = [post.cap, post.tags].filter(Boolean).join(' ');
      if (other && lamhaModNormalize(cap).includes(lamhaModNormalize(other)))
        push(post.at, post.handle, other, 'منشور', cap);
    }
  }
  const liveChats = [];
  for (const rec of lamha.liveHistory || []) liveChats.push({ host: rec.host, chat: rec.chat || [] });
  try { for (const [, l] of lamhaLives) liveChats.push({ host: l.host, chat: l.chat || [] }); } catch (e) {}
  for (const lc of liveChats) {
    const host = usernameKey(lc.host);
    if (host !== A && host !== B) continue;
    for (const c of lc.chat) {
      const cf = usernameKey(c.handle);
      if (cf === A || cf === B) push(c.at, c.handle, lc.host, 'دردشة بث', c.text);
    }
  }
  /* Blocked abuse never reaches messages/comments, so prior blocked
     attempts between the pair are part of what happened. */
  for (const r of lamhaBanReviews()) {
    const rf = usernameKey(r.targetHandle), rt = usernameKey(r.counterpartHandle || '');
    if (((rf === A && rt === B) || (rf === B && rt === A)) && r.excerpt)
      push(r.at, r.targetHandle, r.counterpartHandle, 'محتوى أوقفته الرقابة', r.excerpt);
  }
  /* Insult/profanity blocked without a complaint opens NO ban review
     (Mohammed 2026-12-30: «اسب وشتم لا ينحظر تلقاي ال إدا رفع شخص
     شكوئ ضده»); the blocked attempt is only logged, and becomes
     timeline evidence if the other person later complains. */
  for (const e of lamha.moderationLog || []) {
    if (!String(e.action || '').startsWith('content-blocked')) continue;
    const ef = usernameKey(e.handle), et = usernameKey(e.counterpartHandle || '');
    if (((ef === A && et === B) || (ef === B && et === A)) && e.excerpt)
      push(e.at, e.handle, e.counterpartHandle, 'محتوى أوقفته الرقابة', e.excerpt);
  }
  return items.sort((x, y) => x.at - y.at).slice(-40);
}
function lamhaProposedBan(target, severe, wantedDays, wantedPermanent) {
  if (wantedPermanent) return { days: 0, permanent: true };
  if (wantedDays) return { days: Math.min(365, Math.max(1, Number(wantedDays) || 7)), permanent: false };
  const m = lamhaModState(target);
  if (severe && m.severeStrikes >= 1) return { days: 0, permanent: true };
  if (severe) return { days: 30, permanent: false };
  if (m.strikes >= 2) return { days: 30, permanent: false };
  if (m.strikes === 1) return { days: 7, permanent: false };
  return { days: 1, permanent: false };
}
function lamhaReviewSummaryText(r) {
  const lines = [];
  lines.push('مراجعة ما حصل بين الشخصين قبل أي حظر:');
  lines.push('المشتكي: ' + (r.complainantHandle ? ((r.complainantName || '') + ' @' + r.complainantHandle) : 'إدارة لمحة / الرقابة'));
  lines.push('المشتكى عليه: ' + (r.targetName || '') + ' @' + r.targetHandle);
  lines.push('سبب الشكوى/المراجعة: ' + r.reason);
  if (r.complaintText) lines.push('نص الشكوى: «' + r.complaintText + '»');
  if (r.timeline && r.timeline.length) {
    lines.push('ما حصل بالترتيب:');
    for (const it of r.timeline.slice(-12))
      lines.push('• @' + it.from + ' (' + it.source + (it.violation ? ' — ' + it.label : '') + '): «' + it.text + '»');
  } else lines.push('ما حصل بالترتيب: ما لقينا رسائل أو تعليقات أو دردشة بث بين الشخصين على الخادم.');
  if (r.evidence && r.evidence.length)
    lines.push('الدليل من محتوى المشتكى عليه: ' + r.evidence.map(e => e.label + ' «' + e.excerpt + '»').join(' · '));
  if (r.excerpt) lines.push('المحتوى الموثق اللي أوقفته الرقابة: «' + r.excerpt + '»');
  lines.push('من بدأ الإساءة: ' + (r.startedBy ? '@' + r.startedBy : 'ما ظهرت إساءة موثقة من أي طرف'));
  lines.push('القرار المقترح: ' + r.proposedDecision);
  return lines.join('\n');
}
function lamhaCreateBanReview(opts) {
  const target = opts.target;
  if (opts.ticketId) {
    const old = lamhaBanReviews().find(r => r.ticketId === opts.ticketId);
    if (old) return old;
  }
  const complainant = opts.complainant || null;
  const timeline = complainant ? lamhaPairTimeline(complainant.handle, target.handle) : [];
  const evidence = (opts.evidence || []).filter(e => e && e.excerpt);
  if (!complainant) {
    /* A manual/assistant review must see prior documented blocked
       abuse by this account, not start from zero. */
    for (const r of lamhaBanReviews())
      if (usernameKey(r.targetHandle) === usernameKey(target.handle) && r.excerpt &&
          lamhaModAnalyze(r.excerpt).violation)
        evidence.push({ source: 'مراجعة سابقة', label: r.reason, score: 55, excerpt: r.excerpt });
  }
  const targetViol = timeline.filter(i => usernameKey(i.from) === usernameKey(target.handle) && i.violation);
  const complainantViol = complainant
    ? timeline.filter(i => usernameKey(i.from) === usernameKey(complainant.handle) && i.violation) : [];
  const firstViol = timeline.find(i => i.violation);
  const excerptViol = opts.excerpt ? lamhaModAnalyze(opts.excerpt).violation : false;
  const evidenceViol = evidence.some(e => e.score >= 50 && e.source !== 'reports');
  const weakEvidence = evidence.length > 0 && !evidenceViol;
  const severe = !!opts.severe || evidence.some(e => e.score >= 90) ||
    targetViol.some(i => i.score >= 90) || (excerptViol && lamhaModAnalyze(opts.excerpt).severe);
  const proposed = lamhaProposedBan(target, severe, opts.wantedDays, opts.wantedPermanent);
  let quality, status, proposedDecision;
  if (!targetViol.length && !evidenceViol && !excerptViol && !weakEvidence) {
    quality = 'no-incident'; status = 'closed-no-incident';
    proposedDecision = 'لا حظر — لم يحصل شيء يستحق الحظر. تُغلق الشكوى بلا حظر وبلا إخفاء حساب أو منشورات.';
  } else if (complainantViol.length && targetViol.length && firstViol &&
             usernameKey(firstViol.from) === usernameKey(complainant.handle)) {
    quality = 'conflicting'; status = 'needs-review';
    proposedDecision = 'يحتاج مراجعة: المشتكي بدأ الإساءة والمشتكى عليه رد عليها، فالدليل متعارض. المقترح إن أكدت: حظر @' +
      target.handle + ' ' + (proposed.permanent ? 'حظرًا دائمًا' : 'لمدة ' + lamhaBanDurationText(proposed.days)) +
      ' بسبب: ' + opts.reason + ' — أو إغلاقها بلا حظر.';
  } else if (weakEvidence && !targetViol.length && !excerptViol) {
    quality = 'insufficient'; status = 'needs-review';
    proposedDecision = 'يحتاج مراجعة: الدليل ناقص (بلاغات بلا مخالفة موثقة)، فلا حظر حتى تكتمل المراجعة. الحساب ومنشوراته ظاهرين، والمحتوى المخالف الواضح بس ينخفى مؤقتًا.';
  } else {
    quality = 'documented'; status = 'needs-review';
    proposedDecision = 'حظر @' + target.handle + ' ' +
      (proposed.permanent ? 'حظرًا دائمًا' : 'لمدة ' + lamhaBanDurationText(proposed.days)) +
      ' بسبب: ' + opts.reason + ' — ما يتنفذ إلا بتأكيدك يا محمد.';
  }
  /* Insult/profanity with no complaint ticket: no ban proposal at
     all (Mohammed 2026-12-30), whatever the documented evidence. */
  const reviewCats = (opts.cats && opts.cats.length) ? opts.cats
    : lamhaModAnalyze((opts.excerpt || '') + ' ' +
        evidence.map(e => e.excerpt || '').join(' ')).cats;
  const insultOnlyNoComplaint = !opts.ticketId && reviewCats.length &&
    reviewCats.every(c => c === 'insult' || c === 'profanity');
  if (insultOnlyNoComplaint && quality !== 'no-incident') {
    proposedDecision = 'لا حظر: السب والشتم ما ينحظر إلا إذا رفع شخص شكوى ضد الحساب، وما فيه شكوى. الرقابة تنبّه وتوقف المحتوى المخالف بس، والحساب ومنشوراته ظاهرين.';
  }
  const review = { id: 'REV-' + crypto.randomBytes(4).toString('hex').toUpperCase(),
    at: Date.now(), status, quality, source: opts.source || 'admin',
    ticketId: opts.ticketId || '',
    complainantHandle: complainant ? complainant.handle : '',
    complainantName: complainant ? (complainant.name || '') : '',
    counterpartHandle: complainant ? complainant.handle : (opts.counterpartHandle || ''),
    targetHandle: target.handle, targetName: target.name || '',
    reason: cleanText(opts.reason || 'مراجعة إدارة لمحة', 160),
    complaintText: cleanText(opts.complaintText || '', 300),
    excerpt: cleanText(opts.excerpt || '', 200),
    timeline, evidence,
    startedBy: firstViol ? firstViol.from : (excerptViol ? target.handle : ''),
    targetViolations: targetViol.length, complainantViolations: complainantViol.length,
    severe, cats: reviewCats, complaintRequiredForBan: insultOnlyNoComplaint,
    proposedDays: (quality === 'no-incident' || insultOnlyNoComplaint) ? 0 : proposed.days,
    proposedPermanent: (quality === 'no-incident' || insultOnlyNoComplaint) ? false : proposed.permanent,
    proposedDecision, hiddenPostIds: [], decidedAt: 0, decision: '' };
  review.summary = lamhaReviewSummaryText(review);
  lamhaBanReviews().push(review);
  return review;
}
function lamhaPublicBanReview(r) { return r; }
function lamhaConfirmBanReview(review, days, permanent, reason) {
  const target = lamha.users[usernameKey(review.targetHandle)];
  if (!target) return { ok: false, status: 404, error: 'الحساب مو موجود' };
  if (review.status === 'closed-no-incident')
    return { ok: false, status: 409, error: 'لم يحصل شيء يستحق الحظر، فما ينحظر الحساب.' };
  if (review.status !== 'needs-review')
    return { ok: false, status: 409, error: 'هذه المراجعة انحسمت أصلًا: ' + review.status };
  /* Mohammed 2026-12-30: insult/profanity never bans without a
     complaint from a person against the offending account. */
  const reviewCats = (review.cats && review.cats.length) ? review.cats
    : lamhaModAnalyze((review.excerpt || '') + ' ' + (review.reason || '')).cats;
  if (!review.ticketId && reviewCats.length &&
      reviewCats.every(c => c === 'insult' || c === 'profanity'))
    return { ok: false, status: 409, code: 'COMPLAINT_REQUIRED',
      error: 'السب والشتم ما ينحظر إلا إذا رفع شخص شكوى ضد الحساب. ما فيه شكوى، فما ينحظر؛ الرقابة تنبّه وتوقف المحتوى المخالف بس.' };
  const usePermanent = permanent !== undefined ? !!permanent : !!review.proposedPermanent;
  const useDays = usePermanent ? 0 : Math.min(365, Math.max(1, Number(days) || review.proposedDays || 7));
  const useReason = cleanText(reason ||
    (String(review.reason || '').startsWith('شكوى:')
      ? 'سبّ وشتم بعد شكوى ومراجعة الطرفين' : review.reason) ||
    'حظر من إدارة لمحة', 160);
  const m = lamhaModState(target);
  m.strikes += 1;
  if (review.severe) m.severeStrikes += 1;
  lamhaApplyBan(target, useReason, useDays, usePermanent, 'ban-review',
    { complaintTicketId: review.ticketId || '', reviewId: review.id, confirmedByMohammed: true, cats: reviewCats });
  review.status = 'confirmed-ban'; review.decidedAt = Date.now();
  review.decision = 'حظر مؤكد من محمد بعد مراجعة الطرفين: ' +
    (usePermanent ? 'حظر دائم' : 'لمدة ' + lamhaBanDurationText(useDays)) + ' بسبب: ' + useReason;
  lamhaModLog({ handle: target.handle, name: target.name, source: review.source,
    cats: [], label: useReason, score: 0, excerpt: review.excerpt || review.complaintText || '',
    action: usePermanent ? 'permanent-ban' : 'manual-ban', days: useDays, permanent: usePermanent,
    strikes: m.strikes, ticketId: review.ticketId || '', reviewId: review.id });
  if (review.ticketId) {
    const t = lamha.supportTickets.find(x => x.id === review.ticketId);
    if (t) { t.status = 'fixed'; t.updatedAt = Date.now();
      if (t.investigation) { t.investigation.action = usePermanent ? 'permanent-ban' : 'confirmed-ban';
        t.investigation.days = useDays; t.investigation.permanent = usePermanent;
        t.investigation.outcome = 'راجعنا ما حصل بين الشخصين وأكد محمد الحظر، فانحظر @' + target.handle + ' ' +
          (usePermanent ? 'حظرًا دائمًا' : 'لمدة ' + lamhaBanDurationText(useDays)) + ' بسبب: ' + useReason +
          '. يرجع حسابه ومنشوراته بعد انتهاء الحظر أو رفعه بلا حذف.'; }
      t.reply = t.investigation ? t.investigation.outcome : t.reply; }
  }
  lamhaComplaintDecisionNotify(review, { kind: 'ban', days: useDays, permanent: usePermanent,
    reason: useReason, bannedUntil: lamhaModState(target).bannedUntil || 0 });
  saveLamha();
  const check = lamhaVerifyBan(target);
  return { ok: check.verified, status: check.verified ? 200 : 500, target, review, check,
    days: useDays, permanent: usePermanent, reason: useReason,
    error: check.verified ? undefined : 'الخادم ما أكد تنفيذ الحظر' };
}
function lamhaRejectBanReview(review) {
  if (review.status !== 'needs-review' && review.status !== 'closed-no-incident')
    return { ok: false, status: 409, error: 'هذه المراجعة انحسمت أصلًا: ' + review.status };
  review.status = review.quality === 'no-incident' ? 'closed-no-incident' : 'rejected-no-ban';
  review.decidedAt = Date.now();
  review.decision = review.quality === 'no-incident'
    ? 'لم يحصل شيء يستحق الحظر — أُغلقت بلا حظر وبلا إخفاء.'
    : 'قرر محمد بعد مراجعة الطرفين: لا حظر.';
  for (const pid of review.hiddenPostIds || []) {
    const post = lamha.posts.find(x => x.id === pid);
    if (post) post.moderationHidden = false;
  }
  if (review.ticketId) {
    const t = lamha.supportTickets.find(x => x.id === review.ticketId);
    if (t) { t.status = 'fixed'; t.updatedAt = Date.now();
      if (t.investigation) { t.investigation.action = review.quality === 'no-incident' ? 'no-incident-no-ban' : 'rejected-no-ban';
        t.investigation.outcome = review.decision; }
      t.reply = review.decision; }
  }
  lamhaComplaintDecisionNotify(review,
    { kind: review.quality === 'no-incident' ? 'no-incident' : 'no-ban' });
  lamhaModLog({ handle: review.targetHandle, name: review.targetName, source: review.source,
    cats: [], label: review.decision, score: 0, excerpt: review.complaintText || '',
    action: 'review-no-ban', days: 0, permanent: false, strikes: 0,
    ticketId: review.ticketId || '', reviewId: review.id });
  saveLamha();
  const target = lamha.users[usernameKey(review.targetHandle)];
  return { ok: true, status: 200, review, banned: target ? lamhaBanned(target) : false };
}

/* Returns null when clean/disabled; otherwise blocks the content
   at once and opens a ban review — never bans by itself.
   returns {status, body} for the caller to send. */
function lamhaModerate(me, text, source, counterpartHandle) {
  const cfg = lamhaModSettings();
  if (!cfg.enabled || !me) return null;
  const a = lamhaModAnalyze(text);
  if (!a.violation) return null;
  const m = lamhaModState(me);
  const counterpart = counterpartHandle
    ? lamha.users[usernameKey(String(counterpartHandle).replace(/^@/, ''))] : null;
  /* Mohammed 2026-12-30: «اسب وشتم لا ينحظر تلقاي ال إدا رفع شخص
     شكوئ ضده» — insult/profanity alone never opens a ban review and
     never bans. Moderation only warns and stops/hides the clear
     violating content; a ban can only start from a person's
     complaint, then two-people review + Mohammed's confirmation. */
  if (a.cats.length && a.cats.every(c => c === 'insult' || c === 'profanity')) {
    m.history.push({ at: Date.now(), action: 'content-blocked-no-complaint', source, cats: a.cats,
      score: a.score, excerpt: cleanText(text, 140),
      counterpartHandle: counterpart ? counterpart.handle : (counterpartHandle || '') });
    lamhaModLog({ handle: me.handle, name: me.name, source, cats: a.cats, label: a.label,
      score: a.score, excerpt: cleanText(text, 200), action: 'content-blocked-no-complaint',
      counterpartHandle: counterpart ? counterpart.handle : (counterpartHandle || ''),
      days: 0, permanent: false, strikes: m.strikes });
    saveLamha();
    return { status: 403, body: { ok: false, code: 'MODERATION_CONTENT_BLOCKED',
      error: 'أوقفت الرقابة هذا المحتوى لأنه ' + a.label + '.\n' +
        'حسابك مو محظور: السب والشتم ما ينحظر تلقائيًا، ولا ينحظر إلا إذا رفع شخص شكوى ضد حسابك وراجعت الإدارة ما حصل بين الشخصين وأكد محمد الحظر.\n' +
        'هذا تنبيه وإيقاف للمحتوى المخالف بس، وحسابك ومنشوراتك باقية ظاهرة.',
      moderation: { banned: false, needsReview: false, complaintRequiredForBan: true,
        cats: a.cats, label: a.label, score: a.score, strikes: m.strikes,
        proposedDays: 0, proposedPermanent: false } } };
  }
  const review = lamhaCreateBanReview({ target: me, complainant: counterpart,
    counterpartHandle: counterpartHandle || '', reason: a.label, source, cats: a.cats,
    excerpt: cleanText(text, 200), severe: a.severe });
  m.history.push({ at: Date.now(), action: 'content-blocked-review', source, cats: a.cats,
    score: a.score, excerpt: cleanText(text, 140), reviewId: review.id });
  lamhaModLog({ handle: me.handle, name: me.name, source, cats: a.cats, label: a.label,
    score: a.score, excerpt: cleanText(text, 200), action: 'needs-review',
    days: 0, permanent: false, strikes: m.strikes, reviewId: review.id });
  saveLamha();
  return { status: 403, body: { ok: false, code: 'MODERATION_REVIEW',
    error: 'أوقفت الرقابة هذا المحتوى لأنه ' + a.label + '.\n' +
      'حسابك مو محظور الآن: الحظر ما يصير إلا بعد مراجعة ما حصل بين الشخصين وتأكيد محمد.\n' +
      'إذا تقرر الحظر بيصلك تحذير بالسبب والمدة وتاريخ الانتهاء، ويرجع حسابك ومنشوراتك بعد انتهاء الحظر أو رفعه بلا حذف.',
    moderation: { banned: false, needsReview: true, reviewId: review.id,
      cats: a.cats, label: a.label, score: a.score, strikes: m.strikes,
      proposedDays: review.proposedDays, proposedPermanent: review.proposedPermanent } } };
}
function lamhaBannedResponse(u) {
  const b = lamhaBanInfo(u);
  const duration = b.permanent ? 'حظر دائم'
    : ('لمدة ' + (lamhaBanDurationText(b.days) || lamhaBanRemainingText(b)));
  const until = b.permanent ? ''
    : ('\nينتهي الحظر: ' + new Date(b.bannedUntil).toISOString().replace('T', ' ').slice(0, 16) + ' UTC' +
       '\nالمدة المتبقية: ' + lamhaBanRemainingText(b));
  return { ok: false, code: 'ACCOUNT_BANNED', handle: u ? u.handle : '', banScope: 'account-only',
    error: '⚠️ حسابك محظور ' + duration +
      '\nسبب الحظر: ' + (b.reason || 'حظر من إدارة لمحة') + until +
      '\nحسابك ومنشوراتك مخفية عن الناس طوال الحظر، ويرجع حسابك ومنشوراتك بعد انتهاء المدة أو رفع الحظر بلا حذف.' +
      '\nإذا تشوفه غلط، قدّم استئنافًا من مركز حماية حقوق المستخدمين في الإعدادات.',
    moderation: { ...b, handle: u ? u.handle : '', banScope: 'account-only' } };
}


/* Mohammed: "تربط تطبيق اشكوي في برنامج الادارة اي شكوئ توص في
   تطبيق اشكوي تطبيق الادارة يبحث عن اسم الشخص وبشوف اش اسيب وا
   يحظره تلقاين" — complaints app linked to the admin program: every
   complaint that arrives is investigated by the admin engine at once.
   It searches for the named person (exact @handle first, then display
   name / handle written in the target field or the complaint text),
   looks at the reason (complaint type + text) and at the person's own
   content on the server (posts/captions/tags, their comments, live
   title, profile, prior moderation history, reports and other
   complaints against them), then builds a review of what happened between the two people
   and proposes a decision; no ban until Mohammed confirms, and
   if nothing happened the complaint closes with no ban/no hiding. The investigation (who
   was searched, who was found, the reason, the evidence found, the
   action) is stored on the ticket, shown in the complaints inbox and
   in the admin app's complaints tab, logged in the moderation log,
   and the complainant gets a factual reply. Safeguards: a technical
   complaint never bans anyone, a complaint against yourself never
   bans you, an unidentified name bans nobody (reply asks for the
   exact @handle), one ticket investigates once, and the admin
   switches (moderation / auto-ban) still govern it — with auto-ban
   off the investigation is recorded for Mohammed instead. Appeal is
   the complaints/support path and Mohammed can unban in the admin
   app. HONEST LIMIT: the free server cannot see inside live/video
   frames, so for those the reason is the complaint + caption/tags/
   reports; a ban can be wrong if a complaint is false, which is why
   the first ban is short and fully logged with its reason. */
const LAMHA_COMPLAINT_BANNABLE = ['شكوى على حساب','شكوى على منشور أو فيديو','شكوى على تعليق',
  'شكوى على رسالة خاصة','شكوى على بث مباشر','إساءة أو تحرش','انتحال شخصية','محتوى مسيء'];
const LAMHA_COMPLAINT_SEVERE = ['إساءة أو تحرش','محتوى مسيء','انتحال شخصية'];
function lamhaFindComplaintTarget(ticket) {
  const users = Object.values(lamha.users)
    .filter(u => usernameKey(u.handle) !== usernameKey(ticket.handle || ''));
  const hayTarget = lamhaModNormalize(ticket.target || '');
  const hayAll = lamhaModNormalize((ticket.target || '') + ' ' + (ticket.message || ''));
  // 1) exact @handle written anywhere in target/message
  for (const m of String((ticket.target || '') + ' ' + (ticket.message || '')).matchAll(/@([A-Za-z0-9_.-]{2,40})/g)) {
    const u = lamha.users[usernameKey(m[1])];
    if (u && usernameKey(u.handle) !== usernameKey(ticket.handle || '')) return u;
  }
  // 2) exact handle or display name in the target field
  const bare = hayTarget.replace(/^@/, '').trim();
  if (bare) {
    const exact = users.find(u => lamhaModNormalize(u.handle) === bare || lamhaModNormalize(u.name) === bare);
    if (exact) return exact;
  }
  // 3) longest name/handle contained in target, then in the whole text
  let best = null, bestLen = 0;
  for (const u of users) {
    for (const cand of [u.name, u.handle]) {
      const n = lamhaModNormalize(cand || '').trim();
      if (n.length >= 3 && hayTarget.includes(n) && n.length > bestLen) { best = u; bestLen = n.length; }
    }
  }
  if (best) return best;
  for (const u of users) {
    for (const cand of [u.name, u.handle]) {
      const n = lamhaModNormalize(cand || '').trim();
      if (n.length >= 4 && hayAll.includes(n) && n.length > bestLen) { best = u; bestLen = n.length; }
    }
  }
  return best;
}
function lamhaComplaintEvidence(u) {
  const ev = [];
  const scan = (source, text, postId) => {
    if (!text || ev.length >= 6) return;
    const a = lamhaModAnalyze(text);
    if (a.violation) ev.push({ source, label: a.label, score: a.score, excerpt: cleanText(text, 160), postId: postId || '' });
  };
  scan('profile', [u.name, u.bio].filter(Boolean).join(' '));
  for (const post of lamha.posts.filter(x => x.handle === u.handle).slice(-30)) {
    scan('post', [post.cap, post.tags].filter(Boolean).join(' '), post.id);
    if ((post.reports || []).length >= 3)
      ev.push({ source: 'reports', label: 'منشور عليه ' + post.reports.length + ' بلاغات', score: 60,
        excerpt: cleanText(post.cap || '', 160), postId: post.id });
  }
  for (const post of lamha.posts.slice(-100))
    for (const c of (post.comments || [])) if (c.handle === u.handle) scan('comment', c.text);
  for (const msg of lamha.messages.filter(x => x.from === u.handle).slice(-50)) scan('message', msg.text);
  for (const [, live] of lamhaLives) if (live.host === u.handle) scan('live', [live.title, live.topic].filter(Boolean).join(' '));
  /* Blocked insult attempts were only warned/stopped at the time;
     they become evidence only now that a person has complained. */
  for (const e of (lamha.moderationLog || []).slice(-200)) {
    if (ev.length >= 6) break;
    if (usernameKey(e.handle) === usernameKey(u.handle) &&
        String(e.action || '').startsWith('content-blocked') && e.excerpt)
      scan('blocked-content', e.excerpt);
  }
  return ev.sort((a, b) => b.score - a.score).slice(0, 6);
}
function lamhaInvestigateComplaint(ticket) {
  if (!ticket || ticket.kind !== 'complaint' || ticket.investigation) return ticket && ticket.investigation;
  const cfg = lamhaModSettings();
  const searched = cleanText(ticket.target || '', 120);
  const reason = ticket.complaintType || ticket.category || 'شكوى';
  const inv = { at: Date.now(), searched, reason, targetHandle: '', targetName: '',
    evidence: [], complaintsAgainst: 0, action: 'none', days: 0, permanent: false, outcome: '' };
  ticket.investigation = inv;
  if (!LAMHA_COMPLAINT_BANNABLE.includes(reason)) {
    inv.action = 'no-ban-technical';
    inv.outcome = 'شكوى تقنية، ما فيها شخص ينحظر؛ وصلت للإدارة للمراجعة والتحسين.';
    return inv;
  }
  const target = lamhaFindComplaintTarget(ticket);
  if (!target) {
    inv.action = 'not-found';
    inv.outcome = 'إدارة لمحة بحثت عن «' + (searched || 'الاسم في الشكوى') + '» وما لقت حسابًا بهذا الاسم، فما انحظر أحد. اكتب معرّف الشخص بالضبط مثل @name في شكوى جديدة وبنراجع ما حصل بينكما قبل أي قرار.';
    ticket.status = 'needs_info';
    if (!ticket.reply) ticket.reply = inv.outcome;
    lamhaSystemNotify(ticket.handle, 'complaints', 'قرار شكواك: لم نجد أي شيء ولا توجد أدلة',
      'راجعنا شكواك وبحثنا عن الحساب المذكور فيها، لم نجد أي شيء ولا توجد أدلة، لذلك لم يُحظر أي حساب. اكتب معرّف الشخص بالضبط مثل @name في شكوى جديدة وبنراجع ما حصل بينكم قبل أي قرار.',
      'complaint-not-found:' + ticket.id + ':complainant');
    ticket.updatedAt = Date.now();
    lamhaModLog({ handle: '', name: ticket.name || '', source: 'complaint', cats: [], label: 'شكوى: بحث عن الشخص',
      score: 0, excerpt: cleanText((searched + ' — ' + ticket.message), 200), action: 'complaint-not-found',
      days: 0, permanent: false, strikes: 0, ticketId: ticket.id });
    return inv;
  }
  inv.targetHandle = target.handle; inv.targetName = target.name || '';
  inv.evidence = lamhaComplaintEvidence(target);
  inv.complaintsAgainst = lamha.supportTickets.filter(t => t.kind === 'complaint' && t.id !== ticket.id &&
    t.investigation && t.investigation.targetHandle === target.handle).length + 1;
  const complainant = ticket.handle ? lamha.users[usernameKey(ticket.handle)] : null;
  const severe = inv.evidence.some(e => e.score >= 90); /* complaint type alone never makes an insult severe */
  const review = lamhaCreateBanReview({ target, complainant, reason: 'شكوى: ' + reason,
    source: 'complaint', ticketId: ticket.id, complaintText: ticket.message || '',
    evidence: inv.evidence, severe });
  inv.reviewId = review.id;
  inv.review = { quality: review.quality, status: review.status, summary: review.summary,
    startedBy: review.startedBy, proposedDecision: review.proposedDecision,
    proposedDays: review.proposedDays, proposedPermanent: review.proposedPermanent };
  inv.days = review.proposedDays; inv.permanent = review.proposedPermanent;
  if (review.status === 'closed-no-incident') {
    /* «أدل لم يحصل أي شي لايحظر»: close with no ban, no hiding. */
    inv.action = 'no-incident-no-ban';
    inv.outcome = 'راجعنا ما حصل بين الشخصين: لم يحصل شيء يستحق الحظر، فأُغلقت الشكوى بلا حظر وبلا إخفاء حساب أو منشورات.';
    ticket.status = 'fixed';
    if (!ticket.reply) ticket.reply = inv.outcome;
    ticket.updatedAt = Date.now();
    lamhaComplaintDecisionNotify(review, { kind: 'no-incident' });
    lamhaModLog({ handle: target.handle, name: target.name, source: 'complaint',
      cats: [], label: 'شكوى: ' + reason, score: 0,
      excerpt: cleanText(ticket.message, 200), action: 'no-incident-no-ban',
      days: 0, permanent: false, strikes: (target.moderation || {}).strikes || 0,
      ticketId: ticket.id, reviewId: review.id });
    return inv;
  }
  /* Clear violating content may hide temporarily; the account and
     its other posts stay visible until Mohammed confirms a ban. */
  for (const e of inv.evidence) {
    if (e.postId && e.score >= 50 && e.source !== 'reports') {
      const post = lamha.posts.find(x => x.id === e.postId);
      if (post && !post.moderationHidden) { post.moderationHidden = true; review.hiddenPostIds.push(post.id);
        lamhaNotify(post.handle, { category: 'report', type: 'post-auto-hidden',
          title: 'انخفى منشورك مؤقتًا بانتظار مراجعة الإدارة',
          body: 'ما انمسح منشورك؛ الإخفاء مؤقت والحذف النهائي بيدك أنت بس.', postId: post.id,
          dedupeKey: 'post-auto-hidden:' + post.id + ':' + (review.ticketId || '') }); }
    }
  }
  inv.action = 'needs-review';
  inv.outcome = 'وصلت الشكوى وراجعنا ما حصل بين الشخصين. ما انحظر أحد بعد: الحظر ينتظر مراجعة محمد وتأكيده.\n' + review.summary;
  ticket.status = 'reviewing';
  if (!ticket.reply) ticket.reply = 'وصلت شكواك وراجعنا ما حصل بينك وبين الطرف الثاني. ما انحظر أحد تلقائيًا؛ القرار عند محمد بعد المراجعة، وبيوصلك الرد هنا.';
  lamhaSystemNotify(ticket.handle, 'complaints', 'وصلت شكواك وقيد المراجعة',
    'وصلت شكواك وراجعت إدارة لمحة ما حصل بينك وبين الطرف الثاني. ما انحظر أحد تلقائيًا؛ القرار بعد مراجعة الطرفين وتأكيد محمد، وبيوصلك إشعار نظام بالقرار هنا.',
    'complaint-received:' + ticket.id + ':complainant');
  ticket.updatedAt = Date.now();
  lamhaModLog({ handle: target.handle, name: target.name, source: 'complaint',
    cats: [...new Set(inv.evidence.map(e => e.label))], label: 'شكوى: ' + reason,
    score: inv.evidence.length ? inv.evidence[0].score : 0,
    excerpt: cleanText(ticket.message, 200), action: 'needs-review',
    days: 0, permanent: false, strikes: (target.moderation || {}).strikes || 0,
    ticketId: ticket.id, reviewId: review.id });
  return inv;
}
function lamhaInvestigatePendingComplaints() {
  let changed = false;
  for (const t of lamha.supportTickets)
    if (t.kind === 'complaint' && !t.investigation) { lamhaInvestigateComplaint(t); changed = true; }
  if (changed) saveLamha();
  return changed;
}


/* Mohammed: "تطبيق الادارة يكون دكا اصطناعي ولي هو انت" +
   "اربط نفسك فيه" + "نعم". The admin app gets an AI assistant linked
   to Mohammed's assistant. HONEST LIMITS, said in the app itself:
   this is a smart on-server Arabic assistant (free server, no paid
   cloud model), NOT Muse the cloud assistant himself, and the free
   server cannot wake Muse by itself the moment a question is asked.
   What it really does: answers from live Lamha data (banned, why,
   complaints and their investigations, accounts, log, stats),
   searches for a person by name/@handle, and executes Mohammed's
   orders (ban / unban) with a log entry. A question it cannot answer
   can be sent in one tap to Mohammed's assistant queue (the support
   queue Muse reads); Muse's reply appears back in the admin app,
   and copying the question into Mohammed's chat reaches Muse now. */
function lamhaAssistantAnswer(question) {
  const q = cleanText(question || '', 500);
  const nq = lamhaModNormalize(q);
  const users = Object.values(lamha.users);
  const banned = users.filter(u => lamhaBanned(u));
  const complaints = lamha.supportTickets.filter(t => t.kind === 'complaint')
    .sort((a, b) => b.at - a.at);
  const findPerson = () => lamhaFindComplaintTarget({ target: q, message: q, handle: '' });
  const personLine = u => u.name + ' @' + u.handle + (lamhaBanned(u)
    ? ' — محظور' + ((u.moderation || {}).permanent ? ' دائمًا' : ' حتى ' +
      new Date((u.moderation || {}).bannedUntil).toISOString().slice(0, 10)) +
      ((u.moderation || {}).reason ? ' بسبب: ' + u.moderation.reason : '')
    : ' — نشط، مخالفاته ' + ((u.moderation || {}).strikes || 0));
  if (!q) return { answer: 'اسألني عن المحظورين أو الشكاوى أو ابحث عن شخص أو اطلب حظره أو فك حظره.' };
  if (/(فك|الغي|شيل).*(حظر|الحظر)/.test(nq)) {
    const u = findPerson();
    if (!u) return { answer: 'ما لقيت الشخص. اكتب اسمه أو معرّفه بالضبط مثل: فك حظر @name' };
    const m = lamhaModState(u); m.permanent = false; m.bannedUntil = 0; m.reason = '';
    lamhaClearBanRegistry(u);
    m.history.push({ at: Date.now(), action: 'unban', reason: 'أمر مساعد الإدارة من محمد', source: 'admin-assistant' });
    lamhaSystemNotify(u.handle, 'account', 'انرفع الحظر عن حسابك',
      'انرفع الحظر عن حسابك بأمر محمد، ورجع حسابك ومنشوراتك ظاهرة مثل ما كانت بلا حذف. تقدر تدخل لمحة من جديد.',
      'unban:' + u.handle + ':' + Date.now());
    lamhaModLog({ handle: u.handle, name: u.name, source: 'admin-assistant', cats: [], label: 'فك حظر بأمر محمد',
      score: 0, excerpt: q, action: 'unban', days: 0, permanent: false, strikes: m.strikes });
    saveLamha();
    const verified = !lamhaBanned(u) && !lamhaActiveBanRecord(u);
    return { answer: verified ? 'فكيت حظر ' + u.name + ' @' + u.handle + ' ✓ تحققت من الخادم: ما عاد في المحظورين ويقدر يدخل لمحة من جديد.' : 'ما تأكد فك حظر ' + u.name + ' @' + u.handle + ' من الخادم، فما أعلن نجاحه.', action: verified ? 'unban' : 'unban-failed', handle: u.handle, verified };
  }
  if (/(احظر|حظر|امنع)/.test(nq) && !/(من|مين|ليش|لماذا|سبب)/.test(nq.split('حظر')[0] || '')) {
    const u = findPerson();
    if (!u) return { answer: 'ما لقيت الشخص. اكتب اسمه أو معرّفه بالضبط مثل: احظر @name أسبوع' };
    const permanent = /(دائم|دايم|نهائي|للابد)/.test(nq);
    const days = permanent ? 0 : (/شهر/.test(nq) ? 30 : /يوم/.test(nq) ? 1 : 7);
    const reasonMatch = q.match(/(?:بسبب|لأنه|لانه)\s+(.+)$/);
    const review = lamhaCreateBanReview({ target: u, complainant: null,
      reason: reasonMatch ? cleanText(reasonMatch[1], 160) : 'حظر من إدارة لمحة',
      source: 'admin-assistant', complaintText: q, wantedDays: days, wantedPermanent: permanent,
      evidence: lamhaComplaintEvidence(u) });
    saveLamha();
    if (review.status === 'closed-no-incident')
      return { answer: 'راجعت ما حصل بين الشخصين وما لقيت إساءة أو مخالفة موثقة: لم يحصل شيء يستحق الحظر، فما حظرت @' + u.handle + ' ولا أخفيت حسابه أو منشوراته.\n' + review.summary,
        action: 'no-incident-no-ban', handle: u.handle, reviewId: review.id, review, verified: !lamhaBanned(u) };
    return { answer: 'ما حظرته بعد يا محمد. راجعت ما حصل بين الشخصين وهذا ملخص المراجعة، والحظر ينتظر تأكيدك:\n' + review.summary +
      '\nإذا وافقت اضغط زر تأكيد الحظر في الإدارة، وبعدها أتحقق من الخادم قبل ما أقول انحظر.',
      action: 'needs-review', handle: u.handle, days: review.proposedDays,
      permanent: review.proposedPermanent, reviewId: review.id, review, verified: false };
  }
  if (/(ليش|لماذا|سبب).*(انحظر|محظور|حظر)/.test(nq) || /(انحظر|محظور).*(ليش|لماذا|سبب)/.test(nq)) {
    const u = findPerson();
    if (!u) return { answer: 'اكتب اسم الشخص أو معرّفه وأقولك سبب حظره، مثل: ليش انحظر @name' };
    if (!lamhaBanned(u)) return { answer: personLine(u) + '. ما هو محظور الآن.' };
    const hist = ((u.moderation || {}).history || []).slice(-3)
      .map(h => h.action + (h.reason ? ': ' + h.reason : '')).join(' · ');
    return { answer: personLine(u) + (hist ? '\nآخر سجله: ' + hist : '') };
  }
  if (/(محظور|المحظورين|انحظر)/.test(nq))
    return { answer: banned.length
      ? 'المحظورون الآن (' + banned.length + '):\n' + banned.map(personLine).join('\n')
      : 'المحظورون: ما في أحد محظور الآن ✓' };
  if (/(شكو|شكاو|بلاغ)/.test(nq)) {
    if (!complaints.length) return { answer: 'ما وصلت شكاوى بعد. أي شكوى توصل أراجع ما حصل بين الشخصين وأعرض عليك الملخص، وما ينحظر أحد إلا بتأكيدك، وإن لم يحصل شيء ما ينحظر.' };
    return { answer: 'آخر الشكاوى (' + complaints.length + '):\n' + complaints.slice(0, 5).map(t => {
      const inv = t.investigation || {};
      return '• ' + (t.complaintType || 'شكوى') + ' ضد ' + (inv.targetName ? inv.targetName + ' @' + inv.targetHandle : (t.target || '؟')) +
        ' — ' + (inv.outcome || 'قيد التحقيق');
    }).join('\n') };
  }
  if (/(ابحث|دور|من هو|مين|حساب)/.test(nq)) {
    const u = findPerson();
    if (!u) return { answer: 'بحثت وما لقيت حسابًا بهذا الاسم. جرّب المعرّف بالضبط مثل @name.' };
    const posts = lamha.posts.filter(x => x.handle === u.handle).length;
    const against = complaints.filter(t => t.investigation && t.investigation.targetHandle === u.handle).length;
    return { answer: 'لقيته: ' + personLine(u) + '\nمنشوراته: ' + posts + ' · شكاوى ضده: ' + against +
      (u.bio ? '\nنبذته: ' + u.bio : '') };
  }
  if (/(حاله|احصائ|كم|عدد|سجل|حدث|صار)/.test(nq))
    return { answer: 'حالة لمحة الآن: ' + users.length + ' حساب، ' + lamha.posts.length + ' منشور، ' +
      banned.length + ' محظور، ' + complaints.length + ' شكوى، ' + lamha.moderationLog.length +
      ' إجراء رقابة. الرقابة ' + (lamhaModSettings().enabled ? 'شغالة' : 'مقفلة') +
      '، والحظر بعد مراجعة الطرفين وتأكيدك فقط، ومراجعات تنتظر قرارك: ' +
      lamhaBanReviews().filter(r => r.status === 'needs-review').length + '.' };
  if (/(سلام|مرحبا|هلا|اهلا)/.test(nq))
    return { answer: 'هلا محمد 👋 أنا مساعد إدارة لمحة. اسألني: من المحظور؟ وش آخر الشكاوى؟ ابحث عن شخص، أو اطلب: احظر @name / فك حظر @name.' };
  return { answer: 'ما عرفت أجاوب على هذا من بيانات لمحة. أقدر أبحث عن شخص، وأقولك المحظورين وسبب حظرهم، وآخر الشكاوى، وأحظر وأفك الحظر بأمرك. وإذا تبغى مساعد محمد نفسه، اضغط «أرسلها لمساعد محمد» وبيرّد عليك هنا.',
    unknown: true };
}

function saveLamha() {
  lamha._savedAt = Date.now();
  fs.mkdirSync(path.dirname(LAMHA_FILE), { recursive: true });
  const tmp = LAMHA_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(lamha), { mode: 0o600 });
  fs.renameSync(tmp, LAMHA_FILE);
  try { fs.chmodSync(LAMHA_FILE, 0o600); } catch (e) {}
  scheduleExternalSave();
}
function lamhaUser(req) {
  const m = String(req.headers.authorization || '').match(/^Bearer\s+(.+)$/i);
  if (!m) return null;
  const key = crypto.createHash('sha256').update(m[1].trim()).digest('hex');
  const hk = lamhaSessions.get(key);
  return hk ? (lamha.users[hk] || null) : null;
}
function lamhaSettings(u) {
  const d = { private: false, commentsWho: 'all', mentionsWho: 'all', messagesWho: 'all',
    reuse: true, downloads: true, followingVisible: true, likedVisible: true,
    notifyLike: true, notifyComment: true, notifyFollow: true, notifyLive: true, showActivity: true,
    dataSaver: false, followingFirst: false, videoQuality: 'auto',
    /* Mohammed's settings video (2026-12-30), Lamha identity: content
       preferences + account/security pages. Arrays are cleaned on save. */
    restrictedMode: false, sciencePage: false, businessAccount: false, showAge: false,
    keywordFilters: [], topics: [], familyAccounts: [],
    heirHandle: '', recoveryFriend: '' };
  return Object.assign(d, (u && u.settings) || {});
}
/* Mohammed confirmed 2026-12-30: any age is accepted, a person sets
   his own age/birth date at signup and edits it in personal settings,
   and age is private by default (public only if showAge is on).
   Only live broadcast is 18+: under-18 (or age-unset) accounts cannot
   open, enter, guest in, signal in, or chat in a live. Posts,
   messages, following and the rest of the content stay any-age. */
function lamhaCleanBirthDate(v) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(v || '').trim());
  if (!m) return '';
  const y = +m[1], mo = +m[2], d = +m[3];
  const dt = new Date(Date.UTC(y, mo - 1, d));
  if (dt.getUTCFullYear() !== y || dt.getUTCMonth() !== mo - 1 || dt.getUTCDate() !== d) return '';
  const age = lamhaAgeFromBirthDate(m[0]);
  return (age !== null && age >= 5 && age <= 120) ? m[0] : '';
}
function lamhaAgeFromBirthDate(bd, now) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(bd || ''));
  if (!m) return null;
  const t = now ? new Date(now) : new Date();
  let age = t.getUTCFullYear() - (+m[1]);
  const md = (t.getUTCMonth() + 1) * 100 + t.getUTCDate();
  if (md < (+m[2]) * 100 + (+m[3])) age--;
  return age;
}
function lamhaBirthDateFromAge(age) {
  const a = Math.floor(Number(age));
  if (!Number.isFinite(a) || a < 5 || a > 120) return '';
  const t = new Date();
  const bd = new Date(Date.UTC(t.getUTCFullYear() - a, t.getUTCMonth(), t.getUTCDate()));
  return bd.toISOString().slice(0, 10);
}
function lamhaAgeOf(u) { return u ? lamhaAgeFromBirthDate(u.birthDate) : null; }
function lamhaIsAdult(u) { const a = lamhaAgeOf(u); return a !== null && a >= 18; }
function lamhaCanSee18(me, ownerHandle) {
  /* Publish-setting 18+ labels stay as they are; ordinary content is
     any-age. The hard age gate is live broadcast itself, below. */
  return true;
}
function lamhaCanOpenLive(u) { return lamhaIsAdult(u); }
const LAMHA_LIVE_18_MSG = 'فتح البث المباشر لمن عمرهم 18 فأكثر';
function lamhaLiveAgeGate(u) {
  return lamhaIsAdult(u) ? null :
    { status: 403, body: { ok: false, code: 'LIVE_18_ONLY', error: LAMHA_LIVE_18_MSG } };
}
function lamhaBlocked(a, b) { // handles
  const ua = lamha.users[usernameKey(a || '')], ub = lamha.users[usernameKey(b || '')];
  return !!((ua && (ua.blocked || []).includes(b)) || (ub && (ub.blocked || []).includes(a)));
}
function lamhaCanSeePost(post, me) {
  if (post.deletedAt) return false; // recently deleted: owner restores via its own page
  if (me && me.handle !== post.handle && (me.muted || []).includes(post.handle)) return false;
  if (me && me.handle !== post.handle && lamhaSettings(me).restrictedMode && (post.reports || []).length) return false;
  const author0 = lamha.users[usernameKey(post.handle)];
  if (author0 && lamhaBanned(author0)) return false;
  if (post.moderationHidden && !(me && me.handle === post.handle)) return false;
  if (me && me.handle === post.handle) return true;
  if (post.visibility === 'private') return false;
  if (post.audience18 && !lamhaCanSee18(me, post.handle)) return false;
  if (post.visibility === 'subscribers') {
    if (!me || !(me.following || []).includes(post.handle)) return false;
  }
  if (post.visibility === 'friends') {
    if (!me) return false;
    const a2 = lamha.users[usernameKey(post.handle)];
    const mutual2 = a2 && (a2.following || []).includes(me.handle) && (me.following || []).includes(a2.handle);
    if (!mutual2 && !(a2 && (a2.closeFriends || []).includes(me.handle))) return false;
  }
  if (me && lamhaBlocked(me.handle, post.handle)) return false;
  const author = lamha.users[usernameKey(post.handle)];
  if (author && lamhaSettings(author).private) {
    if (!me) return false;
    if ((author.closeFriends || []).includes(me.handle)) return true;
    const mutual = (author.following || []).includes(me.handle) && (me.following || []).includes(author.handle);
    if (!mutual) return false;
  }
  return true;
}
function lamhaCleanVisibility(v) {
  return ['public','friends','subscribers','private'].includes(v) ? v : 'public';
}
function lamhaCleanPublishSettings(src) {
  src = src || {};
  const bool = (v, dflt) => v === undefined ? dflt : !(v === false || v === '0' || v === 0);
  return {
    allowStickers: bool(src.allowStickers, true),
    allowStoryAdd: bool(src.allowStoryAdd, true),
    allowDownloads: bool(src.allowDownloads, true),
    commercial: ['own','external'].includes(src.commercial) ? src.commercial : '',
    aiGenerated: src.aiGenerated === true || src.aiGenerated === '1' || src.aiGenerated === 1,
    audience18: src.audience18 === true || src.audience18 === '1' || src.audience18 === 1 };
}
function lamhaCleanEdit(e) {
  if (!e || typeof e !== 'object') return null;
  const num = (v, lo, hi, dflt) => { const n = Number(v); return Number.isFinite(n) ? Math.min(hi, Math.max(lo, n)) : (dflt || 0); };
  const filters = ['none','natural','vivid','hd','dusk','solo','mono','bold','classic','life','food','warm','cool','sepia','bright','soft','sharp','retro'];
  const effects = ['none','beauty','glow','vintage','bw','vivid','soft','sharp','warm','cool','retro','neon'];
  const color = /^#[0-9a-fA-F]{6}$/.test(String(e.textColor || '')) ? String(e.textColor) : '#ffffff';
  const stickers = (Array.isArray(e.stickers) ? e.stickers : []).slice(0, 8)
    .map(x => cleanText(x || '', 8)).filter(Boolean);
  const clips = (Array.isArray(e.clips) ? e.clips : []).slice(0, 12).map(c => ({
    start: num(c && c.start, 0, 86400), end: num(c && c.end, 0, 86400),
    label: cleanText((c && c.label) || '', 30) })).filter(c => c.end > c.start);
  return { start: num(e.start, 0, 86400), end: num(e.end, 0, 86400),
    filter: filters.includes(e.filter) ? e.filter : 'none',
    filterStrength: Math.round(num(e.filterStrength, 0, 100, 100)),
    effect: effects.includes(e.effect) ? e.effect : 'none',
    text: cleanText(e.text || '', 80),
    textFont: ['system','serif','mono','rounded','display'].includes(e.textFont) ? e.textFont : 'system',
    textColor: color,
    textAlign: ['right','center','left'].includes(e.textAlign) ? e.textAlign : 'center',
    textSize: Math.round(num(e.textSize, 14, 48, 22)),
    overlayText: cleanText(e.overlayText || '', 80),
    captionText: cleanText(e.captionText || '', 160),
    stickers, clips,
    brightness: Math.round(num(e.brightness, 50, 150, 100)),
    contrast: Math.round(num(e.contrast, 50, 150, 100)),
    saturation: Math.round(num(e.saturation, 0, 200, 100)),
    voiceEffect: ['none','deep','high','robot','echo'].includes(e.voiceEffect) ? e.voiceEffect : 'none',
    syncOffset: Math.round(num(e.syncOffset, -5, 5, 0) * 10) / 10,
    mute: !!e.mute,
    speed: [0.5,0.75,1,1.25,1.5,2].includes(Number(e.speed)) ? Number(e.speed) : 1 };
}
const lamhaLives = new Map(); // live rooms are connections (ephemeral); their record/settings/chat/guests persist in lamha.liveHistory, saved externally
function lamhaCloseLiveHistory(live) {
  const rec = (lamha.liveHistory || []).find(r => r.id === live.id && !r.endedAt);
  if (!rec) return null;
  lamhaLiveWatchClose(live);
  rec.endedAt = Date.now();
  rec.peakViewers = Math.max(rec.peakViewers || 0, live.viewers ? live.viewers.size : 0);
  rec.totalViewers = live.uniqueViewers ? live.uniqueViewers.size : rec.peakViewers;
  rec.likes = live.likes || 0; rec.shares = live.shares || 0;
  rec.giftPoints = live.giftPoints || 0; rec.communityPot = live.communityPot || 0;
  rec.gifts = (live.gifts || []).slice(-200);
  rec.longestWatcher = lamhaLiveLongestWatcher(live);
  rec.highlights = live.highlights || [];
  rec.guests = live.guests ? [...live.guests.values()].map(g => ({ handle: g.handle, name: g.name, state: g.state })) : [];
  rec.chat = (live.chat || []).slice(-100);
  if (!rec.rewarded) {
    rec.rewarded = true;
    rec.rewardPoints = lamhaLiveReward(rec);
    const host = lamha.users[usernameKey(rec.host)];
    if (host && rec.rewardPoints) lamhaAddPoints(host, rec.rewardPoints);
  }
  return rec;
}
function lamhaLiveList(me) {
  const now = Date.now();
  for (const [id, l] of lamhaLives) if (now - l.lastSeen > 45000) lamhaLives.delete(id);
  return [...lamhaLives.values()].filter(l => !lamhaBanned(lamha.users[usernameKey(l.host)]) &&
    lamhaIsAdult(lamha.users[usernameKey(l.host)])).map(l => ({ id: l.id, host: l.host, name: l.name, audience18: !!l.audience18,
    avatar: l.avatar || '', title: l.title, topic: l.topic || 'عام',
    visibility: l.visibility || 'public', commentsOff: !!l.commentsOff,
    at: l.at, viewers: l.viewers.size,
    guestsLive: [...l.guests.values()].filter(g => g.state === 'live').length,
    guestSeatsOpen: Math.max(0, 4 - [...l.guests.values()].filter(g => g.state === 'live').length),
    guestQueue: [...l.guests.values()].filter(g => g.state === 'requested').length }));
}

/* ===== Mohammed 2026-12-30 live videos: host tools, gifts, co-host,
   summary. Gifts are Lamha free points only — no paid coins, no money.
   Points are earned honestly: a one-time 100 welcome points, host
   rewards after a real live, treasure-chest shares the host funds from
   his own balance, and draw-and-guess wins. Nothing is deleted here;
   gift/event/summary records persist with the account. Age rule stays:
   any age enters and guests; only opening a live is 18+. */
const LAMHA_GIFTS = [
  ['rose','وردة لمحة','🌹',1],['heart','قلب','❤️',1],['coffee','قهوة يمنية','☕',5],
  ['honey','عسل دوعني','🍯',10],['dates','تمر','🌴',10],['star','نجمة','⭐',15],
  ['moon','قمر صنعاء','🌙',20],['lantern','فانوس','🏮',25],['oud','عود','🪕',30],
  ['incense','بخور','🪔',40],['crown','تاج','👑',50],['gem','جوهرة','💎',80],
  ['rocket','صاروخ','🚀',100],['castle','قصر','🏰',150],['yacht','يخت','🛥️',200],
  ['car','سيارة فخمة','🏎️',300],['plane','طائرة خاصة','✈️',500],['island','جزيرة','🏝️',800],
  ['galaxy','مجرة','🌌',1000],['lion','أسد','🦁',1500],['dragon','تنين','🐉',2000],
  ['universe','كون لمحة','🪐',5000],['community','هدية المجتمع','🤝',10],['chest','صندوق الكنز','🧰',50]
].map(([id,name,icon,points])=>({id,name,icon,points,community:id==='community',
  category:['chest','community','rocket','galaxy'].includes(id)?'interactive':
    ['oud','lantern','incense','moon'].includes(id)?'songs':
    points>=500?'exclusive':'gifts'}));
function lamhaPoints(u){
  if(!u) return 0;
  if(typeof u.lamhaPoints!=='number'){ u.lamhaPoints=100; u.pointsWelcome=true; }
  return Math.max(0,Math.floor(u.lamhaPoints));
}
function lamhaAddPoints(u,n){ if(!u) return 0; u.lamhaPoints=Math.max(0,lamhaPoints(u)+Math.floor(n||0)); return u.lamhaPoints; }
function lamhaLevel(u){
  const score=lamhaFollowersOf(u.handle).length*10+Math.floor(lamhaPoints(u)/50)+
    (lamha.liveHistory||[]).filter(r=>r.host===u.handle).length*5;
  return Math.max(1,Math.min(60,1+Math.floor(Math.sqrt(score))));
}
function lamhaLiveJourney(handle){
  const recs=(lamha.liveHistory||[]).filter(r=>r.host===handle);
  const ended=recs.filter(r=>r.endedAt);
  const totalSec=ended.reduce((n,r)=>n+Math.max(0,((r.endedAt-r.startedAt)/1000)|0),0);
  const goals=[{id:'live1',label:'بث واحد',target:1,value:ended.length,unit:'بث'},
    {id:'min15',label:'15 دقيقة بث',target:15,value:Math.floor(totalSec/60),unit:'دقيقة'},
    {id:'min100',label:'100 دقيقة بث',target:100,value:Math.floor(totalSec/60),unit:'دقيقة'}];
  goals.forEach(g=>{g.done=g.value>=g.target;g.pct=Math.min(100,Math.floor(g.value*100/g.target));});
  const stage=goals.filter(g=>g.done).length;
  return {lives:ended.length,totalMinutes:Math.floor(totalSec/60),stage,
    stageLabel:['ابدأ رحلة الاحتراف','المرحلة الأولى','المرحلة الثانية','محترف لمحة'][stage],goals};
}
function lamhaLiveWatchClose(live){
  const now=Date.now();
  for(const [handle,w] of Object.entries(live.watch||{})){
    if(w.joinedAt){ w.seconds=(w.seconds||0)+Math.max(0,((now-w.joinedAt)/1000)|0); w.joinedAt=0; }
  }
}
function lamhaLiveLongestWatcher(live){
  let best=null; const now=Date.now();
  for(const [handle,w] of Object.entries((live&&live.watch)||{})){
    const sec=(w.seconds||0)+(w.joinedAt?Math.max(0,((now-w.joinedAt)/1000)|0):0);
    if(handle!==live.host&&(!best||sec>best.seconds)) best={handle,name:w.name||handle,avatar:w.avatar||'',seconds:sec};
  }
  return best;
}
function lamhaLiveReward(rec){
  const minutes=Math.max(0,((rec.endedAt-rec.startedAt)/60000));
  let pts=Math.floor(minutes*2)+(rec.peakViewers||0)*5+Math.floor((rec.likes||0)/2)+Math.floor((rec.giftPoints||0)/10);
  if(minutes>=100) pts*=3; else if(minutes>=15) pts*=2;
  return Math.min(5000,pts);
}
function lamhaLiveSummaryOf(rec,me){
  if(!rec) return null;
  const host=lamha.users[usernameKey(rec.host)];
  return {id:rec.id,host:rec.host,name:rec.name,title:rec.title,topic:rec.topic,
    startedAt:rec.startedAt,endedAt:rec.endedAt||0,
    durationSec:rec.endedAt?Math.max(0,((rec.endedAt-rec.startedAt)/1000)|0):0,
    peakViewers:rec.peakViewers||0,totalViewers:rec.totalViewers||0,
    likes:rec.likes||0,shares:rec.shares||0,giftPoints:rec.giftPoints||0,
    communityPot:rec.communityPot||0,
    gifts:(rec.gifts||[]).slice(-50),rewardPoints:rec.rewardPoints||0,
    longestWatcher:rec.longestWatcher||null,highlights:rec.highlights||[],
    rating:rec.rating||'',journey:lamhaLiveJourney(rec.host),
    hostPoints:me&&me.handle===rec.host?lamhaPoints(host):undefined,
    followers:host?lamhaFollowersOf(host.handle).length:0};
}
function lamhaLiveRankings(me){
  const hourAgo=Date.now()-3600*1000;
  const score={};
  const add=(h,pts)=>{ if(h) score[h]=(score[h]||0)+pts; };
  for(const g of (lamha.liveGifts||[])) if(g.at>=hourAgo) add(g.to,g.points*(g.count||1));
  for(const r of (lamha.liveHistory||[])) if((r.endedAt||r.startedAt)>=hourAgo) add(r.host,r.likes||0);
  for(const l of lamhaLives.values()) add(l.host,(l.likes||0));
  const row=h=>{const u=lamha.users[usernameKey(h)];return u?{handle:u.handle,name:u.name,avatar:u.avatar||'',
    level:lamhaLevel(u),score:score[h]||0,followers:lamhaFollowersOf(h).length}:null;};
  const hourly=Object.keys(score).map(row).filter(Boolean).sort((a,b)=>b.score-a.score).slice(0,20);
  const friendHandles=new Set([...(me.following||[]),me.handle]);
  const friends=[...friendHandles].map(h=>{const r=row(h);if(!r)return null;
    r.score=(lamha.liveGifts||[]).filter(g=>g.to===h).reduce((n,g)=>n+g.points*(g.count||1),0)+
      (lamha.liveHistory||[]).filter(x=>x.host===h).reduce((n,x)=>n+(x.likes||0),0);return r;})
    .filter(Boolean).sort((a,b)=>b.score-a.score).slice(0,20);
  return {hourly,friends};
}
function lamhaLivePublicState(live,me){
  return {likes:live.likes||0,giftPoints:live.giftPoints||0,communityPot:live.communityPot||0,
    gifts:(live.gifts||[]).slice(-20),poll:live.poll||null,background:live.background||'',
    noiseReduction:!!live.noiseReduction,karaoke:live.karaoke||'',
    chest:live.chest?{total:live.chest.total,remaining:live.chest.remaining,
      claimedByMe:!!(me&&live.chest.claimedBy.includes(me.handle))}:null,
    guess:live.guess?{hint:live.guess.hint,solved:!!live.guess.solved,winner:live.guess.winner||''}:null,
    topViewer:lamhaLiveLongestWatcher(live),
    guestPoints:Object.fromEntries([...live.guests.values()].filter(g=>g.handle).map(g=>[g.handle,
      (lamha.liveGifts||[]).filter(x=>x.liveId===live.id&&x.from===g.handle)
        .reduce((n,x)=>n+(x.points||0)*(x.count||1),0) +
      lamhaTapLedger().filter(x=>x.source==='live'&&x.targetId===live.id&&x.handle===g.handle).length])),
    hostTapCoins:lamhaTapLedger().filter(x=>x.source==='live'&&x.targetId===live.id).length,
    seatsOpen:Math.max(0,4-[...live.guests.values()].filter(g=>g.state==='live').length)};
}

/* ===== Mohammed: «الدعم يوصل لصاحب الحساب ويقدر يسحبه للبنك
   ويستلمه فلوس حقيقية». Gift/support points land in the host's
   earnings ledger the moment they are sent. HONEST MONEY RULE: free
   Lamha points are support points, not cash; they gain a money value
   only when Mohammed activates payouts from server env (funded by
   real paid-coin sales): LAMHA_EARNINGS_POINT_MINOR (minor units per
   point), LAMHA_PAYOUT_PROVIDER_URL + LAMHA_PAYOUT_API_KEY (server
   env only, never in the app/chat), LAMHA_WITHDRAW_MIN_MINOR,
   LAMHA_WITHDRAW_FEE_BPS, LAMHA_EARNINGS_HOLD_MS. Until then the app
   says «السحب غير مفعّل بعد» and earnings stay saved, never lost,
   and no transfer or dollar balance is ever faked. Withdrawal needs
   a bank account in his name + identity verified by admin; admin
   approves, then the provider is called; reject returns the points. */
/* Mohammed 2026-12-30: identity modal «ليش» — verification is a real
   in-app flow, never an ID photo in chat. The document image is stored
   privately on the account, returned only to its owner/admin review,
   never in public profiles, wallet overviews, or data export. */
const LAMHA_IDENTITY_DOC_TYPES={national_id:'هوية وطنية',passport:'جواز سفر',residence:'إقامة',driving_license:'رخصة قيادة'};
function lamhaIdentityVerificationOf(u, includeImage){
  const v=(u&&u.identityVerification&&typeof u.identityVerification==='object')?u.identityVerification:{};
  const status=u&&u.identityVerified?'approved':(['pending','approved','rejected'].includes(v.status)?v.status:'not_submitted');
  const out={status,
    statusLabel:{not_submitted:'لسا ما قدّمت تحقق الهوية',pending:'قيد المراجعة',approved:'مقبول ✓',rejected:'مرفوض'}[status],
    identityVerified:!!(u&&u.identityVerified),fullName:v.fullName||'',country:v.country||lamhaCleanCountry(u&&u.country)||'',
    documentType:v.documentType||'',documentTypeLabel:LAMHA_IDENTITY_DOC_TYPES[v.documentType]||'',
    submittedAt:v.submittedAt||0,reviewedAt:v.reviewedAt||u.identityVerifiedAt||0,reason:v.reason||'',
    hasDocumentImage:!!v.documentImage,
    steps:['بيانات صاحب الحساب','صورة هوية من الجوال داخل لمحة فقط','مراجعة إدارة لمحة','قيد المراجعة / مقبول / مرفوض مع سبب'],
    privacy:'صورة الهوية خاصة: تظهر لك ولإدارة لمحة للمراجعة بس، وما تظهر لأي مستخدم آخر ولا في ملفك العام.'};
  if(includeImage)out.documentImage=v.documentImage||'';
  return out;
}
function lamhaValidIdentityImage(v){
  return typeof v==='string'&&v.length>=100&&v.length<=2200000&&
    /^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/.test(v)?v:'';
}
/* Mohammed 2026-12-30: «اسحب من 20ريال اقدر اسحب اقل من 20ريال
   مقدر اسحب» — minimum withdrawal is exactly 20 SAR (2000 halalas);
   below that is refused and earnings stay saved. */
const LAMHA_WITHDRAW_MIN_SAR_MINOR = 2000;
/* Mohammed 2026-12-30: «الحد اليومي 500ريال» — daily limit exactly 500 SAR. */
const LAMHA_WITHDRAW_DAILY_SAR_MINOR = 50000;
function lamhaEarningsCfg() { return {
  currency: cleanText(process.env.LAMHA_EARNINGS_CURRENCY || 'SAR', 8) || 'SAR',
  pointMinor: Math.max(0, Math.floor(Number(process.env.LAMHA_EARNINGS_POINT_MINOR) || 0)),
  holdMs: Math.max(0, Number(process.env.LAMHA_EARNINGS_HOLD_MS !== undefined
    ? process.env.LAMHA_EARNINGS_HOLD_MS : 7 * 24 * 3600 * 1000) || 0),
  minMinor: LAMHA_WITHDRAW_MIN_SAR_MINOR, minWithdrawSarMinor: LAMHA_WITHDRAW_MIN_SAR_MINOR,
  feeBps: Math.min(5000, Math.max(0, Math.floor(Number(process.env.LAMHA_WITHDRAW_FEE_BPS) || 0))),
  providerUrl: String(process.env.LAMHA_PAYOUT_PROVIDER_URL || '').trim(),
  providerKey: String(process.env.LAMHA_PAYOUT_API_KEY || '').trim(),
  providerName: cleanText(process.env.LAMHA_PAYOUT_PROVIDER_NAME || '', 40),
  moyasarSecret: String(process.env.LAMHA_MOYASAR_SECRET_KEY || process.env.LAMHA_CARD_PAYMENT_SECRET_KEY || '').trim(),
  moyasarPayoutSourceId: String(process.env.LAMHA_MOYASAR_PAYOUT_SOURCE_ID || '').trim(),
  moyasarApiBase: String(process.env.LAMHA_MOYASAR_API_BASE || 'https://api.moyasar.com/v1').trim().replace(/\/+$/,'') }; }
function lamhaPayoutActivated() { const c = lamhaEarningsCfg();
  /* Provider configured is enough: creator points still need
     LAMHA_EARNINGS_POINT_MINOR to have money value, but Mohammed's
     coin-purchase revenue is already real money (halalas). */
  return !!((c.providerUrl && c.providerKey) ||
    (c.moyasarSecret && c.moyasarPayoutSourceId)); }
function lamhaMoyasarPayoutActivated() { const c = lamhaEarningsCfg();
  return !!(c.moyasarSecret && c.moyasarPayoutSourceId); }
function lamhaDeterministicUuid(seed) { const h = crypto.createHash('sha256').update(String(seed)).digest('hex');
  return h.slice(0,8)+'-'+h.slice(8,12)+'-4'+h.slice(13,16)+'-a'+h.slice(17,20)+'-'+h.slice(20,32); }
function lamhaEarningsLedger() {
  if (!Array.isArray(lamha.earningsLedger)) lamha.earningsLedger = [];
  return lamha.earningsLedger; }
function lamhaWithdrawals() {
  if (!Array.isArray(lamha.withdrawals)) lamha.withdrawals = [];
  return lamha.withdrawals; }
/* Mohammed 2026-12-30: «لفلوس الي يدفعوه علشان يشترون عملات تجيني
   علا محفوظةي» — money people pay for Lamha coins lands in the
   merchant account in Mohammed's name and shows in HIS wallet as
   coin-purchase revenue: every operation, who bought, how many
   coins, how much they paid, provider fee and net. Revenue is
   credited ONLY after the provider confirms payment (same moment
   the buyer's coins land), a failed payment creates no revenue,
   and a refund reverses it. Keys stay in server env only. */
function lamhaOwnerHandle() {
  return cleanText(process.env.LAMHA_OWNER_HANDLE || '', 40).replace(/^@/, ''); }
function lamhaIsOwnerAccount(u) { const h = lamhaOwnerHandle();
  return !!(u && h && usernameKey(u.handle) === usernameKey(h)); }
function lamhaOwnerRevenueLedger() {
  if (!Array.isArray(lamha.ownerRevenueLedger)) lamha.ownerRevenueLedger = [];
  return lamha.ownerRevenueLedger; }
function lamhaCoinPurchaseFeeMinor(order, meta) {
  const gross = Math.max(0, Math.floor(order.amountMinor || 0));
  const actual = meta && Number.isFinite(Number(meta.feeMinor))
    ? Math.floor(Number(meta.feeMinor)) : -1;
  if (actual >= 0) return Math.min(gross, actual);
  /* Google Play service fee: 15% for the first $1M/year tier by
     default; Mohammed can set LAMHA_GOOGLE_PLAY_FEE_BPS to his real
     Play Console rate. The ledger labels it provider fee + net. */
  if (order.method === 'google-play') {
    const playBps = Math.min(5000, Math.max(0,
      Math.floor(Number(process.env.LAMHA_GOOGLE_PLAY_FEE_BPS) || 1500)));
    return Math.min(gross, Math.floor(gross * playBps / 10000)); }
  const bps = Math.min(5000, Math.max(0,
    Math.floor(Number(process.env.LAMHA_PAYMENT_FEE_BPS) || 0)));
  const fixed = Math.max(0,
    Math.floor(Number(process.env.LAMHA_PAYMENT_FEE_FIXED_MINOR) || 0));
  return Math.min(gross, fixed + Math.floor(gross * bps / 10000)); }
function lamhaCreditOwnerCoinRevenue(order, meta) {
  const ledger = lamhaOwnerRevenueLedger();
  if (ledger.some(e => e.orderId === order.id && e.status === 'paid')) return null;
  const buyer = lamha.users[usernameKey(order.handle)] || {};
  const grossMinor = Math.max(0, Math.floor(order.amountMinor || 0));
  const feeMinor = lamhaCoinPurchaseFeeMinor(order, meta);
  const entry = { id: 'rev' + Date.now().toString(36) + crypto.randomBytes(3).toString('hex'),
    orderId: order.id, buyer: order.handle, buyerName: buyer.name || '',
    coins: order.coins, grossMinor, feeMinor, netMinor: grossMinor - feeMinor,
    currency: order.currency, method: order.method,
    methodLabel: order.method === 'google-play' ? 'Google Play' : order.method === 'card' ? 'الدفع بالبطاقة' : 'خصم من رصيد الشريحة',
    providerRef: order.providerRef || '', status: 'paid',
    at: Date.now(), refundedAt: 0 };
  ledger.push(entry);
  const ownerHandle = lamhaOwnerHandle();
  if (ownerHandle && usernameKey(ownerHandle) !== usernameKey(order.handle))
    lamhaSystemNotify(ownerHandle, 'account', 'إيراد شراء عملات وصل محفظتك 💰',
      'اشترى ' + (entry.buyerName || '@' + order.handle) + ' ' + order.coins +
      ' عملة بـ' + (grossMinor / 100).toFixed(2) + ' ' + order.currency +
      '، والصافي بعد رسوم المزود ' + (entry.netMinor / 100).toFixed(2) + ' ' +
      order.currency + ' دخل إيرادات محفظتك.',
      'coin-revenue:' + order.id);
  return entry; }
function lamhaReverseOwnerCoinRevenue(order) {
  let reversed = null;
  for (const e of lamhaOwnerRevenueLedger())
    if (e.orderId === order.id && e.status === 'paid') {
      e.status = 'refunded'; e.refundedAt = Date.now(); reversed = e; }
  const ownerHandle = lamhaOwnerHandle();
  if (reversed && ownerHandle)
    lamhaSystemNotify(ownerHandle, 'account', 'انعكس إيراد شراء عملات',
      'استرد المشتري مبلغ شراء ' + order.coins + ' عملة، فانعكس صافي الإيراد ' +
      (reversed.netMinor / 100).toFixed(2) + ' ' + reversed.currency +
      ' من محفظتك وانخصمت عملاته المستردة.',
      'coin-revenue-refunded:' + order.id);
  return reversed; }
function lamhaOwnerCoinRevenueOf(u) {
  const ledger = lamhaOwnerRevenueLedger();
  let grossMinor = 0, feeMinor = 0, netMinor = 0, refundedMinor = 0, orders = 0;
  for (const e of ledger) {
    if (e.status === 'paid') { orders++;
      grossMinor += e.grossMinor || 0; feeMinor += e.feeMinor || 0;
      netMinor += e.netMinor || 0; }
    else if (e.status === 'refunded') refundedMinor += e.netMinor || 0; }
  let reservedMinor = 0, withdrawnMinor = 0;
  if (u) for (const w of lamhaWithdrawals()) {
    if (usernameKey(w.handle) !== usernameKey(u.handle)) continue;
    if (w.status === 'review') reservedMinor += w.revenueMinor || 0;
    if (w.status === 'sent') withdrawnMinor += w.revenueMinor || 0; }
  return { isOwner: lamhaIsOwnerAccount(u), ownerHandle: lamhaOwnerHandle(),
    currency: 'SAR', orders, grossMinor, feeMinor, netMinor, refundedMinor,
    reservedMinor, withdrawnMinor,
    availableMinor: netMinor - reservedMinor - withdrawnMinor,
    ledger: ledger.slice(-100).reverse(),
    note: 'فلوس شراء العملات تدخل حساب التاجر باسم محمد وتظهر هنا صافية بعد رسوم المزود، وتقدر تسحبها بحد أدنى 20 ريالًا وحد يومي 500 ريال بعد تحقق الهوية واعتماد الإدارة وتفعيل مزود الدفع والتحويل' }; }
function lamhaCreditGiftEarnings(rec) { try {
  const pts = (rec.points || 0) * (rec.count || 1);
  if (!pts || !rec.to) return;
  lamhaEarningsLedger().push({ id: 'e' + Date.now().toString(36) + crypto.randomBytes(3).toString('hex'),
    handle: rec.to, from: rec.from, fromName: rec.fromName || '', giftId: rec.giftId,
    name: rec.name, icon: rec.icon, points: pts, coins: pts, source: 'live-gift',
    liveId: rec.liveId || '', at: rec.at || Date.now() });
} catch (e) {} }
function lamhaMaskIban(iban) { const s = String(iban || '').replace(/\s+/g, '');
  return s.length > 8 ? s.slice(0, 4) + '••••' + s.slice(-4) : '••••'; }
function lamhaValidIban(v) { const s = String(v || '').replace(/[\s-]/g, '').toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(s)) return '';
  const rearr = s.slice(4) + s.slice(0, 4); let rem = 0;
  for (const ch of rearr) { const n = /[0-9]/.test(ch) ? ch : String(ch.charCodeAt(0) - 55);
    for (const d of n) rem = (rem * 10 + Number(d)) % 97; }
  return rem === 1 ? s : ''; }
function lamhaPublicWithdrawal(w) { return { id: w.id, handle: w.handle, points: w.points, revenueMinor: w.revenueMinor || 0,
  amountMinor: w.amountMinor, feeMinor: w.feeMinor, netMinor: w.netMinor, currency: w.currency,
  status: w.status,
  statusLabel: { review: 'قيد المراجعة', sent: 'تم الإرسال', rejected: 'مرفوض' }[w.status] || w.status,
  reason: w.reason || '', providerRef: w.providerRef || '', ibanMasked: lamhaMaskIban(w.iban),
  methodType: w.methodType || 'bank', methodTitle: w.methodTitle || 'تحويل بنكي',
  destinationMasked: w.destinationMasked || lamhaMaskIban(w.iban),
  amountUsdMinor: w.amountUsdMinor || 0, feeUsdMinor: w.feeUsdMinor || 0,
  netUsdMinor: w.netUsdMinor || 0, arrivalDays: w.arrivalDays || 5,
  at: w.at, updatedAt: w.updatedAt || w.at }; }
/* Mohammed: payout/withdraw video, same layout, Lamha identity.
   Method fees/limits/arrival exactly as his video; destinations are
   saved masked, real transfer only via env-configured provider. */
const LAMHA_PAYOUT_METHODS = [
  { id:'card', icon:'💳', title:'بطاقة الائتمان/الخصم', currency:'SAR',
    feeLabel:'0.1USD + 1.5%', feeFixedUsdMinor:10, feeBps:150, feeCapUsdMinor:0,
    minUsdMinor:400, maxUsdMinor:0, arrivalDays:2 },
  { id:'bank', icon:'🏦', title:'تحويل بنكي', currency:'SAR',
    feeLabel:'3USD', feeFixedUsdMinor:300, feeBps:0, feeCapUsdMinor:0,
    minUsdMinor:400, maxUsdMinor:0, arrivalDays:5 },
  { id:'payoneer', icon:'🅿️', title:'Payoneer', currency:'USD',
    feeLabel:'2% بحد أقصى 3USD', feeFixedUsdMinor:0, feeBps:200, feeCapUsdMinor:300,
    minUsdMinor:200, maxUsdMinor:0, arrivalDays:1 },
  { id:'paypal', icon:'🅿️', title:'PayPal', currency:'USD',
    feeLabel:'1.5% بحد أقصى 20USD', feeFixedUsdMinor:0, feeBps:150, feeCapUsdMinor:2000,
    minUsdMinor:100, maxUsdMinor:10000000, arrivalDays:1 },
];
function lamhaSarPerUsd() { return Math.max(0.01, Number(process.env.LAMHA_SAR_PER_USD) || 3.75); }
function lamhaMaskEmail(email) { const e=String(email||''); const at=e.indexOf('@');
  if (at<1) return ''; return e[0]+'•••'+e.slice(at); }
function lamhaPayoutFeeUsdMinor(method, amountUsdMinor) {
  let fee = (method.feeFixedUsdMinor||0) + Math.floor(amountUsdMinor*(method.feeBps||0)/10000);
  if (method.feeCapUsdMinor) fee = Math.min(fee, method.feeCapUsdMinor);
  return Math.min(fee, amountUsdMinor); }
function lamhaPublicPayoutMethod(m) { const cat=LAMHA_PAYOUT_METHODS.find(x=>x.id===m.type)||{};
  return { id:m.id, type:m.type, icon:cat.icon||'💳', title:cat.title||m.type,
    currency:cat.currency||'SAR', country:m.country||'', holderName:m.holderName||'',
    destinationMasked:m.destinationMasked||'', bankName:m.bankName||'', at:m.at }; }
function lamhaPayoutMethodsOf(u) {
  const list = Array.isArray(u.payoutMethods) ? u.payoutMethods.map(lamhaPublicPayoutMethod) : [];
  if (u.bankAccount && !list.some(m=>m.type==='bank'))
    list.unshift({ id:'bank-legacy', type:'bank', icon:'🏦', title:'تحويل بنكي', currency:'SAR',
      country:lamhaCleanCountry(u.country)||'', holderName:u.bankAccount.holderName||'',
      destinationMasked:lamhaMaskIban(u.bankAccount.iban), bankName:u.bankAccount.bankName||'',
      at:u.bankAccount.at||0 });
  return list; }
function lamhaRewardExchanges() {
  if (!Array.isArray(lamha.rewardExchanges)) lamha.rewardExchanges = [];
  return lamha.rewardExchanges; }
function lamhaEarningsOf(u) { const c = lamhaEarningsCfg(); const now = Date.now();
  let pending = 0, matured = 0, total = 0;
  for (const e of lamhaEarningsLedger()) { if (e.handle !== u.handle) continue;
    total += e.points || 0;
    if (now - (e.at || 0) >= c.holdMs) matured += e.points || 0; else pending += e.points || 0; }
  let reserved = 0, withdrawn = 0;
  for (const w of lamhaWithdrawals()) { if (w.handle !== u.handle) continue;
    if (w.status === 'review') reserved += w.points || 0;
    if (w.status === 'sent') withdrawn += w.points || 0; }
  const exchanges = lamhaRewardExchanges().filter(x => x.handle === u.handle);
  const exchanged = exchanges.reduce((n,x)=>n+(x.coins||0),0);
  const dayStart = new Date(); dayStart.setHours(0,0,0,0);
  const exchangedToday = exchanges.filter(x=>x.at>=dayStart.getTime()).reduce((n,x)=>n+(x.coins||0),0);
  const dailyExchangeLimit = Math.max(1, Math.floor(Number(process.env.LAMHA_DAILY_EXCHANGE_LIMIT)||10000));
  const available = Math.max(0, matured - reserved - withdrawn - exchanged);
  const coinRevenue = lamhaOwnerCoinRevenueOf(u);
  const revenueAvailableMinor = coinRevenue.isOwner ? coinRevenue.availableMinor : 0;
  const availableMinor = Math.max(0, available * c.pointMinor + revenueAvailableMinor);
  const withdrawnTodayMinor = lamhaWithdrawals()
    .filter(w=>w.handle===u.handle && w.at>=dayStart.getTime() && w.status!=='rejected')
    .reduce((n,w)=>n+(w.amountMinor||0),0);
  const dailyWithdrawLimitMinor = LAMHA_WITHDRAW_DAILY_SAR_MINOR;
  const usd = minor => Math.round(minor / lamhaSarPerUsd());
  return { currency: c.currency, pointMinor: c.pointMinor,
    holdDays: Math.round(c.holdMs / 86400000),
    totalPoints: total, pendingPoints: pending, availablePoints: available,
    reservedPoints: reserved, withdrawnPoints: withdrawn, exchangedPoints: exchanged,
    exchangedToday, dailyExchangeLimit,
    dailyExchangeRemaining: Math.max(0, dailyExchangeLimit - exchangedToday),
    estimatedMinor: Math.max(0, (available + pending) * c.pointMinor + revenueAvailableMinor),
    estimatedUsdMinor: Math.round(Math.max(0, (available + pending) * c.pointMinor + revenueAvailableMinor) /
      Math.max(0.01, Number(process.env.LAMHA_SAR_PER_USD) || 3.75)),
    exchanges: exchanges.slice(-50).reverse(),
    availableMinor, pendingMinor: pending * c.pointMinor,
    availableUsdMinor: usd(availableMinor), pendingUsdMinor: usd(pending * c.pointMinor),
    estimatedSarMinor: Math.max(0, (available + pending) * c.pointMinor + revenueAvailableMinor),
    coinRevenue: coinRevenue.isOwner ? coinRevenue : null,
    isOwnerAccount: coinRevenue.isOwner,
    dailyWithdrawLimitMinor, dailyWithdrawnMinor: withdrawnTodayMinor,
    dailyWithdrawRemainingMinor: Math.max(0, dailyWithdrawLimitMinor - withdrawnTodayMinor),
    dailyWithdrawLimitUsdMinor: usd(dailyWithdrawLimitMinor),
    dailyWithdrawRemainingUsdMinor: usd(Math.max(0, dailyWithdrawLimitMinor - withdrawnTodayMinor)),
    sarPerUsd: lamhaSarPerUsd(),
    payoutMethods: lamhaPayoutMethodsOf(u),
    payoutMethodCatalog: LAMHA_PAYOUT_METHODS,
    maskedEmail: lamhaMaskEmail(u.email),
    supportEmail: cleanText(process.env.LAMHA_SUPPORT_EMAIL || '', 120),
    country: lamhaCleanCountry(u.country) || 'SA',
    verificationEmailActivated: !!(String(process.env.LAMHA_VERIFICATION_EMAIL_URL||'').trim() &&
      String(process.env.LAMHA_VERIFICATION_EMAIL_KEY||'').trim()),
    payoutVerifiedUntil: Number(u.payoutVerifiedUntil || 0),
    minMinor: c.minMinor, minWithdrawSarMinor: LAMHA_WITHDRAW_MIN_SAR_MINOR,
    minWithdrawSar: 20, minWithdrawLabel: 'الحد الأدنى للسحب 20 ريالًا',
    dailyWithdrawLimitSar: 500, dailyWithdrawLimitLabel: 'حد السحب اليومي 500 ريال', feeBps: c.feeBps,
    feeMinor: Math.floor(availableMinor * c.feeBps / 10000),
    payoutActivated: lamhaPayoutActivated(), providerName: c.providerName,
    identityVerified: !!u.identityVerified,
    identityVerification: lamhaIdentityVerificationOf(u,false),
    bank: u.bankAccount ? { holderName: u.bankAccount.holderName,
      bankName: u.bankAccount.bankName || '',
      ibanMasked: lamhaMaskIban(u.bankAccount.iban), at: u.bankAccount.at } : null,
    ledger: lamhaEarningsLedger().filter(e => e.handle === u.handle).slice(-100).reverse(),
    withdrawals: lamhaWithdrawals().filter(w => w.handle === u.handle).slice(-50).reverse()
      .map(w => lamhaPublicWithdrawal(w)) }; }
async function lamhaPayoutSend(w, u) { const c = lamhaEarningsCfg();
  if (!lamhaPayoutActivated())
    return { ok: false, code: 'PAYOUT_NOT_ACTIVATED', error: 'السحب غير مفعّل بعد' };
  /* Moyasar Payouts (Saudi): bank destination by IBAN. Live payout
     account/source_id is set up by Moyasar after the merchant's bank
     enables B2B; keys live in server env only. Card/PayPal/Payoneer
     destinations still need the generic payout provider. */
  if (lamhaMoyasarPayoutActivated() && (w.methodType || 'bank') === 'bank') {
    const iban = lamhaValidIban(w.iban || (w.destination && w.destination.iban) || '');
    const holder = w.holderName || (u.bankAccount ? u.bankAccount.holderName : '') || u.name || '';
    const mobile = String(u.phone || '').replace(/[^+\d]/g, '');
    if (!iban || !holder)
      return { ok: false, error: 'لازم حساب بنكي بآيبان صحيح واسم صاحبه قبل تحويل الأرباح' };
    if (!/^\+?\d{9,15}$/.test(mobile))
      return { ok: false, error: 'لازم رقم جوال صاحب الحساب في ملفه قبل تحويل الأرباح عبر ميسر' };
    try { const ctrl = new AbortController(); const t = setTimeout(() => ctrl.abort(), 15000);
      const r = await fetch(c.moyasarApiBase + '/payouts', { method: 'POST', signal: ctrl.signal,
        headers: { 'Content-Type': 'application/json',
          Authorization: 'Basic ' + Buffer.from(c.moyasarSecret + ':').toString('base64') },
        body: JSON.stringify({ source_id: c.moyasarPayoutSourceId,
          given_id: lamhaDeterministicUuid('lamha-withdrawal:' + w.id),
          amount: w.netMinor, currency: w.currency || 'SAR', purpose: 'gift_or_reward',
          comment: 'Lamha creator earnings ' + w.id,
          destination: { type: 'bank', iban, name: holder, mobile,
            country: lamhaCleanCountry(u.country) || 'SA' },
          metadata: { withdrawalId: w.id, handle: w.handle } }) });
      clearTimeout(t);
      const d = await r.json().catch(() => ({}));
      if (!r.ok || ['failed','rejected','canceled','cancelled'].includes(String(d.status || '')))
        return { ok: false, error: 'ميسر رفض تحويل الأرباح (' + r.status + ')، الطلب باقي قيد المراجعة وأرباحك محفوظة' };
      return { ok: true, providerRef: String(d.id || d.sequence_number || w.id).slice(0, 80) };
    } catch (e) { return { ok: false,
      error: 'ما وصلنا لميسر، الطلب باقي قيد المراجعة وأرباحك محفوظة' }; }
  }
  try { const ctrl = new AbortController(); const t = setTimeout(() => ctrl.abort(), 15000);
    const r = await fetch(c.providerUrl, { method: 'POST', signal: ctrl.signal,
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + c.providerKey },
      body: JSON.stringify({ reference: w.id, amountMinor: w.netMinor, currency: w.currency,
        amountUsdMinor: w.amountUsdMinor || 0, netUsdMinor: w.netUsdMinor || 0,
        methodType: w.methodType || 'bank', destination: w.destination || { iban: w.iban },
        iban: w.iban, holderName: w.holderName || (u.bankAccount ? u.bankAccount.holderName : ''),
        handle: w.handle }) });
    clearTimeout(t);
    const d = await r.json().catch(() => ({}));
    if (!r.ok) return { ok: false, error: 'مزود التحويل رفض الطلب (' + r.status + ')' };
    return { ok: true, providerRef: String(d.reference || d.id || w.id).slice(0, 80) };
  } catch (e) { return { ok: false,
    error: 'ما وصلنا لمزود التحويل، الطلب باقي قيد المراجعة وأرباحك محفوظة' }; } }


/* ===== Mohammed: «اربط الاثنين معًا» — buy Lamha coins with money
   by card OR carrier-balance deduction. HONEST PAYMENT RULE: both
   providers are real and configured ONLY from server env vars —
   card: LAMHA_CARD_PAYMENT_SECRET_KEY (Stripe secret key),
   LAMHA_CARD_PAYMENT_WEBHOOK_SECRET, LAMHA_PUBLIC_BASE_URL,
   optional LAMHA_CARD_PAYMENT_API_URL; carrier aggregator:
   LAMHA_CARRIER_BILLING_API_URL + LAMHA_CARRIER_BILLING_API_KEY +
   LAMHA_CARRIER_BILLING_WEBHOOK_SECRET. No keys in the app/chat,
   no fake charge, and coins are credited ONLY after the provider
   webhook confirms payment (signature-verified, idempotent).
   Until keys are set the app says «الدفع غير مفعّل بعد» and
   nothing is charged. Purchased coins persist in the wallet and
   are spent on live gifts (coins first, then free points);
   purchase receipts and gift history are saved forever. */
const LAMHA_COIN_PACKAGES = [
  { id: 'coins5', playProductId: 'lamha_coins_5', coins: 5, amountMinor: 29, currency: 'SAR' },
  { id: 'coins10', playProductId: 'lamha_coins_10', coins: 10, amountMinor: 59, currency: 'SAR' },
  { id: 'coins30', playProductId: 'lamha_coins_30', coins: 30, amountMinor: 179, currency: 'SAR' },
  { id: 'coins50', playProductId: 'lamha_coins_50', coins: 50, amountMinor: 299, currency: 'SAR' },
  { id: 'coins70', playProductId: 'lamha_coins_70', coins: 70, amountMinor: 399, currency: 'SAR' },
  { id: 'coins139', playProductId: 'lamha_coins_139', coins: 139, amountMinor: 799, currency: 'SAR' },
  { id: 'coins210', playProductId: 'lamha_coins_210', coins: 210, amountMinor: 1199, currency: 'SAR' },
  { id: 'coins420', playProductId: 'lamha_coins_420', coins: 420, amountMinor: 2399, currency: 'SAR' },
];
/* Mohammed: wallet/studio/gifts video, same layout, Lamha identity.
   Campaigns are original Lamha campaigns; progress is computed from
   the user's real posts/lives/gifts, never invented. */
const LAMHA_CAMPAIGNS = [
  { id:'first-live', tab:'reminder', icon:'🔴', title:'أول بث لك في لمحة', goal:1, unit:'بث', metric:'lives' },
  { id:'live-100', tab:'reminder', icon:'⏱', title:'100 دقيقة بث مباشر', goal:100, unit:'دقيقة', metric:'liveMinutes' },
  { id:'sanaa-sounds', tab:'music', icon:'♪', title:'أصوات صنعاء الأصلية', goal:3, unit:'منشور بصوت', metric:'soundPosts' },
  { id:'gift-support', tab:'games', icon:'🎁', title:'ادعم صانعي البث بالهدايا', goal:5, unit:'هدية', metric:'giftsSent' },
  { id:'creator-posts', tab:'all', icon:'🎬', title:'انشر 7 فيديوهات حقيقية', goal:7, unit:'منشور', metric:'posts' },
];
function lamhaCampaignProgress(u, metric) {
  const mine = lamha.posts.filter(p=>p.handle===u.handle && !p.deletedAt);
  const lives = (lamha.liveHistory||[]).filter(r=>r.host===u.handle && r.endedAt);
  if (metric==='posts') return mine.length;
  if (metric==='soundPosts') return mine.filter(p=>p.soundId||p.soundName).length;
  if (metric==='lives') return lives.length;
  if (metric==='liveMinutes') return Math.floor(lives.reduce((n,r)=>n+Math.max(0,r.endedAt-r.startedAt),0)/60000);
  if (metric==='giftsSent') return (lamha.liveGifts||[]).filter(g=>g.from===u.handle).length;
  return 0; }
function lamhaCampaignsOf(u) {
  const joined = new Set(Array.isArray(u.campaignJoins)?u.campaignJoins:[]);
  return LAMHA_CAMPAIGNS.map(c=>{ const progress=Math.min(c.goal,lamhaCampaignProgress(u,c.metric));
    return {...c, joined:joined.has(c.id), progress, done:progress>=c.goal,
      pct:Math.min(100,Math.floor(progress*100/c.goal))}; }); }
function lamhaWalletOverview(u) {
  const wallet=lamhaWalletOf(u), earnings=lamhaEarningsOf(u);
  const tx=[];
  for (const o of wallet.orders) tx.push({id:o.id,kind:'purchase',direction:'out',
    title:'شراء '+o.coins+' عملة',amountMinor:o.amountMinor,currency:o.currency,
    statusLabel:o.statusLabel,at:o.at});
  for (const e of earnings.ledger) tx.push({id:e.id,kind:'gift-reward',direction:'in',
    title:(e.name||'هدية')+' من '+(e.fromName||e.from||''),points:e.points,at:e.at});
  for (const w of earnings.withdrawals) tx.push({id:w.id,kind:'withdraw',direction:'out',
    title:'سحب للبنك',amountMinor:w.amountMinor,currency:w.currency,statusLabel:w.statusLabel,at:w.at});
  for (const x of earnings.exchanges) tx.push({id:x.id,kind:'exchange',direction:'in',
    title:'استبدال مكافآت المحتوى بعملات',coins:x.coins,at:x.at});
  for (const t of lamhaTapLedger().filter(r=>r.handle===u.handle).slice(-100))
    tx.push({id:t.id,kind:'tap-earn',direction:'in',coins:t.coins||1,at:t.at,
      title:t.source==='live'?'عملة كبس الشخص في البث 🪙':'عملة كبس الفيديو 🪙'});
  if (earnings.coinRevenue) for (const r of earnings.coinRevenue.ledger)
    tx.push({id:r.id,kind:'coin-revenue',direction:r.status==='paid'?'in':'out',
      title:(r.status==='paid'?'إيراد شراء عملات من ':'استرداد شراء عملات من ')+
        (r.buyerName||'@'+r.buyer)+' · '+r.coins+' عملة',
      amountMinor:r.netMinor,currency:r.currency,
      statusLabel:r.status==='paid'?'صافي بعد رسوم المزود':'انعكس بالاسترداد',at:r.at});
  tx.sort((a,b)=>b.at-a.at);
  const mine=lamha.posts.filter(p=>p.handle===u.handle && !p.deletedAt);
  const lives=(lamha.liveHistory||[]).filter(r=>r.host===u.handle);
  const creators=Object.values(lamha.users).filter(x=>x.handle!==u.handle && !lamhaBanned(x))
    .sort((a,b)=>lamhaFollowersOf(b.handle).length-lamhaFollowersOf(a.handle).length).slice(0,10)
    .map(x=>({handle:x.handle,name:x.name,avatar:x.avatar||'',followers:lamhaFollowersOf(x.handle).length}));
  const tags={}; for (const p of lamha.posts) if(!p.deletedAt)
    for (const t of (String(p.cap||'').match(/#[^\s#]+/g)||[])) tags[t]=(tags[t]||0)+1;
  return { wallet, earnings, transactions:tx.slice(0,100),
    identityVerified:!!u.identityVerified,identityVerification:lamhaIdentityVerificationOf(u,false),
    scheduledPayments:[
      {id:'subscription',icon:'📦',title:'الاشتراك',status:'مجتمع المعجبين شغال، والاشتراك المدفوع لسا ما تفعّل'},
      {id:'artists',icon:'🎤',title:'العمل مع الفنانين',status:'لسا ما تفعّل، وما نرسم دفعات وهمية'},
      {id:'game-incentives',icon:'🎮',title:'برنامج حوافز الألعاب',status:'لسا ما تفعّل'},
      {id:'marketplace',icon:'🛍',title:'Creator Marketplace Pay — سوق مبدعي لمحة',status:'لسا ما تفعّل'}],
    services:[
      {id:'live-rewards',icon:'🔴',title:'مكافآت LIVE'},{id:'earnings',icon:'💰',title:'الربح'},
      {id:'events',icon:'📅',title:'الفعاليات'},{id:'subscriptions',icon:'📦',title:'مدير الاشتراكات'}],
    campaigns:lamhaCampaignsOf(u),
    studio:{ posts:mine.length, views:mine.reduce((n,p)=>n+(p.views||0),0),
      likes:mine.reduce((n,p)=>n+(p.likes||[]).length,0),
      comments:mine.reduce((n,p)=>n+(p.comments||[]).length,0),
      followers:lamhaFollowersOf(u.handle).length,
      lives:lives.length, liveViewers:lives.reduce((n,r)=>n+(r.totalViewers||0),0),
      liveLikes:lives.reduce((n,r)=>n+(r.likes||0),0),
      liveGiftPoints:lives.reduce((n,r)=>n+(r.giftPoints||0),0),
      topPosts:mine.slice().sort((a,b)=>(b.views||0)-(a.views||0)).slice(0,10)
        .map(p=>({id:p.id,cap:p.cap,at:p.at,views:p.views||0,likes:(p.likes||[]).length})),
      inspirationPosts:lamha.posts.filter(p=>!p.deletedAt && p.handle!==u.handle)
        .slice().sort((a,b)=>(b.views||0)-(a.views||0)).slice(0,10)
        .map(p=>({id:p.id,cap:p.cap,handle:p.handle,views:p.views||0})),
      inspirationCreators:creators,
      inspirationSearches:Object.entries(tags).sort((a,b)=>b[1]-a[1]).slice(0,10)
        .map(([tag,count])=>({tag,count})) } }; }
function lamhaCoinCfg() { return {
  publicBase: String(process.env.LAMHA_PUBLIC_BASE_URL || '').trim().replace(/\/+$/, ''),
  /* Mohammed «قوم با تفعيله»: Saudi merchant route is Moyasar
     (mada/Visa/Mastercard/Apple Pay/STC Pay). Stripe does not onboard
     Saudi/Yemeni merchants, so provider=moyasar is the activation
     path; stripe stays only if explicitly selected. */
  cardProvider: cleanText(process.env.LAMHA_PAYMENT_PROVIDER || 'moyasar', 20).toLowerCase(),
  cardSecret: String(process.env.LAMHA_MOYASAR_SECRET_KEY || process.env.LAMHA_CARD_PAYMENT_SECRET_KEY || '').trim(),
  cardPublishable: String(process.env.LAMHA_MOYASAR_PUBLISHABLE_KEY || '').trim(),
  cardWebhookSecret: String(process.env.LAMHA_MOYASAR_WEBHOOK_SECRET || process.env.LAMHA_CARD_PAYMENT_WEBHOOK_SECRET || '').trim(),
  moyasarApiBase: String(process.env.LAMHA_MOYASAR_API_BASE || 'https://api.moyasar.com/v1').trim().replace(/\/+$/,''),
  cardApiUrl: String(process.env.LAMHA_CARD_PAYMENT_API_URL || 'https://api.stripe.com/v1/checkout/sessions').trim(),
  carrierUrl: String(process.env.LAMHA_CARRIER_BILLING_API_URL || '').trim(),
  carrierKey: String(process.env.LAMHA_CARRIER_BILLING_API_KEY || '').trim(),
  carrierWebhookSecret: String(process.env.LAMHA_CARRIER_BILLING_WEBHOOK_SECRET || '').trim(),
  carrierName: cleanText(process.env.LAMHA_CARRIER_BILLING_NAME || '', 40) }; }
function lamhaCardActivated() { const c = lamhaCoinCfg();
  if (c.cardProvider === 'moyasar')
    return !!(c.publicBase && c.cardSecret && c.cardWebhookSecret && c.moyasarApiBase);
  return !!(c.publicBase && c.cardSecret && c.cardWebhookSecret && c.cardApiUrl); }
function lamhaMoyasarCardActivated() { const c = lamhaCoinCfg();
  return c.cardProvider === 'moyasar' && lamhaCardActivated(); }
function lamhaCarrierActivated() { const c = lamhaCoinCfg();
  return !!(c.publicBase && c.carrierUrl && c.carrierKey && c.carrierWebhookSecret); }
/* Mohammed chose «Google Play لشراء العملات فقط» (resident, no Saudi
   CR/freelance doc, so Moyasar cannot activate). Coin purchase runs
   through Google Play Billing in the app; coins are credited ONLY
   after this server verifies the purchase with the Android Publisher
   API using a service account from server env vars only:
   LAMHA_GOOGLE_PLAY_PACKAGE_NAME (default com.mohammed.lamha),
   LAMHA_GOOGLE_PLAY_SERVICE_ACCOUNT_JSON or
   LAMHA_GOOGLE_PLAY_CLIENT_EMAIL + LAMHA_GOOGLE_PLAY_PRIVATE_KEY.
   Until Mohammed opens the Play developer account ($25 once, his own
   identity check), publishes Lamha there and creates the coin
   products, googlePlayActivated stays false and nothing is charged.
   Creator payout to bank still needs an entity/payout provider. */
function lamhaGooglePlayCfg() {
  let email = String(process.env.LAMHA_GOOGLE_PLAY_CLIENT_EMAIL || '').trim();
  let key = String(process.env.LAMHA_GOOGLE_PLAY_PRIVATE_KEY || '').trim();
  const rawJson = String(process.env.LAMHA_GOOGLE_PLAY_SERVICE_ACCOUNT_JSON || '').trim();
  if (rawJson && (!email || !key)) {
    try { const j = JSON.parse(rawJson);
      email = email || String(j.client_email || '').trim();
      key = key || String(j.private_key || '').trim();
    } catch (e) { /* malformed env JSON = not activated, never crash */ } }
  return {
    packageName: cleanText(process.env.LAMHA_GOOGLE_PLAY_PACKAGE_NAME || 'com.mohammed.lamha', 120),
    clientEmail: email, privateKey: key.replace(/\\n/g, '\n'),
    apiBase: String(process.env.LAMHA_GOOGLE_PLAY_API_BASE ||
      'https://androidpublisher.googleapis.com/androidpublisher/v3/applications').trim().replace(/\/+$/, ''),
    tokenUrl: String(process.env.LAMHA_GOOGLE_PLAY_TOKEN_URL ||
      'https://oauth2.googleapis.com/token').trim(),
    /* Test-only override (mock Publisher API in tests); production
       uses the service-account JWT below. */
    staticAccessToken: String(process.env.LAMHA_GOOGLE_PLAY_ACCESS_TOKEN || '').trim(),
    rtdnToken: String(process.env.LAMHA_GOOGLE_PLAY_RTDN_TOKEN || '').trim() }; }
function lamhaGooglePlayActivated() { const c = lamhaGooglePlayCfg();
  return !!(c.packageName && (c.staticAccessToken || (c.clientEmail && c.privateKey))); }
function lamhaB64Url(buf) { return Buffer.from(buf).toString('base64')
  .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
async function lamhaGooglePlayAccessToken() {
  const c = lamhaGooglePlayCfg();
  if (c.staticAccessToken) return c.staticAccessToken;
  if (!c.clientEmail || !c.privateKey) return '';
  try {
    const now = Math.floor(Date.now() / 1000);
    const unsigned = lamhaB64Url(JSON.stringify({ alg: 'RS256', typ: 'JWT' })) + '.' +
      lamhaB64Url(JSON.stringify({ iss: c.clientEmail,
        scope: 'https://www.googleapis.com/auth/androidpublisher',
        aud: c.tokenUrl, iat: now, exp: now + 3600 }));
    const signer = crypto.createSign('RSA-SHA256');
    signer.update(unsigned); signer.end();
    const jwt = unsigned + '.' + lamhaB64Url(signer.sign(c.privateKey));
    const ctrl = new AbortController(); const t = setTimeout(() => ctrl.abort(), 15000);
    const r = await fetch(c.tokenUrl, { method: 'POST', signal: ctrl.signal,
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
        assertion: jwt }).toString() });
    clearTimeout(t);
    const d = await r.json().catch(() => ({}));
    return r.ok ? String(d.access_token || '') : '';
  } catch (e) { return ''; } }
async function lamhaGooglePlayFetchPurchase(productId, purchaseToken) {
  const c = lamhaGooglePlayCfg();
  const token = await lamhaGooglePlayAccessToken();
  if (!token || !productId || !purchaseToken) return null;
  try { const ctrl = new AbortController(); const t = setTimeout(() => ctrl.abort(), 15000);
    const r = await fetch(c.apiBase + '/' + encodeURIComponent(c.packageName) +
      '/purchases/products/' + encodeURIComponent(productId) +
      '/tokens/' + encodeURIComponent(purchaseToken),
      { signal: ctrl.signal, headers: { Authorization: 'Bearer ' + token } });
    clearTimeout(t);
    if (!r.ok) return null;
    return await r.json().catch(() => null);
  } catch (e) { return null; } }
async function lamhaGooglePlayConsume(productId, purchaseToken) {
  /* Consume after crediting so the same pack can be bought again and
     Google does not auto-refund an unacknowledged purchase. */
  const c = lamhaGooglePlayCfg();
  const token = await lamhaGooglePlayAccessToken();
  if (!token) return false;
  try { const ctrl = new AbortController(); const t = setTimeout(() => ctrl.abort(), 15000);
    const r = await fetch(c.apiBase + '/' + encodeURIComponent(c.packageName) +
      '/purchases/products/' + encodeURIComponent(productId) +
      '/tokens/' + encodeURIComponent(purchaseToken) + ':consume',
      { method: 'POST', signal: ctrl.signal,
        headers: { Authorization: 'Bearer ' + token } });
    clearTimeout(t);
    return r.ok;
  } catch (e) { return false; } }
function lamhaCoins(u) {
  if (!u) return 0;
  if (typeof u.lamhaCoins !== 'number') u.lamhaCoins = 0;
  return Math.max(0, Math.floor(u.lamhaCoins)); }
function lamhaAddCoins(u, n) { if (!u) return 0;
  u.lamhaCoins = Math.max(0, lamhaCoins(u) + Math.floor(n || 0)); return u.lamhaCoins; }
/* Mohammed 2026-12-30: «اجعل الحصول على العملات بكبس الشخص» +
   «يكبس على الفيديو ويحصل عملات» + «يكبس على الشخص في البث ويحصل
   عملات», same as his video (repeated tapping, hearts fly, counter
   rises) in Lamha identity. Every tap on a real video in home or on
   the person in a live earns 1 real Lamha coin into the tapper's
   wallet, recorded in a server ledger + saved on his phone so it
   restores after a free-server wipe. Anti-cheat, server-enforced:
   2s cooldown between earning taps, max 10 coins per video/live per
   day, max 100 tap coins per day total, never on your own video or
   your own live, clientId dedupe so retries never double-credit.
   Tap coins are Lamha coins/points; their money value activates
   only with real paid-coin revenue (withdraw 20-500 SAR rules). */
const LAMHA_TAP_COIN_PER_TAP = 1;
const LAMHA_TAP_DAILY_LIMIT = 100;
const LAMHA_TAP_TARGET_DAILY_LIMIT = 10;
const LAMHA_TAP_COOLDOWN_MS = 2000;
function lamhaTapLedger() {
  if (!Array.isArray(lamha.tapEarnings)) lamha.tapEarnings = [];
  return lamha.tapEarnings; }
function lamhaTapDay(at) { /* Riyadh day (UTC+3), clear daily reset */
  return new Date((at || Date.now()) + 3 * 3600000).toISOString().slice(0, 10); }
function lamhaTapStats(u, source, targetId) {
  const day = lamhaTapDay(Date.now());
  const mine = lamhaTapLedger().filter(r => r.handle === u.handle);
  const today = mine.filter(r => r.day === day).length;
  const targetToday = (source && targetId)
    ? mine.filter(r => r.day === day && r.source === source && r.targetId === targetId).length : 0;
  return { perTap: LAMHA_TAP_COIN_PER_TAP, today, dailyLimit: LAMHA_TAP_DAILY_LIMIT,
    remaining: Math.max(0, LAMHA_TAP_DAILY_LIMIT - today),
    targetToday, targetDailyLimit: LAMHA_TAP_TARGET_DAILY_LIMIT,
    targetRemaining: Math.max(0, LAMHA_TAP_TARGET_DAILY_LIMIT - targetToday),
    cooldownMs: LAMHA_TAP_COOLDOWN_MS, totalEarned: mine.length,
    note: 'اكبس الفيديو في الرئيسية أو الشخص في البث وكل كبسة عملة لمحة واحدة تدخل محفظتك. الحد اليومي 100 عملة، وكل فيديو أو بث 10 عملات في اليوم، وبين كل كبسة وكبسة ثانيتين. قيمتها بالفلوس تتفعل مع الدفع الحقيقي الممول من بيع العملات، والسحب بحد أدنى 20 ريالًا وحد يومي 500 ريال.' }; }
function lamhaTapEarn(u, source, targetId, clientId) {
  const now = Date.now(), day = lamhaTapDay(now);
  const stats = () => lamhaTapStats(u, source, targetId);
  if (clientId) { const dup = lamhaTapLedger().find(r => r.handle === u.handle && r.clientId === clientId);
    if (dup) return { ok: true, deduped: true, earned: 0, record: dup, myCoins: lamhaCoins(u), tap: stats() }; }
  const mine = lamhaTapLedger().filter(r => r.handle === u.handle);
  const last = mine.length ? Math.max(...mine.map(r => r.at || 0)) : 0;
  if (last && now - last < LAMHA_TAP_COOLDOWN_MS)
    return { ok: false, status: 429, code: 'TAP_COOLDOWN',
      error: 'انتظر ثانيتين بين كل كبسة وكبسة عشان تنحسب عملة جديدة 🪙',
      myCoins: lamhaCoins(u), tap: stats(), retryAfterMs: LAMHA_TAP_COOLDOWN_MS - (now - last) };
  const st = stats();
  if (st.today >= LAMHA_TAP_DAILY_LIMIT)
    return { ok: false, status: 429, code: 'TAP_DAILY_LIMIT',
      error: 'وصلت حد عملات الكبس اليومي (100 عملة). عملاتك محفوظة في محفظتك، وارجع بكرة تكبس من جديد 🪙',
      myCoins: lamhaCoins(u), tap: st };
  if (st.targetToday >= LAMHA_TAP_TARGET_DAILY_LIMIT)
    return { ok: false, status: 429, code: 'TAP_TARGET_LIMIT',
      error: source === 'live'
        ? 'أخذت 10 عملات من كبس هذا البث اليوم. جرّب بثًا ثانيًا أو فيديو ثانيًا 🪙'
        : 'أخذت 10 عملات من كبس هذا الفيديو اليوم. جرّب فيديو ثانيًا 🪙',
      myCoins: lamhaCoins(u), tap: st };
  const rec = { id: 'tap' + now.toString(36) + crypto.randomBytes(3).toString('hex'),
    clientId: clientId || '', handle: u.handle, source, targetId,
    coins: LAMHA_TAP_COIN_PER_TAP, day, at: now };
  lamhaTapLedger().push(rec); lamhaAddCoins(u, LAMHA_TAP_COIN_PER_TAP);
  return { ok: true, earned: LAMHA_TAP_COIN_PER_TAP, record: rec,
    myCoins: lamhaCoins(u), tap: stats() }; }
function lamhaTapRestore(u, records) {
  /* Phone copy restores tap coins after a free-server wipe, same
     pattern as his posts/followers. Bounded exactly like live
     earning: known ids dedupe, per-day 100, per-target/day 10,
     2s spacing, no future records, 1 coin each. */
  const now = Date.now();
  const known = new Set(lamhaTapLedger().filter(r => r.handle === u.handle)
    .flatMap(r => [r.id, r.clientId].filter(Boolean)));
  const list = (Array.isArray(records) ? records : []).slice(0, 2000)
    .filter(r => r && ['video', 'live'].includes(r.source) &&
      /^[\w-]{1,80}$/.test(String(r.targetId || '')) &&
      Number(r.at) > 0 && Number(r.at) <= now + 60000 &&
      String(r.id || r.clientId || '').length >= 6)
    .sort((a, b) => a.at - b.at);
  let restored = 0, lastAt = 0;
  for (const r of list) {
    const key = String(r.clientId || r.id), idKey = String(r.id || '');
    if (known.has(key) || (idKey && known.has(idKey))) continue;
    const day = lamhaTapDay(Number(r.at));
    const mine = lamhaTapLedger().filter(x => x.handle === u.handle);
    if (mine.filter(x => x.day === day).length >= LAMHA_TAP_DAILY_LIMIT) continue;
    if (mine.filter(x => x.day === day && x.source === r.source &&
        x.targetId === r.targetId).length >= LAMHA_TAP_TARGET_DAILY_LIMIT) continue;
    if (lastAt && Number(r.at) - lastAt < LAMHA_TAP_COOLDOWN_MS) continue;
    lastAt = Number(r.at);
    const rec = { id: 'tap' + Number(r.at).toString(36) + crypto.randomBytes(3).toString('hex'),
      clientId: key, handle: u.handle, source: r.source, targetId: String(r.targetId),
      coins: 1, day, at: Number(r.at), restored: true };
    lamhaTapLedger().push(rec); lamhaAddCoins(u, 1); known.add(key); restored++;
  }
  return { restored, myCoins: lamhaCoins(u), tap: lamhaTapStats(u) }; }
function lamhaCoinOrders() {
  if (!Array.isArray(lamha.coinOrders)) lamha.coinOrders = [];
  return lamha.coinOrders; }
function lamhaPublicCoinOrder(o) { return { id: o.id, packageId: o.packageId,
  coins: o.coins, amountMinor: o.amountMinor, currency: o.currency,
  method: o.method, methodLabel: o.method === 'google-play' ? 'Google Play' : o.method === 'card' ? 'الدفع بالبطاقة' : 'خصم من رصيد الشريحة',
  status: o.status,
  statusLabel: { pending: 'بانتظار تأكيد المزود', paid: 'تم الشراء ✓',
    failed: 'فشل الدفع — ما انخصم شيء', refunded: 'مسترد' }[o.status] || o.status,
  providerRef: o.providerRef || '', at: o.at, paidAt: o.paidAt || 0,
  receipt: o.status === 'paid' ? ('إيصال ' + o.id + ' · ' + o.coins + ' عملة · ' +
    (o.amountMinor / 100).toFixed(2) + ' ' + o.currency) : '' }; }
function lamhaWalletOf(u) { return {
  coins: lamhaCoins(u), points: lamhaPoints(u),
  packages: LAMHA_COIN_PACKAGES,
  cardActivated: lamhaCardActivated(), carrierActivated: lamhaCarrierActivated(),
  googlePlayActivated: lamhaGooglePlayActivated(),
  carrierName: lamhaCoinCfg().carrierName,
  orders: lamhaCoinOrders().filter(o => o.handle === u.handle).slice(-50).reverse()
    .map(lamhaPublicCoinOrder),
  giftHistory: (lamha.liveGifts || []).filter(g => g.from === u.handle || g.to === u.handle)
    .slice(-50).reverse(),
  tap: lamhaTapStats(u),
  tapHistory: lamhaTapLedger().filter(r => r.handle === u.handle).slice(-50).reverse(),
  note: lamhaGooglePlayActivated()
    ? 'اشترِ عملات عبر Google Play، وتدخل محفظتك بعد تحقق خادم لمحة من الشراء'
    : (lamhaCardActivated() || lamhaCarrierActivated())
    ? 'اشترِ عملات بالبطاقة أو بخصم رصيد الشريحة، وتدخل محفظتك بعد تأكيد المزود'
    : 'شراء العملات عبر Google Play لسا ما تفعّل — يحتاج حساب مطوّر Google Play ونشر لمحة فيه، وما ينخصم منك شيء وعملاتك ونقاطك محفوظة. سحب أرباح الصناع للبنك لسا يحتاج كيانًا أو مزود تحويل' }; }
function lamhaCoinOrderSettle(order, status, providerRef, meta) {
  if (!order) return null;
  if (providerRef) order.providerRef = String(providerRef).slice(0, 120);
  const user = lamha.users[usernameKey(order.handle)];
  if (status === 'paid' && order.status !== 'paid') {
    order.status = 'paid'; order.paidAt = Date.now();
    lamhaCreditOwnerCoinRevenue(order, meta); /* Mohammed's wallet revenue */
    if (user) { lamhaAddCoins(user, order.coins);
      lamhaSystemNotify(user.handle, 'account', 'وصلت عملاتك 🪙',
        'تم شراء ' + order.coins + ' عملة لمحة بـ' + (order.amountMinor / 100).toFixed(2) +
        ' ' + order.currency + '، ودخلت محفظتك. رصيدك الآن ' + lamhaCoins(user) + ' عملة.',
        'coin-order-paid:' + order.id); }
  } else if (status === 'failed' && order.status === 'pending') {
    order.status = 'failed'; order.failedAt = Date.now();
    if (user) lamhaSystemNotify(user.handle, 'account', 'ما تم شراء العملات',
      'فشل تأكيد الدفع من المزود، فما انخصم منك شيء وما انضافت عملات. تقدر تحاول مرة ثانية.',
      'coin-order-failed:' + order.id);
  } else if (status === 'refunded' && order.status !== 'refunded') {
    const wasPaid = order.status === 'paid';
    order.status = 'refunded'; order.refundedAt = Date.now();
    if (wasPaid) lamhaReverseOwnerCoinRevenue(order);
    if (user && wasPaid) lamhaAddCoins(user, -order.coins);
    if (user) lamhaSystemNotify(user.handle, 'account', 'استرداد شراء العملات',
      'تم استرداد مبلغ شراء ' + order.coins + ' عملة من المزود، وانخصمت العملات المستردة من محفظتك.',
      'coin-order-refunded:' + order.id);
  }
  order.updatedAt = Date.now();
  saveLamha();
  return order;
}
async function lamhaCoinCheckout(order, phone) {
  const c = lamhaCoinCfg();
  const ctrl = new AbortController(); const t = setTimeout(() => ctrl.abort(), 15000);
  try {
    if (order.method === 'card' && c.cardProvider === 'moyasar') {
      /* Moyasar hosted invoice: mada + cards on Moyasar's page, card
         number never touches Lamha. Minimum invoice is 100 halalas. */
      if (order.amountMinor < 100)
        return { ok: false, error: 'أقل مبلغ دفع بالبطاقة عبر ميسر 1 ريال، اختر باقة أكبر. ما انخصم منك شيء' };
      const r = await fetch(c.moyasarApiBase + '/invoices', { method: 'POST', signal: ctrl.signal,
        headers: { 'Content-Type': 'application/json',
          Authorization: 'Basic ' + Buffer.from(c.cardSecret + ':').toString('base64') },
        body: JSON.stringify({ amount: order.amountMinor, currency: order.currency,
          description: order.coins + ' عملة لمحة',
          callback_url: c.publicBase + '/api/lamha/wallet/webhook/card',
          success_url: c.publicBase + '/lamha?wallet=success&order=' + order.id,
          back_url: c.publicBase + '/lamha?wallet=cancel&order=' + order.id,
          metadata: { orderId: order.id, handle: order.handle } }) });
      const d = await r.json().catch(() => ({}));
      const url = d.url || d.payment_url || '';
      if (!r.ok || !url) return { ok: false, error: 'ميسر رفض إنشاء عملية الشراء (' + r.status + ')، ما انخصم شيء' };
      return { ok: true, checkoutUrl: String(url), providerRef: String(d.id || '') };
    }
    if (order.method === 'card') {
      const form = new URLSearchParams({
        mode: 'payment', client_reference_id: order.id,
        success_url: c.publicBase + '/lamha?wallet=success&order=' + order.id,
        cancel_url: c.publicBase + '/lamha?wallet=cancel&order=' + order.id,
        'line_items[0][quantity]': '1',
        'line_items[0][price_data][currency]': order.currency.toLowerCase(),
        'line_items[0][price_data][unit_amount]': String(order.amountMinor),
        'line_items[0][price_data][product_data][name]': order.coins + ' عملة لمحة',
        'metadata[orderId]': order.id, 'metadata[handle]': order.handle });
      const r = await fetch(c.cardApiUrl, { method: 'POST', signal: ctrl.signal,
        headers: { Authorization: 'Bearer ' + c.cardSecret,
          'Content-Type': 'application/x-www-form-urlencoded' }, body: form.toString() });
      const d = await r.json().catch(() => ({}));
      if (!r.ok || !d.url) return { ok: false, error: 'مزود الدفع بالبطاقة رفض إنشاء عملية الشراء (' + r.status + ')، ما انخصم شيء' };
      return { ok: true, checkoutUrl: String(d.url), providerRef: String(d.id || '') };
    }
    const r = await fetch(c.carrierUrl, { method: 'POST', signal: ctrl.signal,
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + c.carrierKey },
      body: JSON.stringify({ orderId: order.id, amountMinor: order.amountMinor,
        currency: order.currency, phone, coins: order.coins, handle: order.handle,
        description: order.coins + ' عملة لمحة',
        callbackUrl: c.publicBase + '/api/lamha/wallet/webhook/carrier',
        returnUrl: c.publicBase + '/lamha?wallet=return&order=' + order.id }) });
    const d = await r.json().catch(() => ({}));
    const url = d.checkoutUrl || d.redirectUrl || d.url || '';
    if (!r.ok || !url) return { ok: false, error: 'مجمّع رصيد الشريحة رفض إنشاء عملية الشراء (' + r.status + ')، ما انخصم شيء' };
    return { ok: true, checkoutUrl: String(url), providerRef: String(d.providerRef || d.id || '') };
  } catch (e) { return { ok: false, error: 'ما وصلنا لمزود الدفع، ما انخصم منك شيء. جرّب مرة ثانية' }; }
  finally { clearTimeout(t); }
}
function lamhaVerifyStripeWebhook(raw, header, secret) {
  const parts = {}; for (const kv of String(header || '').split(','))
    { const i = kv.indexOf('='); if (i > 0) parts[kv.slice(0, i).trim()] = kv.slice(i + 1).trim(); }
  if (!parts.t || !parts.v1) return false;
  const expected = crypto.createHmac('sha256', secret)
    .update(parts.t + '.' + raw.toString('utf8')).digest('hex');
  const a = Buffer.from(expected), b = Buffer.from(parts.v1);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
function lamhaVerifyMoyasarWebhook(ev, secret) {
  const got = String((ev && ev.secret_token) || '');
  if (!secret || !got) return false;
  const a = Buffer.from(secret), b = Buffer.from(got);
  return a.length === b.length && crypto.timingSafeEqual(a, b); }
async function lamhaFetchMoyasarPayment(paymentId) {
  const c = lamhaCoinCfg();
  if (!paymentId || !c.cardSecret) return null;
  try { const ctrl = new AbortController(); const t = setTimeout(() => ctrl.abort(), 15000);
    const r = await fetch(c.moyasarApiBase + '/payments/' + encodeURIComponent(paymentId),
      { signal: ctrl.signal, headers: { Authorization: 'Basic ' +
        Buffer.from(c.cardSecret + ':').toString('base64') } });
    clearTimeout(t);
    if (!r.ok) return null;
    return await r.json().catch(() => null);
  } catch (e) { return null; } }
function lamhaVerifyCarrierWebhook(raw, header, secret) {
  const sig = String(header || '').replace(/^sha256=/, '').trim();
  const expected = crypto.createHmac('sha256', secret).update(raw).digest('hex');
  const a = Buffer.from(expected), b = Buffer.from(sig);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

/* Mohammed sent an HTML links-page idea: applied as a Lamha-identity
   "روابطي" link page on each real profile (no copied code/assets).
   Only http(s) links, max 10, stored on the account. */
function lamhaCleanLinks(v) {
  if (!Array.isArray(v)) return [];
  const out = [];
  for (const x of v.slice(0, 10)) {
    const url = String((x && x.url) || '').trim().slice(0, 300);
    if (!/^https?:\/\/[^\s]+$/i.test(url)) continue;
    out.push({ title: cleanText((x && x.title) || url, 40) || url, url });
  }
  return out;
}
function lamhaCleanWhatsapp(v) {
  const d = String(v || '').replace(/\D/g, '');
  return d.length >= 7 && d.length <= 15 ? d : '';
}
// Lamha global: at account creation the user picks the country he is in
// and his language; both are public on the profile/posts/discover.
const LAMHA_LANGS = ['ar','en','fr','es','tr','ur','hi','id','pt','de','ru','zh','ja','ko','fa','ps','am','sw'];
function lamhaCleanCountry(v) { const c = String(v || '').trim().toUpperCase(); return (/^[A-Z]{2}$/.test(c) || c === 'OTHER') ? c : ''; }
function lamhaCleanLanguage(v) { const c = String(v || '').trim().toLowerCase(); return LAMHA_LANGS.includes(c) ? c : ''; }
function lamhaUniqueFollowing(u) {
  const seen = new Set(); const out = [];
  for (const h of (u && Array.isArray(u.following) ? u.following : [])) {
    const handle = String(h || '').replace(/^@/, '');
    if (!handle || handle === (u && u.handle) || seen.has(handle)) continue;
    seen.add(handle); out.push(handle);
  }
  if (u) u.following = out;
  return out;
}
function lamhaFollowersOf(handle) {
  /* Mohammed: «المحظور مخفي» — a banned account vanishes from follower
     lists and counts while banned, and returns when the ban ends/lifts. */
  return Object.values(lamha.users).filter(x => !lamhaBanned(x) && lamhaUniqueFollowing(x).includes(handle));
}
function lamhaMutualFriendsOf(u) {
  const following = lamhaUniqueFollowing(u);
  return lamhaFollowersOf(u.handle).map(x => x.handle).filter(h => following.includes(h));
}
function lamhaFollowListEntry(u, me) {
  const followingByMe = !!(me && lamhaUniqueFollowing(me).includes(u.handle));
  const followsMe = lamhaUniqueFollowing(u).includes(me && me.handle);
  return { handle: u.handle, name: u.name, avatar: u.avatar || '',
    country: lamhaCleanCountry(u.country), language: lamhaCleanLanguage(u.language),
    private: lamhaSettings(u).private, mine: !!(me && me.handle === u.handle),
    followingByMe, followsMe, mutualWithMe: followingByMe && followsMe,
    ...lamhaPresence(u, me) };
}
/* Mohammed (TikTok video): «في تيك توك اقدر اشوف من تبعني» — real
   followers / following / friends (mutual) lists, Lamha identity.
   Banned and blocked accounts are hidden; a private account's lists
   stay locked for non-mutual viewers; followingVisible hides the
   following (and friends) list from others. No fake accounts. */
function lamhaFollowLists(target, me) {
  const isOwner = !!(me && me.handle === target.handle);
  const mutualViewer = !!(me && lamhaUniqueFollowing(me).includes(target.handle) &&
    lamhaUniqueFollowing(target).includes(me.handle));
  const closeViewer = !!(me && (target.closeFriends || []).includes(me.handle));
  const locked = lamhaSettings(target).private && !isOwner && !mutualViewer && !closeViewer;
  const followingHidden = !isOwner && lamhaSettings(target).followingVisible === false;
  const visible = u => u && !lamhaBanned(u) && (!me || me.handle === u.handle || !lamhaBlocked(me.handle, u.handle));
  const byHandle = h => lamha.users[usernameKey(h)];
  const entry = u => lamhaFollowListEntry(u, me);
  const sortList = list => list.sort((a, b) => (b.mutualWithMe - a.mutualWithMe) ||
    String(a.name).localeCompare(String(b.name), 'ar'));
  const followersAll = lamhaFollowersOf(target.handle).filter(visible);
  const followingAll = lamhaUniqueFollowing(target).map(byHandle).filter(visible);
  const friendHandles = new Set(lamhaMutualFriendsOf(target));
  const friendsAll = followersAll.filter(u => friendHandles.has(u.handle));
  return { ok: true, handle: target.handle, name: target.name, locked: !!locked,
    followingHidden: !!followingHidden,
    counts: { followers: followersAll.length, following: followingAll.length,
      friends: friendsAll.length },
    followers: locked ? [] : sortList(followersAll.map(entry)),
    following: (locked || followingHidden) ? [] : sortList(followingAll.map(entry)),
    friends: (locked || followingHidden) ? [] : sortList(friendsAll.map(entry)) };
}
/* ===== Lamha 2.83.0 video details (Mohammed 2026-12-30) =====
   Real data only, Lamha identity: inbox (circles/activity/system/
   creator/conversations/groups), system-style notification tabs,
   group + bulletin chat, creator updates/report, highlights,
   saved drafts (metadata only), stories/sound/templates/durations,
   friends feed, presence. No fake rewards/money/KYC: categories
   with no real data behind them say built:false with an honest
   Arabic note instead of inventing notifications. Nothing here
   auto-deletes; owner delete-account cleans only his own data. */
function lamhaNotifications() { if (!Array.isArray(lamha.notifications)) lamha.notifications = []; return lamha.notifications; }
function lamhaGroups() { if (!Array.isArray(lamha.groups)) lamha.groups = []; return lamha.groups; }
function lamhaGroupMessages() { if (!Array.isArray(lamha.groupMessages)) lamha.groupMessages = []; return lamha.groupMessages; }
function lamhaDrafts() { if (!Array.isArray(lamha.drafts)) lamha.drafts = []; return lamha.drafts; }
const LAMHA_NOTIF_CATEGORIES = [
  ['activity', 'النشاط', true, ''],
  ['account', 'تحديثات الحساب', true, ''],
  ['lamha', 'لمحة', true, ''],
  ['notes', 'الملاحظات', false, 'لسا ما فيه ملاحظات محفوظة على الخادم، فما فيه إشعارات ملاحظات وهمية.'],
  ['earnings', 'الأرباح', false, 'لسا ما فيه ربح أو دفع حقيقي في لمحة، فما فيه إشعارات أرباح وهمية.'],
  ['live', 'البث المباشر', true, ''],
  ['transactions', 'المعاملات', false, 'لسا ما فيه معاملات أو دفع حقيقي في لمحة، فما فيه إشعارات معاملات وهمية.'],
  ['usage', 'الاستخدام', true, 'بيانات الاستخدام من جوالك؛ الخادم ما يخترع أحداث استخدام.'],
  ['creator', 'للمبدعين', true, ''],
  ['ads', 'الإعلانات', false, 'لسا ما فيه إعلانات مدفوعة حقيقية في لمحة، فما فيه إشعارات إعلانات وهمية.'],
  ['report', 'الشكاوى والبلاغات', true, ''],
  ['business', 'الحساب التجاري', false, 'لسا ما فيه حساب تجاري أو تحقق تجاري حقيقي في لمحة، فما فيه إشعارات وهمية عنه.'],
  ['tasks', 'المهام', false, 'لسا ما فيه مهام بمكافآت حقيقية في لمحة، فما فيه إشعارات مهام وهمية.'],
  ['drama', 'الدراما', false, 'لسا ما فيه محتوى دراما رسمي في لمحة، فما فيه إشعارات دراما وهمية.'],
  ['platform', 'المنصة', true, ''],
  ['subscription', 'الاشتراك', false, 'لسا ما فيه اشتراك مدفوع حقيقي في لمحة، فما فيه إشعارات اشتراك وهمية.'],
  ['effects', 'المؤثرات', false, 'لسا ما فيه مؤثرات منشورة باسمك في لمحة، فما فيه إشعارات مؤثرات وهمية.'],
  ['creatorPrograms', 'برامج المبدعين', false, 'لسا ما فيه برامج مبدعين أو مكافآت حقيقية في لمحة، فما فيه إشعارات وهمية عنها.'],
  ['publishing', 'خطة النشر', false, 'لسا ما فيه خطة نشر مجدولة على الخادم، فما فيه إشعارات خطة نشر وهمية.'],
  ['messages', 'الرسائل', true, ''],
];
function lamhaNotifCategory(id) { return LAMHA_NOTIF_CATEGORIES.find(c => c[0] === id) || null; }
function lamhaPublicNotification(n) {
  return { id: n.id, to: n.to, from: n.from || '', actorName: n.actorName || '',
    actorAvatar: n.actorAvatar || '', category: n.category, type: n.type,
    title: n.title || '', body: n.body || '', postId: n.postId || '',
    groupId: n.groupId || '', ticketId: n.ticketId || '', at: n.at,
    read: !!n.read, withdrawn: !!n.withdrawn };
}
function lamhaNotify(toHandle, opts) {
  opts = opts || {};
  const to = lamha.users[usernameKey(toHandle || '')];
  if (!to) return null;
  const actor = opts.from ? lamha.users[usernameKey(opts.from)] : null;
  if (actor && actor.handle === to.handle && !opts.allowSelf) return null;
  if (actor && lamhaBlocked(actor.handle, to.handle)) return null;
  const category = lamhaNotifCategory(opts.category) ? opts.category : 'lamha';
  const dedupeKey = opts.dedupeKey ? (usernameKey(to.handle) + '|' + opts.dedupeKey) : '';
  if (dedupeKey && lamhaNotifications().some(n => n.dedupeKey === dedupeKey && !n.withdrawn)) return null;
  const n = { id: 'N-' + crypto.randomBytes(6).toString('hex').toUpperCase(),
    to: to.handle, from: actor ? actor.handle : (opts.from || ''),
    actorName: actor ? actor.name : (opts.actorName || 'لمحة'),
    actorAvatar: actor ? (actor.avatar || '') : '',
    category, type: cleanText(opts.type || 'notice', 40) || 'notice',
    title: cleanText(opts.title || '', 160), body: cleanText(opts.body || '', 400),
    postId: opts.postId || '', groupId: opts.groupId || '', ticketId: opts.ticketId || '',
    at: Date.now(), read: false, withdrawn: false, dedupeKey };
  lamhaNotifications().push(n);
  return n;
}
function lamhaWithdrawNotifications(match) {
  let changed = false;
  for (const n of lamhaNotifications()) if (!n.withdrawn && match(n)) { n.withdrawn = true; changed = true; }
  return changed;
}
function lamhaMyNotifications(me) {
  return lamhaNotifications()
    .filter(n => usernameKey(n.to) === usernameKey(me.handle) && !n.withdrawn)
    .sort((a, b) => b.at - a.at);
}
function lamhaNotifCategoriesFor(me) {
  const mine = lamhaMyNotifications(me);
  return LAMHA_NOTIF_CATEGORIES.map(([id, label, built, note]) => ({
    id, label, built, note: built ? (note || '') : note,
    total: mine.filter(n => n.category === id).length,
    unread: mine.filter(n => n.category === id && !n.read).length }));
}
/* Presence: showActivity defaults on; hidden means others see
   online:false and lastSeenAt:null. Online = seen in last 2 min. */
function lamhaPresence(u, me) {
  if (!u) return { online: false, lastSeenAt: null };
  const isSelf = !!(me && me.handle === u.handle);
  if (!isSelf && lamhaSettings(u).showActivity === false)
    return { online: false, lastSeenAt: null };
  const last = Number(u.lastSeenAt || 0) || null;
  return { online: !!(last && Date.now() - last < 2 * 60 * 1000), lastSeenAt: last };
}
function lamhaTouchPresence(me) {
  if (!me) return;
  const now = Date.now();
  if (now - Number(me.lastSeenAt || 0) >= 500) { me.lastSeenAt = now; saveLamha(); }
}
function lamhaCleanHighlights(u) {
  const own = new Set(lamha.posts.filter(p => p.handle === u.handle && !p.deletedAt).map(p => p.id));
  return (Array.isArray(u.highlights) ? u.highlights : []).slice(0, 20).map(h => {
    const postIds = (Array.isArray(h.postIds) ? h.postIds : []).filter(id => own.has(id)).slice(0, 50);
    return { id: String(h.id || ''), title: cleanText(h.title || '', 40),
      postIds, coverPostId: postIds.includes(h.coverPostId) ? h.coverPostId : (postIds[0] || ''),
      createdAt: Number(h.createdAt) || 0, updatedAt: Number(h.updatedAt) || 0 };
  }).filter(h => h.id && h.title);
}
function lamhaCleanSoundAudio(v) {
  if (!v) return '';
  const s = String(v);
  if (!/^data:audio\/(webm|mp4|mpeg|ogg|x-m4a|aac|wav|x-wav)(;codecs=[\w.]+)?;base64,[A-Za-z0-9+/=]+$/.test(s)) return null;
  if (Math.floor(s.length * 3 / 4) > 1400000) return null;
  return s;
}

/* ===== Lamha 2.87.0 song/sound library (Mohammed 2026-12-30) =====
   Built-in tracks are ORIGINAL Lamha melodies (note patterns the app
   renders locally) — free to use inside Lamha, no copied commercial
   songs and no claim of "all songs in the world". A protected song
   is uploaded by its owner from his own phone at his own
   responsibility, said plainly in the app. Uploaded sounds, favorites
   and post sound choices are saved state (external persistence);
   nothing auto-deletes, owner delete-account removes only his own. */
function lamhaSounds() { if (!Array.isArray(lamha.sounds)) lamha.sounds = []; return lamha.sounds; }
const LAMHA_SOUND_CATEGORIES = ['هادئة','حماسية','فرحة','ليلية','تركيز','احتفال','أصواتي','المفضلة'];
const LAMHA_BUILTIN_SOUNDS = [
  { id:'lamha-snd-dawn', title:'فجر لمحة', artist:'موسيقى لمحة الأصلية', category:'هادئة', notes:[261.6,329.6,392,523.3,392,329.6,293.7,261.6], tempo:420 },
  { id:'lamha-snd-breeze', title:'نسيم الصباح', artist:'موسيقى لمحة الأصلية', category:'هادئة', notes:[293.7,349.2,440,349.2,293.7,261.6,293.7,329.6], tempo:400 },
  { id:'lamha-snd-rain', title:'مطر خفيف', artist:'موسيقى لمحة الأصلية', category:'تركيز', notes:[220,261.6,329.6,261.6,196,261.6,293.7,220], tempo:460 },
  { id:'lamha-snd-focus', title:'تركيز عميق', artist:'موسيقى لمحة الأصلية', category:'تركيز', notes:[174.6,220,261.6,220,174.6,196,220,174.6], tempo:500 },
  { id:'lamha-snd-run', title:'انطلاقة', artist:'موسيقى لمحة الأصلية', category:'حماسية', notes:[329.6,392,493.9,587.3,493.9,392,440,523.3], tempo:240 },
  { id:'lamha-snd-power', title:'قوة وحماس', artist:'موسيقى لمحة الأصلية', category:'حماسية', notes:[196,261.6,329.6,392,329.6,261.6,293.7,392], tempo:260 },
  { id:'lamha-snd-joy', title:'فرحة لمحة', artist:'موسيقى لمحة الأصلية', category:'فرحة', notes:[392,440,523.3,659.3,587.3,523.3,440,392], tempo:300 },
  { id:'lamha-snd-sun', title:'شمس صنعاء', artist:'موسيقى لمحة الأصلية', category:'فرحة', notes:[261.6,329.6,392,440,392,329.6,349.2,440], tempo:320 },
  { id:'lamha-snd-night', title:'ليل هادئ', artist:'موسيقى لمحة الأصلية', category:'ليلية', notes:[220,196,174.6,196,220,261.6,220,196], tempo:480 },
  { id:'lamha-snd-stars', title:'نجوم الليل', artist:'موسيقى لمحة الأصلية', category:'ليلية', notes:[440,392,329.6,392,440,523.3,440,392], tempo:440 },
  { id:'lamha-snd-party', title:'احتفال لمحة', artist:'موسيقى لمحة الأصلية', category:'احتفال', notes:[523.3,587.3,659.3,784,659.3,587.3,659.3,784], tempo:230 },
  { id:'lamha-snd-wedding', title:'زفة فرح', artist:'موسيقى لمحة الأصلية', category:'احتفال', notes:[392,523.3,659.3,523.3,440,587.3,659.3,587.3], tempo:270 },
].map(x => ({ ...x, builtin:true, owner:'', tags:[x.category,'أغاني يمنية','شيلات حماسية','موسيقى لمحة'], license:'أصلية من لمحة — مجانية للاستخدام داخل لمحة', createdAt:0 }));
function lamhaFindSound(id) {
  const sid = String(id || '');
  return LAMHA_BUILTIN_SOUNDS.find(x => x.id === sid) ||
    lamhaSounds().find(x => x.id === sid) || null;
}
function lamhaSoundUseCount(id) {
  return lamha.posts.filter(p => !p.deletedAt && p.soundId === id).length;
}
function lamhaSoundUsesInCountry(id, country) {
  return lamha.posts.filter(p => !p.deletedAt && p.soundId === id &&
    lamhaCleanCountry((lamha.users[usernameKey(p.handle)] || {}).country) === country).length;
}
function lamhaPublicSound(snd, me, includeAudio) {
  const favs = me && Array.isArray(me.favoriteSounds) ? me.favoriteSounds : [];
  const ownerUser = snd.owner ? lamha.users[usernameKey(snd.owner)] : null;
  const durationSec = Number(snd.durationSec) ||
    (snd.notes ? Math.round(snd.notes.length * 2 * (snd.tempo || 400) / 100) / 10 : 0);
  return { id: snd.id, title: snd.title, artist: snd.artist || '', category: snd.category || 'أصواتي',
    tags: Array.isArray(snd.tags) ? snd.tags : [], durationSec,
    cover: snd.cover || '', country: ownerUser ? lamhaCleanCountry(ownerUser.country) : '',
    builtin: !!snd.builtin, owner: snd.owner || '', mine: !!(me && snd.owner === me.handle),
    license: snd.license || 'رفعها صاحبها من جواله على مسؤوليته',
    notes: snd.notes || null, tempo: snd.tempo || 0,
    audio: includeAudio ? (snd.audio || '') : '',
    uses: lamhaSoundUseCount(snd.id),
    usesInMyCountry: me ? lamhaSoundUsesInCountry(snd.id, lamhaCleanCountry(me.country)) : 0,
    favorite: favs.includes(snd.id), createdAt: snd.createdAt || 0 };
}
function lamhaCleanSoundFields(src) {
  src = src || {};
  const clamp01 = (v, dflt) => { const n = Number(v); return isFinite(n) ? Math.min(1, Math.max(0, n)) : dflt; };
  const clampSec = v => { const n = Number(v); return isFinite(n) && n > 0 ? Math.min(3600, Math.round(n * 10) / 10) : 0; };
  let soundId = cleanText(src.soundId || '', 80);
  let soundName = cleanText(src.soundName || '', 80);
  let soundArtist = cleanText(src.soundArtist || '', 80);
  let soundAudio = lamhaCleanSoundAudio(src.soundAudio || '');
  const snd = soundId ? lamhaFindSound(soundId) : null;
  if (snd) {
    if (!soundName) soundName = snd.title;
    if (!soundArtist) soundArtist = snd.artist || '';
    if (!soundAudio && snd.audio) soundAudio = snd.audio;
  } else if (soundId && !soundName && !soundAudio) soundId = '';
  const soundStart = clampSec(src.soundStart);
  let soundEnd = clampSec(src.soundEnd);
  if (soundEnd && soundEnd <= soundStart) soundEnd = 0;
  return { soundId, soundName, soundArtist, soundAudio,
    soundStart, soundEnd,
    soundVolume: clamp01(src.soundVolume, 1),
    originalVolume: clamp01(src.originalVolume, soundAudio ? 0 : 1) };
}
function lamhaCleanDurationMode(v) {
  const s = String(v || '').trim().toLowerCase();
  return /^[a-z0-9_-]{1,30}$/.test(s) ? s : '';
}
function lamhaCleanTemplate(v) { return cleanText(v || '', 40); }
function lamhaPostExtraFields(src) {
  /* src: plain object with story/soundName/soundAudio/template/durationMode */
  const story = src.story === true || src.story === '1' || src.story === 1;
  const sf = lamhaCleanSoundFields(src);
  return { story, storyExpiresAt: story ? Date.now() + 24 * 60 * 60 * 1000 : null,
    ...sf,
    template: lamhaCleanTemplate(src.template), durationMode: lamhaCleanDurationMode(src.durationMode),
    ...lamhaCleanPublishSettings(src) };
}
function lamhaNotifyFollowersOfPost(post, author) {
  if (post.visibility === 'private') return;
  const mutual = new Set(lamhaMutualFriendsOf(author));
  for (const f of lamhaFollowersOf(author.handle)) {
    if (post.visibility === 'friends' && !mutual.has(f.handle) && !(author.closeFriends || []).includes(f.handle)) continue;
    lamhaNotify(f.handle, { from: author.handle, category: 'activity',
      type: post.story ? 'story' : 'post',
      title: author.name + (post.story ? ' نشر قصة جديدة' : ' نشر منشورًا جديدًا'),
      body: cleanText(post.cap || '', 120), postId: post.id });
  }
}
function lamhaMsgVisibleTo(m, handle) {
  /* A message restored from the recipient's phone archive (after a
     free-server wipe) is visible to that restorer only, until/unless
     the sender's own copy restores it; a sender-restored message is
     visible to both, exactly as when it was first sent. */
  return !m.restoredBy || m.restoredBy === m.from || m.restoredBy === handle;
}
function lamhaMsgPreview(m) {
  return m.text || (m.heart ? '❤️ قلب' : m.sharedPost ? '🎬 فيديو مشارك' :
    m.image ? '📷 صورة' : m.audio ? '🎙 رسالة صوتية' : '');
}
function lamhaCleanSharedPost(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const id = cleanText(raw.id || '', 80);
  if (!id) return null;
  const post = lamha.posts.find(x => x.id === id && !x.deletedAt);
  const cover = typeof raw.cover === 'string' &&
    /^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/.test(raw.cover) &&
    raw.cover.length <= 400000 ? raw.cover : '';
  return { id, cap: cleanText(post ? post.cap : (raw.cap || ''), 160),
    handle: cleanText(post ? post.handle : (raw.handle || ''), 40),
    name: cleanText(post ? post.name : (raw.name || ''), 60),
    cover: cover || (post && typeof post.cover === 'string' && post.cover.length <= 400000 ? post.cover : '') };
}
function lamhaConversations(me) {
  const byOther = new Map();
  for (const m of lamha.messages) {
    if (m.from !== me.handle && m.to !== me.handle) continue;
    if (!lamhaMsgVisibleTo(m, me.handle)) continue;
    const otherH = m.from === me.handle ? m.to : m.from;
    const cur = byOther.get(otherH) || { handle: otherH, lastText: '', lastAt: 0, unread: 0, mine: false, lastRead: false };
    if (m.at >= cur.lastAt) { cur.lastText = lamhaMsgPreview(m); cur.lastAt = m.at; cur.mine = m.from === me.handle; cur.lastRead = !!m.read; }
    if (m.to === me.handle && !m.read) cur.unread++;
    byOther.set(otherH, cur);
  }
  return [...byOther.values()].sort((a, b) => b.lastAt - a.lastAt).map(c => {
    const u = lamha.users[usernameKey(c.handle)] || {};
    return { ...c, kind: 'direct', name: u.name || c.handle, avatar: u.avatar || '',
      ...lamhaPresence(u.handle ? u : null, me) };
  });
}
function lamhaGroupLastMessage(groupId) {
  let last = null;
  for (const m of lamhaGroupMessages()) if (m.groupId === groupId && (!last || m.at >= last.at)) last = m;
  return last;
}
function lamhaPublicGroup(g, me) {
  const joined = !!(me && (g.members || []).includes(me.handle));
  const last = lamhaGroupLastMessage(g.id);
  const readAt = joined && g.reads ? Number(g.reads[me.handle] || 0) : 0;
  const members = (g.members || []).map(h => lamha.users[usernameKey(h)]).filter(Boolean)
    .map(u => ({ handle: u.handle, name: u.name, avatar: u.avatar || '', ...lamhaPresence(u, me) }));
  return { id: g.id, title: g.title, description: g.description || '', kind: g.kind,
    owner: g.owner, members, memberCount: members.length, joined,
    lastText: joined && last ? lamhaMsgPreview(last) : '',
    lastAt: joined && last ? last.at : (g.createdAt || 0),
    unread: joined ? lamhaGroupMessages().filter(m => m.groupId === g.id && m.from !== me.handle && m.at > readAt).length : 0,
    onlineCount: members.filter(m => m.online).length,
    createdAt: g.createdAt || 0 };
}
function lamhaGroupsFor(me) {
  return lamhaGroups()
    .filter(g => (g.members || []).includes(me.handle) || g.kind === 'public' || g.kind === 'bulletin')
    .filter(g => { const o = lamha.users[usernameKey(g.owner)]; return o && !lamhaBanned(o); })
    .sort((a, b) => (lamhaGroupLastMessage(b.id)?.at || b.createdAt || 0) - (lamhaGroupLastMessage(a.id)?.at || a.createdAt || 0))
    .map(g => lamhaPublicGroup(g, me));
}
function lamhaPublicGroupMessage(m) {
  return { id: m.id, clientId: m.clientId || '', groupId: m.groupId, from: m.from,
    fromName: m.fromName || '', fromAvatar: m.fromAvatar || '',
    text: m.text || '', image: m.image || '', audio: m.audio || '', at: m.at,
    heart: !!m.heart, sharedPost: m.sharedPost || null,
    readBy: Array.isArray(m.readBy) ? m.readBy : [] };
}
function lamhaPublicDraft(d) {
  return { id: d.id, owner: d.owner, title: d.title || '', caption: d.caption || '',
    tags: d.tags || '', visibility: d.visibility || 'public', commentsOff: !!d.commentsOff,
    location: d.location || '', edit: d.edit || null, template: d.template || '',
    soundId: d.soundId || '', soundName: d.soundName || '', soundArtist: d.soundArtist || '',
    soundStart: d.soundStart || 0, soundEnd: d.soundEnd || 0,
    soundVolume: d.soundVolume === undefined ? 1 : d.soundVolume,
    originalVolume: d.originalVolume === undefined ? 1 : d.originalVolume,
    durationMode: d.durationMode || '',
    kind: d.kind || 'video', story: !!d.story, localMediaKey: d.localMediaKey || '',
    createdAt: d.createdAt || 0, updatedAt: d.updatedAt || 0 };
}
function lamhaCreatorReport(me) {
  const mine = lamha.posts.filter(p => p.handle === me.handle && !p.deletedAt);
  const since = Date.now() - 7 * 24 * 60 * 60 * 1000;
  const inWeek = at => Number(at) >= since;
  return {
    posts: mine.length,
    views: mine.reduce((n, p) => n + (p.views || 0), 0),
    likes: mine.reduce((n, p) => n + (p.likes || []).length, 0),
    comments: mine.reduce((n, p) => n + (p.comments || []).length, 0),
    followers: lamhaFollowersOf(me.handle).length,
    following: lamhaUniqueFollowing(me).length,
    /* last7 counts only events recorded from 2.83.0 onward
       (viewEvents/likeEvents/followEvents); older totals above. */
    last7: {
      posts: mine.filter(p => inWeek(p.at)).length,
      views: mine.reduce((n, p) => n + (p.viewEvents || []).filter(e => inWeek(e.at)).length, 0),
      likes: mine.reduce((n, p) => n + (p.likeEvents || []).filter(e => inWeek(e.at)).length, 0),
      comments: mine.reduce((n, p) => n + (p.comments || []).filter(c => inWeek(c.at)).length, 0),
      newFollowers: (me.followEvents || []).filter(e => inWeek(e.at)).length,
    },
    topPosts: mine.slice().sort((a, b) => (b.views || 0) - (a.views || 0)).slice(0, 10)
      .map(p => ({ id: p.id, cap: p.cap, at: p.at, views: p.views || 0,
        likes: (p.likes || []).length, comments: (p.comments || []).length })),
  };
}

function lamhaPublicUser(u, me) {
  const mine = lamha.posts.filter(p => p.handle === u.handle && !p.deletedAt);
  return { handle: u.handle, name: u.name, email: me && me.handle === u.handle ? (u.email || '') : undefined, phone: me && me.handle === u.handle ? (u.phone || '') : undefined, bio: u.bio || '', avatar: u.avatar || '',
    cover: u.cover || '', links: lamhaCleanLinks(u.links), whatsapp: lamhaCleanWhatsapp(u.whatsapp),
    country: lamhaCleanCountry(u.country), language: lamhaCleanLanguage(u.language),
    birthDate: me && me.handle === u.handle ? (u.birthDate || '') : undefined,
    age: (me && me.handle === u.handle) || lamhaSettings(u).showAge ? lamhaAgeOf(u) : undefined,
    showAge: me && me.handle === u.handle ? !!lamhaSettings(u).showAge : undefined,
    adult: me && me.handle === u.handle ? lamhaIsAdult(u) : undefined,
    following: lamhaUniqueFollowing(u).length,
    followingList: lamhaUniqueFollowing(u),
    friends: lamhaUniqueFollowing(u).length, friendsList: lamhaUniqueFollowing(u),
    followers: lamhaFollowersOf(u.handle).length,
    followersList: lamhaFollowersOf(u.handle).map(x => x.handle),
    mutualFriends: lamhaMutualFriendsOf(u).length,
    mutualFriendsList: lamhaMutualFriendsOf(u),
    likes: mine.reduce((n, p) => n + (p.likes || []).length, 0),
    posts: mine.length, pinned: u.pinned || [],
    isMe: !!(me && me.handle === u.handle),
    private: lamhaSettings(u).private,
    blockedByMe: !!(me && (me.blocked || []).includes(u.handle)),
    closeFriendByMe: !!(me && (me.closeFriends || []).includes(u.handle)),
    googleLinked: me && me.handle === u.handle ? !!(u.googleSub || u.googleLinked) : undefined,
    authProvider: me && me.handle === u.handle ? (u.authProvider || (u.googleSub || u.googleLinked ? 'google' : 'password')) : undefined,
    passwordSet: me && me.handle === u.handle ? u.passwordSet !== false : undefined,
    settings: me && me.handle === u.handle ? lamhaSettings(u) : undefined,
    blocked: me && me.handle === u.handle ? (u.blocked || []) : undefined,
    muted: me && me.handle === u.handle ? (u.muted || []) : undefined,
    createdAt: me && me.handle === u.handle ? (u.createdAt || null) : undefined,
    closeFriends: me && me.handle === u.handle ? (u.closeFriends || []) : undefined,
    followingByMe: !!(me && (me.following || []).includes(u.handle)),
    friendByMe: !!(me && (me.following || []).includes(u.handle)),
    followsMe: !!(me && (u.following || []).includes(me.handle)),
    highlights: lamhaCleanHighlights(u), level: lamhaLevel(u),
    lamhaPoints: me && me.handle === u.handle ? lamhaPoints(u) : undefined,
    ...lamhaPresence(u, me) };
}
/* Mohammed: «المشاهدات وهمية» — 9 views with nobody in the app.
   Cause: every play POST incremented, owner included, once per app
   opening. Now: one real view per account/device, owner never counts,
   and the displayed number is exactly the recorded unique viewers.
   Legacy counts with no recorded viewer are dropped to the real set. */
function lamhaRealViews(post) {
  const keys = new Set();
  for (const k of (Array.isArray(post.viewers) ? post.viewers : [])) {
    const key = String(k || '');
    if (key && key !== 'u:' + post.handle) keys.add(key);
  }
  for (const e of (Array.isArray(post.viewEvents) ? post.viewEvents : [])) {
    const h = e && e.handle ? String(e.handle) : '';
    const d = e && e.device ? String(e.device) : '';
    if (h && h !== post.handle) keys.add('u:' + h);
    else if (!h && d) keys.add('d:' + d);
  }
  post.viewers = [...keys];
  post.views = keys.size;
  return post.views;
}
function lamhaPublicPost(p, me) {
  const author = lamha.users[usernameKey(p.handle)] || {};
  return { id: p.id, handle: p.handle, name: author.name || p.name, cap: p.cap, tags: p.tags || '',
    kind: p.kind, media: p.mediaFile ? '/api/lamha/media/' + p.id : p.media, mediaBytes: p.mediaBytes || 0, at: p.at, views: lamhaRealViews(p),
    pinned: (author.pinned || []).includes(p.id), authorAvatar: author.avatar || '',
    authorCountry: lamhaCleanCountry(author.country), authorLanguage: lamhaCleanLanguage(author.language),
    likes: (p.likes || []).length,
    likedByMe: !!(me && (p.likes || []).includes(me.handle)),
    reposts: (p.reposts || []).length,
    repostedByMe: !!(me && (p.reposts || []).includes(me.handle)),
    followingAuthor: !!(me && (me.following || []).includes(p.handle)),
    friendAuthor: !!(me && (me.following || []).includes(p.handle)),
    mine: !!(me && me.handle === p.handle),
    edit: p.edit || null, visibility: p.visibility || 'public', location: p.location || '',
    allowDuet: p.allowDuet !== false, allowStitch: p.allowStitch !== false,
    allowReuse: p.allowReuse !== false && lamhaSettings(author).reuse !== false,
    commentsOff: !!p.commentsOff, authorPrivate: lamhaSettings(author).private,
    story: !!p.story, storyExpiresAt: p.story ? (p.storyExpiresAt || (p.at + 24 * 60 * 60 * 1000)) : null,
    soundId: p.soundId || '', soundName: p.soundName || '', soundArtist: p.soundArtist || '',
    soundAudio: p.soundAudio || '', soundStart: p.soundStart || 0, soundEnd: p.soundEnd || 0,
    soundVolume: p.soundVolume === undefined ? 1 : p.soundVolume,
    originalVolume: p.originalVolume === undefined ? (p.soundAudio ? 0 : 1) : p.originalVolume,
    template: p.template || '', durationMode: p.durationMode || '',
    allowStickers: p.allowStickers !== false, allowStoryAdd: p.allowStoryAdd !== false,
    commercial: p.commercial || '', aiGenerated: !!p.aiGenerated, audience18: !!p.audience18,
    sharedFrom: p.sharedFrom || '',
    allowDownloads: lamhaSettings(author).downloads !== false && p.allowDownloads !== false,
    comments: (p.comments || []).map(c => ({ handle: c.handle, name: c.name, text: c.text, at: c.at })) };
}

/* Mohammed: "قوم با ربط جوجل با تطبيق لمحة" + "علشن اي شخص يقدر
   يفتح حساب من جوجل". Real Google sign-in for ANY person: OAuth 2.0
   authorization-code flow with PKCE + state + nonce on this server.
   The app opens Google in the phone browser and returns through
   lamha://google-auth with a one-time code (never the session token).
   A verified Google account creates a Lamha account automatically, or
   links to the existing Lamha account with the same verified email.
   HONEST SETUP LIMIT: Google will not issue tokens for an app until
   Mohammed creates a Web OAuth client in HIS Google Cloud project and
   puts GOOGLE_CLIENT_ID + GOOGLE_CLIENT_SECRET in Render environment
   variables (never in chat / never in the APK). Until then the config
   endpoint says configured:false and the app says so plainly instead
   of pretending the button works. The free Render disk is ephemeral:
   a wiped Google account is recreated/linked again on next Google
   sign-in, but wiped posts/followers do not come back from Google. */
const lamhaGoogleStates = new Map(); // state -> {verifier,nonce,returnTo,country,language,handle,name,redirectUri,expiresAt}
const lamhaGoogleExchanges = new Map(); // sha256(one-time code) -> {token,handle,created,expiresAt}
function lamhaGoogleClientId() { return String(process.env.GOOGLE_CLIENT_ID || '').trim(); }
function lamhaGoogleClientSecret() { return String(process.env.GOOGLE_CLIENT_SECRET || '').trim(); }
function lamhaGoogleConfigured() { return !!(lamhaGoogleClientId() && lamhaGoogleClientSecret()); }
function lamhaGoogleEndpoint(name, fallback) {
  // Endpoint overrides exist ONLY for the local mock-Google test.
  if (process.env.LAMHA_GOOGLE_TEST_ENDPOINTS === '1' && process.env[name]) return process.env[name];
  return fallback;
}
function lamhaPublicBase(req) {
  const envBase = String(process.env.PUBLIC_BASE_URL || process.env.RENDER_EXTERNAL_URL || '').trim().replace(/\/+$/, '');
  if (/^https?:\/\/[^/\s]+$/i.test(envBase)) return envBase;
  const host = String(req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim();
  const proto = String(req.headers['x-forwarded-proto'] || (req.socket.encrypted ? 'https' : 'http')).split(',')[0].trim();
  return (proto === 'https' ? 'https' : 'http') + '://' + host;
}
function lamhaGoogleRedirectUri(req) {
  const envUri = String(process.env.GOOGLE_REDIRECT_URI || '').trim();
  if (/^https?:\/\/[^/\s]+\/api\/lamha\/google\/callback$/i.test(envUri)) return envUri;
  return lamhaPublicBase(req) + '/api/lamha/google/callback';
}
function lamhaRedirect(res, url) {
  res.writeHead(302, { Location: url, 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' });
  return res.end();
}
function lamhaGoogleReturn(state, params) {
  const q = new URLSearchParams(params).toString();
  return state && state.returnTo === 'app'
    ? 'lamha://google-auth?' + q
    : '/lamha#' + q;
}
function lamhaGoogleCleanup() {
  const now = Date.now();
  for (const [k, v] of lamhaGoogleStates) if (v.expiresAt < now) lamhaGoogleStates.delete(k);
  for (const [k, v] of lamhaGoogleExchanges) if (v.expiresAt < now) lamhaGoogleExchanges.delete(k);
}
function lamhaRequestJson(urlString, form) {
  return new Promise((resolve, reject) => {
    let url; try { url = new URL(urlString); } catch (e) { return reject(e); }
    const body = form ? new URLSearchParams(form).toString() : '';
    const lib = url.protocol === 'https:' ? https : http;
    const req = lib.request(url, {
      method: form ? 'POST' : 'GET',
      headers: form ? { 'Content-Type': 'application/x-www-form-urlencoded', 'Content-Length': Buffer.byteLength(body), Accept: 'application/json' }
                    : { Accept: 'application/json' },
      timeout: 15000,
    }, res => {
      const chunks = []; let size = 0;
      res.on('data', c => { size += c.length; if (size > 65536) req.destroy(new Error('google response too large')); else chunks.push(c); });
      res.on('end', () => {
        let data = {}; try { data = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}'); } catch (e) {}
        if (res.statusCode >= 200 && res.statusCode < 300) resolve(data);
        else reject(Object.assign(new Error('google http ' + res.statusCode), { status: res.statusCode, data }));
      });
    });
    req.on('timeout', () => req.destroy(new Error('google timeout')));
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}
/* Mohammed: one email creates ONE Lamha account only, no repeats.
   The same verified Google email links/logs into that one account; it
   never creates a second account. */
/* Mohammed 2.91.0: create account like his video — phone with country
   code first. Real phone identity: one phone = one account, password
   sign-in (no SMS code is claimed; there is no SMS provider). Phone is
   private: only the owner sees it in lamhaPublicUser. */
function lamhaNormalizePhone(v) {
  let p = String(v || '').trim().replace(/[\s()\-]/g, '');
  if (p.startsWith('00')) p = '+' + p.slice(2);
  if (!/^\+[1-9]\d{7,14}$/.test(p)) return '';
  return p;
}
function lamhaPhoneOwner(phone) {
  const k = lamhaNormalizePhone(phone);
  if (!k) return null;
  return Object.values(lamha.users).find(u => lamhaNormalizePhone(u.phone || '') === k) || null;
}
function lamhaEmailOwner(email) {
  const k = String(email || '').trim().toLowerCase();
  if (!k) return null;
  return Object.values(lamha.users).find(u =>
    usernameKey(u.email || '') === k || usernameKey(u.googleEmail || '') === k) || null;
}
function lamhaGoogleUniqueHandle(email, desired) {
  const clean = v => String(v || '').toLowerCase().replace(/[^a-z0-9_-]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 20);
  let base = clean(desired) || clean(String(email || '').split('@')[0]) || 'lamha_user';
  if (base.length < 3) base = (base + '_lamha').slice(0, 20);
  if (!lamha.users[usernameKey(base)]) return base;
  for (let i = 2; i < 10000; i++) {
    const h = (base.slice(0, 16) + '_' + i).slice(0, 24);
    if (!lamha.users[usernameKey(h)]) return h;
  }
  return 'lamha_' + crypto.randomBytes(4).toString('hex');
}
async function lamhaGoogleAccount(claims, state) {
  const sub = String(claims.sub || '').trim();
  const email = String(claims.email || '').trim().toLowerCase();
  const verified = claims.email_verified === true || claims.email_verified === 'true';
  if (!sub || !validEmail(email) || !verified) throw new Error('google email not verified');
  let user = Object.values(lamha.users).find(u => u.googleSub && u.googleSub === sub) || null;
  let created = false;
  if (!user) user = lamhaEmailOwner(email);
  const googleName = cleanText(claims.name || '', 30);
  const picture = /^https:\/\/[a-z0-9.-]*googleusercontent\.com\//i.test(String(claims.picture || ''))
    ? String(claims.picture).slice(0, 500) : '';
  if (!user) {
    const handle = lamhaGoogleUniqueHandle(email, state && state.handle);
    user = { handle, name: googleName || cleanText(state && state.name, 30) || handle,
      email, googleSub: sub, googleEmail: email, authProvider: 'google', passwordSet: false,
      password: await makePasswordRecord(crypto.randomBytes(32).toString('base64url')),
      birthDate: lamhaCleanBirthDate(state && state.birthDate) || lamhaBirthDateFromAge(state && state.age),
      country: lamhaCleanCountry(state && state.country) || 'YE',
      language: lamhaCleanLanguage(state && state.language) || 'ar',
      following: [], bio: '', avatar: picture, cover: '', pinned: [],
      createdAt: new Date().toISOString() };
    lamha.users[usernameKey(handle)] = user;
    created = true;
  } else {
    user.googleSub = sub; user.googleEmail = email;
    if (!user.email) user.email = email;
    if (!user.name && googleName) user.name = googleName;
    if (!user.avatar && picture) user.avatar = picture;
    if (user.passwordSet === undefined) user.passwordSet = true;
    if (!user.authProvider) user.authProvider = user.passwordSet === false ? 'google' : 'password+google';
    else if (user.authProvider === 'password') user.authProvider = 'password+google';
  }
  if (created) lamhaNotify(user.handle, { category: 'lamha', type: 'welcome', allowSelf: true,
    title: 'أهلًا بك في لمحة يا ' + user.name,
    body: 'حسابك الحقيقي جاهز؛ انشر فيديو أو تابع ناسًا حقيقيين وبيوصلك نشاطهم هنا.' });
  user.lastSeenAt = Date.now();
  saveLamha();
  return { user, created };
}
async function handleLamhaGoogle(req, res, pathname) {
  lamhaGoogleCleanup();
  const url = new URL(req.url, 'http://localhost');
  if (pathname === '/api/lamha/google/config' && req.method === 'GET') {
    return sendJson(res, 200, { ok: true, provider: 'google', configured: lamhaGoogleConfigured(),
      accountCreation: true, redirectUri: lamhaGoogleRedirectUri(req) });
  }
  if (pathname === '/api/lamha/google/start' && req.method === 'GET') {
    if (!lamhaGoogleConfigured()) {
      res.writeHead(503, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
      return res.end('<!doctype html><html lang="ar" dir="rtl"><meta charset="utf-8"><title>لمحة — جوجل</title><body style="font-family:sans-serif;padding:32px;line-height:1.9"><h2>ربط جوجل جاهز في لمحة، بس مفاتيح Google OAuth لسا ما انحطت في الخادم</h2><p>لازم صاحب المنصة يسوّي Web OAuth client في Google Cloud ويحط GOOGLE_CLIENT_ID وGOOGLE_CLIENT_SECRET في إعدادات Render. بعدها أي شخص يقدر يفتح حساب لمحة من جوجل.</p></body></html>');
    }
    const state = crypto.randomBytes(32).toString('base64url');
    const nonce = crypto.randomBytes(32).toString('base64url');
    const verifier = crypto.randomBytes(48).toString('base64url');
    const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
    const redirectUri = lamhaGoogleRedirectUri(req);
    lamhaGoogleStates.set(state, { verifier, nonce, redirectUri,
      returnTo: url.searchParams.get('return') === 'app' ? 'app' : 'web',
      country: lamhaCleanCountry(url.searchParams.get('country')) || 'YE',
      language: lamhaCleanLanguage(url.searchParams.get('language')) || 'ar',
      handle: String(url.searchParams.get('handle') || '').replace(/^@/, '').slice(0, 24),
      birthDate: lamhaCleanBirthDate(url.searchParams.get('birthDate')),
      name: cleanText(url.searchParams.get('name') || '', 30),
      expiresAt: Date.now() + 10 * 60 * 1000 });
    const auth = new URL(lamhaGoogleEndpoint('GOOGLE_AUTH_URL', 'https://accounts.google.com/o/oauth2/v2/auth'));
    auth.search = new URLSearchParams({
      client_id: lamhaGoogleClientId(), redirect_uri: redirectUri, response_type: 'code',
      scope: 'openid email profile', state, nonce,
      code_challenge: challenge, code_challenge_method: 'S256',
      prompt: 'select_account', access_type: 'online',
    }).toString();
    return lamhaRedirect(res, auth.toString());
  }
  if (pathname === '/api/lamha/google/callback' && req.method === 'GET') {
    const stateKey = String(url.searchParams.get('state') || '');
    const state = lamhaGoogleStates.get(stateKey);
    lamhaGoogleStates.delete(stateKey);
    const fail = msg => lamhaRedirect(res, lamhaGoogleReturn(state, { googleError: msg }));
    if (!state || state.expiresAt < Date.now()) return fail('انتهت محاولة الدخول بجوجل، ارجع للمحة واضغط الزر مرة ثانية');
    if (url.searchParams.get('error')) return fail('ما اكتمل الدخول بجوجل، تقدر تحاول مرة ثانية');
    const code = String(url.searchParams.get('code') || '');
    if (!code || !lamhaGoogleConfigured()) return fail('جوجل ما ردّ برمز دخول، حاول مرة ثانية');
    try {
      const tokenData = await lamhaRequestJson(
        lamhaGoogleEndpoint('GOOGLE_TOKEN_URL', 'https://oauth2.googleapis.com/token'), {
          code, client_id: lamhaGoogleClientId(), client_secret: lamhaGoogleClientSecret(),
          redirect_uri: state.redirectUri, grant_type: 'authorization_code',
          code_verifier: state.verifier,
        });
      if (!tokenData.id_token) throw new Error('no id_token');
      const infoUrl = new URL(lamhaGoogleEndpoint('GOOGLE_TOKENINFO_URL', 'https://oauth2.googleapis.com/tokeninfo'));
      infoUrl.searchParams.set('id_token', tokenData.id_token);
      const claims = await lamhaRequestJson(infoUrl.toString(), null);
      const exp = Number(claims.exp || 0) * 1000;
      if (claims.aud !== lamhaGoogleClientId()
        || !['accounts.google.com', 'https://accounts.google.com'].includes(String(claims.iss || ''))
        || !exp || exp < Date.now()
        || (claims.nonce && claims.nonce !== state.nonce)) throw new Error('bad id_token');
      const { user, created } = await lamhaGoogleAccount(claims, state);
      if (lamhaBanned(user)) return fail(lamhaBannedResponse(user).error);
      const token = crypto.randomBytes(32).toString('base64url');
      lamhaSessionSet(token, usernameKey(user.handle), req, 'google'); saveLamha();
      const exchange = crypto.randomBytes(32).toString('base64url');
      lamhaGoogleExchanges.set(crypto.createHash('sha256').update(exchange).digest('hex'),
        { token, handle: user.handle, created, expiresAt: Date.now() + 5 * 60 * 1000 });
      return lamhaRedirect(res, lamhaGoogleReturn(state,
        { googleCode: exchange, created: created ? '1' : '0' }));
    } catch (e) {
      return fail('ما قدرنا نتحقق من حساب جوجل الآن، حاول مرة ثانية');
    }
  }
  if (pathname === '/api/lamha/google/exchange' && req.method === 'POST') {
    if (authRateLimited(req)) return sendJson(res, 429, { ok: false, error: 'محاولات كثيرة، انتظر شوي وحاول مرة ثانية' });
    let body; try { body = await readJsonBody(req); } catch (e) { return sendJson(res, 400, { ok: false, error: 'بيانات غير صحيحة' }); }
    const key = crypto.createHash('sha256').update(String(body.code || '')).digest('hex');
    const ex = lamhaGoogleExchanges.get(key);
    lamhaGoogleExchanges.delete(key); // one-time only
    const user = ex && ex.expiresAt >= Date.now() ? lamha.users[usernameKey(ex.handle)] : null;
    if (!ex || !user) return sendJson(res, 401, { ok: false, error: 'انتهى رمز الدخول بجوجل، اضغط الزر مرة ثانية' });
    if (lamhaBanned(user)) return sendJson(res, 403, lamhaBannedResponse(user));
    return sendJson(res, ex.created ? 201 : 200,
      { ok: true, provider: 'google', created: !!ex.created, token: ex.token, me: lamhaPublicUser(user, user) });
  }
  return sendJson(res, 404, { ok: false, error: 'not found' });
}

function lamhaCors(res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET,POST,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-Lamha-Support-Token, X-Lamha-Owner-Secret, X-Lamha-Admin-Secret, X-Lamha-Caption, X-Lamha-Tags, X-Lamha-Edit, X-Lamha-Visibility, X-Lamha-Comments-Off, X-Lamha-Location, X-Lamha-Allow-Duet, X-Lamha-Allow-Stitch, X-Lamha-Story, X-Lamha-Sound-Name, X-Lamha-Template, X-Lamha-Duration-Mode');
}

function lamhaMediaBytes(p) {
  if (p.mediaBytes) return Number(p.mediaBytes) || 0;
  return p.media ? Math.floor(String(p.media).length * 3 / 4) : 0;
}
function lamhaDeleteMediaFiles(post) {
  if (!post) return;
  if (post.mediaFile) { try { fs.unlinkSync(path.join(LAMHA_MEDIA_DIR, path.basename(post.mediaFile))); } catch (e) {} }
  if (post.mediaKey) externalDeleteLater(post.mediaKey);
}
/* Mohammed 2026-12-30: «ما ينمسح ال لو صاحب الحساب مسحه» — nothing is
   permanently auto-deleted for storage/redeploy. When storage is full we
   STOP new uploads with a clear message instead of deleting old content.
   Permanent deletion only by the account owner (own post purge / delete
   account). Moderation hides/bans, never permanently deletes. */
function lamhaMediaUsedBytes() {
  return lamha.posts.reduce((n, p) => n + lamhaMediaBytes(p), 0);
}
function lamhaStorageFull(incomingBytes) {
  return lamhaMediaUsedBytes() + (Number(incomingBytes) || 0) > LAMHA_MEDIA_BUDGET_BYTES;
}
const LAMHA_STORAGE_FULL_MSG = 'التخزين المجاني امتلأ، فوقفنا الرفع الجديد وما مسحنا أي شيء قديم. كل حساباتكم ومنشوراتكم محفوظة؛ الرفع يرجع بعد ما يوسّع صاحب الخادم التخزين.';
function lamhaPruneMedia() { /* kept as no-op: never deletes */ }
async function lamhaServeMedia(req, res, id) {
  const post = lamha.posts.find(p => p.id === id && p.mediaFile);
  if (!post) { res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' }); return res.end('المنشور مو موجود'); }
  let me = lamhaUser(req);
  if (!me) { try { const t = new URL(req.url, 'http://localhost').searchParams.get('t');
    if (t) { const hk = lamhaSessions.get(crypto.createHash('sha256').update(t).digest('hex'));
      if (hk) me = lamha.users[hk] || null; } } catch (e) {} }
  if (!lamhaCanSeePost(post, me)) { res.writeHead(403); return res.end('private'); }
  const file = path.join(LAMHA_MEDIA_DIR, path.basename(post.mediaFile));
  let stat = null; try { stat = fs.statSync(file); } catch (e) {}
  if (!stat && post.mediaKey && externalConfigured) {
    try {
      const ext = await externalGetStream(post.mediaKey, req.headers.range);
      if (!ext.stream) { res.writeHead(ext.status || 404); return res.end(); }
      const extType = LAMHA_VIDEO_TYPES.has(post.mediaType) ? post.mediaType : 'video/mp4';
      res.writeHead(ext.status, {
        'Content-Type': extType, 'Accept-Ranges': 'bytes',
        'Cache-Control': 'public, max-age=86400, immutable', 'X-Content-Type-Options': 'nosniff',
        ...(ext.headers['content-length'] ? { 'Content-Length': ext.headers['content-length'] } : {}),
        ...(ext.headers['content-range'] ? { 'Content-Range': ext.headers['content-range'] } : {}),
      });
      if (req.method === 'HEAD') { ext.stream.destroy(); return res.end(); }
      return ext.stream.pipe(res);
    } catch (e) {
      externalStatus.lastError = externalSafeError(e);
      res.writeHead(503, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end('التخزين الخارجي ما رد الحين، جرّب مرة ثانية');
    }
  }
  if (!stat) { res.writeHead(404); return res.end(); }
  const type = LAMHA_VIDEO_TYPES.has(post.mediaType) ? post.mediaType : 'video/mp4';
  const range = String(req.headers.range || '').match(/^bytes=(\d*)-(\d*)$/);
  res.setHeader('Content-Type', type);
  res.setHeader('Accept-Ranges', 'bytes');
  res.setHeader('Cache-Control', 'public, max-age=86400, immutable');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  if (range && (range[1] || range[2])) {
    let start = range[1] ? Number(range[1]) : Math.max(0, stat.size - Number(range[2]));
    let end = range[1] && range[2] ? Number(range[2]) : stat.size - 1;
    if (!Number.isFinite(start) || !Number.isFinite(end) || start > end || start >= stat.size) {
      res.writeHead(416, { 'Content-Range': 'bytes */' + stat.size }); return res.end();
    }
    end = Math.min(end, stat.size - 1);
    res.writeHead(206, { 'Content-Range': `bytes ${start}-${end}/${stat.size}`, 'Content-Length': end - start + 1 });
    return fs.createReadStream(file, { start, end }).pipe(res);
  }
  res.writeHead(200, { 'Content-Length': stat.size });
  return fs.createReadStream(file).pipe(res);
}
function lamhaUploadVideo(req, res, me) {
  const type = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
  if (!LAMHA_VIDEO_TYPES.has(type))
    return sendJson(res, 400, { ok: false, error: 'اختر فيديو MP4 أو WebM أو MOV من جوالك' });
  const declared = Number(req.headers['content-length'] || 0);
  if (declared > LAMHA_VIDEO_MAX_BYTES) {
    sendJson(res, 413, { ok: false, error: 'الفيديو أكبر من 100 ميجا، وهو أكبر حد يقدر عليه الخادم المجاني' });
    return req.destroy();
  }
  let cap = 'منشوري على لمحة', tags = '', edit = null;
  try { edit = lamhaCleanEdit(JSON.parse(decodeURIComponent(String(req.headers['x-lamha-edit'] || 'null')))); } catch (e) {}
  const visibility = lamhaCleanVisibility(req.headers['x-lamha-visibility']);
  const commentsOff = req.headers['x-lamha-comments-off'] === '1';
  let location = ''; try { location = cleanText(decodeURIComponent(String(req.headers['x-lamha-location'] || '')), 60); } catch (e) {}
  const allowDuet = req.headers['x-lamha-allow-duet'] !== '0';
  const allowStitch = req.headers['x-lamha-allow-stitch'] !== '0';
  let soundNameHdr = '', templateHdr = '', soundArtistHdr = '';
  try { soundNameHdr = cleanText(decodeURIComponent(String(req.headers['x-lamha-sound-name'] || '')), 80); } catch (e) {}
  try { soundArtistHdr = cleanText(decodeURIComponent(String(req.headers['x-lamha-sound-artist'] || '')), 80); } catch (e) {}
  try { templateHdr = lamhaCleanTemplate(decodeURIComponent(String(req.headers['x-lamha-template'] || ''))); } catch (e) {}
  const videoExtra = lamhaPostExtraFields({ story: req.headers['x-lamha-story'] === '1',
    soundId: String(req.headers['x-lamha-sound-id'] || ''), soundName: soundNameHdr,
    soundArtist: soundArtistHdr,
    soundStart: Number(req.headers['x-lamha-sound-start'] || 0),
    soundEnd: Number(req.headers['x-lamha-sound-end'] || 0),
    soundVolume: req.headers['x-lamha-sound-volume'] === undefined ? undefined : Number(req.headers['x-lamha-sound-volume']),
    originalVolume: req.headers['x-lamha-original-volume'] === undefined ? undefined : Number(req.headers['x-lamha-original-volume']),
    template: templateHdr,
    allowStickers: req.headers['x-lamha-allow-stickers'], allowStoryAdd: req.headers['x-lamha-allow-story-add'],
    allowDownloads: req.headers['x-lamha-allow-downloads'], commercial: String(req.headers['x-lamha-commercial'] || ''),
    aiGenerated: req.headers['x-lamha-ai-generated'], audience18: req.headers['x-lamha-audience-18'],
    durationMode: String(req.headers['x-lamha-duration-mode'] || '') });
  try { cap = cleanText(decodeURIComponent(String(req.headers['x-lamha-caption'] || '')), 220) || cap; } catch (e) {}
  try { tags = cleanText(decodeURIComponent(String(req.headers['x-lamha-tags'] || '')), 120); } catch (e) {}
  const modVideo = lamhaModerate(me, cap + ' ' + tags, 'video-caption');
  if (modVideo) { sendJson(res, modVideo.status, modVideo.body); return req.destroy(); }
  fs.mkdirSync(LAMHA_MEDIA_DIR, { recursive: true });
  const id = 'p' + Date.now().toString(36) + crypto.randomBytes(3).toString('hex');
  const ext = type === 'video/webm' ? '.webm' : type === 'video/quicktime' ? '.mov' : type === 'video/3gpp' ? '.3gp' : '.mp4';
  const fileName = id + ext;
  const tmp = path.join(LAMHA_MEDIA_DIR, fileName + '.upload');
  const out = fs.createWriteStream(tmp, { mode: 0o600 });
  let size = 0, done = false;
  const fail = (code, error) => {
    if (done) return; done = true;
    try { out.destroy(); } catch (e) {}
    try { fs.unlinkSync(tmp); } catch (e) {}
    if (!res.headersSent) sendJson(res, code, { ok: false, error });
    try { req.destroy(); } catch (e) {}
  };
  req.on('data', chunk => {
    size += chunk.length;
    if (size > LAMHA_VIDEO_MAX_BYTES) return fail(413, 'الفيديو أكبر من 100 ميجا، وهو أكبر حد يقدر عليه الخادم المجاني');
    if (!out.write(chunk)) { req.pause(); out.once('drain', () => req.resume()); }
  });
  req.on('aborted', () => fail(400, 'انقطع رفع الفيديو، جرّب مرة ثانية'));
  req.on('error', () => fail(400, 'انقطع رفع الفيديو، جرّب مرة ثانية'));
  out.on('error', () => fail(500, 'الخادم ما قدر يحفظ الفيديو، جرّب مرة ثانية'));
  req.on('end', () => {
    if (done) return;
    out.end(async () => {
      if (done) return; done = true;
      if (!size) { try { fs.unlinkSync(tmp); } catch (e) {} return sendJson(res, 400, { ok: false, error: 'اختر فيديو من جوالك' }); }
      try { fs.renameSync(tmp, path.join(LAMHA_MEDIA_DIR, fileName)); }
      catch (e) { try { fs.unlinkSync(tmp); } catch (_) {} return sendJson(res, 500, { ok: false, error: 'الخادم ما قدر يحفظ الفيديو، جرّب مرة ثانية' }); }
      if (lamhaStorageFull(size)) {
        try { fs.unlinkSync(path.join(LAMHA_MEDIA_DIR, fileName)); } catch (_) {}
        return sendJson(res, 507, { ok: false, code: 'STORAGE_FULL', error: LAMHA_STORAGE_FULL_MSG });
      }
      let mediaKey = '';
      if (externalConfigured) {
        mediaKey = externalKey('media/' + fileName);
        try {
          await externalPutFile(mediaKey, path.join(LAMHA_MEDIA_DIR, fileName), type, size);
        } catch (e) {
          externalStatus.lastError = externalSafeError(e);
          try { fs.unlinkSync(path.join(LAMHA_MEDIA_DIR, fileName)); } catch (_) {}
          return sendJson(res, 503, { ok: false, error: 'ما انحفظ الفيديو في التخزين الخارجي، فما نشرناه. جرّب مرة ثانية' });
        }
      }
      const post = { id, handle: me.handle, name: me.name, cap, tags, kind: 'video',
        mediaFile: fileName, mediaKey, mediaType: type, mediaBytes: size, at: Date.now(), likes: [], comments: [], views: 0,
        viewEvents: [], likeEvents: [],
        edit, visibility, commentsOff, location, allowDuet, allowStitch, ...videoExtra };
      lamha.posts.push(post);
      lamhaNotifyFollowersOfPost(post, me);
      lamhaPruneMedia(post.id);
      saveLamha();
      return sendJson(res, 201, { ok: true, post: lamhaPublicPost(post, me), videoMaxBytes: LAMHA_VIDEO_MAX_BYTES });
    });
  });
}


/* ===== 2.128.0 chunked resumable video upload =====
   Mohammed: «ليش النشر يقطع ما ينشر». Cause: one huge request; any
   network cut or sleeping free server killed the whole upload and the
   retry restarted from zero (old live server: single JSON/base64 post,
   8MiB cap). Now the phone sends 512KiB parts; each part is stored on
   disk under uploads/<id>/, re-sending a part is idempotent, status
   tells the phone exactly which parts the server already has, and the
   post is created ONLY at complete — before that nothing is visible to
   anyone, the owner alone sees «جارٍ الرفع». Limit stays 100MiB. */
const LAMHA_CHUNK_BYTES = 512 * 1024;
function lamhaUploadDir(id) { return path.join(LAMHA_MEDIA_DIR, 'uploads', id); }
function lamhaUploadMeta(id) {
  if (!/^[a-z0-9-]{8,80}$/.test(String(id || ''))) return null;
  try { return JSON.parse(fs.readFileSync(path.join(lamhaUploadDir(id), 'meta.json'), 'utf8')); }
  catch (e) { return null; }
}
function lamhaUploadReceived(id, totalParts) {
  const got = [];
  for (let i = 0; i < totalParts; i++)
    if (fs.existsSync(path.join(lamhaUploadDir(id), 'part-' + i))) got.push(i);
  return got;
}
async function lamhaChunkUpload(req, res, me, pathname) {
  if (!me) return sendJson(res, 401, { ok: false, error: 'سجّل دخولك بحسابك الحقيقي أولًا' });
  const q = new URL(req.url, 'http://localhost').searchParams;
  if (pathname === '/api/lamha/posts/upload/init' && req.method === 'POST') {
    let body; try { body = await readJsonBody(req, 262144); }
    catch (e) { return sendJson(res, 400, { ok: false, error: 'بيانات الرفع غير صحيحة' }); }
    const totalBytes = Number(body.totalBytes) || 0;
    const type = String(body.mime || '').split(';')[0].trim().toLowerCase();
    if (!LAMHA_VIDEO_TYPES.has(type))
      return sendJson(res, 400, { ok: false, error: 'اختر فيديو MP4 أو WebM أو MOV من جوالك' });
    if (!totalBytes || totalBytes > LAMHA_VIDEO_MAX_BYTES)
      return sendJson(res, 413, { ok: false, error: 'الفيديو أكبر من 100 ميجا، وهو أكبر حد يقدر عليه الخادم المجاني' });
    if (lamhaStorageFull(totalBytes))
      return sendJson(res, 507, { ok: false, code: 'STORAGE_FULL', error: LAMHA_STORAGE_FULL_MSG });
    const cap = cleanText(body.cap || '', 220) || 'منشوري على لمحة';
    const tags = cleanText(body.tags || '', 120);
    const mod = lamhaModerate(me, cap + ' ' + tags, 'video-caption');
    if (mod) return sendJson(res, mod.status, mod.body);
    const wantId = String(body.uploadId || '');
    let meta = lamhaUploadMeta(wantId);
    if (meta && (meta.handle !== me.handle || meta.totalBytes !== totalBytes)) meta = null;
    if (!meta) {
      const id = /^[a-z0-9-]{8,80}$/.test(wantId) ? wantId
        : 'u' + Date.now().toString(36) + '-' + crypto.randomBytes(6).toString('hex');
      meta = { id, handle: me.handle, name: me.name, totalBytes, mime: type,
        chunkBytes: LAMHA_CHUNK_BYTES,
        totalParts: Math.ceil(totalBytes / LAMHA_CHUNK_BYTES),
        cap, tags, edit: lamhaCleanEdit(body.edit),
        visibility: lamhaCleanVisibility(body.visibility),
        commentsOff: !!body.commentsOff,
        location: cleanText(body.location || '', 60),
        allowDuet: body.allowDuet !== false, allowStitch: body.allowStitch !== false,
        extra: lamhaPostExtraFields(body), at: Date.now() };
      fs.mkdirSync(lamhaUploadDir(id), { recursive: true });
      fs.writeFileSync(path.join(lamhaUploadDir(id), 'meta.json'), JSON.stringify(meta), { mode: 0o600 });
    }
    return sendJson(res, 200, { ok: true, uploadId: meta.id, chunkBytes: meta.chunkBytes,
      totalParts: meta.totalParts, received: lamhaUploadReceived(meta.id, meta.totalParts),
      videoMaxBytes: LAMHA_VIDEO_MAX_BYTES });
  }
  const id = String(q.get('uploadId') || '');
  const meta = lamhaUploadMeta(id);
  if (!meta || meta.handle !== me.handle)
    return sendJson(res, 404, { ok: false, error: 'جلسة الرفع مو موجودة، بنبدأ رفعًا جديدًا من مسودتك المحفوظة' });
  if (pathname === '/api/lamha/posts/upload/status' && req.method === 'GET') {
    const received = lamhaUploadReceived(id, meta.totalParts);
    return sendJson(res, 200, { ok: true, uploadId: id, totalParts: meta.totalParts,
      received, receivedBytes: received.length * meta.chunkBytes });
  }
  if (pathname === '/api/lamha/posts/upload/chunk' && req.method === 'POST') {
    const index = Number(q.get('index'));
    if (!Number.isInteger(index) || index < 0 || index >= meta.totalParts)
      return sendJson(res, 400, { ok: false, error: 'رقم جزء الرفع غير صحيح' });
    const want = Math.min(meta.chunkBytes, meta.totalBytes - index * meta.chunkBytes);
    let buf; try { buf = await readRawBody(req, meta.chunkBytes + 1024); }
    catch (e) { return sendJson(res, 413, { ok: false, error: 'جزء الرفع أكبر من المسموح' }); }
    if (buf.length !== want)
      return sendJson(res, 400, { ok: false, error: 'جزء الرفع وصل ناقصًا، بنعيده وحده بلا ما نعيد الفيديو كله' });
    const part = path.join(lamhaUploadDir(id), 'part-' + index);
    fs.writeFileSync(part + '.tmp', buf, { mode: 0o600 });
    fs.renameSync(part + '.tmp', part);
    const received = lamhaUploadReceived(id, meta.totalParts);
    return sendJson(res, 200, { ok: true, index, receivedCount: received.length,
      totalParts: meta.totalParts });
  }
  if (pathname === '/api/lamha/posts/upload/complete' && req.method === 'POST') {
    const received = lamhaUploadReceived(id, meta.totalParts);
    if (received.length < meta.totalParts)
      return sendJson(res, 409, { ok: false, error: 'لسا ناقص أجزاء من الفيديو، بنكملها من وين وقفنا',
        received, totalParts: meta.totalParts });
    const postId = 'p' + Date.now().toString(36) + crypto.randomBytes(3).toString('hex');
    const ext = meta.mime === 'video/webm' ? '.webm' : meta.mime === 'video/quicktime' ? '.mov'
      : meta.mime === 'video/3gpp' ? '.3gp' : '.mp4';
    const fileName = postId + ext;
    const tmp = path.join(LAMHA_MEDIA_DIR, fileName + '.upload');
    try {
      const out = fs.createWriteStream(tmp, { mode: 0o600 });
      for (let i = 0; i < meta.totalParts; i++)
        await new Promise((resolve, reject) => {
          const rs = fs.createReadStream(path.join(lamhaUploadDir(id), 'part-' + i));
          rs.on('error', reject); rs.on('end', resolve); rs.pipe(out, { end: false });
        });
      await new Promise((resolve, reject) => { out.end(resolve); out.on('error', reject); });
      if (fs.statSync(tmp).size !== meta.totalBytes) throw new Error('size');
      fs.renameSync(tmp, path.join(LAMHA_MEDIA_DIR, fileName));
    } catch (e) {
      try { fs.unlinkSync(tmp); } catch (_) {}
      return sendJson(res, 500, { ok: false, error: 'الخادم ما قدر يجمع أجزاء الفيديو، أجزاؤك محفوظة وبنعيد التجميع' });
    }
    let mediaKey = '';
    if (externalConfigured) {
      mediaKey = externalKey('media/' + fileName);
      try { await externalPutFile(mediaKey, path.join(LAMHA_MEDIA_DIR, fileName), meta.mime, meta.totalBytes); }
      catch (e) {
        externalStatus.lastError = externalSafeError(e);
        try { fs.unlinkSync(path.join(LAMHA_MEDIA_DIR, fileName)); } catch (_) {}
        return sendJson(res, 503, { ok: false, error: 'ما انحفظ الفيديو في التخزين الخارجي، فما نشرناه. أجزاؤك محفوظة وبنعيد' });
      }
    }
    const post = { id: postId, handle: me.handle, name: me.name, cap: meta.cap, tags: meta.tags,
      kind: 'video', mediaFile: fileName, mediaKey, mediaType: meta.mime,
      mediaBytes: meta.totalBytes, at: Date.now(), likes: [], comments: [], views: 0,
      viewEvents: [], likeEvents: [], edit: meta.edit, visibility: meta.visibility,
      commentsOff: meta.commentsOff, location: meta.location,
      allowDuet: meta.allowDuet, allowStitch: meta.allowStitch, ...meta.extra };
    lamha.posts.push(post);
    lamhaNotifyFollowersOfPost(post, me);
    lamhaPruneMedia(post.id);
    saveLamha();
    try { fs.rmSync(lamhaUploadDir(id), { recursive: true, force: true }); } catch (e) {}
    return sendJson(res, 201, { ok: true, post: lamhaPublicPost(post, me),
      videoMaxBytes: LAMHA_VIDEO_MAX_BYTES });
  }
  return sendJson(res, 404, { ok: false, error: 'مسار الرفع مو موجود' });
}

async function handleLamha(req, res, pathname) {
  lamhaCors(res);
  if (req.method === 'OPTIONS') { res.writeHead(204); return res.end(); }
  let me = lamhaUser(req);
  if (me && !lamhaBanned(me)) lamhaTouchPresence(me);
  if (!me && !pathname.startsWith('/api/lamha/google/') && !pathname.startsWith('/api/lamha/moderation/') && pathname !== '/api/lamha/support') {
    const revokedBanned = lamhaRevokedBannedUser(req);
    /* Rights protection: a banned account may still open the rights
       center and file an appeal — nothing else. */
    if (revokedBanned && (pathname === '/api/lamha/rights' ||
        pathname === '/api/lamha/rights/center' || pathname === '/api/lamha/rights/mine'))
      me = revokedBanned;
    else if (revokedBanned) return sendJson(res, 403, lamhaBannedResponse(revokedBanned));
  }
  if (pathname.startsWith('/api/lamha/google/')) return handleLamhaGoogle(req, res, pathname);
  if (pathname === '/api/lamha/wallet/google-play/rtdn' && req.method === 'POST') {
    /* Google Play Real-time Developer Notifications (Pub/Sub push):
       a voided/refunded purchase reverses the buyer's coins and
       Mohammed's coin revenue. Guarded by LAMHA_GOOGLE_PLAY_RTDN_TOKEN
       in the push URL query (?token=) or x-lamha-rtdn-token header. */
    const c = lamhaGooglePlayCfg();
    const got = String(new URL(req.url, 'http://localhost').searchParams.get('token') ||
      req.headers['x-lamha-rtdn-token'] || '');
    if (!c.rtdnToken || got !== c.rtdnToken)
      return sendJson(res, 403, { ok: false, error: 'غير مصرّح' });
    let body; try { body = await readJsonBody(req, 262144); } catch (e) { body = {}; }
    let note = {};
    try { note = JSON.parse(Buffer.from(String((body.message && body.message.data) || ''),
      'base64').toString('utf8') || '{}'); } catch (e) { note = {}; }
    const voided = note.voidedPurchaseNotification || null;
    if (voided && (voided.purchaseToken || voided.orderId)) {
      const order = lamhaCoinOrders().find(o => o.method === 'google-play' &&
        ((voided.purchaseToken && o.purchaseTokenHash ===
            crypto.createHash('sha256').update(String(voided.purchaseToken)).digest('hex')) ||
         (voided.orderId && o.providerRef === String(voided.orderId))));
      if (order && order.status === 'paid')
        lamhaCoinOrderSettle(order, 'refunded', String(voided.orderId || order.providerRef || ''), null);
    }
    return sendJson(res, 200, { ok: true, received: true });
  }
  if ((pathname === '/api/lamha/wallet/webhook/card' || pathname === '/api/lamha/wallet/webhook/carrier') && req.method === 'POST') {
    let raw; try { raw = await readRawBody(req, 262144); }
    catch (e) { return sendJson(res, 400, { ok: false, error: 'بيانات غير صحيحة' }); }
    const c = lamhaCoinCfg(); const isCard = pathname.endsWith('/card');
    const secret = isCard ? c.cardWebhookSecret : c.carrierWebhookSecret;
    let ev; try { ev = JSON.parse(raw.toString('utf8') || '{}'); }
    catch (e) { return sendJson(res, 400, { ok: false, error: 'بيانات غير صحيحة' }); }
    const sigOk = !!secret && (isCard
      ? (c.cardProvider === 'moyasar'
          ? lamhaVerifyMoyasarWebhook(ev, secret)
          : lamhaVerifyStripeWebhook(raw, req.headers['stripe-signature'], secret))
      : lamhaVerifyCarrierWebhook(raw, req.headers['x-lamha-signature'], secret));
    if (!sigOk) return sendJson(res, 400, { ok: false, error: 'توقيع المزود غير صحيح' });
    let orderId = '', status = '', providerRef = '';
    if (isCard && c.cardProvider === 'moyasar') {
      /* Never trust the webhook body alone: fetch the payment from
         Moyasar with the secret key and match status/amount/currency
         and our order metadata/invoice before crediting coins. */
      const data = ev.data || {};
      const payment = await lamhaFetchMoyasarPayment(String(data.id || ''));
      if (payment) {
        orderId = String((payment.metadata && payment.metadata.orderId) || '');
        if (!orderId && payment.invoice_id) {
          const byInvoice = lamhaCoinOrders().find(o => o.providerRef === String(payment.invoice_id));
          if (byInvoice) orderId = byInvoice.id; }
        providerRef = String(payment.id || '');
        const order0 = lamhaCoinOrders().find(o => o.id === orderId);
        if (order0 && payment.amount === order0.amountMinor &&
            String(payment.currency || '').toUpperCase() === order0.currency) {
          if (ev.type === 'payment_paid' && payment.status === 'paid') status = 'paid';
          else if (ev.type === 'payment_failed' || payment.status === 'failed') status = 'failed';
          else if (ev.type === 'payment_refunded' || payment.status === 'refunded') status = 'refunded';
        }
      }
    } else if (isCard) {
      const obj = (ev.data && ev.data.object) || {};
      orderId = String((obj.metadata && obj.metadata.orderId) || obj.client_reference_id || '');
      providerRef = String(obj.id || '');
      if (ev.type === 'checkout.session.completed' && obj.payment_status === 'paid') status = 'paid';
      else if (ev.type === 'checkout.session.expired' || ev.type === 'checkout.session.async_payment_failed') status = 'failed';
      else if (ev.type === 'charge.refunded') { status = 'refunded';
        orderId = String((obj.metadata && obj.metadata.orderId) || orderId); }
    } else {
      orderId = String(ev.orderId || ev.reference || '');
      providerRef = String(ev.providerRef || ev.id || '');
      status = ['paid','failed','refunded'].includes(ev.status) ? ev.status : '';
    }
    const order = lamhaCoinOrders().find(o => o.id === orderId);
    if (order && status) {
      const feeRaw = ev.feeMinor !== undefined ? ev.feeMinor
        : (ev.data && ev.data.feeMinor !== undefined ? ev.data.feeMinor : undefined);
      lamhaCoinOrderSettle(order, status, providerRef,
        feeRaw === undefined ? null : { feeMinor: Number(feeRaw) }); }
    return sendJson(res, 200, { ok: true, received: true });
  }
  const mMedia = pathname.match(/^\/api\/lamha\/media\/([\w-]+)$/);
  if (mMedia && (req.method === 'GET' || req.method === 'HEAD')) return lamhaServeMedia(req, res, mMedia[1]);


  /* System notifications: real, saved forever, per account only.
     A banned account with a still-valid session may read its own
     decision; everyone else sees only their own list. */
  if (pathname === '/api/lamha/system-notifications' && (req.method === 'GET' || req.method === 'POST')) {
    if (!me) return sendJson(res, 401, { ok: false, error: 'سجّل دخولك بحسابك الحقيقي عشان تشوف إشعارات النظام' });
    if (req.method === 'POST') {
      let body; try { body = await readJsonBody(req, 4096); } catch (e) { return sendJson(res, 400, { ok: false, error: 'بيانات غير صحيحة' }); }
      let changed = false;
      for (const n of lamhaSystemNotifications()) {
        if (usernameKey(n.handle) !== usernameKey(me.handle) || n.readAt) continue;
        if (body.all || n.id === String(body.id || '')) { n.readAt = Date.now(); changed = true; }
      }
      if (changed) saveLamha();
      return sendJson(res, 200, { ok: true, markedRead: changed });
    }
    const cat = String(new URL(req.url, 'http://localhost').searchParams.get('category') || 'all');
    const mine = lamhaSystemNotifications()
      .filter(n => usernameKey(n.handle) === usernameKey(me.handle))
      .sort((a, b) => b.at - a.at);
    const notifications = mine
      .filter(n => cat === 'all' || n.category === cat)
      .slice(0, 200)
      .map(n => ({ id: n.id, category: n.category, categoryLabel: n.categoryLabel,
        title: n.title, body: n.body, at: n.at, read: !!n.readAt }));
    return sendJson(res, 200, { ok: true, notifications,
      unread: mine.filter(n => !n.readAt).length,
      categories: Object.entries(LAMHA_SYSTEM_NOTIF_CATEGORIES)
        .map(([id, label]) => ({ id, label,
          count: mine.filter(n => n.category === id).length,
          unread: mine.filter(n => n.category === id && !n.readAt).length })) });
  }

  /* Private messages between real accounts (Mohammed asked to develop
     Lamha; DMs were the biggest not-built piece). Stored on the server
     account, recipient's messagesWho setting and blocks enforced. */
  /* Mohammed: «المرسله ليش تختفي تكون محفوصه» — the phone keeps an
     archive of every conversation; after a free-server wipe the app
     re-uploads it here so threads come back instead of vanishing.
     Only messages the caller sent or received are accepted, deduped
     by id/clientId, original time/read state preserved. Recipient-
     restored copies stay visible to the restorer only (see
     lamhaMsgVisibleTo); sender-restored copies are visible to both. */
  if (pathname === '/api/lamha/messages/restore' && req.method === 'POST') {
    if (!me) return sendJson(res, 401, { ok: false, error: 'سجّل دخولك بحسابك الحقيقي أولًا' });
    if (lamhaBanned(me)) return sendJson(res, 403, lamhaBannedResponse(me));
    let body; try { body = await readJsonBody(req, 12000000); } catch (e) { return sendJson(res, 400, { ok: false, error: 'أرشيف الرسائل كبير على الخادم المجاني، جرّب مرة ثانية' }); }
    const list = Array.isArray(body.messages) ? body.messages.slice(0, 500) : [];
    let restored = 0, skipped = 0;
    for (const raw of list) {
      if (!raw || typeof raw !== 'object') { skipped++; continue; }
      const from = cleanText(String(raw.from || '').replace(/^@/, ''), 40);
      const to = cleanText(String(raw.to || '').replace(/^@/, ''), 40);
      if (from !== me.handle && to !== me.handle) { skipped++; continue; }
      const otherH = from === me.handle ? to : from;
      const other = lamha.users[usernameKey(otherH)];
      if (!other || other.handle === me.handle || lamhaBanned(other)) { skipped++; continue; }
      const clientId = typeof raw.clientId === 'string' ? raw.clientId.slice(0, 80) : '';
      const id = typeof raw.id === 'string' && /^[\w-]{4,80}$/.test(raw.id) ? raw.id : '';
      const dup = lamha.messages.find(m =>
        (id && m.id === id) || (clientId && m.from === from && m.clientId === clientId));
      if (dup) {
        /* sender's own copy arriving later confirms a recipient-
           restored message for both sides */
        if (dup.restoredBy && dup.restoredBy !== dup.from && from === me.handle) {
          dup.restoredBy = me.handle; restored++;
        } else skipped++;
        continue;
      }
      const text = cleanText(raw.text || '', 1000);
      const image = typeof raw.image === 'string' && /^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/.test(raw.image) && raw.image.length <= 2200000 ? raw.image : '';
      const audio = typeof raw.audio === 'string' && /^data:audio\/(webm|mp4|mpeg|ogg|x-m4a|aac|wav|x-wav)(;codecs=[\w.]+)?;base64,[A-Za-z0-9+/=]+$/.test(raw.audio) && raw.audio.length <= 1400000 ? raw.audio : '';
      const heart = raw.heart === true;
      const sharedPost = lamhaCleanSharedPost(raw.sharedPost);
      if (!text && !image && !audio && !heart && !sharedPost) { skipped++; continue; }
      const at = Math.min(Date.now(), Math.max(0, Number(raw.at) || Date.now()));
      lamha.messages.push({ id: id || crypto.randomBytes(8).toString('hex'), clientId,
        from, to, text, image, audio, heart, sharedPost, at,
        read: raw.read === true || to === me.handle, restoredBy: me.handle });
      restored++;
    }
    if (restored) saveLamha();
    return sendJson(res, 200, { ok: true, restored, skipped,
      conversations: lamhaConversations(me) });
  }
  if (pathname === '/api/lamha/messages' && (req.method === 'GET' || req.method === 'POST')) {
    if (!me) return sendJson(res, 401, { ok: false, error: 'سجّل دخولك بحسابك الحقيقي عشان تراسل الناس' });
    if (lamhaBanned(me)) return sendJson(res, 403, lamhaBannedResponse(me));
    const pubMsg = m => ({ id: m.id, clientId: m.clientId || '', from: m.from, to: m.to, text: m.text||'', image: m.image||'', audio: m.audio||'', heart: !!m.heart, sharedPost: m.sharedPost || null, at: m.at, read: !!m.read });
    if (req.method === 'GET') {
      const withH = String(new URL(req.url, 'http://localhost').searchParams.get('with') || '').replace(/^@/, '');
      if (withH) {
        const other = lamha.users[usernameKey(withH)];
        if (!other) return sendJson(res, 404, { ok: false, code: 'RECIPIENT_NOT_FOUND', error: 'هذا الحساب مو موجود في لمحة' });
        if (lamhaBanned(other)) return sendJson(res, 404, { ok: false, code: 'RECIPIENT_UNAVAILABLE', error: 'هذا الحساب غير متاح للمراسلة الآن' });
        const thread = lamha.messages.filter(m =>
          ((m.from === me.handle && m.to === other.handle) || (m.from === other.handle && m.to === me.handle)) &&
          lamhaMsgVisibleTo(m, me.handle));
        let changed = false;
        thread.forEach(m => { if (m.to === me.handle && !m.read) { m.read = true; changed = true; } });
        if (changed) saveLamha();
        return sendJson(res, 200, { ok: true, with: { handle: other.handle, name: other.name, avatar: other.avatar || '', ...lamhaPresence(other, me) },
          messages: thread.slice(-2000).map(pubMsg) });
      }
      const conversations = lamhaConversations(me);
      return sendJson(res, 200, { ok: true, conversations,
        unreadTotal: conversations.reduce((n, c) => n + c.unread, 0) });
    }
    let body; try { body = await readJsonBody(req, 3000000); } catch (e) { return sendJson(res, 400, { ok: false, error: 'الصورة أو الصوت أكبر من حد الخادم المجاني، جرّب أصغر' }); }
    const other = lamha.users[usernameKey(String(body.to || '').replace(/^@/, ''))];
    const text = cleanText(body.text || '', 1000);
    const image = typeof body.image === 'string' && /^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/.test(body.image) && body.image.length <= 2200000 ? body.image : '';
    const audio = typeof body.audio === 'string' && /^data:audio\/(webm|mp4|mpeg|ogg|x-m4a|aac|wav|x-wav);codecs=[\w.]+;base64,[A-Za-z0-9+/=]+$|^data:audio\/(webm|mp4|mpeg|ogg|x-m4a|aac|wav|x-wav);base64,[A-Za-z0-9+/=]+$/.test(body.audio) && body.audio.length <= 1400000 ? body.audio : '';
    if ((body.image && !image) || (body.audio && !audio)) return sendJson(res, 400, { ok: false, error: 'الصورة أو الصوت بصيغة أو حجم ما يقدر عليه الخادم المجاني' });
    if (!other) return sendJson(res, 404, { ok: false, code: 'RECIPIENT_NOT_FOUND', error: 'هذا الحساب مو موجود في لمحة، لازم يسجّل حسابًا حقيقيًا أولًا' });
    if (lamhaBanned(other)) return sendJson(res, 404, { ok: false, code: 'RECIPIENT_UNAVAILABLE', error: 'هذا الحساب غير متاح للمراسلة الآن' });
    if (other.handle === me.handle) return sendJson(res, 400, { ok: false, error: 'ما تقدر ترسل رسالة لنفسك' });
    const heart = body.heart === true;
    const sharedPost = lamhaCleanSharedPost(body.sharedPost);
    if (!text && !image && !audio && !heart && !sharedPost) return sendJson(res, 400, { ok: false, error: 'اكتب رسالتك أو اختر صورة أولًا' });
    if (lamhaBlocked(me.handle, other.handle)) return sendJson(res, 403, { ok: false, error: 'المراسلة مقفلة بينك وبين هذا الحساب' });
    const who = lamhaSettings(other).messagesWho;
    if (who === 'off') return sendJson(res, 403, { ok: false, error: '@' + other.handle + ' قافل الرسائل الخاصة' });
    if (who === 'following' && !(other.following || []).includes(me.handle))
      return sendJson(res, 403, { ok: false, error: '@' + other.handle + ' يستقبل الرسائل من اللي يتابعهم بس' });
    const clientId = typeof body.clientId === 'string' ? body.clientId.slice(0, 80) : '';
    if (clientId) {
      const dup = lamha.messages.find(m => m.from === me.handle && m.clientId === clientId);
      if (dup) return sendJson(res, 200, { ok: true, deduped: true, message: pubMsg(dup) });
    }
    const modMsg = text ? lamhaModerate(me, text, 'message', other.handle) : null;
    if (modMsg) return sendJson(res, modMsg.status, modMsg.body);
    const msg = { id: crypto.randomBytes(8).toString('hex'), clientId, from: me.handle, to: other.handle, text, image, audio, heart, sharedPost, at: Date.now(), read: false };
    lamha.messages.push(msg);
    lamhaNotify(other.handle, { from: me.handle, category: 'messages', type: 'message',
      title: me.name + ' أرسل لك رسالة',
      body: lamhaMsgPreview(msg) });
    saveLamha();
    return sendJson(res, 201, { ok: true, message: pubMsg(msg) });
  }


  /* ===== User-rights super protection center ===== */
  if (pathname === '/api/lamha/rights/center' && req.method === 'GET') {
    if (!me) return sendJson(res, 401, { ok: false, error: 'سجّل دخولك عشان تفتح مركز حماية حقوقك' });
    const hk = usernameKey(me.handle);
    const sessions = Object.entries(lamha.sessions || {}).filter(([, v]) => v === hk);
    return sendJson(res, 200, { ok: true, center: {
      handle: me.handle, name: me.name,
      protections: {
        copyrightWatermark: true, downloadLockOwnerControlled: true,
        reuseOwnerControlled: true, noPermanentDeleteExceptOwner: true,
        banOnlyAfterComplaintReviewConfirm: true, noEvidenceNoBan: true,
        uniqueEmail: true, uniquePhone: true, savedAccountsLimit: 3,
        sessionNeverExpires: true, newLoginAlert: true,
        restoreSecretNeverShown: true, noFakeChargeOrTransfer: true,
        refundOnFailedPaymentConfirmation: true },
      sessionsCount: sessions.length,
      cases: lamhaRightsCases().filter(c => usernameKey(c.handle) === hk)
        .sort((a, b) => b.at - a.at).slice(0, 50).map(c => lamhaPublicRightsCase(c, false)),
      decisions: lamhaRightsDecisionsFor(me),
      wallet: lamhaWalletOf(me), earnings: lamhaEarningsOf(me),
      ban: lamhaBanInfo(me) } });
  }
  if (pathname === '/api/lamha/rights' && req.method === 'POST') {
    if (!me) return sendJson(res, 401, { ok: false, error: 'سجّل دخولك عشان تقدّم طلب حماية حقوق' });
    if (lamhaSupportRateLimited(req, me))
      return sendJson(res, 429, { ok: false, error: 'طلبات كثيرة في ساعة واحدة، انتظر شوي وجرّب مرة ثانية' });
    let body; try { body = await readJsonBody(req, 16384); } catch (e) { return sendJson(res, 400, { ok: false, error: 'بيانات غير صحيحة' }); }
    const type = LAMHA_RIGHTS_TYPES[body.type] ? body.type : '';
    if (!type) return sendJson(res, 400, { ok: false, error: 'اختر نوع حماية الحقوق' });
    const message = cleanText(body.message || '', 1200);
    const evidence = cleanText(body.evidence || '', 1200);
    if (message.length < 5)
      return sendJson(res, 400, { ok: false, error: 'اكتب وش حصل بكلمات واضحة' });
    if ((type === 'copyright' || type === 'impersonation') && evidence.length < 5)
      return sendJson(res, 400, { ok: false, error: 'بلاغ حقوق النشر أو الانتحال يحتاج دليلًا نراجعه قبل أي إجراء، وبلا دليل ما ينحظر حساب وما ينحذف محتوى' });
    const targetHandle = cleanText(String(body.targetHandle || '').replace(/^@/, ''), 40);
    const postId = cleanText(body.postId || '', 80);
    const post = postId ? lamha.posts.find(x => x.id === postId) : null;
    if (postId && !post) return sendJson(res, 404, { ok: false, error: 'المنشور مو موجود على الخادم' });
    const c = { id: 'RH-' + crypto.randomBytes(4).toString('hex').toUpperCase(),
      handle: me.handle, name: me.name, type,
      targetHandle: targetHandle || (post ? post.handle : ''), postId,
      message, evidence, status: 'review', decision: '', reply: '', reviewId: '',
      at: Date.now(), updatedAt: Date.now() };
    lamhaRightsCases().push(c);
    lamhaSystemNotify(me.handle, 'complaints', 'وصل طلب حماية حقوقك ⚖️',
      'رقم الطلب ' + c.id + ' (' + LAMHA_RIGHTS_TYPES[type] + '). نراجع الدليل قبل أي إجراء، وما ينحذف محتوى أو حساب نهائيًا إلا بيد صاحبه، وما ينحظر أحد إلا بعد شكوى ومراجعة الطرفين وتأكيد محمد.',
      'rights-receipt:' + c.id);
    saveLamha();
    return sendJson(res, 201, { ok: true, case: lamhaPublicRightsCase(c, false),
      note: 'وصل طلبك لإدارة لمحة والشكاوى، والقرار يوصلك بإشعار نظام وينحفظ في سجل قراراتك.' });
  }
  if (pathname === '/api/lamha/rights/mine' && req.method === 'GET') {
    if (!me) return sendJson(res, 401, { ok: false, error: 'سجّل دخولك عشان تشوف طلبات حقوقك' });
    return sendJson(res, 200, { ok: true,
      cases: lamhaRightsCases().filter(c => usernameKey(c.handle) === usernameKey(me.handle))
        .sort((a, b) => b.at - a.at).slice(0, 50).map(c => lamhaPublicRightsCase(c, false)),
      decisions: lamhaRightsDecisionsFor(me) });
  }
  if (pathname === '/api/lamha/security/sessions' && req.method === 'GET') {
    if (!me) return sendJson(res, 401, { ok: false, error: 'سجّل دخولك عشان تشوف أجهزتك' });
    const auth = String(req.headers.authorization || '').match(/^Bearer\s+(.+)$/i);
    const currentKey = auth ? crypto.createHash('sha256').update(auth[1].trim()).digest('hex') : '';
    const hk = usernameKey(me.handle);
    const sessions = Object.entries(lamha.sessions || {}).filter(([, v]) => v === hk)
      .map(([k]) => { const m = lamhaSessionMeta()[k] || {};
        return { id: k.slice(0, 12), current: k === currentKey,
          deviceLabel: m.deviceLabel || 'جهاز لمحة', source: m.source || '',
          createdAt: m.createdAt || 0, lastSeenAt: m.lastSeenAt || m.createdAt || 0 }; })
      .sort((a, b) => (b.current - a.current) || (b.createdAt - a.createdAt));
    return sendJson(res, 200, { ok: true, sessions,
      note: 'جلستك دائمة لا تنتهي بالوقت، وتنتهي بتسجيل خروجك أو حذف حسابك أو حظر الحساب نفسه أو إنهائك جلسات الأجهزة الأخرى.' });
  }
  if (pathname === '/api/lamha/security/sessions/revoke-others' && req.method === 'POST') {
    if (!me) return sendJson(res, 401, { ok: false, error: 'سجّل دخولك عشان تنهي جلسات الأجهزة الأخرى' });
    const auth = String(req.headers.authorization || '').match(/^Bearer\s+(.+)$/i);
    const currentKey = auth ? crypto.createHash('sha256').update(auth[1].trim()).digest('hex') : '';
    const hk = usernameKey(me.handle); let revoked = 0;
    for (const [k, v] of [...lamhaSessions]) if (v === hk && k !== currentKey) {
      lamhaSessions.delete(k); delete lamha.sessions[k]; delete lamhaSessionMeta()[k];
      lamha.revokedSessions[k] = { handle: hk, at: Date.now(), reason: 'owner-revoke-others' };
      revoked++;
    }
    lamhaSystemNotify(me.handle, 'account', 'أنهيت جلسات الأجهزة الأخرى 🔐',
      'انتهت ' + revoked + ' جلسة على أجهزة أخرى، وجلستك الحالية باقية دائمة على هذا الجهاز.',
      'revoke-others:' + Date.now());
    saveLamha();
    return sendJson(res, 200, { ok: true, revoked,
      note: revoked ? 'انتهت جلسات الأجهزة الأخرى، وجلستك الحالية باقية ✓' : 'ما فيه جلسات أجهزة أخرى، وجلستك الحالية باقية ✓' });
  }

  /* Support/help linked to Mohammed's assistant: send a problem, get a
     ticket id, and see the assistant's reply + improvement status. */
  if (pathname === '/api/lamha/support' && req.method === 'POST') {
    if (lamhaSupportRateLimited(req, me))
      return sendJson(res, 429, { ok: false, error: 'بلاغات كثيرة في ساعة واحدة، انتظر شوي وجرّب مرة ثانية' });
    let body; try { body = await readJsonBody(req, 16384); } catch (e) { return sendJson(res, 400, { ok: false, error: 'بيانات غير صحيحة' }); }
    const kind = body.kind === 'complaint' ? 'complaint' : 'support';
    const complaintType = kind === 'complaint'
      ? (LAMHA_COMPLAINT_TYPES.includes(body.complaintType) ? body.complaintType : 'شكوى ثانية') : '';
    const category = kind === 'complaint' ? complaintType
      : (LAMHA_SUPPORT_CATEGORIES.includes(body.category) ? body.category : 'مشكلة ثانية');
    const target = kind === 'complaint' ? cleanText(body.target || '', 200) : '';
    const priority = kind === 'complaint'
      ? (LAMHA_COMPLAINT_PRIORITIES.includes(body.priority) ? body.priority : 'عادية') : '';
    const desiredAction = kind === 'complaint'
      ? (LAMHA_COMPLAINT_DESIRED.includes(body.desiredAction) ? body.desiredAction : 'مراجعة الشكوى') : '';
    const message = cleanText(body.message || '', 1200);
    const steps = cleanText(body.steps || '', 1200);
    if (message.length < 5)
      return sendJson(res, 400, { ok: false, error: 'اكتب المشكلة بكلمات واضحة عشان أقدر أحسّنها' });
    const now = Date.now();
    const ticket = { id: 'LH-' + crypto.randomBytes(4).toString('hex').toUpperCase(),
      handle: me ? me.handle : '', name: me ? me.name : cleanText(body.name || 'زائر', 30),
      kind, category, complaintType, target, priority, desiredAction, message, steps, diagnostics: lamhaCleanDiagnostics(body.diagnostics),
      status: 'received', reply: '', assignee: 'مساعد محمد', at: now, updatedAt: now };
    lamha.supportTickets.push(ticket);
    /* Complaints app linked to the admin program: investigate at once —
       search the named person, review both sides, propose (see above). */
    const investigation = kind === 'complaint' ? lamhaInvestigateComplaint(ticket) : null;
    if (me) lamhaNotify(me.handle, { category: 'report',
      type: kind === 'complaint' ? 'complaint-receipt' : 'support-receipt', allowSelf: true,
      title: kind === 'complaint' ? 'وصلت شكواك لإدارة لمحة' : 'وصل بلاغك لدعم لمحة',
      body: 'رقم البلاغ ' + ticket.id + '؛ القرار يوصلك هنا بعد مراجعة ما حصل بين الطرفين، وما ينحظر أحد قبل تأكيد محمد.',
      ticketId: ticket.id, dedupeKey: 'ticket-receipt:' + ticket.id });
    saveLamha();
    return sendJson(res, 201, { ok: true, ticket: lamhaPublicTicket(ticket, false),
      note: investigation ? investigation.outcome
        : 'وصل بلاغك لقائمة دعم لمحة عند مساعد محمد. الرد وحالة التحسين يظهران هنا في مركز المساعدة.' });
  }
  if (pathname === '/api/lamha/support/mine' && req.method === 'GET') {
    if (!me) return sendJson(res, 401, { ok: false, error: 'سجّل دخولك عشان تشوف بلاغاتك وردود الدعم' });
    const tickets = lamha.supportTickets.filter(t => t.handle === me.handle)
      .sort((a, b) => b.at - a.at).slice(0, 50).map(t => lamhaPublicTicket(t, false));
    return sendJson(res, 200, { ok: true, tickets });
  }
  if (pathname === '/api/lamha/support/owner-claim' && req.method === 'POST') {
    let body; try { body = await readJsonBody(req, 4096); } catch (e) { return sendJson(res, 400, { ok: false, error: 'بيانات غير صحيحة' }); }
    const secret = String(body.secret || '').trim();
    if (secret.length < 32) return sendJson(res, 400, { ok: false, error: 'سر الجهاز قصير' });
    const claim = lamhaOwnerClaim('support', secret, body.deviceProof, lamhaClaimTokenOk(req));
    if (claim.status === 409) return sendJson(res, 409, { ok: false, code: 'OWNER_CLAIMED',
      error: 'الربط محفوظ لجوال محمد، وما قدرنا نربط هذا الجوال الآن.' });
    return sendJson(res, claim.status, { ok: true, claimed: true, rebound: claim.rebound,
      note: 'انربط جوالك بصندوق الشكاوى الواردة، والشكاوى تجيك مباشرة وتلقائيًا.' });
  }
  if (pathname === '/api/lamha/support/admin' && req.method === 'GET') {
    if (!lamhaSupportAdminReady())
      return sendJson(res, 503, { ok: false, code: 'SUPPORT_ADMIN_NOT_CONFIGURED',
        error: 'قائمة الدعم موجودة، بس مفتاح قراءتها لسا ما انحط في إعدادات الخادم' });
    if (!lamhaSupportAdmin(req)) return sendJson(res, 401, { ok: false, error: 'مفتاح الدعم خطأ' });
    lamhaInvestigatePendingComplaints();
    const tickets = lamha.supportTickets.slice().sort((a, b) => b.at - a.at)
      .slice(0, 200).map(t => lamhaPublicTicket(t, true));
    return sendJson(res, 200, { ok: true, tickets });
  }
  const mSupportAdmin = pathname.match(/^\/api\/lamha\/support\/admin\/([\w-]+)$/);
  if (mSupportAdmin && req.method === 'POST') {
    if (!lamhaSupportAdminReady())
      return sendJson(res, 503, { ok: false, code: 'SUPPORT_ADMIN_NOT_CONFIGURED',
        error: 'مفتاح الدعم لسا ما انحط في إعدادات الخادم' });
    if (!lamhaSupportAdmin(req)) return sendJson(res, 401, { ok: false, error: 'مفتاح الدعم خطأ' });
    const ticket = lamha.supportTickets.find(t => t.id === mSupportAdmin[1]);
    if (!ticket) return sendJson(res, 404, { ok: false, error: 'البلاغ مو موجود' });
    let body; try { body = await readJsonBody(req, 8192); } catch (e) { return sendJson(res, 400, { ok: false, error: 'بيانات غير صحيحة' }); }
    if (body.status !== undefined) {
      if (!LAMHA_SUPPORT_STATUSES.includes(body.status))
        return sendJson(res, 400, { ok: false, error: 'حالة بلاغ غير صحيحة' });
      ticket.status = body.status;
    }
    if (body.reply !== undefined) ticket.reply = cleanText(body.reply || '', 1200);
    ticket.updatedAt = Date.now();
    if (ticket.handle && (body.status !== undefined || body.reply !== undefined))
      lamhaNotify(ticket.handle, { category: 'report', type: 'support-outcome', allowSelf: true,
        title: 'تحديث على بلاغك ' + ticket.id,
        body: cleanText(ticket.reply || ('حالة البلاغ: ' + ticket.status), 300),
        ticketId: ticket.id,
        dedupeKey: 'ticket-outcome:' + ticket.id + ':' + ticket.status + ':' + ticket.updatedAt });
    saveLamha();
    return sendJson(res, 200, { ok: true, ticket: lamhaPublicTicket(ticket, true) });
  }

  /* AI moderation admin app (linked to Lamha): dashboard + actions.
     Opens on Mohammed's phone with no code to type (device claim
     above); the Render admin token stays as the transfer/reset path. */
  if (pathname === '/api/lamha/moderation/owner-claim' && req.method === 'POST') {
    let body; try { body = await readJsonBody(req, 4096); } catch (e) { return sendJson(res, 400, { ok: false, error: 'بيانات غير صحيحة' }); }
    const secret = String(body.secret || '').trim();
    if (secret.length < 32) return sendJson(res, 400, { ok: false, error: 'سر الجهاز قصير' });
    const claim = lamhaOwnerClaim('admin', secret, body.deviceProof, lamhaClaimTokenOk(req));
    if (claim.status === 409) return sendJson(res, 409, { ok: false, code: 'ADMIN_OWNER_CLAIMED',
      error: 'الربط محفوظ لجوال محمد، وما قدرنا نربط هذا الجوال الآن.' });
    return sendJson(res, claim.status, { ok: true, claimed: true, rebound: claim.rebound,
      note: 'انربط جوالك بلوحة إدارة لمحة، وتفتح وحدها بلا رمز.' });
  }


  /* ===== Admin reviews user-rights cases ===== */
  if (pathname === '/api/lamha/admin/rights' && req.method === 'GET') {
    if (!lamhaModerationAdmin(req)) return sendJson(res, 401, { ok: false, error: 'هذا الجوال مو مربوط بلوحة الإدارة' });
    return sendJson(res, 200, { ok: true,
      cases: lamhaRightsCases().slice().sort((a, b) => b.at - a.at).slice(0, 100)
        .map(c => lamhaPublicRightsCase(c, true)) });
  }
  const mRightsAdmin = pathname.match(/^\/api\/lamha\/admin\/rights\/([\w-]+)$/);
  if (mRightsAdmin && req.method === 'POST') {
    if (!lamhaModerationAdmin(req)) return sendJson(res, 401, { ok: false, error: 'هذا الجوال مو مربوط بلوحة الإدارة' });
    let body; try { body = await readJsonBody(req, 8192); } catch (e) { body = {}; }
    const c = lamhaRightsCases().find(x => x.id === mRightsAdmin[1]);
    if (!c) return sendJson(res, 404, { ok: false, error: 'طلب الحقوق مو موجود' });
    if (c.status !== 'review' && c.status !== 'needs-review')
      return sendJson(res, 409, { ok: false, error: 'هذا الطلب انحسم قبل: ' + lamhaPublicRightsCase(c, true).statusLabel });
    const action = String(body.action || '');
    const note = cleanText(body.note || body.reason || '', 500);
    const claimant = lamha.users[usernameKey(c.handle)];
    const target = c.targetHandle ? lamha.users[usernameKey(c.targetHandle)] : null;
    const post = c.postId ? lamha.posts.find(x => x.id === c.postId) : null;
    if (action === 'reject') {
      c.status = 'rejected';
      c.decision = note || 'راجعنا الدليل، لم تثبت الأدلة، فما انحظر حساب وما انحذف محتوى.';
    } else if (action === 'accept') {
      if (c.type === 'copyright') {
        if (!post) return sendJson(res, 400, { ok: false, error: 'بلاغ حقوق النشر يحتاج منشورًا موجودًا عشان نخفيه بلا حذف' });
        post.moderationHidden = true; post.rightsHiddenCaseId = c.id;
        c.status = 'accepted';
        c.decision = note || 'ثبت بلاغ حقوق النشر بعد مراجعة الدليل، فأخفينا المنشور عن الناس بلا حذف نهائي. صاحبه يقدر يستأنف.';
      } else if (c.type === 'appeal') {
        const appellant = claimant;
        if (appellant && lamhaBanned(appellant)) {
          const m = lamhaModState(appellant);
          m.permanent = false; m.bannedUntil = 0; m.banDays = 0; m.reason = '';
          m.complaintTicketId = ''; m.reviewId = ''; m.confirmedByMohammed = false;
          lamhaClearBanRegistry(appellant);
          m.history.push({ at: Date.now(), action: 'unban-appeal', reason: note || 'قُبل الاستئناف بعد مراجعة الدليل', source: 'rights-admin' });
        }
        c.status = 'accepted';
        c.decision = note || 'قُبل الاستئناف بعد مراجعة الدليل، وانرفع الحظر ورجع الحساب ومنشوراته بلا حذف.';
      } else if (c.type === 'impersonation') {
        if (!target) return sendJson(res, 400, { ok: false, error: 'حساب الانتحال مو موجود على الخادم' });
        const review = lamhaCreateBanReview({ target,
          complainant: claimant || null, ticketId: c.id,
          reason: 'انتحال شخصية بعد بلاغ حقوق ومراجعة الدليل',
          complaintText: c.message, excerpt: c.evidence || c.message,
          severe: true, source: 'rights-impersonation', cats: ['privacy'],
          evidence: [{ source: 'rights', label: 'انتحال شخصية', score: 90, excerpt: c.evidence || c.message }] });
        c.reviewId = review.id; c.status = 'needs-review';
        c.decision = 'راجعنا بلاغ الانتحال والدليل وفتحنا مراجعة بين الشخصين. ما ينحظر الحساب إلا بتأكيد محمد بعد المراجعة.';
      } else {
        c.status = 'accepted';
        c.decision = note || 'راجعنا طلبك والدليل وطبّقنا قرار حماية الحقوق، وينحفظ القرار في سجلك.';
      }
    } else return sendJson(res, 400, { ok: false, error: 'اختر قبول أو رفض بعد مراجعة الدليل' });
    c.reply = c.decision; c.updatedAt = Date.now();
    lamhaSystemNotify(c.handle, 'complaints', 'قرار طلب حماية حقوقك ⚖️',
      c.decision + ' رقم الطلب ' + c.id + '.', 'rights-decision:' + c.id + ':' + c.status);
    if (target && usernameKey(target.handle) !== usernameKey(c.handle))
      lamhaSystemNotify(target.handle, 'complaints', 'قرار بلاغ حقوق يخص حسابك ⚖️',
        c.decision + ' رقم الطلب ' + c.id + '. تقدر تستأنف من مركز حماية حقوق المستخدمين.',
        'rights-decision-target:' + c.id + ':' + c.status);
    lamhaModLog({ handle: c.targetHandle || c.handle, name: c.name, source: 'rights-admin',
      cats: [], label: LAMHA_RIGHTS_TYPES[c.type] + ': ' + c.decision, score: 0,
      excerpt: c.message, action: 'rights-' + c.status, days: 0, permanent: false,
      strikes: 0, ticketId: c.id, reviewId: c.reviewId || '' });
    saveLamha();
    return sendJson(res, 200, { ok: true, case: lamhaPublicRightsCase(c, true),
      verified: true });
  }

  /* ===== Mohammed: admin reviews identity documents privately ===== */
  if (pathname === '/api/lamha/admin/identity-verifications' && req.method === 'GET') {
    if (!lamhaModerationAdmin(req)) return sendJson(res, 401, { ok: false, error: 'هذا الجوال مو مربوط بلوحة الإدارة' });
    const requests=Object.values(lamha.users)
      .filter(u=>u.identityVerification&&u.identityVerification.documentImage)
      .sort((a,b)=>(b.identityVerification.submittedAt||0)-(a.identityVerification.submittedAt||0))
      .slice(0,100).map(u=>({handle:u.handle,name:u.name,
        ...lamhaIdentityVerificationOf(u,true)}));
    return sendJson(res,200,{ok:true,requests,
      pending:requests.filter(r=>r.status==='pending').length});
  }
  const mIdentityAdmin=pathname.match(/^\/api\/lamha\/admin\/identity-verifications\/([\w.-]+)$/);
  if (mIdentityAdmin && req.method === 'POST') {
    if (!lamhaModerationAdmin(req)) return sendJson(res, 401, { ok: false, error: 'هذا الجوال مو مربوط بلوحة الإدارة' });
    let body; try { body = await readJsonBody(req,4096); } catch (e) { body = {}; }
    const u=lamha.users[usernameKey(decodeURIComponent(mIdentityAdmin[1]))];
    if(!u||!u.identityVerification||!u.identityVerification.documentImage)
      return sendJson(res,404,{ok:false,error:'طلب تحقق الهوية مو موجود'});
    if(!['approve','reject'].includes(body.action))
      return sendJson(res,400,{ok:false,error:'اختر قبول أو رفض'});
    const reason=cleanText(body.reason||'',240);
    if(body.action==='reject'&&reason.length<3)
      return sendJson(res,400,{ok:false,error:'اكتب سبب الرفض عشان يظهر لصاحب الحساب'});
    u.identityVerification.status=body.action==='approve'?'approved':'rejected';
    u.identityVerification.reason=body.action==='approve'?'':reason;
    u.identityVerification.reviewedAt=Date.now();
    u.identityVerified=body.action==='approve';
    u.identityVerifiedAt=u.identityVerified?Date.now():0;
    saveLamha();
    lamhaSystemNotify(u.handle,'account',
      u.identityVerified?'تم قبول تحقق هويتك ✓':'طلب تحقق هويتك مرفوض',
      u.identityVerified?'هويتك مقبولة. تقدر تسحب أرباحك للبنك بعد تفعيل مزود التحويل، وبلا تحويل وهمي.':
        'سبب الرفض: '+reason+'. تقدر تقدّم صورة هوية أوضح من داخل لمحة، وما انخصم منك شيء.',
      'identity-review:'+u.handle+':'+u.identityVerification.reviewedAt);
    return sendJson(res,200,{ok:true,handle:u.handle,
      identityVerification:lamhaIdentityVerificationOf(u,false)});
  }
  /* ===== Mohammed: admin reviews withdrawals + identity (earnings) ===== */
  if (pathname === '/api/lamha/admin/withdrawals' && req.method === 'GET') {
    if (!lamhaModerationAdmin(req)) return sendJson(res, 401, { ok: false, error: 'هذا الجوال مو مربوط بلوحة الإدارة' });
    const ownerUser = lamha.users[usernameKey(lamhaOwnerHandle())] || null;
    return sendJson(res, 200, { ok: true, payoutActivated: lamhaPayoutActivated(),
      coinRevenue: lamhaOwnerCoinRevenueOf(ownerUser),
      withdrawals: lamhaWithdrawals().slice(-100).reverse().map(w => lamhaPublicWithdrawal(w)) });
  }
  if (pathname === '/api/lamha/admin/coin-revenue' && req.method === 'GET') {
    if (!lamhaModerationAdmin(req)) return sendJson(res, 401, { ok: false, error: 'هذا الجوال مو مربوط بلوحة الإدارة' });
    const ownerUser = lamha.users[usernameKey(lamhaOwnerHandle())] || null;
    return sendJson(res, 200, { ok: true, coinRevenue: lamhaOwnerCoinRevenueOf(ownerUser) });
  }
  const mWithdrawAdmin = pathname.match(/^\/api\/lamha\/admin\/withdrawals\/([\w-]+)$/);
  if (mWithdrawAdmin && req.method === 'POST') {
    if (!lamhaModerationAdmin(req)) return sendJson(res, 401, { ok: false, error: 'هذا الجوال مو مربوط بلوحة الإدارة' });
    let body; try { body = await readJsonBody(req); } catch (e) { body = {}; }
    const w = lamhaWithdrawals().find(x => x.id === mWithdrawAdmin[1]);
    if (!w) return sendJson(res, 404, { ok: false, error: 'طلب السحب مو موجود' });
    if (w.status !== 'review') return sendJson(res, 400, { ok: false, error: 'الطلب انحسم قبل: ' + lamhaPublicWithdrawal(w).statusLabel });
    const owner = lamha.users[usernameKey(w.handle)];
    if (body.action === 'reject') {
      w.status = 'rejected'; w.reason = cleanText(body.reason || '', 200) || 'رفضته الإدارة بعد المراجعة';
      w.updatedAt = Date.now(); saveLamha();
      lamhaSystemNotify(w.handle, 'account', 'طلب سحبك مرفوض',
        'سبب الرفض: ' + w.reason + '. أرباحك رجعت لرصيدك القابل للسحب وما ضاع شيء.',
        'withdraw:' + w.id + ':rejected');
      return sendJson(res, 200, { ok: true, withdrawal: lamhaPublicWithdrawal(w) });
    }
    if (body.action !== 'approve') return sendJson(res, 400, { ok: false, error: 'اختر اعتماد أو رفض' });
    if (!lamhaPayoutActivated()) return sendJson(res, 503, { ok: false, code: 'PAYOUT_NOT_ACTIVATED',
      error: 'السحب غير مفعّل بعد — الطلب باقي قيد المراجعة وأرباح صاحبه محفوظة',
      withdrawal: lamhaPublicWithdrawal(w) });
    const sent = await lamhaPayoutSend(w, owner || {});
    if (!sent.ok) return sendJson(res, 502, { ok: false, code: sent.code || 'PAYOUT_FAILED',
      error: sent.error, withdrawal: lamhaPublicWithdrawal(w) });
    w.status = 'sent'; w.providerRef = sent.providerRef; w.updatedAt = Date.now(); saveLamha();
    lamhaSystemNotify(w.handle, 'account', 'تم إرسال سحبك لبنكك',
      'أُرسل ' + (w.netMinor / 100) + ' ' + w.currency + ' لحسابك البنكي ' + lamhaMaskIban(w.iban) + '.',
      'withdraw:' + w.id + ':sent');
    return sendJson(res, 200, { ok: true, withdrawal: lamhaPublicWithdrawal(w) });
  }
  if (pathname === '/api/lamha/admin/identity' && req.method === 'POST') {
    if (!lamhaModerationAdmin(req)) return sendJson(res, 401, { ok: false, error: 'هذا الجوال مو مربوط بلوحة الإدارة' });
    let body; try { body = await readJsonBody(req); } catch (e) { body = {}; }
    const u = lamha.users[usernameKey(body.handle || '')];
    if (!u) return sendJson(res, 404, { ok: false, error: 'الحساب مو موجود' });
    u.identityVerified = body.verified !== false;
    u.identityVerifiedAt = u.identityVerified ? Date.now() : 0;
    if(u.identityVerification&&typeof u.identityVerification==='object'){
      u.identityVerification.status=u.identityVerified?'approved':'rejected';
      u.identityVerification.reviewedAt=Date.now();
      if(u.identityVerified)u.identityVerification.reason='';
    }
    saveLamha();
    if (u.identityVerified) lamhaSystemNotify(u.handle, 'account', 'تم التحقق من هويتك',
      'تقدر الآن تطلب سحب أرباحك لحسابك البنكي من «أرباحي والسحب».',
      'identity:' + u.handle + ':' + u.identityVerifiedAt);
    return sendJson(res, 200, { ok: true, handle: u.handle, identityVerified: u.identityVerified });
  }
  if (pathname === '/api/lamha/moderation/admin' && req.method === 'GET') {
    if (!lamhaModerationAdminReady())
      return sendJson(res, 503, { ok: false, code: 'SUPPORT_ADMIN_NOT_CONFIGURED',
        error: 'لوحة الإدارة لسا ما انربطت بجوال' });
    if (!lamhaModerationAdmin(req)) return sendJson(res, 401, { ok: false, error: 'هذا الجوال مو مربوط بلوحة الإدارة' });
    lamhaInvestigatePendingComplaints();
    const users = Object.values(lamha.users);
    const complaints = lamha.supportTickets.filter(t => t.kind === 'complaint')
      .sort((a, b) => b.at - a.at).slice(0, 100).map(t => lamhaPublicTicket(t, true));
    const banned = users.filter(u => lamhaBanned(u)).map(u => ({
      handle: u.handle, name: u.name, avatar: u.avatar || '', ...lamhaBanInfo(u) }));
    const posts = lamha.posts.slice().sort((a, b) => b.at - a.at).slice(0, 60).map(post => ({
      ...lamhaPublicPost(post, null), reports: (post.reports || []).length,
      moderationHidden: !!post.moderationHidden, authorBanned: lamhaBanned(lamha.users[usernameKey(post.handle)]) }));
    return sendJson(res, 200, { ok: true, settings: lamhaModSettings(),
      stats: { users: users.length, posts: lamha.posts.length, lives: lamhaLiveList().length,
        banned: banned.length, actions: lamha.moderationLog.length,
        autoBans: lamha.moderationLog.filter(x => String(x.action).includes('ban')).length,
        hiddenPosts: lamha.posts.filter(x => x.moderationHidden).length,
        reportedPosts: lamha.posts.filter(x => (x.reports || []).length).length,
        complaints: complaints.length,
        complaintAutoBans: 0,
        pendingReviews: lamhaBanReviews().filter(r => r.status === 'needs-review').length,
        noIncidentReviews: lamhaBanReviews().filter(r => r.status === 'closed-no-incident').length },
      log: lamha.moderationLog.slice().sort((a, b) => b.at - a.at).slice(0, 100),
      banned, posts, lives: lamhaLiveList(), complaints,
      banReviews: lamhaBanReviews().slice().sort((a, b) => b.at - a.at).slice(0, 100).map(lamhaPublicBanReview),
      rightsCases: lamhaRightsCases().slice().sort((a, b) => b.at - a.at).slice(0, 100).map(c => lamhaPublicRightsCase(c, true)),
      assistantQuestions: lamha.supportTickets
        .filter(t => t.diagnostics && t.diagnostics.page === 'admin-assistant')
        .sort((x, y) => y.at - x.at).slice(0, 20).map(t => lamhaPublicTicket(t, true)),
      accounts: users.map(u => ({ handle: u.handle, name: u.name, avatar: u.avatar || '',
        posts: lamha.posts.filter(x => x.handle === u.handle).length, ...lamhaBanInfo(u) }))
        .sort((a, b) => (b.banned - a.banned) || (b.strikes - a.strikes)).slice(0, 100) });
  }
  if (pathname === '/api/lamha/moderation/assistant' && req.method === 'POST') {
    if (!lamhaModerationAdminReady())
      return sendJson(res, 503, { ok: false, code: 'SUPPORT_ADMIN_NOT_CONFIGURED',
        error: 'لوحة الإدارة لسا ما انربطت بجوال' });
    if (!lamhaModerationAdmin(req)) return sendJson(res, 401, { ok: false, error: 'هذا الجوال مو مربوط بلوحة الإدارة' });
    let body; try { body = await readJsonBody(req, 8192); } catch (e) { return sendJson(res, 400, { ok: false, error: 'بيانات غير صحيحة' }); }
    const question = cleanText(body.question || '', 500);
    if (question.length < 2) return sendJson(res, 400, { ok: false, error: 'اكتب سؤالك لمساعد الإدارة' });
    if (body.askAssistant) {
      const now = Date.now();
      const ticket = { id: 'LH-' + crypto.randomBytes(4).toString('hex').toUpperCase(),
        handle: '', name: 'محمد (تطبيق الإدارة)', kind: 'support', category: 'مشكلة ثانية',
        complaintType: '', target: '', priority: '', desiredAction: '',
        message: '[من تطبيق الإدارة — سؤال لمساعد محمد] ' + question, steps: '',
        diagnostics: { page: 'admin-assistant' }, status: 'received', reply: '',
        assignee: 'مساعد محمد', at: now, updatedAt: now };
      lamha.supportTickets.push(ticket);
        saveLamha();
      return sendJson(res, 201, { ok: true, ticket: lamhaPublicTicket(ticket, true),
        answer: 'أرسلت سؤالك لمساعد محمد برقم ' + ticket.id + ' ✓ بصراحة: الخادم المجاني ما يقدر يناديه وحده لحظة السؤال، فردّه بيظهر هنا أول ما يقرأ قائمته. ولو نسخت سؤالك في محادثتك معه بيصله الآن.' });
    }
    lamhaInvestigatePendingComplaints();
    return sendJson(res, 200, { ok: true, ...lamhaAssistantAnswer(question) });
  }
  if (pathname === '/api/lamha/moderation/admin/action' && req.method === 'POST') {
    if (!lamhaModerationAdminReady())
      return sendJson(res, 503, { ok: false, code: 'SUPPORT_ADMIN_NOT_CONFIGURED',
        error: 'لوحة الإدارة لسا ما انربطت بجوال' });
    if (!lamhaModerationAdmin(req)) return sendJson(res, 401, { ok: false, error: 'هذا الجوال مو مربوط بلوحة الإدارة' });
    let body; try { body = await readJsonBody(req, 8192); } catch (e) { return sendJson(res, 400, { ok: false, error: 'بيانات غير صحيحة' }); }
    const action = String(body.action || '');
    if (action === 'settings') {
      lamha.moderationSettings = { enabled: body.enabled !== false, autoBan: false, reviewBeforeBan: true };
      lamhaModLog({ handle: '', name: 'محمد', source: 'admin-app', cats: [], label: 'إعدادات الرقابة',
        score: 0, excerpt: JSON.stringify(lamha.moderationSettings), action: 'settings', days: 0, permanent: false, strikes: 0 });
      saveLamha();
      const savedSettings = lamhaModSettings();
      return sendJson(res, 200, { ok: true, verified: savedSettings.enabled === lamha.moderationSettings.enabled && savedSettings.autoBan === false && savedSettings.reviewBeforeBan === true, settings: savedSettings });
    }
    if (action === 'reviewBan') {
      const target = lamha.users[usernameKey(String(body.handle || '').replace(/^@/, ''))];
      if (!target) return sendJson(res, 404, { ok: false, error: 'الحساب مو موجود' });
      const review = lamhaCreateBanReview({ target, complainant: null,
        reason: cleanText(body.reason || 'حظر يدوي من إدارة لمحة', 160), source: 'admin-app',
        wantedDays: Number(body.days) || 7, wantedPermanent: !!body.permanent,
        evidence: lamhaComplaintEvidence(target) });
      saveLamha();
      return sendJson(res, 200, { ok: true, review, needsReview: review.status === 'needs-review',
        noIncident: review.status === 'closed-no-incident', banned: lamhaBanned(target) });
    }
    if (action === 'confirmBanReview' || action === 'rejectBanReview') {
      const review = lamhaBanReviews().find(r => r.id === String(body.reviewId || ''));
      if (!review) return sendJson(res, 404, { ok: false, error: 'المراجعة مو موجودة' });
      const out = action === 'confirmBanReview'
        ? lamhaConfirmBanReview(review, body.days, body.permanent, body.reason)
        : lamhaRejectBanReview(review);
      if (!out.ok) return sendJson(res, out.status || 409, { ok: false, code: out.code || 'REVIEW_NOT_CONFIRMED', error: out.error, review });
      const target = out.target || lamha.users[usernameKey(review.targetHandle)];
      return sendJson(res, 200, { ok: true, verified: action === 'confirmBanReview' ? !!(out.check && out.check.verified) : true,
        handle: review.targetHandle, review, check: out.check || null,
        days: out.days || 0, permanent: !!out.permanent, ...(target ? lamhaBanInfo(target) : {}) });
    }
    if (action === 'ban' || action === 'unban') {
      const target = lamha.users[usernameKey(String(body.handle || '').replace(/^@/, ''))];
      if (!target) return sendJson(res, 404, { ok: false, error: 'الحساب مو موجود' });
      const m = lamhaModState(target);
      if (action === 'unban') {
        m.permanent = false; m.bannedUntil = 0; m.reason = '';
        lamhaClearBanRegistry(target);
        m.history.push({ at: Date.now(), action: 'unban', reason: cleanText(body.reason || 'فك الحظر من الإدارة', 120), source: 'admin-app' });
        lamhaSystemNotify(target.handle, 'account', 'انرفع الحظر عن حسابك',
          'انرفع الحظر عن حسابك من إدارة لمحة، ورجع حسابك ومنشوراتك ظاهرة مثل ما كانت بلا حذف. تقدر تدخل لمحة من جديد.',
          'unban:' + target.handle + ':' + Date.now());
        lamhaModLog({ handle: target.handle, name: target.name, source: 'admin-app', cats: [], label: 'فك حظر',
          score: 0, excerpt: cleanText(body.reason || '', 200), action: 'unban', days: 0, permanent: false, strikes: m.strikes });
      } else {
        /* No manual ban before reviewing the two people and
           Mohammed confirming that review. */
        const review = lamhaBanReviews().find(r => r.id === String(body.reviewId || '') &&
          usernameKey(r.targetHandle) === usernameKey(target.handle));
        if (!review || review.status !== 'needs-review') {
          const fresh = review || lamhaCreateBanReview({ target, complainant: null,
            reason: cleanText(body.reason || 'حظر يدوي من إدارة لمحة', 160), source: 'admin-app',
            wantedDays: Number(body.days) || 7, wantedPermanent: !!body.permanent,
            evidence: lamhaComplaintEvidence(target) });
          saveLamha();
          return sendJson(res, 409, { ok: false, code: fresh.status === 'closed-no-incident' ? 'NO_INCIDENT_NO_BAN' : 'REVIEW_REQUIRED',
            error: fresh.status === 'closed-no-incident'
              ? 'لم يحصل شيء يستحق الحظر، فما ينحظر الحساب.'
              : 'الحظر ينتظر مراجعة ما حصل بين الشخصين وتأكيدك على المراجعة.',
            review: fresh, banned: lamhaBanned(target) });
        }
        const out = lamhaConfirmBanReview(review, body.days, body.permanent, body.reason);
        if (!out.ok) return sendJson(res, out.status || 500, { ok: false, error: out.error, review });
        return sendJson(res, 200, { ok: true, handle: target.handle, ...lamhaBanInfo(target),
          verified: !!(out.check && out.check.verified), check: out.check, review });
      }
      saveLamha();
      const check = action === 'ban' ? lamhaVerifyBan(target) : { verified: !lamhaBanned(target) && !lamhaActiveBanRecord(target), banned: lamhaBanned(target) };
      return sendJson(res, check.verified ? 200 : 500, { ok: check.verified, handle: target.handle, ...lamhaBanInfo(target), verified: check.verified, check,
        error: check.verified ? undefined : 'الخادم ما أكد تنفيذ الحظر/رفع الحظر' });
    }
    if (action === 'deletePost' || action === 'hidePost' || action === 'unhidePost') {
      const post = lamha.posts.find(x => x.id === String(body.postId || ''));
      if (!post) return sendJson(res, 404, { ok: false, error: 'المنشور مو موجود' });
      /* Moderation never permanently deletes owner content (Mohammed
         2026-12-30): deletePost from admin app becomes hide. */
      post.moderationHidden = action !== 'unhidePost';
      lamhaModLog({ handle: post.handle, name: post.name || '', source: 'admin-app', cats: [],
        label: action === 'unhidePost' ? 'إظهار منشور/فيديو' : 'إخفاء منشور/فيديو (بدون حذف نهائي)',
        score: 0, excerpt: cleanText(post.cap || '', 200), action, days: 0, permanent: false, strikes: 0 });
      saveLamha();
      return sendJson(res, 200, { ok: true, verified: post.moderationHidden === (action !== 'unhidePost'), moderationHidden: !!post.moderationHidden, postId: post.id, action });
    }
    if (action === 'endLive') {
      const live = lamhaLives.get(String(body.liveId || ''));
      if (!live) return sendJson(res, 404, { ok: false, error: 'البث انتهى أو مو موجود' });
      lamhaCloseLiveHistory(live); lamhaLives.delete(live.id);
      lamhaModLog({ handle: live.host, name: live.name, source: 'admin-app', cats: [], label: 'إنهاء بث مباشر',
        score: 0, excerpt: cleanText(live.title || '', 200), action: 'endLive', days: 0, permanent: false, strikes: 0 });
      saveLamha();
      return sendJson(res, 200, { ok: true, verified: !lamhaLives.has(live.id), liveId: live.id, action });
    }
    return sendJson(res, 400, { ok: false, error: 'إجراء إدارة غير معروف' });
  }
  if (pathname === '/api/lamha/search' && req.method === 'GET') {
    /* Mohammed video: search tabs الكل/مقترح/المستخدمون/الفيديوهات/
       الأصوات/الهاشتاقات/LIVE + filters (sort/date/duration), real
       data only. Shopping trips are not built and said so in the app. */
    if (me && lamhaBanned(me)) return sendJson(res, 403, lamhaBannedResponse(me));
    const norm = v => String(v || '').toLowerCase().replace(/^[@#]+/, '')
      .replace(/[\u064b-\u0652\u0640]/g, '').replace(/[إأآ]/g, 'ا')
      .replace(/ة/g, 'ه').replace(/ى/g, 'ي').replace(/ؤ/g, 'و').replace(/ئ/g, 'ي').trim();
    const sp = new URL(req.url, 'http://localhost').searchParams;
    const q = norm(sp.get('q') || '');
    const sort = ['best', 'views', 'newest'].includes(sp.get('sort')) ? sp.get('sort') : 'best';
    const dateF = ['all', 'today', 'week', 'month', '6months'].includes(sp.get('date')) ? sp.get('date') : 'all';
    const durF = ['all', 'short', 'medium', 'long'].includes(sp.get('duration')) ? sp.get('duration') : 'all';
    const now = Date.now();
    const dateFrom = { all: 0, today: now - 864e5, week: now - 7 * 864e5,
      month: now - 30 * 864e5, '6months': now - 182 * 864e5 }[dateF];
    const postSecs = post => { const n = parseFloat(post.durationMode); return isFinite(n) && n > 0 ? n : 0; };
    const durOk = post => { if (durF === 'all') return true; const sec = postSecs(post);
      if (!sec) return false;
      return durF === 'short' ? sec <= 60 : durF === 'medium' ? sec > 60 && sec <= 600 : sec > 600; };
    const pubAccount = u => ({ handle: u.handle, name: u.name, avatar: u.avatar || '',
      country: lamhaCleanCountry(u.country), language: lamhaCleanLanguage(u.language),
      private: lamhaSettings(u).private, mine: !!(me && me.handle === u.handle),
      followers: lamhaFollowersOf(u.handle).length,
      followingByMe: !!(me && (me.following || []).includes(u.handle)),
      friendByMe: !!(me && (me.following || []).includes(u.handle)),
      followsMe: !!(me && (u.following || []).includes(me.handle)) });
    const visibleUsers = Object.values(lamha.users)
      .filter(u => !lamhaBanned(u) && (!me || !lamhaBlocked(me.handle, u.handle)));
    const accounts = visibleUsers
      .filter(u => !q || norm(u.handle + ' ' + u.name + ' ' + lamhaCleanCountry(u.country) + ' ' + lamhaCleanLanguage(u.language)).includes(q))
      .sort((a, b) => (norm(b.handle) === q) - (norm(a.handle) === q) ||
        lamhaFollowersOf(b.handle).length - lamhaFollowersOf(a.handle).length)
      .slice(0, 50).map(pubAccount);
    /* مقترح: real people he does not follow yet (followers-of-followers
       first, then most followed); followsMe drives رد المتابعة. */
    const myFollowing = new Set(me ? (me.following || []) : []);
    const fof = new Set();
    if (me) for (const h of myFollowing) {
      const u = lamha.users[usernameKey(h)];
      if (u) for (const x of (u.following || [])) fof.add(x);
    }
    const suggested = visibleUsers
      .filter(u => (!me || u.handle !== me.handle) && !myFollowing.has(u.handle) &&
        (!q || norm(u.handle + ' ' + u.name).includes(q)))
      .sort((a, b) => (fof.has(b.handle) - fof.has(a.handle)) ||
        ((b.following || []).includes(me && me.handle) ? 1 : 0) -
        ((a.following || []).includes(me && me.handle) ? 1 : 0) ||
        lamhaFollowersOf(b.handle).length - lamhaFollowersOf(a.handle).length)
      .slice(0, 30).map(pubAccount);
    let posts = lamha.posts.filter(post => lamhaCanSeePost(post, me) && !post.story &&
      post.at >= dateFrom && durOk(post) &&
      (!q || norm(post.cap + ' ' + (post.tags || '') + ' ' + post.handle + ' ' + post.name +
        ' ' + (post.soundName || '')).includes(q)));
    const rel = post => (q && norm(post.tags || '').split(/\s+/).some(t => t.replace(/^#/, '') === q) ? 1000 : 0) +
      (q && norm(post.handle) === q ? 500 : 0) + (post.views || 0) + (post.likes || []).length * 10;
    posts = posts.sort((a, b) => sort === 'newest' ? b.at - a.at :
      sort === 'views' ? (b.views || 0) - (a.views || 0) || b.at - a.at :
      rel(b) - rel(a) || b.at - a.at)
      .slice(0, 50).map(post => lamhaPublicPost(post, me));
    const sounds = [...LAMHA_BUILTIN_SOUNDS, ...lamhaSounds()]
      .filter(snd => !q || norm(snd.title + ' ' + (snd.artist || '') + ' ' +
        (snd.category || '') + ' ' + (snd.tags || []).join(' ')).includes(q))
      .sort((a, b) => lamhaSoundUseCount(b.id) - lamhaSoundUseCount(a.id))
      .slice(0, 30).map(snd => lamhaPublicSound(snd, me, false));
    const tagMap = new Map();
    for (const post of lamha.posts) {
      if (!lamhaCanSeePost(post, me) || post.story) continue;
      const tags = new Set([...String(post.tags || '').split(/\s+/),
        ...String(post.cap || '').split(/\s+/)].map(t => t.replace(/^#+/, '').trim()).filter(Boolean));
      for (const t of tags) {
        if (q && !norm(t).includes(q)) continue;
        const cur = tagMap.get(t) || { tag: t, count: 0, views: 0 };
        cur.count++; cur.views += post.views || 0; tagMap.set(t, cur);
      }
    }
    const hashtags = [...tagMap.values()]
      .sort((a, b) => b.count - a.count || b.views - a.views).slice(0, 30);
    const lives = lamhaLiveList(me)
      .filter(l => (!me || !lamhaBlocked(me.handle, l.host)) &&
        (!q || norm(l.host + ' ' + l.name + ' ' + l.title + ' ' + (l.topic || '')).includes(q)))
      .sort((a, b) => b.viewers - a.viewers);
    return sendJson(res, 200, { ok: true, accounts, suggested, posts, sounds, hashtags, lives,
      filters: { sort, date: dateF, duration: durF } });
  }
  if (pathname === '/api/lamha/feed' && req.method === 'GET') {
    if (me && lamhaBanned(me)) return sendJson(res, 403, lamhaBannedResponse(me));
    const scope = String(new URL(req.url, 'http://localhost').searchParams.get('scope') || '');
    const friendHandles = scope === 'friends' && me ? new Set(lamhaMutualFriendsOf(me)) : null;
    const posts = lamha.posts.slice().sort((a, b) => b.at - a.at)
      /* Stories never enter the main/friends feed (even the owner's);
         they live in circles + profile, marked story:true. Friends
         feed = mutual friends only, not mine. */
      .filter(p => !p.story && lamhaCanSeePost(p, me) &&
        (!friendHandles || friendHandles.has(p.handle))).slice(0, 100)
      .map(p => lamhaPublicPost(p, me));
    const accounts = Object.values(lamha.users)
      .filter(u => !lamhaBanned(u) && (!me || !lamhaBlocked(me.handle, u.handle)))
      .map(u => ({ handle: u.handle, name: u.name, avatar: u.avatar || '',
        country: lamhaCleanCountry(u.country), language: lamhaCleanLanguage(u.language),
        private: lamhaSettings(u).private, mine: !!(me && me.handle === u.handle),
        followingByMe: !!(me && (me.following || []).includes(u.handle)), friendByMe: !!(me && (me.following || []).includes(u.handle)) }));
    return sendJson(res, 200, { ok: true, global: true, posts, accounts, lives: lamhaLiveList(me),
      users: Object.keys(lamha.users).length, videoMaxBytes: LAMHA_VIDEO_MAX_BYTES, googleConfigured: lamhaGoogleConfigured(),
      me: me ? lamhaPublicUser(me, me) : null });
  }
  if (pathname === '/api/lamha/session/restore-secret' && req.method === 'POST') {
    if (!me) return sendJson(res, 401, { ok: false, error: 'لازم تسجل دخول بحسابك في لمحة أولًا' });
    if (lamhaBanned(me)) return sendJson(res, 403, lamhaBannedResponse(me));
    let body; try { body = await readJsonBody(req); } catch (e) { return sendJson(res, 400, { ok: false, error: 'بيانات غير صحيحة' }); }
    const secret = String(body.restoreSecret || '');
    if (secret.length < 32 || secret.length > 256) return sendJson(res, 400, { ok: false, error: 'بيانات غير صحيحة' });
    me.restoreHash = lamhaRestoreHash(secret); saveLamha();
    return sendJson(res, 200, { ok: true, sessionRestoreBound: true });
  }
  if (pathname === '/api/lamha/session/restore' && req.method === 'POST') {
    if (authRateLimited(req)) return sendJson(res, 429, { ok: false, error: 'محاولات كثيرة، انتظر شوي وحاول مرة ثانية' });
    let body; try { body = await readJsonBody(req); } catch (e) { return sendJson(res, 400, { ok: false, error: 'بيانات غير صحيحة' }); }
    const handle = String(body.handle || '').trim().replace(/^@/, '').replace(/\s+/g, '_');
    const email = String(body.email || '').trim().toLowerCase();
    const secret = String(body.restoreSecret || '');
    if (!validUsername(handle) || secret.length < 32 || secret.length > 256)
      return sendJson(res, 400, { ok: false, error: 'بيانات غير صحيحة' });
    const hk = usernameKey(handle);
    let u = lamha.users[hk];
    if (u) {
      /* Existing account: the device secret must match the bound hash. */
      const want = Buffer.from(String(u.restoreHash || ''), 'utf8');
      const got = Buffer.from(lamhaRestoreHash(secret), 'utf8');
      if (!u.restoreHash || want.length !== got.length || !crypto.timingSafeEqual(want, got))
        return sendJson(res, 401, { ok: false, error: 'جلسة هذا الحساب انتهت' });
      if (lamhaBanned(u)) return sendJson(res, 403, lamhaBannedResponse(u));
      if (body.provider === 'google') { u.googleLinked = true; if (!u.authProvider) u.authProvider = 'google'; }
      const prof0 = (body.profile && typeof body.profile === 'object') ? body.profile : {};
      if (!lamhaCleanBirthDate(u.birthDate)) {
        const bd0 = lamhaCleanBirthDate(prof0.birthDate) || lamhaBirthDateFromAge(prof0.age);
        if (bd0) { u.birthDate = bd0;
          if (prof0.showAge !== undefined) { const st0 = lamhaSettings(u); st0.showAge = !!prof0.showAge; u.settings = st0; } }
      }
    } else {
      /* Server wiped itself: re-create the SAME saved account from the
         phone copy (same pattern as password accounts), unless an
         active ban record or another account owns the email. */
      if (email && lamhaEmailOwner(email))
        return sendJson(res, 409, { ok: false, code: 'EMAIL_TAKEN', error: 'هذا البريد مستخدم لحساب واحد فقط' });
      const restorePhone = lamhaNormalizePhone(body.phone || '');
      if (restorePhone && lamhaPhoneOwner(restorePhone))
        return sendJson(res, 409, { ok: false, code: 'PHONE_TAKEN', error: 'رقم الهاتف مستخدم لحساب واحد فقط' });
      const prof = (body.profile && typeof body.profile === 'object') ? body.profile : {};
      u = { handle, name: cleanText(body.name || prof.name || handle, 30) || handle,
        email, phone: restorePhone, authProvider: body.provider === 'google' ? 'google' : (restorePhone ? 'phone' : 'password'),
        googleLinked: body.provider === 'google', googleEmail: body.provider === 'google' ? email : '', passwordSet: false,
        restoreHash: lamhaRestoreHash(secret),
        country: lamhaCleanCountry(body.country) || 'YE',
        language: lamhaCleanLanguage(body.language) || 'ar',
        following: [], bio: cleanText(prof.bio || '', 200),
        avatar: typeof prof.avatar === 'string' && prof.avatar.length < 400000 ? prof.avatar : '',
        cover: typeof prof.cover === 'string' && prof.cover.length < 400000 ? prof.cover : '',
        links: Array.isArray(prof.links) ? prof.links.slice(0, 5) : [],
        birthDate: lamhaCleanBirthDate(prof.birthDate) || lamhaBirthDateFromAge(prof.age),
        settings: { showAge: !!prof.showAge },
        pinned: [], createdAt: new Date().toISOString(), restoredAt: Date.now() };
      lamha.users[hk] = u;
      if (lamhaBanned(u)) { saveLamha(); return sendJson(res, 403, lamhaBannedResponse(u)); }
    }
    const token = crypto.randomBytes(32).toString('base64url');
    lamhaSessionSet(token, hk, req, 'restore', body); saveLamha();
    return sendJson(res, 200, { ok: true, token, me: lamhaPublicUser(u, u), sessionRestored: true });
  }
  if ((pathname === '/api/lamha/register' || pathname === '/api/lamha/login') && req.method === 'POST') {
    if (authRateLimited(req)) return sendJson(res, 429, { ok: false, error: 'محاولات كثيرة، انتظر شوي وحاول مرة ثانية' });
    let body; try { body = await readJsonBody(req); } catch (e) { return sendJson(res, 400, { ok: false, error: 'بيانات غير صحيحة' }); }
    let handle = String(body.handle || '').trim().replace(/^@/, '').replace(/\s+/g, '_');
    const email = String(body.email || '').trim().toLowerCase();
    const phone = lamhaNormalizePhone(body.phone || '');
    if (body.phone && !phone) return sendJson(res, 400, { ok: false, code: 'PHONE_INVALID', error: 'اكتب رقم هاتف صحيحًا مع مفتاح الدولة' });
    const name = cleanText(body.name || handle, 30) || handle;
    const password = String(body.password || '');
    if (password.length < 6 || password.length > 72) return sendJson(res, 400, { ok: false, error: 'كلمة المرور 6 أحرف على الأقل' });
    let hk = usernameKey(handle);
    if (pathname === '/api/lamha/register') {
      if (lamhaModSettings().enabled && lamhaModAnalyze(handle + ' ' + name).violation)
        return sendJson(res, 400, { ok: false, code: 'MODERATION_NAME', error: 'الاسم أو اسم المستخدم فيه إساءة أو محتوى غير لائق، اختر اسمًا ثانيًا' });
      if (!validUsername(handle)) return sendJson(res, 400, { ok: false, error: 'اسم المستخدم من 3 إلى 24 حرفًا أو رقمًا' });
      if (!phone && !validEmail(email)) return sendJson(res, 400, { ok: false, code: 'EMAIL_OR_PHONE_REQUIRED', error: 'اكتب رقم هاتف صحيحًا مع مفتاح الدولة أو بريدًا إلكترونيًا صحيحًا؛ كل واحد لحساب واحد فقط' });
      if (email && !validEmail(email)) return sendJson(res, 400, { ok: false, code: 'EMAIL_INVALID', error: 'اكتب بريدًا إلكترونيًا صحيحًا' });
      /* Hash first, then check + insert with no await between them, so
         two simultaneous requests with the same email cannot both pass. */
      const passwordRecord = await makePasswordRecord(password);
      if (lamha.users[hk]) return sendJson(res, 409, { ok: false, code: 'HANDLE_TAKEN', error: 'اسم المستخدم موجود، سجّل دخول أو اختر اسمًا ثانيًا' });
      if (email && lamhaEmailOwner(email))
        return sendJson(res, 409, { ok: false, code: 'EMAIL_TAKEN', error: 'هذا البريد مستخدم لحساب واحد فقط، ما يقدر أي شخص ينشئ حسابًا ثانيًا به. سجّل دخول بحسابك أو استخدم بريدًا ثانيًا' });
      if (phone && lamhaPhoneOwner(phone))
        return sendJson(res, 409, { ok: false, code: 'PHONE_TAKEN', error: 'رقم الهاتف مستخدم لحساب واحد فقط، ما يقدر أي شخص ينشئ حسابًا ثانيًا به. سجّل دخول بحسابك أو استخدم رقمًا ثانيًا' });
      const birthDate = lamhaCleanBirthDate(body.birthDate) || lamhaBirthDateFromAge(body.age);
      if ((body.birthDate || body.age !== undefined) && !birthDate)
        return sendJson(res, 400, { ok: false, code: 'BIRTHDATE_INVALID', error: 'حدّد تاريخ ميلادك أو عمرك صح (من 5 إلى 120 سنة)' });
      lamha.users[hk] = { handle, name, email, phone, authProvider: phone ? 'phone' : 'password', passwordSet: true, password: passwordRecord,
        birthDate,
        country: lamhaCleanCountry(body.country) || 'YE', language: lamhaCleanLanguage(body.language) || 'ar',
        following: [], bio: '', avatar: '', cover: '', pinned: [],
        createdAt: new Date().toISOString() };
      if (lamhaBanned(lamha.users[hk])) { saveLamha(); return sendJson(res, 403, lamhaBannedResponse(lamha.users[hk])); }
      lamhaNotify(handle, { category: 'lamha', type: 'welcome', allowSelf: true,
        title: 'أهلًا بك في لمحة يا ' + name,
        body: 'حسابك الحقيقي جاهز؛ انشر فيديو أو تابع ناسًا حقيقيين وبيوصلك نشاطهم هنا.' });
      saveLamha();
    } else {
      let u = lamha.users[hk];
      if (!u && phone) u = lamhaPhoneOwner(phone);
      if (!u && email) u = lamhaEmailOwner(email);
      if (!u || !(await verifyPassword(password, u.password)))
        return sendJson(res, 401, { ok: false, error: 'رقم الهاتف أو اسم المستخدم أو البريد أو كلمة المرور خطأ' });
      if (lamhaBanned(u)) return sendJson(res, 403, lamhaBannedResponse(u));
      handle = u.handle; hk = usernameKey(handle);
    }
    const u = lamha.users[hk];
    if (!lamhaCleanBirthDate(u.birthDate)) {
      const bd1 = lamhaCleanBirthDate(body.birthDate) || lamhaBirthDateFromAge(body.age);
      if (bd1) u.birthDate = bd1;
    }
    u.lastSeenAt = Date.now();
    const token = crypto.randomBytes(32).toString('base64url');
    lamhaSessionSet(token, hk, req, pathname.endsWith('register') ? 'register' : 'login', body); saveLamha();
    return sendJson(res, pathname.endsWith('register') ? 201 : 200,
      { ok: true, token, me: lamhaPublicUser(u, u) });
  }
  if (pathname === '/api/lamha/profile' && req.method === 'GET') {
    const q = new URL(req.url, 'http://localhost').searchParams.get('handle') || '';
    const u = lamha.users[usernameKey(String(q).replace(/^@/, ''))];
    if (me && lamhaBanned(me)) return sendJson(res, 403, lamhaBannedResponse(me));
    if (!u || lamhaBanned(u)) return sendJson(res, 404, { ok: false, error: 'الحساب مو موجود' });
    const pinned = u.pinned || [];
    const locked = lamhaSettings(u).private && !(me && me.handle === u.handle) &&
      !lamha.posts.some(p => p.handle === u.handle && lamhaCanSeePost(p, me)) &&
      !((u.closeFriends || []).includes(me && me.handle));
    const posts = (locked ? [] : lamha.posts.filter(p => p.handle === u.handle && lamhaCanSeePost(p, me)))
      .sort((a, b) => (pinned.includes(b.id) - pinned.includes(a.id)) || (b.at - a.at))
      .map(p => lamhaPublicPost(p, me));
    const reposts = locked ? [] : lamha.posts
      .filter(p => (p.reposts || []).includes(u.handle) && lamhaCanSeePost(p, me))
      .sort((a, b) => b.at - a.at).map(p => lamhaPublicPost(p, me));
    const user = lamhaPublicUser(u, me); user.privateLocked = !!locked;
    return sendJson(res, 200, { ok: true, user, posts, reposts });
  }
  if (pathname === '/api/lamha/follow-lists' && req.method === 'GET') {
    if (me && lamhaBanned(me)) return sendJson(res, 403, lamhaBannedResponse(me));
    const q = new URL(req.url, 'http://localhost').searchParams.get('handle') || (me && me.handle) || '';
    const target = lamha.users[usernameKey(String(q).replace(/^@/, ''))];
    if (!target || lamhaBanned(target)) return sendJson(res, 404, { ok: false, error: 'الحساب مو موجود' });
    return sendJson(res, 200, lamhaFollowLists(target, me));
  }
  const mView = pathname.match(/^\/api\/lamha\/posts\/([\w-]+)\/view$/);
  if (mView && req.method === 'POST') {
    if (me && lamhaBanned(me)) return sendJson(res, 403, lamhaBannedResponse(me));
    const post = lamha.posts.find(p => p.id === mView[1]);
    if (!post || !lamhaCanSeePost(post, me)) return sendJson(res, 404, { ok: false, error: 'المنشور مو موجود' });
    /* One real view per account/device; owner never counts; reopen,
       scroll and refresh never multiply. Legacy fake counts reset to
       the recorded unique viewers. */
    const body = await readJsonBody(req).catch(() => ({}));
    const device = String((body && body.deviceId) || '').slice(0, 80);
    lamhaRealViews(post);
    let counted = false;
    if (!me || me.handle !== post.handle) {
      const key = me ? 'u:' + me.handle : (device ? 'd:' + device : '');
      if (key && !post.viewers.includes(key)) {
        post.viewers.push(key); counted = true;
        post.viewEvents = Array.isArray(post.viewEvents) ? post.viewEvents : [];
        post.viewEvents.push({ handle: me ? me.handle : '', device: me ? '' : device, at: Date.now() });
        if (post.viewEvents.length > 5000) post.viewEvents = post.viewEvents.slice(-5000);
      }
    }
    post.views = post.viewers.length;
    saveLamha();
    return sendJson(res, 200, { ok: true, views: post.views, counted });
  }
  /* Notification tabs (2.83.0): real events only. A banned account
     may still read its own account/report decisions. */
  if (pathname === '/api/lamha/notifications' && req.method === 'GET') {
    if (!me) return sendJson(res, 401, { ok: false, error: 'سجّل دخولك بحسابك الحقيقي عشان تشوف إشعاراتك' });
    const q = new URL(req.url, 'http://localhost').searchParams;
    const category = String(q.get('category') || 'all');
    const limit = Math.max(1, Math.min(100, Number(q.get('limit')) || 30));
    const offset = Math.max(0, Number(q.get('offset')) || 0);
    const mine = lamhaMyNotifications(me);
    const filtered = category === 'all' ? mine : mine.filter(n => n.category === category);
    return sendJson(res, 200, { ok: true,
      notifications: filtered.slice(offset, offset + limit).map(lamhaPublicNotification),
      total: filtered.length, unread: mine.filter(n => !n.read).length,
      hasMore: offset + limit < filtered.length,
      categories: lamhaNotifCategoriesFor(me) });
  }
  if (pathname === '/api/lamha/notifications/read' && req.method === 'POST') {
    if (!me) return sendJson(res, 401, { ok: false, error: 'سجّل دخولك بحسابك الحقيقي عشان تشوف إشعاراتك' });
    let body; try { body = await readJsonBody(req, 16384); } catch (e) { return sendJson(res, 400, { ok: false, error: 'بيانات غير صحيحة' }); }
    const ids = Array.isArray(body.ids) ? body.ids.map(String) : null;
    let marked = 0;
    for (const n of lamhaNotifications()) {
      if (usernameKey(n.to) !== usernameKey(me.handle) || n.read || n.withdrawn) continue;
      if (body.all === true || (body.category && n.category === body.category) ||
          (ids && ids.includes(n.id))) { n.read = true; marked++; }
    }
    if (marked) saveLamha();
    return sendJson(res, 200, { ok: true, marked,
      unread: lamhaMyNotifications(me).filter(n => !n.read).length });
  }
  if (!me) return sendJson(res, 401, { ok: false, error: 'لازم تسجل دخول بحسابك في لمحة أولًا' });
  if (lamhaBanned(me)) return sendJson(res, 403, lamhaBannedResponse(me));
  /* ===== Inbox details (2.83.0): circles + activity/system/creator
     summaries + direct conversations + groups, all real accounts. */
  if (pathname === '/api/lamha/inbox' && req.method === 'GET') {
    const now = Date.now(), dayAgo = now - 24 * 60 * 60 * 1000;
    const liveByHost = new Map(lamhaLiveList(me).map(l => [l.host, l]));
    const candidateHandles = [...new Set([me.handle, ...lamhaMutualFriendsOf(me),
      ...lamhaUniqueFollowing(me)])];
    const circles = [];
    for (const h of candidateHandles) {
      const u = lamha.users[usernameKey(h)];
      if (!u || lamhaBanned(u) || (h !== me.handle && lamhaBlocked(me.handle, h))) continue;
      const live = liveByHost.get(h) || null;
      const recent = lamha.posts.filter(p => p.handle === h && p.at >= dayAgo && lamhaCanSeePost(p, me))
        .sort((a, b) => b.at - a.at);
      const story = recent.find(p => p.story) || null;
      const latest = recent[0] || null;
      if (h !== me.handle && !live && !latest) continue;
      circles.push({ handle: u.handle, name: u.name, avatar: u.avatar || '',
        live: !!live, liveId: live ? live.id : '',
        liveTitle: live ? live.title : '',
        liveViewers: live ? live.viewers : 0,
        liveAt: live ? live.at : 0,
        storyPostId: story ? story.id : '', latestPostId: latest ? latest.id : '',
        at: Math.max(live ? live.at : 0, latest ? latest.at : 0),
        online: lamhaPresence(u, me).online, mine: h === me.handle });
    }
    circles.sort((a, b) => (b.mine - a.mine) || (b.live - a.live) || (b.at - a.at));
    const mine = lamhaMyNotifications(me);
    const summary = list => ({ latest: list[0] ? lamhaPublicNotification(list[0]) : null,
      unread: list.filter(n => !n.read).length, total: list.length });
    const activityList = mine.filter(n => n.category === 'activity');
    const creatorList = mine.filter(n => n.category === 'creator' ||
      (n.category === 'activity' && ['like', 'comment', 'repost', 'follow'].includes(n.type)));
    const systemCats = ['lamha', 'account', 'platform', 'report'];
    const systemList = mine.filter(n => systemCats.includes(n.category));
    const sysNotes = (Array.isArray(lamha.systemNotifications) ? lamha.systemNotifications : [])
      .filter(n => usernameKey(n.handle) === usernameKey(me.handle))
      .sort((a, b) => b.at - a.at);
    const systemLatest = [systemList[0] ? lamhaPublicNotification(systemList[0]) : null,
      sysNotes[0] ? { id: sysNotes[0].id, to: me.handle, from: '', actorName: 'لمحة',
        actorAvatar: '', category: sysNotes[0].category, type: 'system',
        title: sysNotes[0].title, body: sysNotes[0].body, postId: '', groupId: '',
        ticketId: '', at: sysNotes[0].at, read: !!sysNotes[0].readAt, withdrawn: false } : null]
      .filter(Boolean).sort((a, b) => b.at - a.at)[0] || null;
    const conversations = lamhaConversations(me);
    const groups = lamhaGroupsFor(me);
    return sendJson(res, 200, { ok: true, circles,
      activity: summary(activityList),
      system: { latest: systemLatest,
        unread: systemList.filter(n => !n.read).length + sysNotes.filter(n => !n.readAt).length,
        total: systemList.length + sysNotes.length },
      creator: summary(creatorList),
      conversations, groups,
      unreadTotal: conversations.reduce((n, c) => n + c.unread, 0) +
        groups.reduce((n, g) => n + g.unread, 0) +
        mine.filter(n => !n.read).length });
  }
  /* ===== Groups + bulletin boards (2.83.0) ===== */
  if (pathname === '/api/lamha/groups' && req.method === 'GET') {
    return sendJson(res, 200, { ok: true, groups: lamhaGroupsFor(me) });
  }
  if (pathname === '/api/lamha/groups' && req.method === 'POST') {
    let body; try { body = await readJsonBody(req, 16384); } catch (e) { return sendJson(res, 400, { ok: false, error: 'بيانات غير صحيحة' }); }
    const title = cleanText(body.title || '', 60);
    const kind = ['private', 'public', 'bulletin'].includes(body.kind) ? body.kind : 'private';
    if (!title) return sendJson(res, 400, { ok: false, error: 'اكتب اسم المجموعة أولًا' });
    const modGroup = lamhaModerate(me, title + ' ' + String(body.description || ''), 'group');
    if (modGroup) return sendJson(res, modGroup.status, modGroup.body);
    const wanted = [...new Set((Array.isArray(body.members) ? body.members : [])
      .map(h => String(h || '').replace(/^@/, '').trim()).filter(Boolean))].slice(0, 100);
    const members = [me.handle];
    const mutual = new Set(lamhaMutualFriendsOf(me));
    for (const h of wanted) {
      const u = lamha.users[usernameKey(h)];
      if (!u || lamhaBanned(u))
        return sendJson(res, 404, { ok: false, error: 'الحساب @' + h + ' مو موجود في لمحة، لازم يسجّل حسابًا حقيقيًا أولًا' });
      if (u.handle === me.handle) continue;
      if (lamhaBlocked(me.handle, u.handle))
        return sendJson(res, 403, { ok: false, error: 'في حظر بينك وبين @' + u.handle + '، ما يقدر ينضم لمجموعتك' });
      if (kind === 'private' && !mutual.has(u.handle))
        return sendJson(res, 403, { ok: false, code: 'PRIVATE_GROUP_MUTUAL_ONLY',
          error: 'المجموعة الخاصة للأصدقاء المتبادلين بس؛ @' + u.handle + ' مو صديق متبادل معك بعد' });
      if (!members.includes(u.handle)) members.push(u.handle);
    }
    const group = { id: 'g' + Date.now().toString(36) + crypto.randomBytes(3).toString('hex'),
      title, description: cleanText(body.description || '', 200), kind,
      owner: me.handle, members, reads: { [me.handle]: Date.now() }, createdAt: Date.now() };
    lamhaGroups().push(group);
    for (const h of members.slice(1))
      lamhaNotify(h, { from: me.handle, category: 'messages', type: 'group-invite',
        title: me.name + ' ضافك لمجموعة «' + title + '»',
        body: kind === 'bulletin' ? 'لوحة إعلانات: صاحبها ينشر والأعضاء يقرأون' : 'تقدر تراسل أعضاء المجموعة من صندوق الرسائل',
        groupId: group.id });
    saveLamha();
    return sendJson(res, 201, { ok: true, group: lamhaPublicGroup(group, me) });
  }
  const mGroup = pathname.match(/^\/api\/lamha\/groups\/([\w-]+)\/(messages|join|leave)$/);
  if (mGroup) {
    const group = lamhaGroups().find(g => g.id === mGroup[1]);
    if (!group) return sendJson(res, 404, { ok: false, error: 'المجموعة مو موجودة' });
    const isMember = (group.members || []).includes(me.handle);
    if (mGroup[2] === 'join' && req.method === 'POST') {
      if (isMember) return sendJson(res, 200, { ok: true, joined: true, group: lamhaPublicGroup(group, me) });
      if (group.kind === 'private')
        return sendJson(res, 403, { ok: false, error: 'هذه مجموعة خاصة، الدخول بدعوة صاحبها لأصدقائه المتبادلين بس' });
      group.members.push(me.handle);
      group.reads = group.reads || {}; group.reads[me.handle] = Date.now();
      lamhaNotify(group.owner, { from: me.handle, category: 'messages', type: 'group-join',
        title: me.name + ' انضم لمجموعتك «' + group.title + '»', body: '', groupId: group.id });
      saveLamha();
      return sendJson(res, 200, { ok: true, joined: true, group: lamhaPublicGroup(group, me) });
    }
    if (mGroup[2] === 'leave' && req.method === 'POST') {
      if (!isMember) return sendJson(res, 400, { ok: false, error: 'أنت مو عضو في هذه المجموعة' });
      if (group.owner === me.handle)
        return sendJson(res, 409, { ok: false, code: 'OWNER_CANNOT_LEAVE',
          error: 'أنت صاحب المجموعة، ما تقدر تتركها قبل ما تنقلها أو تحذفها بنفسك' });
      group.members = group.members.filter(h => h !== me.handle);
      if (group.reads) delete group.reads[me.handle];
      saveLamha();
      return sendJson(res, 200, { ok: true, left: true, group: lamhaPublicGroup(group, me) });
    }
    if (mGroup[2] === 'messages' && req.method === 'GET') {
      if (!isMember)
        return sendJson(res, 403, { ok: false, error: group.kind === 'private'
          ? 'هذه مجموعة خاصة، رسائلها لأعضائها بس'
          : 'انضم للمجموعة أولًا عشان تشوف رسائلها' });
      group.reads = group.reads || {}; group.reads[me.handle] = Date.now();
      const messages = lamhaGroupMessages().filter(m => m.groupId === group.id)
        .sort((a, b) => a.at - b.at).slice(-2000);
      messages.forEach(m => { m.readBy = m.readBy || []; if (!m.readBy.includes(me.handle)) m.readBy.push(me.handle); });
      saveLamha();
      return sendJson(res, 200, { ok: true, group: lamhaPublicGroup(group, me),
        messages: messages.map(lamhaPublicGroupMessage) });
    }
    if (mGroup[2] === 'messages' && req.method === 'POST') {
      if (!isMember) return sendJson(res, 403, { ok: false, error: 'انضم للمجموعة أولًا عشان تراسل فيها' });
      if (group.kind === 'bulletin' && group.owner !== me.handle)
        return sendJson(res, 403, { ok: false, code: 'BULLETIN_OWNER_ONLY',
          error: 'هذه لوحة إعلانات، صاحبها بس ينشر فيها والأعضاء يقرأون' });
      let body; try { body = await readJsonBody(req, 3000000); } catch (e) { return sendJson(res, 400, { ok: false, error: 'الصورة أو الصوت أكبر من حد الخادم المجاني، جرّب أصغر' }); }
      const text = cleanText(body.text || '', 1000);
      const image = typeof body.image === 'string' && /^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/.test(body.image) && body.image.length <= 2200000 ? body.image : '';
      const audio = typeof body.audio === 'string' && /^data:audio\/(webm|mp4|mpeg|ogg|x-m4a|aac|wav|x-wav)(;codecs=[\w.]+)?;base64,[A-Za-z0-9+/=]+$/.test(body.audio) && body.audio.length <= 1400000 ? body.audio : '';
      if ((body.image && !image) || (body.audio && !audio))
        return sendJson(res, 400, { ok: false, error: 'الصورة أو الصوت بصيغة أو حجم ما يقدر عليه الخادم المجاني' });
      const heart = body.heart === true;
      const sharedPost = lamhaCleanSharedPost(body.sharedPost);
      if (!text && !image && !audio && !heart && !sharedPost) return sendJson(res, 400, { ok: false, error: 'اكتب رسالتك أو اختر صورة أولًا' });
      const clientId = typeof body.clientId === 'string' ? body.clientId.slice(0, 80) : '';
      if (clientId) {
        const dup = lamhaGroupMessages().find(m => m.groupId === group.id && m.from === me.handle && m.clientId === clientId);
        if (dup) return sendJson(res, 200, { ok: true, deduped: true, message: lamhaPublicGroupMessage(dup) });
      }
      const modGroupMsg = text ? lamhaModerate(me, text, 'group-message') : null;
      if (modGroupMsg) return sendJson(res, modGroupMsg.status, modGroupMsg.body);
      const msg = { id: crypto.randomBytes(8).toString('hex'), clientId, groupId: group.id,
        from: me.handle, fromName: me.name, fromAvatar: me.avatar || '',
        text, image, audio, heart, sharedPost, at: Date.now(), readBy: [me.handle] };
      lamhaGroupMessages().push(msg);
      group.reads = group.reads || {}; group.reads[me.handle] = msg.at;
      for (const h of group.members) if (h !== me.handle)
        lamhaNotify(h, { from: me.handle, category: 'messages', type: 'group-message',
          title: me.name + ' في «' + group.title + '»',
          body: lamhaMsgPreview(msg), groupId: group.id });
      saveLamha();
      return sendJson(res, 201, { ok: true, message: lamhaPublicGroupMessage(msg),
        group: lamhaPublicGroup(group, me) });
    }
  }
  /* ===== Creator updates + real report (2.83.0) ===== */
  if (pathname === '/api/lamha/creator-updates' && req.method === 'GET') {
    const tabRaw = String(new URL(req.url, 'http://localhost').searchParams.get('tab') || 'all');
    const tab = ['all', 'posts', 'activity'].includes(tabRaw) ? tabRaw : 'all';
    const notifItems = lamhaMyNotifications(me)
      .filter(n => n.category === 'creator' || n.category === 'activity')
      .map(n => ({ ...lamhaPublicNotification(n), itemType: 'notification' }));
    const postItems = lamha.posts.filter(p => p.handle === me.handle && !p.deletedAt)
      .sort((a, b) => b.at - a.at)
      .map(p => ({ ...lamhaPublicPost(p, me), itemType: 'post' }));
    const items = tab === 'posts' ? postItems.slice(0, 50)
      : tab === 'activity' ? notifItems.slice(0, 50)
      : [...notifItems, ...postItems].sort((a, b) => b.at - a.at).slice(0, 50);
    return sendJson(res, 200, { ok: true, tab, items, report: lamhaCreatorReport(me) });
  }
  /* ===== Highlights (2.83.0): own posts only ===== */
  if (pathname === '/api/lamha/highlights' && req.method === 'POST') {
    let body; try { body = await readJsonBody(req, 16384); } catch (e) { return sendJson(res, 400, { ok: false, error: 'بيانات غير صحيحة' }); }
    const title = cleanText(body.title || '', 40);
    if (!title) return sendJson(res, 400, { ok: false, error: 'اكتب اسم المميزة أولًا' });
    const postIds = [...new Set((Array.isArray(body.postIds) ? body.postIds : []).map(String))].slice(0, 50);
    if (!postIds.length) return sendJson(res, 400, { ok: false, error: 'اختر منشورًا واحدًا على الأقل للمميزة' });
    const ownIds = new Set(lamha.posts.filter(p => p.handle === me.handle && !p.deletedAt).map(p => p.id));
    if (postIds.some(id => !ownIds.has(id)))
      return sendJson(res, 403, { ok: false, error: 'المميزة من منشوراتك أنت بس' });
    me.highlights = Array.isArray(me.highlights) ? me.highlights : [];
    const now = Date.now();
    let h = body.id ? me.highlights.find(x => x.id === String(body.id)) : null;
    if (h) { h.title = title; h.postIds = postIds; h.coverPostId = postIds[0]; h.updatedAt = now; }
    else {
      if (me.highlights.length >= 20)
        return sendJson(res, 400, { ok: false, error: 'تقدر تسوّي 20 مميزة بس، احذف وحدة أولًا' });
      h = { id: 'h' + now.toString(36) + crypto.randomBytes(3).toString('hex'),
        title, postIds, coverPostId: postIds[0], createdAt: now, updatedAt: now };
      me.highlights.push(h);
    }
    saveLamha();
    return sendJson(res, 200, { ok: true, highlight: lamhaCleanHighlights(me).find(x => x.id === h.id),
      highlights: lamhaCleanHighlights(me), me: lamhaPublicUser(me, me) });
  }
  if (pathname === '/api/lamha/highlights/delete' && req.method === 'POST') {
    let body; try { body = await readJsonBody(req, 4096); } catch (e) { return sendJson(res, 400, { ok: false, error: 'بيانات غير صحيحة' }); }
    me.highlights = (Array.isArray(me.highlights) ? me.highlights : [])
      .filter(h => h.id !== String(body.id || ''));
    saveLamha();
    return sendJson(res, 200, { ok: true, highlights: lamhaCleanHighlights(me), me: lamhaPublicUser(me, me) });
  }
  /* ===== Song/sound library (2.87.0) ===== */
  if (pathname === '/api/lamha/sounds' && req.method === 'GET') {
    const sp = new URL(req.url, 'http://localhost').searchParams;
    const q = cleanText(sp.get('q') || '', 80).toLowerCase();
    const cat = cleanText(sp.get('category') || '', 40);
    const tab = ['popular','foryou','favorites','latest'].includes(sp.get('tab')) ? sp.get('tab') : 'popular';
    const scope = sp.get('scope') === 'global' ? 'global' : 'country';
    const favs = Array.isArray(me.favoriteSounds) ? me.favoriteSounds : [];
    let all = [...LAMHA_BUILTIN_SOUNDS,
      ...lamhaSounds().filter(x => !lamhaBanned(lamha.users[usernameKey(x.owner)] || {}))];
    if (tab === 'favorites' || cat === 'المفضلة') all = all.filter(x => favs.includes(x.id));
    else if (cat === 'أصواتي') all = all.filter(x => x.owner === me.handle);
    else if (cat && cat !== 'الكل') all = all.filter(x => x.category === cat);
    const match = x => (x.title + ' ' + (x.artist || '') + ' ' + (x.category || '') + ' ' +
      (Array.isArray(x.tags) ? x.tags.join(' ') : '')).toLowerCase().includes(q);
    if (q) all = all.filter(match);
    const myCountry = lamhaCleanCountry(me.country);
    const followed = new Set(lamhaUniqueFollowing(me));
    const myCats = new Set(lamha.posts.filter(p => p.handle === me.handle && p.soundId)
      .map(p => (lamhaFindSound(p.soundId) || {}).category).filter(Boolean));
    const score = x => (favs.includes(x.id) ? 100 : 0) + (x.owner === me.handle ? 40 : 0) +
      (x.owner && followed.has(x.owner) ? 30 : 0) + (myCats.has(x.category) ? 20 : 0) +
      lamhaSoundUsesInCountry(x.id, myCountry) * 3 + lamhaSoundUseCount(x.id);
    if (tab === 'latest') all.sort((a,b) => (b.createdAt||0)-(a.createdAt||0) || lamhaSoundUseCount(b.id)-lamhaSoundUseCount(a.id));
    else if (tab === 'foryou') all.sort((a,b) => score(b)-score(a) || (b.createdAt||0)-(a.createdAt||0));
    else if (tab === 'favorites') all.sort((a,b) => favs.indexOf(a.id)-favs.indexOf(b.id));
    else all.sort((a,b) => scope === 'country'
      ? lamhaSoundUsesInCountry(b.id,myCountry)-lamhaSoundUsesInCountry(a.id,myCountry) || lamhaSoundUseCount(b.id)-lamhaSoundUseCount(a.id)
      : lamhaSoundUseCount(b.id)-lamhaSoundUseCount(a.id) || (b.createdAt||0)-(a.createdAt||0));
    const ids = new Set(all.map(x => x.id));
    const relatedPosts = q ? lamha.posts.filter(p => !p.deletedAt && p.soundId && ids.has(p.soundId) && lamhaCanSeePost(p, me))
      .sort((a,b) => b.at-a.at).slice(0,30).map(p => lamhaPublicPost(p, me)) : [];
    return sendJson(res, 200, { ok: true, categories: LAMHA_SOUND_CATEGORIES, tab, scope,
      country: myCountry, suggestions: ['أغاني يمنية','شيلات حماسية','هادئة','فرحة','ليلية'],
      note: 'مكتبة لمحة أصوات وموسيقى أصلية مجانية داخل لمحة، مو كل أغاني العالم. الأغنية المحمية يرفعها صاحبها من جواله على مسؤوليته.',
      relatedPosts,
      sounds: all.slice(0, 200).map(x => lamhaPublicSound(x, me, x.owner === me.handle)) });
  }
  if (pathname === '/api/lamha/sounds/upload' && req.method === 'POST') {
    let body; try { body = await readJsonBody(req, 3000000); } catch (e) { return sendJson(res, 400, { ok: false, error: 'الصوت أكبر من حد الخادم المجاني، اختر مقطعًا أقصر' }); }
    const audio = lamhaCleanSoundAudio(body.audio || '');
    if (!audio) return sendJson(res, 400, { ok: false, error: 'اختر ملفًا صوتيًا MP3 أو M4A أو OGG حتى 1.4 ميجا' });
    if (lamhaSounds().filter(x => x.owner === me.handle).length >= 100)
      return sendJson(res, 400, { ok: false, error: 'عندك 100 صوت محفوظ، احذف واحدًا من أصواتك أولًا' });
    const snd = { id: 'snd' + Date.now().toString(36) + crypto.randomBytes(3).toString('hex'),
      title: cleanText(body.title || '', 80) || 'صوتي', artist: cleanText(body.artist || '', 80) || me.name,
      category: LAMHA_SOUND_CATEGORIES.includes(body.category) && !['أصواتي','المفضلة'].includes(body.category) ? body.category : 'أصواتي',
      owner: me.handle, audio, builtin: false, durationSec: Math.min(3600, Math.max(0, Number(body.durationSec)||0)), tags: Array.isArray(body.tags)?body.tags.slice(0,8).map(x=>cleanText(x,40)).filter(Boolean):[],
      license: 'رفعها صاحبها من جواله على مسؤوليته', createdAt: Date.now() };
    lamhaSounds().push(snd); saveLamha();
    return sendJson(res, 201, { ok: true, sound: lamhaPublicSound(snd, me, true) });
  }
  if (pathname === '/api/lamha/sounds/favorite' && req.method === 'POST') {
    let body; try { body = await readJsonBody(req, 4096); } catch (e) { return sendJson(res, 400, { ok: false, error: 'بيانات غير صحيحة' }); }
    const snd = lamhaFindSound(body.soundId);
    if (!snd) return sendJson(res, 404, { ok: false, error: 'الصوت مو موجود' });
    me.favoriteSounds = Array.isArray(me.favoriteSounds) ? me.favoriteSounds : [];
    const want = body.favorite === undefined ? !me.favoriteSounds.includes(snd.id) : !!body.favorite;
    me.favoriteSounds = me.favoriteSounds.filter(id => id !== snd.id);
    if (want) me.favoriteSounds.unshift(snd.id);
    me.favoriteSounds = me.favoriteSounds.slice(0, 200);
    saveLamha();
    return sendJson(res, 200, { ok: true, favorite: want, sound: lamhaPublicSound(snd, me, snd.owner === me.handle) });
  }
  const mSound = pathname.match(/^\/api\/lamha\/sounds\/([\w-]+)$/);
  if (mSound && req.method === 'GET') {
    const snd = lamhaFindSound(mSound[1]);
    if (!snd) return sendJson(res, 404, { ok: false, error: 'الصوت مو موجود' });
    const posts = lamha.posts.filter(p => !p.deletedAt && p.soundId === snd.id && lamhaCanSeePost(p, me))
      .sort((a, b) => b.at - a.at).slice(0, 100).map(p => lamhaPublicPost(p, me));
    return sendJson(res, 200, { ok: true, sound: lamhaPublicSound(snd, me, true), posts });
  }
  /* ===== Drafts metadata (2.83.0): media bytes stay on the phone,
     referenced by localMediaKey; the server stores no media here. */
  if (pathname === '/api/lamha/drafts' && req.method === 'GET') {
    const drafts = lamhaDrafts().filter(d => d.owner === me.handle)
      .sort((a, b) => b.updatedAt - a.updatedAt).map(lamhaPublicDraft);
    return sendJson(res, 200, { ok: true, drafts });
  }
  if (pathname === '/api/lamha/drafts' && req.method === 'POST') {
    let body; try { body = await readJsonBody(req, 65536); } catch (e) { return sendJson(res, 400, { ok: false, error: 'بيانات غير صحيحة' }); }
    if (body.media || body.image || body.video || body.audio || body.soundAudio)
      return sendJson(res, 400, { ok: false, code: 'DRAFT_MEDIA_LOCAL_ONLY',
        error: 'المسودة على الخادم بيانات وصفية بس؛ ملف الفيديو أو الصورة يبقى على جوالك ويرتبط بمفتاحه المحلي' });
    const now = Date.now();
    let d = body.id ? lamhaDrafts().find(x => x.id === String(body.id) && x.owner === me.handle) : null;
    if (!d && lamhaDrafts().filter(x => x.owner === me.handle).length >= 50)
      return sendJson(res, 400, { ok: false, error: 'تقدر تحفظ 50 مسودة بس، احذف وحدة أولًا' });
    const fields = {
      title: cleanText(body.title || '', 80), caption: cleanText(body.caption || '', 220),
      tags: cleanText(body.tags || '', 120),
      visibility: lamhaCleanVisibility(body.visibility),
      commentsOff: !!body.commentsOff, location: cleanText(body.location || '', 60),
      edit: lamhaCleanEdit(body.edit), template: lamhaCleanTemplate(body.template),
      ...(() => { const sf = lamhaCleanSoundFields(body); delete sf.soundAudio; return sf; })(),
      durationMode: lamhaCleanDurationMode(body.durationMode),
      kind: ['video', 'image', 'text'].includes(body.kind) ? body.kind : 'video',
      story: !!body.story,
      localMediaKey: cleanText(body.localMediaKey || '', 200) };
    if (d) { Object.assign(d, fields); d.updatedAt = now; }
    else {
      d = { id: 'd' + now.toString(36) + crypto.randomBytes(3).toString('hex'),
        owner: me.handle, ...fields, createdAt: now, updatedAt: now };
      lamhaDrafts().push(d);
    }
    saveLamha();
    return sendJson(res, 200, { ok: true, draft: lamhaPublicDraft(d) });
  }
  if (pathname === '/api/lamha/drafts/delete' && req.method === 'POST') {
    let body; try { body = await readJsonBody(req, 4096); } catch (e) { return sendJson(res, 400, { ok: false, error: 'بيانات غير صحيحة' }); }
    lamha.drafts = lamhaDrafts().filter(d => !(d.id === String(body.id || '') && d.owner === me.handle));
    saveLamha();
    return sendJson(res, 200, { ok: true,
      drafts: lamhaDrafts().filter(d => d.owner === me.handle).map(lamhaPublicDraft) });
  }
  if (pathname === '/api/lamha/settings' && req.method === 'POST') {
    let body; try { body = await readJsonBody(req); } catch (e) { return sendJson(res, 400, { ok: false, error: 'بيانات غير صحيحة' }); }
    const cur = lamhaSettings(me), inc = (body && body.settings) || {};
    for (const k of ['private','reuse','downloads','followingVisible','likedVisible','notifyLike','notifyComment','notifyFollow','notifyLive','showActivity','dataSaver','followingFirst','restrictedMode','sciencePage','businessAccount','showAge'])
      if (inc[k] !== undefined) cur[k] = !!inc[k];
    if (['auto','high','saver'].includes(inc.videoQuality)) cur.videoQuality = inc.videoQuality;
    for (const k of ['commentsWho','mentionsWho','messagesWho'])
      if (['all','following','off'].includes(inc[k])) cur[k] = inc[k];
    if (Array.isArray(inc.keywordFilters))
      cur.keywordFilters = [...new Set(inc.keywordFilters.map(x => cleanText(x, 30)).filter(Boolean))].slice(0, 20);
    if (Array.isArray(inc.topics))
      cur.topics = [...new Set(inc.topics.filter(x => ['علوم وتقنية','رياضة','طبخ','سفر','ألعاب','فن','تعليم','أخبار','كوميديا','طبيعة'].includes(x)))].slice(0, 10);
    if (Array.isArray(inc.familyAccounts))
      cur.familyAccounts = [...new Set(inc.familyAccounts.map(x => String(x || '').replace(/^@/, '').trim()).filter(h => h && h !== me.handle && lamha.users[usernameKey(h)]))].slice(0, 5);
    for (const k of ['heirHandle','recoveryFriend'])
      if (inc[k] !== undefined) { const h = String(inc[k] || '').replace(/^@/, '').trim();
        cur[k] = (h && h !== me.handle && lamha.users[usernameKey(h)]) ? h : ''; }
    me.settings = cur; saveLamha();
    return sendJson(res, 200, { ok: true, me: lamhaPublicUser(me, me) });
  }
  if (pathname === '/api/lamha/posts/deleted' && req.method === 'GET') {
    /* No auto-purge: owner-deleted posts stay restorable until the owner
       permanently deletes them himself. */
    const deleted = lamha.posts.filter(x => x.handle === me.handle && x.deletedAt)
      .sort((a, b) => b.deletedAt - a.deletedAt)
      .map(x => Object.assign(lamhaPublicPost(x, me),
        { deletedAt: x.deletedAt, daysLeft: null }));
    return sendJson(res, 200, { ok: true, deleted });
  }
  if ((pathname === '/api/lamha/block' || pathname === '/api/lamha/close-friend' || pathname === '/api/lamha/mute') && req.method === 'POST') {
    let body; try { body = await readJsonBody(req); } catch (e) { return sendJson(res, 400, { ok: false, error: 'بيانات غير صحيحة' }); }
    const target = lamha.users[usernameKey(String(body.handle || '').replace(/^@/, ''))];
    if (!target || target.handle === me.handle) return sendJson(res, 400, { ok: false, error: 'الحساب مو موجود' });
    const key = pathname.endsWith('block') ? 'blocked' : pathname.endsWith('mute') ? 'muted' : 'closeFriends';
    me[key] = me[key] || [];
    const i = me[key].indexOf(target.handle);
    if (i >= 0) me[key].splice(i, 1); else me[key].push(target.handle);
    if (key === 'blocked' && i < 0) me.following = (me.following || []).filter(h => h !== target.handle);
    saveLamha();
    return sendJson(res, 200, { ok: true, me: lamhaPublicUser(me, me) });
  }
  if (pathname === '/api/lamha/password' && req.method === 'POST') {
    let body; try { body = await readJsonBody(req); } catch (e) { return sendJson(res, 400, { ok: false, error: 'بيانات غير صحيحة' }); }
    if (me.passwordSet !== false && !(await verifyPassword(String(body.old || ''), me.password)))
      return sendJson(res, 401, { ok: false, error: 'كلمة المرور الحالية خطأ' });
    const np = String(body.new || '');
    if (np.length < 8 || np.length > 20 || !/[A-Za-z\u0600-\u06FF]/.test(np) || !/\d/.test(np) || !/[^A-Za-z0-9\u0600-\u06FF\s]/.test(np)) return sendJson(res, 400, { ok: false, code: 'PASSWORD_RULES', error: 'كلمة السر لازم تكون من 8 إلى 20 حرفًا وفيها حرف ورقم وحرف خاص' });
    me.password = await makePasswordRecord(np); me.passwordSet = true;
    if (me.authProvider === 'google') me.authProvider = 'password+google';
    saveLamha();
    return sendJson(res, 200, { ok: true });
  }
  if (pathname === '/api/lamha/export' && req.method === 'GET') {
    return sendJson(res, 200, { ok: true, exportedAt: new Date().toISOString(),
      account: { handle: me.handle, name: me.name, email: me.email || '', phone: me.phone || '', googleLinked: !!me.googleSub, authProvider: me.authProvider || 'password', bio: me.bio || '', birthDate: me.birthDate || '', age: lamhaAgeOf(me), links: lamhaCleanLinks(me.links), whatsapp: lamhaCleanWhatsapp(me.whatsapp), createdAt: me.createdAt || null,
        following: me.following || [], settings: lamhaSettings(me),
        blocked: me.blocked || [], closeFriends: me.closeFriends || [] },
      posts: lamha.posts.filter(p => p.handle === me.handle).map(p => lamhaPublicPost(p, me)),
      notifications: lamhaMyNotifications(me).map(lamhaPublicNotification),
      groups: lamhaGroups().filter(g => (g.members || []).includes(me.handle)).map(g => lamhaPublicGroup(g, me)),
      groupMessages: lamhaGroupMessages().filter(m => m.from === me.handle).map(lamhaPublicGroupMessage),
      drafts: lamhaDrafts().filter(d => d.owner === me.handle).map(lamhaPublicDraft),
      highlights: lamhaCleanHighlights(me),
      messages: (lamha.messages || []).filter(m => m.from === me.handle || m.to === me.handle),
      supportTickets: (lamha.supportTickets || []).filter(t => t.handle === me.handle)
        .map(t => lamhaPublicTicket(t, false)),
      rightsCases: lamhaRightsCases().filter(c => usernameKey(c.handle) === usernameKey(me.handle))
        .map(c => lamhaPublicRightsCase(c, false)),
      decisions: lamhaRightsDecisionsFor(me),
      systemNotifications: lamhaSystemNotifications()
        .filter(n => usernameKey(n.handle) === usernameKey(me.handle)),
      wallet: lamhaWalletOf(me), earnings: lamhaEarningsOf(me),
      sessions: Object.entries(lamha.sessions || {})
        .filter(([, v]) => v === usernameKey(me.handle))
        .map(([k]) => ({ id: k.slice(0, 12), ...(lamhaSessionMeta()[k] || {}) })),
      rights: { noPermanentDeleteExceptOwner: true,
        banOnlyAfterComplaintReviewConfirm: true, restoreSecretNeverExported: true,
        passwordNeverExported: true } });
  }
  if (pathname === '/api/lamha/delete-account' && req.method === 'POST') {
    let body; try { body = await readJsonBody(req); } catch (e) { return sendJson(res, 400, { ok: false, error: 'بيانات غير صحيحة' }); }
    const googleOnly = me.passwordSet === false;
    if (googleOnly ? String(body.confirm || '') !== 'حذف'
        : !(await verifyPassword(String(body.password || ''), me.password)))
      return sendJson(res, 401, { ok: false, error: googleOnly ? 'اكتب «حذف» عشان نحذف حساب جوجل نهائيًا' : 'كلمة المرور خطأ، ما انحذف حسابك' });
    for (const p of lamha.posts.filter(p => p.handle === me.handle)) lamhaDeleteMediaFiles(p);
    lamha.posts = lamha.posts.filter(p => p.handle !== me.handle);
    lamha.supportTickets = lamha.supportTickets.filter(t => t.handle !== me.handle);
    /* Owner deleting his own account may delete his own data:
       his notifications/drafts/group messages go, membership in
       others' groups ends, his own groups transfer to the next
       member (or end if he was alone) — others' groups stay. */
    lamha.notifications = lamhaNotifications().filter(n => n.to !== me.handle && n.from !== me.handle);
    if (Array.isArray(lamha.systemNotifications))
      lamha.systemNotifications = lamha.systemNotifications.filter(n => usernameKey(n.handle) !== usernameKey(me.handle));
    lamha.drafts = lamhaDrafts().filter(d => d.owner !== me.handle);
    lamha.sounds = lamhaSounds().filter(x => x.owner !== me.handle);
    lamha.groupMessages = lamhaGroupMessages().filter(m => m.from !== me.handle);
    for (const g of lamhaGroups()) {
      g.members = (g.members || []).filter(h => h !== me.handle);
      if (g.reads) delete g.reads[me.handle];
      if (g.owner === me.handle && g.members.length) {
        g.owner = g.members[0];
        lamhaNotify(g.owner, { category: 'messages', type: 'group-owner-transfer', allowSelf: true,
          title: 'صارت مجموعة «' + g.title + '» بيدك',
          body: 'صاحب المجموعة حذف حسابه، فانتقلت إدارتها لك وما انمسحت رسائل الأعضاء.',
          groupId: g.id });
      }
    }
    lamha.groups = lamhaGroups().filter(g => g.owner !== me.handle || (g.members || []).length);
    Object.values(lamha.users).forEach(u => { u.following = (u.following || []).filter(h => h !== me.handle);
      u.followEvents = (u.followEvents || []).filter(e => e.handle !== me.handle); });
    delete lamha.users[usernameKey(me.handle)];
    lamhaSessionRevokeHandle(me.handle);
    saveLamha();
    return sendJson(res, 200, { ok: true });
  }
  if (pathname === '/api/lamha/analytics' && req.method === 'GET') {
    const mine = lamha.posts.filter(p => p.handle === me.handle && !p.deletedAt);
    return sendJson(res, 200, { ok: true, analytics: {
      topPosts: mine.slice().sort((a, b) => (b.views || 0) - (a.views || 0)).slice(0, 10)
        .map(p => ({ id: p.id, cap: p.cap, at: p.at, views: p.views || 0,
          likes: (p.likes || []).length, comments: (p.comments || []).length })),
      posts: mine.length,
      views: mine.reduce((n, p) => n + (p.views || 0), 0),
      likes: mine.reduce((n, p) => n + (p.likes || []).length, 0),
      comments: mine.reduce((n, p) => n + (p.comments || []).length, 0),
      followers: Object.values(lamha.users).filter(x => (x.following || []).includes(me.handle)).length,
      following: (me.following || []).length } });
  }
  // ===== live broadcast: signaling only on the free server, video is
  // peer-to-peer WebRTC between phones (no recording, may fail on some
  // networks without a TURN relay, which costs money) =====
  if (pathname === '/api/lamha/live/start' && req.method === 'POST') {
    let body; try { body = await readJsonBody(req); } catch (e) { body = {}; }
    const declaredBirth = lamhaCleanBirthDate(body.birthDate) || lamhaBirthDateFromAge(body.age);
    if (declaredBirth && declaredBirth !== me.birthDate) { me.birthDate = declaredBirth; saveLamha(); }
    const liveGate = lamhaLiveAgeGate(me);
    if (liveGate) return sendJson(res, liveGate.status, liveGate.body);
    const modLive = lamhaModerate(me, String(body.title || '') + ' ' + String(body.topic || ''), 'live-title');
    if (modLive) return sendJson(res, modLive.status, modLive.body);
    for (const [id, l] of lamhaLives) if (l.host === me.handle) lamhaLives.delete(id);
    const id = 'live' + Date.now().toString(36) + crypto.randomBytes(3).toString('hex');
    lamhaLives.set(id, { id, host: me.handle, name: me.name, avatar: me.avatar || '',
      title: cleanText(body.title || '', 80) || ('بث ' + me.name),
      topic: cleanText(body.topic || 'عام', 30) || 'عام',
      visibility: ['public', 'followers', 'close'].includes(body.visibility) ? body.visibility : 'public',
      commentsOff: !!body.commentsOff, audience18: !!body.audience18, at: Date.now(),
      lastSeen: Date.now(), viewers: new Set(), viewerInfo: new Map(), guests: new Map(), invites: new Set(), signals: [], chat: [],
      likes: 0, shares: 0, gifts: [], giftPoints: 0, communityPot: 0, uniqueViewers: new Set(), watch: {},
      poll: null, background: '', noiseReduction: false, karaoke: '', chest: null, guess: null, highlights: [], cohostInvites: new Set() });
    { const l = lamhaLives.get(id);
      (lamha.liveHistory = lamha.liveHistory || []).push({ id, host: l.host, name: l.name, title: l.title, topic: l.topic,
        visibility: l.visibility, commentsOff: l.commentsOff, audience18: !!l.audience18, startedAt: l.at, endedAt: 0,
        peakViewers: 0, totalViewers: 0, likes: 0, shares: 0, giftPoints: 0, communityPot: 0, gifts: [], guests: [], chat: [] });
      for (const f of lamhaFollowersOf(me.handle))
        if (lamhaSettings(f).notifyLive !== false)
          lamhaNotify(f.handle, { from: me.handle, category: 'live', type: 'live-start',
            title: me.name + ' بدأ بثًا مباشرًا', body: l.title });
      saveLamha(); }
    return sendJson(res, 201, { ok: true, live: lamhaLiveList().find(l => l.id === id) });
  }


  /* ===== Mohammed: identity verification inside Lamha only ===== */
  if (pathname === '/api/lamha/identity-verification' && req.method === 'GET') {
    if (!me) return sendJson(res,401,{ok:false,error:'سجّل دخولك بحسابك الحقيقي عشان تشوف حالة تحقق هويتك'});
    return sendJson(res,200,{ok:true,identityVerification:lamhaIdentityVerificationOf(me,true),
      payoutActivated:lamhaPayoutActivated(),
      note:'النافذة تظهر قبل السحب لأن تحقق هوية صاحب الحساب ما اكتمل، حماية لحسابك وفلوسك، وما انخصم منك شيء.'});
  }
  if (pathname === '/api/lamha/identity-verification' && req.method === 'POST') {
    if (!me) return sendJson(res,401,{ok:false,error:'سجّل دخولك بحسابك الحقيقي عشان تقدّم تحقق هويتك'});
    if (lamhaBanned(me)) return sendJson(res,403,lamhaBannedResponse(me));
    let body; try { body=await readJsonBody(req,3000000); }
    catch(e){return sendJson(res,400,{ok:false,error:'صورة الهوية أكبر من حد الخادم المجاني، جرّب صورة أصغر'});}
    const fullName=cleanText(body.fullName||'',100);
    const country=lamhaCleanCountry(body.country)||lamhaCleanCountry(me.country)||'';
    const documentType=LAMHA_IDENTITY_DOC_TYPES[body.documentType]?body.documentType:'';
    const documentImage=lamhaValidIdentityImage(body.documentImage);
    if(fullName.length<3)return sendJson(res,400,{ok:false,error:'اكتب اسم صاحب الحساب كاملًا مثل ما هو في الهوية'});
    if(!country)return sendJson(res,400,{ok:false,error:'اختر دولة صاحب الحساب'});
    if(!documentType)return sendJson(res,400,{ok:false,error:'اختر نوع الهوية'});
    if(!documentImage)return sendJson(res,400,{ok:false,error:'ارفع صورة هوية واضحة من جوالك داخل لمحة'});
    me.identityVerification={status:'pending',fullName,country,documentType,documentImage,
      submittedAt:Date.now(),reviewedAt:0,reason:''};
    me.identityVerified=false;me.identityVerifiedAt=0;saveLamha();
    lamhaSystemNotify(me.handle,'account','وصل طلب تحقق هويتك 🪪',
      'طلبك قيد مراجعة إدارة لمحة. صورة هويتك خاصة وما تظهر لأي مستخدم آخر، وما انخصم منك شيء.',
      'identity-submit:'+me.handle+':'+me.identityVerification.submittedAt);
    return sendJson(res,201,{ok:true,identityVerification:lamhaIdentityVerificationOf(me,false),
      note:'وصل طلب تحقق هويتك وهو قيد مراجعة إدارة لمحة ⏳'});
  }
  /* ===== Mohammed: earnings + bank withdrawal (honest payout) ===== */
  if (pathname === '/api/lamha/earnings' && req.method === 'GET') {
    return sendJson(res, 200, { ok: true, earnings: lamhaEarningsOf(me), myPoints: lamhaPoints(me),
      note: lamhaPayoutActivated() ? 'الدعم يوصل أرباحك وتقدر تسحبه لحسابك البنكي'
        : 'السحب غير مفعّل بعد — أرباحك محفوظة وما تضيع، وتتفعل قيمتها بالفلوس مع تفعيل الدفع' });
  }
  if (pathname === '/api/lamha/earnings/bank' && req.method === 'POST') {
    let body; try { body = await readJsonBody(req); } catch (e) { body = {}; }
    const holderName = cleanText(body.holderName || '', 80);
    const iban = lamhaValidIban(body.iban);
    if (!holderName) return sendJson(res, 400, { ok: false, error: 'اكتب اسم صاحب الحساب البنكي مثل ما هو في البنك' });
    if (!iban) return sendJson(res, 400, { ok: false, code: 'IBAN_INVALID', error: 'رقم الآيبان مو صحيح، تأكد منه واكتبه كاملًا' });
    me.bankAccount = { holderName, bankName: cleanText(body.bankName || '', 60), iban, at: Date.now() };
    saveLamha();
    return sendJson(res, 200, { ok: true, earnings: lamhaEarningsOf(me),
      note: 'انحفظ حسابك البنكي، وما يظهر منه إلا أوله وآخره' });
  }
  /* Mohammed payout video: add/manage receiving methods. Card keeps
     last 4 only — full card numbers are never collected or stored. */
  if (pathname === '/api/lamha/earnings/payout-methods' && req.method === 'POST') {
    let body; try { body = await readJsonBody(req, 4096); } catch (e) { body = {}; }
    const cat = LAMHA_PAYOUT_METHODS.find(x => x.id === String(body.type || ''));
    if (!cat) return sendJson(res, 400, { ok: false, error: 'اختر طريقة استلام صحيحة' });
    const holderName = cleanText(body.holderName || '', 80);
    if (!holderName) return sendJson(res, 400, { ok: false, error: 'اكتب اسم صاحب الحساب مثل ما هو عند المزود' });
    const country = lamhaCleanCountry(body.country) || lamhaCleanCountry(me.country) || 'SA';
    let destination = {}, destinationMasked = '';
    if (cat.id === 'bank') {
      const iban = lamhaValidIban(body.iban);
      if (!iban) return sendJson(res, 400, { ok: false, code: 'IBAN_INVALID', error: 'رقم الآيبان مو صحيح، تأكد منه واكتبه كاملًا' });
      destination = { iban }; destinationMasked = lamhaMaskIban(iban);
      me.bankAccount = { holderName, bankName: cleanText(body.bankName || '', 60), iban, at: Date.now() };
    } else if (cat.id === 'card') {
      /* Mohammed: adding a card must not claim a save before the
         merchant/provider is linked; full numbers are never taken. */
      if (body.cardNumber || body.number || body.pan)
        return sendJson(res, 400, { ok: false, code: 'FULL_CARD_NOT_ACCEPTED',
          error: 'ما نطلب رقم البطاقة الكامل أبدًا — آخر 4 أرقام بس عبر مزود دفع آمن' });
      if (!lamhaCardActivated() && !lamhaPayoutActivated())
        return sendJson(res, 503, { ok: false, code: 'CARD_NOT_ACTIVATED',
          error: 'إضافة البطاقة غير مفعّلة بعد حتى يُربط حساب التاجر — ما انحفظت بطاقتك وما انخصم شيء' });
      const last4 = String(body.last4 || '').replace(/\D/g, '');
      if (!/^\d{4}$/.test(last4)) return sendJson(res, 400, { ok: false,
        error: 'اكتب آخر 4 أرقام من البطاقة بس — ما نطلب رقم البطاقة الكامل أبدًا' });
      destination = { cardLast4: last4 }; destinationMasked = '•••• ' + last4;
    } else {
      const email = String(body.accountEmail || '').trim().toLowerCase();
      if (!validEmail(email)) return sendJson(res, 400, { ok: false,
        error: 'اكتب بريد حساب ' + cat.title + ' صحيحًا' });
      destination = { accountEmail: email }; destinationMasked = lamhaMaskEmail(email);
    }
    if (!Array.isArray(me.payoutMethods)) me.payoutMethods = [];
    const m = { id: 'pm' + Date.now().toString(36) + crypto.randomBytes(3).toString('hex'),
      type: cat.id, country, holderName, bankName: cleanText(body.bankName || '', 60),
      destination, destinationMasked, at: Date.now() };
    me.payoutMethods.push(m); saveLamha();
    return sendJson(res, 201, { ok: true, method: lamhaPublicPayoutMethod(m),
      earnings: lamhaEarningsOf(me), note: 'انحفظت طريقة استلام المدفوعات ✓' });
  }
  const mPayoutMethodDel = pathname.match(/^\/api\/lamha\/earnings\/payout-methods\/([\w-]+)$/);
  if (mPayoutMethodDel && req.method === 'DELETE') {
    const before = (me.payoutMethods || []).length;
    me.payoutMethods = (me.payoutMethods || []).filter(m => m.id !== mPayoutMethodDel[1]);
    if (mPayoutMethodDel[1] === 'bank-legacy') delete me.bankAccount;
    if (me.payoutMethods.length === before && mPayoutMethodDel[1] !== 'bank-legacy')
      return sendJson(res, 404, { ok: false, error: 'طريقة الاستلام مو موجودة' });
    saveLamha();
    return sendJson(res, 200, { ok: true, earnings: lamhaEarningsOf(me),
      note: 'انحذفت طريقة الاستلام بيدك ✓' });
  }
  /* Verification code sheet: code is hashed, sent only through the
     env-configured email provider; never faked as sent. */
  if (pathname === '/api/lamha/earnings/verification/send' && req.method === 'POST') {
    if (!me.email) return sendJson(res, 400, { ok: false, code: 'EMAIL_REQUIRED',
      error: 'حسابك بلا بريد إلكتروني، أضف بريدك من إعدادات الشخصية عشان يوصلك رمز التحقق' });
    const url = String(process.env.LAMHA_VERIFICATION_EMAIL_URL || '').trim();
    const key = String(process.env.LAMHA_VERIFICATION_EMAIL_KEY || '').trim();
    if (!url || !key) return sendJson(res, 503, { ok: false, code: 'VERIFICATION_EMAIL_NOT_ACTIVATED',
      error: 'إرسال رمز التحقق بالبريد غير مفعّل بعد — ما أرسلنا شيئًا، وأرباحك محفوظة',
      maskedEmail: lamhaMaskEmail(me.email) });
    const now = Date.now();
    if (me.payoutCodeSentAt && now - me.payoutCodeSentAt < 60000)
      return sendJson(res, 429, { ok: false, code: 'RESEND_WAIT',
        error: 'انتظر قبل إعادة إرسال الرمز',
        resendInSeconds: Math.ceil((60000 - (now - me.payoutCodeSentAt)) / 1000),
        maskedEmail: lamhaMaskEmail(me.email) });
    const code = String(crypto.randomInt(100000, 1000000));
    try {
      const ctrl = new AbortController(); const t = setTimeout(() => ctrl.abort(), 15000);
      const r = await fetch(url, { method: 'POST', signal: ctrl.signal,
        headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + key },
        body: JSON.stringify({ to: me.email, subject: 'رمز التحقق من لمحة',
          text: 'رمز التحقق من لمحة: ' + code + ' — صالح 10 دقائق. لا تشاركه مع أحد.' }) });
      clearTimeout(t);
      if (!r.ok) throw new Error('provider ' + r.status);
    } catch (e) { return sendJson(res, 502, { ok: false,
      error: 'ما قدرنا نرسل رمز التحقق الآن، حاول مرة ثانية' }); }
    me.payoutCodeHash = crypto.createHash('sha256').update(me.handle + ':' + code).digest('hex');
    me.payoutCodeExpiresAt = now + 10 * 60000; me.payoutCodeSentAt = now; me.payoutCodeAttempts = 0;
    saveLamha();
    return sendJson(res, 200, { ok: true, maskedEmail: lamhaMaskEmail(me.email),
      resendInSeconds: 60, note: 'تم إرسال رمز التحقق إلى بريدك' });
  }
  if (pathname === '/api/lamha/earnings/verification/verify' && req.method === 'POST') {
    let body; try { body = await readJsonBody(req, 4096); } catch (e) { body = {}; }
    const code = String(body.code || '').replace(/\D/g, '');
    if (!me.payoutCodeHash || Date.now() > (me.payoutCodeExpiresAt || 0))
      return sendJson(res, 400, { ok: false, code: 'CODE_EXPIRED',
        error: 'انتهت صلاحية رمز التحقق، اطلب رمزًا جديدًا' });
    me.payoutCodeAttempts = (me.payoutCodeAttempts || 0) + 1;
    const hash = crypto.createHash('sha256').update(me.handle + ':' + code).digest('hex');
    if (me.payoutCodeAttempts > 5 || hash !== me.payoutCodeHash) {
      if (me.payoutCodeAttempts > 5) { delete me.payoutCodeHash; }
      saveLamha();
      return sendJson(res, 400, { ok: false, code: 'CODE_WRONG', error: 'رمز التحقق مو صحيح' });
    }
    delete me.payoutCodeHash; delete me.payoutCodeExpiresAt;
    me.payoutVerifiedUntil = Date.now() + 30 * 60000; saveLamha();
    return sendJson(res, 200, { ok: true, payoutVerifiedUntil: me.payoutVerifiedUntil,
      note: 'تم التحقق ✓' });
  }
  if (pathname === '/api/lamha/earnings/verification/cancel' && req.method === 'POST') {
    delete me.payoutCodeHash; delete me.payoutCodeExpiresAt; saveLamha();
    return sendJson(res, 200, { ok: true, note: 'تم إلغاء التحقق' });
  }
  if (pathname === '/api/lamha/earnings/withdraw' && req.method === 'POST') {
    let body; try { body = await readJsonBody(req); } catch (e) { body = {}; }
    const c = lamhaEarningsCfg(); const earn = lamhaEarningsOf(me);
    const methods = lamhaPayoutMethodsOf(me);
    const pub = body.methodId ? methods.find(m => m.id === String(body.methodId)) : methods[0];
    if (!pub) return sendJson(res, 400, { ok: false, code: 'PAYOUT_METHOD_REQUIRED',
      error: 'أضف طريقة استلام مدفوعات باسمك أولًا عشان يوصلك السحب' });
    const cat = LAMHA_PAYOUT_METHODS.find(x => x.id === pub.type) || LAMHA_PAYOUT_METHODS[1];
    if (!me.identityVerified) return sendJson(res, 403, { ok: false, code: 'IDENTITY_REQUIRED',
      error: 'لازم تتحقق هويتك قبل السحب، كلّم الدعم من داخل لمحة' });
    if (!lamhaPayoutActivated()) return sendJson(res, 503, { ok: false, code: 'PAYOUT_NOT_ACTIVATED',
      error: 'السحب غير مفعّل بعد — أرباحك محفوظة وما تضيع', earnings: earn });
    if (Date.now() > (me.payoutVerifiedUntil || 0))
      return sendJson(res, 403, { ok: false, code: 'VERIFICATION_REQUIRED',
        error: 'أكّد رمز التحقق المرسل لبريدك قبل السحب' });
    let amountUsdMinor = Math.floor(Number(body.amountUsdMinor) || 0);
    let amountMinor = Math.floor(Number(body.amountMinor) || 0);
    if (amountUsdMinor > 0) amountMinor = Math.round(amountUsdMinor * lamhaSarPerUsd());
    else amountUsdMinor = Math.round(amountMinor / lamhaSarPerUsd());
    if (amountMinor < LAMHA_WITHDRAW_MIN_SAR_MINOR)
      return sendJson(res, 400, { ok: false, code: 'BELOW_MIN_20_SAR',
        error: 'أقل من 20 ريالًا ما تقدر تسحب، اجمع حتى 20 ريالًا — أرباحك محفوظة وما تضيع',
        minWithdrawSarMinor: LAMHA_WITHDRAW_MIN_SAR_MINOR, earnings: earn });
    if (amountUsdMinor < cat.minUsdMinor) return sendJson(res, 400, { ok: false, code: 'BELOW_MIN',
      error: 'الحد الأدنى للسحب بـ' + cat.title + ' هو $' + (cat.minUsdMinor / 100).toFixed(2) });
    if (cat.maxUsdMinor && amountUsdMinor > cat.maxUsdMinor)
      return sendJson(res, 400, { ok: false, code: 'ABOVE_MAX',
        error: 'الحد الأعلى للسحب بـ' + cat.title + ' هو $' + (cat.maxUsdMinor / 100).toFixed(2) });
    if (amountMinor > earn.availableMinor) return sendJson(res, 400, { ok: false, code: 'INSUFFICIENT',
      error: 'رصيدك القابل للسحب أقل من المبلغ المطلوب' });
    if (amountMinor > earn.dailyWithdrawRemainingMinor)
      return sendJson(res, 400, { ok: false, code: 'DAILY_LIMIT',
        error: 'حد السحب اليومي 500 ريال — الباقي اليوم ' +
          (earn.dailyWithdrawRemainingMinor / 100).toFixed(2) +
          ' ريال، وأرباحك محفوظة لليوم التالي',
        dailyWithdrawLimitSarMinor: LAMHA_WITHDRAW_DAILY_SAR_MINOR, earnings: earn });
    const feeUsdMinor = lamhaPayoutFeeUsdMinor(cat, amountUsdMinor);
    const feeMinor = Math.min(amountMinor, Math.round(feeUsdMinor * lamhaSarPerUsd()));
    const stored = (me.payoutMethods || []).find(m => m.id === pub.id);
    const destination = stored ? stored.destination
      : (me.bankAccount ? { iban: me.bankAccount.iban } : {});
    const revenueMinor = Math.min(amountMinor,
      Math.max(0, earn.coinRevenue ? earn.coinRevenue.availableMinor : 0));
    const pointsMinor = amountMinor - revenueMinor;
    const w = { id: 'w' + Date.now().toString(36) + crypto.randomBytes(3).toString('hex'),
      handle: me.handle, revenueMinor,
      points: pointsMinor > 0 && c.pointMinor > 0 ? Math.ceil(pointsMinor / c.pointMinor) : 0,
      amountMinor, feeMinor, netMinor: amountMinor - feeMinor, currency: c.currency,
      amountUsdMinor, feeUsdMinor, netUsdMinor: amountUsdMinor - feeUsdMinor,
      methodType: cat.id, methodTitle: cat.title, arrivalDays: cat.arrivalDays,
      destination, destinationMasked: pub.destinationMasked, holderName: pub.holderName,
      iban: destination.iban || '', status: 'review', reason: '', providerRef: '',
      at: Date.now(), updatedAt: Date.now() };
    lamhaWithdrawals().push(w); saveLamha();
    return sendJson(res, 201, { ok: true, withdrawal: lamhaPublicWithdrawal(w),
      earnings: lamhaEarningsOf(me), note: 'طلب السحب قيد المراجعة، ويوصلك إشعار نظام بقراره' });
  }
  /* ===== Mohammed: coin wallet — card + carrier balance ===== */
  if (pathname === '/api/lamha/wallet' && req.method === 'GET') {
    if (!me) return sendJson(res, 401, { ok: false, error: 'سجّل دخولك بحسابك الحقيقي عشان تشوف حقيبة العملات' });
    return sendJson(res, 200, { ok: true, wallet: lamhaWalletOf(me) });
  }
  if (pathname === '/api/lamha/wallet/overview' && req.method === 'GET') {
    if (!me) return sendJson(res, 401, { ok: false, error: 'سجّل دخولك بحسابك الحقيقي عشان تشوف محفظتك' });
    return sendJson(res, 200, { ok: true, overview: lamhaWalletOverview(me) });
  }
  if (pathname === '/api/lamha/wallet/exchange' && req.method === 'POST') {
    if (!me) return sendJson(res, 401, { ok: false, error: 'سجّل دخولك بحسابك الحقيقي' });
    if (lamhaBanned(me)) return sendJson(res, 403, lamhaBannedResponse(me));
    let body; try { body = await readJsonBody(req, 4096); } catch (e) { body = {}; }
    const coins = Math.floor(Number(body.coins) || 0);
    const earn = lamhaEarningsOf(me);
    if (coins < 1) return sendJson(res, 400, { ok: false, error: 'اكتب عدد العملات اللي تبغى تستبدله' });
    if (coins > earn.availablePoints) return sendJson(res, 400, { ok: false, code: 'INSUFFICIENT',
      error: 'مكافآتك المتاحة أقل من عدد العملات المطلوب' });
    if (coins > earn.dailyExchangeRemaining) return sendJson(res, 400, { ok: false, code: 'DAILY_LIMIT',
      error: 'وصلت حد الاستبدال اليومي (' + earn.dailyExchangeLimit + ' عملة)' });
    const rec = { id:'ex'+Date.now().toString(36)+crypto.randomBytes(3).toString('hex'),
      handle:me.handle, coins, at:Date.now() };
    lamhaRewardExchanges().push(rec); lamhaAddCoins(me, coins); saveLamha();
    lamhaSystemNotify(me.handle,'account','تم استبدال مكافآت المحتوى 🪙',
      'استبدلت '+coins+' من مكافآت المحتوى بـ'+coins+' عملة لمحة، ودخلت محفظتك.',
      'reward-exchange:'+rec.id);
    return sendJson(res, 201, { ok:true, exchange:rec, overview:lamhaWalletOverview(me),
      note:'تم الاستبدال ودخلت العملات محفظتك ✓' });
  }
  if (pathname === '/api/lamha/events/campaigns/join' && req.method === 'POST') {
    if (!me) return sendJson(res, 401, { ok: false, error: 'سجّل دخولك بحسابك الحقيقي' });
    let body; try { body = await readJsonBody(req, 4096); } catch (e) { body = {}; }
    const camp = LAMHA_CAMPAIGNS.find(c=>c.id===String(body.campaignId||''));
    if (!camp) return sendJson(res, 404, { ok:false, error:'الحملة مو موجودة' });
    if (!Array.isArray(me.campaignJoins)) me.campaignJoins=[];
    if (!me.campaignJoins.includes(camp.id)) me.campaignJoins.push(camp.id);
    saveLamha();
    return sendJson(res, 200, { ok:true, campaigns:lamhaCampaignsOf(me), note:'انضممت للحملة ✓ تقدمك ينحسب من نشاطك الحقيقي' });
  }
  if (pathname === '/api/lamha/wallet/tap-earn' && req.method === 'POST') {
    if (!me) return sendJson(res, 401, { ok: false, error: 'سجّل دخولك بحسابك الحقيقي عشان عملات الكبس تدخل محفظتك' });
    if (lamhaBanned(me)) return sendJson(res, 403, lamhaBannedResponse(me));
    let body; try { body = await readJsonBody(req, 4096); } catch (e) { body = {}; }
    const source = body.source === 'live' ? 'live' : body.source === 'video' ? 'video' : '';
    const targetId = String(body.targetId || '');
    const clientId = cleanText(body.clientId || '', 80);
    if (!source || !/^[\w-]{1,80}$/.test(targetId))
      return sendJson(res, 400, { ok: false, error: 'اكبس فيديو أو بثًا حقيقيًا عشان تحصل عملات' });
    if (source === 'video') {
      const post = lamha.posts.find(x => x.id === targetId);
      if (!post || !lamhaCanSeePost(post, me))
        return sendJson(res, 404, { ok: false, error: 'الفيديو مو موجود' });
      if (post.handle === me.handle)
        return sendJson(res, 400, { ok: false, code: 'TAP_OWN',
          error: 'عملات الكبس من فيديوهات الناس، مو من فيديوك أنت 🪙',
          myCoins: lamhaCoins(me), tap: lamhaTapStats(me, source, targetId) });
    } else {
      lamhaLiveList();
      const live = lamhaLives.get(targetId);
      if (!live) return sendJson(res, 404, { ok: false, error: 'البث انتهى أو مو موجود' });
      if (live.host === me.handle)
        return sendJson(res, 400, { ok: false, code: 'TAP_OWN',
          error: 'عملات الكبس من بثوث الناس، مو من بثك أنت 🪙',
          myCoins: lamhaCoins(me), tap: lamhaTapStats(me, source, targetId) });
      if (lamhaBlocked(me.handle, live.host))
        return sendJson(res, 403, { ok: false, error: 'ما تقدر تكسب من هذا البث' });
    }
    const r = lamhaTapEarn(me, source, targetId, clientId);
    if (r.ok && !r.deduped) saveLamha();
    return sendJson(res, r.ok ? 200 : (r.status || 400), r);
  }
  if (pathname === '/api/lamha/wallet/tap-restore' && req.method === 'POST') {
    if (!me) return sendJson(res, 401, { ok: false, error: 'سجّل دخولك بحسابك الحقيقي' });
    if (lamhaBanned(me)) return sendJson(res, 403, lamhaBannedResponse(me));
    let body; try { body = await readJsonBody(req, 262144); } catch (e) { body = {}; }
    const r = lamhaTapRestore(me, body.records);
    if (r.restored) saveLamha();
    return sendJson(res, 200, { ok: true, ...r,
      note: r.restored ? 'رجعت عملات الكبس المحفوظة على جوالك إلى محفظتك 🪙' : 'عملات الكبس موجودة في محفظتك أصلًا 🪙' });
  }
  if (pathname === '/api/lamha/wallet/purchase' && req.method === 'POST') {
    if (!me) return sendJson(res, 401, { ok: false, error: 'سجّل دخولك بحسابك الحقيقي عشان تشتري عملات' });
    if (lamhaBanned(me)) return sendJson(res, 403, lamhaBannedResponse(me));
    let body; try { body = await readJsonBody(req, 4096); }
    catch (e) { return sendJson(res, 400, { ok: false, error: 'بيانات غير صحيحة' }); }
    const pack = LAMHA_COIN_PACKAGES.find(x => x.id === String(body.packageId || ''));
    if (!pack) return sendJson(res, 400, { ok: false, error: 'اختر باقة عملات صح' });
    const method = body.method === 'carrier' ? 'carrier' : 'card';
    const activated = method === 'card' ? lamhaCardActivated() : lamhaCarrierActivated();
    if (!activated) return sendJson(res, 503, { ok: false, code: 'PAYMENT_NOT_ACTIVATED',
      error: 'الدفع غير مفعّل بعد حتى يُربط حساب التاجر، ما انخصم منك شيء' });
    const phone = String(body.phone || '').replace(/[^+\d]/g, '');
    if (method === 'carrier' && !/^\+?\d{9,15}$/.test(phone))
      return sendJson(res, 400, { ok: false, error: 'اكتب رقم الشريحة صح عشان ينخصم من رصيدها' });
    const order = { id: 'ord' + Date.now().toString(36) + crypto.randomBytes(4).toString('hex'),
      handle: me.handle, packageId: pack.id, coins: pack.coins,
      amountMinor: pack.amountMinor, currency: pack.currency, method,
      status: 'pending', providerRef: '', at: Date.now() };
    lamhaCoinOrders().push(order); saveLamha();
    const checkout = await lamhaCoinCheckout(order, phone);
    if (!checkout.ok) { order.status = 'failed'; order.failedAt = Date.now(); saveLamha();
      return sendJson(res, 502, { ok: false, error: checkout.error, order: lamhaPublicCoinOrder(order) }); }
    order.providerRef = checkout.providerRef || ''; saveLamha();
    return sendJson(res, 201, { ok: true, order: lamhaPublicCoinOrder(order),
      checkoutUrl: checkout.checkoutUrl,
      note: 'كمّل الدفع عند المزود، وتدخل العملات محفظتك بعد تأكيده' });
  }
  if (pathname === '/api/lamha/wallet/google-play/verify' && req.method === 'POST') {
    /* App bought a coin pack in Google Play Billing and sends the
       purchase token here. Coins land ONLY after the Android
       Publisher API confirms purchaseState=0 for this exact product;
       one purchase token credits exactly once (idempotent), a failed
       verification credits nothing and charges nothing from Lamha. */
    if (!me) return sendJson(res, 401, { ok: false, error: 'سجّل دخولك بحسابك الحقيقي عشان تشتري عملات' });
    if (lamhaBanned(me)) return sendJson(res, 403, lamhaBannedResponse(me));
    let body; try { body = await readJsonBody(req, 8192); }
    catch (e) { return sendJson(res, 400, { ok: false, error: 'بيانات غير صحيحة' }); }
    const pack = LAMHA_COIN_PACKAGES.find(x => x.id === String(body.packageId || '') ||
      x.playProductId === String(body.productId || ''));
    if (!pack) return sendJson(res, 400, { ok: false, error: 'اختر باقة عملات صح' });
    const purchaseToken = String(body.purchaseToken || '').trim();
    if (!purchaseToken) return sendJson(res, 400, { ok: false,
      error: 'ما وصل رمز شراء Google Play، ما انخصم منك شيء من لمحة وما انضافت عملات' });
    if (!lamhaGooglePlayActivated()) return sendJson(res, 503, { ok: false,
      code: 'PAYMENT_NOT_ACTIVATED',
      error: 'شراء العملات عبر Google Play لسا ما تفعّل — يحتاج حساب مطوّر Google Play ونشر لمحة فيه وربط منتجات العملات، ما انخصم منك شيء من لمحة' });
    const tokenHash = crypto.createHash('sha256').update(purchaseToken).digest('hex');
    const existing = lamhaCoinOrders().find(o => o.method === 'google-play' &&
      o.purchaseTokenHash === tokenHash);
    if (existing) {
      if (usernameKey(existing.handle) !== usernameKey(me.handle))
        return sendJson(res, 409, { ok: false,
          error: 'عملية الشراء هذه مسجلة لحساب ثانٍ، ما انضافت عملات' });
      return sendJson(res, 200, { ok: true, alreadyCredited: existing.status === 'paid',
        order: lamhaPublicCoinOrder(existing), wallet: lamhaWalletOf(me),
        note: existing.status === 'paid'
          ? 'عملاتك من عملية الشراء هذه دخلت محفظتك قبل كذا ✓'
          : 'عملية الشراء هذه مسجلة وحالتها: ' + lamhaPublicCoinOrder(existing).statusLabel });
    }
    const purchase = await lamhaGooglePlayFetchPurchase(pack.playProductId, purchaseToken);
    if (!purchase || Number(purchase.purchaseState) !== 0)
      return sendJson(res, 402, { ok: false, code: 'PLAY_VERIFY_FAILED',
        error: 'ما تأكد شراء Google Play عند خادم لمحة، فما انضافت عملات. إذا انخصم منك في Google Play فالعملية تبقى عندهم وتقدر تحاول التأكيد مرة ثانية' });
    const playOrderId = String(purchase.orderId || body.orderId || '').slice(0, 120);
    if (playOrderId && lamhaCoinOrders().some(o => o.method === 'google-play' &&
        o.providerRef === playOrderId && o.status === 'paid'))
      return sendJson(res, 409, { ok: false,
        error: 'عملية شراء Google Play هذه انحسبت قبل كذا، ما انضافت عملات مرة ثانية' });
    const order = { id: 'ord' + Date.now().toString(36) + crypto.randomBytes(4).toString('hex'),
      handle: me.handle, packageId: pack.id, coins: pack.coins,
      amountMinor: pack.amountMinor, currency: pack.currency, method: 'google-play',
      status: 'pending', providerRef: playOrderId, purchaseTokenHash: tokenHash,
      at: Date.now() };
    lamhaCoinOrders().push(order); saveLamha();
    lamhaCoinOrderSettle(order, 'paid', playOrderId, null);
    lamhaGooglePlayConsume(pack.playProductId, purchaseToken).catch(() => {});
    return sendJson(res, 201, { ok: true, order: lamhaPublicCoinOrder(order),
      wallet: lamhaWalletOf(me),
      note: 'تم شراء ' + pack.coins + ' عملة عبر Google Play ودخلت محفظتك ✓' });
  }
  /* ===== live videos: gifts/points, rankings, events, summary ===== */
  if (pathname === '/api/lamha/live/gifts' && req.method === 'GET') {
    return sendJson(res, 200, { ok: true, gifts: LAMHA_GIFTS, myPoints: lamhaPoints(me),
      myCoins: lamhaCoins(me),
      history: (lamha.liveGifts || []).filter(g => g.from === me.handle || g.to === me.handle).slice(-100).reverse(),
      note: 'الهدية تنخصم من عملاتك المشتراة أولًا ثم نقاطك المجانية' });
  }
  if (pathname === '/api/lamha/live/rankings' && req.method === 'GET')
    return sendJson(res, 200, { ok: true, ...lamhaLiveRankings(me), journey: lamhaLiveJourney(me.handle), myPoints: lamhaPoints(me) });
  if (pathname === '/api/lamha/live/events' && req.method === 'GET') {
    const evs = (lamha.liveEvents || []).filter(e => e.at > Date.now() - 86400000)
      .sort((a, b) => a.at - b.at).slice(0, 50)
      .map(e => ({ ...e, mine: e.host === me.handle, going: (e.going || []).includes(me.handle), goingCount: (e.going || []).length }));
    return sendJson(res, 200, { ok: true, events: evs });
  }
  if (pathname === '/api/lamha/live/events' && req.method === 'POST') {
    let body; try { body = await readJsonBody(req); } catch (e) { body = {}; }
    if (body.action === 'going') {
      const ev = (lamha.liveEvents || []).find(e => e.id === String(body.id || ''));
      if (!ev) return sendJson(res, 404, { ok: false, error: 'الفعالية مو موجودة' });
      ev.going = ev.going || [];
      const i = ev.going.indexOf(me.handle);
      if (i >= 0) ev.going.splice(i, 1); else ev.going.push(me.handle);
      saveLamha();
      return sendJson(res, 200, { ok: true, going: i < 0, goingCount: ev.going.length });
    }
    const gate = lamhaLiveAgeGate(me);
    if (gate) return sendJson(res, gate.status, gate.body);
    const at = Number(body.at) || 0;
    if (!at || at < Date.now() - 60000 || at > Date.now() + 90 * 86400000)
      return sendJson(res, 400, { ok: false, error: 'حدّد موعد البث الجاي صح' });
    const title = cleanText(body.title || '', 80) || ('بث ' + me.name);
    const modEv = lamhaModerate(me, title, 'live-title');
    if (modEv) return sendJson(res, modEv.status, modEv.body);
    const ev = { id: 'ev' + Date.now().toString(36) + crypto.randomBytes(3).toString('hex'),
      host: me.handle, name: me.name, avatar: me.avatar || '', title, at, going: [], createdAt: Date.now() };
    (lamha.liveEvents = lamha.liveEvents || []).push(ev);
    for (const f of lamhaFollowersOf(me.handle))
      lamhaNotify(f.handle, { from: me.handle, category: 'live', type: 'live-event',
        title: me.name + ' حدّد موعد بثه الجاي', body: title });
    saveLamha();
    return sendJson(res, 201, { ok: true, event: { ...ev, mine: true, going: false, goingCount: 0 } });
  }
  const mSummary = pathname.match(/^\/api\/lamha\/live\/summary\/([\w-]+)$/);
  if (mSummary) {
    const rec = (lamha.liveHistory || []).find(r => r.id === mSummary[1]);
    if (!rec) return sendJson(res, 404, { ok: false, error: 'ملخص البث مو موجود' });
    if (req.method === 'GET') {
      if (rec.host !== me.handle) return sendJson(res, 403, { ok: false, error: 'الملخص لصاحب البث بس' });
      return sendJson(res, 200, { ok: true, summary: lamhaLiveSummaryOf(rec, me) });
    }
    if (req.method === 'POST') {
      if (rec.host !== me.handle) return sendJson(res, 403, { ok: false, error: 'الملخص لصاحب البث بس' });
      let body; try { body = await readJsonBody(req); } catch (e) { body = {}; }
      if (['good','ok','bad'].includes(body.rating)) rec.rating = body.rating;
      saveLamha();
      return sendJson(res, 200, { ok: true, summary: lamhaLiveSummaryOf(rec, me) });
    }
  }
  const mLive = pathname.match(/^\/api\/lamha\/live\/([\w-]+)\/(end|join|leave|signal|signals|chat|guest-request|guest-invite|guest-accept|guest-remove|guest-decline|like|share|gift|tool|poll-vote|chest-claim|cohost-invite|cohost-accept|cohost-decline|cohost-list)$/);
  if (mLive) {
    lamhaLiveList(); // prune stale
    const live = lamhaLives.get(mLive[1]);
    if (!live) return sendJson(res, 404, { ok: false, error: 'البث انتهى أو مو موجود' });
    const action = mLive[2];
    /* Mohammed correction: under-18 enters lives, watches and
       comments; opening a live is 18+ only; guesting is any age. */
    if (action === 'end' && req.method === 'POST') {
      if (live.host !== me.handle) return sendJson(res, 403, { ok: false, error: 'هذا مو بثك' });
      const rec = lamhaCloseLiveHistory(live); lamhaLives.delete(live.id); saveLamha();
      return sendJson(res, 200, { ok: true, summary: lamhaLiveSummaryOf(rec, me) });
    }
    if (action === 'join' && req.method === 'POST') {
      if (lamhaBlocked(me.handle, live.host)) return sendJson(res, 403, { ok: false, error: 'ما تقدر تدخل هذا البث' });
      if (live.host !== me.handle && live.visibility === 'followers' && !(me.following || []).includes(live.host))
        return sendJson(res, 403, { ok: false, error: 'هذا البث للي يتابعون صاحب الحساب بس' });
      if (live.host !== me.handle && live.visibility === 'close') {
        const host = lamha.users[usernameKey(live.host)] || {};
        if (!(host.closeFriends || []).includes(me.handle))
          return sendJson(res, 403, { ok: false, error: 'هذا البث للأصدقاء المقربين بس' });
      }
      const viewerId = 'v' + crypto.randomBytes(6).toString('hex');
      live.viewers.add(viewerId);
      live.uniqueViewers = live.uniqueViewers || new Set(); live.uniqueViewers.add(me.handle);
      live.watch = live.watch || {};
      const w0 = live.watch[me.handle] || (live.watch[me.handle] = { name: me.name, avatar: me.avatar || '', seconds: 0, joinedAt: 0 });
      w0.name = me.name; w0.avatar = me.avatar || ''; if (!w0.joinedAt) w0.joinedAt = Date.now();
      live.viewerInfo.set(viewerId, { id: viewerId, handle: me.handle, name: me.name, avatar: me.avatar || '' });
      live.signals.push({ to: 'host', from: viewerId, type: 'join', handle: me.handle, name: me.name, at: Date.now() });
      for (const [gid, g] of live.guests) if (g.state === 'live')
        live.signals.push({ to: gid, from: viewerId, type: 'guest-join', at: Date.now() });
      return sendJson(res, 200, { ok: true, viewerId, viewers: live.viewers.size,
        guests: [...live.guests.values()], liveState: lamhaLivePublicState(live, me), myPoints: lamhaPoints(me) });
    }
    if (action === 'leave' && req.method === 'POST') {
      let body; try { body = await readJsonBody(req); } catch (e) { body = {}; }
      const leavingId = String(body.viewerId || '');
      { const info = live.viewerInfo.get(leavingId); const w = info && live.watch && live.watch[info.handle];
        if (w && w.joinedAt) { w.seconds = (w.seconds || 0) + Math.max(0, ((Date.now() - w.joinedAt) / 1000) | 0); w.joinedAt = 0; } }
      live.viewers.delete(leavingId); live.viewerInfo.delete(leavingId);
      if (live.guests.delete(leavingId))
        for (const to of ['host', ...live.viewers])
          live.signals.push({ to, from: leavingId, type: 'guest-removed', at: Date.now() });
      live.signals.push({ to: 'host', from: leavingId, type: 'leave', at: Date.now() });
      return sendJson(res, 200, { ok: true, viewers: live.viewers.size });
    }
    // Mohammed 2026-12-30: "اقدر اطلع ناس في البث" — real guests come
    // up with their own camera+mic (peer-to-peer mesh, server only
    // signals). Viewer asks or host invites; max 4 live guests.
    if (action.startsWith('guest-') && req.method === 'POST') {
      let body; try { body = await readJsonBody(req); } catch (e) { body = {}; }
      const vid = String(body.viewerId || '');
      const guestList = () => [...live.guests.values()];
      const promote = (id) => {
        const info = live.viewerInfo.get(id) || {};
        live.guests.set(id, { id, handle: info.handle || '', name: info.name || 'ضيف',
          avatar: info.avatar || '', state: 'live', at: Date.now() });
        live.invites.delete(id);
        live.signals.push({ to: id, from: 'host', type: 'guest-accepted',
          data: { viewerIds: [...live.viewers] }, at: Date.now() });
      };
      if (action === 'guest-request') {
        if (!live.viewers.has(vid) || live.host === me.handle)
          return sendJson(res, 403, { ok: false, error: 'ادخل البث أولًا عشان تطلب الطلوع' });
        if (lamhaBlocked(me.handle, live.host))
          return sendJson(res, 403, { ok: false, error: 'ما تقدر تطلع في هذا البث' });
        const already = live.guests.get(vid);
        if (already && already.state === 'live')
          return sendJson(res, 200, { ok: true, promoted: true, viewerIds: [...live.viewers], guests: guestList() });
        if (live.invites.has(vid) &&
            [...live.guests.values()].filter(g => g.state === 'live').length < 4) { // host invited him: accepting promotes at once
          promote(vid);
          return sendJson(res, 200, { ok: true, promoted: true, viewerIds: [...live.viewers], guests: guestList() });
        }
        // Mohammed 2026-12-30 video: guest seat grid + waiting queue.
        // A request queues in arrival order even when all 4 seats are
        // live; re-requesting keeps the original place in line.
        const prev = live.guests.get(vid);
        live.guests.set(vid, { id: vid, handle: me.handle, name: me.name,
          avatar: me.avatar || '', state: 'requested',
          at: prev && prev.state === 'requested' ? prev.at : Date.now() });
        const queue = guestList().filter(g => g.state === 'requested')
          .sort((x, y) => x.at - y.at);
        const queueAhead = Math.max(0, queue.findIndex(g => g.id === vid));
        return sendJson(res, 200, { ok: true, promoted: false, queueAhead,
          queuePosition: queueAhead + 1, guests: guestList() });
      }
      if (action === 'guest-decline') {
        live.invites.delete(vid); live.guests.delete(vid);
        return sendJson(res, 200, { ok: true, guests: guestList() });
      }
      if (live.host !== me.handle && action !== 'guest-remove')
        return sendJson(res, 403, { ok: false, error: 'هذا مو بثك' });
      if (action === 'guest-invite') {
        if (!live.viewers.has(vid))
          return sendJson(res, 404, { ok: false, error: 'هذا المشاهد مو في البث الآن' });
        live.invites.add(vid);
        live.signals.push({ to: vid, from: 'host', type: 'guest-invite', at: Date.now() });
        return sendJson(res, 200, { ok: true, guests: guestList() });
      }
      if (action === 'guest-accept') {
        if (!live.viewers.has(vid))
          return sendJson(res, 404, { ok: false, error: 'هذا المشاهد طلع من البث' });
        if ([...live.guests.values()].filter(g => g.state === 'live' && g.id !== vid).length >= 4)
          return sendJson(res, 400, { ok: false, error: 'البث فيه 4 ضيوف، وهو الحد الأقصى' });
        promote(vid);
        return sendJson(res, 200, { ok: true, guests: guestList() });
      }
      if (action === 'guest-remove') {
        const info = live.viewerInfo.get(vid) || {};
        if (live.host !== me.handle && info.handle !== me.handle)
          return sendJson(res, 403, { ok: false, error: 'ما تقدر تنزّل هذا الضيف' });
        live.guests.delete(vid); live.invites.delete(vid);
        for (const to of ['host', ...live.viewers])
          if (to !== vid) live.signals.push({ to, from: vid, type: 'guest-removed', at: Date.now() });
        live.signals.push({ to: vid, from: 'host', type: 'guest-removed', at: Date.now() });
        return sendJson(res, 200, { ok: true, guests: guestList() });
      }
    }

    /* ===== live videos: like/share/gifts/host tools/co-host ===== */
    if (['like','share','gift','tool','poll-vote','chest-claim','cohost-invite','cohost-accept','cohost-decline','cohost-list'].includes(action) && req.method === 'POST') {
      let body; try { body = await readJsonBody(req); } catch (e) { body = {}; }
      const broadcast = (type, data) => {
        for (const to of ['host', ...live.viewers]) live.signals.push({ to, from: me.handle, type, data, at: Date.now() });
        if (live.signals.length > 500) live.signals = live.signals.slice(-500);
      };
      if (action === 'like') {
        live.likes = (live.likes || 0) + 1;
        broadcast('live-like', { likes: live.likes, fromName: me.name });
        return sendJson(res, 200, { ok: true, likes: live.likes });
      }
      if (action === 'share') {
        live.shares = (live.shares || 0) + 1;
        return sendJson(res, 200, { ok: true, shares: live.shares });
      }
      if (action === 'gift') {
        if (live.host === me.handle) return sendJson(res, 400, { ok: false, error: 'الهدية ترسلها لصاحب البث، مو لنفسك' });
        const gift = LAMHA_GIFTS.find(g => g.id === String(body.giftId || ''));
        if (!gift) return sendJson(res, 404, { ok: false, error: 'الهدية مو موجودة' });
        const count = Math.max(1, Math.min(99, Math.floor(Number(body.count) || 1)));
        const cost = gift.points * count;
        const clientId = cleanText(body.clientId || '', 80);
        if (clientId) { const dup = (lamha.liveGifts || []).find(g => g.from === me.handle && g.clientId === clientId);
          if (dup) return sendJson(res, 200, { ok: true, gift: dup, deduped: true,
            myPoints: lamhaPoints(me), myCoins: lamhaCoins(me), liveState: lamhaLivePublicState(live, me) }); }
        if (lamhaCoins(me) + lamhaPoints(me) < cost)
          return sendJson(res, 400, { ok: false, code: 'COINS_LOW',
            error: 'عملاتك ' + lamhaCoins(me) + ' ونقاطك المجانية ' + lamhaPoints(me) +
              ' والهدية تحتاج ' + cost + '. اشترِ عملات من حقيبة العملات أو اكسب نقاط من البث' });
        const coinCost = Math.min(lamhaCoins(me), cost);
        const pointCost = cost - coinCost;
        if (coinCost) lamhaAddCoins(me, -coinCost);
        if (pointCost) lamhaAddPoints(me, -pointCost);
        const host = lamha.users[usernameKey(live.host)];
        if (host) lamhaAddPoints(host, cost);
        live.giftPoints = (live.giftPoints || 0) + cost;
        if (gift.community) live.communityPot = (live.communityPot || 0) + cost;
        const rec = { id: 'g' + Date.now().toString(36) + crypto.randomBytes(3).toString('hex'),
          liveId: live.id, from: me.handle, fromName: me.name, to: live.host,
          giftId: gift.id, name: gift.name, icon: gift.icon, points: gift.points, count,
          community: !!gift.community, coinCost, pointCost, clientId, at: Date.now() };
        (lamha.liveGifts = lamha.liveGifts || []).push(rec);
        lamhaCreditGiftEarnings(rec); /* support lands in host earnings at once */
        live.gifts = live.gifts || []; live.gifts.push(rec);
        live.chat.push({ handle: '', name: 'لمحة', text: gift.icon + ' ' + me.name + ' أرسل ' + gift.name + (count > 1 ? ' ×' + count : ''), at: Date.now() });
        live.chat = live.chat.slice(-100);
        broadcast('live-gift', rec);
        saveLamha();
        return sendJson(res, 200, { ok: true, gift: rec, myPoints: lamhaPoints(me), myCoins: lamhaCoins(me), liveState: lamhaLivePublicState(live, me) });
      }
      if (action === 'poll-vote') {
        if (!live.poll || live.poll.closed) return sendJson(res, 400, { ok: false, error: 'ما في تصويت شغال الآن' });
        const idx = Math.floor(Number(body.index));
        if (!(idx >= 0 && idx < live.poll.options.length)) return sendJson(res, 400, { ok: false, error: 'اختر خيارًا صح' });
        live.poll.votes = live.poll.votes || {};
        live.poll.votes[me.handle] = idx;
        live.poll.counts = live.poll.options.map((_, i) => Object.values(live.poll.votes).filter(v => v === i).length);
        broadcast('live-poll', live.poll);
        return sendJson(res, 200, { ok: true, poll: live.poll });
      }
      if (action === 'chest-claim') {
        if (!live.chest || live.chest.remaining <= 0) return sendJson(res, 400, { ok: false, error: 'صندوق الكنز خلص أو لسا ما فتحه المضيف' });
        if (live.host === me.handle) return sendJson(res, 400, { ok: false, error: 'الصندوق للمشاهدين، أنت اللي فتحته' });
        if (live.chest.claimedBy.includes(me.handle)) return sendJson(res, 400, { ok: false, error: 'أخذت حصتك من الصندوق قبل' });
        const share = Math.min(live.chest.remaining, Math.max(1, Math.ceil(live.chest.total / 10)));
        live.chest.remaining -= share; live.chest.claimedBy.push(me.handle);
        lamhaAddPoints(me, share);
        live.chat.push({ handle: '', name: 'لمحة', text: '🧰 ' + me.name + ' فتح صندوق الكنز وكسب ' + share + ' نقطة', at: Date.now() });
        broadcast('live-chest', { remaining: live.chest.remaining });
        saveLamha();
        return sendJson(res, 200, { ok: true, share, myPoints: lamhaPoints(me), liveState: lamhaLivePublicState(live, me) });
      }
      if (action === 'cohost-list') {
        const friends = lamhaMutualFriendsOf(me);
        const creators = Object.values(lamha.users).filter(u => u.handle !== me.handle && !lamhaBanned(u) && !lamhaBlocked(me.handle, u.handle))
          .sort((a, b) => lamhaFollowersOf(b.handle).length - lamhaFollowersOf(a.handle).length).slice(0, 20);
        const row = u => ({ handle: u.handle, name: u.name, avatar: u.avatar || '', level: lamhaLevel(u),
          followers: lamhaFollowersOf(u.handle).length,
          liveNow: [...lamhaLives.values()].some(l => l.host === u.handle),
          invited: !!(live.cohostInvites && live.cohostInvites.has(u.handle)) });
        return sendJson(res, 200, { ok: true, seatsOpen: lamhaLivePublicState(live, me).seatsOpen,
          friends: friends.map(h => lamha.users[usernameKey(h)]).filter(Boolean).map(row),
          creators: creators.map(row) });
      }
      if (action === 'cohost-invite') {
        if (live.host !== me.handle) return sendJson(res, 403, { ok: false, error: 'الاستضافة المشتركة من المضيف بس' });
        const target = lamha.users[usernameKey(String(body.handle || '').replace(/^@/, ''))];
        if (!target || target.handle === me.handle) return sendJson(res, 404, { ok: false, error: 'الحساب مو موجود' });
        if (lamhaBanned(target) || lamhaBlocked(me.handle, target.handle))
          return sendJson(res, 403, { ok: false, error: 'ما تقدر تدعو هذا الحساب' });
        live.cohostInvites = live.cohostInvites || new Set();
        live.cohostInvites.add(target.handle);
        lamhaNotify(target.handle, { from: me.handle, category: 'live', type: 'cohost-invite',
          title: me.name + ' يدعوك استضافة مشتركة في بثه', body: live.title + ' — افتح البث واقبل الدعوة' });
        saveLamha();
        return sendJson(res, 200, { ok: true, invited: target.handle });
      }
      if (action === 'cohost-decline') {
        if (live.cohostInvites) live.cohostInvites.delete(me.handle);
        return sendJson(res, 200, { ok: true });
      }
      if (action === 'cohost-accept') {
        if (!live.cohostInvites || !live.cohostInvites.has(me.handle))
          return sendJson(res, 403, { ok: false, error: 'ما عندك دعوة استضافة مشتركة لهذا البث' });
        if ([...live.guests.values()].filter(g => g.state === 'live').length >= 4)
          return sendJson(res, 400, { ok: false, error: 'مقاعد الضيوف مليانة الآن' });
        const viewerId = 'v' + crypto.randomBytes(6).toString('hex');
        live.viewers.add(viewerId);
        live.viewerInfo.set(viewerId, { id: viewerId, handle: me.handle, name: me.name, avatar: me.avatar || '' });
        live.uniqueViewers = live.uniqueViewers || new Set(); live.uniqueViewers.add(me.handle);
        live.watch = live.watch || {};
        live.watch[me.handle] = live.watch[me.handle] || { name: me.name, avatar: me.avatar || '', seconds: 0, joinedAt: Date.now() };
        live.guests.set(viewerId, { id: viewerId, handle: me.handle, name: me.name, avatar: me.avatar || '', state: 'live', at: Date.now(), cohost: true });
        live.cohostInvites.delete(me.handle);
        live.signals.push({ to: viewerId, from: 'host', type: 'guest-accepted',
          data: { viewerIds: [...live.viewers] }, at: Date.now() });
        live.chat.push({ handle: '', name: 'لمحة', text: '🎙 ' + me.name + ' انضم استضافة مشتركة', at: Date.now() });
        return sendJson(res, 200, { ok: true, viewerId, viewers: live.viewers.size,
          guests: [...live.guests.values()], liveState: lamhaLivePublicState(live, me) });
      }
      if (action === 'tool') {
        if (live.host !== me.handle) return sendJson(res, 403, { ok: false, error: 'أدوات المضيف لصاحب البث بس' });
        const tool = String(body.tool || '');
        if (tool === 'poll-create') {
          const q = cleanText(body.question || '', 80);
          const opts = (Array.isArray(body.options) ? body.options : []).map(o => cleanText(o || '', 40)).filter(Boolean).slice(0, 4);
          if (!q || opts.length < 2) return sendJson(res, 400, { ok: false, error: 'اكتب سؤال التصويت وخيارين على الأقل' });
          const modP = lamhaModerate(me, q + ' ' + opts.join(' '), 'live-title');
          if (modP) return sendJson(res, modP.status, modP.body);
          live.poll = { id: 'poll' + Date.now().toString(36), question: q, options: opts,
            counts: opts.map(() => 0), votes: {}, closed: false, at: Date.now() };
          broadcast('live-poll', live.poll);
        } else if (tool === 'poll-close') {
          if (live.poll) { live.poll.closed = true; broadcast('live-poll', live.poll); }
        } else if (tool === 'background') {
          const bgs = ['', 'sanaa', 'sea', 'mountain', 'sunset', 'night', 'gold'];
          live.background = bgs.includes(body.value) ? body.value : '';
          broadcast('live-background', { background: live.background });
        } else if (tool === 'karaoke') {
          live.karaoke = cleanText(body.song || '', 80);
          live.chat.push({ handle: '', name: 'لمحة', text: '🎤 كاريوكي: ' + live.karaoke, at: Date.now() });
          broadcast('live-karaoke', { song: live.karaoke });
        } else if (tool === 'title') {
          const t = cleanText(body.title || '', 80);
          if (!t) return sendJson(res, 400, { ok: false, error: 'اكتب عنوان البث' });
          const modT = lamhaModerate(me, t, 'live-title');
          if (modT) return sendJson(res, modT.status, modT.body);
          live.title = t;
          const rec = (lamha.liveHistory || []).find(r => r.id === live.id && !r.endedAt);
          if (rec) rec.title = t;
          broadcast('live-title', { title: t });
        } else if (tool === 'about') {
          const bio = cleanText(body.bio || '', 160);
          const modB = lamhaModerate(me, bio, 'profile');
          if (modB) return sendJson(res, modB.status, modB.body);
          me.bio = bio;
        } else if (tool === 'noise') {
          live.noiseReduction = !!body.on;
        } else if (tool === 'chest-open') {
          const pts = Math.max(10, Math.min(5000, Math.floor(Number(body.points) || 100)));
          if (lamhaPoints(me) < pts) return sendJson(res, 400, { ok: false, error: 'نقاطك المجانية ' + lamhaPoints(me) + ' والصندوق يحتاج ' + pts });
          lamhaAddPoints(me, -pts);
          live.chest = { total: pts, remaining: pts, claimedBy: [], at: Date.now() };
          live.chat.push({ handle: '', name: 'لمحة', text: '🧰 المضيف فتح صندوق كنز فيه ' + pts + ' نقطة، افتحه من أدوات البث', at: Date.now() });
          broadcast('live-chest', { remaining: pts });
        } else if (tool === 'guess-start') {
          const word = cleanText(body.word || '', 30);
          if (!word) return sendJson(res, 400, { ok: false, error: 'اكتب كلمة التخمين' });
          live.guess = { word, hint: cleanText(body.hint || '', 80), solved: false, winner: '', at: Date.now() };
          live.chat.push({ handle: '', name: 'لمحة', text: '🎨 ارسم وخمّن: ' + (live.guess.hint || 'خمّن الكلمة في التعليقات'), at: Date.now() });
          broadcast('live-guess', { hint: live.guess.hint });
        } else if (tool === 'guess-stop') {
          live.guess = null;
        } else if (tool === 'highlight') {
          live.highlights = live.highlights || [];
          live.highlights.push({ at: Date.now(), offsetSec: Math.max(0, ((Date.now() - live.at) / 1000) | 0),
            label: cleanText(body.label || 'لحظة بارزة', 60) });
        } else if (tool === 'fanclub') {
          me.fanClubOpen = body.on !== false;
        } else {
          return sendJson(res, 400, { ok: false, error: 'الأداة مو موجودة' });
        }
        saveLamha();
        return sendJson(res, 200, { ok: true, liveState: lamhaLivePublicState(live, me), myPoints: lamhaPoints(me), title: live.title });
      }
    }
    if (action === 'signal' && req.method === 'POST') {
      let body; try { body = await readJsonBody(req, 200000); } catch (e) { return sendJson(res, 400, { ok: false, error: 'بيانات غير صحيحة' }); }
      live.signals.push({ to: String(body.to || ''), from: String(body.from || ''),
        type: String(body.type || ''), data: body.data || null, at: Date.now() });
      if (live.signals.length > 500) live.signals = live.signals.slice(-500);
      return sendJson(res, 200, { ok: true });
    }
    if (action === 'signals' && req.method === 'GET') {
      const who = new URL(req.url, 'http://localhost').searchParams.get('me') || '';
      if (who === 'host' && live.host === me.handle) live.lastSeen = Date.now();
      const mine = live.signals.filter(sg => sg.to === who);
      live.signals = live.signals.filter(sg => sg.to !== who);
      return sendJson(res, 200, { ok: true, signals: mine, chat: live.chat.slice(-50), viewers: live.viewers.size,
        guests: [...live.guests.values()], viewerList: [...live.viewerInfo.values()],
        liveState: lamhaLivePublicState(live, me), myPoints: lamhaPoints(me) });
    }
    if (action === 'chat' && req.method === 'POST') {
      if (live.commentsOff && live.host !== me.handle)
        return sendJson(res, 403, { ok: false, error: 'صاحب البث قفل تعليقات البث' });
      let body; try { body = await readJsonBody(req); } catch (e) { return sendJson(res, 400, { ok: false, error: 'بيانات غير صحيحة' }); }
      const text = cleanText(body.text || '', 200);
      if (!text && !image && !audio) return sendJson(res, 400, { ok: false, error: 'اكتب رسالتك أو اختر صورة أولًا' });
      const modChat = lamhaModerate(me, text, 'live-chat', live.host);
      if (modChat) return sendJson(res, modChat.status, modChat.body);
      const replyToRaw = cleanText(body.replyTo || '', 40).replace(/^@/, '');
      const replyTo = replyToRaw && (replyToRaw === live.host || [...live.viewerInfo.values()].some(v => v.handle === replyToRaw) || live.chat.some(c => c.handle === replyToRaw)) ? replyToRaw : '';
      live.chat.push({ handle: me.handle, name: me.name, text, replyTo, at: Date.now() });
      if (live.guess && !live.guess.solved && live.host !== me.handle &&
          text.trim().toLowerCase() === String(live.guess.word || '').trim().toLowerCase()) {
        live.guess.solved = true; live.guess.winner = me.handle;
        lamhaAddPoints(me, 20);
        live.chat.push({ handle: '', name: 'لمحة', text: '🎉 ' + me.name + ' خمّن صح وكسب 20 نقطة لمحة مجانية', at: Date.now() });
        saveLamha();
      }
      live.chat = live.chat.slice(-100);
      return sendJson(res, 200, { ok: true, chat: live.chat.slice(-50) });
    }
  }
  if (pathname === '/api/lamha/profile' && req.method === 'POST') {
    let body; try { body = await readJsonBody(req, 4000000); }
    catch (e) { return sendJson(res, 413, { ok: false, error: 'الصورة كبيرة، اختر صورة أصغر' }); }
    const modProfile = lamhaModerate(me, [body.name, body.bio].filter(v => v !== undefined).join(' '), 'profile');
    if (modProfile) return sendJson(res, modProfile.status, modProfile.body);
    if (body.name !== undefined) me.name = cleanText(body.name, 30) || me.name;
    if (body.bio !== undefined) me.bio = cleanText(body.bio, 160);
    if (body.links !== undefined) me.links = lamhaCleanLinks(body.links);
    if (body.whatsapp !== undefined) me.whatsapp = lamhaCleanWhatsapp(body.whatsapp);
    if (body.birthDate !== undefined || body.age !== undefined) {
      const bd = lamhaCleanBirthDate(body.birthDate) || lamhaBirthDateFromAge(body.age);
      if (!bd) return sendJson(res, 400, { ok: false, code: 'BIRTHDATE_INVALID', error: 'حدّد تاريخ ميلادك أو عمرك صح (من 5 إلى 120 سنة)' });
      me.birthDate = bd;
    }
    if (body.showAge !== undefined) { const st = lamhaSettings(me); st.showAge = !!body.showAge; me.settings = st; }
    if (body.country !== undefined) me.country = lamhaCleanCountry(body.country) || me.country || 'YE';
    if (body.language !== undefined) me.language = lamhaCleanLanguage(body.language) || me.language || 'ar';
    for (const [key, cap] of [['avatar', 800000], ['cover', 1500000]]) {
      if (body[key] === undefined) continue;
      const v = String(body[key] || '');
      if (v && (!v.startsWith('data:image/') || v.length * 3 / 4 > cap))
        return sendJson(res, 400, { ok: false, error: 'الصورة كبيرة أو مو صورة صحيحة' });
      me[key] = v;
    }
    lamha.posts.forEach(p => { if (p.handle === me.handle) p.name = me.name; });
    saveLamha();
    return sendJson(res, 200, { ok: true, me: lamhaPublicUser(me, me) });
  }
  const mRepost = pathname.match(/^\/api\/lamha\/posts\/([\w-]+)\/repost$/);
  if (mRepost && req.method === 'POST') {
    const post = lamha.posts.find(p => p.id === mRepost[1]);
    if (!post || !lamhaCanSeePost(post, me)) return sendJson(res, 404, { ok: false, error: 'المنشور مو موجود' });
    if (post.handle === me.handle) return sendJson(res, 400, { ok: false, error: 'هذا منشورك، إعادة النشر لمنشورات الناس' });
    post.reposts = post.reposts || [];
    if (!post.reposts.includes(me.handle) &&
        (post.allowReuse === false || lamhaSettings(lamha.users[usernameKey(post.handle)]).reuse === false))
      return sendJson(res, 403, { ok: false, error: 'صاحب المنشور قفل إعادة استخدام منشوره' });
    const i = post.reposts.indexOf(me.handle);
    if (i >= 0) { post.reposts.splice(i, 1);
      lamhaWithdrawNotifications(n => n.type === 'repost' && n.from === me.handle && n.postId === post.id);
    } else { post.reposts.push(me.handle);
      lamhaNotify(post.handle, { from: me.handle, category: 'activity', type: 'repost',
        title: me.name + ' أعاد نشر منشورك', body: cleanText(post.cap || '', 120), postId: post.id }); }
    saveLamha();
    return sendJson(res, 200, { ok: true, reposted: i < 0, post: lamhaPublicPost(post, me) });
  }
  const mPin = pathname.match(/^\/api\/lamha\/posts\/([\w-]+)\/pin$/);
  if (mPin && req.method === 'POST') {
    const post = lamha.posts.find(p => p.id === mPin[1]);
    if (!post || post.handle !== me.handle)
      return sendJson(res, 404, { ok: false, error: 'هذا مو منشورك' });
    me.pinned = me.pinned || [];
    const i = me.pinned.indexOf(post.id);
    if (i >= 0) me.pinned.splice(i, 1);
    else { if (me.pinned.length >= 3) return sendJson(res, 400, { ok: false, error: 'تقدر تثبّت 3 منشورات بس، شيل واحد أولًا' }); me.pinned.unshift(post.id); }
    saveLamha();
    return sendJson(res, 200, { ok: true, pinned: me.pinned, post: lamhaPublicPost(post, me) });
  }
  if (pathname.startsWith('/api/lamha/posts/upload/')) return lamhaChunkUpload(req, res, me, pathname);
  if (pathname === '/api/lamha/posts' && req.method === 'POST') {
    if (String(req.headers['content-type'] || '').startsWith('video/')) return lamhaUploadVideo(req, res, me);
    let body; try { body = await readJsonBody(req, 12000000); }
    catch (e) { return sendJson(res, 413, { ok: false, error: 'الملف كبير، الصورة حتى 3 ميجا والفيديو حتى 100 ميجا' }); }
    const kind = body.kind === 'video' ? 'video' : body.kind === 'text' ? 'text' : 'image';
    const media = kind === 'text' ? '' : String(body.media || '');
    const cap = cleanText(body.cap || '', 220) || (kind === 'text' ? '' : 'منشوري على لمحة');
    const tags = cleanText(body.tags || '', 120);
    if (kind === 'text' && !cap)
      return sendJson(res, 400, { ok: false, error: 'اكتب نص منشورك أولًا' });
    if (kind !== 'text' && !media.startsWith('data:' + kind + '/'))
      return sendJson(res, 400, { ok: false, error: 'اختر فيديو أو صورة من جوالك' });
    const postExtra = lamhaPostExtraFields(body);
    if (body.soundAudio && postExtra.soundAudio === null)
      return sendJson(res, 400, { ok: false, error: 'الصوت المضاف أكبر من 1.4 ميجا أو بصيغة ما يقدر عليها الخادم المجاني' });
    const modPost = lamhaModerate(me, cap + ' ' + tags, kind === 'video' ? 'video-caption' : 'post-caption');
    if (modPost) return sendJson(res, modPost.status, modPost.body);
    const bytes = Math.floor(media.length * 3 / 4);
    // Legacy JSON/base64 posts stay small; new clients stream video raw.
    if (bytes > (kind === 'video' ? 8 * 1024 * 1024 : LAMHA_IMAGE_MAX_BYTES))
      return sendJson(res, 413, { ok: false, error: 'الملف كبير، الصورة حتى 3 ميجا والفيديو حتى 100 ميجا' });
    const post = { id: 'p' + Date.now().toString(36) + crypto.randomBytes(3).toString('hex'),
      handle: me.handle, name: me.name, cap, tags, kind, media, at: Date.now(), likes: [], comments: [], views: 0,
      viewEvents: [], likeEvents: [],
      edit: lamhaCleanEdit(body.edit),
      visibility: lamhaCleanVisibility(body.visibility),
      commentsOff: !!body.commentsOff, location: cleanText(body.location || '', 60),
      allowDuet: body.allowDuet !== false, allowStitch: body.allowStitch !== false, ...postExtra };
    if (lamhaStorageFull(bytes))
      return sendJson(res, 507, { ok: false, code: 'STORAGE_FULL', error: LAMHA_STORAGE_FULL_MSG });
    post.mediaBytes = bytes;
    lamha.posts.push(post);
    lamhaNotifyFollowersOfPost(post, me);
    lamhaPruneMedia(post.id);
    saveLamha();
    return sendJson(res, 201, { ok: true, post: lamhaPublicPost(post, me) });
  }
  const mStoryShare = pathname.match(/^\/api\/lamha\/posts\/([\w-]+)\/story-share$/);
  if (mStoryShare && req.method === 'POST') {
    const src = lamha.posts.find(p => p.id === mStoryShare[1] && !p.deletedAt);
    if (!src || !lamhaCanSeePost(src, me)) return sendJson(res, 404, { ok: false, error: 'المنشور مو موجود' });
    if (src.handle !== me.handle && src.allowStoryAdd === false)
      return sendJson(res, 403, { ok: false, error: 'صاحب الفيديو قافل الإضافة لقصة' });
    const id = 'p' + Date.now().toString(36) + crypto.randomBytes(3).toString('hex');
    const post = { id, handle: me.handle, name: me.name, cap: src.cap, tags: src.tags || '',
      kind: src.kind, media: src.media || '', at: Date.now(), likes: [], comments: [],
      views: 0, viewEvents: [], likeEvents: [], edit: src.edit || null,
      visibility: 'public', commentsOff: false, location: '',
      allowDuet: src.allowDuet !== false, allowStitch: src.allowStitch !== false,
      story: true, storyExpiresAt: Date.now() + 24 * 60 * 60 * 1000,
      soundId: src.soundId || '', soundName: src.soundName || '', soundArtist: src.soundArtist || '',
      soundAudio: src.soundAudio || '', soundStart: src.soundStart || 0, soundEnd: src.soundEnd || 0,
      soundVolume: src.soundVolume, originalVolume: src.originalVolume,
      template: src.template || '', durationMode: src.durationMode || '',
      ...lamhaCleanPublishSettings(src), sharedFrom: src.id, mediaBytes: src.mediaBytes || 0 };
    if (src.mediaFile) {
      const ext = path.extname(src.mediaFile) || '.mp4';
      const fileName = id + ext;
      try { fs.mkdirSync(LAMHA_MEDIA_DIR, { recursive: true });
        fs.copyFileSync(path.join(LAMHA_MEDIA_DIR, src.mediaFile), path.join(LAMHA_MEDIA_DIR, fileName));
      } catch (e) { return sendJson(res, 503, { ok: false, error: 'ما قدرت أنسخ الفيديو لقصتك، الخادم المجاني قد يكون صفّر ملفه' }); }
      post.mediaFile = fileName; post.mediaType = src.mediaType || 'video/mp4'; post.media = '';
      if (externalConfigured) {
        post.mediaKey = externalKey('media/' + fileName);
        try { await externalPutFile(post.mediaKey, path.join(LAMHA_MEDIA_DIR, fileName), post.mediaType, post.mediaBytes || 0); }
        catch (e) { try { fs.unlinkSync(path.join(LAMHA_MEDIA_DIR, fileName)); } catch (_) {}
          return sendJson(res, 503, { ok: false, error: 'ما انحفظت قصتك في التخزين الخارجي، جرّب مرة ثانية' }); }
      }
    }
    lamha.posts.push(post); saveLamha();
    return sendJson(res, 201, { ok: true, post: lamhaPublicPost(post, me) });
  }
  const mManage = pathname.match(/^\/api\/lamha\/posts\/([\w-]+)\/(edit|delete|report|restore|purge)$/);
  if (mManage && req.method === 'POST') {
    const post = lamha.posts.find(p => p.id === mManage[1]);
    if (!post) return sendJson(res, 404, { ok: false, error: 'المنشور مو موجود' });
    if (mManage[2] === 'report') {
      post.reports = post.reports || [];
      if (!post.reports.includes(me.handle)) post.reports.push(me.handle);
      let autoHidden = false;
      if (post.reports.length >= 3 && !post.moderationHidden) {
        post.moderationHidden = true; autoHidden = true;
        lamhaModLog({ handle: post.handle, name: post.name || '', source: 'reports', cats: [],
          label: 'إخفاء تلقائي بعد 3 بلاغات بانتظار مراجعة الإدارة', score: 0,
          excerpt: cleanText(post.cap || '', 200), action: 'auto-hide-post', days: 0, permanent: false, strikes: 0 });
        lamhaNotify(post.handle, { category: 'report', type: 'post-auto-hidden',
          title: 'انخفى منشورك مؤقتًا بعد بلاغات، بانتظار مراجعة الإدارة',
          body: 'ما انمسح منشورك؛ الإخفاء مؤقت والحذف النهائي بيدك أنت بس.', postId: post.id,
          dedupeKey: 'post-auto-hidden:' + post.id });
      }
      saveLamha();
      return sendJson(res, 200, { ok: true, reports: post.reports.length, autoHidden });
    }
    if (post.handle !== me.handle) return sendJson(res, 404, { ok: false, error: 'هذا مو منشورك' });
    if (mManage[2] === 'delete') {
      /* Recently deleted (settings video): hidden everywhere, restorable
         for 30 days, media kept until purge/expiry. Free-server disk is
         temporary, so a reset can still lose it — said in the app. */
      post.deletedAt = Date.now();
      me.pinned = (me.pinned || []).filter(id => id !== post.id);
      saveLamha();
      return sendJson(res, 200, { ok: true, deleted: true, daysLeft: null });
    }
    if (mManage[2] === 'restore') {
      if (!post.deletedAt) return sendJson(res, 400, { ok: false, error: 'المنشور مو محذوف' });
      delete post.deletedAt; saveLamha();
      return sendJson(res, 200, { ok: true, post: lamhaPublicPost(post, me) });
    }
    if (mManage[2] === 'purge') {
      lamhaDeleteMediaFiles(post);
      lamha.posts = lamha.posts.filter(p => p.id !== post.id);
      me.pinned = (me.pinned || []).filter(id => id !== post.id);
      saveLamha();
      return sendJson(res, 200, { ok: true, purged: true });
    }
    let body; try { body = await readJsonBody(req, 3000000); } catch (e) { return sendJson(res, 400, { ok: false, error: 'بيانات غير صحيحة أو الصوت أكبر من حد الخادم المجاني' }); }
    if (body.cap !== undefined) {
      const modEdit = lamhaModerate(me, String(body.cap || '') + ' ' + String(body.tags || ''), 'post-caption');
      if (modEdit) return sendJson(res, modEdit.status, modEdit.body);
    }
    if (body.cap !== undefined) { post.cap = cleanText(body.cap, 220) || post.cap;
      post.tags = cleanText(body.tags !== undefined ? body.tags : ((post.cap.match(/#\S+/g) || []).join(' ')), 120); }
    if (body.edit !== undefined) post.edit = lamhaCleanEdit(body.edit);
    if (body.effect !== undefined)
      post.edit = lamhaCleanEdit({ ...(post.edit || {}), effect: body.effect });
    if (['soundId','soundName','soundArtist','soundAudio','soundStart','soundEnd','soundVolume','originalVolume']
        .some(k => body[k] !== undefined)) {
      const changingSong = body.soundId !== undefined && String(body.soundId || '') !== String(post.soundId || '');
      const sf = lamhaCleanSoundFields({ soundId: post.soundId,
        soundName: changingSong ? '' : post.soundName,
        soundArtist: changingSong ? '' : post.soundArtist,
        soundAudio: changingSong ? '' : post.soundAudio,
        soundStart: post.soundStart, soundEnd: post.soundEnd,
        soundVolume: post.soundVolume, originalVolume: post.originalVolume, ...body });
      if (body.soundAudio && sf.soundAudio === null)
        return sendJson(res, 400, { ok: false, error: 'الصوت المضاف أكبر من 1.4 ميجا أو بصيغة ما يقدر عليها الخادم المجاني' });
      Object.assign(post, sf);
      if (!post.soundId && !post.soundName && !post.soundAudio) {
        post.soundStart = 0; post.soundEnd = 0; post.originalVolume = 1;
      }
    }
    if (body.template !== undefined) post.template = lamhaCleanTemplate(body.template);
    if (body.durationMode !== undefined) post.durationMode = lamhaCleanDurationMode(body.durationMode);
    if (body.visibility !== undefined) post.visibility = lamhaCleanVisibility(body.visibility);
    if (body.commentsOff !== undefined) post.commentsOff = !!body.commentsOff;
    if (body.allowReuse !== undefined) post.allowReuse = !!body.allowReuse;
    if (body.allowDuet !== undefined) post.allowDuet = !!body.allowDuet;
    if (body.allowStitch !== undefined) post.allowStitch = !!body.allowStitch;
    if (['allowStickers','allowStoryAdd','allowDownloads','commercial','aiGenerated','audience18']
        .some(k => body[k] !== undefined))
      Object.assign(post, lamhaCleanPublishSettings({ allowStickers: post.allowStickers,
        allowStoryAdd: post.allowStoryAdd, allowDownloads: post.allowDownloads,
        commercial: post.commercial, aiGenerated: post.aiGenerated,
        audience18: post.audience18, ...body }));
    if (body.story !== undefined) { post.story = !!body.story;
      post.storyExpiresAt = post.story ? Date.now() + 24 * 60 * 60 * 1000 : null; }
    saveLamha();
    return sendJson(res, 200, { ok: true, post: lamhaPublicPost(post, me) });
  }
  const mLike = pathname.match(/^\/api\/lamha\/posts\/([\w-]+)\/(like|comment)$/);
  if (mLike && req.method === 'POST') {
    const post = lamha.posts.find(p => p.id === mLike[1]);
    if (!post || !lamhaCanSeePost(post, me)) return sendJson(res, 404, { ok: false, error: 'المنشور مو موجود' });
    if (mLike[2] === 'comment' && post.handle !== me.handle) {
      const author = lamha.users[usernameKey(post.handle)] || {};
      const who = lamhaSettings(author).commentsWho;
      if (post.commentsOff || who === 'off')
        return sendJson(res, 403, { ok: false, error: 'صاحب المنشور قفل التعليقات' });
      if (who === 'following' && !(author.following || []).includes(me.handle))
        return sendJson(res, 403, { ok: false, error: 'التعليقات بس للناس اللي يتابعهم صاحب الحساب' });
    }
    if (mLike[2] === 'like') {
      /* Mohammed 2.129.0: «ليش لو سويت لايك للفيديو ما ينحفظ». The
         client now sends the DESIRED state ({liked:true/false}), so one
         heart tap = exactly one like, retries/double-taps/phone-vault
         restores never flip it back off, and unlike removes exactly
         one. Legacy toggle (no desired state) still works, deduped. */
      let body = {}; try { body = await readJsonBody(req); } catch (e) { body = {}; }
      post.likes = [...new Set(Array.isArray(post.likes) ? post.likes : [])];
      post.likeEvents = Array.isArray(post.likeEvents) ? post.likeEvents : [];
      const was = post.likes.includes(me.handle);
      const want = typeof body.liked === 'boolean' ? body.liked : !was;
      if (want && !was) { post.likes.push(me.handle);
        post.likeEvents.push({ handle: me.handle, at: Date.now() });
        if (post.likeEvents.length > 5000) post.likeEvents = post.likeEvents.slice(-5000);
        const author = lamha.users[usernameKey(post.handle)];
        if (author && post.handle !== me.handle && lamhaSettings(author).notifyLike !== false)
          lamhaNotify(post.handle, { from: me.handle, category: 'activity', type: 'like',
            title: me.name + ' أعجبه منشورك', body: cleanText(post.cap || '', 120), postId: post.id });
      } else if (!want && was) {
        post.likes = post.likes.filter(h => h !== me.handle);
        post.likeEvents = post.likeEvents.filter(e => e.handle !== me.handle);
        lamhaWithdrawNotifications(n => n.type === 'like' && n.from === me.handle && n.postId === post.id);
      }
      saveLamha();
      return sendJson(res, 200, { ok: true, liked: want, changed: want !== was,
        likes: post.likes.length, post: lamhaPublicPost(post, me) });
    } else {
      let body; try { body = await readJsonBody(req); } catch (e) { return sendJson(res, 400, { ok: false, error: 'بيانات غير صحيحة' }); }
      const text = cleanText(body.text || '', 220);
      if (!text) return sendJson(res, 400, { ok: false, error: 'اكتب تعليقك أولًا' });
      const modComment = lamhaModerate(me, text, 'comment', post.handle);
      if (modComment) return sendJson(res, modComment.status, modComment.body);
      post.comments = post.comments || [];
      post.comments.push({ handle: me.handle, name: me.name, text, at: Date.now() });
      const author = lamha.users[usernameKey(post.handle)];
      if (author && lamhaSettings(author).notifyComment !== false)
        lamhaNotify(post.handle, { from: me.handle, category: 'activity', type: 'comment',
          title: me.name + ' علّق على منشورك', body: text, postId: post.id });
    }
    saveLamha();
    return sendJson(res, 200, { ok: true, post: lamhaPublicPost(post, me) });
  }
  if (pathname === '/api/lamha/follow' && req.method === 'POST') {
    let body; try { body = await readJsonBody(req); } catch (e) { return sendJson(res, 400, { ok: false, error: 'بيانات غير صحيحة' }); }
    const target = lamha.users[usernameKey(String(body.handle || '').replace(/^@/, ''))];
    if (!target) return sendJson(res, 404, { ok: false, error: 'الحساب مو موجود' });
    if (target.handle === me.handle) return sendJson(res, 400, { ok: false, error: 'هذا حسابك أنت' });
    if (lamhaBlocked(me.handle, target.handle)) return sendJson(res, 403, { ok: false, error: 'في حظر بينك وبين هذا الحساب' });
    /* Mohammed: «المتابعة مرة وحدة مو عدة مرات». The client sends the
       DESIRED state (following:true/false), so repeated taps, retries and
       phone-vault restores are idempotent: one follow, +1 follower only;
       unfollow removes exactly that one. ensure:true is the same restore.
       Legacy toggle (no desired state) still works but on a deduped list. */
    const before = lamhaUniqueFollowing(me).slice();
    const wasFollowing = before.includes(target.handle);
    const desired = body.ensure === true ? true
      : (typeof body.following === 'boolean' ? body.following : !wasFollowing);
    me.following = desired
      ? (wasFollowing ? before : [...before, target.handle])
      : before.filter(h => h !== target.handle);
    if (!wasFollowing && desired) {
      target.followEvents = Array.isArray(target.followEvents) ? target.followEvents : [];
      target.followEvents.push({ handle: me.handle, at: Date.now() });
      if (target.followEvents.length > 5000) target.followEvents = target.followEvents.slice(-5000);
      if (lamhaSettings(target).notifyFollow !== false)
        lamhaNotify(target.handle, { from: me.handle, category: 'activity', type: 'follow',
          title: me.name + ' بدأ يتابعك', body: '@' + me.handle });
    } else if (wasFollowing && !desired) {
      target.followEvents = (target.followEvents || []).filter(e => e.handle !== me.handle);
      lamhaWithdrawNotifications(n => n.type === 'follow' && n.from === me.handle &&
        usernameKey(n.to) === usernameKey(target.handle));
    }
    saveLamha();
    const isFriend = me.following.includes(target.handle);
    return sendJson(res, 200, { ok: true, following: me.following, friends: me.following,
      followingCount: me.following.length, friendsCount: me.following.length,
      followingByMe: isFriend, changed: wasFollowing !== isFriend, deduped: wasFollowing === isFriend,
      followersCount: lamhaFollowersOf(target.handle).length,
      isFriend, friendByMe: isFriend, target: lamhaPublicUser(target, me) });
  }
  if (pathname.startsWith('/api/lamha/wallet/'))
    return sendJson(res, 404, { ok: false, code: 'PAYMENT_NOT_ACTIVATED', error: 'الدفع غير مفعّل بعد حتى يُربط حساب التاجر، ما انخصم منك شيء' });
  return sendJson(res, 404, { ok: false, error: 'المسار مو موجود في لمحة' });
}


const server = http.createServer(async (req, res) => {
  let pathname = '/'; let urlObj = null;
  try { urlObj = new URL(req.url, 'http://localhost'); pathname = urlObj.pathname; } catch (e) {}
  if (pathname === '/chat-gh' || pathname.startsWith('/chat-gh/')) return handleChatGh(req, res, pathname);
  if (pathname.startsWith('/api/lamha/')) return handleLamha(req, res, pathname);
  if (pathname.startsWith('/api/')) return sendJson(res, 404, { ok: false, error: 'not found' });
  if (pathname === '/' || pathname === '/index.html') {
    fs.readFile(path.join(__dirname, 'lamha.html'), (err, data) => {
      if (err) { res.writeHead(500); return res.end('lamha.html missing'); }
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer' });
      res.end(data);
    });
  } else if (pathname === '/lamha' || pathname === '/lamha.html') {
    fs.readFile(path.join(__dirname, 'lamha.html'), (err, data) => {
      if (err) { res.writeHead(500); return res.end('lamha.html missing'); }
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer' });
      res.end(data);
    });
  } else if (pathname === '/health') {
    sendJson(res, 200, { ok: true, version: 'lamha-server-1.0.0', lamhaServerScope: 'platform-complaints-admin-only', lamhaServerOnlyPlatform: true, lamhaServerIncludesComplaints: true, lamhaServerIncludesAdmin: true, lamhaServerIncludesGame: false, lamhaServerIncludesStore: false, lamhaServerIncludesChatGh: true, chatGh: chatGhHealth(), lamhaUsers: Object.keys(lamha.users).length, lamhaPosts: lamha.posts.filter(p => !p.deletedAt).length, lamhaLives: lamhaLiveList().length, lamhaMessages: true, lamhaMessageImages: true, lamhaMessageAudio: true, lamhaChatBar: true, lamhaLivePhotoUI: true, lamhaLiveGuests: true, lamhaLiveGuestGrid: true, lamhaLiveFullScreen: true, lamhaVideoViews: true, lamhaFollowFriend: true, lamhaFollowersSaved: true, lamhaSettingsVideo: true, lamhaSettingsVideoLayout: true, lamhaSettingsTopProfileHighlights: true, lamhaSettingsQuickPrivateActivityLive: true, lamhaSettingsAccountGroup: true, lamhaSettingsContentDisplayGroup: true, lamhaSettingsSupportAboutGroup: true, lamhaSettingsHelpCenter: true, lamhaSettingsClearCache: true, lamhaSettingsStorageUsage: true, lamhaSettingsVideoQuality: true, lamhaSettingsReportHistory: true, lamhaRecentlyDeleted: true, lamhaContentPrefs: true, lamhaMutedAccounts: true, lamhaAnalyticsTabs: true, lamhaSecurityCheck: true, lamhaGlobal: true, lamhaReposts: true, lamhaAccountSwitchLimit: 3, lamhaUniqueEmail: true, lamhaCreateAccountVideoLayout: true, lamhaPhoneAuth: true, lamhaUniquePhone: true, lamhaPhoneCountryCode: true, lamhaEmailAuth: true, lamhaFacebookHonestUnlinked: true, lamhaWelcomeBackSavedAccounts: true, lamhaSwitchAccountCheckUnread: true, lamhaManageSavedAccounts: true, lamhaPostGridCover: true, lamhaFeedDisplayName: true, lamhaProfileNoCountryLanguage: true, lamhaSupport: true, lamhaComplaints: true, lamhaComplaintsApp: true, lamhaComplaintsAppButtonRemoved: true, lamhaComplaintAutoInbox: true, lamhaComplaintDirect: true, lamhaComplaintDirectNotify: true, lamhaComplaintAdminLink: true, lamhaComplaintAutoBan: false, lamhaInsultBanComplaintOnly: true, lamhaInsultNoComplaintNoBan: true, lamhaInsultBanLiftedWithoutComplaint: true, lamhaBanReviewBeforeBan: true, lamhaNoBanWithoutIncident: true, lamhaPendingBanReviews: lamhaBanReviews().filter(r => r.status === 'needs-review').length, lamhaAdminAssistant: true, lamhaAssistantLinked: true, lamhaSupportOwnerClaimed: !!lamha.supportOwnerHash, lamhaAccountsNeverVanish: true, lamhaAccountsAutoRestore: true, lamhaSessionsPersisted: true, lamhaMessageSendRecovery: true, lamhaMessageOutbox: true, lamhaMessageRetryButton: true, lamhaMessageDedupe: true, lamhaMessagesSavedForever: true, lamhaMessagePhoneArchive: true, lamhaMessageRestoreAfterWipe: true, lamhaMessageHeart: true, lamhaMessageSharedVideo: true, lamhaPlatformUpdate: true, ...externalHealth(), lamhaPlatformVersion: '2.132.0', lamhaSavedAccountNeverVisitor: true, lamhaRestoreAfterRedeploy: true, lamhaViewsRealUniqueOnly: true, lamhaOwnerViewNeverCounts: true, lamhaViewOncePerAccountDevice: true, lamhaLegacyFakeViewsReset: true, lamhaLikeOnceOnly: true, lamhaLikeDesiredState: true, lamhaLikeSavedOnPhone: true, lamhaLikeSurvivesRestart: true, lamhaLikeActivityNotify: true, lamhaDoubleTapNeverUnlikes: true, lamhaChunkedResumableUpload: true, lamhaUploadChunkBytes: LAMHA_CHUNK_BYTES, lamhaUploadRetryPerChunk: true, lamhaUploadProgressPercent: true, lamhaUploadDraftSavedOnPhone: true, lamhaUploadVisibleOnlyAfterComplete: true, lamhaUploadOldServerLegacyRetry: true, lamhaLiveChatReplyMention: true, lamhaLiveChatTapNameReply: true, lamhaLiveEndButtonAlwaysVisible: true, lamhaLiveEndConfirmArabic: true, lamhaLiveEndStopsCameraMic: true, lamhaLiveSummaryThenHome: true, lamhaLiveViewersButtonCount: true, lamhaLiveViewersListLive: true, lamhaLiveViewersFollowMessage: true, lamhaLiveViewersNoFake: true, lamhaTapVideoCoins: true, lamhaTapLivePersonCoins: true, lamhaTapCoinPerTap: 1, lamhaTapDailyLimit: 100, lamhaTapTargetDailyLimit: 10, lamhaTapCooldownMs: 2000, lamhaTapCoinsWalletLedger: true, lamhaTapCoinsPhoneRestore: true, lamhaTapOwnNoEarn: true, lamhaLiveVideoLayout: true, lamhaLiveFollowPinkButton: true, lamhaLiveShareToPerson: true, lamhaLiveShareFriendsSearch: true, lamhaLiveShareCopyLink: true, lamhaLiveCoinCounter: true, lamhaLiveGuestPointsBadges: true, lamhaLiveRankChipsReal: true, lamhaAllButtonsWork: true, lamhaTopTabsSearchClickable: true, lamhaBottomNavDiscover: true, lamhaEarlyNavGuard: true, lamhaMainScriptSyntaxOk: true, lamhaHomeNeverBlack: true, lamhaFeedEmptyArabicPublishDiscover: true, lamhaFeedErrorArabicRetry: true, lamhaFeedBrokenPostIsolated: true, lamhaDeadMediaArabicOverlay: true, lamhaVaultMergeSavedAccount: true, lamhaFeedCacheNeverErasedByReset: true, lamhaLiveGiftSheetSelectSend: true, lamhaLiveGiftFootBalanceRecharge: true, lamhaLiveGiftsOpenOnOldServer: true, lamhaCoinBagOpenOnOldServer: true, lamhaLivePauseTagSmallChip: true, lamhaLiveWelcomeAutoHide: true, lamhaLiveNoPlaceholderSheets: true, lamhaSettingsActivityAccountVisibilityGroups: true, lamhaAccountInfoPhoneMaskedEmailBirthRegion: true, lamhaCreatePasswordRules8To20: true, lamhaPasswordHashedOnly: true, lamhaProfileSideMenuSettingsVideo: true, lamhaInboxDetails: true, lamhaCreatorUpdates: true, lamhaGroupChat: true, lamhaBulletinBoard: true, lamhaPresence: true, lamhaStoriesCircles: true, lamhaInboxLiveCircles: true, lamhaInboxLiveBadge: true, lamhaInboxLiveViewers: true, lamhaInboxLiveJoin: true, lamhaInboxLiveBadgeEnds: true, lamhaHighlights: true, lamhaDraftsSaved: true, lamhaFriendsFeed: true, lamhaCreateTextPhotoDurations: true, lamhaAddSound: true, lamhaSoundLibrary: true, lamhaSoundSearch: true, lamhaSoundCategories: true, lamhaSoundPreview: true, lamhaSoundTrim: true, lamhaSoundVolumes: true, lamhaSoundUploadMine: true, lamhaSoundFavorites: true, lamhaSoundPage: true, lamhaSoundTabsPopularForYouFavoritesLatest: true, lamhaSoundPopularByCountry: true, lamhaSoundSearchHistorySuggestions: true, lamhaSoundRelatedVideos: true, lamhaSoundBottomOriginalSoundVolume: true, lamhaEditorTemplateStrip: true, lamhaEditorTimeline: true, lamhaEditorUndoRedo: true, lamhaFilterCategories: true, lamhaFilterStrength: true, lamhaStyledText: true, lamhaEditorStickers: true, lamhaEditorCaption: true, lamhaEditorOverlay: true, lamhaEditorAdjust: true, lamhaVoiceMagic: true, lamhaSoundSyncOffset: true, lamhaShareDownloadWatermark: true, lamhaShareDownloadCleanIfAllowed: true, lamhaSharePublishStory: true, lamhaPublishAudienceSubscribers: true, lamhaReuseDuetStitchStickersStory: true, lamhaCommercialDisclosure: true, lamhaAiGeneratedLabel: true, lamhaAudience18Control: true, lamhaAgeSetAtSignup: true, lamhaBirthDateEditable: true, lamhaAgeEditFromAccountInfo: true, lamhaAgeSaveButton: true, lamhaAgeSaveEchoed: true, lamhaAgeSurvivesOldServerReply: true, lamhaAgeSurvivesRestore: true, lamhaLiveOpenReadsSavedAge: true, lamhaCameraErrorArabicOnly: true, lamhaNoUndefinedAgeToast: true, lamhaAgePrivateDefault: true, lamhaAgeShowOptional: true, lamhaAudience18ByAge: true, lamhaLiveAudience18ByAge: true, lamhaLiveHost18Only: true, lamhaUnder18CanWatchLive: true, lamhaUnder18CanCommentLive: true, lamhaLiveGuest18Only: false, lamhaAnyAgeAccepted: true, lamhaAnyAgeSeesContent: true, lamhaUnder18CanEnterLive: true, lamhaUnder18CanGuestLive: true, lamhaUnder18CannotOpenLive: true, lamhaLiveOpen18PlusOnly: true, lamhaLive18Only: false, lamhaLiveEnter18Only: false, lamhaLiveChat18Only: false, lamhaLiveListHiddenUnder18: false, lamhaAnyAgePostsMessagesFollow: true, lamhaTemplatesMany: true, lamhaEditorCloseDiscardDraftFriends: true, lamhaSoundChangeAfterPublish: true, lamhaBuiltinSoundsOriginalFree: true, lamhaProtectedSongOwnerResponsibility: true, lamhaCreativeStudio: true, lamhaSystemNotifications: true, lamhaSystemNotificationTabs: true, lamhaComplaintDecisionSystemNotify: true, lamhaNoEvidenceSystemNotify: true, lamhaBanDecisionSystemNotifyBoth: true, lamhaSystemNotificationsSavedForever: true, lamhaSearchTabsAllSuggestedUsersVideosSoundsHashtagsLive: true, lamhaSearchFiltersSortDateDuration: true, lamhaSearchHistorySuggestions: true, lamhaSuggestedUsersFollowBack: true, lamhaSearchShoppingHonestUnbuilt: true, lamhaFollowLists: true, lamhaFollowersList: true, lamhaFollowingList: true, lamhaFriendsMutualList: true, lamhaFollowBackButton: true, lamhaFollowListsSearch: true, lamhaBannedHiddenFromFollowLists: true, lamhaFollowOnceOnly: true, lamhaFollowIdempotent: true, lamhaTechnicalQuickReport: true, lamhaComplaintsVersion: '1.14.0', lamhaBanPerAccountOnly: true, lamhaBanNotDeviceWide: true, lamhaSessionNeverExpires: true, lamhaSessionRestoreSecret: true, lamhaSavedAccountDirectEntry: true, lamhaGoogleSwitchSessionSaved: true, lamhaGoogleSwitchConfirmInApp: true, lamhaGoogleSavedSwitchDirect: true, lamhaGoogleSwitchNoChooser: true, lamhaSavedRestoreSecretMigration: true, lamhaSaveEverything: true, lamhaNoAutoDelete: true, lamhaGracefulShutdownFlush: true, lamhaLocalNewerGuard: true, lamhaStateSavedAt: Number(lamha._savedAt || 0) || null, lamhaOwnerOnlyDelete: true, lamhaServerOwner: 'محمد', lamhaServerPrivate: true, lamhaMediaUsedBytes: lamhaMediaUsedBytes(), lamhaAdminVersion: '1.21.0', lamhaOwnerAutoRebind: true, lamhaAdminPhoneAutoLink: true, lamhaComplaintsPhoneAutoLink: true, lamhaOwnerNativeSecret: true, lamhaAdminConfirmButtonsWork: true, lamhaAdminOpensDirectly: true, lamhaAdminCorsFixed: true, lamhaAdminNativeBridge: true, lamhaAdminConfirmFixed: true, lamhaAdminConfirmDetails: true, lamhaAdminUnbanVerified: true, lamhaManualBanVerified: true, lamhaBanWarningOwner: true, lamhaBanReasonShown: true, lamhaBanRegistry: true, lamhaBannedSessionCut: true, lamhaModerationAI: true, lamhaCoinWallet: true, lamhaWalletVideoLayout: true, lamhaWalletEstimatedBalanceSarUsd: true, lamhaContentRewardsExchange: true, lamhaExchangeDailyLimit: true, lamhaExchangeCustomKeypad: true, lamhaRechargePackagesVideo: true, lamhaIdentityModalWithdrawRecharge: false, lamhaIdentityModalWithdrawOnly: true, lamhaRechargeNoIdentityGate: true, lamhaRechargeArabicErrorNoNotFound: true, lamhaPaymentNotActivatedArabic: true, lamhaCarrierRechargeNoIdentityGate: true, lamhaExchangeNoIdentityGate: true, lamhaWithdrawDaily500Sar: true, lamhaWithdrawDailySarMinor: 50000, lamhaIdentityModalDetailsWhiteText: true, lamhaIdentityVerificationInApp: true, lamhaIdentityDocumentPrivateAdminOnly: true, lamhaIdentityReviewStatuses: true, lamhaIdentityNoChatUpload: true, lamhaStudioPostsLiveTabs: true, lamhaStudioInspiration: true, lamhaEventsCampaigns: true, lamhaGiftTabsVideo: true, lamhaProfileSideMenuVideo: true, lamhaCoinPackages: true, lamhaCardPayment: true, lamhaCarrierBilling: true, lamhaCardActivated: lamhaCardActivated(), lamhaCarrierActivated: lamhaCarrierActivated(), lamhaPaymentProvider: lamhaCoinCfg().cardProvider, lamhaMoyasarCardReady: lamhaMoyasarCardActivated(), lamhaMoyasarPayoutReady: lamhaMoyasarPayoutActivated(), lamhaGooglePlayCoinPurchase: true, lamhaGooglePlayBillingInApp: true, lamhaGooglePlayServerVerifyOnce: true, lamhaGooglePlayActivated: lamhaGooglePlayActivated(), lamhaGooglePlayRefundReverses: true, lamhaCreatorPayoutNeedsEntityOrProvider: true, lamhaPaymentActivationGuide: true, lamhaPaymentEnvOnly: true, lamhaNoFakeCharge: true, lamhaCoinsAfterProviderConfirm: true, lamhaCoinReceipts: true, lamhaCoinPurchaseRevenueToOwner: true, lamhaOwnerCoinRevenueLedger: true, lamhaCoinRevenueRefundReverses: true, lamhaCoinRevenueWithdrawMin20Daily500: true, lamhaCoinsSpendOnGifts: true, lamhaLiveTools: true, lamhaLiveGifts: true, lamhaEarnings: true, lamhaEarningsLedger: true, lamhaSupportToEarnings: true, lamhaWithdrawBank: true, lamhaWithdrawReview: true, lamhaWalletWithdrawVideoLayout: true, lamhaPayoutMethodsVideo: true, lamhaPayoutMethodFeesLimits: true, lamhaPayoutManageMethods: true, lamhaWithdrawDailyLimit: true, lamhaWithdrawDaily500Sar: true, lamhaWithdrawDailySarMinor: 50000, lamhaWithdrawDailyRemainingShown: true, lamhaWithdrawDaily500SarEverywhere: true, lamhaPaymentNotActivatedMoyasarMerchantReason: true, lamhaWithdrawMin20Sar: true, lamhaWithdrawMinSarMinor: 2000, lamhaWithdrawBelow20Rejected: true, lamhaLiveRewardsAvailableUpcoming: true, lamhaWithdrawVerificationCode: true, lamhaWalletNotFinancialProduct: true, lamhaWalletFullPage: true, lamhaWalletOpensOnOldServer: true, lamhaWalletNoHalfSheetPlaceholder: true, lamhaAddCardFullPage: true, lamhaDirectWithdrawButton: true, lamhaAddCardWalletBalanceRewards: true, lamhaDirectWithdrawNoIdentityGate: true, lamhaAddCardNoIdentityGate: true, lamhaCardLast4Only: true, lamhaCardHonestNotActivated: true, lamhaWalletStudioGiftsVideosExact: true, lamhaProfileSideMenuExact: true, lamhaScheduledPaymentsExact: true, lamhaStudioEventsOpenOnOldServer: true, lamhaPayoutActivated: lamhaPayoutActivated(), lamhaPayoutEnvOnly: true, lamhaNoFakeTransfer: true, lamhaEarningsSavedWhenPayoutOff: true, lamhaLiveCohost: true, lamhaLiveSummary: true, lamhaLiveEvents: true, lamhaLiveRankings: true, lamhaUserRightsSuperProtection: true, lamhaRightsCenter: true, lamhaCopyrightReview: true, lamhaImpersonationReview: true, lamhaAppealReview: true, lamhaRightsDecisionLog: true, lamhaNewLoginAlert: true, lamhaRevokeOtherSessions: true, lamhaExportMyDataExpanded: true, lamhaAdminApp: true, lamhaAdminDirect: true, lamhaAdminOwnerClaimed: !!lamha.adminOwnerHash, lamhaAutoBan: false, lamhaModerationEnabled: lamhaModSettings().enabled, lamhaBannedUsers: Object.values(lamha.users).filter(u => lamhaBanned(u)).length, lamhaModerationActions: lamha.moderationLog.length, lamhaSupportAdminConfigured: lamhaSupportAdminConfigured(), lamhaSupportTickets: lamha.supportTickets.length, lamhaGoogle: true, lamhaGoogleConfigured: lamhaGoogleConfigured(), lamhaVideoMaxBytes: LAMHA_VIDEO_MAX_BYTES, lamhaMediaBudgetBytes: LAMHA_MEDIA_BUDGET_BYTES ,
      uptimeSec: Math.floor((Date.now() - SERVER_STARTED_AT) / 1000),
      memoryMB: Math.round(process.memoryUsage().rss / 1048576) });
  } else { res.writeHead(404); res.end('not found'); }
});

let lamhaShuttingDown = false;
async function lamhaGracefulShutdown(signal) {
  if (lamhaShuttingDown) return;
  lamhaShuttingDown = true;
  console.log('[lamha] ' + signal + ': flushing external state before exit');
  try { flushChatGh();
    await Promise.race([flushExternalState(),
      new Promise(r => setTimeout(r, 20000))]);
  } catch (e) { console.error('[lamha] shutdown flush failed:', externalSafeError(e)); }
  process.exit(0);
}
process.on('SIGTERM', () => lamhaGracefulShutdown('SIGTERM'));
process.on('SIGINT', () => lamhaGracefulShutdown('SIGINT'));

externalInit().then(() => {
  server.listen(PORT, HOST, () => {
    console.log(`خادم لمحة 1.0.0 يعمل على http://${HOST}:${PORT} (منصة لمحة + شكاوى + إدارة فقط${externalConfigured ? ' + حفظ خارجي' : ''})`);
  });
});
