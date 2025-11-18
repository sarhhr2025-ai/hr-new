// server.js
import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import multer from 'multer';
import path from 'path';
import { fileURLToPath } from 'url';
import fs from 'fs';
import crypto from 'crypto';
// تأجيل تحميل better-sqlite3 حتى لا يمنع تشغيل الواجهة عند فشل البناء على ويندوز/Node 22

// ==== مسارات محلية (ESM) ====
const __filename = fileURLToPath(import.meta.url);
const __dirname  = path.dirname(__filename);

// ==== تطبيق ====
const app = express();

// ==== CORS (localhost + الشبكات الداخلية + onrender + أصول إضافية من البيئة) ====
const extraOrigins = (process.env.CORS_ALLOW_ORIGINS || '')
  .split(',')
  .map(s => s.trim())
  .filter(Boolean)
  .map(s => new RegExp('^' + s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '(:\\d+)?$'));

const allowList = [
  /^https?:\/\/10\.\d{1,3}\.\d{1,3}\.\d{1,3}(:\d+)?$/,
  /^https?:\/\/192\.168\.\d{1,3}\.\d{1,3}(:\d+)?$/,
  /^https?:\/\/172\.(1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}(:\d+)?$/,
  /^https?:\/\/localhost(:\d+)?$/,
  /^https?:\/\/127\.0\.0\.1(:\d+)?$/,
  /^https?:\/\/([a-z0-9-]+\.)*onrender\.com(:\d+)?$/,
  ...extraOrigins
];

const corsOpts = {
  origin: (origin, cb) => {
    if (!origin) return cb(null, true);
    const ok = allowList.some(re => re.test(origin));
    cb(null, ok);
  },
  credentials: true,
  methods: ['GET', 'POST', 'HEAD', 'OPTIONS', 'DELETE'],
  allowedHeaders: ['Content-Type', 'Authorization']
};
app.use(cors(corsOpts));
app.options('*', cors(corsOpts));

app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true }));

// ==== نظام المصادقة البسيط ====
const hashPassword = (pwd) => crypto.pbkdf2Sync(pwd, 'hr-salt', 10000, 64, 'sha512').toString('hex');
const verifyPassword = (pwd, hash) => hashPassword(pwd) === hash;
const genSessionToken = () => crypto.randomBytes(32).toString('hex');

// ==== قاعدة البيانات (SQLite) مع فشل محسوب ====
const dataDir = path.join(__dirname, 'data');
if (!fs.existsSync(dataDir)) fs.mkdirSync(dataDir);
const dbPath = path.join(dataDir, 'hr.sqlite');
let sqlite = null;
try {
  const { default: Database } = await import('better-sqlite3');
  sqlite = new Database(dbPath);
  sqlite.pragma('journal_mode = WAL');
  sqlite.pragma('foreign_keys = ON');
  sqlite.exec(`
  CREATE TABLE IF NOT EXISTS first (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    candidate_name TEXT NOT NULL,
    position_name  TEXT NOT NULL,
    cv_file        BLOB,
    cv_filename    TEXT,
    cv_mime        TEXT,
    cv_size        INTEGER,
    created_at     TEXT DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS evaluations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    interview_number INTEGER NOT NULL,
    interview_date   TEXT NOT NULL,
    candidate        TEXT,
    "position"       TEXT,
    job_number       INTEGER,
    tech             INTEGER,
    iq               INTEGER,
    communication    INTEGER,
    growth           INTEGER,
    discipline       INTEGER,
    custom_label1    TEXT,
    custom_score1    INTEGER,
    custom_label2    TEXT,
    custom_score2    INTEGER,
    custom_label3    TEXT,
    custom_score3    INTEGER,
    custom_label4    TEXT,
    custom_score4    INTEGER,
    custom_label5    TEXT,
    custom_score5    INTEGER,
    report           TEXT,
    recommendation   TEXT,
    rec_notes        TEXT,
    evaluator_name   TEXT,
    evaluator_title  TEXT,
    /* إضافات لدعم عدة مقيمين وجولات */
    evaluator_id     INTEGER,
    round_no         INTEGER,
    metrics_json     TEXT,
    created_at       TEXT DEFAULT (datetime('now'))
  );

  CREATE VIEW IF NOT EXISTS evalotion AS
    SELECT * FROM evaluations;

  /* جداول جديدة */
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT UNIQUE,
    password_hash TEXT,
    role TEXT NOT NULL DEFAULT 'evaluator',
    position_name TEXT,
    created_at TEXT DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT DEFAULT (datetime('now')),
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS invite_tokens (
    token TEXT PRIMARY KEY,
    first_id INTEGER NOT NULL,
    evaluator_name TEXT,
    evaluator_email TEXT,
    expires_at TEXT,
    created_at TEXT DEFAULT (datetime('now'))
  );

  /* الوظائف المتاحة التي يضيفها الأدمن */
  CREATE TABLE IF NOT EXISTS positions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT DEFAULT (datetime('now'))
  );

  /* مناصب/مسميات المقيمين (للأشخاص الذين يقيّمون) */
  CREATE TABLE IF NOT EXISTS evaluator_positions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT DEFAULT (datetime('now'))
  );

  /* سيُنشأ الفهرس الفريد بعد التحقق من الأعمدة عبر ترحيل لاحق */
  
  /* إنشاء مستخدم افتراضي للاختبار (اسم: admin, كلمة مرور: admin123, دور: admin) */
  INSERT OR IGNORE INTO users (name, email, password_hash, role, position_name) VALUES ('مدير النظام', 'admin@hr.local', '${hashPassword('admin123')}', 'admin', 'مدير النظام');
  `);
} catch (e) {
  console.warn('[DB] better-sqlite3 unavailable, APIs depending on DB will return 503. Cause:', e?.message || e);
}

// ==== ترحيل المخطط لضمان وجود الأعمدة الجديدة قبل إنشاء الفهارس ====
try {
  if (sqlite) {
    const cols = sqlite.prepare(`PRAGMA table_info(evaluations)`).all();
    const names = new Set(cols.map(c => c.name));
    if (!names.has('evaluator_id')) {
      sqlite.prepare(`ALTER TABLE evaluations ADD COLUMN evaluator_id INTEGER`).run();
    }
    if (!names.has('round_no')) {
      sqlite.prepare(`ALTER TABLE evaluations ADD COLUMN round_no INTEGER`).run();
    }
    if (!names.has('metrics_json')) {
      sqlite.prepare(`ALTER TABLE evaluations ADD COLUMN metrics_json TEXT`).run();
    }
    // إنشاء الفهرس بعد ضمان الأعمدة
    sqlite.prepare(`CREATE UNIQUE INDEX IF NOT EXISTS ux_eval_unique ON evaluations (interview_number, COALESCE(evaluator_id, -1), COALESCE(round_no, 1))`).run();
    // users: إضافة حقل المسمى الوظيفي (position_name)
    const ucols = sqlite.prepare(`PRAGMA table_info(users)`).all();
    const unames = new Set(ucols.map(c => c.name));
    if (!unames.has('password_hash')) {
      sqlite.prepare(`ALTER TABLE users ADD COLUMN password_hash TEXT`).run();
    }
    if (!unames.has('role')) {
      sqlite.prepare(`ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'evaluator'`).run();
    }
    if (!unames.has('position_name')) {
      sqlite.prepare(`ALTER TABLE users ADD COLUMN position_name TEXT`).run();
    }
    // ترحيل users: تأكيد وجود password_hash وملء حساب admin الافتراضي
    const admin = sqlite.prepare(`SELECT * FROM users WHERE email = ?`).get('admin@hr.local');
    const adminHash = hashPassword('admin123');
    if (!admin) {
      sqlite.prepare(`INSERT INTO users (name, email, password_hash, role, position_name) VALUES (?,?,?, 'admin', 'مدير النظام')`).run('مدير النظام', 'admin@hr.local', adminHash);
    } else {
      if (!admin.password_hash) {
        sqlite.prepare(`UPDATE users SET password_hash = ?, role = COALESCE(role,'admin') WHERE email = ?`).run(adminHash, 'admin@hr.local');
      }
      if (!admin.position_name) {
        sqlite.prepare(`UPDATE users SET position_name = 'مدير النظام' WHERE email = ?`).run('admin@hr.local');
      }
    }

    // حساب افتراضي لمدخل البيانات
    const de = sqlite.prepare(`SELECT * FROM users WHERE email = ?`).get('dataentry@hr.local');
    const deHash = hashPassword('data123');
    if (!de) {
      sqlite.prepare(`INSERT INTO users (name, email, password_hash, role, position_name) VALUES (?,?,?, 'data_entry', 'مدخل البيانات')`).run('مدخل البيانات', 'dataentry@hr.local', deHash);
    } else {
      if (!de.password_hash) {
        sqlite.prepare(`UPDATE users SET password_hash = ?, role = COALESCE(role,'data_entry') WHERE email = ?`).run(deHash, 'dataentry@hr.local');
      }
      if (!de.position_name) {
        sqlite.prepare(`UPDATE users SET position_name = 'مدخل البيانات' WHERE email = ?`).run('dataentry@hr.local');
      }
    }
  }
} catch (e) {
  console.warn('[DB MIGRATE] migration warning:', e?.message || e);
}

// ==== APIs للوظائف (positions) ==== (سُنعرّفها بعد requireAuth)

const ensureDb = (res) => {
  if (!sqlite) {
    res.status(503).json({ ok:false, error:'db_unavailable' });
    return false;
  }
  return true;
};

function safeNum(v){ const n = Number(v); return Number.isFinite(n) ? n : null; }
function avg(nums){ const a = nums.filter(n => Number.isFinite(n)); if(!a.length) return null; return a.reduce((x,y)=>x+y,0)/a.length; }
function genToken(){ return Math.random().toString(36).slice(2) + Math.random().toString(36).slice(2); }

// ==== Middleware للتحقق من الجلسة ====
const requireAuth = (roles = []) => {
  return (req, res, next) => {
    if (!sqlite) return res.status(503).json({ ok:false, error:'db_unavailable' });
    const authHeader = req.headers.authorization || '';
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null;
    if (!token) return res.status(401).json({ ok:false, error:'unauthorized' });
    try {
      const sess = sqlite.prepare(`SELECT s.*, u.id AS user_id, u.name, u.email, u.role, u.position_name FROM sessions s JOIN users u ON s.user_id = u.id WHERE s.token = ? AND datetime(s.expires_at) > datetime('now')`).get(token);
      if (!sess) return res.status(401).json({ ok:false, error:'invalid_session' });
      if (roles.length && !roles.includes(sess.role)) return res.status(403).json({ ok:false, error:'forbidden' });
      req.user = { id: sess.user_id, name: sess.name, email: sess.email, role: sess.role, positionName: sess.position_name };
      next();
    } catch(e) { res.status(500).json({ ok:false, error:'auth_error' }); }
  };
};

// ==== APIs للمصادقة ====
app.post('/api/auth/login', async (req, res) => {
  if (!ensureDb(res)) return;
  try {
    const { email, password } = req.body ?? {};
    if (!email || !password) return res.status(400).json({ ok:false, error:'email_and_password_required' });
    const user = sqlite.prepare(`SELECT * FROM users WHERE email = ?`).get(email);
    if (!user || !verifyPassword(password, user.password_hash)) {
      return res.status(401).json({ ok:false, error:'invalid_credentials' });
    }
    const token = genSessionToken();
    const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString(); // 7 أيام
    sqlite.prepare(`INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, ?)`).run(token, user.id, expiresAt);
    res.json({ ok:true, token, user: { id: user.id, name: user.name, email: user.email, role: user.role, positionName: user.position_name } });
  } catch(e) {
    console.error(e);
    res.status(500).json({ ok:false, error:'login_error' });
  }
});

app.post('/api/auth/logout', (req, res) => {
  if (!ensureDb(res)) return;
  try {
    const authHeader = req.headers.authorization || '';
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null;
    if (token) sqlite.prepare(`DELETE FROM sessions WHERE token = ?`).run(token);
    res.json({ ok:true });
  } catch(e) {
    res.status(500).json({ ok:false, error:'logout_error' });
  }
});

app.get('/api/auth/me', requireAuth([]), (req, res) => {
  res.json({ ok:true, user: req.user });
});

app.post('/api/auth/register', async (req, res) => {
  if (!ensureDb(res)) return;
  try {
    const { name, email, password, role = 'evaluator', positionName = null } = req.body ?? {};
    if (!name || !email || !password) return res.status(400).json({ ok:false, error:'name_email_password_required' });
    if (!['evaluator', 'data_entry', 'admin'].includes(role)) return res.status(400).json({ ok:false, error:'invalid_role' });
    // تحقق من أن منصب المقيم - إن وُجد - ضمن القائمة المُدارة
    if (role === 'evaluator' && positionName) {
      const ep = sqlite.prepare(`SELECT id FROM evaluator_positions WHERE name = ? AND active = 1`).get(String(positionName).trim());
      if (!ep) return res.status(400).json({ ok:false, error:'evaluator_position_invalid' });
    }
    const hash = hashPassword(password);
    const info = sqlite.prepare(`INSERT INTO users (name, email, password_hash, role, position_name) VALUES (?, ?, ?, ?, ?)`)
      .run(name, email, hash, role, positionName);
    res.status(201).json({ ok:true, id: info.lastInsertRowid });
  } catch(e) {
    if (e.message?.includes('UNIQUE')) return res.status(400).json({ ok:false, error:'email_exists' });
    console.error(e);
    res.status(500).json({ ok:false, error:'register_error' });
  }
});

// ==== إدارة المستخدمين (لأدمن) - حذف بالحساب عبر البريد ====
app.delete('/api/admin/users/by-email/:email', requireAuth(['admin']), (req, res) => {
  if (!ensureDb(res)) return;
  try {
    const email = String(req.params.email || '').trim();
    if (!email) return res.status(400).json({ ok:false, error:'email_required' });
    const user = sqlite.prepare(`SELECT * FROM users WHERE email = ?`).get(email);
    if (!user) return res.status(404).json({ ok:false, error:'not_found' });
    if (user.role === 'admin') return res.status(400).json({ ok:false, error:'cannot_delete_admin' });

    const tx = sqlite.transaction(() => {
      sqlite.prepare(`DELETE FROM sessions WHERE user_id = ?`).run(user.id);
      // لا نحذف التقييمات؛ فقط نفصل الارتباط إذا كان المقيم
      if (user.role === 'evaluator') {
        sqlite.prepare(`UPDATE evaluations SET evaluator_id = NULL WHERE evaluator_id = ?`).run(user.id);
      }
      sqlite.prepare(`DELETE FROM users WHERE id = ?`).run(user.id);
    });
    tx();
    res.json({ ok:true, deletedUserId: user.id });
  } catch (e) {
    console.error(e);
    res.status(500).json({ ok:false, error:'user_delete_error' });
  }
});
// ==== APIs للوظائف (positions) ==== (الآن بعد تعريف requireAuth)
// عام: قراءة قائمة الوظائف الفعالة
app.get('/api/positions', (req, res) => {
  if (!ensureDb(res)) return;
  try {
    const list = sqlite.prepare(`SELECT id, name FROM positions WHERE active = 1 ORDER BY name COLLATE NOCASE`).all();
    res.json({ ok: true, data: list });
  } catch (e) {
    res.status(500).json({ ok:false, error:'positions_list_error' });
  }
});

// أدمن: إضافة وظيفة
app.post('/api/positions', requireAuth(['admin']), (req, res) => {
  if (!ensureDb(res)) return;
  try {
    const name = String(req.body?.name||'').trim();
    if (!name) return res.status(400).json({ ok:false, error:'name_required' });
    const info = sqlite.prepare(`INSERT INTO positions (name, active) VALUES (?, 1)`).run(name);
    res.status(201).json({ ok:true, id: Number(info.lastInsertRowid) });
  } catch (e) {
    if (String(e.message||'').includes('UNIQUE')) return res.status(400).json({ ok:false, error:'position_exists' });
    res.status(500).json({ ok:false, error:'positions_add_error' });
  }
});

// أدمن: حذف وظيفة
app.delete('/api/positions/:id', requireAuth(['admin']), (req, res) => {
  if (!ensureDb(res)) return;
  try {
    const id = Number(req.params.id);
    if (!Number.isFinite(id)) return res.status(400).json({ ok:false, error:'bad_id' });
    sqlite.prepare(`DELETE FROM positions WHERE id = ?`).run(id);
    res.json({ ok:true });
  } catch (e) {
    res.status(500).json({ ok:false, error:'positions_delete_error' });
  }
});

// ==== APIs لمناصب المقيمين evaluator_positions ====
// عام: قراءة قائمة مناصب المقيمين
app.get('/api/evaluator-positions', (req, res) => {
  if (!ensureDb(res)) return;
  try {
    const list = sqlite.prepare(`SELECT id, name FROM evaluator_positions WHERE active = 1 ORDER BY name COLLATE NOCASE`).all();
    res.json({ ok: true, data: list });
  } catch (e) {
    res.status(500).json({ ok:false, error:'evaluator_positions_list_error' });
  }
});

// Aliases للمرونة في الواجهة (شرطة/شرطة سفلية/ camelCase )
app.get('/api/evaluator_positions', (req, res) => {
  req.url = '/api/evaluator-positions';
  app._router.handle(req, res, () => res.status(404).json({ ok:false, error:'not_found' }));
});
app.get('/api/evaluatorPositions', (req, res) => {
  req.url = '/api/evaluator-positions';
  app._router.handle(req, res, () => res.status(404).json({ ok:false, error:'not_found' }));
});

// أدمن: إضافة منصب مقيم
app.post('/api/evaluator-positions', requireAuth(['admin']), (req, res) => {
  if (!ensureDb(res)) return;
  try {
    const name = String(req.body?.name||'').trim();
    if (!name) return res.status(400).json({ ok:false, error:'name_required' });
    const info = sqlite.prepare(`INSERT INTO evaluator_positions (name, active) VALUES (?, 1)`).run(name);
    res.status(201).json({ ok:true, id: Number(info.lastInsertRowid) });
  } catch (e) {
    if (String(e.message||'').includes('UNIQUE')) return res.status(400).json({ ok:false, error:'evaluator_position_exists' });
    res.status(500).json({ ok:false, error:'evaluator_positions_add_error' });
  }
});

app.post('/api/evaluator_positions', requireAuth(['admin']), (req, res)=>{
  req.url = '/api/evaluator-positions';
  app._router.handle(req, res, () => res.status(404).json({ ok:false, error:'not_found' }));
});
app.post('/api/evaluatorPositions', requireAuth(['admin']), (req, res)=>{
  req.url = '/api/evaluator-positions';
  app._router.handle(req, res, () => res.status(404).json({ ok:false, error:'not_found' }));
});

// أدمن: حذف منصب مقيم
app.delete('/api/evaluator-positions/:id', requireAuth(['admin']), (req, res) => {
  if (!ensureDb(res)) return;
  try {
    const id = Number(req.params.id);
    if (!Number.isFinite(id)) return res.status(400).json({ ok:false, error:'bad_id' });
    const row = sqlite.prepare(`SELECT id, name FROM evaluator_positions WHERE id = ?`).get(id);
    if (!row) return res.status(404).json({ ok:false, error:'not_found' });

    // حذف شامل لكل بيانات المقيمين المرتبطين بهذا المنصب
    const users = sqlite.prepare(`SELECT id FROM users WHERE role = 'evaluator' AND position_name = ?`).all(row.name);
    const userIds = users.map(u => u.id);

    const tx = sqlite.transaction(() => {
      if (userIds.length) {
        // حذف جلسات المقيمين
        sqlite.prepare(`DELETE FROM sessions WHERE user_id IN (${userIds.map(()=>'?').join(',')})`).run(...userIds);
        // عدم حذف التقييمات؛ فقط فك الارتباط بوضع evaluator_id = NULL
        sqlite.prepare(`UPDATE evaluations SET evaluator_id = NULL WHERE evaluator_id IN (${userIds.map(()=>'?').join(',')})`).run(...userIds);
        // حذف حساباتهم
        sqlite.prepare(`DELETE FROM users WHERE id IN (${userIds.map(()=>'?').join(',')})`).run(...userIds);
      }
      // حذف المنصب نفسه
      sqlite.prepare(`DELETE FROM evaluator_positions WHERE id = ?`).run(id);
    });
    tx();

    res.json({ ok:true, deletedUsers: userIds.length });
  } catch (e) {
    res.status(500).json({ ok:false, error:'evaluator_positions_delete_error' });
  }
});

app.delete('/api/evaluator_positions/:id', requireAuth(['admin']), (req, res)=>{
  req.url = `/api/evaluator-positions/${req.params.id}`;
  app._router.handle(req, res, () => res.status(404).json({ ok:false, error:'not_found' }));
});
app.delete('/api/evaluatorPositions/:id', requireAuth(['admin']), (req, res)=>{
  req.url = `/api/evaluator-positions/${req.params.id}`;
  app._router.handle(req, res, () => res.status(404).json({ ok:false, error:'not_found' }));
});
// ==== Health ====
app.get('/health', (_req, res) => res.json({ ok: true }));

// ==== رفع متقدم + CV ====
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 10 * 1024 * 1024 }
});

app.post('/api/first', requireAuth(['data_entry', 'admin']), upload.single('cvFile'), (req, res) => {
  if (!ensureDb(res)) return;
  try {
    const candidateName = (req.body.candidateName || '').trim();
    const positionName  = (req.body.position || '').trim();
    if (!candidateName) throw new Error('candidateName مطلوب');
    if (!positionName)  throw new Error('position مطلوب');

    const file = req.file || null;
    if (!file) throw new Error('cvFile (PDF) مطلوب');
    if (file.mimetype !== 'application/pdf') throw new Error('الملف يجب أن يكون PDF');

    const stmt = sqlite.prepare(
      `INSERT INTO first (candidate_name, position_name, cv_file, cv_filename, cv_mime, cv_size)
       VALUES (?, ?, ?, ?, ?, ?)`
    );
    const info = stmt.run(
      candidateName,
      positionName,
      file.buffer,
      file.originalname,
      file.mimetype,
      file.size
    );
    res.status(201).json({ ok: true, id: info.lastInsertRowid });
  } catch (err) {
    console.error(err);
    res.status(400).json({ ok: false, error: String(err.message || 'bad_request') });
  }
});

// ==== CV عرض/تنزيل ====
app.get('/api/first/cv/:id', (req, res) => {
  if (!sqlite) return res.status(404).send('CV not found');
  try {
    const id = Number(req.params.id);
    if (!Number.isFinite(id)) return res.status(400).send('bad_id');
    const row = sqlite.prepare(`SELECT cv_file, cv_filename, cv_mime FROM first WHERE id = ?`).get(id);
    if (!row || !row.cv_file) return res.status(404).send('CV not found');
    res.setHeader('Content-Type', row.cv_mime || 'application/pdf');
    res.setHeader('Content-Disposition', `inline; filename="${row.cv_filename || 'cv.pdf'}"`);
    res.setHeader('Cache-Control', 'private, max-age=300');
    res.send(row.cv_file);
  } catch (err) {
    console.error(err);
    res.status(500).send('server_error');
  }
});
// Alias: نفس العملية لكن بمسار معكوس /api/first/:id/cv
app.get('/api/first/:id/cv', (req, res) => {
  if (!sqlite) return res.status(404).send('CV not found');
  try {
    const id = Number(req.params.id);
    if (!Number.isFinite(id)) return res.status(400).send('bad_id');
    const row = sqlite.prepare(`SELECT cv_file, cv_filename, cv_mime FROM first WHERE id = ?`).get(id);
    if (!row || !row.cv_file) return res.status(404).send('CV not found');
    res.setHeader('Content-Type', row.cv_mime || 'application/pdf');
    res.setHeader('Content-Disposition', `inline; filename="${row.cv_filename || 'cv.pdf'}"`);
    res.setHeader('Cache-Control', 'private, max-age=300');
    res.send(row.cv_file);
  } catch (err) {
    console.error(err);
    res.status(500).send('server_error');
  }
});

app.head('/api/first/cv/:id', (req, res) => {
  if (!sqlite) return res.status(404).end();
  try {
    const id = Number(req.params.id);
    if (!Number.isFinite(id)) return res.status(400).end();
    const row = sqlite.prepare(`SELECT cv_filename, cv_mime FROM first WHERE id = ?`).get(id);
    if (!row) return res.status(404).end();
    res.setHeader('Content-Type', row.cv_mime || 'application/pdf');
    res.setHeader('Content-Disposition', `inline; filename="${row.cv_filename || 'cv.pdf'}"`);
    res.setHeader('Cache-Control', 'private, max-age=300');
    res.status(200).end();
  } catch (e) {
    console.error(e);
    res.status(500).end();
  }
});

// ==== إضافة تقييم ====
app.post('/api/evaluations', requireAuth(['evaluator', 'admin']), (req, res) => {
  if (!ensureDb(res)) return;
  try {
    const b = req.body ?? {};
    const need = (k,msg)=>{ if(!b[k] || String(b[k]).trim()==='') throw new Error(msg); };
    need('interviewNumber','interviewNumber مطلوب');
    need('date','date مطلوب (YYYY-MM-DD)');
    need('recommendation','recommendation مطلوب (accept/hold/reject)');
    if (!['accept','hold','reject'].includes(b.recommendation || '')) {
      throw new Error('recommendation يجب أن تكون accept/hold/reject');
    }

    const firstId = Number(b.interviewNumber);
    const frow = sqlite.prepare(
      `SELECT id AS interview_number, candidate_name, position_name FROM first WHERE id = ?`
    ).get(firstId);
    if (!frow) throw new Error('interviewNumber غير موجود في جدول first');

    // job number
    const comp = sqlite.prepare(
      `SELECT COUNT(*) AS c FROM first WHERE position_name = ? AND id <= ?`
    ).get(frow.position_name, firstId);
    const computedJob = Number(comp?.c || 0);
    const jobNumber = (b.jobNumber!=null && String(b.jobNumber).trim()!=='') ? Number(b.jobNumber) : computedJob;
    if (!Number.isFinite(jobNumber)) throw new Error('تعذر تحديد job_number');

    // evaluator resolution - أولوية للجلسة، ثم inviteToken
    let evaluatorId = safeNum(b.evaluatorId);
    let evaluatorName = b.evaluatorName ?? null;
    const authHeader = req.headers.authorization || '';
    const sessionToken = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null;
    if (sessionToken) {
      const sess = sqlite.prepare(`SELECT s.*, u.id AS user_id, u.name, u.email, u.role FROM sessions s JOIN users u ON s.user_id = u.id WHERE s.token = ? AND datetime(s.expires_at) > datetime('now')`).get(sessionToken);
      if (sess) {
        evaluatorId = sess.user_id;
        if (!evaluatorName) evaluatorName = sess.name;
      }
    }
    const inviteToken = (b.inviteToken || '').trim();
    if (!evaluatorId && inviteToken) {
      const tok = sqlite.prepare(`SELECT * FROM invite_tokens WHERE token = ? AND first_id = ? AND (expires_at IS NULL OR datetime(expires_at) > datetime('now'))`).get(inviteToken, firstId);
      if (!tok) throw new Error('inviteToken غير صالح');
      if (tok.evaluator_email) {
        const u = sqlite.prepare(`SELECT * FROM users WHERE email = ?`).get(tok.evaluator_email);
        if (u) evaluatorId = u.id; else {
          const ins = sqlite.prepare(`INSERT INTO users (name, email, role) VALUES (?, ?, 'evaluator')`).run(tok.evaluator_name ?? null, tok.evaluator_email);
          evaluatorId = Number(ins.lastInsertRowid);
        }
      }
      if (!evaluatorId && tok.evaluator_name) {
        const ins = sqlite.prepare(`INSERT INTO users (name, role) VALUES (?, 'evaluator')`).run(tok.evaluator_name);
        evaluatorId = Number(ins.lastInsertRowid);
      }
      if (!evaluatorName) evaluatorName = tok.evaluator_name ?? null;
    }

    // optional round number
    const roundNo = b.roundNo ? Number(b.roundNo) : 1;

    const I = (v)=> (v===null||v===undefined||v===''? null : Number.isFinite(Number(v)) ? Number(v) : null);

    // enforce uniqueness for (interview_number, evaluator_id, round_no)
    if (evaluatorId != null) {
      const existing = sqlite.prepare(`SELECT id FROM evaluations WHERE interview_number = ? AND COALESCE(evaluator_id,-1)=COALESCE(?, -1) AND COALESCE(round_no,1)=COALESCE(?,1)`).get(firstId, evaluatorId, roundNo);
      if (existing) throw new Error('تم تسجيل تقييم سابق لهذا المقيم في نفس الجولة');
    }

    const payloadMetrics = {
      tech: I(b.tech), iq: I(b.iq), communication: I(b.communication), growth: I(b.growth), discipline: I(b.discipline),
      customLabel1: b.customLabel1 ?? null, customScore1: I(b.customScore1),
      customLabel2: b.customLabel2 ?? null, customScore2: I(b.customScore2),
      customLabel3: b.customLabel3 ?? null, customScore3: I(b.customScore3),
      customLabel4: b.customLabel4 ?? null, customScore4: I(b.customScore4),
      customLabel5: b.customLabel5 ?? null, customScore5: I(b.customScore5)
    };
    const metricsJson = JSON.stringify(payloadMetrics);

    const stmt = sqlite.prepare(`
      INSERT INTO evaluations (
        interview_number, interview_date, candidate, "position", job_number,
        tech, iq, communication, growth, discipline,
        custom_label1, custom_score1,
        custom_label2, custom_score2,
        custom_label3, custom_score3,
        custom_label4, custom_score4,
        custom_label5, custom_score5,
        report, recommendation, rec_notes,
        evaluator_name, evaluator_title,
        evaluator_id, round_no, metrics_json
      ) VALUES (
        ?, ?, ?, ?, ?,
        ?, ?, ?, ?, ?,
        ?, ?,
        ?, ?,
        ?, ?,
        ?, ?,
        ?, ?,
        ?, ?, ?,
        ?, ?,
        ?, ?, ?
      )
    `);

    const info = stmt.run(
      firstId,
      String(b.date).trim(),
      (b.candidate ?? frow.candidate_name ?? null),
      (b.position  ?? frow.position_name  ?? null),
      jobNumber,
      I(b.tech), I(b.iq), I(b.communication), I(b.growth), I(b.discipline),
      b.customLabel1 ?? null, I(b.customScore1),
      b.customLabel2 ?? null, I(b.customScore2),
      b.customLabel3 ?? null, I(b.customScore3),
      b.customLabel4 ?? null, I(b.customScore4),
      b.customLabel5 ?? null, I(b.customScore5),
      b.report ?? null,
      b.recommendation,
      b.recNotes ?? null,
      b.evaluatorName ?? null,
      b.evaluatorTitle ?? null,
      evaluatorId ?? null,
      Number.isFinite(roundNo) ? roundNo : null,
      metricsJson
    );

    res.status(201).json({ ok:true, id: info.lastInsertRowid });
  } catch (err) {
    console.error(err);
    res.status(400).json({ ok:false, error: String(err.message || 'bad_request') });
  }
});

// ==== قراءة آخر 100 تقييم ====
app.get('/api/evaluations', (_req,res)=>{
  if (!ensureDb(res)) return;
  try{
    const rows = sqlite.prepare(`
      SELECT *
      FROM evaluations
      ORDER BY datetime(created_at) DESC
      LIMIT 100
    `).all();
    res.json({ ok:true, data: rows });
  }catch(e){
    console.error(e);
    res.status(500).json({ ok:false, error:'db_error' });
  }
});

// تقييمات المرشح + ملخص تجميعي
app.get('/api/first/:id/evaluations', (req, res)=>{
  if (!ensureDb(res)) return;
  try{
    const id = Number(req.params.id);
    if (!Number.isFinite(id)) return res.status(400).json({ ok:false, error:'bad_id' });
    const list = sqlite.prepare(`SELECT * FROM evaluations WHERE interview_number = ? ORDER BY datetime(created_at) DESC`).all(id);
    const metricsKeys = ['tech','iq','communication','growth','discipline'];
    const agg = {};
    metricsKeys.forEach(k=>{ agg[k] = avg(list.map(r => safeNum(r[k])) ) });
    const recCounts = { accept:0, hold:0, reject:0 };
    list.forEach(r=>{ const v=(r.recommendation||'').trim(); if(v in recCounts) recCounts[v]++; });
    const data = { list, aggregate: { averages: agg, recommendations: recCounts, total: list.length } };
    res.json({ ok:true, data });
  }catch(e){
    console.error(e);
    res.status(500).json({ ok:false, error:'db_error' });
  }
});

// ==== تعديل/حذف تقييم ====
app.patch('/api/evaluations/:id', requireAuth(['admin']), (req, res)=>{
  if (!ensureDb(res)) return;
  try{
    const id = Number(req.params.id);
    if (!Number.isFinite(id)) return res.status(400).json({ ok:false, error:'bad_id' });
    const fields = ['interview_date','candidate','position','job_number','report','recommendation','rec_notes','evaluator_name','evaluator_title'];
    const sets = [];
    const vals = [];
    fields.forEach(f=>{ if (Object.prototype.hasOwnProperty.call(req.body, f)) { sets.push(`${f} = ?`); vals.push(req.body[f]); } });
    if (!sets.length) return res.status(400).json({ ok:false, error:'nothing_to_update' });
    vals.push(id);
    sqlite.prepare(`UPDATE evaluations SET ${sets.join(', ')} WHERE id = ?`).run(...vals);
    res.json({ ok:true });
  }catch(e){ res.status(500).json({ ok:false, error:'db_error' }); }
});

app.delete('/api/evaluations/:id', requireAuth(['admin']), (req, res)=>{
  if (!ensureDb(res)) return;
  try{
    const id = Number(req.params.id);
    if (!Number.isFinite(id)) return res.status(400).json({ ok:false, error:'bad_id' });
    sqlite.prepare(`DELETE FROM evaluations WHERE id = ?`).run(id);
    res.json({ ok:true });
  }catch(e){ res.status(500).json({ ok:false, error:'db_error' }); }
});

// ==== APIs لواجهة first ====
app.get('/api/first/positions', (_req, res) => {
  if (!ensureDb(res)) return;
  try {
    const rows = sqlite.prepare(`
      SELECT DISTINCT position_name 
      FROM first 
      WHERE position_name IS NOT NULL AND position_name <> '' 
      ORDER BY position_name
    `).all();
    res.json({ ok: true, data: rows.map(r => r.position_name) });
  } catch (e) {
    console.error(e);
    res.status(500).json({ ok: false, error: 'db_error' });
  }
});

app.get('/api/first/candidates', (req, res) => {
  if (!ensureDb(res)) return;
  try {
    const pos = (req.query.position || '').trim();
    if (!pos) return res.status(400).json({ ok: false, error: 'position_required' });
    const rows = sqlite.prepare(
      `SELECT id, candidate_name FROM first WHERE position_name = ? ORDER BY candidate_name`
    ).all(pos);
    res.json({ ok: true, data: rows });
  } catch (e) {
    console.error(e);
    res.status(500).json({ ok: false, error: 'db_error' });
  }
});

// ==== إدارة سجلات first (عرض/تعديل/حذف) ====
app.get('/api/first', requireAuth(['admin','data_entry']), (req, res)=>{
  if (!ensureDb(res)) return;
  try{
    const rows = sqlite.prepare(`
      SELECT
        f.id,
        f.candidate_name,
        f.position_name,
        f.created_at,
        (
          SELECT COUNT(*)
          FROM first f2
          WHERE f2.position_name = f.position_name
            AND f2.id <= f.id
        ) AS job_number
      FROM first f
      ORDER BY datetime(f.created_at) DESC
      LIMIT 100
    `).all();
    res.json({ ok:true, data: rows });
  }catch(e){ res.status(500).json({ ok:false, error:'db_error' }); }
});

app.patch('/api/first/:id', requireAuth(['admin','data_entry']), (req, res)=>{
  if (!ensureDb(res)) return;
  try{
    const id = Number(req.params.id);
    if (!Number.isFinite(id)) return res.status(400).json({ ok:false, error:'bad_id' });
    const name = (req.body?.candidateName ?? '').toString().trim();
    const position = (req.body?.position ?? '').toString().trim();
    if (!name && !position) return res.status(400).json({ ok:false, error:'nothing_to_update' });
    const row = sqlite.prepare(`SELECT id FROM first WHERE id = ?`).get(id);
    if (!row) return res.status(404).json({ ok:false, error:'not_found' });
    if (name) sqlite.prepare(`UPDATE first SET candidate_name = ? WHERE id = ?`).run(name, id);
    if (position) sqlite.prepare(`UPDATE first SET position_name = ? WHERE id = ?`).run(position, id);
    res.json({ ok:true });
  }catch(e){ res.status(500).json({ ok:false, error:'db_error' }); }
});

// تم تعطيل حذف سجلات المتقدمين بناءً على طلب العميل
app.delete('/api/first/:id', requireAuth(['admin']), (_req, res)=>{
  return res.status(403).json({ ok:false, error:'delete_disabled' });
});

// ==== تحديث ملف CV لسجل متقدم ====
app.post('/api/first/:id/cv', requireAuth(['admin','data_entry']), upload.single('cvFile'), (req, res) => {
  if (!ensureDb(res)) return;
  try {
    const id = Number(req.params.id);
    if (!Number.isFinite(id)) return res.status(400).json({ ok:false, error:'bad_id' });
    const row = sqlite.prepare(`SELECT id FROM first WHERE id = ?`).get(id);
    if (!row) return res.status(404).json({ ok:false, error:'not_found' });
    const file = req.file || null;
    if (!file) return res.status(400).json({ ok:false, error:'cv_required' });
    if (file.mimetype !== 'application/pdf') return res.status(400).json({ ok:false, error:'pdf_only' });
    sqlite.prepare(`UPDATE first SET cv_file = ?, cv_filename = ?, cv_mime = ?, cv_size = ? WHERE id = ?`)
      .run(file.buffer, file.originalname, file.mimetype, file.size, id);
    res.json({ ok:true });
  } catch (e) {
    console.error(e);
    res.status(500).json({ ok:false, error:'cv_update_error' });
  }
});
// Alias: POST /api/first/cv/:id (نفس الوظيفة)
app.post('/api/first/cv/:id', requireAuth(['admin','data_entry']), upload.single('cvFile'), (req, res) => {
  if (!ensureDb(res)) return;
  try {
    const id = Number(req.params.id);
    if (!Number.isFinite(id)) return res.status(400).json({ ok:false, error:'bad_id' });
    const row = sqlite.prepare(`SELECT id FROM first WHERE id = ?`).get(id);
    if (!row) return res.status(404).json({ ok:false, error:'not_found' });
    const file = req.file || null;
    if (!file) return res.status(400).json({ ok:false, error:'cv_required' });
    if (file.mimetype !== 'application/pdf') return res.status(400).json({ ok:false, error:'pdf_only' });
    sqlite.prepare(`UPDATE first SET cv_file = ?, cv_filename = ?, cv_mime = ?, cv_size = ? WHERE id = ?`)
      .run(file.buffer, file.originalname, file.mimetype, file.size, id);
    res.json({ ok:true });
  } catch (e) {
    console.error(e);
    res.status(500).json({ ok:false, error:'cv_update_error' });
  }
});
app.get('/api/first/candidate/:id', (req, res) => {
  if (!ensureDb(res)) return;
  try {
    const id = Number(req.params.id);
    if (!Number.isFinite(id)) return res.status(400).json({ ok: false, error: 'bad_id' });
    const c = sqlite.prepare(`
      SELECT f.id AS interview_number,
             f.candidate_name,
             f.position_name,
             (SELECT COUNT(*) FROM first f2 WHERE f2.position_name = f.position_name AND f2.id <= f.id) AS job_number,
             f.cv_file, f.cv_filename, f.cv_mime
      FROM first f
      WHERE f.id = ?
    `).get(id);
    if (!c) return res.status(404).json({ ok: false, error: 'not_found' });
    res.json({
      ok: true,
      data: {
        interviewNumber: c.interview_number,
        jobNumber: c.job_number,
        candidateName: c.candidate_name,
        position: c.position_name,
        cvUrl: c.cv_file ? `/api/first/cv/${c.interview_number}` : null
      }
    });
  } catch (e) {
    console.error(e);
    res.status(500).json({ ok: false, error: 'db_error' });
  }
});

// ==== تقديم ملفات الواجهة ====
const publicDir = path.join(__dirname, 'public');
app.use(express.static(publicDir, { index: false }));

// config.js ديناميكي (يجعل الواجهة تضرب نفس الأصل)
app.get('/config.js', (req, res) => {
  res
    .type('application/javascript')
    .send(`window.API_BASE='${req.protocol}://${req.get('host')}';`);
});

// favicon افتراضي لتجنب 404 في المتصفح
app.get('/favicon.ico', (_req, res) => res.status(204).end());

// صفحات الواجهة
app.get('/login', (_req, res) => res.sendFile(path.join(publicDir, 'login.html')));
app.get('/index', (_req, res) => res.sendFile(path.join(publicDir, 'index.html')));
app.get('/first', (_req, res) => res.sendFile(path.join(publicDir, 'first.html')));
app.get('/evaluations', (_req, res) => res.sendFile(path.join(publicDir, 'evaluations.html')));
app.get('/home', (_req, res) => res.redirect('/login'));
app.get('/', (_req, res) => res.sendFile(path.join(publicDir, 'login.html')));


// ==== 404 لمسارات /api غير المعروفة (يأتي أخيرًا) ====
app.use('/api', (_req,res)=> res.status(404).json({ ok:false, error:'not_found' }));

// إنشاء روابط دعوة للمقيمين (اختياري)
app.post('/api/invites', requireAuth(['data_entry', 'admin']), (req, res)=>{
  if (!ensureDb(res)) return;
  try{
    const b = req.body ?? {};
    const firstId = Number(b.firstId);
    if (!Number.isFinite(firstId)) throw new Error('firstId مطلوب');
    const f = sqlite.prepare(`SELECT id FROM first WHERE id = ?`).get(firstId);
    if (!f) throw new Error('first غير موجود');

    const evaluators = Array.isArray(b.evaluators) ? b.evaluators : [];
    if (!evaluators.length) throw new Error('قائمة المقيمين مطلوبة');

    const expiresAt = b.expiresAt || null; // نص بصيغة تاريخ SQLite إن أردت
    const out = [];
    const ins = sqlite.prepare(`INSERT INTO invite_tokens (token, first_id, evaluator_name, evaluator_email, expires_at) VALUES (?,?,?,?,?)`);
    evaluators.forEach(ev => {
      const token = genToken();
      ins.run(token, firstId, (ev.name||null), (ev.email||null), expiresAt);
      out.push({ token, url: `${req.protocol}://${req.get('host')}/index?candidateId=${encodeURIComponent(firstId)}&inviteToken=${encodeURIComponent(token)}` });
    });
    res.status(201).json({ ok:true, invites: out });
  }catch(e){
    console.error(e);
    res.status(400).json({ ok:false, error: String(e.message||'bad_request') });
  }
});

// ==== تشغيل السيرفر ====
const PORT = process.env.PORT || 4000;
const HOST = process.env.HOST || '0.0.0.0';
app.listen(PORT, HOST, () => {
  const shownHost = HOST === '0.0.0.0' ? 'localhost' : HOST;
  console.log(`API/UI on http://${shownHost}:${PORT}`);
});
