// server.js
import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import multer from 'multer';
import path from 'path';
import { fileURLToPath } from 'url';
import fs from 'fs';
import Database from 'better-sqlite3';
import express from 'express';
import path from 'path';
import { fileURLToPath } from 'url';
import cors from 'cors';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
app.use(cors());
app.use(express.json());

// هذا السطر لتقديم واجهات HTML
app.use(express.static(path.join(__dirname, 'public')));

// لتوجيه /index و /first و /evaluations إلى صفحاتها
app.get('/index', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));
app.get('/first', (req, res) => res.sendFile(path.join(__dirname, 'public', 'first.html')));
app.get('/evaluations', (req, res) => res.sendFile(path.join(__dirname, 'public', 'evaluations.html')));


// ====== مسارات محلية للملفات ======
const __filename = fileURLToPath(import.meta.url);
const __dirname  = path.dirname(__filename);

// ====== اتصال قاعدة البيانات (SQLite) ======
const dataDir = path.join(__dirname, 'data');
if (!fs.existsSync(dataDir)) fs.mkdirSync(dataDir);
const dbPath = path.join(dataDir, 'hr.sqlite');
const sqlite = new Database(dbPath);
sqlite.pragma('journal_mode = WAL');
sqlite.pragma('foreign_keys = ON');

// إنشاء الجداول إن لم تكن موجودة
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
  "position"      TEXT,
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
  created_at       TEXT DEFAULT (datetime('now'))
);

-- توافقية مع الاسم القديم (إن وُجد "evalotion")
CREATE VIEW IF NOT EXISTS evalotion AS
  SELECT * FROM evaluations;
`);

// ====== إعداد التطبيق ======
const app = express();

// ---------- CORS (معدل ليعمل داخل الشبكة) ----------
const allowList = [
  /^http:\/\/10\.\d{1,3}\.\d{1,3}\.\d{1,3}(:\d+)?$/,
  /^http:\/\/192\.168\.\d{1,3}\.\d{1,3}(:\d+)?$/,
  /^http:\/\/172\.(1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}(:\d+)?$/,
  /^http:\/\/localhost(:\d+)?$/,
  /^http:\/\/127\.0\.0\.1(:\d+)?$/
];

const corsOpts = {
  origin: (origin, cb) => {
    if (!origin) return cb(null, true); // طلب من نفس الجهاز أو بدون Origin
    const ok = allowList.some(re => re.test(origin));
    cb(null, ok);
  },
  credentials: true,
  methods: ['GET', 'POST', 'HEAD', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization']
};

app.use(cors(corsOpts));
app.options('*', cors(corsOpts));

app.use(express.json({ limit: '10mb' }));

// ====== Health check ======
app.get('/health', (_, res) => res.json({ ok: true }));

// ===============================
// 1) إدخال متقدّم جديد + رفع CV (BLOB في SQLite)
// ===============================
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 10 * 1024 * 1024 }, // 10MB
});

app.post('/api/first', upload.single('cvFile'), async (req, res) => {
  try {
    const candidateName = (req.body.candidateName || '').trim();
    const positionName  = (req.body.position || '').trim();

    if (!candidateName) throw new Error('candidateName مطلوب');
    if (!positionName)  throw new Error('position مطلوب');

    const file = req.file || null;
    if (!file) throw new Error('cvFile (PDF) مطلوب');
    if (file.mimetype !== 'application/pdf') {
      throw new Error('الملف يجب أن يكون PDF');
    }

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

// تنزيل/عرض ملف السيرة الذاتية (GET + HEAD)
app.get('/api/first/cv/:id', async (req, res) => {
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

// دعم HEAD للـ CV
app.head('/api/first/cv/:id', async (req, res) => {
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

// ===============================
// 2) إدخال تقييم جديد (مع job_number مُحتسَب تلقائيًا)
// ===============================
app.post('/api/evaluations', async (req, res) => {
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
    const frow = sqlite.prepare(`SELECT id AS interview_number, candidate_name, position_name FROM first WHERE id = ?`).get(firstId);
    if (!frow) throw new Error('interviewNumber غير موجود في جدول first');
    const comp = sqlite.prepare(`SELECT COUNT(*) AS c FROM first WHERE position_name = ? AND id <= ?`).get(frow.position_name, firstId);
    const computedJob = Number(comp?.c || 0);
    const jobNumber =
      (b.jobNumber !== undefined && b.jobNumber !== null && String(b.jobNumber).trim() !== '')
        ? Number(b.jobNumber)
        : computedJob;

    if (!Number.isFinite(jobNumber)) {
      throw new Error('تعذر تحديد job_number');
    }

    const I = (v)=> (v===null||v===undefined||v===''? null : Number.isFinite(Number(v)) ? Number(v) : null);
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
        evaluator_name, evaluator_title
      ) VALUES (
        ?, ?, ?, ?, ?,
        ?, ?, ?, ?, ?,
        ?, ?,
        ?, ?,
        ?, ?,
        ?, ?,
        ?, ?,
        ?, ?, ?,
        ?, ?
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
      b.evaluatorTitle ?? null
    );
    res.status(201).json({ ok:true, id: info.lastInsertRowid });
  } catch (err) {
    console.error(err);
    res.status(400).json({ ok:false, error: String(err.message || 'bad_request') });
  }
});

// قراءة آخر 100 تقييم
app.get('/api/evaluations', async (_req,res)=>{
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

// ===============================
// 3) APIs لواجهة first
// ===============================
app.get('/api/first/positions', async (_req, res) => {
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

app.get('/api/first/candidates', async (req, res) => {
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

app.get('/api/first/candidate/:id', async (req, res) => {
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

// ===============================
// تقديم الواجهات كملفات ثابتة + config.js + روابط ودّية
// ===============================
const publicDir = path.join(__dirname, 'public');
app.use(express.static(publicDir));

// config.js لتعيين API_BASE أوتوماتيكياً
app.get('/config.js', (req, res) => {
  res
    .type('application/javascript')
    .send(`window.API_BASE='${req.protocol}://${req.get('host')}';`);
});

app.get('/first', (_req, res) => res.sendFile(path.join(publicDir, 'first.html')));
app.get('/index', (_req, res) => res.sendFile(path.join(publicDir, 'index.html')));
app.get('/evaluations', (_req, res) => res.sendFile(path.join(publicDir, 'evaluations.html')));
app.get('/', (_req, res) => res.redirect('/index'));

// 404 بسيط للـ API
app.use('/api', (_req,res)=> res.status(404).json({ ok:false, error:'not_found' }));

// ===============================
// تشغيل السيرفر
// ===============================
const PORT = process.env.PORT || 4000;
const HOST = process.env.HOST || '0.0.0.0';
app.listen(PORT, HOST, () => console.log(`API/UI on http://${HOST === '0.0.0.0' ? 'localhost' : HOST}:${PORT}`));
