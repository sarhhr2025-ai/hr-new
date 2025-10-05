// server.js
require('dotenv').config();
const express = require('express');
const cors = require('cors');
const { Pool } = require('pg');

const app = express();

// Middlewares (مرّة واحدة فقط)
app.use(cors({ origin: '*' }));
app.use(express.json({ limit: '1mb' }));

// اتصال قاعدة البيانات
const pool = new Pool({ connectionString: process.env.DATABASE_URL });

// Health
app.get('/api/health', async (_req, res) => {
  try {
    await pool.query('SELECT 1');
    res.json({ ok: true, msg: 'API alive' });
  } catch (e) {
    console.error('HEALTH ERR:', e.message);
    res.status(500).json({ ok: false });
  }
});

// إدخال تقييم جديد (مطابق لجدولك فقط)
app.post('/api/evaluations', async (req, res) => {
  try {
    const d = req.body;

    // محوّلات
    const Str = v => (v === '' || v === undefined ? null : v);
    const Int = v => {
      if (v === '' || v === undefined || v === null) return null;
      const n = Number(v);
      return Number.isFinite(n) ? Math.round(n) : null; // avg_score عندك INTEGER
    };

    const sql = `
      INSERT INTO evaluations (
        candidate, position, interviewer_name, interviewer_title, eval_date,
        tech, iq, communication, growth, discipline,
        total_score, avg_score, grade, report, recommendation, rec_notes
      ) VALUES (
        $1,$2,$3,$4,$5,
        $6,$7,$8,$9,$10,
        $11,$12,$13,$14,$15,$16
      )
      RETURNING id, created_at
    `;

    const params = [
      Str(d.candidate),
      Str(d.position),
      Str(d.interviewerName),
      Str(d.interviewerTitle),
      Str(d.date),

      Int(d.tech),
      Int(d.iq),
      Int(d.communication),
      Int(d.growth),
      Int(d.discipline),

      Int(d.totalScoreRaw),
      Int(d.avgScoreRaw),         // لأن avg_score INTEGER عندك
      Str(d.grade || null),       // اختياري: لو تبغى تعبيه من الواجهة أرسله
      Str(d.report),
      Str(d.recommendation),
      Str(d.recNotes),
    ];

    const r = await pool.query(sql, params);
    return res.status(201).json({ ok: true, id: r.rows[0].id, created_at: r.rows[0].created_at });
  } catch (err) {
    console.error('POST /api/evaluations ERROR:', err.message);
    return res.status(500).json({ ok: false, error: 'DB_INSERT_FAILED' });
  }
});

// جلب أحدث التقييمات
app.get('/api/evaluations', async (req, res) => {
  try {
    const limit = Math.min(parseInt(req.query.limit || '50', 10), 200);
    const q = `
      SELECT id, interviewer_name, candidate, position, avg_score, created_at
      FROM evaluations
      ORDER BY id DESC
      LIMIT $1
    `;
    const r = await pool.query(q, [limit]);
    return res.json({ ok: true, items: r.rows });
  } catch (err) {
    console.error('GET /api/evaluations ERROR:', err.message);
    return res.status(500).json({ ok: false, error: 'DB_QUERY_FAILED' });
  }
});

// حذف سجل بالـ id
app.delete('/api/evaluations/:id', async (req, res) => {
  try {
    const id = Number(req.params.id);
    if (!Number.isFinite(id)) return res.status(400).json({ ok:false, error:'BAD_ID' });
    const r = await pool.query('DELETE FROM evaluations WHERE id = $1', [id]);
    res.json({ ok:true, deleted: r.rowCount });
  } catch (err) {
    console.error('DELETE /api/evaluations/:id ERROR:', err.message);
    res.status(500).json({ ok:false, error:'DB_DELETE_FAILED' });
  }
});

// حذف الكل + إعادة ترقيم التسلسل
app.delete('/api/evaluations', async (_req, res) => {
  try {
    const r = await pool.query('DELETE FROM evaluations');
    await pool.query("SELECT setval(pg_get_serial_sequence('evaluations','id'), 1, false)");
    res.json({ ok:true, deleted: r.rowCount, reset_sequence:true });
  } catch (err) {
    console.error('DELETE /api/evaluations ERROR:', err.message);
    res.status(500).json({ ok:false, error:'DB_TRUNCATE_FAILED' });
  }
});

// 404
app.use((_req, res) => res.status(404).json({ ok:false, error:'NOT_FOUND' }));

// تشغيل
const port = process.env.PORT || 4000;
app.listen(port, () => console.log(`API running on http://localhost:${port}`));
