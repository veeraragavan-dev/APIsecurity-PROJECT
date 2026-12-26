const express = require('express');
const { v4: uuidv4 } = require('uuid');
const db = require('../db');
const { authenticateToken } = require('../middleware/auth');
const { runApiSecurityScan } = require('../services/apiScanner');

const router = express.Router();

router.post('/run', authenticateToken, async (req, res) => {
  const { targetUrl, authorized } = req.body || {};
  if (!targetUrl || !/^https?:\/\/.+/i.test(targetUrl)) {
    return res.status(400).json({ error: 'A valid HTTP/HTTPS targetUrl is required.' });
  }
  if (!authorized) {
    return res.status(400).json({ error: 'You must confirm you own or are authorized to test this API.' });
  }

  try {
    const result = await runApiSecurityScan(targetUrl);
    const scanId = uuidv4();

    db.prepare(
      'INSERT INTO api_scans (id, user_id, target_url, status, score, endpoints_tested, summary) VALUES (?, ?, ?, ?, ?, ?, ?)'
    ).run(scanId, req.user.id, result.target_url, 'completed', result.score, result.endpoints_tested, result.summary);

    const insertVuln = db.prepare(
      'INSERT INTO vulnerabilities (id, scan_id, title, severity, category, endpoint, method, description, remediation, ai_analysis) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
    );

    for (const f of result.findings) {
      insertVuln.run(
        uuidv4(),
        scanId,
        f.title,
        f.severity,
        f.category,
        f.endpoint,
        f.method,
        f.description,
        f.remediation,
        f.ai_analysis
      );
    }

    db.prepare('INSERT INTO scan_history (id, user_id, scan_id, action, details) VALUES (?, ?, ?, ?, ?)').run(
      uuidv4(),
      req.user.id,
      scanId,
      'API_SCAN_COMPLETED',
      result.summary
    );

    res.status(201).json({ scanId, ...result });
  } catch (err) {
    res.status(502).json({ error: err.message || 'Failed to scan target URL.' });
  }
});

router.get('/', authenticateToken, (req, res) => {
  const scans = db
    .prepare('SELECT * FROM api_scans WHERE user_id = ? ORDER BY created_at DESC LIMIT 50')
    .all(req.user.id);
  res.json({ scans });
});

router.get('/history', authenticateToken, (req, res) => {
  const history = db
    .prepare('SELECT * FROM scan_history WHERE user_id = ? ORDER BY created_at DESC LIMIT 100')
    .all(req.user.id);
  res.json({ history });
});

router.get('/:id', authenticateToken, (req, res) => {
  const scan = db.prepare('SELECT * FROM api_scans WHERE id = ? AND user_id = ?').get(req.params.id, req.user.id);
  if (!scan) return res.status(404).json({ error: 'Scan not found' });

  const vulnerabilities = db
    .prepare('SELECT * FROM vulnerabilities WHERE scan_id = ? ORDER BY created_at DESC')
    .all(scan.id);
  res.json({ scan, vulnerabilities });
});

module.exports = router;
