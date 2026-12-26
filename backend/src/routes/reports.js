const express = require('express');
const { v4: uuidv4 } = require('uuid');
const db = require('../db');
const { authenticateToken } = require('../middleware/auth');
const { chatAssistant } = require('../services/aiEngine');

const router = express.Router();

// Dashboard overview stats
router.get('/dashboard', authenticateToken, (req, res) => {
  const scansCount = db.prepare('SELECT COUNT(*) as c FROM api_scans WHERE user_id = ?').get(req.user.id).c;
  const vulnsCount = db
    .prepare('SELECT COUNT(*) as c FROM vulnerabilities v JOIN api_scans s ON v.scan_id = s.id WHERE s.user_id = ?')
    .get(req.user.id).c;
  const devicesCount = db.prepare('SELECT COUNT(*) as c FROM endpoint_devices WHERE user_id = ?').get(req.user.id).c;
  const alertsCount = db
    .prepare('SELECT COUNT(*) as c FROM security_alerts WHERE user_id = ? AND resolved = 0')
    .get(req.user.id).c;

  const recentScans = db
    .prepare('SELECT id, target_url, score, endpoints_tested, created_at FROM api_scans WHERE user_id = ? ORDER BY created_at DESC LIMIT 5')
    .all(req.user.id);

  const recentAlerts = db
    .prepare('SELECT id, severity, title, created_at FROM security_alerts WHERE user_id = ? ORDER BY created_at DESC LIMIT 5')
    .all(req.user.id);

  res.json({
    stats: { scansCount, vulnsCount, devicesCount, alertsCount },
    recentScans,
    recentAlerts
  });
});

// Generate a unified security report
router.post('/generate', authenticateToken, (req, res) => {
  const { title, type } = req.body || {};
  const scans = db.prepare('SELECT * FROM api_scans WHERE user_id = ? ORDER BY created_at DESC LIMIT 10').all(req.user.id);
  const alerts = db.prepare('SELECT * FROM security_alerts WHERE user_id = ? ORDER BY created_at DESC LIMIT 20').all(req.user.id);

  const reportId = uuidv4();
  const reportTitle = title || `Security Assessment Report (${new Date().toISOString().slice(0, 10)})`;
  const content = {
    generatedAt: new Date().toISOString(),
    totalScans: scans.length,
    totalAlerts: alerts.length,
    scans,
    alerts
  };

  db.prepare('INSERT INTO reports (id, user_id, title, type, target, content_json) VALUES (?, ?, ?, ?, ?, ?)').run(
    reportId,
    req.user.id,
    reportTitle,
    type || 'unified',
    'All Assets',
    JSON.stringify(content)
  );

  res.status(201).json({ id: reportId, title: reportTitle, type: type || 'unified', content });
});

router.get('/', authenticateToken, (req, res) => {
  const reports = db
    .prepare('SELECT id, title, type, target, content_json, created_at FROM reports WHERE user_id = ? ORDER BY created_at DESC LIMIT 50')
    .all(req.user.id);
  res.json({ reports });
});

// AI Security Assistant chat
router.post('/assistant', authenticateToken, async (req, res) => {
  const { question } = req.body || {};
  if (!question) return res.status(400).json({ error: 'question is required.' });

  const scansCount = db.prepare('SELECT COUNT(*) as c FROM api_scans WHERE user_id = ?').get(req.user.id).c;
  const alertsCount = db.prepare('SELECT COUNT(*) as c FROM security_alerts WHERE user_id = ? AND resolved = 0').get(req.user.id).c;

  const reply = await chatAssistant(question, { scansCount, alertsCount });
  res.json(reply);
});

module.exports = router;
