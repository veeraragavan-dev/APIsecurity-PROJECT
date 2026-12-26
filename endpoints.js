const express = require('express');
const crypto = require('crypto');
const { v4: uuidv4 } = require('uuid');
const db = require('../db');
const { authenticateToken, authenticateAgent } = require('../middleware/auth');
const { analyzeEndpointMetrics } = require('../services/aiEngine');

const router = express.Router();

// Register a new desktop endpoint device
router.post('/devices', authenticateToken, (req, res) => {
  const { device_name, os, hostname, consent_given } = req.body || {};
  if (!device_name) return res.status(400).json({ error: 'device_name is required.' });
  if (!consent_given) return res.status(400).json({ error: 'User consent is required for transparent monitoring.' });

  const id = uuidv4();
  const agent_token = 'agt_' + crypto.randomBytes(24).toString('hex');

  db.prepare(
    'INSERT INTO endpoint_devices (id, user_id, device_name, os, hostname, agent_token, status, consent_given, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)'
  ).run(id, req.user.id, device_name.trim(), os || 'Unknown', hostname || 'unknown-host', agent_token, 'registered', 1);

  res.status(201).json({
    device: { id, device_name, os, hostname, agent_token, status: 'registered' }
  });
});

// List user's endpoint devices
router.get('/devices', authenticateToken, (req, res) => {
  const devices = db
    .prepare('SELECT id, device_name, os, hostname, agent_token, status, last_seen, created_at FROM endpoint_devices WHERE user_id = ? ORDER BY created_at DESC')
    .all(req.user.id);
  res.json({ devices });
});

// Ingest real-time metrics from desktop agent
router.post('/metrics', authenticateAgent, async (req, res) => {
  const { cpu_percent, ram_percent, disk_percent, network_rx_kb, network_tx_kb, top_processes, os, hostname } = req.body || {};

  const metricId = uuidv4();
  db.prepare(
    'INSERT INTO system_metrics (id, device_id, cpu_percent, ram_percent, disk_percent, network_rx_kb, network_tx_kb, top_processes_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
  ).run(
    metricId,
    req.device.id,
    Number(cpu_percent) || 0,
    Number(ram_percent) || 0,
    Number(disk_percent) || 0,
    Number(network_rx_kb) || 0,
    Number(network_tx_kb) || 0,
    JSON.stringify(top_processes || [])
  );

  db.prepare('UPDATE endpoint_devices SET status = ?, os = COALESCE(?, os), hostname = COALESCE(?, hostname), last_seen = CURRENT_TIMESTAMP WHERE id = ?').run(
    'online',
    os || null,
    hostname || null,
    req.device.id
  );

  const anomalies = await analyzeEndpointMetrics(
    { cpu_percent: Number(cpu_percent) || 0, ram_percent: Number(ram_percent) || 0, disk_percent: Number(disk_percent) || 0, top_processes: top_processes || [] },
    req.device.device_name
  );

  const insertAlert = db.prepare(
    'INSERT INTO security_alerts (id, user_id, device_id, severity, title, description, ai_explanation, remediation) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
  );
  for (const a of anomalies) {
    insertAlert.run(uuidv4(), req.device.user_id, req.device.id, a.severity, a.title, a.description, a.ai_explanation, a.remediation);
  }

  res.status(201).json({ status: 'ingested', metricId, alertsGenerated: anomalies.length });
});

// Get latest metrics for a device
router.get('/devices/:id/metrics', authenticateToken, (req, res) => {
  const device = db.prepare('SELECT id FROM endpoint_devices WHERE id = ? AND user_id = ?').get(req.params.id, req.user.id);
  if (!device) return res.status(404).json({ error: 'Device not found' });

  const metrics = db
    .prepare('SELECT * FROM system_metrics WHERE device_id = ? ORDER BY created_at DESC LIMIT 30')
    .all(device.id);
  res.json({ metrics: metrics.reverse() });
});

// List security alerts
router.get('/alerts', authenticateToken, (req, res) => {
  const alerts = db
    .prepare('SELECT * FROM security_alerts WHERE user_id = ? ORDER BY created_at DESC LIMIT 100')
    .all(req.user.id);
  res.json({ alerts });
});

// Resolve an alert
router.patch('/alerts/:id/resolve', authenticateToken, (req, res) => {
  db.prepare('UPDATE security_alerts SET resolved = 1 WHERE id = ? AND user_id = ?').run(req.params.id, req.user.id);
  res.json({ status: 'resolved' });
});

module.exports = router;
