const jwt = require('jsonwebtoken');
const db = require('../db');

const JWT_SECRET = process.env.JWT_SECRET || 'agesapi_dev_secret_key_2026_secure';

function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Access token required' });

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) return res.status(403).json({ error: 'Invalid or expired token' });
    req.user = user;
    next();
  });
}

function authenticateAgent(req, res, next) {
  const agentToken = req.headers['x-agent-token'];
  if (!agentToken) return res.status(401).json({ error: 'Agent token required' });

  const device = db
    .prepare('SELECT * FROM endpoint_devices WHERE agent_token = ?')
    .get(agentToken);

  if (!device) return res.status(403).json({ error: 'Invalid agent token' });
  req.device = device;
  next();
}

module.exports = { authenticateToken, authenticateAgent, JWT_SECRET };
