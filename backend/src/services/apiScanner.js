const axios = require('axios');
const { analyzeVulnerability } = require('./aiEngine');

const COMMON_ENDPOINTS = ['/', '/api', '/health', '/status', '/api/health', '/users', '/api/users', '/login', '/swagger.json', '/openapi.json'];

async function runApiSecurityScan(targetUrl) {
  const normalizedUrl = targetUrl.replace(/\/+$/, '');
  const findings = [];
  let endpointsTested = 0;

  // 1. Base request & Security Headers + CORS + TLS check
  let baseResp;
  try {
    baseResp = await axios.get(normalizedUrl, {
      timeout: 8000,
      validateStatus: () => true,
      headers: { Origin: 'https://evil-attacker.example.com' }
    });
    endpointsTested++;
  } catch (err) {
    throw new Error(`Target unreachable: ${err.message}`);
  }

  if (!normalizedUrl.startsWith('https://')) {
    findings.push({
      title: 'Insecure Transport (HTTP instead of HTTPS)',
      severity: 'High',
      category: 'Transport Security',
      endpoint: '/',
      method: 'GET',
      description: 'The API endpoint is served over unencrypted HTTP, exposing tokens and payloads to interception.',
      remediation: 'Enforce HTTPS with TLS 1.2+ and redirect all HTTP traffic to HTTPS.'
    });
  }

  const headers = baseResp.headers || {};
  const requiredHeaders = [
    { key: 'strict-transport-security', name: 'HSTS (Strict-Transport-Security)', sev: 'Medium' },
    { key: 'content-security-policy', name: 'Content-Security-Policy (CSP)', sev: 'Medium' },
    { key: 'x-content-type-options', name: 'X-Content-Type-Options', sev: 'Low' },
    { key: 'x-frame-options', name: 'X-Frame-Options', sev: 'Low' }
  ];

  for (const h of requiredHeaders) {
    if (!headers[h.key]) {
      findings.push({
        title: `Missing Security Header: ${h.name}`,
        severity: h.sev,
        category: 'Security Headers',
        endpoint: '/',
        method: 'GET',
        description: `Response does not include the ${h.name} header.`,
        remediation: `Configure your server or reverse proxy (e.g., Helmet.js) to send ${h.name}.`
      });
    }
  }

  // CORS check
  const acao = headers['access-control-allow-origin'];
  const acac = headers['access-control-allow-credentials'];
  if (acao === '*' && acac === 'true') {
    findings.push({
      title: 'Critical CORS Misconfiguration (Wildcard with Credentials)',
      severity: 'Critical',
      category: 'CORS',
      endpoint: '/',
      method: 'GET',
      description: 'Server allows wildcard origin (*) with Access-Control-Allow-Credentials: true.',
      remediation: 'Restrict Access-Control-Allow-Origin to explicit trusted domains.'
    });
  } else if (acao === 'https://evil-attacker.example.com') {
    findings.push({
      title: 'CORS Origin Reflection Vulnerability',
      severity: 'High',
      category: 'CORS',
      endpoint: '/',
      method: 'GET',
      description: 'Server reflects arbitrary Origin headers in Access-Control-Allow-Origin.',
      remediation: 'Validate Origin against a strict server-side allowlist.'
    });
  }

  // 2. Endpoint Discovery & HTTP Method Testing
  const discovered = [];
  for (const path of COMMON_ENDPOINTS) {
    try {
      const r = await axios.get(`${normalizedUrl}${path}`, { timeout: 4000, validateStatus: () => true });
      endpointsTested++;
      if (r.status < 404) {
        discovered.push({ path, status: r.status });
      }
      if ((path.includes('users') || path.includes('admin')) && r.status === 200) {
        findings.push({
          title: `Unauthenticated Access to Sensitive Endpoint (${path})`,
          severity: 'Critical',
          category: 'Authentication & Authorization',
          endpoint: path,
          method: 'GET',
          description: `Endpoint ${path} returned HTTP 200 without authentication headers.`,
          remediation: 'Require valid JWT or API key authentication and enforce RBAC.'
        });
      }
    } catch {
      // ignore unreachable subpaths
    }
  }

  // 3. Safe SQLi & XSS Heuristic Check
  try {
    const sqliResp = await axios.get(`${normalizedUrl}/?id=1'`, { timeout: 4000, validateStatus: () => true });
    endpointsTested++;
    const bodyStr = typeof sqliResp.data === 'string' ? sqliResp.data : JSON.stringify(sqliResp.data || '');
    if (/sql syntax|mysql|sqlite|postgresql|ora-\d{5}/i.test(bodyStr)) {
      findings.push({
        title: 'Potential SQL Injection (Database Error Disclosure)',
        severity: 'Critical',
        category: 'SQL Injection',
        endpoint: '/?id=1\'',
        method: 'GET',
        description: 'Database error message was returned when testing a single-quote parameter.',
        remediation: 'Use parameterized queries / prepared statements and disable verbose DB errors.'
      });
    }
  } catch {
    // ignore
  }

  try {
    const xssPayload = '<agesapi_xss_test>';
    const xssResp = await axios.get(`${normalizedUrl}/?q=${encodeURIComponent(xssPayload)}`, {
      timeout: 4000,
      validateStatus: () => true
    });
    endpointsTested++;
    const bodyStr = typeof xssResp.data === 'string' ? xssResp.data : '';
    if (bodyStr.includes(xssPayload)) {
      findings.push({
        title: 'Reflected Input Without Encoding (Potential XSS)',
        severity: 'High',
        category: 'Cross-Site Scripting (XSS)',
        endpoint: '/?q=...',
        method: 'GET',
        description: 'Query parameter input was reflected verbatim in the HTML/text response.',
        remediation: 'HTML-encode all reflected user input and enforce a strict Content-Security-Policy.'
      });
    }
  } catch {
    // ignore
  }

  // 4. Rate Limiting Check (lightweight burst of 5 requests)
  let rateLimited = false;
  for (let i = 0; i < 5; i++) {
    try {
      const r = await axios.get(normalizedUrl, { timeout: 3000, validateStatus: () => true });
      if (r.status === 429 || r.headers['x-ratelimit-limit'] || r.headers['ratelimit-limit']) {
        rateLimited = true;
        break;
      }
    } catch {
      break;
    }
  }
  if (!rateLimited) {
    findings.push({
      title: 'No Rate Limiting Headers or Throttling Detected',
      severity: 'Medium',
      category: 'Rate Limiting',
      endpoint: '/',
      method: 'GET',
      description: 'Rapid requests did not return 429 Too Many Requests or standard RateLimit headers.',
      remediation: 'Implement rate limiting middleware (e.g., express-rate-limit) on public and auth endpoints.'
    });
  }

  // Enrich findings with AI analysis
  const enriched = [];
  for (const f of findings) {
    const ai_analysis = await analyzeVulnerability(f);
    enriched.push({ ...f, ai_analysis });
  }

  // Calculate security score
  const weights = { Critical: 25, High: 15, Medium: 8, Low: 3 };
  const penalty = enriched.reduce((sum, f) => sum + (weights[f.severity] || 5), 0);
  const score = Math.max(0, 100 - penalty);

  return {
    target_url: normalizedUrl,
    score,
    endpoints_tested: endpointsTested,
    discovered_endpoints: discovered,
    findings: enriched,
    summary: `Scanned ${normalizedUrl} (${endpointsTested} checks). Found ${enriched.length} issue(s). Security Score: ${score}/100.`
  };
}

module.exports = { runApiSecurityScan };
