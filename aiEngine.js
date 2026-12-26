const axios = require('axios');

async function callExternalAI(prompt) {
  const openaiKey = process.env.OPENAI_API_KEY;
  if (openaiKey) {
    try {
      const resp = await axios.post(
        'https://api.openai.com/v1/chat/completions',
        {
          model: 'gpt-4o-mini',
          messages: [
            { role: 'system', content: 'You are a senior cybersecurity engineer. Be concise, accurate, and actionable.' },
            { role: 'user', content: prompt }
          ],
          max_tokens: 500
        },
        { headers: { Authorization: `Bearer ${openaiKey}` }, timeout: 10000 }
      );
      return resp.data.choices[0].message.content;
    } catch {
      // Fall back to deterministic engine
    }
  }
  return null;
}

async function analyzeVulnerability(vuln) {
  const prompt = `Analyze this API vulnerability and provide a brief risk explanation and remediation:\nTitle: ${vuln.title}\nSeverity: ${vuln.severity}\nEndpoint: ${vuln.method} ${vuln.endpoint}\nDetails: ${vuln.description}`;
  const aiText = await callExternalAI(prompt);
  if (aiText) return aiText;

  return `[AI Fallback Analysis] ${vuln.title} (${vuln.severity}) on ${vuln.method || 'HTTP'} ${vuln.endpoint || '/'}: ${vuln.description} Recommended action: ${vuln.remediation}`;
}

async function analyzeEndpointMetrics(metrics, deviceName) {
  const anomalies = [];
  const processes = Array.isArray(metrics.top_processes) ? metrics.top_processes : [];

  if (metrics.cpu_percent > 88) {
    anomalies.push({
      severity: 'High',
      title: `Sustained High CPU Usage on ${deviceName}`,
      description: `CPU utilization reached ${metrics.cpu_percent.toFixed(1)}%.`,
      ai_explanation: 'Sudden CPU spikes can indicate cryptomining, runaway processes, or unauthorized compute workloads.',
      remediation: 'Inspect top CPU-consuming processes and terminate any unrecognized binaries.'
    });
  }

  if (metrics.ram_percent > 90) {
    anomalies.push({
      severity: 'Medium',
      title: `Critical Memory Pressure on ${deviceName}`,
      description: `RAM usage reached ${metrics.ram_percent.toFixed(1)}%.`,
      ai_explanation: 'High memory consumption may indicate memory leaks or unauthorized in-memory payloads.',
      remediation: 'Review memory-heavy processes and restart affected services.'
    });
  }

  if (metrics.disk_percent > 92) {
    anomalies.push({
      severity: 'Medium',
      title: `Low Disk Space on ${deviceName}`,
      description: `Disk usage reached ${metrics.disk_percent.toFixed(1)}%.`,
      ai_explanation: 'Full disks can halt security logging and cause service outages.',
      remediation: 'Archive old logs and free up disk space immediately.'
    });
  }

  const suspiciousNames = ['xmrig', 'minerd', 'nc.exe', 'netcat', 'mimikatz', 'hydra', 'sqlmap'];
  for (const proc of processes) {
    const name = (proc.name || '').toLowerCase();
    if (suspiciousNames.some((s) => name.includes(s))) {
      anomalies.push({
        severity: 'Critical',
        title: `Suspicious Process Detected: ${proc.name}`,
        description: `Process "${proc.name}" (PID ${proc.pid || 'N/A'}) is running on ${deviceName}.`,
        ai_explanation: 'This process name matches known security testing, credential dumping, or cryptomining tools.',
        remediation: `Verify if "${proc.name}" is authorized. If not, isolate the endpoint and terminate the process.`
      });
    }
  }

  return anomalies;
}

async function chatAssistant(question, context = {}) {
  const prompt = `User question: ${question}\nContext: ${JSON.stringify(context)}`;
  const aiText = await callExternalAI(prompt);
  if (aiText) return { answer: aiText, engine: 'openai' };

  const q = question.toLowerCase();
  let answer = '';
  if (q.includes('cors')) {
    answer = 'CORS Misconfiguration occurs when `Access-Control-Allow-Origin` reflects arbitrary origins or uses `*` with credentials. Fix: explicitly whitelist trusted origins and avoid `Access-Control-Allow-Credentials: true` with wildcards.';
  } else if (q.includes('sql') || q.includes('sqli')) {
    answer = 'SQL Injection happens when untrusted input is concatenated into database queries. Fix: always use parameterized queries / prepared statements and strict input validation.';
  } else if (q.includes('xss')) {
    answer = 'Cross-Site Scripting (XSS) allows attackers to inject scripts into responses. Fix: encode output, sanitize HTML, and enforce a strict `Content-Security-Policy` header.';
  } else if (q.includes('header') || q.includes('hsts') || q.includes('csp')) {
    answer = 'Missing security headers (CSP, HSTS, X-Frame-Options, X-Content-Type-Options) weaken browser defenses. Fix: enable `helmet()` in Express or configure them at your reverse proxy.';
  } else if (q.includes('cpu') || q.includes('endpoint') || q.includes('process')) {
    answer = 'For endpoint anomalies, correlate high CPU/RAM spikes with running process names, network egress, and recent user logins. Terminate unauthorized processes and rotate credentials if compromise is suspected.';
  } else {
    answer = `Security Guidance (AI Fallback Engine): Based on your platform telemetry (${context.scansCount || 0} API scans, ${context.alertsCount || 0} endpoint alerts), prioritize remediating Critical and High severity findings first, enforce JWT + rate limiting on all APIs, and keep desktop endpoint agents updated.`;
  }

  return { answer, engine: 'fallback' };
}

module.exports = { analyzeVulnerability, analyzeEndpointMetrics, chatAssistant };
