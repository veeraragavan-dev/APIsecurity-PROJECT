import React, { useState, useEffect } from 'react';
import {
  Shield, Activity, FileText, Bot, History, Settings, LogOut,
  AlertTriangle, CheckCircle, Server, Play, Plus, Download, Menu, X
} from 'lucide-react';
import {
  ResponsiveContainer, LineChart, Line, XAxis, YAxis, Tooltip, CartesianGrid
} from 'recharts';
import api from './api';

const SEV_COLOR = {
  Critical: 'bg-rose-500/20 text-rose-400 border-rose-500/40',
  High: 'bg-orange-500/20 text-orange-400 border-orange-500/40',
  Medium: 'bg-amber-500/20 text-amber-400 border-amber-500/40',
  Low: 'bg-sky-500/20 text-sky-400 border-sky-500/40'
};

export default function App() {
  const [user, setUser] = useState(() => {
    const u = localStorage.getItem('agesapi_user');
    return u ? JSON.parse(u) : null;
  });
  const [authMode, setAuthMode] = useState('login');
  const [authForm, setAuthForm] = useState({ name: '', email: '', password: '' });
  const [authError, setAuthError] = useState('');

  const [tab, setTab] = useState('dashboard');
  const [sidebarOpen, setSidebarOpen] = useState(false);

  // Dashboard
  const [dash, setDash] = useState({ stats: {}, recentScans: [], recentAlerts: [] });

  // API Scanner
  const [targetUrl, setTargetUrl] = useState('');
  const [authorized, setAuthorized] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [scanResult, setScanResult] = useState(null);
  const [scanError, setScanError] = useState('');

  // Endpoints
  const [devices, setDevices] = useState([]);
  const [selectedDevice, setSelectedDevice] = useState(null);
  const [metrics, setMetrics] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [newDeviceName, setNewDeviceName] = useState('');
  const [consent, setConsent] = useState(true);

  // Reports & History
  const [reports, setReports] = useState([]);
  const [history, setHistory] = useState([]);

  // AI Assistant
  const [question, setQuestion] = useState('');
  const [chatLog, setChatLog] = useState([
    { role: 'ai', text: 'Hello! I am the AGESAPI Security Assistant. Ask me about API vulnerabilities, CORS, SQLi, XSS, or endpoint anomalies.' }
  ]);

  useEffect(() => {
    if (user) {
      loadDashboard();
      loadDevices();
      loadAlerts();
      loadReports();
      loadHistory();
    }
  }, [user]);

  useEffect(() => {
    if (selectedDevice) {
      loadMetrics(selectedDevice.id);
    }
  }, [selectedDevice]);

  async function handleAuth(e) {
    e.preventDefault();
    setAuthError('');
    try {
      const endpoint = authMode === 'login' ? '/auth/login' : '/auth/register';
      const { data } = await api.post(endpoint, authForm);
      localStorage.setItem('agesapi_token', data.token);
      localStorage.setItem('agesapi_user', JSON.stringify(data.user));
      setUser(data.user);
    } catch (err) {
      setAuthError(err.response?.data?.error || 'Authentication failed');
    }
  }

  function logout() {
    localStorage.removeItem('agesapi_token');
    localStorage.removeItem('agesapi_user');
    setUser(null);
  }

  async function loadDashboard() {
    try {
      const { data } = await api.get('/reports/dashboard');
      setDash(data);
    } catch {}
  }

  async function loadDevices() {
    try {
      const { data } = await api.get('/endpoints/devices');
      setDevices(data.devices || []);
      if (data.devices?.length && !selectedDevice) setSelectedDevice(data.devices[0]);
    } catch {}
  }

  async function loadMetrics(deviceId) {
    try {
      const { data } = await api.get(`/endpoints/devices/${deviceId}/metrics`);
      setMetrics(data.metrics || []);
    } catch {}
  }

  async function loadAlerts() {
    try {
      const { data } = await api.get('/endpoints/alerts');
      setAlerts(data.alerts || []);
    } catch {}
  }

  async function loadReports() {
    try {
      const { data } = await api.get('/reports');
      setReports(data.reports || []);
    } catch {}
  }

  async function loadHistory() {
    try {
      const { data } = await api.get('/scans/history');
      setHistory(data.history || []);
    } catch {}
  }

  async function runScan(e) {
    e.preventDefault();
    setScanError('');
    setScanning(true);
    try {
      const { data } = await api.post('/scans/run', { targetUrl, authorized });
      setScanResult(data);
      loadDashboard();
      loadHistory();
    } catch (err) {
      setScanError(err.response?.data?.error || 'Scan failed');
    } finally {
      setScanning(false);
    }
  }

  async function registerDevice(e) {
    e.preventDefault();
    if (!newDeviceName.trim()) return;
    try {
      const { data } = await api.post('/endpoints/devices', {
        device_name: newDeviceName,
        os: navigator.platform,
        hostname: newDeviceName.toLowerCase().replace(/\s+/g, '-'),
        consent_given: consent
      });
      setNewDeviceName('');
      await loadDevices();
      setSelectedDevice(data.device);
    } catch {}
  }

  async function resolveAlert(id) {
    await api.patch(`/endpoints/alerts/${id}/resolve`);
    loadAlerts();
    loadDashboard();
  }

  async function generateReport() {
    await api.post('/reports/generate', { title: `Security Report ${new Date().toLocaleDateString()}` });
    loadReports();
  }

  function downloadReport(rep) {
    const blob = new Blob([rep.content_json], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${rep.title.replace(/\s+/g, '_')}.json`;
    a.click();
  }

  async function sendChat(e) {
    e.preventDefault();
    if (!question.trim()) return;
    const q = question;
    setQuestion('');
    setChatLog((prev) => [...prev, { role: 'user', text: q }]);
    try {
      const { data } = await api.post('/reports/assistant', { question: q });
      setChatLog((prev) => [...prev, { role: 'ai', text: data.answer }]);
    } catch {
      setChatLog((prev) => [...prev, { role: 'ai', text: 'Unable to reach AI assistant.' }]);
    }
  }

  if (!user) {
    return (
      <div className="min-h-screen bg-slate-950 flex items-center justify-center p-4">
        <div className="w-full max-w-md bg-slate-900 border border-slate-800 rounded-2xl p-8 shadow-2xl">
          <div className="flex items-center gap-3 mb-6">
            <Shield className="w-9 h-9 text-cyan-400" />
            <div>
              <h1 className="text-xl font-bold text-white">AGESAPI Platform</h1>
              <p className="text-xs text-slate-400">AI API Security & Endpoint Monitoring</p>
            </div>
          </div>

          <div className="flex gap-2 mb-6">
            <button
              onClick={() => setAuthMode('login')}
              className={`flex-1 py-2 rounded-lg text-sm font-medium ${authMode === 'login' ? 'bg-cyan-500 text-slate-950' : 'bg-slate-800 text-slate-300'}`}
            >
              Sign In
            </button>
            <button
              onClick={() => setAuthMode('register')}
              className={`flex-1 py-2 rounded-lg text-sm font-medium ${authMode === 'register' ? 'bg-cyan-500 text-slate-950' : 'bg-slate-800 text-slate-300'}`}
            >
              Register
            </button>
          </div>

          {authError && <div className="mb-4 p-3 rounded-lg bg-rose-500/20 border border-rose-500/40 text-rose-300 text-sm">{authError}</div>}

          <form onSubmit={handleAuth} className="space-y-4">
            {authMode === 'register' && (
              <input
                type="text"
                placeholder="Full Name"
                required
                value={authForm.name}
                onChange={(e) => setAuthForm({ ...authForm, name: e.target.value })}
                className="w-full px-4 py-2.5 rounded-lg bg-slate-950 border border-slate-800 text-white focus:border-cyan-500 outline-none"
              />
            )}
            <input
              type="email"
              placeholder="Email Address"
              required
              value={authForm.email}
              onChange={(e) => setAuthForm({ ...authForm, email: e.target.value })}
              className="w-full px-4 py-2.5 rounded-lg bg-slate-950 border border-slate-800 text-white focus:border-cyan-500 outline-none"
            />
            <input
              type="password"
              placeholder="Password"
              required
              value={authForm.password}
              onChange={(e) => setAuthForm({ ...authForm, password: e.target.value })}
              className="w-full px-4 py-2.5 rounded-lg bg-slate-950 border border-slate-800 text-white focus:border-cyan-500 outline-none"
            />
            <button type="submit" className="w-full py-2.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold transition">
              {authMode === 'login' ? 'Sign In' : 'Create Account'}
            </button>
          </form>

          <p className="mt-4 text-xs text-slate-500 text-center">
            Default Admin: admin@agesapi.io / Admin@123456
          </p>
        </div>
      </div>
    );
  }

  const navItems = [
    { id: 'dashboard', label: 'Dashboard', icon: Shield },
    { id: 'scanner', label: 'API Security Testing', icon: Play },
    { id: 'endpoints', label: 'Endpoint Monitoring', icon: Activity },
    { id: 'reports', label: 'Vulnerability Reports', icon: FileText },
    { id: 'assistant', label: 'AI Security Assistant', icon: Bot },
    { id: 'history', label: 'Scan History', icon: History },
    { id: 'settings', label: 'Settings & Profile', icon: Settings }
  ];

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex">
      {/* Sidebar */}
      <aside className={`fixed inset-y-0 left-0 z-40 w-64 bg-slate-900 border-r border-slate-800 transform ${sidebarOpen ? 'translate-x-0' : '-translate-x-full'} md:translate-x-0 md:static transition-transform flex flex-col`}>
        <div className="p-5 border-b border-slate-800 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <Shield className="w-7 h-7 text-cyan-400" />
            <span className="font-bold text-lg tracking-tight">AGESAPI</span>
          </div>
          <button className="md:hidden text-slate-400" onClick={() => setSidebarOpen(false)}><X className="w-5 h-5" /></button>
        </div>
        <nav className="flex-1 p-3 space-y-1">
          {navItems.map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.id}
                onClick={() => { setTab(item.id); setSidebarOpen(false); }}
                className={`w-full flex items-center gap-3 px-3.5 py-2.5 rounded-lg text-sm font-medium transition ${
                  tab === item.id ? 'bg-cyan-500/15 text-cyan-400 border border-cyan-500/30' : 'text-slate-400 hover:bg-slate-800/60 hover:text-slate-200'
                }`}
              >
                <Icon className="w-4 h-4" />
                {item.label}
              </button>
            );
          })}
        </nav>
        <div className="p-4 border-t border-slate-800">
          <div className="text-xs text-slate-400 mb-2 truncate">{user.email}</div>
          <button onClick={logout} className="w-full flex items-center justify-center gap-2 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-sm text-slate-300">
            <LogOut className="w-4 h-4" /> Sign Out
          </button>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-14 border-b border-slate-800 bg-slate-900/50 px-4 flex items-center justify-between md:hidden">
          <button onClick={() => setSidebarOpen(true)} className="text-slate-300"><Menu className="w-6 h-6" /></button>
          <span className="font-semibold">AGESAPI Platform</span>
          <div className="w-6" />
        </header>

        <main className="flex-1 p-6 max-w-7xl w-full mx-auto space-y-6">
          {tab === 'dashboard' && (
            <>
              <h2 className="text-2xl font-bold">Security Operations Overview</h2>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
                {[
                  { label: 'API Scans Run', val: dash.stats.scansCount || 0, color: 'text-cyan-400' },
                  { label: 'Vulnerabilities Found', val: dash.stats.vulnsCount || 0, color: 'text-rose-400' },
                  { label: 'Monitored Endpoints', val: dash.stats.devicesCount || 0, color: 'text-emerald-400' },
                  { label: 'Active Alerts', val: dash.stats.alertsCount || 0, color: 'text-amber-400' }
                ].map((c) => (
                  <div key={c.label} className="bg-slate-900 border border-slate-800 rounded-xl p-5">
                    <div className="text-sm text-slate-400">{c.label}</div>
                    <div className={`text-3xl font-bold mt-1 ${c.color}`}>{c.val}</div>
                  </div>
                ))}
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
                  <h3 className="font-semibold mb-4">Recent API Scans</h3>
                  {dash.recentScans?.length ? (
                    <div className="space-y-3">
                      {dash.recentScans.map((s) => (
                        <div key={s.id} className="flex items-center justify-between p-3 rounded-lg bg-slate-950 border border-slate-800">
                          <div className="truncate pr-3 text-sm">{s.target_url}</div>
                          <span className="text-xs font-semibold px-2.5 py-1 rounded bg-cyan-500/20 text-cyan-300">Score: {s.score}/100</span>
                        </div>
                      ))}
                    </div>
                  ) : <p className="text-sm text-slate-500">No API scans yet.</p>}
                </div>

                <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
                  <h3 className="font-semibold mb-4">Recent Endpoint Alerts</h3>
                  {dash.recentAlerts?.length ? (
                    <div className="space-y-3">
                      {dash.recentAlerts.map((a) => (
                        <div key={a.id} className="flex items-center justify-between p-3 rounded-lg bg-slate-950 border border-slate-800">
                          <div className="truncate pr-3 text-sm">{a.title}</div>
                          <span className={`text-xs px-2 py-0.5 rounded border ${SEV_COLOR[a.severity] || ''}`}>{a.severity}</span>
                        </div>
                      ))}
                    </div>
                  ) : <p className="text-sm text-slate-500">No active alerts.</p>}
                </div>
              </div>
            </>
          )}

          {tab === 'scanner' && (
            <>
              <h2 className="text-2xl font-bold">AI-Powered API Security Testing</h2>
              <form onSubmit={runScan} className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-4">
                <div>
                  <label className="block text-sm text-slate-300 mb-1.5">Target API URL</label>
                  <input
                    type="url"
                    required
                    placeholder="https://api.yourdomain.com"
                    value={targetUrl}
                    onChange={(e) => setTargetUrl(e.target.value)}
                    className="w-full px-4 py-2.5 rounded-lg bg-slate-950 border border-slate-800 text-white focus:border-cyan-500 outline-none"
                  />
                </div>
                <label className="flex items-center gap-2 text-sm text-slate-300">
                  <input type="checkbox" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} className="rounded" />
                  I confirm I own or am authorized to perform security testing on this API.
                </label>
                {scanError && <div className="p-3 rounded-lg bg-rose-500/20 text-rose-300 text-sm">{scanError}</div>}
                <button disabled={scanning} className="px-5 py-2.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold disabled:opacity-50">
                  {scanning ? 'Scanning API...' : 'Start Security Scan'}
                </button>
              </form>

              {scanResult && (
                <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-4">
                  <div className="flex flex-wrap items-center justify-between gap-4">
                    <div>
                      <h3 className="text-lg font-bold">{scanResult.target_url}</h3>
                      <p className="text-sm text-slate-400">{scanResult.summary}</p>
                    </div>
                    <div className="text-2xl font-bold text-cyan-400">{scanResult.score}/100</div>
                  </div>
                  <div className="space-y-3">
                    {scanResult.findings.map((f, idx) => (
                      <div key={idx} className="p-4 rounded-lg bg-slate-950 border border-slate-800 space-y-2">
                        <div className="flex items-center justify-between">
                          <span className="font-semibold">{f.title}</span>
                          <span className={`text-xs px-2.5 py-0.5 rounded border ${SEV_COLOR[f.severity] || ''}`}>{f.severity}</span>
                        </div>
                        <p className="text-sm text-slate-400">{f.description}</p>
                        <p className="text-xs text-emerald-400">Remediation: {f.remediation}</p>
                        <p className="text-xs text-cyan-300/90 bg-cyan-950/30 p-2 rounded">{f.ai_analysis}</p>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </>
          )}

          {tab === 'endpoints' && (
            <>
              <h2 className="text-2xl font-bold">Desktop Endpoint Monitoring</h2>
              <form onSubmit={registerDevice} className="bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-wrap gap-3 items-center">
                <input
                  type="text"
                  placeholder="New Device Name (e.g. Analyst-Laptop)"
                  value={newDeviceName}
                  onChange={(e) => setNewDeviceName(e.target.value)}
                  className="flex-1 min-w-[220px] px-4 py-2 rounded-lg bg-slate-950 border border-slate-800 text-white outline-none"
                />
                <label className="flex items-center gap-2 text-xs text-slate-400">
                  <input type="checkbox" checked={consent} onChange={(e) => setConsent(e.target.checked)} />
                  Transparent Monitoring Consent
                </label>
                <button className="px-4 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-semibold flex items-center gap-1.5">
                  <Plus className="w-4 h-4" /> Register Device
                </button>
              </form>

              <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
                <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-2">
                  <h3 className="font-semibold mb-2">Registered Devices</h3>
                  {devices.map((d) => (
                    <div
                      key={d.id}
                      onClick={() => setSelectedDevice(d)}
                      className={`p-3 rounded-lg border cursor-pointer ${selectedDevice?.id === d.id ? 'bg-cyan-500/10 border-cyan-500/40' : 'bg-slate-950 border-slate-800'}`}
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-medium flex items-center gap-2"><Server className="w-4 h-4 text-cyan-400" /> {d.device_name}</span>
                        <span className="text-xs text-emerald-400">{d.status}</span>
                      </div>
                      <div className="text-xs text-slate-500 mt-1 break-all">Token: {d.agent_token}</div>
                    </div>
                  ))}
                  {!devices.length && <p className="text-sm text-slate-500">No devices registered yet.</p>}
                </div>

                <div className="lg:col-span-2 bg-slate-900 border border-slate-800 rounded-xl p-5">
                  <h3 className="font-semibold mb-4">Real-Time System Telemetry {selectedDevice ? `(${selectedDevice.device_name})` : ''}</h3>
                  {metrics.length ? (
                    <div className="h-64">
                      <ResponsiveContainer width="100%" height="100%">
                        <LineChart data={metrics}>
                          <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                          <XAxis dataKey="created_at" tick={false} stroke="#64748b" />
                          <YAxis domain={[0, 100]} stroke="#64748b" />
                          <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155' }} />
                          <Line type="monotone" dataKey="cpu_percent" name="CPU %" stroke="#22d3ee" strokeWidth={2} dot={false} />
                          <Line type="monotone" dataKey="ram_percent" name="RAM %" stroke="#34d399" strokeWidth={2} dot={false} />
                          <Line type="monotone" dataKey="disk_percent" name="Disk %" stroke="#f59e0b" strokeWidth={2} dot={false} />
                        </LineChart>
                      </ResponsiveContainer>
                    </div>
                  ) : (
                    <p className="text-sm text-slate-400">Run the Python desktop agent with your device token to stream live CPU, RAM, Disk, and Process metrics.</p>
                  )}
                </div>
              </div>

              <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
                <h3 className="font-semibold mb-3">Endpoint Security Alerts</h3>
                <div className="space-y-2">
                  {alerts.map((a) => (
                    <div key={a.id} className="p-3 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-between gap-4">
                      <div>
                        <div className="font-medium text-sm flex items-center gap-2">
                          <AlertTriangle className="w-4 h-4 text-amber-400" /> {a.title}
                        </div>
                        <div className="text-xs text-slate-400 mt-0.5">{a.ai_explanation}</div>
                      </div>
                      {!a.resolved ? (
                        <button onClick={() => resolveAlert(a.id)} className="px-3 py-1 rounded bg-slate-800 hover:bg-slate-700 text-xs">Resolve</button>
                      ) : (
                        <span className="text-xs text-emerald-400 flex items-center gap-1"><CheckCircle className="w-3.5 h-3.5" /> Resolved</span>
                      )}
                    </div>
                  ))}
                  {!alerts.length && <p className="text-sm text-slate-500">No security alerts.</p>}
                </div>
              </div>
            </>
          )}

          {tab === 'reports' && (
            <>
              <div className="flex items-center justify-between">
                <h2 className="text-2xl font-bold">Vulnerability & Endpoint Reports</h2>
                <button onClick={generateReport} className="px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-sm">
                  Generate Unified Report
                </button>
              </div>
              <div className="space-y-3">
                {reports.map((r) => (
                  <div key={r.id} className="p-4 rounded-xl bg-slate-900 border border-slate-800 flex items-center justify-between">
                    <div>
                      <div className="font-semibold">{r.title}</div>
                      <div className="text-xs text-slate-400">Created: {r.created_at}</div>
                    </div>
                    <button onClick={() => downloadReport(r)} className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs flex items-center gap-1.5">
                      <Download className="w-4 h-4" /> Download JSON
                    </button>
                  </div>
                ))}
                {!reports.length && <p className="text-sm text-slate-500">No reports generated yet.</p>}
              </div>
            </>
          )}

          {tab === 'assistant' && (
            <>
              <h2 className="text-2xl font-bold">AI Security Assistant</h2>
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col h-[500px]">
                <div className="flex-1 overflow-y-auto space-y-3 mb-4">
                  {chatLog.map((m, i) => (
                    <div key={i} className={`p-3 rounded-lg max-w-2xl text-sm ${m.role === 'user' ? 'ml-auto bg-cyan-500/20 text-cyan-100' : 'bg-slate-950 border border-slate-800 text-slate-200'}`}>
                      {m.text}
                    </div>
                  ))}
                </div>
                <form onSubmit={sendChat} className="flex gap-2">
                  <input
                    type="text"
                    placeholder="Ask about SQLi, CORS, CSP, or endpoint alerts..."
                    value={question}
                    onChange={(e) => setQuestion(e.target.value)}
                    className="flex-1 px-4 py-2.5 rounded-lg bg-slate-950 border border-slate-800 text-white outline-none"
                  />
                  <button className="px-5 py-2.5 rounded-lg bg-cyan-500 text-slate-950 font-semibold">Send</button>
                </form>
              </div>
            </>
          )}

          {tab === 'history' && (
            <>
              <h2 className="text-2xl font-bold">Scan & Activity History</h2>
              <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
                <table className="w-full text-sm text-left">
                  <thead className="bg-slate-950 text-slate-400">
                    <tr>
                      <th className="p-3">Action</th>
                      <th className="p-3">Details</th>
                      <th className="p-3">Timestamp</th>
                    </tr>
                  </thead>
                  <tbody>
                    {history.map((h) => (
                      <tr key={h.id} className="border-t border-slate-800">
                        <td className="p-3 font-medium text-cyan-400">{h.action}</td>
                        <td className="p-3 text-slate-300">{h.details}</td>
                        <td className="p-3 text-slate-500">{h.created_at}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                {!history.length && <p className="p-4 text-sm text-slate-500">No history recorded yet.</p>}
              </div>
            </>
          )}

          {tab === 'settings' && (
            <>
              <h2 className="text-2xl font-bold">Settings & Profile</h2>
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-3 max-w-xl">
                <div><span className="text-slate-400 text-sm">Name:</span> <span className="font-medium">{user.name}</span></div>
                <div><span className="text-slate-400 text-sm">Email:</span> <span className="font-medium">{user.email}</span></div>
                <div><span className="text-slate-400 text-sm">Role:</span> <span className="font-medium uppercase text-cyan-400">{user.role}</span></div>
                <div><span className="text-slate-400 text-sm">API Endpoint:</span> <code className="text-xs bg-slate-950 px-2 py-1 rounded">{import.meta.env.VITE_API_BASE_URL || 'http://localhost:5000/api'}</code></div>
              </div>
            </>
          )}
        </main>
      </div>
    </div>
  );
}
