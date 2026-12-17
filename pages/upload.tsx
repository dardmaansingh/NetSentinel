import { useState, useEffect, useCallback } from 'react';
import Link from 'next/link';
import type { UserAccount, UserUploadRecord, WindowSummary, CleanTrafficEvent, Alert } from '@/types';
import { severityClass, formatTs } from '@/lib/utils';
import {
  Upload, FileText, AlertTriangle, ShieldCheck, LogIn, UserPlus,
  CheckCircle2, XCircle, Clock, Cpu, Activity, Download, ArrowLeft, Eye, EyeOff
} from 'lucide-react';

interface AnalysisResult {
  upload: UserUploadRecord;
  e1_stats: {
    captured: number;
    bpf_dropped: number;
    invalid_dropped: number;
    duplicates_dropped: number;
    sample_lines?: string[];
  };
  summaries: WindowSummary[];
  alerts: Alert[];
  events_preview: CleanTrafficEvent[];
}

const INVALID_MSG = 'Please enter the valid historical events.';
const DISALLOWED_MIME_PREFIXES = ['image/', 'video/', 'audio/', 'application/pdf', 'application/zip'];
const ALLOWED_EXTENSIONS = ['.csv', '.tsv', '.log', '.txt'];

export default function UploadAnalyzePage() {
  const [user, setUser] = useState<UserAccount | null>(null);
  const [authChecking, setAuthChecking] = useState(true);

  // Auth form state
  const [authMode, setAuthMode] = useState<'login' | 'register'>('login');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [email, setEmail] = useState('');
  const [fullName, setFullName] = useState('');
  const [showPass, setShowPass] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [authLoading, setAuthLoading] = useState(false);

  // Upload & analysis state
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [workers, setWorkers] = useState<number>(4);
  const [uploading, setUploading] = useState(false);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [result, setResult] = useState<AnalysisResult | null>(null);
  const [history, setHistory] = useState<UserUploadRecord[]>([]);

  const fetchSessionAndHistory = useCallback(async () => {
    try {
      const res = await fetch('/api/auth/me');
      const data = await res.json();
      if (data.authenticated && data.user) {
        setUser(data.user);
        const hRes = await fetch('/api/uploads/history');
        if (hRes.ok) {
          const hData = await hRes.json();
          setHistory(hData.items || []);
        }
      } else {
        setUser(null);
        setHistory([]);
      }
    } finally {
      setAuthChecking(false);
    }
  }, []);

  useEffect(() => {
    fetchSessionAndHistory();
    const onAuthChange = () => fetchSessionAndHistory();
    window.addEventListener('netsentinel-auth-changed', onAuthChange);
    return () => window.removeEventListener('netsentinel-auth-changed', onAuthChange);
  }, [fetchSessionAndHistory]);

  const handleAuthSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError(null);
    setAuthLoading(true);

    try {
      const endpoint = authMode === 'login' ? '/api/auth/login' : '/api/auth/register';
      const body = authMode === 'login'
        ? { username, password }
        : { username, password, email, full_name: fullName || username };

      const res = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      const data = await res.json();
      if (!res.ok) {
        setAuthError(data.detail || 'Authentication failed');
        return;
      }
      setUser(data.user);
      setPassword('');
      window.dispatchEvent(new Event('netsentinel-auth-changed'));
      fetchSessionAndHistory();
    } catch {
      setAuthError('Network error while authenticating.');
    } finally {
      setAuthLoading(false);
    }
  };

  // Immediate client-side check before sending over network
  const handleFilePick = (file: File | null) => {
    setUploadError(null);
    if (!file) {
      setSelectedFile(null);
      return;
    }

    const lowerName = file.name.toLowerCase();
    const hasAllowedExt = ALLOWED_EXTENSIONS.some(ext => lowerName.endsWith(ext));
    const hasBadMime = DISALLOWED_MIME_PREFIXES.some(p => file.type.toLowerCase().startsWith(p));

    if (!hasAllowedExt || hasBadMime) {
      setSelectedFile(null);
      setUploadError(INVALID_MSG);
      return;
    }

    setSelectedFile(file);
  };

  const handleUploadAnalyze = async () => {
    if (!selectedFile) {
      setUploadError(INVALID_MSG);
      return;
    }

    setUploadError(null);
    setUploading(true);

    try {
      const buffer = await selectedFile.arrayBuffer();
      const bytes = new Uint8Array(buffer);
      let binary = '';
      const chunkSize = 0x8000;
      for (let i = 0; i < bytes.length; i += chunkSize) {
        binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
      }
      const contentBase64 = btoa(binary);

      const res = await fetch('/api/uploads/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          filename: selectedFile.name,
          contentBase64,
          workers,
        }),
      });

      const data = await res.json();
      if (!res.ok) {
        setUploadError(data.detail || INVALID_MSG);
        return;
      }

      setResult({
        upload: data.upload,
        e1_stats: data.e1_stats,
        summaries: data.summaries || [],
        alerts: data.alerts || [],
        events_preview: data.events_preview || [],
      });
      fetchSessionAndHistory();
    } catch {
      setUploadError(INVALID_MSG);
    } finally {
      setUploading(false);
    }
  };

  const loadHistoricalUpload = async (uploadId: string) => {
    setUploadError(null);
    const res = await fetch(`/api/uploads/history?upload_id=${encodeURIComponent(uploadId)}`);
    if (!res.ok) return;
    const data = await res.json();
    setResult({
      upload: data.upload,
      e1_stats: {
        captured: data.upload.valid_events,
        bpf_dropped: 0,
        invalid_dropped: 0,
        duplicates_dropped: data.upload.duplicates_removed,
      },
      summaries: data.summaries || [],
      alerts: data.alerts || [],
      events_preview: (data.events || []).map((e: any) => ({
        event_id: e.event_id,
        time: e.event_time,
        src_ip: e.src_ip,
        dst_ip: e.dst_ip,
        src_port: e.src_port,
        dst_port: e.dst_port,
        protocol: e.protocol,
        bytes: e.bytes,
        packets: 1,
        conn_state: e.conn_state,
        log_type: e.log_type,
        ap_id: e.ap_id,
        ssid: e.ssid,
        bssid: e.bssid,
        wifi_channel: e.wifi_channel,
        wifi_band: e.wifi_band,
        rssi_dbm: e.rssi_dbm,
        rsrp_dbm: e.rsrp_dbm,
        rsrq_db: e.rsrq_db,
        network_gen: e.network_gen,
        summary_line: e.summary_line,
        syslog_message: '',
        raw_packet: {},
      })),
    });
  };

  const downloadSampleTemplate = () => {
    const csv = [
      'Timestamp,Source_IP,Destination_IP,Source_Port,Destination_Port,Protocol,Bytes_Transferred,Connection_State,Log_Type',
      '2026-12-03 09:00:01,10.20.1.55,198.51.100.10,51200,22,TCP,1200,REJ,PORT_SCAN_SIMULATION',
      '2026-12-03 09:00:02,10.20.1.55,198.51.100.10,51201,23,TCP,940,REJ,PORT_SCAN_SIMULATION',
      '2026-12-03 09:00:03,10.20.1.55,198.51.100.10,51202,80,TCP,800,ESTABLISHED,NORMAL_TRAFFIC',
      '2026-12-03 09:01:10,10.20.2.88,8.8.8.8,54012,53,UDP,120,ESTABLISHED,DNS_ACTIVITY',
    ].join('\n');
    const blob = new Blob([csv], { type: 'text/csv' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'sample_device_events.csv';
    a.click();
    URL.revokeObjectURL(url);
  };

  if (authChecking) {
    return (
      <div className="p-6 text-center text-xs text-gray-500">
        Loading workspace...
      </div>
    );
  }

  return (
    <div className="p-4 space-y-4 animate-fade-in text-gray-900">
      {/* Header Banner */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-base font-bold text-gray-900 flex items-center gap-2">
            <Upload size={16} className="text-[#237A3B]" />
            Personal Historic Device Log Upload &amp; Threat Analysis
          </h1>
          <p className="text-xs text-gray-500">
            Upload device `.csv` / `.log` traffic exports to inspect suspicious activity via the E1–E4 pipeline.
          </p>
        </div>

        <Link href="/" className="btn btn-secondary text-xs py-1 px-3 flex items-center gap-1.5 shadow-sm">
          <ArrowLeft size={13} />
          <span>Public Campus Dashboard</span>
        </Link>
      </div>

      {/* Authentication Section if Guest */}
      {!user ? (
        <div className="max-w-md mx-auto mt-4 card shadow-sm">
          <div className="card-header">
            <span className="card-title">
              {authMode === 'login' ? <LogIn size={14} className="text-[#237A3B]" /> : <UserPlus size={14} className="text-[#237A3B]" />}
              {authMode === 'login' ? 'Analyst Sign In' : 'Create Analyst Account'}
            </span>
            <div className="flex rounded border border-[#D8DEE4] overflow-hidden text-xs">
              <button
                type="button"
                onClick={() => { setAuthMode('login'); setAuthError(null); }}
                className={`px-2.5 py-1 font-medium ${authMode === 'login' ? 'bg-[#237A3B] text-white' : 'bg-white text-gray-600'}`}
              >
                Login
              </button>
              <button
                type="button"
                onClick={() => { setAuthMode('register'); setAuthError(null); }}
                className={`px-2.5 py-1 font-medium ${authMode === 'register' ? 'bg-[#237A3B] text-white' : 'bg-white text-gray-600'}`}
              >
                Register
              </button>
            </div>
          </div>

          <div className="mb-3 p-2.5 rounded bg-green-50 border border-green-200 text-[11px] text-green-800">
            Campus network logs and threat alerts remain visible on the main Dashboard without login. Sign in here to upload and scan your own device event logs.
          </div>

          {authError && (
            <div className="mb-3 p-2.5 rounded bg-red-50 border border-red-200 text-xs text-red-700 flex items-center gap-2">
              <XCircle size={14} className="shrink-0" />
              <span>{authError}</span>
            </div>
          )}

          <form onSubmit={handleAuthSubmit} className="space-y-3">
            <div>
              <label className="block text-xs font-semibold text-gray-700 mb-1">Username</label>
              <input
                type="text"
                required
                minLength={3}
                value={username}
                onChange={e => setUsername(e.target.value)}
                placeholder="e.g. analyst01"
                className="input w-full text-xs"
              />
            </div>

            {authMode === 'register' && (
              <>
                <div>
                  <label className="block text-xs font-semibold text-gray-700 mb-1">Full Name</label>
                  <input
                    type="text"
                    value={fullName}
                    onChange={e => setFullName(e.target.value)}
                    placeholder="Optional display name"
                    className="input w-full text-xs"
                  />
                </div>
                <div>
                  <label className="block text-xs font-semibold text-gray-700 mb-1">Email</label>
                  <input
                    type="email"
                    value={email}
                    onChange={e => setEmail(e.target.value)}
                    placeholder="analyst@campus.edu"
                    className="input w-full text-xs"
                  />
                </div>
              </>
            )}

            <div>
              <label className="block text-xs font-semibold text-gray-700 mb-1">Password</label>
              <div className="relative">
                <input
                  type={showPass ? 'text' : 'password'}
                  required
                  minLength={6}
                  value={password}
                  onChange={e => setPassword(e.target.value)}
                  placeholder="Minimum 6 characters"
                  className="input w-full text-xs pr-8"
                />
                <button
                  type="button"
                  onClick={() => setShowPass(!showPass)}
                  className="absolute right-2 top-1/2 -translate-y-1/2 text-gray-400 hover:text-gray-700"
                >
                  {showPass ? <EyeOff size={13} /> : <Eye size={13} />}
                </button>
              </div>
            </div>

            <button
              type="submit"
              disabled={authLoading}
              className="btn w-full justify-center py-2 text-xs font-semibold text-white rounded shadow-sm"
              style={{ backgroundColor: '#237A3B' }}
            >
              {authLoading ? 'Please wait...' : (authMode === 'login' ? 'Sign In' : 'Register & Continue')}
            </button>
          </form>
        </div>
      ) : (
        /* Authenticated Upload + Analysis Workspace */
        <div className="grid grid-cols-1 xl:grid-cols-4 gap-4">
          {/* Left Column: Upload Box & User History */}
          <div className="space-y-4 xl:col-span-1">
            <div className="card shadow-sm space-y-3">
              <div className="card-header">
                <span className="card-title">
                  <FileText size={14} className="text-[#237A3B]" />
                  Upload Historical Events
                </span>
                <span className="badge badge-green">{user.username}</span>
              </div>

              <div
                onDragOver={e => e.preventDefault()}
                onDrop={e => {
                  e.preventDefault();
                  const file = e.dataTransfer.files?.[0] || null;
                  handleFilePick(file);
                }}
                className="border-2 border-dashed border-[#CBD5E1] hover:border-[#237A3B] rounded p-4 text-center bg-[#F8FAFC] transition-colors"
              >
                <Upload size={22} className="mx-auto mb-2 text-[#237A3B]" />
                <p className="text-xs font-semibold text-gray-800">
                  {selectedFile ? selectedFile.name : 'Select or drop device .CSV / .LOG file'}
                </p>
                <p className="text-[11px] text-gray-500 mt-1">
                  Required: Timestamp, Source_IP, Destination_IP, Port, Protocol
                </p>
                <label className="mt-3 inline-block cursor-pointer px-3 py-1.5 rounded text-xs font-semibold text-white" style={{ backgroundColor: '#237A3B' }}>
                  Browse File
                  <input
                    type="file"
                    accept=".csv,.tsv,.log,.txt"
                    className="hidden"
                    onChange={e => handleFilePick(e.target.files?.[0] || null)}
                  />
                </label>
              </div>

              {uploadError && (
                <div className="p-2.5 rounded bg-red-50 border border-red-300 text-xs text-red-700 font-medium flex items-start gap-2">
                  <AlertTriangle size={15} className="shrink-0 mt-0.5 text-red-600" />
                  <span>{uploadError}</span>
                </div>
              )}

              <div className="flex items-center justify-between text-xs">
                <span className="text-gray-600 font-medium">E2 Worker Threads:</span>
                <select
                  value={workers}
                  onChange={e => setWorkers(Number(e.target.value))}
                  className="select w-auto text-xs py-1 px-2"
                >
                  {[1, 2, 4, 8, 16].map(n => (
                    <option key={n} value={n}>{n} Worker{n > 1 ? 's' : ''}</option>
                  ))}
                </select>
              </div>

              <button
                type="button"
                onClick={handleUploadAnalyze}
                disabled={uploading}
                className="w-full py-2 rounded text-xs font-semibold text-white shadow-sm flex items-center justify-center gap-1.5 disabled:opacity-60"
                style={{ backgroundColor: '#237A3B' }}
              >
                <Activity size={14} className={uploading ? 'animate-spin' : ''} />
                <span>{uploading ? 'Running E1-E4 Pipeline...' : 'Analyze Historic Events'}</span>
              </button>

              <button
                type="button"
                onClick={downloadSampleTemplate}
                className="w-full btn btn-secondary text-xs py-1.5 justify-center flex items-center gap-1.5"
              >
                <Download size={12} />
                <span>Download Sample CSV Format</span>
              </button>
            </div>

            {/* Previous Uploads */}
            <div className="card shadow-sm p-0 overflow-hidden">
              <div className="px-3 py-2.5 bg-[#F8FAFC] border-b border-[#D8DEE4] flex items-center justify-between">
                <span className="text-xs font-semibold text-gray-700 uppercase">My Upload History</span>
                <span className="text-[11px] font-mono text-gray-500">{history.length}</span>
              </div>
              <div className="divide-y divide-gray-100 max-h-72 overflow-y-auto">
                {history.length === 0 ? (
                  <p className="p-4 text-center text-xs text-gray-400">No uploads yet.</p>
                ) : history.map(item => (
                  <button
                    key={item.upload_id}
                    onClick={() => loadHistoricalUpload(item.upload_id)}
                    className="w-full text-left p-2.5 hover:bg-green-50/60 transition-colors flex items-center justify-between gap-2"
                  >
                    <div className="min-w-0">
                      <p className="text-xs font-semibold text-gray-800 truncate">{item.filename}</p>
                      <p className="text-[10px] text-gray-500 font-mono">
                        {item.valid_events} events · {item.processing_ms}ms
                      </p>
                    </div>
                    <span className={`badge ${item.alerts_count > 0 ? 'badge-high' : 'badge-green'}`}>
                      {item.alerts_count} alerts
                    </span>
                  </button>
                ))}
              </div>
            </div>
          </div>

          {/* Right Column: Analysis Results */}
          <div className="xl:col-span-3 space-y-4">
            {!result ? (
              <div className="card shadow-sm p-10 text-center text-gray-500 space-y-2">
                <ShieldCheck size={36} className="mx-auto text-[#237A3B] opacity-75" />
                <p className="text-sm font-semibold text-gray-800">Ready for Historical Log Analysis</p>
                <p className="text-xs max-w-md mx-auto">
                  Upload a historical `.csv` export from your device or select an earlier upload on the left to inspect E1–E4 alerts and traffic summaries.
                </p>
              </div>
            ) : (
              <>
                {/* KPI Cards */}
                <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                  <div className="stat-card" style={{ borderLeft: '3px solid #0284C7' }}>
                    <p className="stat-label">E1 Clean Events</p>
                    <p className="stat-value text-blue-700">{result.upload.valid_events}</p>
                    <p className="stat-sub">{result.upload.duplicates_removed} duplicates removed</p>
                  </div>
                  <div className="stat-card" style={{ borderLeft: '3px solid #16A34A' }}>
                    <p className="stat-label">E2 Window Summaries</p>
                    <p className="stat-value text-green-700">{result.summaries.length}</p>
                    <p className="stat-sub">5 min window per source IP</p>
                  </div>
                  <div className="stat-card" style={{ borderLeft: '3px solid #DC2626' }}>
                    <p className="stat-label">E3 Suspicious Alerts</p>
                    <p className="stat-value text-red-600">{result.alerts.length}</p>
                    <p className="stat-sub">Rule-matched incidents</p>
                  </div>
                  <div className="stat-card" style={{ borderLeft: '3px solid #9333EA' }}>
                    <p className="stat-label">Analysis Speed</p>
                    <p className="stat-value text-purple-700">{result.upload.processing_ms}ms</p>
                    <p className="stat-sub">File: {result.upload.filename}</p>
                  </div>
                </div>

                {/* Detected Suspicious Activity Table */}
                <div className="card shadow-sm p-0 overflow-hidden">
                  <div className="px-3 py-2.5 bg-[#F8FAFC] border-b border-[#D8DEE4] flex items-center justify-between">
                    <span className="text-xs font-semibold text-gray-700 flex items-center gap-1.5 uppercase">
                      <AlertTriangle size={13} className="text-orange-600" />
                      Detected Suspicious Activity &amp; Alerts
                    </span>
                    <span className="text-[11px] font-mono text-gray-500">E3 Detection Output</span>
                  </div>

                  {result.alerts.length === 0 ? (
                    <div className="p-6 text-center text-xs text-green-700 flex items-center justify-center gap-2">
                      <CheckCircle2 size={15} />
                      <span>No suspicious thresholds exceeded in this upload.</span>
                    </div>
                  ) : (
                    <div className="overflow-x-auto">
                      <table className="data-table">
                        <thead>
                          <tr>
                            <th style={{ width: 90 }}>Severity</th>
                            <th>Alert Title &amp; Description</th>
                            <th style={{ width: 120 }}>Source IP</th>
                            <th style={{ width: 80 }}>Rule</th>
                            <th style={{ width: 70 }}>Events</th>
                            <th>Recommended Action</th>
                          </tr>
                        </thead>
                        <tbody>
                          {result.alerts.map((al) => (
                            <tr key={al.alert_id}>
                              <td><span className={severityClass(al.severity)}>{al.severity}</span></td>
                              <td>
                                <span className="font-semibold text-xs text-gray-800 block">{al.title}</span>
                                <span className="text-[11px] text-gray-500 block">{al.description}</span>
                              </td>
                              <td className="font-mono text-xs">{al.source_ip || '—'}</td>
                              <td className="font-mono text-xs text-gray-600">{al.rule_id}</td>
                              <td className="font-mono text-xs font-semibold text-center">{al.event_count}</td>
                              <td className="text-[11px] text-gray-600">{al.recommended_steps || '—'}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>

                {/* E2 Window Summaries */}
                <div className="card shadow-sm p-0 overflow-hidden">
                  <div className="px-3 py-2.5 bg-[#F8FAFC] border-b border-[#D8DEE4] flex items-center justify-between">
                    <span className="text-xs font-semibold text-gray-700 flex items-center gap-1.5 uppercase">
                      <Cpu size={13} className="text-[#237A3B]" />
                      E2 Worker Window Summaries (Per Source IP)
                    </span>
                    <span className="text-[11px] font-mono text-gray-500">{result.summaries.length} hosts</span>
                  </div>
                  <div className="overflow-x-auto max-h-56 overflow-y-auto">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>Source IP</th>
                          <th>Connections</th>
                          <th>Distinct Ports</th>
                          <th>Total Bytes</th>
                          <th>Failed</th>
                          <th>Summary Line</th>
                        </tr>
                      </thead>
                      <tbody>
                        {result.summaries.map(s => (
                          <tr key={s.summary_id}>
                            <td className="font-mono text-xs font-semibold">{s.source_ip}</td>
                            <td className="font-mono text-xs">{s.connections}</td>
                            <td className="font-mono text-xs">{s.distinct_ports}</td>
                            <td className="font-mono text-xs">{s.bytes.toLocaleString()} B</td>
                            <td className="font-mono text-xs">{s.failed_connections}</td>
                            <td className="text-[11px] text-gray-600 font-mono">{s.formatted_summary}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>

                {/* E1 Clean Events Preview */}
                <div className="card shadow-sm p-0 overflow-hidden">
                  <div className="px-3 py-2.5 bg-[#F8FAFC] border-b border-[#D8DEE4] flex items-center justify-between">
                    <span className="text-xs font-semibold text-gray-700 flex items-center gap-1.5 uppercase">
                      <Clock size={13} className="text-blue-600" />
                      E1 Clean Structured Events (Preview)
                    </span>
                    <span className="text-[11px] font-mono text-gray-500">Top {result.events_preview.length}</span>
                  </div>
                  <div className="overflow-x-auto max-h-60 overflow-y-auto">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>Time</th>
                          <th>Structured Event</th>
                          <th>Proto</th>
                          <th>SSID / BSSID</th>
                          <th>Ch</th>
                          <th>RSSI</th>
                          <th>RSRP / RSRQ</th>
                          <th>4G/5G</th>
                        </tr>
                      </thead>
                      <tbody>
                        {result.events_preview.map(ev => (
                          <tr key={ev.event_id}>
                            <td className="font-mono text-[11px] text-gray-500">{formatTs(ev.time)}</td>
                            <td className="font-mono text-xs text-gray-800">{ev.summary_line}</td>
                            <td className="font-mono text-xs font-semibold text-green-800">{ev.protocol}</td>
                            <td className="text-[11px]">
                              <span className="block font-medium text-gray-800">{ev.ssid || 'Campus-WiFi'}</span>
                              <span className="font-mono text-[10px] text-gray-500">{ev.bssid || '—'}</span>
                            </td>
                            <td className="font-mono text-xs">{ev.wifi_channel ? `Ch ${ev.wifi_channel}` : '—'}</td>
                            <td className="font-mono text-xs">{ev.rssi_dbm != null ? `${ev.rssi_dbm} dBm` : '—'}</td>
                            <td className="font-mono text-[11px]">
                              {ev.rsrp_dbm != null ? `${ev.rsrp_dbm} dBm / ${ev.rsrq_db ?? '-9.0'} dB` : '—'}
                            </td>
                            <td>
                              <span className="badge badge-info">{ev.network_gen || '5G-NR'}</span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
