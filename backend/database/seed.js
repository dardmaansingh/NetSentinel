/**
 * ==============================================================================
 * Initial Seed Data Generator (JavaScript)
 * Mini Project 2026: Wireless Network Traffic Monitoring System
 * ==============================================================================
 * Engine E4: Log & Alert Management Engine
 * Populates baseline Rules, Users, AP Assets, Data Sources, and Reports.
 * ==============================================================================
 */

const db = require('./db');

const RULES = [
  // ── Core Handbook Rules (Section 4.10, 4.18) ─────────────────────────────
  {
    rule_id: 'R1',
    rule_name: 'High Traffic Volume Anomaly',
    rule_type: 'sliding_window',
    threshold_value: 30,
    window_seconds: 60,
    severity: 'high',
    category: 'traffic',
    description: 'Detects a single source IP transmitting unusually high volume of traffic/packets within sliding window.',
    cooldown_seconds: 120,
    is_active: 1,
  },
  {
    rule_id: 'R2',
    rule_name: 'High DNS Activity Anomaly',
    rule_type: 'sliding_window',
    threshold_value: 20,
    window_seconds: 60,
    severity: 'medium',
    category: 'dns',
    description: 'Detects elevated DNS query rates to destination port 53 or suspicious domain queries within window.',
    cooldown_seconds: 120,
    is_active: 1,
  },
  {
    rule_id: 'R3',
    rule_name: 'Port Scan Detected',
    rule_type: 'sliding_window',
    threshold_value: 12,
    window_seconds: 60,
    severity: 'high',
    category: 'network',
    description: 'Detects a source IP contacting many distinct destination ports in a short sliding window.',
    cooldown_seconds: 180,
    is_active: 1,
  },
  // ── NetSentinel Extended SOC Profile Rules ────────────────────────────────
  {
    rule_id: 'RULE-001',
    rule_name: 'DNS Query Rate Anomaly',
    rule_type: 'sliding_window',
    threshold_value: 50,
    window_seconds: 60,
    severity: 'medium',
    category: 'dns',
    description: 'Detects IPs generating unusually high DNS query rates.',
    cooldown_seconds: 300,
    is_active: 1,
  },
  {
    rule_id: 'RULE-002',
    rule_name: 'Port Scan Detected (SOC Profile)',
    rule_type: 'sliding_window',
    threshold_value: 20,
    window_seconds: 60,
    severity: 'high',
    category: 'network',
    description: 'Detects a source contacting many distinct ports in a short window.',
    cooldown_seconds: 300,
    is_active: 1,
  },
  {
    rule_id: 'RULE-003',
    rule_name: 'Repeated Authentication Failures',
    rule_type: 'threshold',
    threshold_value: 5,
    window_seconds: 60,
    severity: 'medium',
    category: 'auth',
    description: 'Detects brute force or 802.1X credential stuffing patterns.',
    cooldown_seconds: 300,
    is_active: 1,
  },
  {
    rule_id: 'RULE-004',
    rule_name: 'Bandwidth Anomaly',
    rule_type: 'threshold',
    threshold_value: 100.0,
    window_seconds: 60,
    severity: 'medium',
    category: 'flow',
    description: 'Detects unusual increases in data transfer volume across campus subnets.',
    cooldown_seconds: 600,
    is_active: 1,
  },
  {
    rule_id: 'RULE-005',
    rule_name: 'Suspicious Outbound Communication',
    rule_type: 'pattern',
    threshold_value: null,
    window_seconds: 60,
    severity: 'high',
    category: 'threat_intel',
    description: 'Flags connections to known or suspected malicious destinations.',
    cooldown_seconds: 600,
    is_active: 1,
  },
  {
    rule_id: 'RULE-006',
    rule_name: 'Unauthorized Wireless Device',
    rule_type: 'pattern',
    threshold_value: null,
    window_seconds: 3600,
    severity: 'medium',
    category: 'asset',
    description: 'Detects unauthorized client MAC or rogue BSSID on campus network.',
    cooldown_seconds: 3600,
    is_active: 1,
  },
  {
    rule_id: 'RULE-007',
    rule_name: 'DHCP Anomaly',
    rule_type: 'pattern',
    threshold_value: null,
    window_seconds: 60,
    severity: 'high',
    category: 'dhcp',
    description: 'Detects rogue DHCP servers or unusual lease renewal floods.',
    cooldown_seconds: 600,
    is_active: 1,
  },
  {
    rule_id: 'RULE-008',
    rule_name: 'Possible Lateral Movement',
    rule_type: 'pattern',
    threshold_value: null,
    window_seconds: 300,
    severity: 'high',
    category: 'network',
    description: 'Detects unusual internal host-to-host communication patterns across VLANs.',
    cooldown_seconds: 600,
    is_active: 1,
  },
  {
    rule_id: 'RULE-009',
    rule_name: 'Network Infrastructure Anomaly',
    rule_type: 'pattern',
    threshold_value: null,
    window_seconds: 300,
    severity: 'low',
    category: 'infrastructure',
    description: 'Detects AP disconnections, switch port flapping, and RF link drops.',
    cooldown_seconds: 120,
    is_active: 1,
  },
  {
    rule_id: 'RULE-010',
    rule_name: 'Monitoring and Logging Gaps',
    rule_type: 'threshold',
    threshold_value: null,
    window_seconds: 600,
    severity: 'informational',
    category: 'monitoring',
    description: 'Detects when expected syslog or AP heartbeat streams stop transmitting.',
    cooldown_seconds: 600,
    is_active: 1,
  },
];

const USERS = [
  {
    user_id: 'USR-001',
    username: 'admin',
    password_hash: '8c6976e5b5410415bde908bd4dee15dfb167a9c873fc4bb8a81f6f2ab448a918', // 'admin' sha256
    role: 'ADMIN',
    full_name: 'Dardmaan Singh (Network Admin)',
    email: 'admin@campus.edu',
    is_active: 1,
  },
  {
    user_id: 'USR-002',
    username: 'security',
    password_hash: '2e37e96b86b864a7c88df483b8782f2f703e2ff50702dfeb3d8eebe0642fa35b', // 'security' sha256
    role: 'SECURITY',
    full_name: 'Security Team Analyst',
    email: 'soc@campus.edu',
    is_active: 1,
  },
];

const ACCESS_POINTS = [
  { id: 'AP-LIB-01', name: 'Library AP Floor 1', ip: '10.10.1.101', loc: 'Library', sw: 'SW-ACC-LIB', port: 'Gi0/1', vlan: '10', ssid: 'Campus-WiFi-Student', bssid: '12:E8:92:97:62:B8' },
  { id: 'AP-LIB-02', name: 'Library AP Floor 2', ip: '10.10.1.102', loc: 'Library', sw: 'SW-ACC-LIB', port: 'Gi0/2', vlan: '10', ssid: 'Engineering-Lab-WiFi', bssid: '4E:CE:AD:65:28:56' },
  { id: 'AP-LIB-05', name: 'Library Reading Hall', ip: '10.10.1.105', loc: 'Library', sw: 'SW-ACC-LIB', port: 'Gi0/5', vlan: '10', ssid: 'Engineering-Lab-WiFi', bssid: '12:09:D9:81:E4:85' },
  { id: 'AP-LIB-15', name: 'Library Research Lab', ip: '10.10.1.115', loc: 'Library', sw: 'SW-ACC-LIB', port: 'Gi0/15', vlan: '10', ssid: 'Campus-WiFi-Staff', bssid: '22:F3:CE:DC:E9:82' },
  { id: 'AP-ACA-06', name: 'Academic Block B West', ip: '10.10.2.106', loc: 'Academic-Block-B', sw: 'SW-ACC-ACA', port: 'Gi0/6', vlan: '20', ssid: 'Campus-WiFi-Staff', bssid: 'C2:98:F3:4A:31:09' },
  { id: 'AP-ACA-07', name: 'Academic Block A East', ip: '10.10.2.107', loc: 'Academic-Block-A', sw: 'SW-ACC-ACA', port: 'Gi0/7', vlan: '20', ssid: 'Campus-WiFi-Student', bssid: '8A:E8:74:FB:55:45' },
  { id: 'AP-ACA-12', name: 'Academic Block A Lecture 1', ip: '10.10.2.112', loc: 'Academic-Block-A', sw: 'SW-ACC-ACA', port: 'Gi0/12', vlan: '20', ssid: 'Campus-WiFi-Guest', bssid: 'FA:A7:9C:57:88:88' },
  { id: 'AP-ACA-15', name: 'Academic Block B Main', ip: '10.10.2.115', loc: 'Academic-Block-B', sw: 'SW-ACC-ACA', port: 'Gi0/15', vlan: '20', ssid: 'Campus-WiFi-Staff', bssid: 'FE:3D:41:7C:12:0F' },
  { id: 'AP-COM-03', name: 'Computer Lab 3 Network', ip: '10.10.3.103', loc: 'Computer-Lab', sw: 'SW-ACC-CS', port: 'Gi0/3', vlan: '30', ssid: 'Campus-WiFi-Staff', bssid: '0A:DF:19:31:2C:A8' },
  { id: 'AP-COM-04', name: 'Computer Lab 4 Main', ip: '10.10.3.104', loc: 'Computer-Lab', sw: 'SW-ACC-CS', port: 'Gi0/4', vlan: '30', ssid: 'Campus-WiFi-Guest', bssid: 'CA:52:D0:FB:46:CA' },
  { id: 'AP-HOS-06', name: 'Hostel Block AP North', ip: '10.10.4.106', loc: 'Hostel-Block', sw: 'SW-ACC-HOS', port: 'Gi0/6', vlan: '40', ssid: 'Engineering-Lab-WiFi', bssid: '62:90:DF:15:3D:BC' },
  { id: 'AP-HOS-12', name: 'Hostel Block AP South', ip: '10.10.4.112', loc: 'Hostel-Block', sw: 'SW-ACC-HOS', port: 'Gi0/12', vlan: '40', ssid: 'Campus-WiFi-Guest', bssid: '76:D8:BD:32:A9:44' },
  { id: 'AP-CS-01', name: 'CS Dept AP Lab 1', ip: '10.10.2.101', loc: 'Computer-Lab', sw: 'SW-ACC-CS', port: 'Gi0/1', vlan: '20', ssid: 'Engineering-Lab-WiFi', bssid: '5A:33:11:88:99:AA' },
  { id: 'AP-CS-02', name: 'CS Dept AP Lab 2', ip: '10.10.2.102', loc: 'Computer-Lab', sw: 'SW-ACC-CS', port: 'Gi0/2', vlan: '20', ssid: 'Campus-WiFi-Student', bssid: '5A:33:11:88:99:BB' },
  { id: 'AP-CAFE-01', name: 'Cafeteria AP', ip: '10.10.3.101', loc: 'Campus-Common', sw: 'SW-DIST-01', port: 'Gi0/5', vlan: '30', ssid: 'Campus-WiFi-Guest', bssid: '5A:33:11:88:99:CC' },
  { id: 'AP-ADMIN-01', name: 'Admin Building AP', ip: '10.10.4.101', loc: 'Admin-Block', sw: 'SW-DIST-02', port: 'Gi0/3', vlan: '40', ssid: 'Campus-WiFi-Staff', bssid: '5A:33:11:88:99:DD' },
];

const DATA_SOURCES = [
  {
    id: 'SRC-SYSLOG',
    name: 'Engine E1 Syslog Collector (RFC 5424)',
    source_type: 'syslog_e1',
    is_simulated: 1,
    is_enabled: 1,
    status: 'active',
    host: '127.0.0.1',
    port: 514,
    config: JSON.stringify({ note: 'E1 captures packets and forwards RFC 5424 syslog messages to E2 queue.' }),
  },
  {
    id: 'SRC-PCAP',
    name: 'Wireless 802.11 Monitor Interface (wlan0)',
    source_type: 'wireless_ap',
    is_simulated: 1,
    is_enabled: 1,
    status: 'active',
    host: '127.0.0.1',
    port: 0,
    config: JSON.stringify({ note: 'Promiscuous/monitor mode BPF filter capturing management and data frames.' }),
  },
  {
    id: 'SRC-SAMPLES',
    name: 'Campus High-Traffic & Port-Scan Sample Feeds',
    source_type: 'csv_replay',
    is_simulated: 1,
    is_enabled: 1,
    status: 'active',
    host: '127.0.0.1',
    port: 0,
    config: JSON.stringify({ note: 'Replays high_traffic_logs, dns_activity_logs, and port_scan_simulation_logs.' }),
  },
];

const REPORTS = [
  {
    report_id: 'REP-20261105-01',
    generated_by: 'USR-001',
    report_type: 'DAILY_TRAFFIC_SUMMARY',
    title: 'Campus Wireless Network 24-Hour Security & Traffic Summary',
    period_start: new Date(Date.now() - 86400000).toISOString(),
    period_end: new Date().toISOString(),
    generated_at: new Date().toISOString(),
    summary_json: JSON.stringify({
      total_packets_inspected: 105600,
      bandwidth_volume_gb: 35.71,
      total_active_aps: 16,
      top_source_talkers: [
        { ip: '10.12.4.143', volume_mb: 28400, ap: 'AP-LIB-02', location: 'Library' },
        { ip: '10.6.0.100', volume_mb: 1250, ap: 'AP-LIB-15', location: 'Library' },
        { ip: '10.3.1.194', volume_mb: 850, ap: 'AP-HOS-06', location: 'Hostel-Block' },
      ],
      incidents_detected: { high_traffic: 12, port_scans: 6, dns_spikes: 8 },
      compliance_status: 'Compliant with Academic FERPA / Campus AUP',
    }),
  },
];

async function seedInitialData() {
  await db.initialize();
  const now = new Date().toISOString();

  // 1. Seed Rules
  for (const r of RULES) {
    const existing = db.queryOne('SELECT id FROM detection_rules WHERE id = ? OR rule_id = ?', [r.rule_id, r.rule_id]);
    if (!existing) {
      db.execute(
        `INSERT INTO detection_rules (
          id, rule_id, name, rule_name, rule_type, threshold, threshold_value,
          detection_window_seconds, window_seconds, severity, confidence, category, description,
          cooldown_seconds, alert_count, false_positive_count, enabled, is_active, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'high', ?, ?, ?, 0, 0, ?, ?, ?, ?)`,
        [
          r.rule_id, r.rule_id, r.rule_name, r.rule_name, r.rule_type,
          r.threshold_value, r.threshold_value, r.window_seconds, r.window_seconds,
          r.severity, r.category, r.description, r.cooldown_seconds,
          r.is_active, r.is_active, now, now
        ]
      );
    }
  }

  // 2. Seed Users
  for (const u of USERS) {
    const existing = db.queryOne('SELECT id FROM users WHERE username = ?', [u.username]);
    if (!existing) {
      db.execute(
        `INSERT INTO users (id, user_id, username, password_hash, hashed_password, role, full_name, email, is_active, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [u.user_id, u.user_id, u.username, u.password_hash, u.password_hash, u.role, u.full_name, u.email, u.is_active, now]
      );
    }
  }

  // 3. Seed Access Points
  for (const ap of ACCESS_POINTS) {
    const existing = db.queryOne('SELECT id FROM network_assets WHERE ap_id = ? OR id = ?', [ap.id, ap.id]);
    if (!existing) {
      db.execute(
        `INSERT INTO network_assets (id, asset_type, name, ip_address, location, ap_id, ssid, switch_id, switch_port, vlan_id, is_authorized, status, last_seen, created_at, updated_at)
         VALUES (?, 'access_point', ?, ?, ?, ?, ?, ?, ?, ?, 1, 'online', ?, ?, ?)`,
        [ap.id, ap.name, ap.ip, ap.loc, ap.id, ap.ssid, ap.sw, ap.port, ap.vlan, now, now, now]
      );
    } else {
      // Ensure location, ssid, and bssid are populated if missing
      db.execute(
        `UPDATE network_assets SET location = ?, ssid = ? WHERE (ap_id = ? OR id = ?) AND (location IS NULL OR location = '')`,
        [ap.loc, ap.ssid, ap.id, ap.id]
      );
    }
  }

  // 4. Seed Data Sources
  for (const src of DATA_SOURCES) {
    const existing = db.queryOne('SELECT id FROM data_sources WHERE id = ?', [src.id]);
    if (!existing) {
      db.execute(
        `INSERT INTO data_sources (id, name, source_type, is_simulated, is_enabled, status, host, port, config, last_event_at, events_total, events_last_minute, parse_failures, heartbeat_interval_seconds, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, 0, 30, ?, ?)`,
        [src.id, src.name, src.source_type, src.is_simulated, src.is_enabled, src.status, src.host, src.port, src.config, now, now, now]
      );
    }
  }

  // 5. Seed Reports
  for (const rep of REPORTS) {
    const existing = db.queryOne('SELECT report_id FROM reports WHERE report_id = ?', [rep.report_id]);
    if (!existing) {
      db.execute(
        `INSERT INTO reports (report_id, generated_by, report_type, title, period_start, period_end, generated_at, summary_json)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        [rep.report_id, rep.generated_by, rep.report_type, rep.title, rep.period_start, rep.period_end, rep.generated_at, rep.summary_json]
      );
    }
  }

  db.saveImmediate();
  console.log('[E4 Seed] Baseline database records ensured successfully.');
}

module.exports = {
  seedInitialData,
  RULES,
  USERS,
  ACCESS_POINTS,
};

if (require.main === module) {
  seedInitialData().then(() => {
    console.log('[E4 Seed] Standalone seed run finished.');
    process.exit(0);
  });
}
