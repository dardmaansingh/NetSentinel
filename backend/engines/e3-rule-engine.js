/**
 * ==============================================================================
 * Engine E3: Rule-Based Analysis & Alerting Engine (JavaScript)
 * Mini Project 2026: Wireless Network Traffic Monitoring System
 * ==============================================================================
 * Engine Owner: Smita (Student A)
 * 
 * Handbook Specification (Section 4.11, 4.13, 4.18):
 * - Threshold-based rule matching using sliding window counters
 * - O(1) amortised complexity per log event
 * - Algorithm:
 *   1. Hash map of source IP -> deque of timestamps (High Traffic - R1)
 *   2. Hash map of source IP -> deque of DNS query timestamps (High DNS Activity - R2)
 *   3. Hash map of source IP -> deque of (time, port) + map port -> count (Port Scan - R3)
 *   4. Alert cool-down tracker: (rule + ip) -> last alert timestamp
 * - When thresholds are breached, generates Alert and sends to E4
 * ==============================================================================
 */

const { Alert } = require('../database/models');
const db = require('../database/db');

class RuleEngine {
  constructor(options = {}) {
    this.name = 'E3: Rule-Based Analysis & Alerting Engine';
    this.owner = 'Smita (Student A)';
    this.onAlert = options.onAlert || null; // Callback sending Alert to E4

    // Sliding window observation window W in milliseconds (default: 60s)
    this.windowMs = 60 * 1000;

    // In-memory sliding window state structures
    // 1. All traffic window: ip -> Array<number (epoch ms)>
    this.trafficWindows = new Map();

    // 2. DNS activity window: ip -> Array<number (epoch ms)>
    this.dnsWindows = new Map();

    // 3. Port scan window: ip -> Array<{ time: number, port: number }>
    this.portWindows = new Map();
    // ip -> Map<port, count>
    this.portCounts = new Map();

    // 4. Cool-down tracker: key (ruleId:ip) -> number (epoch ms of last fired alert)
    this.lastAlertTimes = new Map();

    // Dynamic rule thresholds (cached from DB)
    this.rules = new Map();
    this.loadRulesFromDB();

    this.totalAlertsRaised = 0;
  }

  /**
   * Set downstream alert consumer (Engine E4).
   * @param {Function} callback Callback receiving (Alert instance)
   */
  setAlertHandler(callback) {
    this.onAlert = callback;
  }

  /**
   * Loads active rules and thresholds from detection_rules table.
   */
  loadRulesFromDB() {
    try {
      const rows = db.query('SELECT * FROM detection_rules WHERE is_active = 1 OR enabled = 1');
      for (const r of rows) {
        const id = r.rule_id || r.id;
        this.rules.set(id, {
          id,
          name: r.rule_name || r.name,
          type: r.rule_type || 'sliding_window',
          threshold: r.threshold_value != null ? r.threshold_value : (r.threshold || 20),
          window_seconds: r.window_seconds || r.detection_window_seconds || 60,
          severity: (r.severity || 'medium').toLowerCase(),
          cooldown_seconds: r.cooldown_seconds || 180,
          description: r.description || '',
        });
      }
    } catch (_) {}
  }

  /**
   * Main Engine E3 processing entry point.
   * Evaluates incoming normalized NetworkLog against all active rules.
   * @param {Object} log NetworkLog instance
   */
  async processLog(log) {
    if (!log || !log.source_ip) return;

    const ip = log.source_ip;
    const now = log.event_time ? new Date(log.event_time).getTime() : Date.now();
    const W = this.windowMs;

    // ── 1. Update Sliding Window Counters ───────────────────────────────────

    // Traffic volume window (all packets for this source IP)
    if (!this.trafficWindows.has(ip)) this.trafficWindows.set(ip, []);
    const win = this.trafficWindows.get(ip);
    win.push(now);

    // DNS activity window (dest port 53 or DNS query)
    if (log.destination_port === 53 || log.dns_query || log.log_type === 'DNS_ACTIVITY') {
      if (!this.dnsWindows.has(ip)) this.dnsWindows.set(ip, []);
      this.dnsWindows.get(ip).push(now);
    }

    // Distinct port scan tracking
    if (log.destination_port) {
      if (!this.portWindows.has(ip)) {
        this.portWindows.set(ip, []);
        this.portCounts.set(ip, new Map());
      }
      const pWin = this.portWindows.get(ip);
      const pCounts = this.portCounts.get(ip);

      pWin.push({ time: now, port: log.destination_port });
      pCounts.set(log.destination_port, (pCounts.get(log.destination_port) || 0) + 1);
    }

    // ── 2. Evict Outdated Window Elements (Older than now - W) ───────────────

    const cutoff = now - W;

    // Evict traffic window
    while (win.length > 0 && win[0] < cutoff) {
      win.shift();
    }

    // Evict DNS window
    if (this.dnsWindows.has(ip)) {
      const dWin = this.dnsWindows.get(ip);
      while (dWin.length > 0 && dWin[0] < cutoff) {
        dWin.shift();
      }
    }

    // Evict port scan window & decrement count
    if (this.portWindows.has(ip)) {
      const pWin = this.portWindows.get(ip);
      const pCounts = this.portCounts.get(ip);
      while (pWin.length > 0 && pWin[0].time < cutoff) {
        const expired = pWin.shift();
        const currentCount = pCounts.get(expired.port) - 1;
        if (currentCount <= 0) {
          pCounts.delete(expired.port);
        } else {
          pCounts.set(expired.port, currentCount);
        }
      }
    }

    // ── 3. Evaluate Rule Thresholds ──────────────────────────────────────────

    // Rule R1 / RULE-004: High Traffic Anomaly
    const r1 = this.rules.get('R1') || this.rules.get('RULE-004');
    const r1Threshold = r1 ? r1.threshold : 25;
    if (win.length >= r1Threshold || log.log_type === 'HIGH_TRAFFIC') {
      await this.raiseAlert({
        rule_id: r1 ? r1.id : 'R1',
        rule_name: r1 ? r1.name : 'High Traffic Volume Anomaly',
        alert_type: 'HIGH_TRAFFIC',
        severity: r1 ? r1.severity : 'high',
        source_ip: ip,
        destination_ip: log.destination_ip,
        ap_id: log.ap_id,
        log_id: log.log_id,
        title: `Unusual High Traffic Burst from ${ip}`,
        description: `Source IP ${ip} transmitted ${win.length} packets / high traffic burst on Access Point ${log.ap_id || 'Campus AP'}.`,
        event_count: win.length,
        cooldown: r1 ? r1.cooldown_seconds : 120,
        evidence: {
          packet_count_in_window: win.length,
          last_bytes_transferred: log.bytes_transferred,
          ap_id: log.ap_id,
          ssid: log.ssid,
          bssid: log.bssid,
        },
        recommended_steps: [
          'Verify bandwidth utilization on the designated access point.',
          'Determine if host is downloading large datasets or engaging in data exfiltration.',
          'Apply traffic shaping or VLAN bandwidth limits if unauthorized.',
        ],
      });
    }

    // Rule R2 / RULE-001: High DNS Activity Anomaly
    const dnsWin = this.dnsWindows.get(ip);
    const r2 = this.rules.get('R2') || this.rules.get('RULE-001');
    const r2Threshold = r2 ? r2.threshold : 15;
    if ((dnsWin && dnsWin.length >= r2Threshold) || log.log_type === 'DNS_ACTIVITY') {
      await this.raiseAlert({
        rule_id: r2 ? r2.id : 'R2',
        rule_name: r2 ? r2.name : 'High DNS Activity Anomaly',
        alert_type: 'HIGH_DNS_ACTIVITY',
        severity: r2 ? r2.severity : 'medium',
        source_ip: ip,
        destination_ip: log.destination_ip,
        ap_id: log.ap_id,
        log_id: log.log_id,
        title: `High DNS Query Rate Anomaly from ${ip}`,
        description: `Source IP ${ip} generated excessive DNS query bursts (${dnsWin ? dnsWin.length : 1} queries in 60s window).`,
        event_count: dnsWin ? dnsWin.length : 1,
        cooldown: r2 ? r2.cooldown_seconds : 120,
        evidence: {
          dns_queries_in_window: dnsWin ? dnsWin.length : 1,
          domain: log.dns_query,
          destination_ip: log.destination_ip,
        },
        recommended_steps: [
          'Examine queried domains for algorithmic domain generation (DGA) or DNS tunneling indicators.',
          'Cross-reference destination DNS resolver with college authorized DNS servers.',
          'Inspect client endpoint for malware beaconing activity.',
        ],
      });
    }

    // Rule R3 / RULE-002: Port Scan Attack
    const pCounts = this.portCounts.get(ip);
    const distinctPortCount = pCounts ? pCounts.size : 0;
    const r3 = this.rules.get('R3') || this.rules.get('RULE-002');
    const r3Threshold = r3 ? r3.threshold : 10;
    if (distinctPortCount >= r3Threshold || log.log_type === 'PORT_SCAN_SIMULATION') {
      const scannedPorts = pCounts ? Array.from(pCounts.keys()).slice(0, 15) : [log.destination_port];
      await this.raiseAlert({
        rule_id: r3 ? r3.id : 'R3',
        rule_name: r3 ? r3.name : 'Port Scan Detected',
        alert_type: 'PORT_SCAN',
        severity: r3 ? r3.severity : 'high',
        source_ip: ip,
        destination_ip: log.destination_ip,
        ap_id: log.ap_id,
        log_id: log.log_id,
        title: `Reconnaissance Port Scan Detected from ${ip}`,
        description: `Source IP ${ip} contacted ${distinctPortCount} distinct ports within sliding window.`,
        event_count: distinctPortCount,
        cooldown: r3 ? r3.cooldown_seconds : 180,
        evidence: {
          scanned_port_count: distinctPortCount,
          sample_ports_scanned: scannedPorts,
          target_ip: log.destination_ip,
        },
        recommended_steps: [
          'Review firewall ingress drop rules for the source IP address.',
          'Isolate the scanning station on a quarantine wireless VLAN.',
          'Verify if vulnerability scanner was authorized by Campus Security Ops.',
        ],
      });
    }
  }

  /**
   * Raises an alert with deduplication & cool-down tracking (Section 4.18).
   * @param {Object} alertParams
   */
  async raiseAlert(alertParams) {
    const cdKey = `${alertParams.rule_id}:${alertParams.source_ip}`;
    const now = Date.now();
    const cooldownMs = (alertParams.cooldown || 120) * 1000;
    const lastAlert = this.lastAlertTimes.get(cdKey);

    if (lastAlert && now - lastAlert < cooldownMs) {
      // Suppress duplicate alert within cool-down window
      return null;
    }

    this.lastAlertTimes.set(cdKey, now);
    this.totalAlertsRaised++;

    // Increment alert count in rules table
    try {
      db.execute(
        'UPDATE detection_rules SET alert_count = alert_count + 1, last_triggered = ? WHERE id = ? OR rule_id = ?',
        [new Date().toISOString(), alertParams.rule_id, alertParams.rule_id]
      );
    } catch (_) {}

    const alert = new Alert({
      alert_id: `ALT-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
      rule_id: alertParams.rule_id,
      rule_name: alertParams.rule_name,
      log_id: alertParams.log_id,
      alert_time: new Date().toISOString(),
      first_seen: new Date().toISOString(),
      last_seen: new Date().toISOString(),
      alert_type: alertParams.alert_type,
      title: alertParams.title,
      severity: alertParams.severity,
      confidence: 'high',
      source_ip: alertParams.source_ip,
      destination_ip: alertParams.destination_ip,
      ap_id: alertParams.ap_id,
      description: alertParams.description,
      status: 'new', // Lifecycle: GENERATED/new -> STORED
      event_count: alertParams.event_count || 1,
      evidence: alertParams.evidence,
      recommended_steps: alertParams.recommended_steps,
      simulated: 1,
    });

    // Send to E4 (Log & Alert Management Engine)
    if (this.onAlert) {
      await this.onAlert(alert);
    }

    return alert;
  }
}

const e3RuleEngine = new RuleEngine();

module.exports = {
  RuleEngine,
  e3RuleEngine,
};

