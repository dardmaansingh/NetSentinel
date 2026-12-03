/**
 * ==============================================================================
 * Engine E3: Rule-Based Detection Engine (Decides what is suspicious)
 * Folder: engines/e3_detection/
 * ==============================================================================
 * 1. Compares each E2 window summary with its rules:
 *    - More than 15 distinct ports       -> PORT_SCAN (CRITICAL)
 *    - High connection count (> 100)     -> HIGH_TRAFFIC / DOS_FLOOD (HIGH)
 *    - High failed connection count (> 10)-> BRUTE_FORCE / FAILED_PROBE (HIGH)
 *    - High byte transfer volume (> 5MB) -> DATA_EXFILTRATION / BANDWIDTH_ABUSE (MEDIUM)
 * 2. Evaluates individual stream events and the 20 explainable suspicious activity rules.
 * 3. Creates an alert with rule type, severity, and details, and gives it to E4.
 * ==============================================================================
 */

import { Alert, NetworkLogRecord, WindowSummary } from '../../src/types';
import { evaluateWindowSummary } from './summary-rules';
import { evaluateSingleStreamEvent, TWENTY_EXPLAINABLE_RULES } from './stream-rules';

export { TWENTY_EXPLAINABLE_RULES, evaluateWindowSummary, evaluateSingleStreamEvent };

const FAILED_STATES = new Set(['FAIL', 'FAILED', 'DENIED', 'REJ', 'S0', 'DROP']);

export class RuleEngine {
  public readonly name = 'E3: Rule-Based Detection Engine';
  public readonly subject = 'DSA / DAA';

  public windowMs: number = 60 * 1000;
  public totalAlertsRaised: number = 0;

  // Per-IP O(1) sliding window trackers for individual stream events
  public trafficWindows: Map<string, number[]> = new Map();
  public failedWindows: Map<string, number[]> = new Map();
  public dnsWindows: Map<string, number[]> = new Map();
  public byteWindows: Map<string, { time: number; bytes: number }[]> = new Map();
  public portWindows: Map<string, { time: number; port: number }[]> = new Map();
  public portCounts: Map<string, Map<number, number>> = new Map();
  public lastAlertTimes: Map<string, number> = new Map();

  public onAlert?: (alert: Alert) => Promise<void> | void;

  setAlertHandler(handler: (alert: Alert) => Promise<void> | void) {
    this.onAlert = handler;
  }

  // 1. Compare each E2 WindowSummary batch against E3 rules
  async detectFromSummaries(summaries: WindowSummary[], options: { skipCooldown?: boolean } = {}): Promise<Alert[]> {
    const raisedAlerts: Alert[] = [];

    for (const summary of summaries) {
      const matches = evaluateWindowSummary(summary);
      for (const match of matches) {
        const alert = await this.raiseAlert({
          rule_id: match.rule_id,
          rule_name: match.rule_name,
          alert_type: match.alert_type,
          severity: match.severity,
          source_ip: summary.source_ip,
          ap_id: summary.sample_ap_id,
          event_time: summary.window_end,
          title: match.title,
          description: match.description,
          event_count: match.event_count,
          cooldown_seconds: options.skipCooldown ? 0 : match.cooldown_seconds,
          evidence: match.evidence,
          recommended_steps: match.recommended_steps,
        });
        if (alert) raisedAlerts.push(alert);
      }
    }

    return raisedAlerts;
  }

  // 2. Evaluate individual stream events across sliding windows & 20 explainable rules
  async processLog(log: NetworkLogRecord): Promise<void> {
    if (!log || !log.source_ip) return;

    const ip = log.source_ip;
    const parsedTime = log.event_time ? new Date(log.event_time).getTime() : Date.now();
    const now = Number.isNaN(parsedTime) ? Date.now() : parsedTime;
    const cutoff = now - this.windowMs;

    // R2: High Traffic / DoS Flood (> 100 connections in window)
    if (!this.trafficWindows.has(ip)) this.trafficWindows.set(ip, []);
    const tWin = this.trafficWindows.get(ip)!;
    tWin.push(now);
    while (tWin.length > 0 && tWin[0] < cutoff) tWin.shift();

    if (tWin.length > 100) {
      await this.raiseAlert({
        rule_id: 'R2',
        rule_name: 'High Traffic / DoS Flood',
        alert_type: 'DOS_FLOOD',
        severity: 'high',
        source_ip: ip,
        destination_ip: log.destination_ip,
        ap_id: log.ap_id,
        log_id: log.log_id,
        event_time: log.event_time,
        title: `High Traffic / DoS Flood from ${ip}`,
        description: `Source IP ${ip} generated ${tWin.length} connections (>100 threshold) within sliding window.`,
        event_count: tWin.length,
        cooldown_seconds: 120,
        evidence: { connections_in_window: tWin.length, ap_id: log.ap_id, ssid: log.ssid },
        recommended_steps: 'Rate-limit client interface and enable flood protection.',
      });
    }

    // R3: Brute Force / Failed Probe (> 10 failed connections in window)
    const state = String(log.authentication_result || '').toUpperCase();
    if (FAILED_STATES.has(state)) {
      if (!this.failedWindows.has(ip)) this.failedWindows.set(ip, []);
      const fWin = this.failedWindows.get(ip)!;
      fWin.push(now);
      while (fWin.length > 0 && fWin[0] < cutoff) fWin.shift();

      if (fWin.length > 10) {
        await this.raiseAlert({
          rule_id: 'R3',
          rule_name: 'Brute Force / Failed Probe',
          alert_type: 'BRUTE_FORCE',
          severity: 'high',
          source_ip: ip,
          destination_ip: log.destination_ip,
          ap_id: log.ap_id,
          log_id: log.log_id,
          event_time: log.event_time,
          title: `Brute Force / Failed Probe from ${ip}`,
          description: `Source IP ${ip} exceeded failed probe threshold (${fWin.length} > 10).`,
          event_count: fWin.length,
          cooldown_seconds: 180,
          evidence: { failed_in_window: fWin.length, state },
          recommended_steps: 'Inspect auth logs and lock or block source IP.',
        });
      }
    }

    // R4: Byte Transfer Volume (> 5MB cumulative in window)
    const bytes = Number(log.bytes_transferred ?? log.bytes_sent ?? 0);
    if (bytes > 0) {
      if (!this.byteWindows.has(ip)) this.byteWindows.set(ip, []);
      const bWin = this.byteWindows.get(ip)!;
      bWin.push({ time: now, bytes });
      while (bWin.length > 0 && bWin[0].time < cutoff) bWin.shift();
      const totalBytes = bWin.reduce((acc, item) => acc + item.bytes, 0);
      if (totalBytes > 5 * 1024 * 1024) {
        await this.raiseAlert({
          rule_id: 'R4',
          rule_name: 'Data Exfiltration / Bandwidth Abuse',
          alert_type: 'DATA_EXFILTRATION',
          severity: 'medium',
          source_ip: ip,
          destination_ip: log.destination_ip,
          ap_id: log.ap_id,
          log_id: log.log_id,
          event_time: log.event_time,
          title: `Bandwidth Abuse (${(totalBytes / (1024 * 1024)).toFixed(2)} MB) from ${ip}`,
          description: `Source IP ${ip} exceeded 5 MB sliding window byte threshold.`,
          event_count: bWin.length,
          cooldown_seconds: 180,
          evidence: { window_bytes: totalBytes, ap_id: log.ap_id },
          recommended_steps: 'Inspect destination IPs for unauthorized large data transfers.',
        });
      }
    }

    // R5: DNS Query Burst (>= 20 queries in window)
    if (log.destination_port === 53 || log.dns_query || log.log_type === 'DNS_ACTIVITY') {
      if (!this.dnsWindows.has(ip)) this.dnsWindows.set(ip, []);
      const dWin = this.dnsWindows.get(ip)!;
      dWin.push(now);
      while (dWin.length > 0 && dWin[0] < cutoff) dWin.shift();

      if (dWin.length >= 20) {
        await this.raiseAlert({
          rule_id: 'R5',
          rule_name: 'High DNS Query Rate',
          alert_type: 'DNS_ANOMALY',
          severity: 'medium',
          source_ip: ip,
          destination_ip: log.destination_ip,
          ap_id: log.ap_id,
          log_id: log.log_id,
          event_time: log.event_time,
          title: `High DNS Query Rate Anomaly from ${ip}`,
          description: `Source IP ${ip} generated ${dWin.length} DNS queries in 60s window.`,
          event_count: dWin.length,
          cooldown_seconds: 120,
          evidence: { dns_queries_in_window: dWin.length, domain: log.dns_query, ap_id: log.ap_id },
          recommended_steps: 'Inspect DNS queries for tunneling or DGA malware.',
        });
      }
    }

    // R1: Distinct-Port Scan Map (> 15 distinct ports -> CRITICAL)
    if (log.destination_port && log.destination_port > 0) {
      const port = log.destination_port;
      if (!this.portWindows.has(ip)) {
        this.portWindows.set(ip, []);
        this.portCounts.set(ip, new Map());
      }
      const pWin = this.portWindows.get(ip)!;
      const pMap = this.portCounts.get(ip)!;
      pWin.push({ time: now, port });
      pMap.set(port, (pMap.get(port) || 0) + 1);

      while (pWin.length > 0 && pWin[0].time < cutoff) {
        const expired = pWin.shift()!;
        const c = pMap.get(expired.port) || 0;
        if (c <= 1) pMap.delete(expired.port);
        else pMap.set(expired.port, c - 1);
      }

      const distinctPorts = pMap.size;
      if (distinctPorts > 15 || log.log_type === 'PORT_SCAN_SIMULATION') {
        await this.raiseAlert({
          rule_id: 'R1',
          rule_name: 'Port Scan Detected',
          alert_type: 'PORT_SCAN',
          severity: 'critical',
          source_ip: ip,
          destination_ip: log.destination_ip,
          ap_id: log.ap_id,
          log_id: log.log_id,
          event_time: log.event_time,
          title: `Port Scan Detected from ${ip}`,
          description: `Source IP ${ip} contacted ${distinctPorts} distinct ports within sliding window.`,
          event_count: Math.max(1, distinctPorts),
          cooldown_seconds: 180,
          evidence: { distinct_ports: distinctPorts, sample_port: port, target_ip: log.destination_ip, ap_id: log.ap_id },
          recommended_steps: 'Block source IP at firewall/ACL level.',
        });
      }
    }

    // Remaining per-event rules among the 20 explainable suspicious activity rules
    const singleMatches = evaluateSingleStreamEvent(log);
    for (const m of singleMatches) {
      await this.raiseAlert({
        rule_id: m.rule.rule_id,
        rule_name: m.rule.rule_name,
        alert_type: m.rule.alert_type,
        severity: m.rule.severity,
        source_ip: ip,
        destination_ip: log.destination_ip,
        ap_id: log.ap_id,
        log_id: log.log_id,
        event_time: log.event_time,
        title: m.title,
        description: `${m.description} (${m.rule.explanation})`,
        event_count: m.event_count,
        cooldown_seconds: m.cooldown_seconds,
        evidence: m.evidence,
        recommended_steps: m.rule.recommended_steps,
      });
    }
  }

  // 3. Create structured Alert and pass to E4
  async raiseAlert(params: {
    rule_id: string;
    rule_name: string;
    alert_type: string;
    severity: 'critical' | 'high' | 'medium' | 'low';
    source_ip: string;
    destination_ip?: string | null;
    ap_id?: string | null;
    log_id?: string | null;
    event_time?: string;
    title: string;
    description: string;
    event_count: number;
    cooldown_seconds: number;
    evidence: Record<string, unknown>;
    recommended_steps: string;
  }): Promise<Alert | null> {
    const cdKey = `${params.rule_id}:${params.source_ip}`;
    const parsedNow = params.event_time ? new Date(params.event_time).getTime() : Date.now();
    const now = Number.isNaN(parsedNow) ? Date.now() : parsedNow;
    const cooldownMs = params.cooldown_seconds * 1000;
    const lastAlert = this.lastAlertTimes.get(cdKey);

    if (cooldownMs > 0 && lastAlert && now - lastAlert < cooldownMs) {
      return null;
    }

    this.lastAlertTimes.set(cdKey, now);
    const alertId = `ALT-${Date.now()}-${Math.floor(Math.random() * 10000)}`;
    const nowIso = new Date(now).toISOString();

    const alert: Alert = {
      id: alertId,
      alert_id: alertId,
      rule_id: params.rule_id,
      rule_name: params.rule_name,
      log_id: params.log_id,
      alert_time: nowIso,
      first_seen: nowIso,
      last_seen: nowIso,
      alert_type: params.alert_type,
      title: params.title,
      description: params.description,
      severity: params.severity,
      confidence: 'high',
      status: 'new',
      source_ip: params.source_ip,
      destination_ip: params.destination_ip,
      ap_id: params.ap_id,
      event_count: params.event_count,
      assigned_to: null,
      simulated: true,
      evidence: params.evidence,
      recommended_steps: params.recommended_steps,
      created_at: nowIso,
      updated_at: nowIso,
    };

    this.totalAlertsRaised++;
    if (this.onAlert) {
      await this.onAlert(alert);
    }
    return alert;
  }
}

export const e3RuleEngine = new RuleEngine();
