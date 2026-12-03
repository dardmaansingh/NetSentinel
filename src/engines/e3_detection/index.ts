/**
 * ==============================================================================
 * Engine E3: Rule & Anomaly Detection Engine (DSA / DAA)
 * Folder: src/engines/e3_detection/
 * ==============================================================================
 * - Evaluates E2 JSON WindowSummary batches (e.g. via function call or POST /api/detect)
 * - Also supports per-event O(1) sliding window deques & distinct-port maps
 * - Enforces per-rule alert cool-down to suppress alert storms
 * - Emits structured Alert objects forwarded to E4 for persistence
 * ==============================================================================
 */

import { Alert, NetworkLogRecord, WindowSummary } from '../../types';
import { evaluateWindowSummary } from './rules';

export class RuleEngine {
  public readonly name = 'E3: Rule & Anomaly Detection Engine';
  public readonly subject = 'DSA / DAA';

  public windowMs: number = 60 * 1000;
  public totalAlertsRaised: number = 0;

  // Per-event sliding window structures (O(1) amortized)
  public trafficWindows: Map<string, number[]> = new Map();
  public dnsWindows: Map<string, number[]> = new Map();
  public portWindows: Map<string, { time: number; port: number }[]> = new Map();
  public portCounts: Map<string, Map<number, number>> = new Map();
  public lastAlertTimes: Map<string, number> = new Map();

  public onAlert?: (alert: Alert) => Promise<void> | void;

  setAlertHandler(handler: (alert: Alert) => Promise<void> | void) {
    this.onAlert = handler;
  }

  // Batch summary detection entrypoint (used by E2 -> E3 function call & POST /api/detect)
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

  // Streaming per-event sliding-window evaluation
  async processLog(log: NetworkLogRecord): Promise<void> {
    if (!log || !log.source_ip) return;

    const ip = log.source_ip;
    const now = log.event_time ? new Date(log.event_time).getTime() : Date.now();
    const cutoff = now - this.windowMs;

    // 1. Traffic volume sliding window (R1)
    if (!this.trafficWindows.has(ip)) this.trafficWindows.set(ip, []);
    const tWin = this.trafficWindows.get(ip)!;
    tWin.push(now);
    while (tWin.length > 0 && tWin[0] < cutoff) tWin.shift();

    if (tWin.length >= 30) {
      await this.raiseAlert({
        rule_id: 'R1',
        rule_name: 'High Traffic Volume Anomaly',
        alert_type: 'HIGH_TRAFFIC',
        severity: 'high',
        source_ip: ip,
        destination_ip: log.destination_ip,
        ap_id: log.ap_id,
        log_id: log.log_id,
        event_time: log.event_time,
        title: `High Traffic Volume Anomaly from ${ip}`,
        description: `Source IP ${ip} exceeded traffic threshold (${tWin.length} packets in 60s window).`,
        event_count: tWin.length,
        cooldown_seconds: 120,
        evidence: {
          packet_count_in_window: tWin.length,
          last_bytes_transferred: log.bytes_transferred,
          ap_id: log.ap_id,
          ssid: log.ssid,
          bssid: log.bssid,
        },
        recommended_steps: 'Inspect host bandwidth utilization, throttle switch port or quarantine wireless client.',
      });
    }

    // 2. DNS query burst sliding window (R2)
    if (log.destination_port === 53 || log.dns_query || log.log_type === 'DNS_ACTIVITY') {
      if (!this.dnsWindows.has(ip)) this.dnsWindows.set(ip, []);
      const dWin = this.dnsWindows.get(ip)!;
      dWin.push(now);
      while (dWin.length > 0 && dWin[0] < cutoff) dWin.shift();

      if (dWin.length >= 20) {
        await this.raiseAlert({
          rule_id: 'R2',
          rule_name: 'High DNS Activity Anomaly',
          alert_type: 'DNS_ANOMALY',
          severity: 'medium',
          source_ip: ip,
          destination_ip: log.destination_ip,
          ap_id: log.ap_id,
          log_id: log.log_id,
          event_time: log.event_time,
          title: `High DNS Query Rate Anomaly from ${ip}`,
          description: `Source IP ${ip} generated excessive DNS query bursts (${dWin.length} queries in 60s window).`,
          event_count: dWin.length,
          cooldown_seconds: 120,
          evidence: {
            dns_queries_in_window: dWin.length,
            domain: log.dns_query,
            destination_ip: log.destination_ip,
            ap_id: log.ap_id,
          },
          recommended_steps: 'Investigate potential DNS tunneling, DGA, or malware beaconing.',
        });
      }
    }

    // 3. Port scan distinct-port map (R3)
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
      if (distinctPorts >= 12 || log.log_type === 'PORT_SCAN_SIMULATION') {
        await this.raiseAlert({
          rule_id: 'R3',
          rule_name: 'Port Scan Detected',
          alert_type: 'PORT_SCAN',
          severity: 'high',
          source_ip: ip,
          destination_ip: log.destination_ip,
          ap_id: log.ap_id,
          log_id: log.log_id,
          event_time: log.event_time,
          title: `Reconnaissance Port Scan Detected from ${ip}`,
          description: `Source IP ${ip} contacted ${distinctPorts} distinct destination ports within sliding window.`,
          event_count: distinctPorts,
          cooldown_seconds: 180,
          evidence: {
            distinct_ports_contacted: distinctPorts,
            sample_port: port,
            target_ip: log.destination_ip,
            ap_id: log.ap_id,
          },
          recommended_steps: 'Block source IP at firewall/ACL level and investigate host for reconnaissance tools.',
        });
      }
    }
  }

  // Raise structured Alert unless suppressed by cool-down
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
