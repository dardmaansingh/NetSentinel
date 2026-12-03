/**
 * E3 Module: Detection Rules & Summary Evaluation
 * Evaluates E2 window summaries and determines threat type & severity.
 */

import { WindowSummary } from '../../types';

export interface SummaryRuleMatch {
  rule_id: string;
  rule_name: string;
  alert_type: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  title: string;
  description: string;
  event_count: number;
  cooldown_seconds: number;
  evidence: Record<string, unknown>;
  recommended_steps: string;
}

// Compare one E2 WindowSummary against E3 detection thresholds
export function evaluateWindowSummary(summary: WindowSummary): SummaryRuleMatch[] {
  const matches: SummaryRuleMatch[] = [];
  const ip = summary.source_ip;
  const mins = Math.max(1, Math.round((summary.window_seconds || 300) / 60));

  // Rule S1: More than 15 distinct ports indicates a port scan
  if (summary.distinct_ports > 15) {
    matches.push({
      rule_id: 'R3',
      rule_name: 'Port Scan Detected',
      alert_type: 'PORT_SCAN',
      severity: 'high',
      title: `Port Scan Detected from ${ip}`,
      description: `Source IP ${ip} probed ${summary.distinct_ports} distinct ports (${summary.connections} connections) in ${mins} min window.`,
      event_count: summary.distinct_ports,
      cooldown_seconds: 180,
      evidence: {
        distinct_ports: summary.distinct_ports,
        sample_ports: summary.ports_list?.slice(0, 20),
        connections: summary.connections,
        window_minutes: mins,
        ap_id: summary.sample_ap_id,
      },
      recommended_steps: 'Block source IP at perimeter firewall/ACL and scan host for reconnaissance tools.',
    });
  }

  // Rule S2: High connection volume or large byte transfer burst
  if (summary.connections >= 30 || summary.bytes >= 250_000) {
    matches.push({
      rule_id: 'R1',
      rule_name: 'High Traffic Volume Anomaly',
      alert_type: 'HIGH_TRAFFIC',
      severity: summary.bytes >= 1_000_000 ? 'critical' : 'high',
      title: `High Traffic Volume Anomaly from ${ip}`,
      description: `Source IP ${ip} generated ${summary.connections} connections (${summary.bytes.toLocaleString()} bytes) in ${mins} min window.`,
      event_count: summary.connections,
      cooldown_seconds: 120,
      evidence: {
        connections: summary.connections,
        bytes: summary.bytes,
        window_minutes: mins,
        ap_id: summary.sample_ap_id,
        ssid: summary.sample_ssid,
      },
      recommended_steps: 'Inspect host bandwidth utilization, apply rate limiting, or quarantine endpoint.',
    });
  }

  // Rule S3: High DNS query burst in window
  if (summary.dns_queries >= 20) {
    matches.push({
      rule_id: 'R2',
      rule_name: 'High DNS Activity Anomaly',
      alert_type: 'DNS_ANOMALY',
      severity: 'medium',
      title: `High DNS Query Rate from ${ip}`,
      description: `Source IP ${ip} sent ${summary.dns_queries} DNS queries in ${mins} min window.`,
      event_count: summary.dns_queries,
      cooldown_seconds: 120,
      evidence: {
        dns_queries: summary.dns_queries,
        window_minutes: mins,
        ap_id: summary.sample_ap_id,
      },
      recommended_steps: 'Check for DNS tunneling, DGA malware beaconing, or misconfigured resolver.',
    });
  }

  // Rule S4: Repeated failed connections / brute-force behavior
  if (summary.failed_connections >= 10) {
    matches.push({
      rule_id: 'RULE-003',
      rule_name: 'Repeated Failed Connections / Brute Force',
      alert_type: 'AUTH_BRUTE_FORCE',
      severity: summary.failed_connections >= 25 ? 'critical' : 'high',
      title: `Excessive Failed Connections from ${ip}`,
      description: `Source IP ${ip} recorded ${summary.failed_connections} failed connections in ${mins} min window.`,
      event_count: summary.failed_connections,
      cooldown_seconds: 180,
      evidence: {
        failed_connections: summary.failed_connections,
        total_connections: summary.connections,
        window_minutes: mins,
      },
      recommended_steps: 'Review authentication logs and temporarily lock or rate-limit client MAC/IP.',
    });
  }

  // Rule S5: Infrastructure & hardware faults reported by E2 modular handlers
  const fc = summary.fault_counts || {};
  if ((fc.routing_failure || 0) > 0) {
    matches.push({
      rule_id: 'RULE-006',
      rule_name: 'Routing Protocol Failure',
      alert_type: 'ROUTING_FAILURE',
      severity: 'critical',
      title: `Routing Failure Alert near ${ip}`,
      description: `Detected ${fc.routing_failure} routing failure event(s) in ${mins} min window.`,
      event_count: fc.routing_failure!,
      cooldown_seconds: 300,
      evidence: { fault_counts: fc },
      recommended_steps: 'Verify BGP/OSPF neighbor adjacency and core switch reachability immediately.',
    });
  }
  if ((fc.link_failure || 0) > 0 || (fc.interface_flapping || 0) > 0) {
    const cnt = (fc.link_failure || 0) + (fc.interface_flapping || 0);
    matches.push({
      rule_id: 'RULE-007',
      rule_name: 'Link Instability / Flapping',
      alert_type: 'LINK_INSTABILITY',
      severity: 'high',
      title: `Link Failure / Flapping detected on ${ip}`,
      description: `Detected ${cnt} link down or interface flapping event(s) in ${mins} min window.`,
      event_count: cnt,
      cooldown_seconds: 180,
      evidence: { fault_counts: fc },
      recommended_steps: 'Check SFP/cable integrity and switch port error counters.',
    });
  }
  if ((fc.cpu_memory_alert || 0) > 0) {
    matches.push({
      rule_id: 'RULE-008',
      rule_name: 'Device CPU / Memory Exhaustion',
      alert_type: 'RESOURCE_ALERT',
      severity: 'high',
      title: `High CPU / Memory Alert on ${ip}`,
      description: `Detected ${fc.cpu_memory_alert} resource exhaustion warning(s) in ${mins} min window.`,
      event_count: fc.cpu_memory_alert!,
      cooldown_seconds: 180,
      evidence: { fault_counts: fc },
      recommended_steps: 'Inspect active processes, traffic spikes, and memory allocation on device.',
    });
  }

  return matches;
}
