/**
 * E3 Module: Window Summary Detection Rules
 * Evaluates E2 5-minute source IP summaries against finalized thresholds:
 * - More than 15 distinct ports       -> PORT_SCAN (CRITICAL)
 * - High connection count (> 100)     -> HIGH_TRAFFIC / DOS_FLOOD (HIGH)
 * - High failed connections (> 10)    -> BRUTE_FORCE / FAILED_PROBE (HIGH)
 * - High byte transfer volume (> 5MB) -> DATA_EXFILTRATION / BANDWIDTH_ABUSE (MEDIUM)
 */

import { WindowSummary } from '../../src/types';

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

const FIVE_MB_BYTES = 5 * 1024 * 1024; // 5,242,880 bytes

// Compare one E2 WindowSummary with E3 rules
export function evaluateWindowSummary(summary: WindowSummary): SummaryRuleMatch[] {
  const matches: SummaryRuleMatch[] = [];
  const ip = summary.source_ip;
  const mins = Math.max(1, Math.round((summary.window_seconds || 300) / 60));

  // 1. More than 15 distinct ports -> PORT_SCAN (CRITICAL)
  if (summary.distinct_ports > 15) {
    matches.push({
      rule_id: 'R1',
      rule_name: 'Port Scan Detected',
      alert_type: 'PORT_SCAN',
      severity: 'critical',
      title: `Port Scan Detected from ${ip}`,
      description: `Source IP ${ip} probed ${summary.distinct_ports} distinct destination ports (>15) across ${summary.connections} connections in ${mins} min window.`,
      event_count: summary.distinct_ports,
      cooldown_seconds: 180,
      evidence: {
        distinct_ports: summary.distinct_ports,
        threshold: 15,
        sample_ports: summary.ports_list?.slice(0, 20),
        connections: summary.connections,
        window_minutes: mins,
        ap_id: summary.sample_ap_id,
      },
      recommended_steps: 'Block source IP at perimeter firewall/ACL and inspect host for port reconnaissance.',
    });
  }

  // 2. High connection count (> 100) -> HIGH_TRAFFIC / DOS_FLOOD (HIGH)
  if (summary.connections > 100) {
    matches.push({
      rule_id: 'R2',
      rule_name: 'High Traffic / DoS Flood Anomaly',
      alert_type: 'DOS_FLOOD',
      severity: 'high',
      title: `High Connection Flood from ${ip}`,
      description: `Source IP ${ip} initiated ${summary.connections} connections (>100 threshold) in ${mins} min window.`,
      event_count: summary.connections,
      cooldown_seconds: 120,
      evidence: {
        connections: summary.connections,
        threshold: 100,
        bytes: summary.bytes,
        window_minutes: mins,
        ap_id: summary.sample_ap_id,
        ssid: summary.sample_ssid,
      },
      recommended_steps: 'Apply rate limiting / SYN flood mitigation and inspect host traffic rate.',
    });
  }

  // 3. High failed connection count (> 10) -> BRUTE_FORCE / FAILED_PROBE (HIGH)
  if (summary.failed_connections > 10) {
    matches.push({
      rule_id: 'R3',
      rule_name: 'Brute Force / Failed Probe',
      alert_type: 'BRUTE_FORCE',
      severity: 'high',
      title: `Excessive Failed Connections from ${ip}`,
      description: `Source IP ${ip} recorded ${summary.failed_connections} failed connections (>10 threshold) in ${mins} min window.`,
      event_count: summary.failed_connections,
      cooldown_seconds: 180,
      evidence: {
        failed_connections: summary.failed_connections,
        threshold: 10,
        total_connections: summary.connections,
        window_minutes: mins,
      },
      recommended_steps: 'Lock targeted account/session, inspect auth logs, and block offending IP.',
    });
  }

  // 4. High byte transfer volume (> 5MB) -> DATA_EXFILTRATION / BANDWIDTH_ABUSE (MEDIUM)
  if (summary.bytes > FIVE_MB_BYTES) {
    const mb = (summary.bytes / (1024 * 1024)).toFixed(2);
    matches.push({
      rule_id: 'R4',
      rule_name: 'Data Exfiltration / Bandwidth Abuse',
      alert_type: 'DATA_EXFILTRATION',
      severity: 'medium',
      title: `Large Byte Transfer (${mb} MB) from ${ip}`,
      description: `Source IP ${ip} transferred ${summary.bytes.toLocaleString()} bytes (${mb} MB > 5 MB threshold) in ${mins} min window.`,
      event_count: summary.connections,
      cooldown_seconds: 180,
      evidence: {
        bytes: summary.bytes,
        megabytes: Number(mb),
        threshold_bytes: FIVE_MB_BYTES,
        window_minutes: mins,
        ap_id: summary.sample_ap_id,
      },
      recommended_steps: 'Verify destination hosts for unauthorized data exfiltration or large backup anomalies.',
    });
  }

  // Additional infrastructure fault summaries forwarded from E2 modular handlers
  const fc = summary.fault_counts || {};
  if ((fc.routing_failure || 0) > 0) {
    matches.push({
      rule_id: 'R19',
      rule_name: 'Core Routing Protocol Failure',
      alert_type: 'ROUTING_FAILURE',
      severity: 'critical',
      title: `Routing Protocol Failure near ${ip}`,
      description: `Detected ${fc.routing_failure} routing failure event(s) in ${mins} min window.`,
      event_count: fc.routing_failure!,
      cooldown_seconds: 300,
      evidence: { fault_counts: fc },
      recommended_steps: 'Check BGP/OSPF neighbor state and core router reachability.',
    });
  }
  if ((fc.link_failure || 0) > 0 || (fc.interface_flapping || 0) > 0) {
    const cnt = (fc.link_failure || 0) + (fc.interface_flapping || 0);
    matches.push({
      rule_id: 'R16',
      rule_name: 'Link Failure / Interface Flapping',
      alert_type: 'LINK_FAILURE',
      severity: 'high',
      title: `Link Failure / Flapping detected on ${ip}`,
      description: `Detected ${cnt} link down or interface flapping event(s) in ${mins} min window.`,
      event_count: cnt,
      cooldown_seconds: 180,
      evidence: { fault_counts: fc },
      recommended_steps: 'Inspect physical port cabling, SFP optical power, and STP logs.',
    });
  }
  if ((fc.cpu_memory_alert || 0) > 0) {
    matches.push({
      rule_id: 'R20',
      rule_name: 'Device CPU / Memory Exhaustion',
      alert_type: 'CPU_MEMORY_ALERT',
      severity: 'high',
      title: `High CPU / Memory Exhaustion on ${ip}`,
      description: `Detected ${fc.cpu_memory_alert} resource exhaustion warning(s) in ${mins} min window.`,
      event_count: fc.cpu_memory_alert!,
      cooldown_seconds: 180,
      evidence: { fault_counts: fc },
      recommended_steps: 'Inspect active processes and memory buffers on host/router.',
    });
  }

  return matches;
}
