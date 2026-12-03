/**
 * E3 Module: 20 Explainable Suspicious Activity Rules (Stream Event Evaluation)
 * Evaluates each individual structured event & per-IP sliding window state.
 */

import { NetworkLogRecord } from '../../src/types';

export interface ExplainableRuleDefinition {
  rule_id: string;
  rule_name: string;
  alert_type: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  category: string;
  threshold_value: number;
  explanation: string;
  recommended_steps: string;
}

export const TWENTY_EXPLAINABLE_RULES: ExplainableRuleDefinition[] = [
  { rule_id: 'R1',  rule_name: 'Port Scan Detected',              alert_type: 'PORT_SCAN',              severity: 'critical', category: 'recon',      threshold_value: 15,      explanation: 'Triggered when a single source probes >15 distinct destination ports or triggers scan telemetry.', recommended_steps: 'Block scanning source IP via ACL/firewall.' },
  { rule_id: 'R2',  rule_name: 'High Traffic / DoS Flood',        alert_type: 'DOS_FLOOD',              severity: 'high',     category: 'traffic',    threshold_value: 100,     explanation: 'Triggered when connection rate exceeds >100 connections per sliding window.', recommended_steps: 'Rate-limit client interface and enable SYN guard.' },
  { rule_id: 'R3',  rule_name: 'Brute Force / Failed Probe',      alert_type: 'BRUTE_FORCE',            severity: 'high',     category: 'auth',       threshold_value: 10,      explanation: 'Triggered when failed/rejected connection attempts exceed >10 in window.', recommended_steps: 'Inspect authentication logs and lock targeted host.' },
  { rule_id: 'R4',  rule_name: 'Data Exfiltration / Bandwidth',   alert_type: 'DATA_EXFILTRATION',      severity: 'medium',   category: 'exfil',      threshold_value: 5242880, explanation: 'Triggered when transferred byte volume exceeds 5 MB in a window or single burst.', recommended_steps: 'Inspect outbound destination IPs for data leaks.' },
  { rule_id: 'R5',  rule_name: 'High DNS Query Rate',             alert_type: 'DNS_ANOMALY',            severity: 'medium',   category: 'dns',        threshold_value: 20,      explanation: 'Triggered when >=20 DNS queries occur from one host within 60 seconds.', recommended_steps: 'Inspect resolver queries for malware beaconing.' },
  { rule_id: 'R6',  rule_name: 'DNS Tunneling / Long Subdomain',  alert_type: 'DNS_TUNNELING',          severity: 'high',     category: 'dns',        threshold_value: 55,      explanation: 'Triggered when DNS domain length exceeds 55 characters, indicating encoded payload exfil.', recommended_steps: 'Block suspicious FQDN at DNS firewall.' },
  { rule_id: 'R7',  rule_name: 'Backdoor / C2 Port Activity',     alert_type: 'C2_BACKDOOR_PORT',       severity: 'critical', category: 'malware',    threshold_value: 1,       explanation: 'Triggered on connection attempts to known C2/backdoor ports (4444, 5555, 6667, 1337, 31337).', recommended_steps: 'Quarantine endpoint immediately and run AV/EDR.' },
  { rule_id: 'R8',  rule_name: 'Cleartext Telnet Access',         alert_type: 'INSECURE_PROTOCOL',      severity: 'medium',   category: 'policy',     threshold_value: 1,       explanation: 'Triggered when unencrypted Telnet traffic uses TCP port 23.', recommended_steps: 'Enforce SSH and disable Telnet service.' },
  { rule_id: 'R9',  rule_name: 'SMB Lateral Movement Probe',      alert_type: 'LATERAL_MOVEMENT',       severity: 'high',     category: 'network',    threshold_value: 1,       explanation: 'Triggered on unexpected internal SMB traffic on port 445 or 139.', recommended_steps: 'Verify Windows file sharing authorization.' },
  { rule_id: 'R10', rule_name: 'RDP Remote Access Probe',         alert_type: 'RDP_PROBE',              severity: 'high',     category: 'network',    threshold_value: 1,       explanation: 'Triggered on failed or unsolicited RDP attempts targeting port 3389.', recommended_steps: 'Restrict RDP behind VPN and check MFA.' },
  { rule_id: 'R11', rule_name: 'SSH Failed Connection Attempt',   alert_type: 'SSH_BRUTE_FORCE',        severity: 'high',     category: 'auth',       threshold_value: 1,       explanation: 'Triggered on rejected/failed SSH connections targeting port 22.', recommended_steps: 'Enforce key-based auth and fail2ban.' },
  { rule_id: 'R12', rule_name: 'Rogue AP / Evil Twin SSID',       alert_type: 'ROGUE_AP',               severity: 'critical', category: 'wireless',   threshold_value: 1,       explanation: 'Triggered when unauthorized AP or spoofed SSID ("EvilTwin", "Rogue") appears.', recommended_steps: 'Locate rogue BSSID and enable WIDS containment.' },
  { rule_id: 'R13', rule_name: 'Weak Signal / Deauth Frame Burst',alert_type: 'WIRELESS_DEAUTH',        severity: 'medium',   category: 'wireless',   threshold_value: -85,     explanation: 'Triggered on deauthentication frames or ultra-weak RSSI (<-85 dBm) spoofing signature.', recommended_steps: 'Inspect 802.11 management frame flood on AP.' },
  { rule_id: 'R14', rule_name: 'Suspicious / DGA Domain TLD',     alert_type: 'SUSPICIOUS_DOMAIN',      severity: 'medium',   category: 'dns',        threshold_value: 1,       explanation: 'Triggered when DNS queries resolve high-risk TLDs (.tk, .xyz, c2-beacon).', recommended_steps: 'Sinkhole domain in campus DNS filter.' },
  { rule_id: 'R15', rule_name: 'Cleartext HTTP Auth Exposure',    alert_type: 'CLEARTEXT_HTTP',         severity: 'low',      category: 'policy',     threshold_value: 1,       explanation: 'Triggered when failed login or sensitive exchange occurs over unencrypted HTTP port 80.', recommended_steps: 'Migrate endpoint to HTTPS TLS.' },
  { rule_id: 'R16', rule_name: 'Physical Link Failure',           alert_type: 'LINK_FAILURE',           severity: 'high',     category: 'fault',      threshold_value: 1,       explanation: 'Triggered on link_down / carrier-loss telemetry event.', recommended_steps: 'Check switch interface status and fiber/ethernet link.' },
  { rule_id: 'R17', rule_name: 'Interface / CRC Frame Error',     alert_type: 'INTERFACE_CRC_ERROR',    severity: 'medium',   category: 'fault',      threshold_value: 1,       explanation: 'Triggered on FCS/CRC error indicating layer-1 corruption or duplex mismatch.', recommended_steps: 'Inspect cable shielding and SFP transceiver health.' },
  { rule_id: 'R18', rule_name: 'Interface Flapping Instability',  alert_type: 'INTERFACE_FLAPPING',     severity: 'high',     category: 'fault',      threshold_value: 1,       explanation: 'Triggered when an interface rapidly cycles up/down state.', recommended_steps: 'Stabilize port or isolate faulty link partner.' },
  { rule_id: 'R19', rule_name: 'Routing Protocol Failure',        alert_type: 'ROUTING_FAILURE',        severity: 'critical', category: 'fault',      threshold_value: 1,       explanation: 'Triggered on BGP/OSPF adjacency drop or route withdrawal fault.', recommended_steps: 'Inspect core router peers immediately.' },
  { rule_id: 'R20', rule_name: 'CPU / Memory Exhaustion Alert',   alert_type: 'CPU_MEMORY_ALERT',       severity: 'high',     category: 'fault',      threshold_value: 1,       explanation: 'Triggered on device CPU/memory saturation or OOM telemetry.', recommended_steps: 'Inspect host process utilization and buffers.' },
];

const BACKDOOR_PORTS = new Set([1337, 4444, 5555, 6667, 31337]);
const FAILED_STATES = new Set(['FAIL', 'FAILED', 'DENIED', 'REJ', 'S0', 'DROP']);

export interface StreamRuleMatch {
  rule: ExplainableRuleDefinition;
  title: string;
  description: string;
  event_count: number;
  cooldown_seconds: number;
  evidence: Record<string, unknown>;
}

// Evaluate stateless/per-event rules among the 20 explainable rules
export function evaluateSingleStreamEvent(log: NetworkLogRecord): StreamRuleMatch[] {
  const matches: StreamRuleMatch[] = [];
  const ip = log.source_ip || '0.0.0.0';
  const dPort = Number(log.destination_port || 0);
  const bytes = Number(log.bytes_transferred ?? log.bytes_sent ?? 0);
  const state = String(log.authentication_result || '').toUpperCase();
  const txt = `${log.log_type || ''} ${log.event_type || ''} ${log.message || ''}`.toLowerCase();
  const domain = String(log.dns_query || log.domain || '');

  const byId = (id: string) => TWENTY_EXPLAINABLE_RULES.find(r => r.rule_id === id)!;

  // R4: Single massive burst > 5MB
  if (bytes > 5 * 1024 * 1024) {
    matches.push({
      rule: byId('R4'),
      title: `Large Byte Exfiltration (${(bytes / (1024 * 1024)).toFixed(2)} MB) from ${ip}`,
      description: `Single transfer of ${bytes.toLocaleString()} bytes exceeded 5 MB threshold.`,
      event_count: 1,
      cooldown_seconds: 120,
      evidence: { bytes, destination_ip: log.destination_ip, destination_port: dPort },
    });
  }

  // R6: DNS Tunneling (long domain)
  if (domain && domain.length > 55) {
    matches.push({
      rule: byId('R6'),
      title: `Possible DNS Tunneling from ${ip}`,
      description: `Long DNS query (${domain.length} chars): ${domain.slice(0, 60)}...`,
      event_count: 1,
      cooldown_seconds: 120,
      evidence: { domain, length: domain.length },
    });
  }

  // R7: Backdoor / C2 port
  if (BACKDOOR_PORTS.has(dPort)) {
    matches.push({
      rule: byId('R7'),
      title: `Backdoor Port ${dPort} Access from ${ip}`,
      description: `Connection to known C2/backdoor port ${dPort} -> ${log.destination_ip || ''}.`,
      event_count: 1,
      cooldown_seconds: 180,
      evidence: { destination_port: dPort, destination_ip: log.destination_ip },
    });
  }

  // R8: Telnet port 23
  if (dPort === 23) {
    matches.push({
      rule: byId('R8'),
      title: `Cleartext Telnet Usage from ${ip}`,
      description: `Unencrypted Telnet connection to ${log.destination_ip || ''}:23.`,
      event_count: 1,
      cooldown_seconds: 300,
      evidence: { destination_port: 23, destination_ip: log.destination_ip },
    });
  }

  // R9: SMB port 445/139
  if (dPort === 445 || dPort === 139) {
    matches.push({
      rule: byId('R9'),
      title: `SMB Lateral Probe (${dPort}) from ${ip}`,
      description: `SMB connection target ${log.destination_ip || ''}:${dPort}.`,
      event_count: 1,
      cooldown_seconds: 180,
      evidence: { destination_port: dPort, destination_ip: log.destination_ip },
    });
  }

  // R10: RDP 3389
  if (dPort === 3389 && (FAILED_STATES.has(state) || txt.includes('scan') || txt.includes('fail'))) {
    matches.push({
      rule: byId('R10'),
      title: `RDP Probe on Port 3389 from ${ip}`,
      description: `Suspicious RDP connection (${state}) to ${log.destination_ip || ''}:3389.`,
      event_count: 1,
      cooldown_seconds: 180,
      evidence: { destination_port: 3389, state },
    });
  }

  // R11: SSH port 22 failed
  if (dPort === 22 && FAILED_STATES.has(state)) {
    matches.push({
      rule: byId('R11'),
      title: `Failed SSH Attempt from ${ip}`,
      description: `Failed/rejected SSH attempt to ${log.destination_ip || ''}:22.`,
      event_count: 1,
      cooldown_seconds: 120,
      evidence: { destination_port: 22, state },
    });
  }

  // R12: Rogue AP
  if (txt.includes('rogue_ap') || /eviltwin|rogue/i.test(String(log.ssid || ''))) {
    matches.push({
      rule: byId('R12'),
      title: `Rogue AP / Evil Twin Detected (${log.ssid || log.ap_id || ip})`,
      description: `Unauthorized wireless SSID "${log.ssid || 'Unknown'}" flagged.`,
      event_count: 1,
      cooldown_seconds: 300,
      evidence: { ssid: log.ssid, bssid: log.bssid, ap_id: log.ap_id },
    });
  }

  // R13: Weak Signal / Deauth frame
  if ((log.rssi_dbm != null && log.rssi_dbm < -85) || /deauth|disassoc/i.test(String(log.frame_subtype || ''))) {
    matches.push({
      rule: byId('R13'),
      title: `Wireless Signal / Deauth Anomaly on ${log.ap_id || ip}`,
      description: `802.11 anomaly: RSSI=${log.rssi_dbm} dBm, subtype=${log.frame_subtype || 'N/A'}.`,
      event_count: 1,
      cooldown_seconds: 180,
      evidence: { rssi_dbm: log.rssi_dbm, frame_subtype: log.frame_subtype, ap_id: log.ap_id },
    });
  }

  // R14: Suspicious domain TLD / C2 beacon
  if (domain && /\.(tk|xyz|top)$|c2-beacon/i.test(domain)) {
    matches.push({
      rule: byId('R14'),
      title: `Suspicious Domain Query (${domain}) from ${ip}`,
      description: `Host ${ip} queried high-risk domain "${domain}".`,
      event_count: 1,
      cooldown_seconds: 120,
      evidence: { domain },
    });
  }

  // R15: Cleartext HTTP Auth Failure
  if (dPort === 80 && FAILED_STATES.has(state)) {
    matches.push({
      rule: byId('R15'),
      title: `Cleartext HTTP Auth Failure from ${ip}`,
      description: `Failed HTTP session on port 80 toward ${log.destination_ip || ''}.`,
      event_count: 1,
      cooldown_seconds: 180,
      evidence: { destination_port: 80, state },
    });
  }

  // R16 - R20: Hardware & network fault logs
  if (/link_down|link_failure|carrier lost/.test(txt)) {
    matches.push({ rule: byId('R16'), title: `Physical Link Failure on ${ip}`, description: `Link down telemetry event detected.`, event_count: 1, cooldown_seconds: 180, evidence: { log_type: log.log_type } });
  }
  if (/crc_error|interface_error|fcs error/.test(txt)) {
    matches.push({ rule: byId('R17'), title: `Interface / CRC Error on ${ip}`, description: `Layer-1 CRC/FCS error reported.`, event_count: 1, cooldown_seconds: 180, evidence: { log_type: log.log_type } });
  }
  if (/flap|link_flap|interface_flapping/.test(txt)) {
    matches.push({ rule: byId('R18'), title: `Interface Flapping on ${ip}`, description: `Port state oscillation detected.`, event_count: 1, cooldown_seconds: 180, evidence: { log_type: log.log_type } });
  }
  if (/routing_fail|bgp_down|ospf_fail/.test(txt)) {
    matches.push({ rule: byId('R19'), title: `Routing Protocol Failure near ${ip}`, description: `BGP/OSPF failure reported.`, event_count: 1, cooldown_seconds: 300, evidence: { log_type: log.log_type } });
  }
  if (/cpu_high|mem_high|cpu_memory|oom/.test(txt)) {
    matches.push({ rule: byId('R20'), title: `CPU / Memory Alert on ${ip}`, description: `Resource exhaustion warning reported.`, event_count: 1, cooldown_seconds: 180, evidence: { log_type: log.log_type } });
  }

  return matches;
}
