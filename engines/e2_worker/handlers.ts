/**
 * E2 Module: Modular Log Handlers
 * Classifies network/system log events into 7 structured fault/security categories
 * while preserving timestamps & event IDs for traceability.
 */

import { FaultCategory, FaultRecord, NetworkLogRecord, Severity } from '../../src/types';

export type LogHandlerFn = (log: NetworkLogRecord, workerId: number) => FaultRecord | null;

// Build a deterministic fault record + dedupe fingerprint
function makeFault(
  log: NetworkLogRecord,
  category: FaultCategory,
  severity: Severity,
  summary: string,
  workerId: number
): FaultRecord {
  const ts = log.event_time || log.timestamp_utc || new Date().toISOString();
  const srcIp = log.source_ip || '0.0.0.0';
  // Fingerprint buckets by minute + category + source_ip + port to avoid duplicate fault records during aggregation
  const minuteBucket = ts.slice(0, 16);
  const fingerprint = `${category}:${srcIp}:${log.destination_port || 0}:${minuteBucket}`;
  return {
    fault_id: `FLT-${category.toUpperCase()}-${Date.now()}-${Math.floor(Math.random() * 10000)}`,
    event_id: log.log_id || log.id,
    timestamp: ts,
    category,
    source_ip: srcIp,
    severity,
    summary,
    worker_id: workerId,
    fingerprint,
  };
}

// Extract searchable text from log type, state, and message
function textOf(log: NetworkLogRecord): string {
  return `${log.log_type || ''} ${log.event_type || ''} ${log.authentication_result || ''} ${log.message || ''}`.toLowerCase();
}

// 1. Link failures handler
export function handleLinkFailure(log: NetworkLogRecord, workerId: number): FaultRecord | null {
  const txt = textOf(log);
  if (/link_down|link_failure|carrier lost|line protocol.*down/.test(txt)) {
    return makeFault(log, 'link_failure', 'high', `Link failure detected on source ${log.source_ip || 'unknown'}`, workerId);
  }
  return null;
}

// 2. Interface errors & CRC errors handler
export function handleInterfaceCrcError(log: NetworkLogRecord, workerId: number): FaultRecord | null {
  const txt = textOf(log);
  if (/crc_error|interface_error|fcs error|frame check|input error/.test(txt)) {
    return makeFault(log, 'interface_crc_error', 'medium', `Interface/CRC error reported from ${log.source_ip || 'unknown'}`, workerId);
  }
  return null;
}

// 3. Packet drops handler
export function handlePacketDrop(log: NetworkLogRecord, workerId: number): FaultRecord | null {
  const txt = textOf(log);
  if (/packet_drop|rx_drop|tx_drop|queue_drop|dropped/.test(txt)) {
    return makeFault(log, 'packet_drop', 'medium', `Packet drop event from ${log.source_ip || 'unknown'}`, workerId);
  }
  return null;
}

// 4. Interface flapping handler
export function handleInterfaceFlapping(log: NetworkLogRecord, workerId: number): FaultRecord | null {
  const txt = textOf(log);
  if (/flap|link_flap|interface_flapping|state_oscillat/.test(txt)) {
    return makeFault(log, 'interface_flapping', 'high', `Interface flapping observed on ${log.source_ip || 'unknown'}`, workerId);
  }
  return null;
}

// 5. Routing failures handler
export function handleRoutingFailure(log: NetworkLogRecord, workerId: number): FaultRecord | null {
  const txt = textOf(log);
  if (/routing_fail|bgp_down|ospf_fail|route_withdraw|unreachable_route/.test(txt)) {
    return makeFault(log, 'routing_failure', 'critical', `Routing protocol failure near ${log.source_ip || 'unknown'}`, workerId);
  }
  return null;
}

// 6. CPU and memory alerts handler
export function handleCpuMemoryAlert(log: NetworkLogRecord, workerId: number): FaultRecord | null {
  const txt = textOf(log);
  if (/cpu_high|mem_high|cpu_memory|out of memory|oom|high_cpu/.test(txt)) {
    return makeFault(log, 'cpu_memory_alert', 'high', `Resource pressure (CPU/Memory) on ${log.source_ip || 'unknown'}`, workerId);
  }
  return null;
}

// 7. Security-related events handler
export function handleSecurityEvent(log: NetworkLogRecord, workerId: number): FaultRecord | null {
  const txt = textOf(log);
  if (
    /port_scan|high_traffic|dns_activity|auth_fail|failed|denied|rejected|brute|rogue_ap|threat/.test(txt) ||
    Number(log.destination_port) === 53
  ) {
    const sev: Severity = /port_scan|rogue_ap|critical/.test(txt) ? 'high' : 'medium';
    return makeFault(
      log,
      'security_event',
      sev,
      `Security event (${log.log_type || log.event_type}) from ${log.source_ip || 'unknown'} -> ${log.destination_ip || ''}:${log.destination_port || 0}`,
      workerId
    );
  }
  return null;
}

export const MODULAR_LOG_HANDLERS: LogHandlerFn[] = [
  handleLinkFailure,
  handleInterfaceCrcError,
  handlePacketDrop,
  handleInterfaceFlapping,
  handleRoutingFailure,
  handleCpuMemoryAlert,
  handleSecurityEvent,
];

// Run all modular handlers on one log record
export function runModularHandlers(log: NetworkLogRecord, workerId: number = 0): FaultRecord[] {
  const results: FaultRecord[] = [];
  for (const handler of MODULAR_LOG_HANDLERS) {
    try {
      const fault = handler(log, workerId);
      if (fault) results.push(fault);
    } catch (err) {
      console.error('[E2 Handler Error]', err);
    }
  }
  return results;
}
