/**
 * E2 OS Worker Thread Script (runs inside Node.js worker_threads)
 * Processes assigned NetworkLogRecord tasks, runs modular fault handlers,
 * preserves timestamps and event IDs, and honors SHUTDOWN completion signal.
 */

const { parentPort, workerData } = require('worker_threads');

const workerId = (workerData && workerData.workerId) || 1;

function textOf(log) {
  return `${log.log_type || ''} ${log.event_type || ''} ${log.authentication_result || ''} ${log.message || ''}`.toLowerCase();
}

function makeFault(log, category, severity, summary) {
  const ts = log.event_time || log.timestamp_utc || new Date().toISOString();
  const srcIp = log.source_ip || '0.0.0.0';
  const minuteBucket = String(ts).slice(0, 16);
  return {
    fault_id: `FLT-${category.toUpperCase()}-${Date.now()}-${Math.floor(Math.random() * 10000)}`,
    event_id: log.log_id || log.id,
    timestamp: ts,
    category,
    source_ip: srcIp,
    severity,
    summary,
    worker_id: workerId,
    fingerprint: `${category}:${srcIp}:${log.destination_port || 0}:${minuteBucket}`,
  };
}

// Run all 7 modular fault handlers inside worker thread
function classifyRecord(log) {
  const txt = textOf(log);
  const faults = [];

  if (/link_down|link_failure|carrier lost|line protocol.*down/.test(txt)) {
    faults.push(makeFault(log, 'link_failure', 'high', `Link failure detected on source ${log.source_ip || 'unknown'}`));
  }
  if (/crc_error|interface_error|fcs error|frame check|input error/.test(txt)) {
    faults.push(makeFault(log, 'interface_crc_error', 'medium', `Interface/CRC error reported from ${log.source_ip || 'unknown'}`));
  }
  if (/packet_drop|rx_drop|tx_drop|queue_drop|dropped/.test(txt)) {
    faults.push(makeFault(log, 'packet_drop', 'medium', `Packet drop event from ${log.source_ip || 'unknown'}`));
  }
  if (/flap|link_flap|interface_flapping|state_oscillat/.test(txt)) {
    faults.push(makeFault(log, 'interface_flapping', 'high', `Interface flapping observed on ${log.source_ip || 'unknown'}`));
  }
  if (/routing_fail|bgp_down|ospf_fail|route_withdraw|unreachable_route/.test(txt)) {
    faults.push(makeFault(log, 'routing_failure', 'critical', `Routing protocol failure near ${log.source_ip || 'unknown'}`));
  }
  if (/cpu_high|mem_high|cpu_memory|out of memory|oom|high_cpu/.test(txt)) {
    faults.push(makeFault(log, 'cpu_memory_alert', 'high', `Resource pressure (CPU/Memory) on ${log.source_ip || 'unknown'}`));
  }
  if (/port_scan|high_traffic|dns_activity|auth_fail|failed|denied|rejected|brute|rogue_ap|threat/.test(txt) || Number(log.destination_port) === 53) {
    const sev = /port_scan|rogue_ap|critical/.test(txt) ? 'high' : 'medium';
    faults.push(makeFault(log, 'security_event', sev, `Security event (${log.log_type || log.event_type}) from ${log.source_ip || 'unknown'}`));
  }

  return faults;
}

if (parentPort) {
  parentPort.on('message', (msg) => {
    try {
      if (!msg || msg.type === 'SHUTDOWN') {
        parentPort.postMessage({ type: 'SHUTDOWN_ACK', workerId });
        process.exit(0);
      }

      if (msg.type === 'PROCESS_BATCH' && Array.isArray(msg.batch)) {
        const faults = [];
        for (const log of msg.batch) {
          const found = classifyRecord(log);
          for (const f of found) faults.push(f);
        }
        parentPort.postMessage({
          type: 'BATCH_RESULT',
          workerId,
          processed: msg.batch.length,
          faults,
        });
      }
    } catch (err) {
      parentPort.postMessage({
        type: 'ERROR',
        workerId,
        error: err && err.message ? err.message : String(err),
      });
    }
  });
}
