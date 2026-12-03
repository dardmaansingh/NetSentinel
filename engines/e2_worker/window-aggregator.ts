/**
 * E2 Module: Lock-Protected Source IP Window Aggregator
 * Maintains per-source-IP counters (connections, distinct ports, bytes, failed connections)
 * protected by Mutex and emits summaries when the time window closes.
 * Example output: "10.0.0.5: 40 distinct ports, 312 connections, 18 failed, 5 min window"
 */

import { Mutex } from './circular-queue';
import { FaultCategory, FaultRecord, NetworkLogRecord, WindowSummary } from '../../src/types';

interface IpCounters {
  connections: number;
  distinctPorts: Set<number>;
  bytes: number;
  failedConnections: number;
  dnsQueries: number;
  faultCounts: Partial<Record<FaultCategory, number>>;
  firstSeen: string;
  lastSeen: string;
  sampleApId?: string | null;
  sampleSsid?: string | null;
}

export class WindowAggregator {
  private readonly lock = new Mutex();
  private readonly windowSeconds: number;
  private windowStartIso: string = new Date().toISOString();
  private counters: Map<string, IpCounters> = new Map();
  private seenFaultFingerprints: Set<string> = new Set(); // Avoid duplicate fault records
  private timerHandle: NodeJS.Timeout | null = null;

  public onWindowClose?: (summaries: WindowSummary[]) => Promise<void> | void;

  constructor(windowSeconds: number = 300) {
    this.windowSeconds = windowSeconds; // Default 5-minute window
  }

  // Start periodic timer that automatically closes the time window
  startTimer(onClose?: (summaries: WindowSummary[]) => Promise<void> | void): void {
    if (onClose) this.onWindowClose = onClose;
    this.stopTimer();
    this.timerHandle = setInterval(() => {
      this.flushWindow().catch(err => console.error('[E2 Window Timer Error]', err));
    }, this.windowSeconds * 1000);
    if (this.timerHandle.unref) this.timerHandle.unref();
  }

  stopTimer(): void {
    if (this.timerHandle) {
      clearInterval(this.timerHandle);
      this.timerHandle = null;
    }
  }

  // Update per-source-IP counters safely under Mutex lock
  async recordEvent(log: NetworkLogRecord, faults: FaultRecord[] = []): Promise<FaultRecord[]> {
    const uniqueFaults: FaultRecord[] = [];

    await this.lock.withLock(() => {
      const ip = log.source_ip || '0.0.0.0';
      let entry = this.counters.get(ip);
      if (!entry) {
        entry = {
          connections: 0,
          distinctPorts: new Set<number>(),
          bytes: 0,
          failedConnections: 0,
          dnsQueries: 0,
          faultCounts: {},
          firstSeen: log.event_time || new Date().toISOString(),
          lastSeen: log.event_time || new Date().toISOString(),
          sampleApId: log.ap_id,
          sampleSsid: log.ssid,
        };
        this.counters.set(ip, entry);
      }

      entry.connections += 1;
      const dstPort = Number(log.destination_port || 0);
      if (dstPort > 0) entry.distinctPorts.add(dstPort);
      entry.bytes += Number(log.bytes_transferred ?? log.bytes_sent ?? 0);

      const authRes = String(log.authentication_result || '').toUpperCase();
      const logType = String(log.log_type || '').toUpperCase();
      if (
        authRes === 'FAIL' ||
        authRes === 'FAILED' ||
        authRes === 'DENIED' ||
        authRes === 'REJ' ||
        authRes === 'S0' ||
        logType.includes('FAIL') ||
        logType.includes('DROP')
      ) {
        entry.failedConnections += 1;
      }

      if (dstPort === 53 || log.dns_query || logType === 'DNS_ACTIVITY') {
        entry.dnsQueries += 1;
      }

      if (log.event_time && log.event_time < entry.firstSeen) entry.firstSeen = log.event_time;
      if (log.event_time && log.event_time > entry.lastSeen) entry.lastSeen = log.event_time;
      if (!entry.sampleApId && log.ap_id) entry.sampleApId = log.ap_id;
      if (!entry.sampleSsid && log.ssid) entry.sampleSsid = log.ssid;

      // Aggregate non-duplicate fault records
      for (const flt of faults) {
        if (this.seenFaultFingerprints.has(flt.fingerprint)) continue;
        this.seenFaultFingerprints.add(flt.fingerprint);
        entry.faultCounts[flt.category] = (entry.faultCounts[flt.category] || 0) + 1;
        uniqueFaults.push(flt);
      }
    });

    return uniqueFaults;
  }

  // Close current window and build one WindowSummary per source IP
  async flushWindow(uploadId?: string | null): Promise<WindowSummary[]> {
    const summaries: WindowSummary[] = [];
    const windowMins = Math.max(1, Math.round(this.windowSeconds / 60));

    await this.lock.withLock(() => {
      const windowEnd = new Date().toISOString();
      const entries = Array.from(this.counters.entries());

      for (const [sourceIp, c] of entries) {
        const portsList = Array.from(c.distinctPorts).sort((a, b) => a - b);
        const formatted = `${sourceIp}: ${portsList.length} distinct ports, ${c.connections} connections, ${c.failedConnections} failed, ${windowMins} min window`;
        summaries.push({
          summary_id: `SUM-${Date.now()}-${sourceIp.replace(/[^a-zA-Z0-9]/g, '_')}-${Math.floor(Math.random() * 1000)}`,
          source_ip: sourceIp,
          window_start: c.firstSeen || this.windowStartIso,
          window_end: c.lastSeen || windowEnd,
          window_seconds: this.windowSeconds,
          connections: c.connections,
          distinct_ports: portsList.length,
          ports_list: portsList.slice(0, 100),
          bytes: c.bytes,
          failed_connections: c.failedConnections,
          dns_queries: c.dnsQueries,
          fault_counts: c.faultCounts,
          sample_ap_id: c.sampleApId || null,
          sample_ssid: c.sampleSsid || null,
          formatted_summary: formatted,
          upload_id: uploadId || null,
        });
      }

      // Reset counters for next window
      this.counters.clear();
      this.seenFaultFingerprints.clear();
      this.windowStartIso = new Date().toISOString();
    });

    if (summaries.length > 0 && this.onWindowClose) {
      await this.onWindowClose(summaries);
    }

    return summaries;
  }
}
