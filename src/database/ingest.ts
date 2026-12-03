/**
 * ==============================================================================
 * End-to-End 4-Engine Pipeline Orchestrator (TypeScript)
 * ==============================================================================
 * E1 (e1_capture):   Capture, BPF filter, parse, validate & dedupe -> Syslog to E2
 * E2 (e2_worker):    Bounded CircularQueue + parallel workers + Lock counters + 5m summaries
 * E3 (e3_detection): Evaluates E2 summaries (batch JSON) & sliding windows -> Alerts to E4
 * E4 (e4_storage):   Persists raw logs, summaries, fault records & alerts into SQLite (DBMS)
 * ==============================================================================
 */

import fs from 'fs';
import path from 'path';
import { db } from './db';
import { seedInitialData } from './seed';
import { TrafficCollectionEngine } from '../../engines/e1_capture';
import { LogProcessingEngine } from '../../engines/e2_worker';
import { RuleEngine } from '../../engines/e3_detection';
import { LogAlertManagementEngine } from '../../engines/e4_storage';

export async function runIngestionPipeline(options: { logDir?: string; verbose?: boolean; numWorkers?: number } = {}) {
  await seedInitialData();

  const e1 = new TrafficCollectionEngine();
  const e2 = new LogProcessingEngine({
    queueCapacity: 1024,
    numWorkers: options.numWorkers || 4,
    windowSeconds: 300,
  });
  const e3 = new RuleEngine();
  const e4 = new LogAlertManagementEngine();

  // E1 -> E2: clean event & RFC 5424 syslog enter bounded CircularQueue
  e1.setQueueForwarder(async (syslogMsg, rawPacket) => {
    await e2.enqueue(syslogMsg, rawPacket);
  });

  // E2 -> E4 (raw logs & faults) + E3 (streaming check)
  e2.setProcessedLogHandler(async (normalizedLog, faults) => {
    await e4.storeLog(normalizedLog);
    if (faults && faults.length > 0) {
      await e4.storeFaults(faults);
    }
    await e3.processLog(normalizedLog);
  });

  // E2 -> E3 (window summary batches) & E4 (persist window summaries)
  e2.setWindowSummaryHandler(async (summaries) => {
    await e4.storeSummaries(summaries);
    await e3.detectFromSummaries(summaries);
  });

  // E3 -> E4: store alerts
  e3.setAlertHandler(async (alert) => {
    await e4.storeAlert(alert);
  });

  const sampleDir = options.logDir || path.resolve(process.cwd(), 'logs/sample');
  const files = [
    'high_traffic_logs.csv',
    'dns_activity_logs.csv',
    'port_scan_simulation_logs.csv',
  ];

  let totalRecords = 0;

  for (const filename of files) {
    const filePath = path.join(sampleDir, filename);
    if (!fs.existsSync(filePath)) continue;

    const csvContent = fs.readFileSync(filePath, 'utf-8');
    const records = TrafficCollectionEngine.parseCSV(csvContent);
    if (options.verbose !== false) {
      console.log(`[*] E1 Captured: ${records.length} records from ${filename}`);
    }

    for (const record of records) {
      await e1.captureAndForward(record);
      totalRecords++;
    }
  }

  // Wait for E2 queue to drain cleanly
  let waitCount = 0;
  while (!e2.circularQueue.isEmpty() || e2.activeWorkers > 0) {
    await new Promise(r => setTimeout(r, 25));
    waitCount++;
    if (waitCount > 200) break;
  }

  // Close the E2 aggregation window -> sends JSON summaries to E3 & E4
  const summaries = await e2.flushWindow();
  db.saveImmediate();

  const qStats = e2.circularQueue.getStats();
  return {
    totalRecords,
    duplicatesRemoved: e1.deduplicator.duplicatesDropped,
    queueStats: qStats,
    logsStored: e4.logsStoredCount,
    summariesGenerated: summaries.length,
    faultsStored: e4.faultsStoredCount,
    alertsRaised: e3.totalAlertsRaised,
    alertsStored: e4.alertsStoredCount,
  };
}

if (require.main === module) {
  runIngestionPipeline()
    .then((res) => {
      console.log('[Pipeline Summary]', res);
      process.exit(0);
    })
    .catch(err => {
      console.error('[Pipeline Error]', err);
      process.exit(1);
    });
}
