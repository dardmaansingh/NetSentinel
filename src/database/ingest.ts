/**
 * ==============================================================================
 * Sample Logs Ingestion & End-to-End Pipeline Execution (TypeScript)
 * Mini Project 2026: Wireless Network Traffic Monitoring System
 * ==============================================================================
 * Demonstrates the 4-Engine Academic Architecture:
 *   E1 (Computer Networks: Capture & RFC 5424 Syslog over UDP)
 *     -> E2 (Operating Systems: Circular Queue / Ring Buffer Waiting Area + Worker Pool)
 *       -> E3 (DSA/DAA: Sliding Window Counter & Hash Maps)
 *         -> E4 (DBMS: 3NF Relational Tables & Parameterized Persistence)
 * ==============================================================================
 */

import fs from 'fs';
import path from 'path';
import { db } from './db';
import { seedInitialData } from './seed';
import { TrafficCollectionEngine } from '../engines/e1-traffic-collector';
import { LogProcessingEngine } from '../engines/e2-log-processor';
import { RuleEngine } from '../engines/e3-rule-engine';
import { LogAlertManagementEngine } from '../engines/e4-management-engine';

export async function runIngestionPipeline(options: { logDir?: string; verbose?: boolean } = {}) {
  console.log('================================================================');
  console.log('  NetSentinel — Full TypeScript E1-E4 Engine Pipeline Execution  ');
  console.log('================================================================');

  await seedInitialData();

  // Instantiate the 4 engines
  const e1 = new TrafficCollectionEngine();
  const e2 = new LogProcessingEngine({ queueCapacity: 1024, numWorkers: 4 });
  const e3 = new RuleEngine();
  const e4 = new LogAlertManagementEngine();

  // Wire pipeline:
  // E1 -> Enqueue into E2's Circular Queue waiting area
  e1.setQueueForwarder(async (syslogMsg, rawPacket) => {
    await e2.enqueue(syslogMsg, rawPacket);
  });

  // E2 workers -> Forward to E3 (Rule Detection) and E4 (Database Storage)
  e2.setProcessedLogHandler(async (normalizedLog) => {
    await e4.storeLog(normalizedLog);
    await e3.processLog(normalizedLog);
  });

  // E3 alert detection -> Store into E4 (Management Engine)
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
    if (!fs.existsSync(filePath)) {
      console.warn(`[!] Skipping missing sample file: ${filePath}`);
      continue;
    }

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

  // Wait for E2 Circular Queue to drain
  let waitCount = 0;
  while (!e2.circularQueue.isEmpty() || e2.activeWorkers > 0) {
    await new Promise(r => setTimeout(r, 50));
    waitCount++;
    if (waitCount > 100) break; // timeout safety
  }

  db.saveImmediate();

  const qStats = e2.circularQueue.getStats();
  console.log('----------------------------------------------------------------');
  console.log(`[✔] Pipeline Ingestion Completed Successfully!`);
  console.log(`    Total Packets Captured (E1):       ${totalRecords}`);
  console.log(`    Circular Queue Utilization (E2):   ${qStats.utilization_pct}% (Max: ${qStats.capacity})`);
  console.log(`    Total Dequeued by Workers (E2):    ${qStats.total_dequeued}`);
  console.log(`    Logs Stored in 3NF Database (E4):  ${e4.logsStoredCount}`);
  console.log(`    Threat Alerts Raised (E3):         ${e3.totalAlertsRaised}`);
  console.log(`    Threat Alerts Stored in DB (E4):   ${e4.alertsStoredCount}`);
  console.log('================================================================');

  return {
    totalRecords,
    queueStats: qStats,
    logsStored: e4.logsStoredCount,
    alertsRaised: e3.totalAlertsRaised,
    alertsStored: e4.alertsStoredCount,
  };
}

if (require.main === module) {
  runIngestionPipeline()
    .then(() => process.exit(0))
    .catch(err => {
      console.error('[Pipeline Error]', err);
      process.exit(1);
    });
}
