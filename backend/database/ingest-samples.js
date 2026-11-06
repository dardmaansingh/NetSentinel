/**
 * ==============================================================================
 * Sample Logs Ingestion & End-to-End Pipeline Execution Script
 * Mini Project 2026: Wireless Network Traffic Monitoring System
 * ==============================================================================
 * Connects all four engines end-to-end:
 *   E1 (Traffic Collection) -> E2 (Log Queue & Parsing) -> E3 (Rule Engine) -> E4 (Database Storage)
 * 
 * Ingests:
 * - logs/sample/high_traffic_logs.csv
 * - logs/sample/dns_activity_logs.csv
 * - logs/sample/port_scan_simulation_logs.csv
 * ==============================================================================
 */

const fs = require('fs');
const path = require('path');
const db = require('./db');
const { TrafficCollectionEngine } = require('../engines/e1-traffic-collector');
const { LogProcessingEngine } = require('../engines/e2-log-processor');
const { RuleEngine } = require('../engines/e3-rule-engine');
const { LogAlertManagementEngine } = require('../engines/e4-management-engine');

async function ingestAllSamples() {
  console.log('================================================================');
  console.log('  NetSentinel — Ingesting Compressed Wireless & Security Logs  ');
  console.log('================================================================');

  await db.initialize();

  // Initialize pipeline engines
  const e1 = new TrafficCollectionEngine();
  const e2 = new LogProcessingEngine({ bufferCapacity: 2048, numWorkers: 4 });
  const e3 = new RuleEngine();
  const e4 = new LogAlertManagementEngine();

  // Wire pipeline: E1 -> E2 -> (E3 & E4)
  e1.setLogQueueConsumer((syslogMsg, rawPacket) => {
    e2.enqueue(syslogMsg, rawPacket);
  });

  e2.setProcessedLogHandler(async (normalizedLog) => {
    // 1. Store log in E4
    await e4.storeLog(normalizedLog);
    // 2. Evaluate rules in E3
    await e3.processLog(normalizedLog);
  });

  e3.setAlertHandler(async (alert) => {
    // Store alert in E4
    await e4.storeAlert(alert);
  });

  const sampleDir = path.resolve(__dirname, '../../logs/sample');
  const files = [
    'high_traffic_logs.csv',
    'dns_activity_logs.csv',
    'port_scan_simulation_logs.csv',
  ];

  let totalRecords = 0;
  const knownAps = new Set();
  const existingAps = db.query("SELECT ap_id, id FROM network_assets WHERE asset_type = 'access_point'");
  existingAps.forEach(a => {
    if (a.ap_id) knownAps.add(a.ap_id);
    if (a.id) knownAps.add(a.id);
  });

  for (const filename of files) {
    const filePath = path.join(sampleDir, filename);
    if (!fs.existsSync(filePath)) {
      console.warn(`[!] Skipping missing file: ${filePath}`);
      continue;
    }

    console.log(`[*] Processing: ${filename}...`);
    const csvContent = fs.readFileSync(filePath, 'utf-8');
    const records = TrafficCollectionEngine.parseCSV(csvContent);
    console.log(`    Loaded ${records.length} records from ${filename}`);

    for (const record of records) {
      // Auto-register AP asset if new
      const apId = record.Access_Point_ID_SIMULATED || record.ap_id;
      if (apId && !knownAps.has(apId)) {
        const apLoc = record.AP_Location_SIMULATED || record.ap_location || 'Campus Wireless';
        const ssid = record.SSID_SIMULATED || record.ssid || 'Campus-WiFi';
        const now = new Date().toISOString();
        try {
          db.execute(`
            INSERT INTO network_assets (
              id, asset_type, name, ip_address, location, ap_id, ssid,
              switch_id, switch_port, vlan_id, is_authorized, status, last_seen, created_at, updated_at
            ) VALUES (?, 'access_point', ?, ?, ?, ?, ?, ?, ?, ?, 1, 'online', ?, ?, ?)
          `, [
            apId,
            `${apLoc} Access Point (${apId})`,
            '10.10.x.x',
            apLoc,
            apId,
            ssid,
            `SW-${apId.split('-')[1] || 'DIST'}`,
            `Gi0/${record.WiFi_Channel_SIMULATED || 1}`,
            record.WiFi_Band_SIMULATED === '5GHz' ? '20' : '10',
            now, now, now
          ]);
          knownAps.add(apId);
        } catch (_) {}
      }

      await e1.captureAndForward(record);
      totalRecords++;
    }
  }

  // Wait a moment for worker queue to flush
  let waitCount = 0;
  while (e2.queue.length > 0 || e2.activeWorkers > 0) {
    await new Promise(r => setTimeout(r, 100));
    waitCount++;
    if (waitCount > 50) break; // timeout safety
  }

  db.saveImmediate();

  console.log('----------------------------------------------------------------');
  console.log(`[✔] Ingestion Completed!`);
  console.log(`    Total Records Ingested: ${totalRecords}`);
  console.log(`    Logs Stored in E4:      ${e4.logsStoredCount}`);
  console.log(`    Alerts Generated in E3: ${e3.totalAlertsRaised}`);
  console.log(`    Alerts Stored in E4:    ${e4.alertsStoredCount}`);
  console.log('================================================================');

  return {
    totalRecords,
    logsStored: e4.logsStoredCount,
    alertsGenerated: e3.totalAlertsRaised,
  };
}

module.exports = {
  ingestAllSamples,
};

if (require.main === module) {
  ingestAllSamples()
    .then(() => process.exit(0))
    .catch(err => {
      console.error('[Ingest Error]', err);
      process.exit(1);
    });
}

