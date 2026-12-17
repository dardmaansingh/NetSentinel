/**
 * ==============================================================================
 * Comprehensive 4-Engine & Auth/Upload Verification Test Suite
 * Engines located in separate folders:
 *   engines/e1_capture/    (Capture & Clean - no threads)
 *   engines/e2_worker/     (Worker model - circular queue, 7 handlers, locks, window summaries)
 *   engines/e3_detection/  (Rule-based detection - 4 summary rules + 20 explainable rules)
 *   engines/e4_storage/    (Storage & Management - 3NF DB, queries/filtering, dashboard feed)
 * ==============================================================================
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('path');

process.env.NODE_PATH = path.resolve(__dirname, '../node_modules');
require('module').Module._initPaths();

test('E1 (engines/e1_capture): BPF Filter, Clean Parsing, Deduplication & Upload Validation', async (t) => {
  const {
    TrafficCollectionEngine,
    validateAndParseUploadedFile,
    INVALID_HISTORICAL_EVENTS_MSG,
  } = require('../dist/engines/e1_capture');

  const e1 = new TrafficCollectionEngine({
    bpfFilters: [{ protocol: 'TCP', port: 8443 }, { protocol: 'UDP', port: 53 }],
  });

  await t.test('1. BPF filter keeps matching packets and drops unwanted packets early', () => {
    assert.strictEqual(e1.matchesBpfFilter({ Protocol: 'UDP', Destination_Port: 53, Source_IP: '10.0.0.5' }), true);
    assert.strictEqual(e1.matchesBpfFilter({ Protocol: 'ICMP', Destination_Port: 0, Source_IP: '10.0.0.5' }), false);
  });

  await t.test('2. Parses packet into clean structured event with readable summary & wireless RF enrichment', async () => {
    const clean = await e1.captureAndForward({
      Timestamp: '2026-12-03 10:00:00',
      Source_IP: '10.0.0.5',
      Destination_IP: '8.8.8.8',
      Source_Port: 51234,
      Destination_Port: 53,
      Protocol: 'UDP',
      Bytes_Transferred: 120,
      Connection_State: 'ESTABLISHED',
    });
    assert.ok(clean);
    assert.strictEqual(clean.summary_line, '10.0.0.5 -> 8.8.8.8, port 53, udp, 120 bytes');
    assert.match(clean.syslog_message, /^<134>1 /);
    // Automatically fills RSSI, SSID, BSSID, Channel, RSRP, RSRQ, 4G/5G when absent in CSV
    assert.ok(clean.ssid && clean.bssid && clean.wifi_channel > 0);
    assert.ok(clean.rssi_dbm < 0 && clean.rsrp_dbm < 0 && clean.rsrq_db < 0);
    assert.ok(['4G-LTE', '5G-NR'].includes(clean.network_gen));
  });

  await t.test('3. Removes duplicate traffic records during capture', async () => {
    const packet = {
      Timestamp: '2026-12-03 10:05:00',
      Source_IP: '10.12.4.143',
      Destination_IP: '198.51.100.53',
      Source_Port: 59876,
      Destination_Port: 8443,
      Protocol: 'TCP',
      Bytes_Transferred: 52969,
    };
    const first = await e1.captureAndForward(packet);
    const second = await e1.captureAndForward(packet);
    assert.ok(first);
    assert.strictEqual(second, null);
    assert.ok(e1.deduplicator.duplicatesDropped >= 1);
  });

  await t.test('4. Rejects irrelevant files (PNG picture, binary, non-event CSV)', () => {
    const pngMagic = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d]);
    const imgRes = validateAndParseUploadedFile('photo.png', pngMagic);
    assert.strictEqual(imgRes.valid, false);
    assert.strictEqual(imgRes.error, INVALID_HISTORICAL_EVENTS_MSG);

    const fakeCsvRes = validateAndParseUploadedFile('disguised.csv', pngMagic);
    assert.strictEqual(fakeCsvRes.valid, false);
    assert.strictEqual(fakeCsvRes.error, INVALID_HISTORICAL_EVENTS_MSG);

    const unrelatedCsv = Buffer.from('Item,Quantity,Price\nApples,5,2.50\nMilk,2,4.00\n');
    const unrelatedRes = validateAndParseUploadedFile('groceries.csv', unrelatedCsv);
    assert.strictEqual(unrelatedRes.valid, false);
    assert.strictEqual(unrelatedRes.error, INVALID_HISTORICAL_EVENTS_MSG);

    const validCsv = Buffer.from(
      'Timestamp,Source_IP,Destination_IP,Source_Port,Destination_Port,Protocol,Bytes_Transferred,Log_Type\n' +
      '2026-12-03 09:00:00,10.0.0.5,8.8.8.8,51200,53,UDP,120,DNS_ACTIVITY\n'
    );
    const okRes = validateAndParseUploadedFile('device_logs.csv', validCsv);
    assert.strictEqual(okRes.valid, true);
    assert.strictEqual(okRes.records.length, 1);
  });
});

test('E2 (engines/e2_worker): Bounded Queue, 7 Modular Handlers, Window Summaries & Worker Threads', async (t) => {
  const {
    CircularQueue,
    LogProcessingEngine,
    runModularHandlers,
    runSequentialBaseline,
    runMultithreadedWorkerPool,
  } = require('../dist/engines/e2_worker');

  await t.test('1. CircularQueue advances head/tail modulo capacity', () => {
    const q = new CircularQueue(3);
    assert.strictEqual(q.enqueueSync('a'), true);
    assert.strictEqual(q.enqueueSync('b'), true);
    assert.strictEqual(q.enqueueSync('c'), true);
    assert.strictEqual(q.enqueueSync('overflow'), false);
    assert.strictEqual(q.dequeueSync(), 'a');
    assert.strictEqual(q.enqueueSync('d'), true);
    assert.strictEqual(q.size(), 3);
  });

  await t.test('2. Modular log handlers classify all 7 fault & security categories', () => {
    const base = { id: 'L1', log_id: 'L1', event_time: '2026-12-03T10:00:00.000Z', timestamp_utc: '2026-12-03T10:00:00.000Z', source_ip: '10.1.1.10', destination_ip: '10.1.1.1', destination_port: 443, simulated: true };
    assert.strictEqual(runModularHandlers({ ...base, log_type: 'LINK_DOWN' }, 1)[0].category, 'link_failure');
    assert.strictEqual(runModularHandlers({ ...base, log_type: 'CRC_ERROR' }, 1)[0].category, 'interface_crc_error');
    assert.strictEqual(runModularHandlers({ ...base, log_type: 'PACKET_DROP' }, 1)[0].category, 'packet_drop');
    assert.strictEqual(runModularHandlers({ ...base, log_type: 'INTERFACE_FLAPPING' }, 1)[0].category, 'interface_flapping');
    assert.strictEqual(runModularHandlers({ ...base, log_type: 'BGP_DOWN' }, 1)[0].category, 'routing_failure');
    assert.strictEqual(runModularHandlers({ ...base, log_type: 'CPU_HIGH' }, 1)[0].category, 'cpu_memory_alert');
    assert.strictEqual(runModularHandlers({ ...base, log_type: 'PORT_SCAN_SIMULATION' }, 1)[0].category, 'security_event');
  });

  await t.test('3. Sequential baseline vs OS worker_threads pool (1, 2, 4, 8, 16) with duplicate fault removal', async () => {
    const logs = [];
    for (let i = 0; i < 60; i++) {
      logs.push({
        id: `SEQ-${i}`,
        log_id: `SEQ-${i}`,
        event_time: '2026-12-03T10:00:00.000Z',
        timestamp_utc: '2026-12-03T10:00:00.000Z',
        source_ip: `10.0.0.${(i % 5) + 1}`,
        destination_ip: '8.8.8.8',
        destination_port: 80 + (i % 3),
        log_type: i % 2 === 0 ? 'LINK_DOWN' : 'CRC_ERROR',
        simulated: true,
      });
    }

    const seq = runSequentialBaseline(logs);
    assert.strictEqual(seq.benchmark.mode, 'sequential');
    assert.ok(seq.results.length > 0);
    assert.ok(seq.benchmark.duplicates_skipped > 0);

    for (const workers of [1, 2, 4, 8, 16]) {
      const mt = await runMultithreadedWorkerPool(logs, workers);
      assert.strictEqual(mt.benchmark.mode, 'multithreaded');
      assert.strictEqual(mt.benchmark.workers, workers);
      assert.strictEqual(mt.benchmark.records_processed, logs.length);
      assert.strictEqual(mt.results.length, seq.results.length);
    }
  });

  await t.test('4. Mutex-protected WindowAggregator produces per-source-IP summaries', async () => {
    const e2 = new LogProcessingEngine({ queueCapacity: 64, numWorkers: 4, windowSeconds: 300 });
    for (let p = 1000; p < 1020; p++) {
      const msg = `<134>1 2026-12-03T10:01:00.000Z sensor e1 - PORT_SCAN - src=10.0.0.5 sport=50000 dst=198.51.100.5 dport=${p} proto=TCP bytes=100 packets=1 state=REJ type=PORT_SCAN`;
      await e2.enqueue(msg, { Source_IP: '10.0.0.5', Destination_Port: p, Bytes_Transferred: 100, Connection_State: 'REJ' });
    }
    while (!e2.circularQueue.isEmpty() || e2.activeWorkers > 0) {
      await new Promise(r => setTimeout(r, 10));
    }
    const summaries = await e2.flushWindow();
    assert.strictEqual(summaries.length, 1);
    assert.strictEqual(summaries[0].source_ip, '10.0.0.5');
    assert.strictEqual(summaries[0].distinct_ports, 20);
    assert.strictEqual(summaries[0].connections, 20);
    assert.strictEqual(summaries[0].failed_connections, 20);
    assert.match(summaries[0].formatted_summary, /10\.0\.0\.5: 20 distinct ports, 20 connections, 20 failed, 5 min window/);
  });
});

test('E3 (engines/e3_detection): 4 Summary Rules + 20 Explainable Stream Rules', async (t) => {
  const { RuleEngine, TWENTY_EXPLAINABLE_RULES } = require('../dist/engines/e3_detection');
  const e3 = new RuleEngine();

  await t.test('1. Evaluates finalized summary rules: >15 ports (CRITICAL), >100 conns (HIGH), >10 failed (HIGH), >5MB (MEDIUM)', async () => {
    const alerts = await e3.detectFromSummaries([
      {
        summary_id: 'SUM-FINAL-1',
        source_ip: '10.0.0.5',
        window_start: '2026-12-03T10:00:00.000Z',
        window_end: '2026-12-03T10:05:00.000Z',
        window_seconds: 300,
        connections: 312,
        distinct_ports: 40,
        ports_list: [],
        bytes: 6 * 1024 * 1024, // > 5MB
        failed_connections: 18,
        dns_queries: 2,
        fault_counts: {},
        formatted_summary: '10.0.0.5: 40 distinct ports, 312 connections, 18 failed, 5 min window',
      },
    ]);

    const portScan = alerts.find(a => a.alert_type === 'PORT_SCAN');
    const dosFlood = alerts.find(a => a.alert_type === 'DOS_FLOOD');
    const brute = alerts.find(a => a.alert_type === 'BRUTE_FORCE');
    const exfil = alerts.find(a => a.alert_type === 'DATA_EXFILTRATION');

    assert.ok(portScan && portScan.severity === 'critical');
    assert.ok(dosFlood && dosFlood.severity === 'high');
    assert.ok(brute && brute.severity === 'high');
    assert.ok(exfil && exfil.severity === 'medium');
  });

  await t.test('2. Defines and evaluates all 20 explainable suspicious activity rules on stream events', async () => {
    assert.strictEqual(TWENTY_EXPLAINABLE_RULES.length, 20);
    const raised = [];
    const detector = new RuleEngine();
    detector.setAlertHandler(a => raised.push(a));

    await detector.processLog({
      id: 'EVT-C2',
      log_id: 'EVT-C2',
      event_time: new Date().toISOString(),
      timestamp_utc: new Date().toISOString(),
      source_ip: '10.9.9.9',
      destination_ip: '198.51.100.77',
      destination_port: 4444,
      protocol: 'TCP',
      simulated: true,
    });

    assert.ok(raised.some(a => a.alert_type === 'C2_BACKDOOR_PORT' && a.severity === 'critical'));
  });
});

test('E4 (engines/e4_storage) & Auth: DBMS Tables, Protocol Filtering, Sessions & Summaries', async (t) => {
  const { db, DatabaseManager } = require('../dist/src/database/db');
  const { LogAlertManagementEngine } = require('../dist/engines/e4_storage');
  const { signSessionToken, verifySessionToken } = require('../dist/src/lib/auth');
  await db.initialize();
  const e4 = new LogAlertManagementEngine();

  await t.test('1. PBKDF2 password hash & HMAC session signing/verification', () => {
    const { hash } = DatabaseManager.hashPassword('StrongPass!2026');
    assert.strictEqual(DatabaseManager.verifyPassword('StrongPass!2026', hash), true);
    assert.strictEqual(DatabaseManager.verifyPassword('WrongPass', hash), false);

    const token = signSessionToken({ id: 'USR-TEST', username: 'alice', role: 'analyst' });
    const decoded = verifySessionToken(token);
    assert.ok(decoded && decoded.username === 'alice');
  });

  await t.test('2. Stores WindowSummaries and supports protocol/IP log filtering & dashboard feed', async () => {
    const sumId = `SUM-TEST-${Date.now()}`;
    await e4.storeSummaries([
      {
        summary_id: sumId,
        source_ip: '10.88.88.1',
        window_start: '2026-12-03T10:00:00.000Z',
        window_end: '2026-12-03T10:05:00.000Z',
        window_seconds: 300,
        connections: 55,
        distinct_ports: 19,
        ports_list: [22, 80, 443],
        bytes: 8800,
        failed_connections: 4,
        dns_queries: 1,
        fault_counts: {},
        formatted_summary: '10.88.88.1: 19 distinct ports, 55 connections, 4 failed, 5 min window',
      },
    ]);
    assert.ok(e4.getWindowSummaries(20, '10.88.88.1').some(s => s.summary_id === sumId));

    const udpLogs = e4.searchLogs({ protocol: 'UDP', page_size: 5 });
    assert.ok(udpLogs.items.every(i => i.protocol === 'UDP'));

    const overview = e4.getOverviewMetrics();
    assert.ok(typeof overview.total_events === 'number');
    assert.ok(Array.isArray(overview.protocol_distribution) && overview.protocol_distribution.length > 0);
    assert.ok(Array.isArray(overview.wireless_tech_distribution));

    const apDevices = e4.getDevicesPerAccessPoint();
    assert.ok(Array.isArray(apDevices) && apDevices.length > 0);
    assert.ok(apDevices.some(ap => ap.connected_devices_count > 0 && ap.devices.length > 0));
  });

  await t.test('3. Atomic transaction commit & rollback', () => {
    db.transaction(() => {
      db.execute("INSERT OR REPLACE INTO alert_notes (id, alert_id, author, content, created_at) VALUES ('NOTE-COMMIT-1', 'ALT-1', 'admin', 'OK', '2026-12-03')");
    });
    assert.ok(db.queryOne("SELECT * FROM alert_notes WHERE id = 'NOTE-COMMIT-1'"));

    assert.throws(() => {
      db.transaction(() => {
        db.execute("INSERT OR REPLACE INTO alert_notes (id, alert_id, author, content, created_at) VALUES ('NOTE-ROLLBACK-1', 'ALT-1', 'admin', 'Rollback', '2026-12-03')");
        throw new Error('Intentional failure');
      });
    });
    assert.strictEqual(db.queryOne("SELECT * FROM alert_notes WHERE id = 'NOTE-ROLLBACK-1'"), null);
  });
});
