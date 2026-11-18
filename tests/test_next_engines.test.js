/**
 * ==============================================================================
 * Comprehensive Engine & Academic Architecture Test Suite
 * Mini Project 2026: Wireless Network Traffic Monitoring System
 * ==============================================================================
 * Validates:
 *   E1: Computer Networks (BPF Filter, Header Extraction, RFC 5424 Syslog)
 *   E2: Operating Systems (Circular Queue Ring Buffer Waiting Area, Mutex, CondVar, Worker Pool)
 *   E3: DSA / DAA (Sliding Window Deque, Hash Maps, Thresholds, Alert Cool-Down)
 *   E4: DBMS (3NF Relational Tables, B+ Tree Indexes, Transactions, Salted Password Hash)
 * ==============================================================================
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('path');

// Set NODE_PATH dynamically so imports resolve
process.env.NODE_PATH = path.resolve(__dirname, '../node_modules');
require('module').Module._initPaths();

test('E2 Waiting Area: CircularQueue (Ring Buffer) & Synchronization Primitives', async (t) => {
  const { CircularQueue, Mutex, ConditionVariable } = require('../dist/lib/circular-queue');

  await t.test('1. Bounded ring buffer advances pointers with modulo arithmetic', () => {
    const q = new CircularQueue(4);
    assert.strictEqual(q.capacity, 4);
    assert.strictEqual(q.isEmpty(), true);
    assert.strictEqual(q.isFull(), false);

    assert.strictEqual(q.enqueueSync('packet-1'), true);
    assert.strictEqual(q.enqueueSync('packet-2'), true);
    assert.strictEqual(q.enqueueSync('packet-3'), true);
    assert.strictEqual(q.enqueueSync('packet-4'), true);
    assert.strictEqual(q.isFull(), true);
    assert.strictEqual(q.size(), 4);

    // Enqueue when full should drop/reject
    assert.strictEqual(q.enqueueSync('packet-5'), false);
    assert.strictEqual(q.droppedCount, 1);

    // Dequeue in FIFO order
    assert.strictEqual(q.dequeueSync(), 'packet-1');
    assert.strictEqual(q.dequeueSync(), 'packet-2');
    assert.strictEqual(q.size(), 2);
    assert.strictEqual(q.isFull(), false);

    // Enqueue wrap-around (ring buffer pointer modulo)
    assert.strictEqual(q.enqueueSync('packet-6'), true);
    assert.strictEqual(q.enqueueSync('packet-7'), true);
    assert.strictEqual(q.isFull(), true);

    const stats = q.getStats();
    assert.strictEqual(stats.capacity, 4);
    assert.strictEqual(stats.size, 4);
    assert.strictEqual(stats.total_enqueued, 6);
    assert.strictEqual(stats.total_dequeued, 2);
  });

  await t.test('2. Mutex provides mutual exclusion for critical sections', async () => {
    const mutex = new Mutex();
    let counter = 0;

    const task = async () => {
      await mutex.acquire();
      try {
        const val = counter;
        await new Promise(r => setTimeout(r, 10));
        counter = val + 1;
      } finally {
        mutex.release();
      }
    };

    await Promise.all([task(), task(), task()]);
    assert.strictEqual(counter, 3);
  });
});

test('E1: Computer Networks - BPF Filtering, Headers, and RFC 5424 Syslog', async (t) => {
  const { TrafficCollectionEngine } = require('../dist/engines/e1-traffic-collector');
  const e1 = new TrafficCollectionEngine({
    bpfFilters: [{ protocol: 'TCP', port: 8443 }],
  });

  await t.test('1. BPF filter evaluates packet matching', () => {
    const matchingPacket = { Protocol: 'TCP', Destination_Port: 8443, Source_IP: '10.12.4.143' };
    const nonMatchingPacket = { Protocol: 'UDP', Destination_Port: 53, Source_IP: '10.3.4.47' };

    assert.strictEqual(e1.matchesBpfFilter(matchingPacket), true);
    assert.strictEqual(e1.matchesBpfFilter(nonMatchingPacket), false);
  });

  await t.test('2. Decodes Ethernet II and IPv4 headers', () => {
    const packet = {
      Source_IP: '10.12.4.143',
      Destination_IP: '198.51.100.53',
      Source_Port: 59876,
      Destination_Port: 8443,
      Protocol: 'TCP',
      Client_MAC_SIMULATED: 'CA:69:18:41:5E:03',
      BSSID_SIMULATED: '4E:CE:AD:65:28:56',
    };

    const headers = e1.decodeHeaders(packet);
    assert.strictEqual(headers.ethernet.source_mac, 'CA:69:18:41:5E:03');
    assert.strictEqual(headers.ipv4.source_ip, '10.12.4.143');
    assert.strictEqual(headers.transport.destination_port, 8443);
  });

  await t.test('3. Generates compliant RFC 5424 Syslog string with 802.11 metadata', () => {
    const packet = {
      Timestamp: '2026-10-28 10:45:00',
      Source_IP: '10.12.4.143',
      Destination_IP: '198.51.100.53',
      Source_Port: 59876,
      Destination_Port: 8443,
      Protocol: 'TCP',
      Bytes_Transferred: 52969,
      Packet_Count: 58,
      Access_Point_ID_SIMULATED: 'AP-LIB-02',
      SSID_SIMULATED: 'Engineering-Lab-WiFi',
      BSSID_SIMULATED: '4E:CE:AD:65:28:56',
      Log_Type: 'HIGH_TRAFFIC',
    };

    const syslog = e1.formatToSyslog(packet);
    assert.match(syslog, /^<134>1 2026-10-28T/);
    assert.match(syslog, /ap_id="AP-LIB-02"/);
    assert.match(syslog, /ssid="Engineering-Lab-WiFi"/);
    assert.match(syslog, /src=10\.12\.4\.143/);
    assert.match(syslog, /type=HIGH_TRAFFIC/);
  });
});

test('E2: Operating Systems - Circular Queue Waiting Area & Multi-Worker Processing', async (t) => {
  const { LogProcessingEngine } = require('../dist/engines/e2-log-processor');
  const e2 = new LogProcessingEngine({ queueCapacity: 64, numWorkers: 2 });

  await t.test('1. Enqueues syslog into Circular Queue waiting area and processes via worker', async () => {
    const rawPacket = {
      Source_IP: '10.12.4.143',
      Destination_IP: '198.51.100.53',
      Protocol: 'TCP',
      Access_Point_ID_SIMULATED: 'AP-LIB-02',
      SSID_SIMULATED: 'Engineering-Lab-WiFi',
    };
    const syslog = '<134>1 2026-10-28T10:45:00.000Z campus-sensor netsentinel - HIGH_TRAFFIC [wireless@campus ap_id="AP-LIB-02" ssid="Engineering-Lab-WiFi"] src=10.12.4.143 sport=59876 dst=198.51.100.53 dport=8443 proto=TCP bytes=52969 packets=58 type=HIGH_TRAFFIC';

    let processedLog = null;
    e2.setProcessedLogHandler((log) => {
      processedLog = log;
    });

    const enqueued = await e2.enqueue(syslog, rawPacket);
    assert.strictEqual(enqueued, true);

    // Wait briefly for worker pool consumption
    await new Promise(r => setTimeout(r, 60));

    assert.ok(processedLog);
    assert.strictEqual(processedLog.source_ip, '10.12.4.143');
    assert.strictEqual(processedLog.ap_id, 'AP-LIB-02');
    assert.strictEqual(processedLog.bytes_transferred, 52969);

    const m = e2.getMetrics();
    assert.strictEqual(m.circular_queue.capacity, 64);
    assert.strictEqual(m.total_processed, 1);
  });
});

test('E3: DSA / DAA - Sliding Window Deque & Port Scan Map', async (t) => {
  const { RuleEngine } = require('../dist/engines/e3-rule-engine');
  const e3 = new RuleEngine();

  await t.test('1. Sliding window detects Port Scan anomaly across distinct ports', async () => {
    const alerts = [];
    e3.setAlertHandler((alert) => {
      alerts.push(alert);
    });

    const baseTime = Date.now();
    for (let p = 1; p <= 15; p++) {
      await e3.processLog({
        log_id: `LOG-SCAN-${p}`,
        event_time: new Date(baseTime + p * 100).toISOString(),
        source_ip: '10.3.1.194',
        destination_ip: '198.51.100.161',
        destination_port: 8000 + p, // 15 distinct ports
        protocol: 'TCP',
        bytes_transferred: 500,
        packet_count: 1,
        log_type: 'PORT_SCAN_SIMULATION',
        simulated: true,
      });
    }

    assert.ok(alerts.length >= 1);
    const alert = alerts.find(a => a.rule_id === 'R3');
    assert.ok(alert);
    assert.strictEqual(alert.rule_name, 'Port Scan Detected');
    assert.strictEqual(alert.source_ip, '10.3.1.194');
    assert.strictEqual(alert.severity, 'high');
  });
});

test('E4: DBMS - 3NF Tables, B+ Tree Indexes, Transactions, Salted Hash', async (t) => {
  const { db, DatabaseManager } = require('../dist/database/db');
  const { LogAlertManagementEngine } = require('../dist/engines/e4-management-engine');
  await db.initialize();
  const e4 = new LogAlertManagementEngine();

  await t.test('1. PBKDF2 SHA-256 salted password hashing & verification', () => {
    const { hash, salt } = DatabaseManager.hashPassword('Secret@2026');
    assert.ok(hash.startsWith('pbkdf2_sha256$1000$'));
    assert.strictEqual(DatabaseManager.verifyPassword('Secret@2026', hash), true);
    assert.strictEqual(DatabaseManager.verifyPassword('WrongPass', hash), false);
  });

  await t.test('2. Atomic database transaction (commit & rollback)', () => {
    // Transaction commit
    db.transaction(() => {
      db.execute("INSERT OR REPLACE INTO alert_notes (id, alert_id, author, content, created_at) VALUES ('NOTE-TX-1', 'ALT-1', 'admin', 'Committed', '2026-11-18')");
    });
    const found = db.queryOne("SELECT * FROM alert_notes WHERE id = 'NOTE-TX-1'");
    assert.ok(found);

    // Transaction rollback on error
    assert.throws(() => {
      db.transaction(() => {
        db.execute("INSERT OR REPLACE INTO alert_notes (id, alert_id, author, content, created_at) VALUES ('NOTE-TX-2', 'ALT-1', 'admin', 'Should Rollback', '2026-11-18')");
        throw new Error('Forced transaction failure');
      });
    });
    const rolledBack = db.queryOne("SELECT * FROM alert_notes WHERE id = 'NOTE-TX-2'");
    assert.strictEqual(rolledBack, null);
  });

  await t.test('3. Alert state machine lifecycle transition: STORED -> VIEWED -> CLOSED', async () => {
    const alertId = `ALT-TEST-${Date.now()}`;
    await e4.storeAlert({
      id: alertId,
      alert_id: alertId,
      rule_id: 'R1',
      rule_name: 'High Traffic Volume Anomaly',
      alert_time: new Date().toISOString(),
      first_seen: new Date().toISOString(),
      last_seen: new Date().toISOString(),
      alert_type: 'HIGH_TRAFFIC',
      title: 'Lifecycle Test Alert',
      severity: 'high',
      confidence: 'high',
      status: 'new', // GENERATED -> STORED
      source_ip: '10.10.1.50',
      event_count: 35,
      simulated: true,
    });

    let alert = e4.getAlertById(alertId);
    assert.strictEqual(alert.status, 'new');

    // Transition to VIEWED (acknowledged)
    await e4.updateAlertStatus(alertId, { status: 'acknowledged', assigned_to: 'analyst-1' });
    alert = e4.getAlertById(alertId);
    assert.strictEqual(alert.status, 'acknowledged');
    assert.strictEqual(alert.assigned_to, 'analyst-1');
    assert.ok(alert.acknowledged_at);

    // Transition to CLOSED (resolved)
    await e4.updateAlertStatus(alertId, { status: 'resolved', note: 'Threat mitigated via firewall rule' });
    alert = e4.getAlertById(alertId);
    assert.strictEqual(alert.status, 'resolved');
    assert.ok(alert.resolved_at);
    assert.ok(alert.notes.length >= 1);
    assert.strictEqual(alert.notes[0].content, 'Threat mitigated via firewall rule');
  });

  await t.test('4. Generates compliance SOC Report into 3NF reports table', () => {
    const report = e4.generateReport('DAILY_TRAFFIC_SUMMARY', 'USR-001');
    assert.ok(report.report_id);
    assert.strictEqual(report.report_type, 'DAILY_TRAFFIC_SUMMARY');
    const stored = db.queryOne('SELECT * FROM reports WHERE report_id = ?', [report.report_id]);
    assert.ok(stored);
  });
});
