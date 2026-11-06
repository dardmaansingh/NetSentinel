/**
 * ==============================================================================
 * Automated Test Suite — Engines E1, E2, E3, E4 (JavaScript)
 * Mini Project 2026: Wireless Network Traffic Monitoring System
 * ==============================================================================
 */

const test = require('node:test');
const assert = require('node:assert/strict');

const { TrafficCollectionEngine } = require('../backend/engines/e1-traffic-collector');
const { LogProcessingEngine } = require('../backend/engines/e2-log-processor');
const { RuleEngine } = require('../backend/engines/e3-rule-engine');
const { LogAlertManagementEngine } = require('../backend/engines/e4-management-engine');
const db = require('../backend/database/db');

test('E1: Traffic Collection Engine generates valid RFC 5424 syslog messages', async () => {
  const e1 = new TrafficCollectionEngine();
  const samplePacket = {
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
    Client_MAC_SIMULATED: 'CA:69:18:41:5E:03',
    RSSI_dBm_SIMULATED: -43,
    WiFi_Band_SIMULATED: '5GHz',
    WiFi_Channel_SIMULATED: 36,
  };

  const syslogMsg = e1.formatToSyslog(samplePacket);
  assert.ok(syslogMsg.startsWith('<134>1'));
  assert.ok(syslogMsg.includes('src=10.12.4.143'));
  assert.ok(syslogMsg.includes('dst=198.51.100.53'));
  assert.ok(syslogMsg.includes('dport=8443'));
  assert.ok(syslogMsg.includes('ap_id="AP-LIB-02"'));
  assert.ok(syslogMsg.includes('ssid="Engineering-Lab-WiFi"'));
});

test('E2: Multi-Threaded Log Processing Engine parses syslog and enqueues events', async () => {
  const e2 = new LogProcessingEngine({ bufferCapacity: 100, numWorkers: 2 });
  const rawMsg = '<134>1 2026-10-28T10:45:00.000Z campus-sensor netsentinel-e1 - HIGH_TRAFFIC [wireless@campus ap_id="AP-LIB-02" ssid="Lab-WiFi"] src=10.12.4.143 sport=59876 dst=198.51.100.53 dport=8443 proto=TCP bytes=52969 packets=58';

  const parsed = e2.parseSyslog(rawMsg);
  assert.equal(parsed.source_ip, '10.12.4.143');
  assert.equal(parsed.destination_ip, '198.51.100.53');
  assert.equal(parsed.destination_port, 8443);
  assert.equal(parsed.ap_id, 'AP-LIB-02');
  assert.equal(parsed.bytes_transferred, 52969);
});

test('E3: Rule Engine detects Port Scan via sliding window algorithm', async () => {
  await db.initialize();
  const e3 = new RuleEngine();
  const alertsRaised = [];
  e3.setAlertHandler(async (alert) => {
    alertsRaised.push(alert);
  });

  const scannerIp = '10.99.99.99';
  const ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 1433, 3306, 8080];

  for (const port of ports) {
    await e3.processLog({
      source_ip: scannerIp,
      destination_ip: '192.168.1.1',
      destination_port: port,
      protocol: 'TCP',
      event_time: new Date().toISOString(),
      ap_id: 'AP-LIB-01',
    });
  }

  assert.ok(alertsRaised.length >= 1, 'Port scan alert should be raised');
  assert.equal(alertsRaised[0].source_ip, scannerIp);
  assert.equal(alertsRaised[0].alert_type, 'PORT_SCAN');
});

test('E4: Log & Alert Management Engine stores and updates alert lifecycle', async () => {
  await db.initialize();
  const e4 = new LogAlertManagementEngine();

  const testAlert = {
    alert_id: `ALT-TEST-${Date.now()}`,
    rule_id: 'R3',
    rule_name: 'Port Scan Detected',
    alert_type: 'PORT_SCAN',
    title: 'Test Port Scan Investigation',
    severity: 'high',
    status: 'new',
    source_ip: '10.88.88.88',
    first_seen: new Date().toISOString(),
    last_seen: new Date().toISOString(),
  };

  await e4.storeAlert(testAlert);

  // Verify stored
  const fetched = e4.getAlertById(testAlert.alert_id);
  assert.ok(fetched);
  assert.equal(fetched.status, 'new');

  // Verify transition to investigating and adding note
  const updated = await e4.updateAlertStatus(testAlert.alert_id, {
    status: 'investigating',
    assigned_to: 'analyst_1',
    note: 'Initial triage complete; verifying PCAP.',
    author: 'analyst_1',
  });

  assert.equal(updated.status, 'investigating');
  assert.equal(updated.assigned_to, 'analyst_1');
  assert.ok(updated.notes.length >= 1);
  assert.equal(updated.notes[0].content, 'Initial triage complete; verifying PCAP.');
});

