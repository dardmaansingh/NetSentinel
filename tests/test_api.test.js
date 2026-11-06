/**
 * ==============================================================================
 * Automated Test Suite — REST API Endpoints & Health (JavaScript)
 * Mini Project 2026: Wireless Network Traffic Monitoring System
 * ==============================================================================
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('http');

const { app } = require('../backend/server');
const db = require('../backend/database/db');

let server;
let baseUrl;

test.before(async () => {
  await db.initialize();
  await new Promise((resolve) => {
    server = http.createServer(app);
    server.listen(0, '127.0.0.1', () => {
      const port = server.address().port;
      baseUrl = `http://127.0.0.1:${port}`;
      resolve();
    });
  });
});

test.after(async () => {
  await new Promise((resolve) => server.close(resolve));
});

test('GET /api/health returns 200 and healthy status', async () => {
  const res = await fetch(`${baseUrl}/api/health`);
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.status, 'healthy');
  assert.equal(data.service, 'NetSentinel');
});

test('GET /api/metrics/overview returns dashboard counts and event volume', async () => {
  const res = await fetch(`${baseUrl}/api/metrics/overview`);
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.ok(data.total_events > 0);
  assert.ok(data.monitored_aps >= 10);
  assert.ok(Array.isArray(data.event_volume_24h));
  assert.ok(Array.isArray(data.recent_alerts));
});

test('GET /api/events returns paginated network logs', async () => {
  const res = await fetch(`${baseUrl}/api/events?page=1&page_size=10`);
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.ok(data.total > 0);
  assert.equal(data.items.length, 10);
  assert.ok(data.items[0].id);
});

test('GET /api/alerts returns paginated alert queue', async () => {
  const res = await fetch(`${baseUrl}/api/alerts?page=1&page_size=5`);
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.ok(data.total > 0);
  assert.equal(data.items.length, 5);
  assert.ok(data.items[0].severity);
});

test('GET /api/access-points returns all APs with live event counts', async () => {
  const res = await fetch(`${baseUrl}/api/access-points`);
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.ok(data.total >= 10);
  const libAp = data.items.find(ap => ap.ap_id === 'AP-LIB-02');
  assert.ok(libAp);
  assert.equal(libAp.location, 'Library');
});

test('POST /api/reports/generate creates a new SOC report (Section 4.15)', async () => {
  const res = await fetch(`${baseUrl}/api/reports/generate`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      report_type: 'DAILY_TRAFFIC_SUMMARY',
      generated_by: 'USR-001',
    }),
  });
  assert.equal(res.status, 201);
  const report = await res.json();
  assert.ok(report.report_id);
  assert.equal(report.report_type, 'DAILY_TRAFFIC_SUMMARY');
  assert.ok(report.summary.total_logs_analyzed > 0);
});

