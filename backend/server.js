/**
 * ==============================================================================
 * NetSentinel — Unified Backend Server (JavaScript / Express / WebSockets)
 * Mini Project 2026: Wireless Network Traffic Monitoring System
 * ==============================================================================
 * Engine E4: Log & Alert Management Engine
 * Integrates:
 * - Engine E1: Traffic Collection Engine (syslog)
 * - Engine E2: Multi-Threaded Log Processing Engine (bounded queue)
 * - Engine E3: Rule-Based Analysis & Alerting Engine (sliding window)
 * - Engine E4: Log & Alert Management Engine (storage, search, reports)
 * - WebSocket Server: Live telemetry streaming to React dashboard (/ws/events)
 * - REST API: Endpoints serving Dashboard, FortiView, Alerts, WiFi APs, Rules, Reports
 * ==============================================================================
 */

require('dotenv').config();
const http = require('http');
const express = require('express');
const cors = require('cors');

const db = require('./database/db');
const { seedInitialData } = require('./database/seed');
const { wsManager } = require('./websocket/ws-manager');

// Engines
const { e1TrafficCollector } = require('./engines/e1-traffic-collector');
const { e2LogProcessor } = require('./engines/e2-log-processor');
const { e3RuleEngine } = require('./engines/e3-rule-engine');
const { e4ManagementEngine } = require('./engines/e4-management-engine');
const { syntheticService } = require('./services/synthetic-generator');

// Routes
const healthRouter = require('./routes/health');
const metricsRouter = require('./routes/metrics');
const eventsRouter = require('./routes/events');
const alertsRouter = require('./routes/alerts');
const assetsRouter = require('./routes/assets');
const rulesRouter = require('./routes/rules');
const sourcesRouter = require('./routes/sources');
const reportsRouter = require('./routes/reports');
const syntheticRouter = require('./routes/synthetic');

const app = express();
const server = http.createServer(app);

// Configuration
const HOST = process.env.BACKEND_HOST || '127.0.0.1';
const PORT = parseInt(process.env.BACKEND_PORT || '8000', 10);
const CORS_ORIGINS = (process.env.BACKEND_CORS_ORIGINS || 'http://localhost:5173,http://127.0.0.1:5173')
  .split(',')
  .map(s => s.trim());

// Middleware
app.use(cors({
  origin: (origin, callback) => {
    // Allow requests with no origin (like mobile apps, curl, or dev)
    if (!origin || CORS_ORIGINS.includes(origin) || origin.startsWith('http://localhost') || origin.startsWith('http://127.0.0.1')) {
      return callback(null, true);
    }
    return callback(null, true);
  },
  credentials: true,
}));

app.use(express.json());

// ── Attach WebSocket Broadcast Manager ───────────────────────────────────────
wsManager.attach(server);

// Wire E4 management engine to broadcast to WebSockets
e4ManagementEngine.setWebSocketBroadcaster((type, data) => {
  wsManager.broadcast(type, data);
});

// ── Wire End-to-End Pipeline: E1 -> E2 -> (E3 & E4) ──────────────────────────
e1TrafficCollector.setLogQueueConsumer((syslogMsg, rawPacket) => {
  e2LogProcessor.enqueue(syslogMsg, rawPacket);
});

e2LogProcessor.setProcessedLogHandler(async (normalizedLog) => {
  // Store processed log in database & broadcast via E4
  await e4ManagementEngine.storeLog(normalizedLog);
  // Evaluate sliding-window rules via E3
  await e3RuleEngine.processLog(normalizedLog);
});

e3RuleEngine.setAlertHandler(async (alert) => {
  // Store generated alert in database & broadcast via E4
  await e4ManagementEngine.storeAlert(alert);
});

// ── Register REST API Routers ────────────────────────────────────────────────
app.use('/api', healthRouter);
app.use('/api/metrics', metricsRouter);
app.use('/api/events', eventsRouter);
app.use('/api/alerts', alertsRouter);
app.use('/api', assetsRouter); // handles /api/assets and /api/access-points
app.use('/api/rules', rulesRouter);
app.use('/api', sourcesRouter); // handles /api/sources and /api/audit-logs
app.use('/api/reports', reportsRouter);
app.use('/api/synthetic', syntheticRouter);

// Global Error Handler
app.use((err, req, res, next) => {
  console.error('[Unhandled API Error]', err);
  res.status(500).json({ detail: err.message || 'Internal Server Error' });
});

// ── Server Bootstrap & Lifespan ──────────────────────────────────────────────
async function startServer() {
  try {
    console.log('[*] Initializing NetSentinel Database & Models...');
    await db.initialize();
    await seedInitialData();

    // Start background live traffic generator
    syntheticService.start();

    server.listen(PORT, HOST, () => {
      console.log('================================================================');
      console.log(`  NetSentinel Backend (JavaScript) running at http://${HOST}:${PORT}`);
      console.log(`  WebSocket Stream: ws://${HOST}:${PORT}/ws/events`);
      console.log('================================================================');
    });
  } catch (err) {
    console.error('[Fatal Startup Error]', err);
    process.exit(1);
  }
}

// Graceful Shutdown
function shutdown() {
  console.log('\n[!] Shutting down NetSentinel backend gracefully...');
  syntheticService.stop();
  db.close();
  server.close(() => {
    console.log('[✔] Server closed.');
    process.exit(0);
  });
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);

if (require.main === module) {
  startServer();
}

module.exports = { app, server, startServer };

