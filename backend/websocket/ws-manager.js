/**
 * ==============================================================================
 * WebSocket Broadcast Manager (JavaScript)
 * Mini Project 2026: Wireless Network Traffic Monitoring System
 * ==============================================================================
 * Manages active WebSocket client connections for real-time dashboard streaming.
 * Broadcasts:
 * - 'event.new': New network / wireless telemetry packet
 * - 'alert.new': New threat detection alert
 * - 'alert.updated': Status or investigation update on existing alert
 * ==============================================================================
 */

const { WebSocketServer, WebSocket } = require('ws');

class WebSocketManager {
  constructor() {
    this.wss = null;
    this.clients = new Set();
  }

  /**
   * Attaches WebSocket server to an existing HTTP server instance.
   * @param {import('http').Server} server
   */
  attach(server) {
    this.wss = new WebSocketServer({ server, path: '/ws/events' });

    this.wss.on('connection', (ws, req) => {
      this.clients.add(ws);
      // console.log(`[WebSocket] Client connected. Total active: ${this.clients.size}`);

      ws.on('message', (message) => {
        const text = message.toString();
        if (text === 'ping') {
          ws.send('pong');
        }
      });

      ws.on('close', () => {
        this.clients.delete(ws);
      });

      ws.on('error', () => {
        this.clients.delete(ws);
      });

      // Send initial welcome/ready handshake
      ws.send(JSON.stringify({
        type: 'system.ready',
        data: { message: 'NetSentinel SOC Live Telemetry Stream Connected' },
      }));
    });
  }

  /**
   * Broadcasts a JSON message payload to all connected clients.
   * @param {string} type 'event.new' | 'alert.new' | 'alert.updated'
   * @param {Object} data
   */
  broadcast(type, data) {
    if (!this.wss || this.clients.size === 0) return;

    const payload = JSON.stringify({ type, data });
    for (const client of this.clients) {
      if (client.readyState === WebSocket.OPEN) {
        try {
          client.send(payload);
        } catch (_) {}
      }
    }
  }
}

const wsManager = new WebSocketManager();

module.exports = {
  WebSocketManager,
  wsManager,
};

