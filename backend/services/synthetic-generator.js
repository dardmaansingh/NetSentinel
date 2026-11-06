/**
 * ==============================================================================
 * Live Synthetic Telemetry Generator Service (JavaScript)
 * Mini Project 2026: Wireless Network Traffic Monitoring System
 * ==============================================================================
 * Continuously produces campus wireless and network traffic, simulates anomalies,
 * and feeds events through Engine E1 -> E2 -> E3 -> E4 for live SOC monitoring.
 * ==============================================================================
 */

const { e1TrafficCollector } = require('../engines/e1-traffic-collector');

const CAMPUS_SUBNETS = [
  '10.10.1.', // Library
  '10.10.2.', // Academic Block A / CS
  '10.10.3.', // Computer Lab / Cafeteria
  '10.10.4.', // Hostel Block / Admin
];

const EXTERNAL_IPS = [
  '142.250.190.46', '151.101.1.140', '104.16.132.229',
  '198.51.100.53', '203.0.113.221', '192.0.2.90',
];

const DOMAINS = [
  'google.com', 'canvas.campus.edu', 'github.com',
  'moodle.college.edu', 'cloudflare.com', 'wikipedia.org',
  'ctldl.windowsupdate.com', 'portal.azure.com',
];

const APS = [
  { id: 'AP-LIB-01', loc: 'Library', ssid: 'Campus-WiFi-Student', band: '2.4GHz', ch: 1 },
  { id: 'AP-LIB-02', loc: 'Library', ssid: 'Engineering-Lab-WiFi', band: '5GHz', ch: 36 },
  { id: 'AP-COM-03', loc: 'Computer-Lab', ssid: 'Campus-WiFi-Staff', band: '5GHz', ch: 36 },
  { id: 'AP-COM-04', loc: 'Computer-Lab', ssid: 'Campus-WiFi-Guest', band: '2.4GHz', ch: 1 },
  { id: 'AP-HOS-06', loc: 'Hostel-Block', ssid: 'Engineering-Lab-WiFi', band: '5GHz', ch: 36 },
  { id: 'AP-ACA-15', loc: 'Academic-Block-B', ssid: 'Campus-WiFi-Staff', band: '5GHz', ch: 48 },
];

class SyntheticGeneratorService {
  constructor() {
    this.running = false;
    this.paused = false;
    this.eventsPerSecond = 2.0;
    this.anomalyRate = 0.05;
    this.intervalId = null;
  }

  start() {
    if (this.running) return;
    this.running = true;
    this.paused = false;

    const intervalMs = Math.max(100, Math.floor(1000 / this.eventsPerSecond));
    this.intervalId = setInterval(() => {
      if (!this.paused) {
        this._generateTick();
      }
    }, intervalMs);

    console.log(`[Synthetic Generator] Started at ${this.eventsPerSecond} eps.`);
  }

  stop() {
    this.running = false;
    if (this.intervalId) {
      clearInterval(this.intervalId);
      this.intervalId = null;
    }
  }

  pause() {
    this.paused = true;
  }

  resume() {
    this.paused = false;
  }

  setRate(eps) {
    this.eventsPerSecond = Math.max(0.2, Math.min(50, parseFloat(eps) || 2.0));
    if (this.running) {
      this.stop();
      this.start();
    }
  }

  async _generateTick() {
    const isAnomaly = Math.random() < this.anomalyRate;
    const ap = APS[Math.floor(Math.random() * APS.length)];
    const subnet = CAMPUS_SUBNETS[Math.floor(Math.random() * CAMPUS_SUBNETS.length)];
    const host = Math.floor(Math.random() * 240) + 10;
    const srcIp = `${subnet}${host}`;
    const dstIp = EXTERNAL_IPS[Math.floor(Math.random() * EXTERNAL_IPS.length)];
    const now = new Date().toISOString();

    const isDNS = Math.random() < 0.4;
    const domain = isDNS ? DOMAINS[Math.floor(Math.random() * DOMAINS.length)] : null;
    const port = isDNS ? 53 : (Math.random() < 0.7 ? 443 : 80);
    const proto = isDNS ? 'UDP' : 'TCP';
    const bytes = Math.floor(Math.random() * 4000) + 200;

    const packet = {
      Timestamp: now,
      Source_IP: srcIp,
      Destination_IP: dstIp,
      Source_Port: Math.floor(Math.random() * 30000) + 32000,
      Destination_Port: port,
      Protocol: proto,
      Bytes_Transferred: bytes,
      Packet_Count: Math.floor(Math.random() * 10) + 1,
      DNS_Query: domain,
      Log_Type: isAnomaly ? 'HIGH_TRAFFIC' : (isDNS ? 'DNS_ACTIVITY' : 'NORMAL_TRAFFIC'),
      Access_Type: 'Wireless (SIMULATED)',
      Access_Point_ID_SIMULATED: ap.id,
      AP_Location_SIMULATED: ap.loc,
      SSID_SIMULATED: ap.ssid,
      BSSID_SIMULATED: '4E:CE:AD:65:28:56',
      Client_MAC_SIMULATED: `CA:69:18:41:5E:${Math.floor(Math.random() * 90 + 10)}`,
      RSSI_dBm_SIMULATED: -(Math.floor(Math.random() * 40) + 35),
      WiFi_Band_SIMULATED: ap.band,
      WiFi_Channel_SIMULATED: ap.ch,
      IEEE80211_Frame_Type_SIMULATED: isDNS ? 'Data' : 'Management',
      IEEE80211_Frame_Subtype_SIMULATED: isDNS ? 'QoS Data' : 'Beacon',
    };

    await e1TrafficCollector.captureAndForward(packet);
  }

  /**
   * On-demand threat simulation triggers
   */
  async triggerPortScan(targetHost = '198.51.100.161') {
    const srcIp = `10.3.1.${Math.floor(Math.random() * 100) + 100}`;
    const ap = APS[Math.floor(Math.random() * APS.length)];
    const ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 1433, 3306, 3389, 8080, 8443];
    const events = [];

    for (const port of ports) {
      const packet = {
        Timestamp: new Date().toISOString(),
        Source_IP: srcIp,
        Destination_IP: targetHost,
        Source_Port: Math.floor(Math.random() * 20000) + 40000,
        Destination_Port: port,
        Protocol: 'TCP',
        Bytes_Transferred: 512,
        Packet_Count: 2,
        DNS_Query: '',
        Log_Type: 'PORT_SCAN_SIMULATION',
        Access_Point_ID_SIMULATED: ap.id,
        AP_Location_SIMULATED: ap.loc,
        SSID_SIMULATED: ap.ssid,
        BSSID_SIMULATED: '62:90:DF:15:3D:BC',
        Client_MAC_SIMULATED: '42:69:C9:CB:A6:05',
        RSSI_dBm_SIMULATED: -68,
        WiFi_Band_SIMULATED: ap.band,
        WiFi_Channel_SIMULATED: ap.ch,
      };
      await e1TrafficCollector.captureAndForward(packet);
      events.push(packet);
    }

    return events;
  }

  async triggerDnsSpike(count = 35) {
    const srcIp = `10.6.0.${Math.floor(Math.random() * 50) + 50}`;
    const ap = APS[Math.floor(Math.random() * APS.length)];
    const events = [];

    for (let i = 0; i < count; i++) {
      const packet = {
        Timestamp: new Date().toISOString(),
        Source_IP: srcIp,
        Destination_IP: '192.0.2.53',
        Source_Port: 52000 + i,
        Destination_Port: 53,
        Protocol: 'UDP',
        Bytes_Transferred: 240,
        Packet_Count: 1,
        DNS_Query: `anomaly-${i}.suspicious-target.net`,
        Log_Type: 'DNS_ACTIVITY',
        Access_Point_ID_SIMULATED: ap.id,
        AP_Location_SIMULATED: ap.loc,
        SSID_SIMULATED: ap.ssid,
        BSSID_SIMULATED: '22:F3:CE:DC:E9:82',
        Client_MAC_SIMULATED: 'AE:DB:14:3C:EA:F8',
        RSSI_dBm_SIMULATED: -75,
        WiFi_Band_SIMULATED: ap.band,
        WiFi_Channel_SIMULATED: ap.ch,
      };
      await e1TrafficCollector.captureAndForward(packet);
      events.push(packet);
    }

    return events;
  }

  async triggerBandwidthAnomaly() {
    const srcIp = '10.12.4.143';
    const ap = APS[1]; // AP-LIB-02
    for (let i = 0; i < 35; i++) {
      const packet = {
        Timestamp: new Date().toISOString(),
        Source_IP: srcIp,
        Destination_IP: '198.51.100.53',
        Source_Port: 59000 + i,
        Destination_Port: 8443,
        Protocol: 'TCP',
        Bytes_Transferred: 85000,
        Packet_Count: 100,
        DNS_Query: '',
        Log_Type: 'HIGH_TRAFFIC',
        Access_Point_ID_SIMULATED: ap.id,
        AP_Location_SIMULATED: ap.loc,
        SSID_SIMULATED: ap.ssid,
        BSSID_SIMULATED: '4E:CE:AD:65:28:56',
        Client_MAC_SIMULATED: 'CA:69:18:41:5E:03',
        RSSI_dBm_SIMULATED: -43,
        WiFi_Band_SIMULATED: ap.band,
        WiFi_Channel_SIMULATED: ap.ch,
      };
      await e1TrafficCollector.captureAndForward(packet);
    }
  }

  async triggerBruteForce(count = 20) {
    const srcIp = `10.10.4.${Math.floor(Math.random() * 50) + 10}`;
    const events = [];
    for (let i = 0; i < count; i++) {
      const packet = {
        Timestamp: new Date().toISOString(),
        Source_IP: srcIp,
        Destination_IP: '10.10.4.10',
        Source_Port: 45000 + i,
        Destination_Port: 22,
        Protocol: 'TCP',
        Bytes_Transferred: 320,
        Packet_Count: 4,
        Log_Type: 'AUTH_FAILURE',
        Access_Point_ID_SIMULATED: 'AP-ADMIN-01',
      };
      await e1TrafficCollector.captureAndForward(packet);
      events.push(packet);
    }
    return events;
  }
}

const syntheticService = new SyntheticGeneratorService();

module.exports = {
  SyntheticGeneratorService,
  syntheticService,
};

