/**
 * E1 Module: Wireless & Cellular RF Telemetry Enricher
 * Ensures every individual IP/packet has realistic wireless & 4G/5G metrics:
 * RSSI, SSID, BSSID, WiFi Channel/Band, Client MAC, RSRP, RSRQ, 4G/5G network generation.
 * Missing columns in any imported CSV/log are filled with realistic deterministic+random values.
 */

const SSIDS = [
  'Campus-WiFi-Student',
  'Engineering-Lab-WiFi',
  'Campus-WiFi-Staff',
  'Campus-WiFi-Guest',
];

const AP_ZONES = [
  { prefix: 'AP-ACA', location: 'Academic-Block' },
  { prefix: 'AP-LIB', location: 'Library' },
  { prefix: 'AP-COM', location: 'Computer-Lab' },
  { prefix: 'AP-HOS', location: 'Hostel-Block' },
];

const CHANNELS_5GHZ = [36, 40, 44, 48, 149, 153];
const CHANNELS_24GHZ = [1, 6, 11];
const NETWORK_GENS = ['5G-NR', '4G-LTE'];

function hashString(input: string): number {
  let h = 2166136261;
  for (let i = 0; i < input.length; i++) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return Math.abs(h);
}

function macFromHash(seed: number, prefixHex: string = '4E:CE'): string {
  const b1 = ((seed >> 16) & 0xff).toString(16).padStart(2, '0').toUpperCase();
  const b2 = ((seed >> 8) & 0xff).toString(16).padStart(2, '0').toUpperCase();
  const b3 = (seed & 0xff).toString(16).padStart(2, '0').toUpperCase();
  const b4 = (((seed * 7) >> 4) & 0xff).toString(16).padStart(2, '0').toUpperCase();
  return `${prefixHex}:${b1}:${b2}:${b3}:${b4}`;
}

export interface EnrichedWirelessFields {
  ap_id: string;
  ap_location: string;
  ssid: string;
  bssid: string;
  client_mac: string;
  rssi_dbm: number;
  wifi_band: string;
  wifi_channel: number;
  rsrp_dbm: number;
  rsrq_db: number;
  network_gen: string;
}

// Fill any missing wireless/cellular RF column realistically based on IP + random jitter
export function enrichWirelessTelemetry(raw: Record<string, any>): EnrichedWirelessFields {
  const ip = String(raw.Source_IP || raw.source_ip || raw.src_ip || '10.10.0.1');
  const h = hashString(ip);

  const zone = AP_ZONES[h % AP_ZONES.length];
  const apNum = String((h % 15) + 1).padStart(2, '0');
  const defaultApId = `${zone.prefix}-${apNum}`;

  const ap_id = String(raw.Access_Point_ID_SIMULATED || raw.ap_id || defaultApId);
  const ap_location = String(raw.AP_Location_SIMULATED || raw.ap_location || zone.location);
  const ssid = String(raw.SSID_SIMULATED || raw.ssid || SSIDS[h % SSIDS.length]);
  const bssid = String(raw.BSSID_SIMULATED || raw.bssid || macFromHash(hashString(ap_id), '4E:CE'));
  const client_mac = String(raw.Client_MAC_SIMULATED || raw.client_mac || macFromHash(h, 'CA:69'));

  // RSSI (-38 to -84 dBm): preserve dataset value if present, else realistic signal
  const parsedRssi = raw.RSSI_dBm_SIMULATED ?? raw.rssi_dbm;
  const rssi_dbm = parsedRssi != null && parsedRssi !== '' && !Number.isNaN(Number(parsedRssi))
    ? Number(parsedRssi)
    : -42 - ((h + Math.floor(Math.random() * 14)) % 42);

  // Band & Channel
  const parsedBand = raw.WiFi_Band_SIMULATED || raw.wifi_band;
  const parsedChannel = raw.WiFi_Channel_SIMULATED ?? raw.wifi_channel;
  const wifi_band = parsedBand ? String(parsedBand) : (h % 3 === 0 ? '2.4GHz' : '5GHz');
  const wifi_channel = parsedChannel != null && parsedChannel !== '' && !Number.isNaN(Number(parsedChannel)) && Number(parsedChannel) > 0
    ? Number(parsedChannel)
    : (wifi_band === '2.4GHz' ? CHANNELS_24GHZ[h % CHANNELS_24GHZ.length] : CHANNELS_5GHZ[h % CHANNELS_5GHZ.length]);

  // 4G/5G RSRP (-70 to -114 dBm), correlated with RSSI
  const parsedRsrp = raw.RSRP_dBm_SIMULATED ?? raw.rsrp_dbm;
  const rsrp_dbm = parsedRsrp != null && parsedRsrp !== '' && !Number.isNaN(Number(parsedRsrp))
    ? Number(parsedRsrp)
    : Math.max(-115, Math.min(-70, Math.round(rssi_dbm - 26 + ((h % 7) - 3))));

  // 4G/5G RSRQ (-5.0 to -17.5 dB)
  const parsedRsrq = raw.RSRQ_dB_SIMULATED ?? raw.rsrq_db;
  const rsrq_db = parsedRsrq != null && parsedRsrq !== '' && !Number.isNaN(Number(parsedRsrq))
    ? Number(parsedRsrq)
    : Number((-6.0 - ((h % 11) + (Math.random() * 1.5))).toFixed(1));

  // Network generation (5G-NR / 4G-LTE)
  const parsedGen = raw.Network_Gen_SIMULATED || raw.network_gen;
  const network_gen = parsedGen ? String(parsedGen) : NETWORK_GENS[h % NETWORK_GENS.length];

  return {
    ap_id,
    ap_location,
    ssid,
    bssid,
    client_mac,
    rssi_dbm,
    wifi_band,
    wifi_channel,
    rsrp_dbm,
    rsrq_db,
    network_gen,
  };
}
