import { useState, useMemo } from 'react';
import { useApi } from '@/hooks/useApi';
import type { AccessPointConnectedSummary } from '@/types';
import { formatBytes, timeAgo } from '@/lib/utils';
import {
  BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer
} from 'recharts';
import {
  Wifi, Users, Radio, Signal, Search, RefreshCw, Laptop
} from 'lucide-react';

interface ApDevicesResponse {
  total_aps: number;
  total_connected_devices: number;
  items: AccessPointConnectedSummary[];
}

export default function AccessPointDevicesPage() {
  const { data, loading, refetch } = useApi<ApDevicesResponse>('/api/access-points/devices');
  const [search, setSearch] = useState('');
  const [zoneFilter, setZoneFilter] = useState('all');
  const [selectedAp, setSelectedAp] = useState<AccessPointConnectedSummary | null>(null);

  const items = data?.items ?? [];

  const zones = useMemo(() => {
    const s = new Set<string>();
    items.forEach(a => { if (a.location) s.add(a.location); });
    return Array.from(s).sort();
  }, [items]);

  const filtered = useMemo(() => {
    return items.filter(ap => {
      const q = search.toLowerCase();
      const matchSearch = !q ||
        ap.ap_id.toLowerCase().includes(q) ||
        ap.ssid.toLowerCase().includes(q) ||
        ap.bssid.toLowerCase().includes(q) ||
        ap.location.toLowerCase().includes(q) ||
        ap.devices.some(d => d.source_ip.includes(q));
      const matchZone = zoneFilter === 'all' || ap.location === zoneFilter;
      return matchSearch && matchZone;
    });
  }, [items, search, zoneFilter]);

  const activeAp = selectedAp ?? filtered[0] ?? null;

  const chartData = useMemo(() => {
    return [...filtered]
      .sort((a, b) => b.connected_devices_count - a.connected_devices_count)
      .slice(0, 14)
      .map(ap => ({
        ap_id: ap.ap_id,
        devices: ap.connected_devices_count,
      }));
  }, [filtered]);

  const avgDevices = items.length > 0
    ? (items.reduce((s, a) => s + a.connected_devices_count, 0) / items.length).toFixed(1)
    : '0';

  const avgRssi = items.length > 0
    ? Math.round(items.reduce((s, a) => s + a.avg_rssi_dbm, 0) / items.length)
    : -62;

  return (
    <div className="p-4 space-y-4 animate-fade-in text-gray-900">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-base font-bold text-gray-900 flex items-center gap-2">
            <Users size={16} className="text-[#237A3B]" />
            Connected Devices per Access Point
          </h1>
          <p className="text-xs text-gray-500">
            Client device counts, IPs, SSID/BSSID associations, channels, and RSSI / RSRP / RSRQ telemetry by AP
          </p>
        </div>

        <button
          onClick={() => refetch()}
          disabled={loading}
          className="btn btn-secondary text-xs py-1 px-2.5 flex items-center gap-1.5 shadow-sm"
        >
          <RefreshCw size={12} className={loading ? 'animate-spin text-green-700' : 'text-gray-600'} />
          <span>Refresh</span>
        </button>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        <div className="stat-card" style={{ borderLeft: '3px solid #237A3B' }}>
          <p className="stat-label">Total Access Points</p>
          <p className="stat-value text-green-700">{data?.total_aps ?? 0}</p>
          <p className="stat-sub">{zones.length} campus zones</p>
        </div>
        <div className="stat-card" style={{ borderLeft: '3px solid #0284C7' }}>
          <p className="stat-label">Total Connected Devices</p>
          <p className="stat-value text-blue-700">{data?.total_connected_devices ?? 0}</p>
          <p className="stat-sub">Unique device IPs attached</p>
        </div>
        <div className="stat-card" style={{ borderLeft: '3px solid #D97706' }}>
          <p className="stat-label">Avg Devices / AP</p>
          <p className="stat-value text-amber-600">{avgDevices}</p>
          <p className="stat-sub">Across active radios</p>
        </div>
        <div className="stat-card" style={{ borderLeft: '3px solid #9333EA' }}>
          <p className="stat-label">Mean Signal Strength</p>
          <p className="stat-value text-purple-700">{avgRssi} dBm</p>
          <p className="stat-sub">Campus WiFi RSSI average</p>
        </div>
      </div>

      {/* Bar Chart: Devices Connected per AP */}
      <div className="card shadow-sm">
        <div className="card-header">
          <span className="card-title">
            <Radio size={14} className="text-[#237A3B]" />
            Connected Device Count by Access Point (Top 14 APs)
          </span>
          <span className="text-[11px] text-gray-500 font-mono">Click any AP row below to inspect its devices</span>
        </div>
        <div style={{ height: 185 }}>
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={chartData} margin={{ top: 8, right: 10, left: -16, bottom: 0 }}>
              <CartesianGrid stroke="#E2E8F0" strokeDasharray="3 3" vertical={false} />
              <XAxis dataKey="ap_id" stroke="#64748B" fontSize={10} tickLine={false} />
              <YAxis stroke="#64748B" fontSize={10} tickLine={false} axisLine={false} allowDecimals={false} />
              <Tooltip
                contentStyle={{
                  backgroundColor: '#FFFFFF',
                  border: '1px solid #D8DEE4',
                  borderRadius: 4,
                  fontSize: 11,
                }}
              />
              <Bar dataKey="devices" name="Connected Devices" fill="#237A3B" radius={[3, 3, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Filters */}
      <div className="card shadow-sm flex flex-wrap items-center justify-between gap-2 py-2 px-3">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search size={12} className="absolute left-2.5 top-2 text-gray-400" />
            <input
              type="text"
              value={search}
              onChange={e => setSearch(e.target.value)}
              placeholder="Search AP ID, SSID, BSSID, or Device IP..."
              className="input pl-7 text-xs py-1 w-64"
            />
          </div>
          <select
            value={zoneFilter}
            onChange={e => setZoneFilter(e.target.value)}
            className="select w-auto text-xs py-1 px-2"
          >
            <option value="all">All Campus Zones</option>
            {zones.map(z => <option key={z} value={z}>{z}</option>)}
          </select>
        </div>
        <span className="text-xs font-mono text-gray-500">{filtered.length} access points shown</span>
      </div>

      {/* Split Layout: AP Table + Connected Devices List */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-3">
        {/* AP Summary Table */}
        <div className="card shadow-sm p-0 overflow-hidden xl:col-span-6">
          <div className="px-3 py-2 bg-[#F8FAFC] border-b border-[#D8DEE4] flex items-center justify-between">
            <span className="text-xs font-semibold text-gray-700 uppercase tracking-wider flex items-center gap-1.5">
              <Wifi size={13} className="text-[#237A3B]" />
              Access Points &amp; Device Counts
            </span>
          </div>
          <div className="overflow-x-auto max-h-[460px] overflow-y-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th>AP ID</th>
                  <th>SSID &amp; BSSID</th>
                  <th>Ch / Band</th>
                  <th>Connected</th>
                  <th>Avg RSSI</th>
                  <th>4G/5G</th>
                </tr>
              </thead>
              <tbody>
                {loading ? (
                  <tr><td colSpan={6} className="text-center py-8 text-gray-400">Loading access points…</td></tr>
                ) : filtered.map(ap => {
                  const isSel = activeAp?.ap_id === ap.ap_id;
                  return (
                    <tr
                      key={ap.ap_id}
                      onClick={() => setSelectedAp(ap)}
                      style={{
                        cursor: 'pointer',
                        borderLeft: isSel ? '3px solid #237A3B' : '3px solid transparent',
                        backgroundColor: isSel ? '#F0FDF4' : undefined,
                      }}
                    >
                      <td>
                        <span className="font-mono font-bold text-xs text-gray-900 block">{ap.ap_id}</span>
                        <span className="text-[10px] text-gray-500">{ap.location}</span>
                      </td>
                      <td>
                        <span className="text-xs font-medium text-gray-800 block">{ap.ssid}</span>
                        <span className="font-mono text-[10px] text-gray-500">{ap.bssid}</span>
                      </td>
                      <td className="font-mono text-xs text-gray-700">
                        Ch {ap.wifi_channel} · {ap.wifi_band}
                      </td>
                      <td>
                        <span className={`badge ${ap.connected_devices_count > 0 ? 'badge-green' : 'badge-informational'}`}>
                          {ap.connected_devices_count} device{ap.connected_devices_count === 1 ? '' : 's'}
                        </span>
                      </td>
                      <td className="font-mono text-xs text-gray-700">{ap.avg_rssi_dbm} dBm</td>
                      <td>
                        <span className="badge badge-info">{ap.dominant_network_gen}</span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>

        {/* Devices Attached to Selected AP */}
        <div className="card shadow-sm p-0 overflow-hidden xl:col-span-6">
          <div className="px-3 py-2 bg-[#F8FAFC] border-b border-[#D8DEE4] flex items-center justify-between">
            <span className="text-xs font-semibold text-gray-700 uppercase tracking-wider flex items-center gap-1.5">
              <Laptop size={13} className="text-[#237A3B]" />
              {activeAp ? `Devices on ${activeAp.ap_id} (${activeAp.connected_devices_count})` : 'Select an Access Point'}
            </span>
            {activeAp && (
              <span className="font-mono text-[11px] text-gray-500">
                Avg RSRP {activeAp.avg_rsrp_dbm} dBm · RSRQ {activeAp.avg_rsrq_db} dB
              </span>
            )}
          </div>

          {!activeAp ? (
            <div className="p-10 text-center text-xs text-gray-400">
              Select an access point to inspect connected devices.
            </div>
          ) : activeAp.devices.length === 0 ? (
            <div className="p-10 text-center text-xs text-gray-400">
              No devices recorded on {activeAp.ap_id}.
            </div>
          ) : (
            <div className="overflow-x-auto max-h-[460px] overflow-y-auto">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Device IP / MAC</th>
                    <th>Proto</th>
                    <th>4G/5G</th>
                    <th>RSSI</th>
                    <th>RSRP / RSRQ</th>
                    <th>Traffic</th>
                    <th>Last Seen</th>
                  </tr>
                </thead>
                <tbody>
                  {activeAp.devices.map(dev => (
                    <tr key={`${activeAp.ap_id}-${dev.source_ip}`}>
                      <td>
                        <span className="font-mono text-xs font-semibold text-gray-900 block">{dev.source_ip}</span>
                        <span className="font-mono text-[10px] text-gray-500">{dev.client_mac}</span>
                      </td>
                      <td className="font-mono text-xs font-semibold text-gray-700">{dev.protocol}</td>
                      <td>
                        <span className="badge badge-info">{dev.network_gen}</span>
                      </td>
                      <td className="font-mono text-xs text-gray-800 flex items-center gap-1">
                        <Signal size={11} className="text-green-700" />
                        {dev.rssi_dbm} dBm
                      </td>
                      <td className="font-mono text-[11px] text-gray-600">
                        {dev.rsrp_dbm} dBm / {dev.rsrq_db} dB
                      </td>
                      <td className="font-mono text-[11px] text-gray-700">
                        {formatBytes(dev.bytes_transferred)} ({dev.event_count})
                      </td>
                      <td className="font-mono text-[10px] text-gray-500">
                        {timeAgo(dev.last_seen)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
