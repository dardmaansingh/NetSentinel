FINAL CAMPUS NETWORK SECURITY ALERTING SAMPLE DATASET
======================================================

Files:
- high_traffic_logs.csv
- dns_activity_logs.csv
- port_scan_simulation_logs.csv

WHAT IS INCLUDED
----------------
The original traffic/security columns are retained, including timestamps,
source/destination IPs, ports, protocol, bytes, packet count, DNS query,
log type, and data-provenance fields.

Wireless / IEEE 802.11 demonstration columns have also been added:
- SSID_SIMULATED
- BSSID_SIMULATED
- Client_MAC_SIMULATED
- Source_MAC_SIMULATED
- Destination_MAC_SIMULATED
- Access_Point_ID_SIMULATED
- AP_Location_SIMULATED
- RSSI_dBm_SIMULATED
- WiFi_Band_SIMULATED
- WiFi_Channel_SIMULATED
- IEEE80211_Frame_Type_SIMULATED
- IEEE80211_Frame_Subtype_SIMULATED
- IEEE80211_To_DS_SIMULATED
- IEEE80211_From_DS_SIMULATED
- Wireless_Metadata_Provenance

IEEE 802.11 frame type values use Management, Control, and Data categories.
Subtypes include Beacon, Probe Request/Response, Association Request/Response,
Authentication, ACK, Block Ack, Data, and QoS Data.

DATA PROVENANCE - READ BEFORE PRESENTING
----------------------------------------
These are MIXED-PROVENANCE DEVELOPMENT / DEMONSTRATION DATA, not a genuine
wireless packet capture or authentic event-level campus network log.

Some identifiers and aggregate values in the original columns were derived
from college-provided Sophos reports in the earlier dataset. The event-level
timestamps, destination addresses, ports, protocols, byte/packet values,
individual DNS-query-like rows, and scan-like connections are simulated.

ALL wireless/802.11 columns listed above are randomly generated synthetic
values. They were not obtained from the college's access points, wireless
controller, DHCP server, packet capture, or Sophos wireless telemetry.
The generated SSID, BSSID, client MAC, source/destination MAC, AP identity,
location, RSSI, channel, frame type, and subtype are illustrative only.
They do not represent a verified association between a real device, SSID,
BSSID, AP, IP address, or wireless frame.

INTERPRETATION LIMITS
---------------------
- SSID/BSSID/MAC/RSSI/channel values do not prove a real Wi-Fi connection.
- RSSI is a simulated dBm value, not a measured radio signal.
- IEEE 802.11 frame categories/subtypes are sample labels, not parsed frames.
- Blocked web-domain hits are not equivalent to DNS query counts.
- Intrusion-source IPs do not independently prove port scanning.
- Aggregate host byte totals do not represent individual traffic bursts.
- Do not use these records as forensic evidence or to claim real incidents.

RECOMMENDED PRESENTATION
------------------------
Describe this as a "historical campus network security alerting prototype
with simulated wireless/IEEE 802.11 metadata for schema, algorithm, and UI
demonstration."

To establish actual wireless origin, obtain genuine AP/controller association
logs and/or 802.11 packet captures. Useful fields include client MAC, BSSID,
SSID, AP identity, association/disassociation timestamps, radio/channel,
measured RSSI (if collected), and a time-correlated DHCP/IP mapping. Actual
frame type/subtype should come from a packet capture or AP telemetry that
records 802.11 frames.

Use these files for development, testing, and classroom demonstration only.
