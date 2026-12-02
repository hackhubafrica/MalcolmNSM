# Malcolm NSM — Unified Zeek, Suricata, Snort & PCAP Workbench

A plug-and-play Network Security Monitoring (NSM) dashboard for ingesting, normalizing, correlating, and visualizing **Zeek**, **Suricata**, **Snort**, and **Wireshark / `tshark` / `tcpdump`** packet captures in one interface.

---

## Key Capabilities

- **Multi-Engine Normalization**: Parses Zeek TSV/NDJSON (`conn`, `dns`, `http`, `ssl`, `notice`, `files`, `modbus`), Suricata `eve.json`, and Snort (`alert_fast`, `alert_json`) into a unified ECS-aligned schema.
- **On-the-Fly File Watchers & Real-Time SSE**: Incrementally tails local log files and automatically dissects `.pcap` / `.pcapng` files dropped into watched folders, pushing live updates to the browser via Server-Sent Events (`/api/stream/live`).
- **Built-In Binary PCAP / PCAPNG Dissector**: Reads standard `.pcap` and `.pcapng` files directly—extracting Ethernet MACs (OUI vendors), IPv4, TCP/UDP/ICMP, DNS queries, HTTP requests, TLS ClientHello SNI, and ICS/OT protocols (Modbus/TCP).
- **Cross-Engine Community ID Correlation**: Computes deterministic Community ID v1 (`1:...`) 5-tuple hashes so Zeek flows, Suricata alerts, and Snort detections over the same session automatically stitch together.
- **GeoIP Connection Map**: Visualizes incoming vs. outgoing external connections, countries of origin, alerted paths, and byte volumes across a world map with click-to-pivot filtering.
- **KQL-Style Search & Pivot**: Query across all engines using field filters, Boolean operators (`AND`, `OR`, `NOT`), and 1-click pivots from any event, host, signature, or country.

---

## Quick Start

1. **Install dependencies**:
   ```bash
   npm install
   ```

2. **Start the server (Express API + Vite frontend on port 3000)**:
   ```bash
   npm run dev
   ```

3. **Open the dashboard**:
   Navigate to `http://localhost:3000`. Three realistic multi-sensor incident scenarios are preloaded on first launch so you can explore the **Overview**, **Log Explorer**, **Geo Map**, **Correlations**, **Flow Topology**, and **Signatures** views immediately.

---

## Configuring Plug & Play Tool Connectors

Open **Tool Connectors** in the sidebar to connect your existing sensors and packet capture tools.

### 1. Watched Directories & Log Files (Recommended for Local Installs)

By default, the server watches `./watch/` inside the project directory and polls for new lines or files every **1.5 seconds**:

| Tool | Default Watch Path | Supported Formats |
| :--- | :--- | :--- |
| **Zeek** | `./watch/zeek` | Any `.log` or `.json` file (`conn.log`, `dns.log`, `http.log`, `ssl.log`, `notice.log`, `files.log`) |
| **Suricata** | `./watch/suricata/eve.json` | Suricata `eve.json` (NDJSON) |
| **Snort** | `./watch/snort/alert.fast` | Snort `alert_fast` (`[**] [gid:sid:rev] ...`) or Snort 3 `alert_json` |
| **Wireshark / `tshark` / `tcpdump`** | `./watch/pcap` | Binary `.pcap`, `.pcapng`, `.cap` files |

To point directly at system-wide sensor logs on a Linux host, update the paths in **Tool Connectors** and click **Save Connector Settings**—for example:
- Zeek: `/usr/local/zeek/logs/current` (or `/opt/zeek/logs/current`)
- Suricata: `/var/log/suricata/eve.json`
- Snort: `/var/log/snort/alert_fast.txt`
- PCAP drop directory: `/var/pcap/incoming`

> **Verify immediately**: Click **Test Watch Pipeline** in **Tool Connectors** to write real Zeek, Suricata, Snort, and `.pcap` files into `./watch/` and watch the incremental tailer and SSE stream process them on the fly.

---

### 2. Streaming Existing Tools Over HTTP (`tail -F` Pipes)

When your sensors run on another host or inside separate containers, pipe their logs directly into `/api/stream/ingest`:

**Suricata (`eve.json`)**:
```bash
tail -F /var/log/suricata/eve.json | while read line; do
  curl -s -X POST "http://localhost:3000/api/stream/ingest?engine=suricata" \
    -H "Content-Type: text/plain" --data-binary "$line" >/dev/null
done
```

**Snort (`alert_fast`)**:
```bash
tail -F /var/log/snort/alert_fast.txt | while read line; do
  curl -s -X POST "http://localhost:3000/api/stream/ingest?engine=snort" \
    -H "Content-Type: text/plain" --data-binary "$line" >/dev/null
done
```

**Zeek (`conn.log` / `dns.log` / `http.log`)**:
```bash
curl -s -X POST "http://localhost:3000/api/stream/ingest?engine=zeek" \
  -H "Content-Type: text/plain" --data-binary @/usr/local/zeek/logs/current/conn.log
```

---

### 3. Capturing Packets with Wireshark, `tshark`, or `tcpdump`

Open **PCAP & Live Tap** in the sidebar:

- **Rotate PCAPs into the watched folder**:
  ```bash
  tshark -i eth0 -b duration:15 -w ./watch/pcap/capture.pcap
  ```
  Each rotated `.pcap` chunk is dissected on the fly as soon as it finishes writing.
- **Direct Host Interface Capture**: When `tshark` or `tcpdump` is installed on the same machine running this server, **Tool Connectors** detects the binary automatically so you can choose a network interface and start/stop capture directly from **PCAP & Live Tap**.
- **Manual Upload**: Drag and drop any `.pcap` or `.pcapng` saved from Wireshark into **PCAP & Live Tap**, or click **Analyze Sample Incident PCAP** / **Download Sample `.pcap`** to test immediately.

---

## On-the-Fly Pipeline & Enrichment Settings

In **Tool Connectors**, you can toggle pipeline behavior in real time without losing stored logs:

- **Enable Zeek / Suricata / Snort**: Show or hide telemetry from individual engines.
- **Suppressed SIDs**: Silence noisy IDS rules by SID (e.g., `2029041, 2027758`), or click **Silence SID** directly on any Suricata row in **Signatures**.
- **Community ID Correlation**: Compute and stitch 5-tuple Community ID v1 hashes across engines.
- **MAC OUI Vendor Lookup**: Map Ethernet MAC prefixes (in PCAPs/Zeek) to hardware/hypervisor vendors.
- **DNS / SNI Entropy Scoring**: Score domain frequency and Shannon entropy to surface DGA and DNS tunneling anomalies.
- **ICS / OT Protocol Dissection**: Detect Modbus/TCP (`502`), S7comm (`102`), DNP3 (`20000`), EtherNet/IP (`44818`), BACnet (`47808`), and OPC-UA (`4840`).
- **Threat Intel IOC Matching**: Flag known malicious IPs, domains, and JA3 fingerprints.

---

## Querying with KQL Syntax

Use the search bar at the top of **Overview**, **Log Explorer**, **Geo Map**, **Correlations**, **Flow Topology**, and **Signatures**:

| Filter Example | Description |
| :--- | :--- |
| `src.ip:10.42.10.24` | Match source IP address |
| `dst.port:445 OR dst.port:5985` | Match SMB or WinRM destination ports |
| `engine:suricata AND severity:critical` | Critical Suricata alerts only |
| `direction:incoming` | External-to-internal connections |
| `direction:outgoing` | Internal-to-external connections |
| `country:DE` or `country:Germany` | Connections involving a specific country of origin |
| `community_id:1:...` | All events belonging to one stitched 5-tuple session |
| `NOT protocol:udp "Cobalt Strike"` | Exclude UDP and search for phrase |

---

## Exporting Normalized Data

Use the top-bar export buttons to download the currently filtered dataset:
- **Export ECS**: Downloads Elastic Common Schema (ECS) NDJSON including `network.community_id`, `source`, `destination`, `rule`, `tags`, and `enrichment`.
- **CSV**: Downloads a flattened spreadsheet-safe CSV of all matching records.

---

## Production Build

```bash
npm run build
NODE_ENV=production npm start
```
