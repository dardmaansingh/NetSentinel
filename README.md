# NetSentinel — Next.js TypeScript SOC & Wireless Traffic Monitor

> **Sprint 1 | Academic Project** — Full-stack campus wireless security monitoring system built with Next.js 14, TypeScript, and SQLite. Implements the **E1–E4 engine architecture** as required by the faculty handbook.

---

## Architecture Overview

```
campus_logs/ ──► E1 (Traffic Collector) ──► E2 (Log Processor) ──► E3 (Rule Engine) ──► E4 (Management)
                 Computer Networks          Operating Systems         DSA / DAA             DBMS
```

| Engine | Subject | Implementation |
|--------|---------|----------------|
| **E1 Collection** | Computer Networks | BPF filter; Ethernet/IP/TCP/UDP header parsing; RFC 5424 syslog over UDP socket |
| **E2 Processing** | Operating Systems | Bounded FIFO **Circular Queue** (Ring Buffer) waiting area + fixed worker-thread pool (producer–consumer) with Mutex & Condition Variables |
| **E3 Detection** | DSA / DAA | Hash map IP → deque of timestamps (sliding window) + threshold check; distinct-port map for port scan; alert cool-down |
| **E4 Management** | DBMS | 3NF tables, B+ tree indexes (time, IP, severity), parameterised SQL, transactions, salted password hash (PBKDF2 SHA-256) |

---

## Project Structure

```
mini-project-2026/
├── pages/                      # Next.js pages (UI + API routes)
│   ├── index.tsx               # Dashboard
│   ├── events.tsx              # Event Explorer
│   ├── alerts.tsx              # Alerts
│   ├── access-points.tsx       # Access Points
│   ├── assets.tsx              # Asset Inventory
│   ├── rules.tsx               # Detection Rules
│   ├── sources.tsx             # Data Sources
│   ├── settings.tsx            # Settings
│   └── api/                    # REST API (Next.js API routes)
│       ├── health.ts
│       ├── metrics/overview.ts
│       ├── events/[id].ts
│       ├── alerts/[id].ts
│       ├── access-points/[apId]/events.ts
│       ├── assets/[id].ts
│       ├── rules/index.ts
│       ├── sources/index.ts
│       ├── reports/generate.ts
│       └── pipeline/ingest.ts
│
├── src/                        # TypeScript source (engines, database, UI lib)
│   ├── engines/
│   │   ├── e1-traffic-collector.ts   # E1: BPF + header parsing + RFC 5424
│   │   ├── e2-log-processor.ts       # E2: Circular Queue + worker pool
│   │   ├── e3-rule-engine.ts         # E3: Sliding window + port scan map
│   │   └── e4-management-engine.ts   # E4: 3NF store + B-tree queries
│   ├── lib/
│   │   ├── circular-queue.ts         # Bounded FIFO Ring Buffer (Mutex + CondVar)
│   │   ├── api.ts                    # API client helpers
│   │   └── utils.ts                  # Shared utilities
│   ├── database/
│   │   ├── db.ts                     # DatabaseManager (sql.js, 3NF schema)
│   │   ├── seed.ts                   # Seed rules, users, APs, sources
│   │   └── ingest.ts                 # Wires E1→E2→E3→E4 pipeline
│   ├── components/layout/
│   │   └── NextLayout.tsx            # Sidebar navigation layout
│   ├── hooks/
│   │   ├── useApi.ts
│   │   └── useWebSocket.ts
│   ├── types/index.ts                # All shared TypeScript types
│   └── styles/globals.css
│
├── logs/sample/                # Sample campus log data (CSV + Zeek)
│   ├── high_traffic_logs.csv
│   ├── dns_activity_logs.csv
│   ├── port_scan_simulation_logs.csv
│   ├── conn.log
│   ├── dns.log
│   └── http.log
│
├── tests/
│   └── test_next_engines.test.js  # 16 engine tests (node:test)
│
├── scripts/
│   ├── setup_all.sh            # TypeScript compile + ingest + Next.js build
│   ├── start_all.sh            # Start Next.js on port 8000
│   └── stop_all.sh             # Kill Next.js, free port 8000
│
├── dist/                       # Compiled TypeScript (CJS for Node.js)
├── next.config.js              # Next.js config
├── tsconfig.json               # TypeScript (Next.js bundler mode)
├── tsconfig.build.json         # TypeScript (CJS for Node.js engines)
├── tailwind.config.ts          # Tailwind CSS
├── package.json
├── setup.sh                    # → scripts/setup_all.sh
├── start.sh                    # → scripts/start_all.sh
└── stop.sh                     # → scripts/stop_all.sh
```

---

## Quickstart

### Prerequisites
- Node.js ≥ 18 (bundled in `.node/`)
- No Python required — full TypeScript stack

### 1. Setup (compile + ingest + build)
```bash
./setup.sh
```
This will:
1. Compile TypeScript engines to `dist/`
2. Seed the SQLite database (3NF schema, 8 rules, 60 APs, 2 users)
3. Ingest sample campus logs through the E1–E4 pipeline
4. Build the Next.js production bundle

### 2. Start
```bash
./start.sh                # Foreground (Ctrl+C to stop)
./start.sh --background   # Background daemon
```
Open → **http://127.0.0.1:8000**

### 3. Run Tests (16/16 engine tests)
```bash
./test.sh
```

### 4. Stop
```bash
./stop.sh
```

---

## Engine Deep-Dive

### E1 — Traffic Collector (`src/engines/e1-traffic-collector.ts`)
- **BPF Filter** simulation: `tcp port 80 or udp port 53 or tcp port 443`
- **Header Parsing**: Ethernet II frame → IPv4 header → TCP/UDP header fields
- **RFC 5424 Syslog**: formats log lines as `<PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID - MSG`
- **CSV Parser**: RFC 4180 compliant, handles quoted fields

### E2 — Log Processor (`src/engines/e2-log-processor.ts`)
- **Circular Queue (Ring Buffer)**: `src/lib/circular-queue.ts` — bounded FIFO backed by a fixed-size array
  - **Mutex** (`Lock`): mutual-exclusion for producer/consumer
  - **Condition Variables** (`notFull` / `notEmpty`): block producer when full, unblock consumer when item arrives
  - Methods: `enqueueSync()`, `dequeueSync()`, `enqueue()` (async), `dequeue()` (async), `getStats()`
- **Worker Pool**: N fixed worker threads consuming from the queue (producer–consumer pattern)
- **IEEE 802.11 Metadata**: parses SSID, BSSID, signal strength, channel, auth method from log fields

### E3 — Rule Engine (`src/engines/e3-rule-engine.ts`)
- **Sliding Window**: per-IP deque of timestamps; prune entries older than window; compare count to threshold (R1 traffic anomaly, R2 DNS flood)
- **Port Scan Map**: `Map<IP, Set<Port>>` — distinct-port tracking; alert when unique-port count exceeds threshold (R3)
- **Alert Cool-down**: suppress duplicate alerts per IP within cool-down period

### E4 — Management Engine (`src/engines/e4-management-engine.ts`)
- **3NF Schema** (sql.js / SQLite): `network_logs`, `alerts`, `detection_rules`, `network_assets`, `data_sources`, `reports`, `users`, `alert_notes`
- **B+ Tree Indexes**: `CREATE INDEX idx_logs_time`, `idx_logs_ip`, `idx_logs_severity`, `idx_alerts_time`, `idx_alerts_severity`
- **Parameterised SQL**: all queries use `?` placeholders (no string interpolation)
- **Transactions**: `BEGIN` / `COMMIT` / `ROLLBACK` wrappers
- **Salted Password Hash**: PBKDF2 SHA-256 (100 000 iterations, 32-byte key, 16-byte random salt)

---

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/health` | Health check |
| GET | `/api/metrics/overview` | Dashboard KPIs |
| GET | `/api/events` | Paginated log events (`?page=1&limit=50&severity=HIGH&ip=...&search=...`) |
| GET | `/api/events/:id` | Single event |
| GET | `/api/alerts` | Paginated alerts (`?status=OPEN&severity=CRITICAL`) |
| GET/PATCH | `/api/alerts/:id` | Get / update alert status |
| GET | `/api/access-points` | All campus APs |
| GET | `/api/access-points/:apId/events` | Events for a specific AP |
| GET | `/api/access-points/:apId/alerts` | Alerts for a specific AP |
| GET | `/api/assets` | Asset inventory |
| GET/PUT | `/api/assets/:id` | Get / update asset |
| GET | `/api/rules` | Detection rules |
| GET | `/api/sources` | Data sources |
| POST | `/api/reports/generate` | Generate SOC report |
| POST | `/api/pipeline/ingest` | Trigger ingestion pipeline |

---

## Database Schema (3NF)

```
users              detection_rules       data_sources
  id (PK)            id (PK)               id (PK)
  username           name                  name
  password_hash      description           type
  salt               rule_type             status
  role               threshold             last_sync
  created_at         window_seconds        config_json
                     enabled               created_at
                     created_at

network_assets       network_logs          alerts
  id (PK)              id (PK)               id (PK)
  name                 timestamp             timestamp
  asset_type           source_ip             rule_id (FK)
  ip_address           dest_ip               source_ip
  mac_address          protocol              severity
  location             port                  status
  status               severity              title
  os_info              message               description
  last_seen            source_name           rule_name
                        raw_syslog            acknowledged_at
                        created_at            closed_at

reports              alert_notes
  id (PK)              id (PK)
  title                alert_id (FK)
  report_type          user_id (FK)
  generated_at         note
  period_start         created_at
  period_end
  summary_json
  created_by
```

---

## Git Commits (Latest)

The repository follows **pair-wise commits** — one commit per completed task:

| Commit | Description |
|--------|-------------|
| `chore(cleanup)` | Remove legacy backend, frontend Vite app, old test files, old pid files |
| `feat(nextjs)` | Full Next.js 14 TypeScript migration with E1–E4 engine architecture |
| `feat(ui)` | IEEE 802.11 wireless sample logs and AP telemetry display in dashboard |
| `feat(pipeline)` | Preserve original sample timestamps and enrich IEEE 802.11 metadata |

---

## Technology Stack

| Layer | Technology |
|-------|-----------|
| **Framework** | Next.js 14 (Pages Router) |
| **Language** | TypeScript 5 |
| **Database** | SQLite via sql.js (in-process, no server) |
| **Styling** | Tailwind CSS 3 |
| **Charts** | Recharts |
| **Icons** | Lucide React |
| **Testing** | Node.js built-in `node:test` |
| **Package Manager** | npm |

> **No Python. No separate backend server. No Vite. No Express.**
> Single Next.js process on **port 8000** serves both the UI and all REST API routes.
