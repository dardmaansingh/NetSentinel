# NetSentinel — Next.js TypeScript Full-Stack SOC & Network Telemetry Platform

> **Full-Stack TypeScript Architecture (Next.js 14 + Node Worker Threads + 3NF SQLite)**
> Built around a clean **4-Engine Pipeline (`engines/e1_capture` → `engines/e2_worker` → `engines/e3_detection` → `engines/e4_storage`)** exposed through typed Next.js API routes and a FortiGate-inspired SOC dashboard.

---

swhgwjdgjd smita smita

## System Architecture
Activity one
```sdf
Raw Logs / CSV / Packets
   │
   ▼
[engines/e1_capture]   ──► Capture, BPF filter, Ethernet/IPv4/Transport parse, validate & dedupe → RFC 5424 Syslog
   │
   ▼
[engines/e2_worker]    ──► Bounded CircularQueue (Mutex + CondVar) + Node worker_threads pool (1..16)
   │                       + 7 Modular Fault Handlers + Mutex per-IP counters + 5m Window Summaries
   ├──(raw logs & faults)────────────────────────────────────────────────┐
   │                                                                     ▼
   └──(JSON WindowSummary batches via callback or POST /api/detect)──► [engines/e3_detection] ──► [engines/e4_storage]
                                                                          4 Summary Rules          3NF SQLite + B+ Tree Indexes
                                                                          + 20 Explainable Rules   + Query / Lifecycle APIs
```

---

## Project Structure

```
mini-project-2026/
├── engines/                        # Modular 4-Engine Backend Core (each engine isolated)
│   ├── e1_capture/                 # E1: Capture & Clean (BPF filter, parser, deduplicator)
│   ├── e2_worker/                  # E2: Multithreaded Worker Pool, CircularQueue, 7 Handlers, WindowAggregator
│   ├── e3_detection/               # E3: Window Summary Rules (4) & Explainable Stream Rules (20)
│   └── e4_storage/                 # E4: DBMS Storage Repository, Indexed Queries & Dashboard Feed
│
├── pages/                          # Next.js Full-Stack Pages + REST API Routes
│   ├── index.tsx                   # SOC Status & Telemetry Overview Dashboard (public)
│   ├── events.tsx                  # Event Explorer (IP, protocol, AP, type filters)
│   ├── alerts.tsx                  # Incident Queue & Lifecycle (new → acknowledged → resolved)
│   ├── access-points.tsx           # Campus Wireless AP Controller View
│   ├── assets.tsx                  # Network Asset Inventory & Registration
│   ├── rules.tsx                   # Detection Rules Management & Dry-Run Testing
│   ├── sources.tsx                 # Data Feeds & Synthetic Attack Triggers
│   ├── upload.tsx                  # Authenticated User Historic CSV Upload & Threat Scanner
│   ├── settings.tsx                # System Health, Audit Trail & Configuration
│   └── api/                        # Thin Typed REST Controllers delegating to E1–E4
│       ├── auth/                   # register, login, logout, me (PBKDF2 + HMAC cookie)
│       ├── uploads/                # analyze (strict validation + E1–E4 scan), history
│       ├── detect.ts               # POST /api/detect (E2 → E3 batch summary detection)
│       ├── summaries/              # GET /api/summaries (E2 5-min window summaries)
│       ├── engines/benchmark.ts    # Sequential baseline vs 1, 2, 4, 8, 16 worker_threads
│       ├── metrics/overview.ts     # Dashboard KPIs & 24h volume series
│       ├── events/, alerts/, access-points/, assets/, rules/, sources/, reports/, synthetic/
│
├── src/
│   ├── database/                   # sql.js SQLite manager (db.ts), 3NF seeder (seed.ts), CLI pipeline (ingest.ts)
│   ├── components/layout/          # NextLayout sidebar & top header
│   ├── hooks/                      # useApi & opt-in useWebSocket hooks
│   ├── lib/                        # HTTP client, HMAC cookie auth, formatting utilities
│   ├── styles/                     # Tailwind CSS theme tokens
│   └── types/                      # Shared full-stack TypeScript domain interfaces
│
├── logs/sample/                    # Campus IEEE 802.11 CSV & Zeek telemetry logs
├── scripts/                        # setup_all.sh, start_all.sh, stop_all.sh
├── tests/                          # node:test verification suite covering E1–E4 + auth/upload
├── next.config.js
├── tsconfig.json
├── tsconfig.build.json
└── package.json
```

---

## Core Engineering Highlights

| Layer | Engineering Details |
|-------|---------------------|
| **E1 — Capture & Clean** | Early Berkeley Packet Filter (`matchesBpfFilter`), header extraction, RFC 5424 syslog generation, tuple deduplication, strict upload verification (rejects images/binaries/non-event CSVs). |
| **E2 — Concurrency & OS Workers** | Bounded FIFO `CircularQueue` ring buffer (`Mutex` + `ConditionVariable`), configurable Node.js `worker_threads` (`1, 2, 4, 8, 16`) vs sequential baseline benchmark, 7 modular fault handlers (`link_failure`, `interface_crc_error`, `packet_drop`, `interface_flapping`, `routing_failure`, `cpu_memory_alert`, `security_event`), and lock-protected 5-minute source-IP `WindowAggregator`. |
| **E3 — Detection Rules** | Evaluates E2 summaries (`>15` distinct ports → `PORT_SCAN` critical; `>100` connections → `DOS_FLOOD` high; `>10` failed → `BRUTE_FORCE` high; `>5MB` → `DATA_EXFILTRATION` medium) plus 20 explainable stream rules with cool-down suppression. |
| **E4 — DBMS Persistence** | 13 normalized tables in SQLite (`sql.js`) with B+ tree indexes (`event_time`, `source_ip`, `ap_id`, `severity`, `status`), parameterized SQL, ACID transactions, PBKDF2 SHA-256 salted password hashes, and compliance audit reports. |
| **Auth & CSV Analyzer** | Non-blocking personal workspace (`/upload`) with HMAC-SHA256 HttpOnly cookie sessions while keeping main campus dashboard alerts publicly accessible. |

---

## Quickstart

```bash
# 1. Run TypeScript build + unit tests (17 tests)
npm test

# 2. Seed database & ingest sample logs through E1–E4
npm run ingest

# 3. Build Next.js production bundle
npm run build

# 4. Start full-stack server on http://localhost:8000
npm start
```
