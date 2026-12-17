/**
 * ==============================================================================
 * Database Access & Persistence Engine (TypeScript)
 * Mini Project 2026: Wireless Network Traffic Monitoring System
 * ==============================================================================
 * Subject Mapping: DBMS (Database Management Systems)
 * Faculty Requirements:
 * - 3NF relational tables
 * - B+ Tree indexes (event_time, source_ip, severity)
 * - Parameterised SQL queries (preventing SQL injection)
 * - Database transactions (BEGIN, COMMIT, ROLLBACK)
 * - Salted password hashing for authentication
 * ==============================================================================
 */

import fs from 'fs';
import path from 'path';
import initSqlJs, { Database, SqlJsStatic } from 'sql.js';
import crypto from 'crypto';

export class DatabaseManager {
  private dbPath: string;
  private db: Database | null = null;
  private SQL: SqlJsStatic | null = null;
  private isDirty: boolean = false;
  private saveTimeout: NodeJS.Timeout | null = null;

  constructor(dbPath?: string) {
    this.dbPath = dbPath || path.resolve(process.cwd(), 'netsentinel.db');
  }

  /**
   * Initializes sql.js WebAssembly and connects to SQLite file.
   */
  async initialize(): Promise<void> {
    if (this.db) return;

    this.SQL = await initSqlJs();

    if (fs.existsSync(this.dbPath)) {
      try {
        const fileBuffer = fs.readFileSync(this.dbPath);
        this.db = new this.SQL.Database(fileBuffer);
      } catch (err) {
        console.warn('[DB] Failed reading existing db file, creating fresh in-memory db:', err);
        this.db = new this.SQL.Database();
      }
    } else {
      this.db = new this.SQL.Database();
    }

    this._ensureSchema();
  }

  /**
   * Salted password hashing (DBMS Security requirement).
   */
  static hashPassword(password: string, salt?: string): { hash: string; salt: string } {
    const s = salt || crypto.randomBytes(16).toString('hex');
    const hash = crypto.pbkdf2Sync(password, s, 1000, 64, 'sha256').toString('hex');
    return { hash: `pbkdf2_sha256$1000$${s}$${hash}`, salt: s };
  }

  static verifyPassword(password: string, storedHash: string): boolean {
    if (!storedHash) return false;
    // Legacy unsalted SHA-256 fallback for pre-existing seeded accounts (e.g. admin/admin)
    if (!storedHash.includes('$') && storedHash.length === 64) {
      const legacySha = crypto.createHash('sha256').update(password).digest('hex');
      return legacySha === storedHash;
    }
    if (!storedHash.includes('$')) return false;
    const parts = storedHash.split('$');
    if (parts.length < 4) return false;
    const salt = parts[2];
    const expected = parts[3];
    const actual = crypto.pbkdf2Sync(password, salt, 1000, 64, 'sha256').toString('hex');
    return actual === expected;
  }

  /**
   * Ensures 3NF tables and B+ Tree indexes exist.
   */
  private _ensureSchema(): void {
    if (!this.db) return;

    // 1. NETWORK_LOG Table (3NF)
    this.db.run(`
      CREATE TABLE IF NOT EXISTS network_logs (
        log_id TEXT PRIMARY KEY,
        id TEXT,
        event_time TEXT NOT NULL,
        timestamp_utc TEXT,
        source_ip TEXT,
        destination_ip TEXT,
        source_port INTEGER,
        destination_port INTEGER,
        protocol TEXT,
        packet_size INTEGER DEFAULT 0,
        bytes_transferred INTEGER DEFAULT 0,
        packet_count INTEGER DEFAULT 1,
        dns_query TEXT,
        log_type TEXT,
        event_type TEXT,
        source_type TEXT,
        message TEXT,
        ap_id TEXT,
        ap_location TEXT,
        ssid TEXT,
        bssid TEXT,
        client_mac TEXT,
        source_mac TEXT,
        destination_mac TEXT,
        rssi_dbm INTEGER,
        wifi_band TEXT,
        wifi_channel INTEGER,
        rsrp_dbm INTEGER,
        rsrq_db REAL,
        network_gen TEXT,
        frame_type TEXT,
        frame_subtype TEXT,
        to_ds INTEGER DEFAULT 0,
        from_ds INTEGER DEFAULT 0,
        simulated INTEGER DEFAULT 1,
        extra_metadata TEXT,
        created_at TEXT
      );
    `);

    // 2. ALERTS Table
    this.db.run(`
      CREATE TABLE IF NOT EXISTS alerts (
        alert_id TEXT PRIMARY KEY,
        id TEXT,
        rule_id TEXT,
        rule_name TEXT,
        log_id TEXT,
        viewed_by TEXT,
        alert_time TEXT,
        first_seen TEXT,
        last_seen TEXT,
        alert_type TEXT,
        title TEXT,
        severity TEXT,
        confidence TEXT,
        source_ip TEXT,
        destination_ip TEXT,
        ap_id TEXT,
        description TEXT,
        status TEXT DEFAULT 'new',
        event_count INTEGER DEFAULT 1,
        assigned_to TEXT,
        evidence TEXT,
        recommended_steps TEXT,
        simulated INTEGER DEFAULT 1,
        created_at TEXT,
        updated_at TEXT,
        acknowledged_at TEXT,
        resolved_at TEXT
      );
    `);

    // 3. DETECTION_RULES Table
    this.db.run(`
      CREATE TABLE IF NOT EXISTS detection_rules (
        rule_id TEXT PRIMARY KEY,
        id TEXT,
        name TEXT,
        rule_name TEXT,
        rule_type TEXT DEFAULT 'sliding_window',
        threshold INTEGER,
        threshold_value INTEGER,
        detection_window_seconds INTEGER DEFAULT 60,
        window_seconds INTEGER DEFAULT 60,
        severity TEXT DEFAULT 'medium',
        confidence TEXT DEFAULT 'high',
        category TEXT,
        description TEXT,
        cooldown_seconds INTEGER DEFAULT 120,
        alert_count INTEGER DEFAULT 0,
        false_positive_count INTEGER DEFAULT 0,
        enabled INTEGER DEFAULT 1,
        is_active INTEGER DEFAULT 1,
        created_at TEXT,
        updated_at TEXT
      );
    `);

    // 4. NETWORK_ASSETS Table
    this.db.run(`
      CREATE TABLE IF NOT EXISTS network_assets (
        id TEXT PRIMARY KEY,
        asset_type TEXT DEFAULT 'access_point',
        name TEXT,
        hostname TEXT,
        ip_address TEXT,
        mac_address TEXT,
        vendor TEXT,
        location TEXT,
        description TEXT,
        ap_id TEXT,
        ssid TEXT,
        switch_id TEXT,
        switch_port TEXT,
        vlan_id TEXT,
        is_authorized INTEGER DEFAULT 1,
        status TEXT DEFAULT 'online',
        last_seen TEXT,
        created_at TEXT,
        updated_at TEXT
      );
    `);

    // 5. DATA_SOURCES Table
    this.db.run(`
      CREATE TABLE IF NOT EXISTS data_sources (
        id TEXT PRIMARY KEY,
        name TEXT,
        source_type TEXT,
        is_simulated INTEGER DEFAULT 1,
        is_enabled INTEGER DEFAULT 1,
        status TEXT DEFAULT 'active',
        host TEXT,
        port INTEGER,
        config TEXT,
        last_event_at TEXT,
        events_total INTEGER DEFAULT 0,
        events_last_minute INTEGER DEFAULT 0,
        parse_failures INTEGER DEFAULT 0,
        heartbeat_interval_seconds INTEGER DEFAULT 30,
        created_at TEXT,
        updated_at TEXT
      );
    `);

    // 6. USERS Table (Salted Password Hash)
    this.db.run(`
      CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        user_id TEXT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        hashed_password TEXT,
        role TEXT DEFAULT 'analyst',
        full_name TEXT,
        email TEXT,
        is_active INTEGER DEFAULT 1,
        created_at TEXT
      );
    `);

    // 7. REPORTS Table
    this.db.run(`
      CREATE TABLE IF NOT EXISTS reports (
        report_id TEXT PRIMARY KEY,
        generated_by TEXT,
        report_type TEXT,
        title TEXT,
        period_start TEXT,
        period_end TEXT,
        generated_at TEXT,
        summary_json TEXT
      );
    `);

    // 8. ALERT_NOTES Table
    this.db.run(`
      CREATE TABLE IF NOT EXISTS alert_notes (
        id TEXT PRIMARY KEY,
        alert_id TEXT,
        author TEXT,
        content TEXT,
        created_at TEXT
      );
    `);

    // 9. WINDOW_SUMMARIES Table (E2 time-window summaries per source IP)
    this.db.run(`
      CREATE TABLE IF NOT EXISTS window_summaries (
        summary_id TEXT PRIMARY KEY,
        source_ip TEXT NOT NULL,
        window_start TEXT NOT NULL,
        window_end TEXT NOT NULL,
        window_seconds INTEGER DEFAULT 300,
        connections INTEGER DEFAULT 0,
        distinct_ports INTEGER DEFAULT 0,
        ports_json TEXT,
        bytes INTEGER DEFAULT 0,
        failed_connections INTEGER DEFAULT 0,
        dns_queries INTEGER DEFAULT 0,
        fault_counts_json TEXT,
        formatted_summary TEXT,
        upload_id TEXT,
        created_at TEXT
      );
    `);

    // 10. FAULT_RECORDS Table (E2 modular log handler outputs, deduped by fingerprint)
    this.db.run(`
      CREATE TABLE IF NOT EXISTS fault_records (
        fault_id TEXT PRIMARY KEY,
        event_id TEXT,
        timestamp TEXT NOT NULL,
        category TEXT NOT NULL,
        source_ip TEXT,
        severity TEXT,
        summary TEXT,
        worker_id INTEGER DEFAULT 0,
        fingerprint TEXT UNIQUE,
        upload_id TEXT,
        created_at TEXT
      );
    `);

    // 11. USER_UPLOADS Table (Historic CSV / Log uploads per user)
    this.db.run(`
      CREATE TABLE IF NOT EXISTS user_uploads (
        upload_id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        filename TEXT NOT NULL,
        file_size_bytes INTEGER DEFAULT 0,
        total_rows INTEGER DEFAULT 0,
        valid_events INTEGER DEFAULT 0,
        duplicates_removed INTEGER DEFAULT 0,
        summaries_count INTEGER DEFAULT 0,
        alerts_count INTEGER DEFAULT 0,
        processing_ms INTEGER DEFAULT 0,
        summaries_json TEXT,
        created_at TEXT
      );
    `);

    // 12. USER_UPLOAD_EVENTS Table (Clean events extracted from user CSV upload)
    this.db.run(`
      CREATE TABLE IF NOT EXISTS user_upload_events (
        event_id TEXT PRIMARY KEY,
        upload_id TEXT NOT NULL,
        user_id TEXT NOT NULL,
        event_time TEXT NOT NULL,
        src_ip TEXT,
        dst_ip TEXT,
        src_port INTEGER,
        dst_port INTEGER,
        protocol TEXT,
        bytes INTEGER DEFAULT 0,
        conn_state TEXT,
        log_type TEXT,
        ap_id TEXT,
        ssid TEXT,
        bssid TEXT,
        wifi_channel INTEGER,
        wifi_band TEXT,
        rssi_dbm INTEGER,
        rsrp_dbm INTEGER,
        rsrq_db REAL,
        network_gen TEXT,
        summary_line TEXT,
        created_at TEXT
      );
    `);

    // Safe schema migration for existing SQLite databases missing wireless/cellular columns
    const safeAlter = (sql: string) => {
      try { this.db!.run(sql); } catch (_) {}
    };
    safeAlter(`ALTER TABLE network_logs ADD COLUMN rsrp_dbm INTEGER;`);
    safeAlter(`ALTER TABLE network_logs ADD COLUMN rsrq_db REAL;`);
    safeAlter(`ALTER TABLE network_logs ADD COLUMN network_gen TEXT;`);
    safeAlter(`ALTER TABLE user_upload_events ADD COLUMN ap_id TEXT;`);
    safeAlter(`ALTER TABLE user_upload_events ADD COLUMN ssid TEXT;`);
    safeAlter(`ALTER TABLE user_upload_events ADD COLUMN bssid TEXT;`);
    safeAlter(`ALTER TABLE user_upload_events ADD COLUMN wifi_channel INTEGER;`);
    safeAlter(`ALTER TABLE user_upload_events ADD COLUMN wifi_band TEXT;`);
    safeAlter(`ALTER TABLE user_upload_events ADD COLUMN rssi_dbm INTEGER;`);
    safeAlter(`ALTER TABLE user_upload_events ADD COLUMN rsrp_dbm INTEGER;`);
    safeAlter(`ALTER TABLE user_upload_events ADD COLUMN rsrq_db REAL;`);
    safeAlter(`ALTER TABLE user_upload_events ADD COLUMN network_gen TEXT;`);

    // 13. USER_UPLOAD_ALERTS Table (Suspicious activity alerts from user CSV upload)
    this.db.run(`
      CREATE TABLE IF NOT EXISTS user_upload_alerts (
        alert_id TEXT PRIMARY KEY,
        upload_id TEXT NOT NULL,
        user_id TEXT NOT NULL,
        rule_id TEXT,
        rule_name TEXT,
        alert_type TEXT,
        severity TEXT,
        source_ip TEXT,
        title TEXT,
        description TEXT,
        event_count INTEGER DEFAULT 1,
        evidence_json TEXT,
        recommended_steps TEXT,
        alert_time TEXT,
        created_at TEXT
      );
    `);

    // ── B+ Tree Indexes for High Performance Querying ─────────────────────────
    this.db.run(`CREATE INDEX IF NOT EXISTS idx_logs_event_time ON network_logs(event_time);`);
    this.db.run(`CREATE INDEX IF NOT EXISTS idx_logs_source_ip ON network_logs(source_ip);`);
    this.db.run(`CREATE INDEX IF NOT EXISTS idx_logs_ap_id ON network_logs(ap_id);`);
    this.db.run(`CREATE INDEX IF NOT EXISTS idx_alerts_first_seen ON alerts(first_seen);`);
    this.db.run(`CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);`);
    this.db.run(`CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);`);
    this.db.run(`CREATE INDEX IF NOT EXISTS idx_assets_ap_id ON network_assets(ap_id);`);
    this.db.run(`CREATE INDEX IF NOT EXISTS idx_summaries_ip ON window_summaries(source_ip, window_end);`);
    this.db.run(`CREATE INDEX IF NOT EXISTS idx_faults_category ON fault_records(category, timestamp);`);
    this.db.run(`CREATE INDEX IF NOT EXISTS idx_uploads_user ON user_uploads(user_id, created_at);`);
    this.db.run(`CREATE INDEX IF NOT EXISTS idx_upload_alerts_upload ON user_upload_alerts(upload_id, user_id);`);
  }

  /**
   * Executes parameterized write SQL statement.
   */
  execute(sql: string, params: (string | number | boolean | null | undefined)[] = []): void {
    if (!this.db) throw new Error('Database not initialized');
    const sanitized = params.map(p => (p === undefined ? null : p));
    this.db.run(sql, sanitized as (string | number | null)[]);
    this._markDirty();
  }

  /**
   * Runs parameterized query returning an array of objects.
   */
  query<T = Record<string, unknown>>(sql: string, params: (string | number | boolean | null | undefined)[] = []): T[] {
    if (!this.db) throw new Error('Database not initialized');
    const sanitized = params.map(p => (p === undefined ? null : p));
    const stmt = this.db.prepare(sql);
    stmt.bind(sanitized as (string | number | null)[]);
    const results: T[] = [];
    while (stmt.step()) {
      results.push(stmt.getAsObject() as T);
    }
    stmt.free();
    return results;
  }

  /**
   * Runs query returning a single row or null.
   */
  queryOne<T = Record<string, unknown>>(sql: string, params: (string | number | boolean | null | undefined)[] = []): T | null {
    const rows = this.query<T>(sql, params);
    return rows.length > 0 ? rows[0] : null;
  }

  /**
   * Transaction support: BEGIN TRANSACTION, COMMIT, ROLLBACK
   */
  beginTransaction(): void {
    if (!this.db) throw new Error('Database not initialized');
    this.db.run('BEGIN TRANSACTION;');
  }

  commit(): void {
    if (!this.db) throw new Error('Database not initialized');
    this.db.run('COMMIT;');
    this._markDirty();
  }

  rollback(): void {
    if (!this.db) throw new Error('Database not initialized');
    this.db.run('ROLLBACK;');
  }

  /**
   * Helper to execute a callback within a managed transaction.
   */
  transaction<T>(action: () => T): T {
    this.beginTransaction();
    try {
      const res = action();
      this.commit();
      return res;
    } catch (err) {
      this.rollback();
      throw err;
    }
  }

  private _markDirty(): void {
    this.isDirty = true;
    if (this.saveTimeout) {
      clearTimeout(this.saveTimeout);
    }
    this.saveTimeout = setTimeout(() => this.saveImmediate(), 500);
  }

  saveImmediate(): void {
    if (!this.db || !this.isDirty) return;
    try {
      const data = this.db.export();
      const buffer = Buffer.from(data);
      fs.writeFileSync(this.dbPath, buffer);
      this.isDirty = false;
    } catch (err) {
      console.error('[DB Save Error]', err);
    }
  }

  close(): void {
    if (this.saveTimeout) {
      clearTimeout(this.saveTimeout);
      this.saveTimeout = null;
    }
    this.saveImmediate();
    if (this.db) {
      this.db.close();
      this.db = null;
    }
  }
}

export const db = new DatabaseManager();
