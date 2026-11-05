/**
 * ==============================================================================
 * Database Access & Persistence Engine (JavaScript)
 * Mini Project 2026: Wireless Network Traffic Monitoring System
 * ==============================================================================
 * Engine E4: Log & Alert Management Engine
 * Engine Owner: Dardmaan Singh
 * 
 * Powered by WebAssembly SQLite (sql.js) with file persistence to netsentinel.db.
 * Fully compatible with MySQL relational schema syntax and transactions.
 * ==============================================================================
 */

const fs = require('fs');
const path = require('path');
const initSqlJs = require('sql.js');

class DatabaseManager {
  constructor() {
    this.dbPath = path.resolve(__dirname, '../../netsentinel.db');
    this.db = null;
    this.SQL = null;
    this.isDirty = false;
    this.saveTimeout = null;
  }

  /**
   * Initializes the database connection and ensures all Handbook ER tables exist.
   */
  async initialize() {
    if (this.db) return this.db;

    this.SQL = await initSqlJs();

    if (fs.existsSync(this.dbPath)) {
      const fileBuffer = fs.readFileSync(this.dbPath);
      this.db = new this.SQL.Database(fileBuffer);
    } else {
      this.db = new this.SQL.Database();
    }

    this._applySchemaAndMigrations();
    this.saveImmediate();
    return this.db;
  }

  _applySchemaAndMigrations() {
    // 1. NETWORK_LOG Table (Handbook Section 4.15)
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
        log_type TEXT DEFAULT 'NORMAL_TRAFFIC',
        event_type TEXT DEFAULT 'flow_record',
        source_type TEXT DEFAULT 'syslog_e1',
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
        frame_type TEXT,
        frame_subtype TEXT,
        to_ds INTEGER DEFAULT 0,
        from_ds INTEGER DEFAULT 0,
        simulated INTEGER DEFAULT 1,
        extra_metadata TEXT,
        created_at TEXT
      );
    `);

    this._ensureColumns('network_logs', {
      id: 'TEXT',
      timestamp_utc: 'TEXT',
    });

    // 2. REPORT Table (Handbook Section 4.15)
    this.db.run(`
      CREATE TABLE IF NOT EXISTS reports (
        report_id TEXT PRIMARY KEY,
        generated_by TEXT NOT NULL,
        report_type TEXT NOT NULL,
        title TEXT NOT NULL,
        period_start TEXT NOT NULL,
        period_end TEXT NOT NULL,
        generated_at TEXT NOT NULL,
        summary_json TEXT
      );
    `);

    // Ensure detection_rules has both Handbook and legacy columns
    this._ensureColumns('detection_rules', {
      rule_id: 'TEXT',
      rule_name: 'TEXT',
      rule_type: "TEXT DEFAULT 'sliding_window'",
      threshold_value: 'REAL',
      window_seconds: 'INTEGER DEFAULT 60',
      is_active: 'INTEGER DEFAULT 1',
    });

    // Sync detection_rules column aliases
    try {
      this.db.run(`UPDATE detection_rules SET rule_id = id WHERE rule_id IS NULL;`);
      this.db.run(`UPDATE detection_rules SET rule_name = name WHERE rule_name IS NULL;`);
      this.db.run(`UPDATE detection_rules SET threshold_value = threshold WHERE threshold_value IS NULL;`);
      this.db.run(`UPDATE detection_rules SET window_seconds = detection_window_seconds WHERE window_seconds IS NULL;`);
      this.db.run(`UPDATE detection_rules SET is_active = enabled WHERE is_active IS NULL;`);
    } catch (_) {}

    // Ensure alerts has both Handbook and legacy columns
    this._ensureColumns('alerts', {
      alert_id: 'TEXT',
      log_id: 'TEXT',
      viewed_by: 'TEXT',
      alert_time: 'TEXT',
      alert_type: 'TEXT',
    });

    try {
      this.db.run(`UPDATE alerts SET alert_id = id WHERE alert_id IS NULL;`);
      this.db.run(`UPDATE alerts SET alert_time = first_seen WHERE alert_time IS NULL;`);
      this.db.run(`UPDATE alerts SET alert_type = rule_name WHERE alert_type IS NULL;`);
    } catch (_) {}

    // Ensure users has both Handbook and legacy columns
    this._ensureColumns('users', {
      user_id: 'TEXT',
      password_hash: 'TEXT',
    });

    try {
      this.db.run(`UPDATE users SET user_id = id WHERE user_id IS NULL;`);
      this.db.run(`UPDATE users SET password_hash = hashed_password WHERE password_hash IS NULL;`);
    } catch (_) {}

    // Performance Indexes
    const indexes = [
      'CREATE INDEX IF NOT EXISTS idx_netlogs_time ON network_logs(event_time DESC)',
      'CREATE INDEX IF NOT EXISTS idx_netlogs_src ON network_logs(source_ip)',
      'CREATE INDEX IF NOT EXISTS idx_netlogs_ap ON network_logs(ap_id)',
      'CREATE INDEX IF NOT EXISTS idx_netlogs_type ON network_logs(log_type)',
      'CREATE INDEX IF NOT EXISTS idx_alerts_time ON alerts(first_seen DESC)',
      'CREATE INDEX IF NOT EXISTS idx_alerts_sev ON alerts(severity)',
      'CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status)',
      'CREATE INDEX IF NOT EXISTS idx_alerts_src ON alerts(source_ip)',
    ];

    for (const idx of indexes) {
      try { this.db.run(idx); } catch (_) {}
    }
  }

  _ensureColumns(table, columns) {
    try {
      const info = this.query(`PRAGMA table_info(${table})`);
      const existing = new Set(info.map(c => c.name));
      for (const [col, typeDef] of Object.entries(columns)) {
        if (!existing.has(col)) {
          this.db.run(`ALTER TABLE ${table} ADD COLUMN ${col} ${typeDef};`);
        }
      }
    } catch (err) {
      // Table may not exist yet
    }
  }

  /**
   * Run a SELECT query and return array of object rows.
   * @param {string} sql
   * @param {Array} params
   * @returns {Array<Object>}
   */
  query(sql, params = []) {
    if (!this.db) throw new Error('Database not initialized. Call db.initialize() first.');
    const stmt = this.db.prepare(sql);
    if (params && params.length > 0) {
      stmt.bind(params);
    }
    const results = [];
    while (stmt.step()) {
      results.push(stmt.getAsObject());
    }
    stmt.free();
    return results;
  }

  /**
   * Run a SELECT query and return the first matching object row.
   * @param {string} sql
   * @param {Array} params
   * @returns {Object|null}
   */
  queryOne(sql, params = []) {
    const rows = this.query(sql, params);
    return rows.length > 0 ? rows[0] : null;
  }

  /**
   * Run an INSERT, UPDATE, or DELETE statement.
   * @param {string} sql
   * @param {Array} params
   */
  execute(sql, params = []) {
    if (!this.db) throw new Error('Database not initialized.');
    this.db.run(sql, params);
    this.scheduleSave();
  }

  /**
   * Batch insert or execute multiple statements in a single transaction.
   * @param {Function} callback Callback receiving (db) to execute statements
   */
  transaction(callback) {
    if (!this.db) throw new Error('Database not initialized.');
    this.db.run('BEGIN TRANSACTION;');
    try {
      callback(this);
      this.db.run('COMMIT;');
      this.scheduleSave();
    } catch (err) {
      this.db.run('ROLLBACK;');
      throw err;
    }
  }

  /**
   * Debounced save to disk to keep I/O overhead minimal during high log throughput.
   */
  scheduleSave() {
    this.isDirty = true;
    if (!this.saveTimeout) {
      this.saveTimeout = setTimeout(() => {
        this.saveImmediate();
        this.saveTimeout = null;
      }, 500); // 500ms debounce
    }
  }

  /**
   * Synchronously writes the in-memory database to netsentinel.db file.
   */
  saveImmediate() {
    if (!this.db) return;
    try {
      const data = this.db.export();
      const buffer = Buffer.from(data);
      fs.writeFileSync(this.dbPath, buffer);
      this.isDirty = false;
    } catch (err) {
      console.error('[E4 Database Save Error]', err);
    }
  }

  /**
   * Graceful close.
   */
  close() {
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

const db = new DatabaseManager();

module.exports = db;
