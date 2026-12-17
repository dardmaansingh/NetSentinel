/**
 * ==============================================================================
 * Engine E4: Storage & Management Engine (Stores and Shows)
 * Folder: engines/e4_storage/
 * ==============================================================================
 * 1. Saves raw structured logs, E2 window summaries, and E3 security alerts in database/indexed storage.
 * 2. Supports full querying, filtering (by IP, protocol, severity, status), and alert lifecycle state management.
 * 3. Feeds clean data to the web dashboard and report generator.
 * ==============================================================================
 */

import { StorageRepository } from './repository';
import { StorageQueries } from './queries';
import { DashboardFeed } from './dashboard-feed';

export class LogAlertManagementEngine {
  public readonly name = 'E4: Storage & Management Engine';
  public readonly subject = 'DBMS';

  public readonly repo = new StorageRepository();
  public readonly queries = new StorageQueries();
  public readonly feed = new DashboardFeed();

  get logsStoredCount() { return this.repo.logsStoredCount; }
  get summariesStoredCount() { return this.repo.summariesStoredCount; }
  get faultsStoredCount() { return this.repo.faultsStoredCount; }
  get alertsStoredCount() { return this.repo.alertsStoredCount; }

  storeLog = this.repo.storeLog.bind(this.repo);
  storeSummaries = this.repo.storeSummaries.bind(this.repo);
  storeFaults = this.repo.storeFaults.bind(this.repo);
  storeAlert = this.repo.storeAlert.bind(this.repo);
  storeUserUploadAnalysis = this.repo.storeUserUploadAnalysis.bind(this.repo);
  createAsset = this.repo.createAsset.bind(this.repo);
  createUser = this.repo.createUser.bind(this.repo);
  updateRule = this.repo.updateRule.bind(this.repo);

  searchLogs = this.queries.searchLogs.bind(this.queries);
  getEventById = this.queries.getEventById.bind(this.queries);
  searchAlerts = this.queries.searchAlerts.bind(this.queries);
  getAlertById = this.queries.getAlertById.bind(this.queries);
  updateAlertStatus = this.queries.updateAlertStatus.bind(this.queries);
  getWindowSummaries = this.queries.getWindowSummaries.bind(this.queries);
  listAccessPoints = this.queries.listAccessPoints.bind(this.queries);
  getAccessPointEvents = this.queries.getAccessPointEvents.bind(this.queries);
  getAccessPointAlerts = this.queries.getAccessPointAlerts.bind(this.queries);
  listAssets = this.queries.listAssets.bind(this.queries);
  getAssetById = this.queries.getAssetById.bind(this.queries);
  listRules = this.queries.listRules.bind(this.queries);
  getRuleById = this.queries.getRuleById.bind(this.queries);
  listSources = this.queries.listSources.bind(this.queries);
  getUserByUsername = this.queries.getUserByUsername.bind(this.queries);
  getAuditLogs = this.queries.getAuditLogs.bind(this.queries);
  getIngestionCount = this.queries.getIngestionCount.bind(this.queries);
  getDevicesPerAccessPoint = this.queries.getDevicesPerAccessPoint.bind(this.queries);
  getUserUploads = this.queries.getUserUploads.bind(this.queries);
  getUserUploadDetail = this.queries.getUserUploadDetail.bind(this.queries);

  getOverviewMetrics = this.feed.getOverviewMetrics.bind(this.feed);
  generateReport = this.feed.generateReport.bind(this.feed);
}

export const e4ManagementEngine = new LogAlertManagementEngine();
