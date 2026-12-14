// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Tiktakticus
// https://github.com/chrisbinda99-a11y/bt-sanitizer-pro

export type DeviceCategory =
  | 'Bluetooth'
  | 'AudioEndpoint'
  | 'MEDIA'
  | 'HIDClass'
  | 'Net'
  | 'Ports';

export type DeviceStatus =
  | 'active'
  | 'absent_paired'
  | 'ghost'
  | 'error'
  | 'protected_hid';

export type RegistryAccessStatus =
  | 'readable'
  | 'protected_system'
  | 'missing';

export type ServiceRunState = 'RUNNING' | 'STOPPED' | 'PAUSED' | 'ERROR';

export type ServiceStartType = 'AUTO_START' | 'DEMAND_START' | 'DISABLED';

export type DiagnosticScenarioId =
  | 'default_issues'
  | 'heavy_fragmentation'
  | 'no_adapter';

export interface ProblemCodeInfo {
  code: number;
  title: string;
  shortLabel: string;
  severity: 'none' | 'warning' | 'critical';
  cause: string;
  playbookSummary: string;
  steps: string[];
  recommendedAction: 'restart_device' | 'enable_device' | 'rescan_drivers' | 'remove_ghost' | 'none';
}

export interface BluetoothDevice {
  id: string;
  friendlyName: string;
  instanceId: string;
  hardwareId: string;
  macAddress: string;
  deviceClass: DeviceCategory;
  classGuid: string;
  enumerator: 'BTHENUM' | 'BTHLE' | 'BTHLEDevice' | 'BTHMODEM' | 'SWD' | 'USB';
  status: DeviceStatus;
  isPresent: boolean;
  isPaired: boolean;
  isActiveInputDevice: boolean;
  isDuplicateMac: boolean;
  isOrphanAudioEndpoint: boolean;
  hasPairingLoopArtifact: boolean;
  driverProvider: string;
  driverVersion: string;
  driverDate: string;
  driverInf: string;
  problemCode: number;
  devNodeStatusFlags: string;
  comPort?: number;
  registryPath: string;
  registryAccess: RegistryAccessStatus;
  lastSeen: string;
  notes: string;
}

export interface ComPortEntry {
  portNumber: number;
  portName: string;
  isReservedInComDb: boolean;
  isActiveHardware: boolean;
  isBluetoothSpp: boolean;
  isOrphanedBlocked: boolean;
  ownerDeviceName: string | null;
  instanceId: string | null;
  serialCommKey: string | null;
}

export interface RegistryNodeAudit {
  id: string;
  path: string;
  purpose: string;
  accessStatus: RegistryAccessStatus;
  totalEntries: number;
  orphanedEntries: number;
  explanation: string;
  sampleKeys: string[];
}

export interface ServiceEntry {
  name: string;
  displayName: string;
  description: string;
  state: ServiceRunState;
  startType: ServiceStartType;
  pid: number | null;
  criticalForPairing: boolean;
  criticalForAudio: boolean;
}

export interface DriverPackage {
  publishedName: string;
  originalName: string;
  provider: string;
  className: string;
  version: string;
  date: string;
  signer: string;
  inUse: boolean;
  isOutdatedDuplicate: boolean;
  supersededBy: string | null;
}

export interface EventLogEntry {
  id: number;
  timestamp: string;
  source: 'BTHUSB' | 'BTHPORT' | 'BTHLE' | 'DeviceSetupManager';
  eventId: number;
  level: 'Fehler' | 'Warnung' | 'Information';
  message: string;
  plainExplanation: string;
}

export interface BackupRecord {
  id: string;
  timestamp: string;
  folderName: string;
  reason: string;
  restorePointStatus: 'created' | 'skipped_disabled' | 'simulated';
  deviceCountBefore: number;
  regFileContent: string;
  jsonSnapshotContent: string;
  sizeKb: number;
}

export interface ConsoleLogEntry {
  id: string;
  timestamp: string;
  command: string;
  returnCode: number;
  mode: 'LIVE' | 'DRY-RUN' | 'SCAN' | 'BACKUP' | 'WARN';
  output: string;
}

export interface HealthBreakdownItem {
  id: string;
  label: string;
  count: number;
  unitPenalty: number;
  maxPenalty: number;
  deduction: number;
  formulaNote: string;
}

export interface HealthReport {
  score: number;
  grade: 'Optimal' | 'Stabil' | 'Beeinträchtigt' | 'Kritisch';
  totalDeduction: number;
  breakdown: HealthBreakdownItem[];
}

export interface CleanupOptions {
  mode: 'recommended' | 'selected' | 'pairing_loop' | 'audio_fix' | 'com_ports';
  selectedDeviceIds?: string[];
  selectedComPorts?: number[];
  unlockedWhitelistIds: string[];
  disableHandsFreeConflict?: boolean;
  dryRun: boolean;
}

export interface CleanupResult {
  nextState: SystemState;
  removedDevicesCount: number;
  freedComPortsCount: number;
  repairedCacheCount: number;
  skippedProtectedCount: number;
  backupCreated: BackupRecord | null;
  summaryMessage: string;
}

export interface TroubleshooterPlan {
  device: BluetoothDevice;
  problemInfo: ProblemCodeInfo;
  commands: string[];
  estimatedSeconds: number;
  requiresReboot: boolean;
  safetyNote: string;
}

export interface BluetoothSecurityPolicy {
  enableMinimumEncryptionKeySize: boolean;
  minimumEncryptionKeySize: 0 | 7 | 16;
  allowDiscoverableMode: boolean;
  allowAdvertising: boolean;
  allowPrepairing: boolean;
  allowPromptedProximalConnections: boolean;
  usbSelectiveSuspendOptimized: boolean;
  handsFreeScoDisabled: boolean;
}

export interface SecurityCheckItem {
  id: string;
  title: string;
  standard: string;
  passed: boolean;
  severity: 'critical' | 'warning' | 'info';
  currentValue: string;
  targetValue: string;
  explanation: string;
}

export interface SecurityAuditResult {
  score: number;
  grade: 'Gehärtet' | 'Solide' | 'Angreifbar' | 'Kritisch';
  knobBlockedCount: number;
  checks: SecurityCheckItem[];
}

export interface SecurityHardeningOptions {
  keySize: 7 | 16;
  disableDiscoverable: boolean;
  disableAdvertising: boolean;
  disablePrepairing: boolean;
  disableProximal: boolean;
  dryRun: boolean;
}

export interface RepairVerificationDiff {
  timestamp: string;
  reason: string;
  beforeHealthScore: number;
  afterHealthScore: number;
  beforeSecurityScore: number;
  afterSecurityScore: number;
  removedDevicesCount: number;
  freedComPortsCount: number;
  removedDriversCount: number;
  hardenedPoliciesCount: number;
  backupFolder: string;
}

export interface ElectronEnvironment {
  isElectron: boolean;
  platform: string;
  isWindows: boolean;
  isAdmin: boolean;
  appVersion: string;
  backupsPath?: string;
}

export interface ElectronRepairAction {
  type:
    | 'remove_device'
    | 'restart_device'
    | 'enable_device'
    | 'scan_devices'
    | 'delete_driver'
    | 'service_restart'
    | 'clear_com_ports'
    | 'harden_security';
  instanceId?: string;
  publishedName?: string;
  serviceName?: string;
  ports?: number[];
  keySize?: 7 | 16;
  disableDiscoverable?: boolean;
  disableAdvertising?: boolean;
  disablePrepairing?: boolean;
  disableProximal?: boolean;
}

export interface ElectronRepairResponse {
  success: boolean;
  dryRun: boolean;
  backupFolder?: string;
  restorePointStatus?: string;
  executedCount?: number;
  logs: {
    timestamp: string;
    command: string;
    returnCode: number;
    mode: ConsoleLogEntry['mode'];
    output: string;
  }[];
  summary: string;
}

export interface ElectronBridgeApi {
  getEnvironment: () => Promise<ElectronEnvironment>;
  scanSystem: () => Promise<{
    supported: boolean;
    isAdmin?: boolean;
    timestamp?: string;
    reason?: string;
    log?: ConsoleLogEntry;
  }>;
  runRepair: (request: {
    reason: string;
    dryRun: boolean;
    actions: ElectronRepairAction[];
  }) => Promise<ElectronRepairResponse>;
  rollbackSecurity: (options: { dryRun: boolean }) => Promise<ElectronRepairResponse>;
  openBackupsFolder: () => Promise<{ ok: boolean; path?: string; error?: string | null }>;
}

declare global {
  interface Window {
    btSanitizerElectron?: ElectronBridgeApi;
  }
}

export interface SystemState {
  scenarioId: DiagnosticScenarioId;
  scenarioLabel: string;
  hasBluetoothAdapter: boolean;
  isElevatedAdmin: boolean;
  systemRestoreEnabled: boolean;
  lastScanTimestamp: string;
  devices: BluetoothDevice[];
  comDbMask: number[]; // 32 bytes covering COM1..COM256
  comPorts: ComPortEntry[];
  registryAudits: RegistryNodeAudit[];
  services: ServiceEntry[];
  driverPackages: DriverPackage[];
  eventLogs: EventLogEntry[];
  backups: BackupRecord[];
  consoleLogs: ConsoleLogEntry[];
  securityPolicy: BluetoothSecurityPolicy;
  lastVerificationDiff: RepairVerificationDiff | null;
}

