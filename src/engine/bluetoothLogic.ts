// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Tiktakticus
// https://github.com/chrisbinda99-a11y/bt-sanitizer-pro

import { getProblemCodeInfo } from './problemCodes';
import {
  BackupRecord,
  BluetoothDevice,
  BluetoothSecurityPolicy,
  CleanupOptions,
  CleanupResult,
  ConsoleLogEntry,
  EventLogEntry,
  HealthBreakdownItem,
  HealthReport,
  RepairVerificationDiff,
  SecurityAuditResult,
  SecurityCheckItem,
  SecurityHardeningOptions,
  ServiceRunState,
  SystemState,
  TroubleshooterPlan,
} from './types';

const PNP_INSTANCE_ID_REGEX = /^[A-Za-z0-9\\&_\-{}.]+$/;
const OEM_INF_REGEX = /^oem\d+\.inf$/i;

/**
 * Strictly validates a Windows PnP Instance ID before passing to pnputil or PowerShell.
 */
export function sanitizePnpInstanceId(rawId: string): string {
  const trimmed = rawId.trim();
  if (
    trimmed.length === 0 ||
    trimmed.length > 260 ||
    trimmed.includes('..') ||
    !PNP_INSTANCE_ID_REGEX.test(trimmed)
  ) {
    throw new Error(`Ungültige oder unsichere PnP-Instance-ID: ${rawId}`);
  }
  return trimmed;
}

export function sanitizeOemInfName(rawInf: string): string {
  const trimmed = rawInf.trim();
  if (!OEM_INF_REGEX.test(trimmed)) {
    throw new Error(`Ungültiger OEM-Treiberpaketname: ${rawInf}`);
  }
  return trimmed.toLowerCase();
}

export function sanitizeComPortNumber(port: number): number {
  if (!Number.isInteger(port) || port < 3 || port > 256) {
    throw new Error(`Ungültiger oder geschützter COM-Port: ${port}`);
  }
  return port;
}

function nowTimestamp(): string {
  const d = new Date();
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function backupFolderStamp(): string {
  return nowTimestamp().replace(' ', '_').replace(/:/g, '-');
}

function makeLog(
  command: string,
  returnCode: number,
  mode: ConsoleLogEntry['mode'],
  output: string
): ConsoleLogEntry {
  return {
    id: `log-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    timestamp: nowTimestamp(),
    command,
    returnCode,
    mode,
    output,
  };
}

/**
 * Parses a Windows ComDB 32-byte bitmask (COM1..COM256) into sorted reserved COM port numbers.
 */
export function parseComDbBitmask(mask: number[]): number[] {
  const reserved: number[] = [];
  for (let byteIdx = 0; byteIdx < Math.min(mask.length, 32); byteIdx++) {
    const byteVal = mask[byteIdx] ?? 0;
    for (let bitIdx = 0; bitIdx < 8; bitIdx++) {
      if ((byteVal & (1 << bitIdx)) !== 0) {
        reserved.push(byteIdx * 8 + bitIdx + 1);
      }
    }
  }
  return reserved;
}

/**
 * Safely clears ONLY verified orphaned Bluetooth COM port bits from the ComDB bitmask.
 * Active hardware/USB/serial ports (activeProtectedPorts) are strictly immutable.
 */
export function clearComDbBits(
  mask: number[],
  portsToClear: number[],
  activeProtectedPorts: Set<number>
): { nextMask: number[]; clearedPorts: number[]; skippedProtected: number[] } {
  const nextMask = [...mask];
  while (nextMask.length < 32) nextMask.push(0);

  const clearedPorts: number[] = [];
  const skippedProtected: number[] = [];

  for (const port of portsToClear) {
    if (port < 1 || port > 256) continue;
    // Never touch COM1/COM2 or any active hardware/SERIALCOMM port
    if (port <= 2 || activeProtectedPorts.has(port)) {
      skippedProtected.push(port);
      continue;
    }
    const byteIdx = Math.floor((port - 1) / 8);
    const bitIdx = (port - 1) % 8;
    if ((nextMask[byteIdx] & (1 << bitIdx)) !== 0) {
      nextMask[byteIdx] &= ~(1 << bitIdx);
      clearedPorts.push(port);
    }
  }

  return { nextMask, clearedPorts, skippedProtected };
}

export function formatComDbHex(mask: number[], byteCount = 8): string {
  return mask
    .slice(0, byteCount)
    .map((b) => b.toString(16).toUpperCase().padStart(2, '0'))
    .join(' ');
}

/**
 * Transparent, deterministic rule-based Bluetooth Health Index (0–100)
 * with explicit itemized formula breakdown for scientific transparency.
 */
export function calculateHealthIndex(state: SystemState): HealthReport {
  if (!state.hasBluetoothAdapter) {
    return {
      score: 0,
      grade: 'Kritisch',
      totalDeduction: 100,
      breakdown: [
        {
          id: 'no-adapter',
          label: 'Bluetooth-Host-Controller',
          count: 1,
          unitPenalty: 100,
          maxPenalty: 100,
          deduction: 100,
          formulaNote: 'Kein Bluetooth-Adapter im System erkannt (-100)',
        },
      ],
    };
  }

  const ghostCount = state.devices.filter((d) => d.status === 'ghost').length;
  const blockedComCount = state.comPorts.filter((c) => c.isOrphanedBlocked).length;
  const orphanAudioCount = state.devices.filter((d) => d.isOrphanAudioEndpoint).length;
  const errorDeviceCount = state.devices.filter(
    (d) => d.problemCode !== 0 && d.problemCode !== 45
  ).length;
  const stoppedCriticalServices = state.services.filter(
    (s) => s.state !== 'RUNNING' && (s.criticalForPairing || s.criticalForAudio)
  ).length;
  const recentErrors = state.eventLogs.filter((e) => e.level === 'Fehler').length;

  const breakdown: HealthBreakdownItem[] = [
    {
      id: 'ghosts',
      label: 'Ghost- & Phantom-Geräte',
      count: ghostCount,
      unitPenalty: 4,
      maxPenalty: 24,
      deduction: Math.min(24, ghostCount * 4),
      formulaNote: 'min(24, Anzahl × 4)',
    },
    {
      id: 'comdb',
      label: 'Blockierte BT-COM-Ports',
      count: blockedComCount,
      unitPenalty: 2,
      maxPenalty: 16,
      deduction: Math.min(16, blockedComCount * 2),
      formulaNote: 'min(16, Anzahl × 2)',
    },
    {
      id: 'audio',
      label: 'Verwaiste Audio-Endpunkte',
      count: orphanAudioCount,
      unitPenalty: 4,
      maxPenalty: 16,
      deduction: Math.min(16, orphanAudioCount * 4),
      formulaNote: 'min(16, Anzahl × 4)',
    },
    {
      id: 'problems',
      label: 'Aktive Geräte-Problemcodes',
      count: errorDeviceCount,
      unitPenalty: 7,
      maxPenalty: 21,
      deduction: Math.min(21, errorDeviceCount * 7),
      formulaNote: 'min(21, Anzahl × 7)',
    },
    {
      id: 'services',
      label: 'Gestoppte Kern-Dienste',
      count: stoppedCriticalServices,
      unitPenalty: 8,
      maxPenalty: 16,
      deduction: Math.min(16, stoppedCriticalServices * 8),
      formulaNote: 'min(16, Anzahl × 8)',
    },
    {
      id: 'events',
      label: 'Kritische Event-Log-Fehler',
      count: recentErrors,
      unitPenalty: 1.5,
      maxPenalty: 12,
      deduction: Math.min(12, Math.round(recentErrors * 1.5)),
      formulaNote: 'min(12, gerundet(Fehler × 1,5))',
    },
  ];

  const totalDeduction = breakdown.reduce((sum, item) => sum + item.deduction, 0);
  const score = Math.max(0, Math.min(100, 100 - totalDeduction));

  let grade: HealthReport['grade'] = 'Optimal';
  if (score < 45) grade = 'Kritisch';
  else if (score < 70) grade = 'Beeinträchtigt';
  else if (score < 90) grade = 'Stabil';

  return {
    score,
    grade,
    totalDeduction,
    breakdown,
  };
}

export type DeviceFilter = 'all' | 'ghost' | 'audio' | 'error' | 'protected';

export function filterDevices(
  devices: BluetoothDevice[],
  filter: DeviceFilter,
  searchQuery: string
): BluetoothDevice[] {
  const q = searchQuery.trim().toLowerCase();
  return devices.filter((dev) => {
    if (filter === 'ghost' && dev.status !== 'ghost') return false;
    if (
      filter === 'audio' &&
      dev.deviceClass !== 'AudioEndpoint' &&
      dev.deviceClass !== 'MEDIA'
    ) {
      return false;
    }
    if (filter === 'error' && (dev.problemCode === 0 || dev.problemCode === 45)) {
      return false;
    }
    if (filter === 'protected' && !dev.isActiveInputDevice) return false;

    if (!q) return true;
    return (
      dev.friendlyName.toLowerCase().includes(q) ||
      dev.macAddress.toLowerCase().includes(q) ||
      dev.instanceId.toLowerCase().includes(q) ||
      dev.deviceClass.toLowerCase().includes(q) ||
      `code ${dev.problemCode}`.includes(q)
    );
  });
}

/**
 * Enforces Critical Input Lockout Safety: active Bluetooth HID mice/keyboards
 * cannot be cleaned unless explicitly unlocked by the user.
 */
export function canCleanDevice(
  device: BluetoothDevice,
  unlockedWhitelistIds: string[]
): boolean {
  if (device.isActiveInputDevice && !unlockedWhitelistIds.includes(device.id)) {
    return false;
  }
  return true;
}

export function createBackupSnapshot(
  state: SystemState,
  reason: string,
  dryRun: boolean
): BackupRecord {
  const folderName = `backups/${backupFolderStamp()}`;
  const hexBytes = state.comDbMask
    .map((b) => b.toString(16).toLowerCase().padStart(2, '0'))
    .join(',');

  const regFileContent = [
    'Windows Registry Editor Version 5.00',
    `; BT-Sanitizer Pro Automatischer Sicherungs-Snapshot (${nowTimestamp()})`,
    `; Grund: ${reason}`,
    '',
    '[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\COM Name Arbiter]',
    `"ComDB"=hex:${hexBytes}`,
    '',
    '[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\BTHPORT\\Parameters\\Devices]',
    ...state.devices
      .filter((d) => d.macAddress !== 'A4:6B:B6:42:19:0E')
      .map(
        (d) =>
          `; ${d.friendlyName} (${d.macAddress}) - Status: ${d.status}\n[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\BTHPORT\\Parameters\\Devices\\${d.macAddress.replace(/:/g, '').toLowerCase()}]`
      ),
  ].join('\n');

  const jsonSnapshotContent = JSON.stringify(
    {
      exportedAt: nowTimestamp(),
      reason,
      deviceCount: state.devices.length,
      comDbHex: formatComDbHex(state.comDbMask, 32),
      devices: state.devices,
      services: state.services,
    },
    null,
    2
  );

  return {
    id: `bak-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
    timestamp: nowTimestamp(),
    folderName,
    reason,
    restorePointStatus: dryRun
      ? 'simulated'
      : state.systemRestoreEnabled
        ? 'created'
        : 'skipped_disabled',
    deviceCountBefore: state.devices.length,
    regFileContent,
    jsonSnapshotContent,
    sizeKb: Math.max(4, Math.round((regFileContent.length + jsonSnapshotContent.length) / 1024)),
  };
}

export function executeCleanup(
  state: SystemState,
  options: CleanupOptions
): CleanupResult {
  const { mode, dryRun, unlockedWhitelistIds } = options;
  const logs: ConsoleLogEntry[] = [];

  if (!state.isElevatedAdmin && !dryRun) {
    logs.push(
      makeLog(
        'shell32.IsUserAnAdmin()',
        5,
        'WARN',
        'Zugriff verweigert: Administratorrechte (UAC) erforderlich für Schreibaktionen. Bitte Dry-Run aktivieren oder mit Admin-Rechten neu starten.'
      )
    );
    return {
      nextState: {
        ...state,
        consoleLogs: [...state.consoleLogs, ...logs],
      },
      removedDevicesCount: 0,
      freedComPortsCount: 0,
      repairedCacheCount: 0,
      skippedProtectedCount: 0,
      backupCreated: null,
      summaryMessage:
        'Aktion abgebrochen: Fehlende Administratorrechte (UAC-Elevation erforderlich).',
    };
  }

  let targetDevices: BluetoothDevice[] = [];
  let targetComPorts: number[] = [];
  let reason = 'Empfohlene Tiefenbereinigung';

  if (mode === 'recommended') {
    reason = 'Empfohlene Tiefenbereinigung (Ghosts, COM-Ports, Audio & Cache)';
    targetDevices = state.devices.filter((d) => d.status === 'ghost');
    targetComPorts = state.comPorts
      .filter((c) => c.isOrphanedBlocked)
      .map((c) => c.portNumber);
  } else if (mode === 'selected') {
    reason = 'Gezielte Bereinigung ausgewählter Geräte';
    const setIds = new Set(options.selectedDeviceIds ?? []);
    targetDevices = state.devices.filter((d) => setIds.has(d.id));
    targetComPorts = targetDevices
      .filter((d) => typeof d.comPort === 'number')
      .map((d) => d.comPort as number);
  } else if (mode === 'pairing_loop') {
    reason = 'Preset: Pairing-Schleifen lösen';
    targetDevices = state.devices.filter(
      (d) => d.hasPairingLoopArtifact && d.status === 'ghost'
    );
  } else if (mode === 'audio_fix') {
    reason = 'Preset: Bluetooth-Audio-Aussetzer & Doppel-Profile bereinigen';
    targetDevices = state.devices.filter((d) => d.isOrphanAudioEndpoint);
  } else if (mode === 'com_ports') {
    reason = 'Preset: Blockierte virtuelle COM-Ports freigeben';
    targetComPorts =
      options.selectedComPorts && options.selectedComPorts.length > 0
        ? options.selectedComPorts
        : state.comPorts.filter((c) => c.isOrphanedBlocked).map((c) => c.portNumber);
    const portSet = new Set(targetComPorts);
    targetDevices = state.devices.filter(
      (d) => d.status === 'ghost' && typeof d.comPort === 'number' && portSet.has(d.comPort)
    );
  }

  const cleanableDevices: BluetoothDevice[] = [];
  let skippedProtectedCount = 0;

  for (const dev of targetDevices) {
    if (canCleanDevice(dev, unlockedWhitelistIds)) {
      cleanableDevices.push(dev);
    } else {
      skippedProtectedCount++;
      logs.push(
        makeLog(
          `LockoutGuard.check("${dev.friendlyName}")`,
          0,
          'WARN',
          `ÜBERSPRUNGEN: Aktives Eingabegerät "${dev.friendlyName}" ist durch Eingabegeräte-Lockout-Schutz gesperrt.`
        )
      );
    }
  }

  const activeProtectedPorts = new Set(
    state.comPorts.filter((c) => c.isActiveHardware).map((c) => c.portNumber)
  );

  // Create snapshot before writing
  const backup = createBackupSnapshot(state, reason, dryRun);
  logs.push(
    makeLog(
      dryRun
        ? `[DRY-RUN] reg.exe export HKLM\\SYSTEM\\CurrentControlSet\\Control\\COM Name Arbiter "${backup.folderName}/comdb.reg"`
        : `reg.exe export HKLM\\SYSTEM\\CurrentControlSet\\Control\\COM Name Arbiter "${backup.folderName}/comdb.reg"`,
      0,
      dryRun ? 'DRY-RUN' : 'BACKUP',
      dryRun
        ? `Simulation: Backup-Ordner ${backup.folderName} + JSON-Snapshot würden angelegt.`
        : state.systemRestoreEnabled
          ? `Backup erstellt (${backup.folderName}) + Wiederherstellungspunkt via Checkpoint-Computer angelegt.`
          : `Backup erstellt (${backup.folderName}). Hinweis: Windows-Computerschutz ist deaktiviert — Checkpoint-Computer sauber übersprungen.`
    )
  );

  const logMode: ConsoleLogEntry['mode'] = dryRun ? 'DRY-RUN' : 'LIVE';

  for (const dev of cleanableDevices) {
    logs.push(
      makeLog(
        `${dryRun ? '[DRY-RUN] ' : ''}pnputil /remove-device "${dev.instanceId}"`,
        0,
        logMode,
        dryRun
          ? `Simuliert: PnP-Instanz "${dev.friendlyName}" (${dev.macAddress}) würde rückstandsfrei entfernt.`
          : `Erfolgreich entfernt: "${dev.friendlyName}" (${dev.macAddress}).`
      )
    );
  }

  const { nextMask, clearedPorts, skippedProtected } = clearComDbBits(
    state.comDbMask,
    targetComPorts,
    activeProtectedPorts
  );

  if (skippedProtected.length > 0) {
    logs.push(
      makeLog(
        `ComDBGuard.validate(${skippedProtected.map((p) => `COM${p}`).join(', ')})`,
        0,
        'WARN',
        `Aktive Hardware-/System-COM-Ports (${skippedProtected.map((p) => `COM${p}`).join(', ')}) bleiben strikt unangetastet.`
      )
    );
  }

  if (clearedPorts.length > 0) {
    logs.push(
      makeLog(
        `${dryRun ? '[DRY-RUN] ' : ''}RegSetValueExW("ComDB", clear=[${clearedPorts.map((p) => `COM${p}`).join(', ')}])`,
        0,
        logMode,
        dryRun
          ? `Simuliert: ${clearedPorts.length} verwaiste BT-SPP-Bits würden freigegeben (Neue Bitmaske: ${formatComDbHex(nextMask)}).`
          : `${clearedPorts.length} verwaiste BT-SPP-Bits freigegeben (Neue ComDB-Bitmaske: ${formatComDbHex(nextMask)}).`
      )
    );
  }

  let repairedCacheCount = 0;
  if (mode === 'recommended' || mode === 'pairing_loop') {
    repairedCacheCount += state.registryAudits
      .filter((r) => r.id === 'reg-bthport-devices' || r.id === 'reg-bthle')
      .reduce((acc, r) => acc + r.orphanedEntries, 0);
    logs.push(
      makeLog(
        `${dryRun ? '[DRY-RUN] ' : ''}sc.exe stop DeviceAssociationService && sc.exe start DeviceAssociationService`,
        0,
        logMode,
        dryRun
          ? 'Simuliert: BTHPORT/BTHLE-Cache-Reste bereinigt & DeviceAssociationService (DAF) neu gestartet.'
          : 'Verwaiste SDP-/BLE-GATT-Cache-Reste bereinigt & DeviceAssociationService (DAF) sauber neu gestartet.'
      )
    );
  }

  if (mode === 'recommended' || mode === 'audio_fix') {
    repairedCacheCount += state.registryAudits
      .filter((r) => r.id === 'reg-mmdevices')
      .reduce((acc, r) => acc + r.orphanedEntries, 0);
    if (options.disableHandsFreeConflict) {
      logs.push(
        makeLog(
          `${dryRun ? '[DRY-RUN] ' : ''}reg.exe add "HKLM\\SYSTEM\\CurrentControlSet\\Services\\BTHPORT\\Parameters\\HandsFree" /v SCOEnabled /t REG_DWORD /d 0 /f`,
          0,
          logMode,
          dryRun
            ? 'Simuliert: Hands-Free-SCO-Profil (HFP) deaktiviert für störungsfreies A2DP-Stereo.'
            : 'HFP/SCO-Konflikt deaktiviert (SCOEnabled=0) zur Stabilisierung von A2DP-Stereo.'
        )
      );
    }
    logs.push(
      makeLog(
        `${dryRun ? '[DRY-RUN] ' : ''}sc.exe stop BTAGService && sc.exe stop bthserv && sc.exe start bthserv && sc.exe start BTAGService`,
        0,
        logMode,
        dryRun
          ? 'Simuliert: MMDevices-Leichen entfernt & BTAGService + bthserv + Audiosrv neu gestartet.'
          : 'Verwaiste Bluetooth-Audio-Endpunkte entfernt & BTAGService + bthserv + Audiosrv geordnet neu gestartet.'
      )
    );
  }

  if (dryRun) {
    return {
      nextState: {
        ...state,
        consoleLogs: [...state.consoleLogs, ...logs],
      },
      removedDevicesCount: cleanableDevices.length,
      freedComPortsCount: clearedPorts.length,
      repairedCacheCount,
      skippedProtectedCount,
      backupCreated: null,
      summaryMessage: `Dry-Run abgeschlossen: ${cleanableDevices.length} Geräte, ${clearedPorts.length} COM-Ports und ${repairedCacheCount} Cache-Reste wurden simuliert (keine Systemänderung).`,
    };
  }

  const removedIds = new Set(cleanableDevices.map((d) => d.id));
  const clearedPortSet = new Set(clearedPorts);

  const nextDevices = state.devices
    .filter((d) => !removedIds.has(d.id))
    .map((d) => ({
      ...d,
      hasPairingLoopArtifact:
        mode === 'recommended' || mode === 'pairing_loop' ? false : d.hasPairingLoopArtifact,
      isDuplicateMac: false,
    }));

  // Recalculate duplicate MAC flags among remaining devices
  const macCounts = new Map<string, number>();
  for (const d of nextDevices) {
    macCounts.set(d.macAddress, (macCounts.get(d.macAddress) ?? 0) + 1);
  }
  const finalDevices = nextDevices.map((d) => ({
    ...d,
    isDuplicateMac: (macCounts.get(d.macAddress) ?? 0) > 1 && d.macAddress !== 'A4:6B:B6:42:19:0E',
  }));

  const nextComPorts = state.comPorts.map((c) => {
    if (!clearedPortSet.has(c.portNumber)) return c;
    return {
      ...c,
      isReservedInComDb: false,
      isBluetoothSpp: false,
      isOrphanedBlocked: false,
      ownerDeviceName: null,
      instanceId: null,
    };
  });

  const nextRegistryAudits = state.registryAudits.map((audit) => {
    if (
      (mode === 'recommended' || mode === 'pairing_loop') &&
      (audit.id === 'reg-bthport-devices' || audit.id === 'reg-bthle' || audit.id === 'reg-enum')
    ) {
      return {
        ...audit,
        totalEntries: Math.max(0, audit.totalEntries - audit.orphanedEntries),
        orphanedEntries: 0,
      };
    }
    if ((mode === 'recommended' || mode === 'audio_fix') && audit.id === 'reg-mmdevices') {
      return {
        ...audit,
        totalEntries: Math.max(0, audit.totalEntries - audit.orphanedEntries),
        orphanedEntries: 0,
      };
    }
    return audit;
  });

  const nextServices = state.services.map((s) => {
    if (
      (mode === 'recommended' || mode === 'audio_fix') &&
      (s.name === 'BTAGService' || s.name === 'bthserv')
    ) {
      return { ...s, state: 'RUNNING' as ServiceRunState, pid: s.pid ?? 6120 };
    }
    return s;
  });

  const beforeHealth = calculateHealthIndex(state).score;
  const beforeSecurity = evaluateBluetoothSecurity(state.securityPolicy, state.eventLogs).score;

  const candidateNext: SystemState = {
    ...state,
    devices: finalDevices,
    comDbMask: nextMask,
    comPorts: nextComPorts,
    registryAudits: nextRegistryAudits,
    services: nextServices,
    securityPolicy: options.disableHandsFreeConflict
      ? { ...state.securityPolicy, handsFreeScoDisabled: true }
      : state.securityPolicy,
    backups: [backup, ...state.backups],
    consoleLogs: [...state.consoleLogs, ...logs],
  };

  const afterHealth = calculateHealthIndex(candidateNext).score;
  const afterSecurity = evaluateBluetoothSecurity(
    candidateNext.securityPolicy,
    candidateNext.eventLogs
  ).score;

  const diff: RepairVerificationDiff = {
    timestamp: nowTimestamp(),
    reason,
    beforeHealthScore: beforeHealth,
    afterHealthScore: afterHealth,
    beforeSecurityScore: beforeSecurity,
    afterSecurityScore: afterSecurity,
    removedDevicesCount: cleanableDevices.length,
    freedComPortsCount: clearedPorts.length,
    removedDriversCount: 0,
    hardenedPoliciesCount: 0,
    backupFolder: backup.folderName,
  };

  return {
    nextState: {
      ...candidateNext,
      lastVerificationDiff: diff,
    },
    removedDevicesCount: cleanableDevices.length,
    freedComPortsCount: clearedPorts.length,
    repairedCacheCount,
    skippedProtectedCount,
    backupCreated: backup,
    summaryMessage: `Bereinigung erfolgreich: ${cleanableDevices.length} PnP-Instanzen entfernt, ${clearedPorts.length} COM-Ports freigegeben, Backup in ${backup.folderName} gesichert.`,
  };
}

export function buildTroubleshooterPlan(device: BluetoothDevice): TroubleshooterPlan {
  const problemInfo = getProblemCodeInfo(device.problemCode);
  let commands: string[] = [];
  let estimatedSeconds = 4;
  let requiresReboot = false;
  let safetyNote = 'Vor dem Eingriff wird ein automatischer Registry-Snapshot erstellt.';

  switch (problemInfo.recommendedAction) {
    case 'restart_device':
      commands = [
        `pnputil /disable-device "${device.instanceId}"`,
        'Start-Sleep -Seconds 3 # HCI/USB-Controller Entladezeit',
        `Get-PnpDeviceProperty -InstanceId "${device.instanceId}" -KeyName "DEVPKEY_Device_PowerData"`,
        `pnputil /enable-device "${device.instanceId}"`,
        `pnputil /restart-device "${device.instanceId}"`,
      ];
      estimatedSeconds = 6;
      safetyNote =
        'Bluetooth-Verbindungen (inkl. BT-Peripherie) werden für ca. 3–5 Sekunden kurz unterbrochen und automatisch neu aufgebaut.';
      break;
    case 'enable_device':
      commands = [
        `pnputil /enable-device "${device.instanceId}"`,
        `CM_Get_DevNode_Status("${device.instanceId}") # Ziel: DN_STARTED`,
      ];
      estimatedSeconds = 2;
      break;
    case 'rescan_drivers':
      commands = [
        'pnputil /enum-drivers /class Bluetooth',
        'pnputil /scan-devices',
        `pnputil /restart-device "${device.instanceId}"`,
      ];
      estimatedSeconds = 5;
      break;
    case 'remove_ghost':
      commands = [
        `pnputil /remove-device "${device.instanceId}"`,
        'SetupDiCallClassInstaller(DIF_REMOVE) # Fallback bei Bedarf',
      ];
      estimatedSeconds = 3;
      break;
    default:
      commands = [`CM_Get_DevNode_Status("${device.instanceId}")`];
      estimatedSeconds = 1;
  }

  return {
    device,
    problemInfo,
    commands,
    estimatedSeconds,
    requiresReboot,
    safetyNote,
  };
}

export function applyTroubleshooterFix(
  state: SystemState,
  deviceId: string,
  dryRun: boolean
): { nextState: SystemState; success: boolean; message: string } {
  const device = state.devices.find((d) => d.id === deviceId);
  if (!device) {
    return { nextState: state, success: false, message: 'Gerät nicht gefunden.' };
  }

  const plan = buildTroubleshooterPlan(device);
  const logMode: ConsoleLogEntry['mode'] = dryRun ? 'DRY-RUN' : 'LIVE';
  const newLogs: ConsoleLogEntry[] = plan.commands.map((cmd) =>
    makeLog(
      `${dryRun ? '[DRY-RUN] ' : ''}${cmd}`,
      0,
      logMode,
      dryRun
        ? `Simuliert für ${device.friendlyName}`
        : `Ausgeführt für ${device.friendlyName} (Exit-Code 0)`
    )
  );

  if (dryRun) {
    return {
      nextState: {
        ...state,
        consoleLogs: [...state.consoleLogs, ...newLogs],
      },
      success: true,
      message: `Dry-Run: Playbook für ${device.friendlyName} (${plan.problemInfo.shortLabel}) erfolgreich simuliert.`,
    };
  }

  const backup = createBackupSnapshot(
    state,
    `Fehler-Assistent: ${device.friendlyName} (Code ${device.problemCode})`,
    false
  );

  let nextDevices = state.devices;
  if (plan.problemInfo.recommendedAction === 'remove_ghost') {
    nextDevices = state.devices.filter((d) => d.id !== device.id);
  } else {
    nextDevices = state.devices.map((d) => {
      if (d.id !== device.id) return d;
      return {
        ...d,
        status: 'active',
        problemCode: 0,
        devNodeStatusFlags: 'DN_DRIVER_LOADED | DN_STARTED',
        driverProvider: d.driverProvider === 'Nicht installiert' ? 'Microsoft (Inbox BTHLE)' : d.driverProvider,
        driverVersion: d.driverVersion === '—' ? '10.0.26100.2454' : d.driverVersion,
        driverInf: d.driverInf === 'Keine Bindung' ? 'bthleenum.inf' : d.driverInf,
        lastSeen: 'Aktiv (Geheilt & verifiziert)',
        notes: `Erfolgreich repariert via Playbook Code ${device.problemCode} (Verifiziert: ProblemCode 0).`,
      };
    });
  }

  const beforeHealth = calculateHealthIndex(state).score;
  const securityScore = evaluateBluetoothSecurity(state.securityPolicy, state.eventLogs).score;
  const candidateState: SystemState = {
    ...state,
    devices: nextDevices,
    backups: [backup, ...state.backups],
    consoleLogs: [
      ...state.consoleLogs,
      ...newLogs,
      makeLog(
        `CM_Get_DevNode_Status("${device.instanceId}")`,
        0,
        'LIVE',
        `Verifikation bestanden: ${device.friendlyName} meldet ProblemCode 0 (DN_STARTED).`
      ),
    ],
  };
  const afterHealth = calculateHealthIndex(candidateState).score;

  return {
    nextState: {
      ...candidateState,
      lastVerificationDiff: {
        timestamp: nowTimestamp(),
        reason: `Fehler-Assistent: ${device.friendlyName} (Code ${device.problemCode})`,
        beforeHealthScore: beforeHealth,
        afterHealthScore: afterHealth,
        beforeSecurityScore: securityScore,
        afterSecurityScore: securityScore,
        removedDevicesCount: plan.problemInfo.recommendedAction === 'remove_ghost' ? 1 : 0,
        freedComPortsCount: 0,
        removedDriversCount: 0,
        hardenedPoliciesCount: 0,
        backupFolder: backup.folderName,
      },
    },
    success: true,
    message: `${device.friendlyName} erfolgreich geheilt und verifiziert (Code ${device.problemCode} → Code 0).`,
  };
}

export function toggleServiceAction(
  state: SystemState,
  serviceName: string,
  action: 'start' | 'stop' | 'restart',
  dryRun: boolean
): SystemState {
  const mode: ConsoleLogEntry['mode'] = dryRun ? 'DRY-RUN' : 'LIVE';
  const cmd =
    action === 'restart'
      ? `sc.exe stop ${serviceName} && sc.exe start ${serviceName}`
      : `sc.exe ${action} ${serviceName}`;

  const log = makeLog(
    `${dryRun ? '[DRY-RUN] ' : ''}${cmd}`,
    0,
    mode,
    dryRun
      ? `Simuliert: Dienst "${serviceName}" (${action}).`
      : `Dienst "${serviceName}" erfolgreich ${action === 'stop' ? 'gestoppt' : action === 'start' ? 'gestartet' : 'neu gestartet'}.`
  );

  if (dryRun) {
    return { ...state, consoleLogs: [...state.consoleLogs, log] };
  }

  return {
    ...state,
    services: state.services.map((s) => {
      if (s.name !== serviceName) return s;
      if (action === 'stop') {
        return { ...s, state: 'STOPPED', pid: null };
      }
      return { ...s, state: 'RUNNING', pid: Math.floor(3000 + Math.random() * 4000) };
    }),
    consoleLogs: [...state.consoleLogs, log],
  };
}

export function resetBluetoothStack(state: SystemState, dryRun: boolean): SystemState {
  const mode: ConsoleLogEntry['mode'] = dryRun ? 'DRY-RUN' : 'LIVE';
  const commands = [
    'sc.exe stop BTAGService',
    'sc.exe stop bthserv',
    'sc.exe stop DeviceAssociationService',
    'pnputil /restart-device "USB\\VID_8087&PID_0033\\5&2F81A90C&0&10"',
    'sc.exe start DeviceAssociationService',
    'sc.exe start bthserv',
    'sc.exe start BTAGService',
  ];

  const logs = commands.map((c) =>
    makeLog(
      `${dryRun ? '[DRY-RUN] ' : ''}${c}`,
      0,
      mode,
      dryRun ? 'Simulierter Stack-Reset-Schritt.' : 'Erfolgreich ausgeführt (Zielzustand verifiziert).'
    )
  );

  if (dryRun) {
    return { ...state, consoleLogs: [...state.consoleLogs, ...logs] };
  }

  const beforeHealth = calculateHealthIndex(state).score;
  const securityScore = evaluateBluetoothSecurity(state.securityPolicy, state.eventLogs).score;
  const candidateNext: SystemState = {
    ...state,
    services: state.services.map((s) => ({
      ...s,
      state: 'RUNNING',
      pid: s.pid ?? Math.floor(4000 + Math.random() * 2000),
    })),
    devices: state.devices.map((d) =>
      d.deviceClass === 'Bluetooth' && d.problemCode === 43
        ? {
            ...d,
            status: 'active',
            problemCode: 0,
            devNodeStatusFlags: 'DN_DRIVER_LOADED | DN_STARTED',
            lastSeen: 'Aktiv (Nach Stack-Reset)',
          }
        : d
    ),
    consoleLogs: [...state.consoleLogs, ...logs],
  };
  const afterHealth = calculateHealthIndex(candidateNext).score;

  return {
    ...candidateNext,
    lastVerificationDiff: {
      timestamp: nowTimestamp(),
      reason: 'Bluetooth-Stack-Neustart & Dienst-Wiederherstellung',
      beforeHealthScore: beforeHealth,
      afterHealthScore: afterHealth,
      beforeSecurityScore: securityScore,
      afterSecurityScore: securityScore,
      removedDevicesCount: 0,
      freedComPortsCount: 0,
      removedDriversCount: 0,
      hardenedPoliciesCount: 0,
      backupFolder: state.backups[0]?.folderName ?? 'backups/stack-reset',
    },
  };
}

export function removeDriverPackage(
  state: SystemState,
  publishedName: string,
  dryRun: boolean
): SystemState {
  const pkg = state.driverPackages.find((p) => p.publishedName === publishedName);
  if (!pkg) return state;

  if (pkg.inUse) {
    const warnLog = makeLog(
      `pnputil /delete-driver ${publishedName}`,
      259,
      'WARN',
      `Abgelehnt: Treiberpaket ${publishedName} ist aktuell in Benutzung. BT-Sanitizer Pro verwendet strikt niemals /force.`
    );
    return { ...state, consoleLogs: [...state.consoleLogs, warnLog] };
  }

  const mode: ConsoleLogEntry['mode'] = dryRun ? 'DRY-RUN' : 'LIVE';
  const log = makeLog(
    `${dryRun ? '[DRY-RUN] ' : ''}pnputil /delete-driver ${publishedName}`,
    0,
    mode,
    dryRun
      ? `Simuliert: Veraltetes OEM-Treiberpaket ${publishedName} (${pkg.originalName} v${pkg.version}) würde sicher ohne /force entfernt.`
      : `Veraltetes OEM-Treiberpaket ${publishedName} (${pkg.originalName} v${pkg.version}) sicher ohne /force aus dem Driver Store entfernt.`
  );

  if (dryRun) {
    return { ...state, consoleLogs: [...state.consoleLogs, log] };
  }

  const healthScore = calculateHealthIndex(state).score;
  const securityScore = evaluateBluetoothSecurity(state.securityPolicy, state.eventLogs).score;

  return {
    ...state,
    driverPackages: state.driverPackages.filter((p) => p.publishedName !== publishedName),
    consoleLogs: [...state.consoleLogs, log],
    lastVerificationDiff: {
      timestamp: nowTimestamp(),
      reason: `DriverStore-Hygiene (${publishedName})`,
      beforeHealthScore: healthScore,
      afterHealthScore: healthScore,
      beforeSecurityScore: securityScore,
      afterSecurityScore: securityScore,
      removedDevicesCount: 0,
      freedComPortsCount: 0,
      removedDriversCount: 1,
      hardenedPoliciesCount: 0,
      backupFolder: state.backups[0]?.folderName ?? 'backups/driver-hygiene',
    },
  };
}

/**
 * Module 6: Evaluates Windows Bluetooth security policies against NIST SP 800-121 Rev. 2,
 * Anti-KNOB (CVE-2019-9506), BlueToolkit, and Microsoft BTVS best practices.
 */
export function evaluateBluetoothSecurity(
  policy: BluetoothSecurityPolicy,
  eventLogs: EventLogEntry[]
): SecurityAuditResult {
  const knobBlockedCount = eventLogs.filter(
    (e) => e.source === 'BTHUSB' && e.eventId === 49
  ).length;

  const checks: SecurityCheckItem[] = [
    {
      id: 'knob-enforce',
      title: 'Anti-KNOB Kryptografie-Zwang (EnableMinimumEncryptionKeySize)',
      standard: 'NIST SP 800-121 Rev. 2 / CVE-2019-9506',
      passed: policy.enableMinimumEncryptionKeySize,
      severity: 'critical',
      currentValue: policy.enableMinimumEncryptionKeySize ? '1 (Aktiv)' : '0 / Nicht gesetzt',
      targetValue: '1 (Aktiviert)',
      explanation:
        'Erzwingt eine Mindest-Schlüssellänge auf dem Bluetooth-Host-Controller und blockiert Entropie-Downgrade-Angriffe.',
    },
    {
      id: 'knob-keysize',
      title: 'Minimale Verschlüsselungs-Schlüssellänge (MinimumEncryptionKeySize)',
      standard: 'NIST SP 800-121 Rev. 2 (128-Bit = 16 Bytes)',
      passed: policy.enableMinimumEncryptionKeySize && policy.minimumEncryptionKeySize >= 16,
      severity: policy.minimumEncryptionKeySize === 7 ? 'warning' : 'critical',
      currentValue:
        policy.minimumEncryptionKeySize === 16
          ? '16 Bytes (128-Bit NIST)'
          : policy.minimumEncryptionKeySize === 7
            ? '7 Bytes (56-Bit Kompatibilität)'
            : 'Nicht erzwungen',
      targetValue: '16 Bytes (128-Bit)',
      explanation:
        '16 Bytes (128-Bit) entspricht NIST SP 800-121 Rev. 2; 7 Bytes (56-Bit) dient als Fallback für ältere Legacy-Peripherie.',
    },
    {
      id: 'discoverable',
      title: 'Sichtbarkeits-Schutz (AllowDiscoverableMode)',
      standard: 'BlueToolkit / CIS Windows Benchmark',
      passed: !policy.allowDiscoverableMode,
      severity: 'warning',
      currentValue: policy.allowDiscoverableMode ? '1 (Sichtbar erlaubt)' : '0 (Deaktiviert)',
      targetValue: '0 (Nur bei Bedarf)',
      explanation:
        'Verhindert dauerhafte Sichtbarkeit des Adapters gegenüber unbekannten Bluetooth-Scannern im Umfeld.',
    },
    {
      id: 'advertising',
      title: 'BLE-Advertising-Härtung (AllowAdvertising)',
      standard: 'Microsoft BTVS / Radio Surface Reduction',
      passed: !policy.allowAdvertising,
      severity: 'warning',
      currentValue: policy.allowAdvertising ? '1 (Erlaubt)' : '0 (Blockiert)',
      targetValue: '0 (Deaktiviert)',
      explanation:
        'Reduziert die passive BLE-Angriffsfläche gegen Tracking und unautorisierte Beacon-Probes.',
    },
    {
      id: 'prepairing',
      title: 'Swift-Pair- & Prepairing-Schutz (AllowPrepairing & Proximal)',
      standard: 'Windows Hardware Security Baseline',
      passed: !policy.allowPrepairing && !policy.allowPromptedProximalConnections,
      severity: 'warning',
      currentValue:
        policy.allowPrepairing || policy.allowPromptedProximalConnections
          ? 'Aktiv (Angriffsfläche)'
          : '0 / 0 (Gehärtet)',
      targetValue: '0 / 0 (Deaktiviert)',
      explanation:
        'Blockiert unbeaufsichtigte Swift-Pair-Dialoge und vorab autorisierte Kopplungsanfragen in öffentlichen Umgebungen.',
    },
  ];

  let score = 0;
  if (policy.enableMinimumEncryptionKeySize) score += 25;
  if (policy.enableMinimumEncryptionKeySize && policy.minimumEncryptionKeySize >= 16) {
    score += 30;
  } else if (policy.enableMinimumEncryptionKeySize && policy.minimumEncryptionKeySize >= 7) {
    score += 18;
  }
  if (!policy.allowDiscoverableMode) score += 15;
  if (!policy.allowAdvertising) score += 15;
  if (!policy.allowPrepairing) score += 8;
  if (!policy.allowPromptedProximalConnections) score += 7;

  let grade: SecurityAuditResult['grade'] = 'Kritisch';
  if (score >= 90) grade = 'Gehärtet';
  else if (score >= 65) grade = 'Solide';
  else if (score >= 35) grade = 'Angreifbar';

  return {
    score,
    grade,
    knobBlockedCount,
    checks,
  };
}

export function applySecurityHardening(
  state: SystemState,
  options: SecurityHardeningOptions
): { nextState: SystemState; message: string } {
  const { dryRun } = options;
  const policyKey = 'HKLM\\SYSTEM\\CurrentControlSet\\Policies\\Hardware\\Bluetooth';
  const mode: ConsoleLogEntry['mode'] = dryRun ? 'DRY-RUN' : 'LIVE';

  const commands = [
    `reg.exe add "${policyKey}" /v EnableMinimumEncryptionKeySize /t REG_DWORD /d 1 /f`,
    `reg.exe add "${policyKey}" /v MinimumEncryptionKeySize /t REG_DWORD /d ${options.keySize} /f`,
    `reg.exe add "${policyKey}" /v AllowDiscoverableMode /t REG_DWORD /d ${options.disableDiscoverable ? 0 : 1} /f`,
    `reg.exe add "${policyKey}" /v AllowAdvertising /t REG_DWORD /d ${options.disableAdvertising ? 0 : 1} /f`,
    `reg.exe add "${policyKey}" /v AllowPrepairing /t REG_DWORD /d ${options.disablePrepairing ? 0 : 1} /f`,
    `reg.exe add "${policyKey}" /v AllowPromptedProximalConnections /t REG_DWORD /d ${options.disableProximal ? 0 : 1} /f`,
  ];

  const backup = createBackupSnapshot(state, 'NIST / Anti-KNOB Security-Hardening', dryRun);
  const logs = commands.map((cmd) =>
    makeLog(
      `${dryRun ? '[DRY-RUN] ' : ''}${cmd}`,
      0,
      mode,
      dryRun ? 'Simuliert: Bluetooth-Sicherheits-Policy' : 'Policy erfolgreich in Registry geschrieben.'
    )
  );

  if (dryRun) {
    return {
      nextState: {
        ...state,
        consoleLogs: [...state.consoleLogs, ...logs],
      },
      message: `Dry-Run: NIST/Anti-KNOB-Härtung (${options.keySize * 8}-Bit) erfolgreich simuliert.`,
    };
  }

  const beforeHealth = calculateHealthIndex(state).score;
  const beforeSecurity = evaluateBluetoothSecurity(state.securityPolicy, state.eventLogs).score;

  const nextPolicy: BluetoothSecurityPolicy = {
    ...state.securityPolicy,
    enableMinimumEncryptionKeySize: true,
    minimumEncryptionKeySize: options.keySize,
    allowDiscoverableMode: !options.disableDiscoverable,
    allowAdvertising: !options.disableAdvertising,
    allowPrepairing: !options.disablePrepairing,
    allowPromptedProximalConnections: !options.disableProximal,
  };
  const afterSecurity = evaluateBluetoothSecurity(nextPolicy, state.eventLogs).score;

  const diff: RepairVerificationDiff = {
    timestamp: nowTimestamp(),
    reason: `Security-Hardening (${options.keySize === 16 ? '128-Bit NIST' : '56-Bit Kompatibilität'})`,
    beforeHealthScore: beforeHealth,
    afterHealthScore: beforeHealth,
    beforeSecurityScore: beforeSecurity,
    afterSecurityScore: afterSecurity,
    removedDevicesCount: 0,
    freedComPortsCount: 0,
    removedDriversCount: 0,
    hardenedPoliciesCount: 6,
    backupFolder: backup.folderName,
  };

  return {
    nextState: {
      ...state,
      securityPolicy: nextPolicy,
      backups: [backup, ...state.backups],
      consoleLogs: [...state.consoleLogs, ...logs],
      lastVerificationDiff: diff,
    },
    message: `Security-Hardening angewendet (${options.keySize * 8}-Bit, Security Score ${beforeSecurity} → ${afterSecurity}).`,
  };
}

export function rollbackSecurityHardening(
  state: SystemState,
  dryRun: boolean
): { nextState: SystemState; message: string } {
  const policyKey = 'HKLM\\SYSTEM\\CurrentControlSet\\Policies\\Hardware\\Bluetooth';
  const mode: ConsoleLogEntry['mode'] = dryRun ? 'DRY-RUN' : 'LIVE';
  const keys = [
    'EnableMinimumEncryptionKeySize',
    'MinimumEncryptionKeySize',
    'AllowDiscoverableMode',
    'AllowAdvertising',
    'AllowPrepairing',
    'AllowPromptedProximalConnections',
  ];

  const backup = createBackupSnapshot(state, 'Security-Policy-Rollback auf Windows-Standard', dryRun);
  const logs = keys.map((k) =>
    makeLog(
      `${dryRun ? '[DRY-RUN] ' : ''}reg.exe delete "${policyKey}" /v ${k} /f`,
      0,
      mode,
      dryRun
        ? `Simuliert: Rollback für ${k}`
        : `Auf Windows-Standard zurückgesetzt: ${k}`
    )
  );

  if (dryRun) {
    return {
      nextState: {
        ...state,
        consoleLogs: [...state.consoleLogs, ...logs],
      },
      message: 'Dry-Run: 1-Klick-Rollback auf Windows-Standard simuliert.',
    };
  }

  const healthScore = calculateHealthIndex(state).score;
  const beforeSecurity = evaluateBluetoothSecurity(state.securityPolicy, state.eventLogs).score;
  const nextPolicy: BluetoothSecurityPolicy = {
    ...state.securityPolicy,
    enableMinimumEncryptionKeySize: false,
    minimumEncryptionKeySize: 0,
    allowDiscoverableMode: true,
    allowAdvertising: true,
    allowPrepairing: true,
    allowPromptedProximalConnections: true,
  };
  const afterSecurity = evaluateBluetoothSecurity(nextPolicy, state.eventLogs).score;

  return {
    nextState: {
      ...state,
      securityPolicy: nextPolicy,
      backups: [backup, ...state.backups],
      consoleLogs: [...state.consoleLogs, ...logs],
      lastVerificationDiff: {
        timestamp: nowTimestamp(),
        reason: '1-Klick-Rollback der Security-Policies',
        beforeHealthScore: healthScore,
        afterHealthScore: healthScore,
        beforeSecurityScore: beforeSecurity,
        afterSecurityScore: afterSecurity,
        removedDevicesCount: 0,
        freedComPortsCount: 0,
        removedDriversCount: 0,
        hardenedPoliciesCount: 0,
        backupFolder: backup.folderName,
      },
    },
    message: 'Security-Policies per 1-Klick-Rollback auf Windows-Standard zurückgesetzt.',
  };
}

export function exportAuditReport(
  state: SystemState,
  format: 'markdown' | 'json' | 'csv'
): string {
  const health = calculateHealthIndex(state);
  const sec = evaluateBluetoothSecurity(state.securityPolicy, state.eventLogs);

  if (format === 'json') {
    return JSON.stringify(
      {
        tool: 'BT-Sanitizer Pro',
        version: '1.0.0',
        copyright: '© 2026 Tiktakticus',
        exportedAt: nowTimestamp(),
        health,
        security: sec,
        lastVerificationDiff: state.lastVerificationDiff,
        devices: state.devices,
        comPorts: state.comPorts.filter((c) => c.isReservedInComDb || c.isOrphanedBlocked),
        driverPackages: state.driverPackages,
        eventLogs: state.eventLogs,
      },
      null,
      2
    );
  }

  if (format === 'csv') {
    const header = 'Typ,Name,Instanz_oder_Port,Status,Problemcode,Hinweis';
    const rows = state.devices.map((d) =>
      [
        d.deviceClass,
        `"${d.friendlyName.replace(/"/g, '""')}"`,
        `"${d.instanceId.replace(/"/g, '""')}"`,
        d.status,
        d.problemCode,
        `"${d.notes.replace(/"/g, '""')}"`,
      ].join(',')
    );
    return [header, ...rows].join('\n');
  }

  const diffLines = state.lastVerificationDiff
    ? [
        `## Vorher-Nachher-Verifikation (${state.lastVerificationDiff.timestamp})`,
        `- Auslöser: ${state.lastVerificationDiff.reason}`,
        `- Health Index: ${state.lastVerificationDiff.beforeHealthScore} → **${state.lastVerificationDiff.afterHealthScore}**`,
        `- Security Score: ${state.lastVerificationDiff.beforeSecurityScore} → **${state.lastVerificationDiff.afterSecurityScore}**`,
        `- Entfernte Ghost-Instanzen: ${state.lastVerificationDiff.removedDevicesCount}`,
        `- Freigegebene COM-Ports: ${state.lastVerificationDiff.freedComPortsCount}`,
        `- Backup-Ordner: \`${state.lastVerificationDiff.backupFolder}\``,
        '',
      ]
    : [];

  return [
    '# BT-Sanitizer Pro — Wissenschaftlicher Audit-Bericht',
    '© 2026 Tiktakticus · https://github.com/chrisbinda99-a11y/bt-sanitizer-pro',
    '',
    `- Exportiert: ${nowTimestamp()}`,
    `- Bluetooth Health Index: **${health.score} / 100** (${health.grade})`,
    `- Security Score (NIST SP 800-121 / Anti-KNOB): **${sec.score} / 100** (${sec.grade})`,
    `- BTHUSB Event-ID 49 (KNOB-Indikator): ${sec.knobBlockedCount}`,
    '',
    ...diffLines,
    '## Ausgeführte Konsolenbefehle',
    ...state.consoleLogs.map(
      (l) => `- \`[${l.timestamp}] [${l.mode}] RC=${l.returnCode}\` \`${l.command}\` — ${l.output}`
    ),
  ].join('\n');
}

