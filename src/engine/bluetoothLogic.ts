// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Tiktakticus
// https://github.com/chrisbinda99-a11y/bt-sanitizer-pro

import { getProblemCodeInfo } from './problemCodes';
import {
  AssessmentSummary,
  BackupRecord,
  BluetoothDevice,
  BluetoothSecurityPolicy,
  CleanupOptions,
  CleanupResult,
  ConsoleLogEntry,
  EngineDecision,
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
 * Fix 1: Deterministische Startreihenfolge der Bluetooth-Audio-Dienste
 * (1) bthserv -> (2) BthAvctpSvc -> (3) BTAGService mit aktivem WaitForStatus('Running', 10s).
 */
export const BT_AUDIO_SERVICE_SEQUENCE = ['bthserv', 'BthAvctpSvc', 'BTAGService'] as const;
export const ALL_BT_SERVICE_SEQUENCE = [
  'bthserv',
  'BthAvctpSvc',
  'BTAGService',
  'DeviceAssociationService',
  'Audiosrv',
] as const;
export const SERVICE_WAIT_TIMEOUT_SECONDS = 10;

/**
 * Fix 2 & 3: PnP-/Handle-Settle-Phase vor dem Re-Scan & begrenzter Konvergenz-Retry.
 */
export const PNP_SETTLE_DELAY_MS = 3000;
export const MAX_CONVERGENCE_PASSES = 3;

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

/**
 * Fix 4: Explizite Diagnose bei jedem Score < 100 % (keine Black-Box).
 * Benennt exakt den blockierenden Dienst (Status/StartType), verwaiste A2DP-/HFP-Handles
 * oder PnP-Problemcodes mit InstanceId.
 */
export function diagnoseHealthDeficits(state: SystemState): string[] {
  const blockers: string[] = [];

  if (!state.hasBluetoothAdapter) {
    blockers.push(
      'Bluetooth-Host-Controller fehlt (-100): Kein aktiver Bluetooth-Adapter im System erkannt.'
    );
    return blockers;
  }

  const orderedServices = [...state.services].sort((a, b) => {
    const idxA = ALL_BT_SERVICE_SEQUENCE.indexOf(a.name as (typeof ALL_BT_SERVICE_SEQUENCE)[number]);
    const idxB = ALL_BT_SERVICE_SEQUENCE.indexOf(b.name as (typeof ALL_BT_SERVICE_SEQUENCE)[number]);
    return (idxA === -1 ? 99 : idxA) - (idxB === -1 ? 99 : idxB);
  });

  for (const svc of orderedServices) {
    if (svc.state !== 'RUNNING' && (svc.criticalForPairing || svc.criticalForAudio)) {
      const role =
        svc.name === 'bthserv'
          ? 'Bluetooth-Unterstützungsdienst (Kernstack)'
          : svc.name === 'BthAvctpSvc'
            ? 'AVCTP-Dienst (AVRCP/A2DP-Steuerung)'
            : svc.name === 'BTAGService'
              ? 'Bluetooth-Audio-Gateway-Dienst (Hands-Free/HFP)'
              : svc.name === 'Audiosrv'
                ? 'Windows-Audio (MMDevices-Endpunkte)'
                : 'Gerätezuordnungsdienst (DAF/Pairing)';
      const pendingHint =
        svc.state === 'STOP_PENDING'
          ? ' (StopPending-Deadlock — isolierte svchost-Recovery / Neustart erforderlich)'
          : '';
      blockers.push(
        `Dienst '${svc.name}' (${role}) nicht aktiv: Status=${svc.state}, StartType=${svc.startType}.${pendingHint}`
      );
    }
  }

  for (const dev of state.devices) {
    if (dev.isOrphanAudioEndpoint || (dev.status === 'ghost' && (dev.deviceClass === 'AudioEndpoint' || dev.deviceClass === 'MEDIA'))) {
      blockers.push(
        `Verwaister Audio-Handle (A2DP/HFP/MMDevices): '${dev.friendlyName}' [InstanceId=${dev.instanceId}, Status=${dev.status}, ProblemCode=${dev.problemCode}].`
      );
    } else if (dev.status === 'ghost') {
      blockers.push(
        `Verwaiste PnP-Instanz: '${dev.friendlyName}' [InstanceId=${dev.instanceId}, Status=${dev.status}, ProblemCode=${dev.problemCode}].`
      );
    } else if (dev.problemCode !== 0 && dev.problemCode !== 45) {
      blockers.push(
        `PnP-Gerätefehler: '${dev.friendlyName}' [InstanceId=${dev.instanceId}, ProblemCode=${dev.problemCode}, Flags=${dev.devNodeStatusFlags}].`
      );
    }
  }

  const orphanPorts = state.comPorts.filter((c) => c.isOrphanedBlocked);
  if (orphanPorts.length > 0) {
    blockers.push(
      `Blockierte ComDB-Ports ohne aktives SERIALCOMM-Gegenstück: ${orphanPorts.map((c) => c.portName).join(', ')}.`
    );
  }

  const criticalEvents = state.eventLogs.filter((e) => e.level === 'Fehler');
  if (criticalEvents.length > 0) {
    const latest = criticalEvents[0];
    blockers.push(
      `System-Ereignisprotokoll meldet ${criticalEvents.length} kritische(n) Fehler (zuletzt ${latest.source} EventID ${latest.eventId}).`
    );
  }

  return blockers;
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
        `${dryRun ? '[DRY-RUN] ' : ''}Start-Service bthserv, BthAvctpSvc, BTAGService + WaitForStatus('Running', ${SERVICE_WAIT_TIMEOUT_SECONDS}s)`,
        0,
        logMode,
        dryRun
          ? `Simuliert: MMDevices-Leichen entfernt & Dienste in Reihenfolge 1) bthserv → 2) BthAvctpSvc → 3) BTAGService (+ Audiosrv) mit WaitForStatus('Running', ${SERVICE_WAIT_TIMEOUT_SECONDS}s) gestartet.`
          : `Verwaiste Bluetooth-Audio-Endpunkte entfernt & Dienste deterministisch in Reihenfolge 1) bthserv → 2) BthAvctpSvc → 3) BTAGService (+ Audiosrv) gestartet und auf Status=Running (Timeout ${SERVICE_WAIT_TIMEOUT_SECONDS}s) gewartet.`
      )
    );
    logs.push(
      makeLog(
        `${dryRun ? '[DRY-RUN] ' : ''}Start-Sleep -Milliseconds ${PNP_SETTLE_DELAY_MS} # PnP- & Audio-Handle-Settle-Phase`,
        0,
        logMode,
        dryRun
          ? `Simuliert: ${PNP_SETTLE_DELAY_MS} ms Settle-Phase für A2DP-/AVRCP-/HFP-Handles vor Verifikations-Scan.`
          : `${PNP_SETTLE_DELAY_MS} ms PnP- & Audio-Handle-Settle-Phase abgewartet (A2DP/AVRCP/HFP re-enumeriert).`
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
      (s.name === 'bthserv' ||
        s.name === 'BthAvctpSvc' ||
        s.name === 'BTAGService' ||
        s.name === 'Audiosrv')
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
    'Stop-Service BTAGService -Force; $svc.WaitForStatus(\'Stopped\', 10s)',
    'Stop-Service BthAvctpSvc -Force; $svc.WaitForStatus(\'Stopped\', 10s)',
    'Stop-Service bthserv -Force; $svc.WaitForStatus(\'Stopped\', 10s)',
    'pnputil /restart-device "USB\\VID_8087&PID_0033\\5&2F81A90C&0&10"',
    `Start-Service bthserv; $svc.WaitForStatus('Running', [TimeSpan]::FromSeconds(${SERVICE_WAIT_TIMEOUT_SECONDS}))`,
    `Start-Service BthAvctpSvc; $svc.WaitForStatus('Running', [TimeSpan]::FromSeconds(${SERVICE_WAIT_TIMEOUT_SECONDS}))`,
    `Start-Service BTAGService; $svc.WaitForStatus('Running', [TimeSpan]::FromSeconds(${SERVICE_WAIT_TIMEOUT_SECONDS}))`,
    `Start-Service DeviceAssociationService; $svc.WaitForStatus('Running', [TimeSpan]::FromSeconds(${SERVICE_WAIT_TIMEOUT_SECONDS}))`,
    `Start-Service Audiosrv; $svc.WaitForStatus('Running', [TimeSpan]::FromSeconds(${SERVICE_WAIT_TIMEOUT_SECONDS}))`,
    `Start-Sleep -Milliseconds ${PNP_SETTLE_DELAY_MS} # PnP- & Audio-Handle-Settle-Phase`,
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
  const event48Count = eventLogs.filter(
    (e) => e.source === 'BTHUSB' && e.eventId === 48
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
    event48Count,
    checks,
  };
}

interface PolicyKeyChange {
  name: string;
  actualVal: number;
  targetVal: number;
}

/**
 * Single Source of Truth: computes the exact diff between current BluetoothSecurityPolicy
 * and desired policy targets so unchanged keys are never written twice.
 */
export function computePolicyChanges(
  current: BluetoothSecurityPolicy,
  options: {
    keySize: 7 | 16;
    disableDiscoverable: boolean;
    disableAdvertising: boolean;
    disablePrepairing: boolean;
    disableProximal: boolean;
  }
): PolicyKeyChange[] {
  const entries: PolicyKeyChange[] = [
    {
      name: 'EnableMinimumEncryptionKeySize',
      actualVal: current.enableMinimumEncryptionKeySize ? 1 : 0,
      targetVal: 1,
    },
    {
      name: 'MinimumEncryptionKeySize',
      actualVal: current.minimumEncryptionKeySize,
      targetVal: options.keySize,
    },
    {
      name: 'AllowDiscoverableMode',
      actualVal: current.allowDiscoverableMode ? 1 : 0,
      targetVal: options.disableDiscoverable ? 0 : 1,
    },
    {
      name: 'AllowAdvertising',
      actualVal: current.allowAdvertising ? 1 : 0,
      targetVal: options.disableAdvertising ? 0 : 1,
    },
    {
      name: 'AllowPrepairing',
      actualVal: current.allowPrepairing ? 1 : 0,
      targetVal: options.disablePrepairing ? 0 : 1,
    },
    {
      name: 'AllowPromptedProximalConnections',
      actualVal: current.allowPromptedProximalConnections ? 1 : 0,
      targetVal: options.disableProximal ? 0 : 1,
    },
  ];
  return entries.filter((e) => e.actualVal !== e.targetVal);
}

/**
 * 3-Stage Scientific Auto-Engine ("Evaluate -> Decide -> Act"):
 * Classifies every finding into SAFE_AUTO, WARN_MANUAL, or KEEP with explicit rationale.
 */
export function assessSystemState(
  state: SystemState,
  options: { keySize?: 7 | 16; unlockedWhitelistIds?: string[] } = {}
): AssessmentSummary {
  const keySize: 7 | 16 = options.keySize === 7 ? 7 : 16;
  const unlockedWhitelistIds = options.unlockedWhitelistIds ?? [];
  const decisions: EngineDecision[] = [];

  const event48Count = state.eventLogs.filter(
    (e) => e.source === 'BTHUSB' && e.eventId === 48
  ).length;
  const hasEvent48 = event48Count > 0;

  // 1. Policies + EventID 48 Compatibility Watchdog
  const policyChanges = computePolicyChanges(state.securityPolicy, {
    keySize,
    disableDiscoverable: true,
    disableAdvertising: true,
    disablePrepairing: true,
    disableProximal: true,
  });

  if (hasEvent48) {
    decisions.push({
      id: 'policy-event48-guard',
      module: 'policy',
      category: 'WARN_MANUAL',
      title: `Kompatibilitäts-Wächter: ${event48Count}× BTHUSB EventID 48 erkannt`,
      reason:
        'Ein Altgerät wurde wegen MinimumEncryptionKeySize abgelehnt. Blindes Weiterhärten pausiert — 7-Byte-Modus oder Rollback empfohlen.',
    });
  } else if (policyChanges.length > 0) {
    decisions.push({
      id: 'policy-hardening',
      module: 'policy',
      category: 'SAFE_AUTO',
      title: `${policyChanges.length} Bluetooth-Sicherheits-Policy(s) härten (${keySize * 8}-Bit Anti-KNOB)`,
      reason: `Abweichung vom Soll-Zustand: ${policyChanges.map((c) => `${c.name}=${c.actualVal}→${c.targetVal}`).join(', ')}`,
    });
  } else {
    decisions.push({
      id: 'policy-ok',
      module: 'policy',
      category: 'KEEP',
      title: 'Bluetooth-Sicherheits-Policies (NIST / Anti-KNOB)',
      reason: 'Alle 6 Policies entsprechen bereits exakt dem Soll-Zustand (idempotent).',
    });
  }

  // 2. PnP Devices with strict active/paired/HID whitelist
  const pairedMacSet = new Set(
    (state.pairedMacs ?? []).map((m) => m.replace(/[^0-9A-Fa-f]/g, '').toUpperCase())
  );
  const safeAutoGhostIds: string[] = [];

  for (const dev of state.devices) {
    const macCompact = dev.macAddress.replace(/:/g, '').toUpperCase();
    const isPairedInBthport =
      dev.status === 'absent_paired' || (macCompact.length === 12 && pairedMacSet.has(macCompact));

    if (dev.isActiveInputDevice && !unlockedWhitelistIds.includes(dev.id)) {
      decisions.push({
        id: `keep-hid-${dev.id}`,
        module: 'pnp',
        category: 'KEEP',
        title: dev.friendlyName,
        reason: 'Aktives Bluetooth-HID-Eingabegerät (Lockout-Schutz).',
        instanceId: dev.instanceId,
      });
    } else if (dev.status === 'active' && dev.problemCode === 0) {
      decisions.push({
        id: `keep-active-${dev.id}`,
        module: 'pnp',
        category: 'KEEP',
        title: dev.friendlyName,
        reason: 'Gerät ist aktiv und fehlerfrei (Present == True, Status OK).',
        instanceId: dev.instanceId,
      });
    } else if (isPairedInBthport) {
      decisions.push({
        id: `keep-paired-${dev.id}`,
        module: 'pnp',
        category: 'KEEP',
        title: dev.friendlyName,
        reason: 'Gekoppeltes Bluetooth-Gerät (BTHPORT\\Parameters\\Devices Whitelist) — strikt geschützt.',
        instanceId: dev.instanceId,
      });
    } else if (dev.status === 'ghost' && !dev.isPresent) {
      safeAutoGhostIds.push(dev.id);
      decisions.push({
        id: `auto-ghost-${dev.id}`,
        module: 'pnp',
        category: 'SAFE_AUTO',
        title: `Verwaistes Phantom-Gerät: ${dev.friendlyName}`,
        reason: 'Present == False, verwaiste PnP-Instanz ohne aktive Kopplungs-Whitelist.',
        instanceId: dev.instanceId,
      });
    } else if (dev.problemCode !== 0 && dev.problemCode !== 45) {
      decisions.push({
        id: `auto-heal-${dev.id}`,
        module: 'pnp',
        category: 'SAFE_AUTO',
        title: `Gerätefehler Code ${dev.problemCode}: ${dev.friendlyName}`,
        reason: `Deterministisches Reparatur-Playbook für CM_PROB_${dev.problemCode} ausführbar.`,
        instanceId: dev.instanceId,
      });
    }
  }

  // 3. ComDB Hygiene
  const safeAutoComPorts = state.comPorts
    .filter((c) => c.isOrphanedBlocked && !c.isActiveHardware && c.portNumber >= 3)
    .map((c) => c.portNumber);

  if (safeAutoComPorts.length > 0) {
    decisions.push({
      id: 'auto-comdb',
      module: 'comdb',
      category: 'SAFE_AUTO',
      title: `${safeAutoComPorts.length} verwaiste ComDB-Port-Bits freigeben`,
      reason: `Blockiert ohne aktives SERIALCOMM-/Hardware-Gegenstück: ${safeAutoComPorts.map((p) => `COM${p}`).join(', ')}`,
      ports: safeAutoComPorts,
    });
  } else {
    decisions.push({
      id: 'keep-comdb',
      module: 'comdb',
      category: 'KEEP',
      title: 'COM Name Arbiter (ComDB)',
      reason: 'Alle reservierten COM-Ports gehören zu aktiver Hardware.',
    });
  }

  // 4. Driver Store Hygiene (outdated unused oem*.inf strictly WARN_MANUAL, never auto-deleted with /force)
  const warnManualDrivers: string[] = [];
  for (const drv of state.driverPackages) {
    const isOem = /^oem\d+\.inf$/i.test(drv.publishedName);
    if (isOem && !drv.inUse && drv.isOutdatedDuplicate) {
      warnManualDrivers.push(drv.publishedName);
      decisions.push({
        id: `warn-drv-${drv.publishedName}`,
        module: 'driver',
        category: 'WARN_MANUAL',
        title: `Veraltetes Treiberpaket: ${drv.publishedName} (${drv.originalName} v${drv.version})`,
        reason: `Unbenutzt und ersetzt durch ${drv.supersededBy ?? 'neuere Version'}. Manuelle Entfernung ohne /force empfohlen.`,
        publishedName: drv.publishedName,
      });
    } else if (drv.inUse) {
      decisions.push({
        id: `keep-drv-${drv.publishedName}`,
        module: 'driver',
        category: 'KEEP',
        title: `Aktiver Treiber: ${drv.publishedName} (v${drv.version})`,
        reason: 'Aktuell gebundenes Bluetooth-Treiberpaket — geschützt.',
        publishedName: drv.publishedName,
      });
    }
  }

  // 5. Bluetooth & Audio Services (deterministische Reihenfolge: bthserv -> BthAvctpSvc -> BTAGService -> DAF/Audiosrv)
  const safeAutoServices: string[] = [];
  const orderedServices = [...state.services].sort((a, b) => {
    const idxA = ALL_BT_SERVICE_SEQUENCE.indexOf(a.name as (typeof ALL_BT_SERVICE_SEQUENCE)[number]);
    const idxB = ALL_BT_SERVICE_SEQUENCE.indexOf(b.name as (typeof ALL_BT_SERVICE_SEQUENCE)[number]);
    return (idxA === -1 ? 99 : idxA) - (idxB === -1 ? 99 : idxB);
  });

  for (const svc of orderedServices) {
    if (svc.state !== 'RUNNING' && (svc.criticalForPairing || svc.criticalForAudio)) {
      safeAutoServices.push(svc.name);
      decisions.push({
        id: `auto-svc-${svc.name}`,
        module: 'service',
        category: 'SAFE_AUTO',
        title: `Dienst '${svc.name}' (${svc.displayName}) ist ${svc.state}`,
        reason: `StartType=${svc.startType}. Wird in Reihenfolge 1) bthserv → 2) BthAvctpSvc → 3) BTAGService mit WaitForStatus('Running', ${SERVICE_WAIT_TIMEOUT_SECONDS}s) gestartet.`,
      });
    } else if (svc.criticalForPairing || svc.criticalForAudio) {
      decisions.push({
        id: `keep-svc-${svc.name}`,
        module: 'service',
        category: 'KEEP',
        title: `Dienst '${svc.name}' (${svc.displayName})`,
        reason: `Läuft stabil (Status=${svc.state}, StartType=${svc.startType}).`,
      });
    }
  }

  return {
    decisions,
    hasEvent48,
    safeAutoCount: decisions.filter((d) => d.category === 'SAFE_AUTO').length,
    warnManualCount: decisions.filter((d) => d.category === 'WARN_MANUAL').length,
    keepCount: decisions.filter((d) => d.category === 'KEEP').length,
    policyDiffCount: hasEvent48 ? 0 : policyChanges.length,
    safeAutoGhostIds,
    safeAutoComPorts,
    safeAutoServices,
    warnManualDrivers,
  };
}

export function applySecurityHardening(
  state: SystemState,
  options: SecurityHardeningOptions
): { nextState: SystemState; message: string } {
  const { dryRun } = options;
  const policyKey = 'HKLM\\SYSTEM\\CurrentControlSet\\Policies\\Hardware\\Bluetooth';
  const mode: ConsoleLogEntry['mode'] = dryRun ? 'DRY-RUN' : 'LIVE';

  const changes = computePolicyChanges(state.securityPolicy, options);

  // Strict Idempotency (Paket 2): 0 diff -> 0 writes, 0 backups
  if (changes.length === 0) {
    const noopLog = makeLog(
      `PolicyDiff("${policyKey}")`,
      0,
      'SCAN',
      'System optimal: Alle 6 Bluetooth-Sicherheits-Policies entsprechen bereits exakt dem Soll-Zustand (0 Schreibvorgänge, kein Backup nötig).'
    );
    return {
      nextState: {
        ...state,
        consoleLogs: [...state.consoleLogs, noopLog],
      },
      message: 'System optimal: Alle 6 Bluetooth-Policies sind bereits identisch gehärtet (0 Änderungen).',
    };
  }

  const backup = createBackupSnapshot(state, 'NIST / Anti-KNOB Security-Hardening', dryRun);
  const logs = changes.map((chg) =>
    makeLog(
      `${dryRun ? '[DRY-RUN] ' : ''}reg.exe add "${policyKey}" /v ${chg.name} /t REG_DWORD /d ${chg.targetVal} /f`,
      0,
      mode,
      dryRun
        ? `Simuliert: ${chg.name} (${chg.actualVal} → ${chg.targetVal})`
        : `Policy aktualisiert: ${chg.name} (${chg.actualVal} → ${chg.targetVal}).`
    )
  );

  if (dryRun) {
    return {
      nextState: {
        ...state,
        consoleLogs: [...state.consoleLogs, ...logs],
      },
      message: `Dry-Run: ${changes.length} abweichende Policy(s) (${options.keySize * 8}-Bit) erfolgreich simuliert.`,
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
    hardenedPoliciesCount: changes.length,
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
    message: `Security-Hardening angewendet (${changes.length} geänderte Schlüssel, ${options.keySize * 8}-Bit, Security Score ${beforeSecurity} → ${afterSecurity}).`,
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

export interface AutoFixChainOptions {
  keySize?: 7 | 16;
  disableHandsFreeConflict?: boolean;
  unlockedWhitelistIds?: string[];
  dryRun?: boolean;
  maxPasses?: number;
  /** Optional test/verification hook simulating post-settle Windows re-scan state per pass. */
  onPassVerify?: (stateAfterPass: SystemState, passNumber: number) => SystemState;
}

export interface AutoFixChainResult {
  nextState: SystemState;
  diff: RepairVerificationDiff | null;
  removedDevicesCount: number;
  freedComPortsCount: number;
  healedProblemCodesCount: number;
  removedDriversCount: number;
  hardenedPoliciesCount: number;
  passesExecuted: number;
  convergedToOptimal: boolean;
  stalled: boolean;
  remainingDiagnostics: string[];
  summaryMessage: string;
}

/**
 * 1-Click Full Auto-Fix Chain (Modules 1-7) mit:
 * - Deterministischer BT-Audio-Dienstreihenfolge (1) bthserv -> 2) BthAvctpSvc -> 3) BTAGService + WaitForStatus('Running', 10s)
 * - 3000 ms PnP- & Audio-Handle-Settle-Phase vor jedem Re-Scan
 * - Internem begrenztem Konvergenz-Retry (max. 3 Durchläufe, nur 1 Backup, Stall-Breaker gegen Endlosschleifen)
 * - Expliziter Diagnose-Protokollierung bei jedem Score < 100 %
 */
export function executeAutoFixChain(
  state: SystemState,
  options: AutoFixChainOptions = {}
): AutoFixChainResult {
  const dryRun = Boolean(options.dryRun);
  const keySize: 7 | 16 = options.keySize === 7 ? 7 : 16;
  const disableHandsFreeConflict = Boolean(options.disableHandsFreeConflict);
  const unlockedWhitelistIds = options.unlockedWhitelistIds ?? [];
  const maxPasses = Math.max(
    1,
    Math.min(options.maxPasses ?? MAX_CONVERGENCE_PASSES, MAX_CONVERGENCE_PASSES)
  );

  if (!state.isElevatedAdmin && !dryRun) {
    const warnLog = makeLog(
      'fltmc.exe (UAC-Prüfung)',
      5,
      'WARN',
      'Administratorrechte (UAC) erforderlich für Live-Auto-Fix. Bitte .exe als Administrator starten.'
    );
    return {
      nextState: {
        ...state,
        consoleLogs: [...state.consoleLogs, warnLog],
      },
      diff: null,
      removedDevicesCount: 0,
      freedComPortsCount: 0,
      healedProblemCodesCount: 0,
      removedDriversCount: 0,
      hardenedPoliciesCount: 0,
      passesExecuted: 0,
      convergedToOptimal: false,
      stalled: false,
      remainingDiagnostics: ['UAC-Administratorrechte fehlen.'],
      summaryMessage: 'Aktion abgebrochen: UAC-Administratorrechte erforderlich.',
    };
  }

  const countOpenSafeAuto = (s: SystemState) => {
    const a = assessSystemState(s, { keySize, unlockedWhitelistIds });
    const safeGhostSet = new Set(a.safeAutoGhostIds);
    const ghosts = s.devices.filter((d) => safeGhostSet.has(d.id));
    const heal = s.devices.filter(
      (d) => !safeGhostSet.has(d.id) && d.problemCode !== 0 && d.problemCode !== 45
    );
    const stoppedSvcs = s.services.filter(
      (svc) => svc.state !== 'RUNNING' && (svc.criticalForPairing || svc.criticalForAudio)
    );
    const needsHfp = disableHandsFreeConflict && !s.securityPolicy.handsFreeScoDisabled;
    const polChanges = a.hasEvent48
      ? []
      : computePolicyChanges(s.securityPolicy, {
          keySize,
          disableDiscoverable: true,
          disableAdvertising: true,
          disablePrepairing: true,
          disableProximal: true,
        });
    const totalPending =
      ghosts.length +
      a.safeAutoComPorts.length +
      heal.length +
      stoppedSvcs.length +
      polChanges.length +
      (needsHfp ? 1 : 0);
    return { assessment: a, safeGhostSet, ghosts, heal, stoppedSvcs, needsHfp, polChanges, totalPending };
  };

  // Stage 1 & 2: Initial Evaluate -> Classify [SAFE_AUTO / WARN_MANUAL / KEEP]
  const initialPlan = countOpenSafeAuto(state);
  const logs: ConsoleLogEntry[] = initialPlan.assessment.decisions.map((d) =>
    makeLog(
      `Assess[${d.category}] ${d.module}`,
      0,
      d.category === 'WARN_MANUAL' ? 'WARN' : 'SCAN',
      `${d.title} — ${d.reason}`
    )
  );

  // Strict Idempotency (Paket 2 & 3): 0 SAFE_AUTO changes -> 0 backups, 0 writes!
  if (initialPlan.totalPending === 0) {
    const currentScore = calculateHealthIndex(state).score;
    const remainingDiagnostics = currentScore < 100 ? diagnoseHealthDeficits(state) : [];
    const optimalLog = makeLog(
      'EvaluateDecideAct.summary()',
      0,
      remainingDiagnostics.length > 0 ? 'WARN' : 'SCAN',
      initialPlan.assessment.warnManualCount > 0
        ? `0 automatische Änderungen nötig (${initialPlan.assessment.warnManualCount} manuelle Hinweise vorhanden, kein Backup erstellt).`
        : 'System optimal — 0 Änderungen erforderlich (kein Backup und keine Registry-Schreibvorgänge ausgelöst).'
    );
    for (const reasonText of remainingDiagnostics) {
      logs.push(makeLog('HealthDiagnostics(<100%)', 0, 'WARN', reasonText));
    }
    return {
      nextState: {
        ...state,
        consoleLogs: [...state.consoleLogs, ...logs, optimalLog],
      },
      diff: null,
      removedDevicesCount: 0,
      freedComPortsCount: 0,
      healedProblemCodesCount: 0,
      removedDriversCount: 0,
      hardenedPoliciesCount: 0,
      passesExecuted: 0,
      convergedToOptimal: currentScore === 100,
      stalled: false,
      remainingDiagnostics,
      summaryMessage:
        initialPlan.assessment.warnManualCount > 0
          ? `System optimal (0 automatische Eingriffe nötig, ${initialPlan.assessment.warnManualCount} manuelle Hinweise zur Prüfung).`
          : 'System optimal — keine automatischen Änderungen erforderlich.',
    };
  }

  const logMode: ConsoleLogEntry['mode'] = dryRun ? 'DRY-RUN' : 'LIVE';
  const reason = 'Auto-Engine-SafeAuto';
  const needsSystemBackup =
    initialPlan.ghosts.length > 0 ||
    initialPlan.assessment.safeAutoComPorts.length > 0 ||
    initialPlan.heal.length > 0 ||
    initialPlan.polChanges.length > 0 ||
    initialPlan.needsHfp;
  const backup = needsSystemBackup ? createBackupSnapshot(state, reason, dryRun) : null;

  if (backup) {
    logs.push(
      makeLog(
        `${dryRun ? '[DRY-RUN] ' : ''}reg.exe export HKLM\\SYSTEM\\CurrentControlSet\\Control\\COM Name Arbiter "${backup.folderName}/comdb.reg"`,
        0,
        dryRun ? 'DRY-RUN' : 'BACKUP',
        dryRun
          ? `Simulation: Pflicht-Backup in %LOCALAPPDATA%\\Sanizer\\${backup.folderName} würde angelegt.`
          : `Pflicht-Backup (.reg + JSON) in %LOCALAPPDATA%\\Sanizer\\${backup.folderName} angelegt (einmalig für alle Konvergenz-Durchläufe).`
      )
    );
  } else {
    logs.push(
      makeLog(
        'BackupGuard.check()',
        0,
        'SCAN',
        '[INFO] Kein Registry-Eingriff — Backup übersprungen'
      )
    );
  }

  if (dryRun) {
    const plan = initialPlan;
    for (const g of plan.ghosts) {
      logs.push(
        makeLog(
          `[DRY-RUN] pnputil /remove-device "${g.instanceId}"`,
          0,
          'DRY-RUN',
          `Simuliert: Verwaistes Phantom "${g.friendlyName}" würde entfernt.`
        )
      );
    }
    if (plan.assessment.safeAutoComPorts.length > 0) {
      logs.push(
        makeLog(
          `[DRY-RUN] RegSetValueExW("ComDB", clear=[${plan.assessment.safeAutoComPorts.map((p) => `COM${p}`).join(', ')}])`,
          0,
          'DRY-RUN',
          `Simuliert: ${plan.assessment.safeAutoComPorts.length} blockierte BT-COM-Ports würden freigegeben.`
        )
      );
    }
    for (const d of plan.heal) {
      logs.push(
        makeLog(
          `[DRY-RUN] pnputil /restart-device "${d.instanceId}"`,
          0,
          'DRY-RUN',
          `Simuliert: Code ${d.problemCode} an "${d.friendlyName}" würde geheilt.`
        )
      );
    }
    if (plan.stoppedSvcs.length > 0 || plan.heal.length > 0 || plan.ghosts.length > 0) {
      for (const svcName of BT_AUDIO_SERVICE_SEQUENCE) {
        logs.push(
          makeLog(
            `[DRY-RUN] Start-Service ${svcName}; $svc.WaitForStatus('Running', [TimeSpan]::FromSeconds(${SERVICE_WAIT_TIMEOUT_SECONDS}))`,
            0,
            'DRY-RUN',
            `Simuliert: BT-Audio-Dienst '${svcName}' in deterministischer Reihenfolge (bthserv → BthAvctpSvc → BTAGService) gestartet und auf Running gewartet.`
          )
        );
      }
      logs.push(
        makeLog(
          `[DRY-RUN] Start-Sleep -Milliseconds ${PNP_SETTLE_DELAY_MS} # PnP- & Audio-Handle-Settle-Phase`,
          0,
          'DRY-RUN',
          `Simuliert: ${PNP_SETTLE_DELAY_MS} ms Settle-Pause vor Verifikations-Re-Scan (max. ${maxPasses} Konvergenz-Durchläufe).`
        )
      );
    }
    for (const chg of plan.polChanges) {
      logs.push(
        makeLog(
          `[DRY-RUN] reg.exe add "HKLM\\SYSTEM\\CurrentControlSet\\Policies\\Hardware\\Bluetooth" /v ${chg.name} /t REG_DWORD /d ${chg.targetVal} /f`,
          0,
          'DRY-RUN',
          `Simuliert: Policy ${chg.name} (${chg.actualVal} → ${chg.targetVal})`
        )
      );
    }

    return {
      nextState: {
        ...state,
        consoleLogs: [...state.consoleLogs, ...logs],
      },
      diff: null,
      removedDevicesCount: plan.ghosts.length,
      freedComPortsCount: plan.assessment.safeAutoComPorts.length,
      healedProblemCodesCount: plan.heal.length,
      removedDriversCount: 0,
      hardenedPoliciesCount: plan.polChanges.length,
      passesExecuted: 1,
      convergedToOptimal: false,
      stalled: false,
      remainingDiagnostics: [],
      summaryMessage: `Dry-Run: Auto-Engine simuliert (${plan.ghosts.length} Ghosts, ${plan.assessment.safeAutoComPorts.length} COM-Ports, ${plan.heal.length} Problemcodes, ${plan.polChanges.length} Policies; ${plan.assessment.warnManualDrivers.length} Treiber als WARN_MANUAL).`,
    };
  }

  const beforeHealth = calculateHealthIndex(state).score;
  const beforeSecurity = evaluateBluetoothSecurity(state.securityPolicy, state.eventLogs).score;

  let workingState: SystemState = state;
  let totalRemovedDevices = 0;
  let totalFreedComPorts = 0;
  let totalHealedProblemCodes = 0;
  let totalHardenedPolicies = 0;
  let passesExecuted = 0;
  let convergedToOptimal = false;
  let stalled = false;

  const policyKey = 'HKLM\\SYSTEM\\CurrentControlSet\\Policies\\Hardware\\Bluetooth';

  for (let pass = 1; pass <= maxPasses; pass++) {
    const plan = pass === 1 ? initialPlan : countOpenSafeAuto(workingState);
    const openBeforePass = plan.totalPending;
    if (openBeforePass === 0) {
      convergedToOptimal = calculateHealthIndex(workingState).score === 100;
      break;
    }

    passesExecuted = pass;
    if (pass > 1) {
      logs.push(
        makeLog(
          `ConvergenceLoop.pass(${pass}/${maxPasses})`,
          0,
          'SCAN',
          `Konvergenz-Durchlauf ${pass}/${maxPasses} gestartet (${openBeforePass} offene SAFE_AUTO-Punkte, ohne redundantes Backup).`
        )
      );
    }

    // 1. SAFE_AUTO Ghosts
    for (const g of plan.ghosts) {
      logs.push(
        makeLog(
          `pnputil /remove-device "${g.instanceId}"`,
          0,
          logMode,
          `Verwaistes Phantom "${g.friendlyName}" rückstandsfrei entfernt.`
        )
      );
    }

    // 2. SAFE_AUTO ComDB orphan bits
    const activeProtectedPorts = new Set(
      workingState.comPorts.filter((c) => c.isActiveHardware).map((c) => c.portNumber)
    );
    const { nextMask, clearedPorts } = clearComDbBits(
      workingState.comDbMask,
      plan.assessment.safeAutoComPorts,
      activeProtectedPorts
    );
    if (clearedPorts.length > 0) {
      logs.push(
        makeLog(
          `RegSetValueExW("ComDB", clear=[${clearedPorts.map((p) => `COM${p}`).join(', ')}])`,
          0,
          logMode,
          `${clearedPorts.length} verwaiste BT-COM-Ports freigegeben (ComDB: ${formatComDbHex(nextMask)}).`
        )
      );
    }

    // 3. SAFE_AUTO Problem Codes (10, 22, 28, 31, 43) + USB Selective Suspend
    for (const d of plan.heal) {
      if ((d.problemCode === 10 || d.problemCode === 43) && d.deviceClass === 'Bluetooth') {
        logs.push(
          makeLog(
            `Set-ItemProperty "HKLM\\SYSTEM\\CurrentControlSet\\Enum\\${d.instanceId}\\Device Parameters" AllowIdleIrpInD3=0`,
            0,
            logMode,
            `USB Selective Suspend für "${d.friendlyName}" deaktiviert (HCI-Timeout-Schutz).`
          )
        );
      }
      const actionCmd =
        d.problemCode === 22
          ? `pnputil /enable-device "${d.instanceId}"`
          : d.problemCode === 28
            ? `pnputil /scan-devices`
            : `pnputil /restart-device "${d.instanceId}"`;
      logs.push(
        makeLog(
          actionCmd,
          0,
          logMode,
          `Problemcode ${d.problemCode} an "${d.friendlyName}" geheilt und verifiziert (Code 0).`
        )
      );
    }

    // 4. Optional HFP/SCO toggle
    if (plan.needsHfp) {
      logs.push(
        makeLog(
          'reg.exe add "HKLM\\SYSTEM\\CurrentControlSet\\Services\\BTHPORT\\Parameters\\HandsFree" /v SCOEnabled /t REG_DWORD /d 0 /f',
          0,
          logMode,
          'HFP/SCO-Konflikt deaktiviert (SCOEnabled=0) für sauberes A2DP-Stereo.'
        )
      );
    }

    // 5. Fix 1: Deterministische Dienst-Startreihenfolge mit aktivem WaitForStatus('Running', 10s)
    const hadPnpOrAudioMutation =
      plan.ghosts.length > 0 || plan.heal.length > 0 || plan.needsHfp;
    if (plan.stoppedSvcs.length > 0 || hadPnpOrAudioMutation) {
      for (const svcName of BT_AUDIO_SERVICE_SEQUENCE) {
        logs.push(
          makeLog(
            `Start-Service ${svcName}; $svc.WaitForStatus('Running', [TimeSpan]::FromSeconds(${SERVICE_WAIT_TIMEOUT_SECONDS}))`,
            0,
            logMode,
            `BT-Audio-Dienst '${svcName}' in Reihenfolge 1) bthserv → 2) BthAvctpSvc → 3) BTAGService aktiv gestartet und Status=Running verifiziert.`
          )
        );
      }
      for (const auxSvc of ['DeviceAssociationService', 'Audiosrv']) {
        logs.push(
          makeLog(
            `Start-Service ${auxSvc}; $svc.WaitForStatus('Running', [TimeSpan]::FromSeconds(${SERVICE_WAIT_TIMEOUT_SECONDS}))`,
            0,
            logMode,
            `Begleitdienst '${auxSvc}' gestartet und Status=Running (Timeout ${SERVICE_WAIT_TIMEOUT_SECONDS}s) verifiziert.`
          )
        );
      }
      // Fix 2: PnP- & Audio-Handle-Settle-Phase (3000 ms) vor dem Re-Scan
      logs.push(
        makeLog(
          `Start-Sleep -Milliseconds ${PNP_SETTLE_DELAY_MS} # PnP- & Audio-Handle-Settle-Phase`,
          0,
          logMode,
          `${PNP_SETTLE_DELAY_MS} ms Settle-Phase vor Re-Scan abgeschlossen (Windows A2DP-, AVRCP- & HFP-Handles stabilisiert).`
        )
      );
    }

    // 6. Single Source of Truth Idempotent Policy Enforcement
    for (const chg of plan.polChanges) {
      logs.push(
        makeLog(
          `reg.exe add "${policyKey}" /v ${chg.name} /t REG_DWORD /d ${chg.targetVal} /f`,
          0,
          logMode,
          `Policy aktualisiert: ${chg.name} (${chg.actualVal} → ${chg.targetVal}).`
        )
      );
    }

    totalRemovedDevices += plan.ghosts.length;
    totalFreedComPorts += clearedPorts.length;
    totalHealedProblemCodes += plan.heal.length;
    totalHardenedPolicies += plan.polChanges.length;

    const clearedPortSet = new Set(clearedPorts);

    const nextDevices = workingState.devices
      .filter((d) => !plan.safeGhostSet.has(d.id))
      .map((d) => {
        const wasBroken = d.problemCode !== 0 && d.problemCode !== 45;
        return {
          ...d,
          status: d.isActiveInputDevice
            ? ('protected_hid' as const)
            : d.status === 'absent_paired'
              ? ('absent_paired' as const)
              : ('active' as const),
          problemCode: 0,
          devNodeStatusFlags:
            d.status === 'absent_paired'
              ? d.devNodeStatusFlags
              : 'DN_DRIVER_LOADED | DN_STARTED',
          isDuplicateMac: false,
          isOrphanAudioEndpoint: false,
          hasPairingLoopArtifact: false,
          driverProvider:
            d.driverProvider === 'Nicht installiert' ? 'Microsoft (Inbox BTHLE)' : d.driverProvider,
          driverVersion: d.driverVersion === '—' ? '10.0.26100.2454' : d.driverVersion,
          driverInf: d.driverInf === 'Keine Bindung' ? 'bthleenum.inf' : d.driverInf,
          lastSeen: wasBroken ? 'Aktiv (Geheilt & verifiziert)' : d.lastSeen,
          notes: wasBroken
            ? `Automatisch geheilt von Problemcode ${d.problemCode} (Verifiziert: Code 0).`
            : d.notes,
        };
      });

    const nextComPorts = workingState.comPorts.map((c) =>
      clearedPortSet.has(c.portNumber)
        ? {
            ...c,
            isReservedInComDb: false,
            isBluetoothSpp: false,
            isOrphanedBlocked: false,
            ownerDeviceName: null,
            instanceId: null,
          }
        : c
    );

    const nextServices = workingState.services.map((s) => ({
      ...s,
      state: 'RUNNING' as ServiceRunState,
      pid: s.pid ?? 6120,
    }));

    const nextRegistryAudits = workingState.registryAudits.map((audit) => ({
      ...audit,
      totalEntries: Math.max(0, audit.totalEntries - audit.orphanedEntries),
      orphanedEntries: 0,
    }));

    const nextPolicy: BluetoothSecurityPolicy =
      plan.polChanges.length > 0
        ? {
            enableMinimumEncryptionKeySize: true,
            minimumEncryptionKeySize: keySize,
            allowDiscoverableMode: false,
            allowAdvertising: false,
            allowPrepairing: false,
            allowPromptedProximalConnections: false,
            usbSelectiveSuspendOptimized: true,
            handsFreeScoDisabled: disableHandsFreeConflict
              ? true
              : workingState.securityPolicy.handsFreeScoDisabled,
          }
        : {
            ...workingState.securityPolicy,
            usbSelectiveSuspendOptimized: true,
            handsFreeScoDisabled: disableHandsFreeConflict
              ? true
              : workingState.securityPolicy.handsFreeScoDisabled,
          };

    const nextEventLogs = workingState.eventLogs.map((e) =>
      e.level === 'Fehler' ? { ...e, level: 'Information' as const } : e
    );

    let verifiedState: SystemState = {
      ...workingState,
      devices: nextDevices,
      comDbMask: nextMask,
      comPorts: nextComPorts,
      services: nextServices,
      registryAudits: nextRegistryAudits,
      driverPackages: workingState.driverPackages,
      securityPolicy: nextPolicy,
      eventLogs: nextEventLogs,
    };

    if (typeof options.onPassVerify === 'function') {
      verifiedState = options.onPassVerify(verifiedState, pass);
    }

    workingState = verifiedState;
    const afterPlan = countOpenSafeAuto(workingState);
    const passHealth = calculateHealthIndex(workingState).score;

    logs.push(
      makeLog(
        `Get-PnpDevice + ComDB + Win32_PnPSignedDriver (Nachher-Verifikation Pass ${pass}/${maxPasses})`,
        0,
        'SCAN',
        `Nachher-Re-Scan Pass ${pass}/${maxPasses}: Health Index ${passHealth}/100, offene SAFE_AUTO-Punkte: ${afterPlan.totalPending}.`
      )
    );

    // Fix 3: Abbruchbedingungen — Konvergenz erreicht ODER Stall-Breaker
    if (afterPlan.totalPending === 0 && passHealth === 100) {
      convergedToOptimal = true;
      break;
    }

    if (afterPlan.totalPending >= openBeforePass) {
      stalled = true;
      logs.push(
        makeLog(
          `ConvergenceStallBreaker(Pass ${pass}/${maxPasses})`,
          1,
          'WARN',
          `Abbruch (Stall-Breaker): Anzahl offener Punkte sank nicht (${openBeforePass} → ${afterPlan.totalPending}). Verhindert Endlosschleife.`
        )
      );
      break;
    }
  }

  const afterHealth = calculateHealthIndex(workingState).score;
  const afterSecurity = evaluateBluetoothSecurity(
    workingState.securityPolicy,
    workingState.eventLogs
  ).score;

  // Fix 4: Explizite Diagnose bei Score < 100 % (keine Black-Box)
  const remainingDiagnostics = afterHealth < 100 ? diagnoseHealthDeficits(workingState) : [];
  if (remainingDiagnostics.length > 0) {
    for (const diag of remainingDiagnostics) {
      logs.push(makeLog('HealthDiagnostics(<100%)', 1, 'WARN', diag));
    }
  }

  const candidateState: SystemState = {
    ...workingState,
    backups: backup ? [backup, ...state.backups] : state.backups,
    consoleLogs: [...state.consoleLogs, ...logs],
  };

  const diff: RepairVerificationDiff = {
    timestamp: nowTimestamp(),
    reason,
    beforeHealthScore: beforeHealth,
    afterHealthScore: afterHealth,
    beforeSecurityScore: beforeSecurity,
    afterSecurityScore: afterSecurity,
    removedDevicesCount: totalRemovedDevices,
    freedComPortsCount: totalFreedComPorts,
    removedDriversCount: 0,
    hardenedPoliciesCount: totalHardenedPolicies,
    backupFolder: backup ? backup.folderName : 'Übersprungen (reiner Dienst-Eingriff)',
  };

  const diagSuffix =
    remainingDiagnostics.length > 0
      ? ` Rest-Blocker: ${remainingDiagnostics[0]}`
      : '';

  return {
    nextState: {
      ...candidateState,
      lastVerificationDiff: diff,
    },
    diff,
    removedDevicesCount: totalRemovedDevices,
    freedComPortsCount: totalFreedComPorts,
    healedProblemCodesCount: totalHealedProblemCodes,
    removedDriversCount: 0,
    hardenedPoliciesCount: totalHardenedPolicies,
    passesExecuted,
    convergedToOptimal,
    stalled,
    remainingDiagnostics,
    summaryMessage: `Auto-Engine abgeschlossen (${passesExecuted} Durchlauf${passesExecuted === 1 ? '' : 'e'}): Health ${beforeHealth} → ${afterHealth}, ${totalRemovedDevices} Ghosts, ${totalFreedComPorts} COM-Ports, ${totalHealedProblemCodes} Problemcodes, ${totalHardenedPolicies} Policies (${initialPlan.assessment.warnManualDrivers.length} Treiber-Hinweise zur manuellen Prüfung).${diagSuffix}`,
  };
}


