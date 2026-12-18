// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Tiktakticus
// https://github.com/chrisbinda99-a11y/bt-sanitizer-pro

import {
  BluetoothDevice,
  BluetoothSecurityPolicy,
  ComPortEntry,
  ConsoleLogEntry,
  DeviceCategory,
  DeviceStatus,
  DriverPackage,
  EventLogEntry,
  RegistryNodeAudit,
  RepairVerificationDiff,
  ServiceEntry,
  ServiceRunState,
  ServiceStartType,
  SystemState,
} from './types';

export interface RawWindowsPnpDevice {
  friendlyName?: string;
  instanceId?: string;
  hardwareId?: string;
  deviceClass?: string;
  classGuid?: string;
  status?: string;
  present?: boolean;
  problemCode?: number;
  driverProvider?: string;
  driverVersion?: string;
  driverDate?: string;
  driverInf?: string;
}

export interface RawWindowsScanPayload {
  pnp?: RawWindowsPnpDevice[];
  activePorts?: { port: number; friendlyName: string; instanceId: string }[];
  comdb?: number[];
  serialMap?: Record<string, string>;
  services?: {
    name: string;
    displayName?: string;
    status?: string;
    startType?: string;
    pid?: number | null;
  }[];
  events?: {
    timestamp?: string;
    source?: string;
    eventId?: number;
    level?: string;
    message?: string;
  }[];
  driverPackages?: DriverPackage[];
  pairedMacs?: string[];
  scanErrors?: string[];
  backups?: import('./types').BackupRecord[];
  registryStats?: {
    comDbExists?: boolean;
    bthportExists?: boolean;
    bthleCount?: number;
    mmAudioRenderCount?: number;
    policyExists?: boolean;
  };
  usbSelectiveSuspendOptimized?: boolean;
  systemRestoreEnabled?: boolean;
  handsFreeScoDisabled?: boolean;
  policy?: {
    enableMinimumEncryptionKeySize?: number;
    minimumEncryptionKeySize?: number;
    allowDiscoverableMode?: number;
    allowAdvertising?: number;
    allowPrepairing?: number;
    allowPromptedProximalConnections?: number;
  } | null;
}

export interface LiveScanMeta {
  isAdmin: boolean;
  timestamp: string;
  scanData: RawWindowsScanPayload;
  scanError?: string | null;
  log?: ConsoleLogEntry;
}

function normalizeDeviceClass(rawClass?: string): DeviceCategory {
  switch (rawClass) {
    case 'AudioEndpoint':
      return 'AudioEndpoint';
    case 'MEDIA':
      return 'MEDIA';
    case 'HIDClass':
      return 'HIDClass';
    case 'Net':
      return 'Net';
    case 'Ports':
      return 'Ports';
    default:
      return 'Bluetooth';
  }
}

function detectEnumerator(instanceId: string): BluetoothDevice['enumerator'] {
  const upper = instanceId.toUpperCase();
  if (upper.startsWith('BTHLEDEVICE\\')) return 'BTHLEDevice';
  if (upper.startsWith('BTHLE\\')) return 'BTHLE';
  if (upper.startsWith('BTHMODEM\\')) return 'BTHMODEM';
  if (upper.startsWith('SWD\\')) return 'SWD';
  if (upper.startsWith('USB\\')) return 'USB';
  return 'BTHENUM';
}

export function extractMacFromInstanceId(instanceId: string, deviceClass: DeviceCategory): string {
  if (deviceClass === 'Bluetooth' && instanceId.toUpperCase().startsWith('USB\\')) {
    return 'Host-Adapter';
  }
  const devMatch = instanceId.match(/DEV_([0-9A-Fa-f]{12})/);
  const hex = devMatch?.[1] ?? instanceId.match(/_([0-9A-Fa-f]{12})(?:_|&|\\|$)/)?.[1];
  if (!hex) return 'Lokal';
  return hex
    .toUpperCase()
    .match(/.{1,2}/g)!
    .join(':');
}

function normalizeServiceState(rawStatus?: string): ServiceRunState {
  const upper = String(rawStatus ?? '').toUpperCase();
  if (upper === 'RUNNING') return 'RUNNING';
  if (upper === 'STOPPENDING' || upper === 'STOP_PENDING') return 'STOP_PENDING';
  if (upper === 'PAUSED') return 'PAUSED';
  if (upper === 'STOPPED') return 'STOPPED';
  return 'ERROR';
}

function normalizeServiceStartType(rawType?: string): ServiceStartType {
  const upper = String(rawType ?? '').toUpperCase();
  if (upper.includes('DISABLED')) return 'DISABLED';
  if (upper.includes('AUTO')) return 'AUTO_START';
  return 'DEMAND_START';
}

function explainWindowsEvent(source: string, eventId: number, level: EventLogEntry['level']): string {
  if (source === 'BTHUSB' && eventId === 48) {
    return 'BTHUSB Event-ID 48 (Kompatibilitäts-Wächter): Ein älteres Bluetooth-Gerät wurde wegen MinimumEncryptionKeySize abgelehnt. Blindes Weiterhärten wird pausiert — 7-Byte-Modus oder 1-Klick-Rollback empfohlen.';
  }
  if (source === 'BTHUSB' && eventId === 49) {
    return 'BTHUSB Event-ID 49 zeigt einen abgelehnten Verbindungsversuch wegen zu kurzer Schlüssellänge (KNOB-Downgrade-Muster). NIST-Hardening (MinimumEncryptionKeySize = 16) blockiert dies dauerhaft.';
  }
  if (source === 'BTHUSB' && (eventId === 17 || eventId === 3)) {
    return 'HCI-/USB-Energie-Timeout des Bluetooth-Host-Controllers. USB Selective Suspend deaktivieren und Controller neu starten behebt Code 10/43.';
  }
  if (source === 'BTHPORT' && eventId === 21) {
    return 'Virtueller serieller Port konnte wegen einer verwaisten ComDB-Reservierung nicht zugewiesen werden.';
  }
  if (source === 'BTHPORT' && eventId === 34) {
    return 'Doppelte oder veraltete SDP-Datensätze behindern die Wiederverbindung oder A2DP-Audio-Aushandlung.';
  }
  if (source === 'DeviceSetupManager') {
    return 'Metadaten-/Container-Fehler im DeviceAssociationService (DAF) — Auslöser für Pairing-Schleifen.';
  }
  if (source === 'BTHLE') {
    return 'BLE-GATT-Dienstdatenbank oder Treiberbindung eines Low-Energy-Geräts ist inkonsistent.';
  }
  return level === 'Fehler'
    ? 'Kritischer Windows-Bluetooth-Subsystemfehler laut System-Ereignisprotokoll.'
    : 'Ereignis im Windows-Bluetooth-Subsystem protokolliert.';
}

const SERVICE_META: Record<
  string,
  { displayName: string; description: string; criticalForPairing: boolean; criticalForAudio: boolean }
> = {
  bthserv: {
    displayName: 'Bluetooth-Unterstützungsdienst',
    description: 'Kern-Stack für Kopplung, SDP-Auflösung und Profilverwaltung unter Windows.',
    criticalForPairing: true,
    criticalForAudio: true,
  },
  BthAvctpSvc: {
    displayName: 'AVCTP-Dienst (AVRCP/A2DP-Steuerung)',
    description: 'Audio/Video Control Transport Protocol für A2DP-/AVRCP-Mediensteuerung und Audio-Profilsynchronisation.',
    criticalForPairing: false,
    criticalForAudio: true,
  },
  BTAGService: {
    displayName: 'Bluetooth-Audio-Gateway-Dienst',
    description: 'Steuert Hands-Free (HFP) und Bluetooth-Audio-Gateway-Verbindungen unter Windows.',
    criticalForPairing: false,
    criticalForAudio: true,
  },
  DeviceAssociationService: {
    displayName: 'Gerätezuordnungsdienst (DAF)',
    description: 'Verwaltet Geräte-Pairing, Container-IDs und BLE-Zuordnungen.',
    criticalForPairing: true,
    criticalForAudio: false,
  },
  Audiosrv: {
    displayName: 'Windows-Audio',
    description: 'Verwaltet MMDevices-Audio-Endpunkte und Routing für BT-Headsets.',
    criticalForPairing: false,
    criticalForAudio: true,
  },
};

export function mapWindowsScanToSystemState(
  meta: LiveScanMeta,
  previousConsoleLogs: ConsoleLogEntry[] = [],
  previousDiff: RepairVerificationDiff | null = null
): SystemState {
  const raw = meta.scanData ?? {};
  const rawPnp = Array.isArray(raw.pnp) ? raw.pnp : [];

  const pairedMacs = Array.isArray(raw.pairedMacs)
    ? raw.pairedMacs.map((m) => String(m).replace(/[^0-9A-Fa-f]/g, '').toUpperCase()).filter(Boolean)
    : [];
  const pairedMacSet = new Set(pairedMacs);

  const preliminaryDevices = rawPnp.map((item, idx) => {
    const instanceId = String(item.instanceId ?? `UNKNOWN\\BT\\${idx}`);
    const deviceClass = normalizeDeviceClass(item.deviceClass);
    const enumerator = detectEnumerator(instanceId);
    const macAddress = extractMacFromInstanceId(instanceId, deviceClass);
    const macCompact = macAddress.replace(/:/g, '').toUpperCase();
    const isPairedInBthport = macCompact.length === 12 && pairedMacSet.has(macCompact);
    const present = Boolean(item.present);
    const rawStatus = String(item.status ?? 'Unknown');
    const problemCode =
      typeof item.problemCode === 'number'
        ? item.problemCode
        : rawStatus === 'Unknown' || !present
          ? 45
          : rawStatus === 'Error'
            ? 43
            : 0;

    const isActiveInputDevice =
      deviceClass === 'HIDClass' && rawStatus === 'OK' && present;
    const isGhost =
      !isPairedInBthport && (!present || rawStatus === 'Unknown' || problemCode === 45);
    const hasError = problemCode !== 0 && problemCode !== 45;

    let status: DeviceStatus = 'active';
    if (isActiveInputDevice) status = 'protected_hid';
    else if (hasError) status = 'error';
    else if (!present && isPairedInBthport) status = 'absent_paired';
    else if (isGhost) status = 'ghost';

    const friendlyName = String(item.friendlyName || instanceId);
    const comMatch = friendlyName.match(/\(COM(\d+)\)/i);
    const comPort = comMatch ? Number(comMatch[1]) : undefined;

    return {
      id: `win-dev-${idx}-${instanceId.replace(/[^A-Za-z0-9]/g, '').slice(-10)}`,
      friendlyName,
      instanceId,
      hardwareId: String(item.hardwareId || instanceId),
      macAddress,
      deviceClass,
      classGuid: String(item.classGuid || '{e0cbf06c-cd8b-4647-bb8a-263b43f0f974}'),
      enumerator,
      status,
      isPresent: present,
      isPaired: isPairedInBthport || status !== 'ghost',
      isActiveInputDevice,
      isDuplicateMac: false,
      isOrphanAudioEndpoint:
        (deviceClass === 'AudioEndpoint' || deviceClass === 'MEDIA') && isGhost,
      hasPairingLoopArtifact:
        isGhost && (enumerator === 'BTHENUM' || enumerator === 'BTHLE' || enumerator === 'BTHLEDevice'),
      driverProvider: String(item.driverProvider || 'Microsoft'),
      driverVersion: String(item.driverVersion || '—'),
      driverDate: String(item.driverDate || '—'),
      driverInf: String(item.driverInf || 'Keine Bindung'),
      problemCode: status === 'absent_paired' ? 0 : problemCode,
      devNodeStatusFlags:
        status === 'active' || status === 'protected_hid'
          ? 'DN_DRIVER_LOADED | DN_STARTED'
          : status === 'absent_paired'
            ? 'DN_PAIRED_OFFLINE (BTHPORT Whitelist)'
            : hasError
              ? `DN_HAS_PROBLEM (CM_PROB_${problemCode})`
              : 'DN_PHANTOM (Not Present)',
      comPort,
      registryPath: `HKLM\\SYSTEM\\CurrentControlSet\\Enum\\${instanceId}`,
      registryAccess: 'readable' as const,
      lastSeen:
        present && rawStatus === 'OK'
          ? 'Aktiv (Live-Windows)'
          : status === 'absent_paired'
            ? 'Gekoppelt, aktuell offline (geschützt)'
            : 'Nicht verbunden (Not Present)',
      notes: isActiveInputDevice
        ? 'Aktives Bluetooth-Eingabegerät — automatisch durch Lockout-Schutz gesperrt.'
        : status === 'absent_paired'
          ? 'In BTHPORT\\Parameters\\Devices gekoppelt — strikt vor automatischer Entfernung geschützt.'
          : hasError
            ? `Live-Windows Problemcode ${problemCode} erkannt.`
            : isGhost
              ? 'Verwaiste nicht-präsente PnP-Instanz erkannt.'
              : 'Aktive Windows-PnP-Instanz ohne Fehler.',
    } satisfies BluetoothDevice;
  });

  // Mark duplicate MAC addresses across non-host devices
  const macCounts = new Map<string, number>();
  for (const d of preliminaryDevices) {
    if (d.macAddress !== 'Host-Adapter' && d.macAddress !== 'Lokal') {
      macCounts.set(d.macAddress, (macCounts.get(d.macAddress) ?? 0) + 1);
    }
  }
  const devices = preliminaryDevices.map((d) => ({
    ...d,
    isDuplicateMac: (macCounts.get(d.macAddress) ?? 0) > 1,
  }));

  // ComDB 32-byte bitmask + COM1..COM64
  const comDbMask = new Array<number>(32).fill(0);
  if (Array.isArray(raw.comdb)) {
    for (let i = 0; i < Math.min(32, raw.comdb.length); i++) {
      comDbMask[i] = Number(raw.comdb[i] ?? 0) & 0xff;
    }
  }

  const serialByPort = new Map<number, string>();
  if (raw.serialMap && typeof raw.serialMap === 'object') {
    for (const [comKey, devicePath] of Object.entries(raw.serialMap)) {
      const m = String(comKey).match(/^COM(\d+)$/i);
      if (m) serialByPort.set(Number(m[1]), String(devicePath));
    }
  }

  const activePortMap = new Map<number, { friendlyName: string; instanceId: string }>();
  if (Array.isArray(raw.activePorts)) {
    for (const ap of raw.activePorts) {
      if (ap && typeof ap.port === 'number') {
        activePortMap.set(ap.port, {
          friendlyName: ap.friendlyName,
          instanceId: ap.instanceId,
        });
      }
    }
  }

  const comPorts: ComPortEntry[] = [];
  for (let port = 1; port <= 64; port++) {
    const byteIdx = Math.floor((port - 1) / 8);
    const bitIdx = (port - 1) % 8;
    const isReserved = ((comDbMask[byteIdx] ?? 0) & (1 << bitIdx)) !== 0;
    const serialOwner = serialByPort.get(port) ?? null;
    const activePnP = activePortMap.get(port);
    const btOwner = devices.find((d) => d.comPort === port);
    const isActiveHardware = port <= 2 || Boolean(serialOwner) || Boolean(activePnP);
    const isBluetoothSpp =
      Boolean(btOwner) ||
      Boolean(activePnP?.instanceId.toUpperCase().includes('BTH')) ||
      Boolean(serialOwner?.toUpperCase().includes('BTH'));

    comPorts.push({
      portNumber: port,
      portName: `COM${port}`,
      isReservedInComDb: isReserved,
      isActiveHardware,
      isBluetoothSpp,
      isOrphanedBlocked: isReserved && !isActiveHardware && port >= 3,
      ownerDeviceName:
        activePnP?.friendlyName ??
        btOwner?.friendlyName ??
        (isReserved && !isActiveHardware ? 'Verwaiste ComDB-Reservierung' : null),
      instanceId: activePnP?.instanceId ?? btOwner?.instanceId ?? null,
      serialCommKey: serialOwner,
    });
  }

  const rawServices = Array.isArray(raw.services) ? raw.services : [];
  const services: ServiceEntry[] = rawServices.map((s) => {
    const metaInfo = SERVICE_META[s.name] ?? {
      displayName: s.displayName || s.name,
      description: 'Windows-Bluetooth-Dienst.',
      criticalForPairing: false,
      criticalForAudio: false,
    };
    const normalizedState = normalizeServiceState(s.status);
    const realPid =
      typeof s.pid === 'number' && s.pid > 0
        ? s.pid
        : null;
    return {
      name: s.name,
      displayName: s.displayName || metaInfo.displayName,
      description: metaInfo.description,
      state: normalizedState,
      startType: normalizeServiceStartType(s.startType),
      pid: normalizedState === 'RUNNING' ? realPid : null,
      criticalForPairing: metaInfo.criticalForPairing,
      criticalForAudio: metaInfo.criticalForAudio,
    };
  });

  const driverPackages: DriverPackage[] = Array.isArray(raw.driverPackages)
    ? raw.driverPackages
    : [];

  const rawEvents = Array.isArray(raw.events) ? raw.events : [];
  const eventLogs: EventLogEntry[] = rawEvents.map((ev, idx) => {
    const src =
      ev.source === 'BTHPORT' || ev.source === 'BTHLE' || ev.source === 'DeviceSetupManager'
        ? ev.source
        : 'BTHUSB';
    const level: EventLogEntry['level'] =
      ev.level === 'Fehler' || ev.level === 'Warnung' ? ev.level : 'Information';
    const eventId = typeof ev.eventId === 'number' ? ev.eventId : 0;
    return {
      id: 10000 - idx,
      timestamp: String(ev.timestamp || meta.timestamp),
      source: src,
      eventId,
      level,
      message: String(ev.message || 'Windows-Systemereignis'),
      plainExplanation: explainWindowsEvent(src, eventId, level),
    };
  });

  const keyRaw = raw.policy?.minimumEncryptionKeySize ?? 0;
  const normalizedKeySize: 0 | 7 | 16 = keyRaw >= 16 ? 16 : keyRaw >= 7 ? 7 : 0;

  const securityPolicy: BluetoothSecurityPolicy = {
    enableMinimumEncryptionKeySize: Boolean(raw.policy?.enableMinimumEncryptionKeySize),
    minimumEncryptionKeySize: normalizedKeySize,
    allowDiscoverableMode: raw.policy ? raw.policy.allowDiscoverableMode !== 0 : true,
    allowAdvertising: raw.policy ? raw.policy.allowAdvertising !== 0 : true,
    allowPrepairing: raw.policy ? raw.policy.allowPrepairing !== 0 : true,
    allowPromptedProximalConnections: raw.policy
      ? raw.policy.allowPromptedProximalConnections !== 0
      : true,
    usbSelectiveSuspendOptimized:
      typeof raw.usbSelectiveSuspendOptimized === 'boolean'
        ? raw.usbSelectiveSuspendOptimized
        : devices.every(
            (d) => d.deviceClass !== 'Bluetooth' || (d.problemCode !== 10 && d.problemCode !== 43)
          ),
    handsFreeScoDisabled: Boolean(raw.handsFreeScoDisabled),
  };

  const ghostBtCount = devices.filter(
    (d) => d.status === 'ghost' && (d.enumerator === 'BTHENUM' || d.enumerator === 'BTHLE' || d.enumerator === 'BTHLEDevice')
  ).length;
  const orphanAudioCount = devices.filter((d) => d.isOrphanAudioEndpoint).length;
  const blockedComCount = comPorts.filter((c) => c.isOrphanedBlocked).length;
  const regStats = raw.registryStats;

  const registryAudits: RegistryNodeAudit[] = [
    {
      id: 'reg-comdb',
      path: 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\COM Name Arbiter',
      purpose: 'Globale 32-Byte-ComDB-Bitmaske für COM1–COM256',
      accessStatus: regStats && regStats.comDbExists === false ? 'missing' : 'readable',
      totalEntries: comPorts.filter((c) => c.isReservedInComDb).length,
      orphanedEntries: blockedComCount,
      explanation: `${blockedComCount} verwaiste COM-Reservierung(en) ohne aktiven SERIALCOMM-Treiber erkannt.`,
      sampleKeys: comPorts.filter((c) => c.isOrphanedBlocked).slice(0, 6).map((c) => c.portName),
    },
    {
      id: 'reg-bthport-devices',
      path: 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\BTHPORT\\Parameters\\Devices',
      purpose: 'Gekoppelte klassische BT-Geräte, Link-Keys & SDP-Profile',
      accessStatus:
        regStats && regStats.bthportExists === false
          ? 'missing'
          : meta.isAdmin
            ? 'readable'
            : 'protected_system',
      totalEntries: Math.max(pairedMacs.length, devices.filter((d) => d.enumerator === 'BTHENUM').length),
      orphanedEntries: devices.filter((d) => d.enumerator === 'BTHENUM' && d.status === 'ghost').length,
      explanation: `${pairedMacs.length} gekoppelte MAC-Adresse(n) aktiv in BTHPORT\\Parameters\\Devices geschützt.`,
      sampleKeys: devices.filter((d) => d.enumerator === 'BTHENUM').slice(0, 4).map((d) => d.friendlyName),
    },
    {
      id: 'reg-bthle',
      path: 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\BTHLE\\Parameters',
      purpose: 'Bluetooth Low Energy (BLE) GATT-Dienstdatenbank & Cache',
      accessStatus: 'readable',
      totalEntries:
        typeof regStats?.bthleCount === 'number'
          ? Math.max(regStats.bthleCount, devices.filter((d) => d.enumerator === 'BTHLE' || d.enumerator === 'BTHLEDevice').length)
          : devices.filter((d) => d.enumerator === 'BTHLE' || d.enumerator === 'BTHLEDevice').length,
      orphanedEntries: devices.filter(
        (d) => (d.enumerator === 'BTHLE' || d.enumerator === 'BTHLEDevice') && d.status === 'ghost'
      ).length,
      explanation: 'Speichert BLE-GATT-Profile und Zuordnungs-Caches.',
      sampleKeys: devices
        .filter((d) => d.enumerator === 'BTHLE' || d.enumerator === 'BTHLEDevice')
        .slice(0, 4)
        .map((d) => d.friendlyName),
    },
    {
      id: 'reg-mmdevices',
      path: 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\MMDevices\\Audio',
      purpose: 'Windows-Audio-Endpunkte (A2DP Stereo & HFP Hands-Free)',
      accessStatus: 'readable',
      totalEntries:
        typeof regStats?.mmAudioRenderCount === 'number'
          ? Math.max(regStats.mmAudioRenderCount, devices.filter((d) => d.deviceClass === 'AudioEndpoint' || d.deviceClass === 'MEDIA').length)
          : devices.filter((d) => d.deviceClass === 'AudioEndpoint' || d.deviceClass === 'MEDIA').length,
      orphanedEntries: orphanAudioCount,
      explanation: `${orphanAudioCount} verwaiste Bluetooth-Audio-Endpunkt(e) im Status Not Present.`,
      sampleKeys: devices
        .filter((d) => d.isOrphanAudioEndpoint)
        .slice(0, 4)
        .map((d) => d.friendlyName),
    },
    {
      id: 'reg-enum',
      path: 'HKLM\\SYSTEM\\CurrentControlSet\\Enum\\BTHENUM',
      purpose: 'PnP-Enumerator-Knoten für Bluetooth-Profile',
      accessStatus: 'readable',
      totalEntries: devices.length,
      orphanedEntries: ghostBtCount,
      explanation: 'Jede entfernte Ghost-Instanz bereinigt die aktive Geräte-Aufzählung via SetupAPI/pnputil.',
      sampleKeys: devices.filter((d) => d.status === 'ghost').slice(0, 4).map((d) => d.instanceId),
    },
    {
      id: 'reg-bt-policies',
      path: 'HKLM\\SYSTEM\\CurrentControlSet\\Policies\\Hardware\\Bluetooth',
      purpose: 'NIST SP 800-121 / Anti-KNOB Kryptografie- & Radio-Policies',
      accessStatus: regStats && regStats.policyExists === false ? 'missing' : 'readable',
      totalEntries: 6,
      orphanedEntries: 0,
      explanation: securityPolicy.enableMinimumEncryptionKeySize
        ? `Anti-KNOB aktiv (${securityPolicy.minimumEncryptionKeySize * 8}-Bit).`
        : 'Keine gehärtete Mindest-Schlüssellänge gesetzt (Windows-Standard).',
      sampleKeys: [
        `EnableMinimumEncryptionKeySize=${securityPolicy.enableMinimumEncryptionKeySize ? 1 : 0}`,
        `MinimumEncryptionKeySize=${securityPolicy.minimumEncryptionKeySize}`,
      ],
    },
  ];

  const hasBluetoothAdapter = devices.some(
    (d) =>
      d.deviceClass === 'Bluetooth' ||
      d.instanceId.toUpperCase().startsWith('USB\\') ||
      d.instanceId.toUpperCase().startsWith('BTHENUM\\')
  );

  const nextLogs = meta.log
    ? [...previousConsoleLogs, { ...meta.log, id: `win-live-scan-${Date.now()}` }]
    : previousConsoleLogs;

  const diskBackups = Array.isArray(raw.backups) ? raw.backups : [];

  return {
    scenarioId: 'default_issues',
    scenarioLabel: 'Live-Windows-System (Echtdaten)',
    hasBluetoothAdapter,
    isElevatedAdmin: meta.isAdmin,
    systemRestoreEnabled: Boolean(raw.systemRestoreEnabled),
    lastScanTimestamp: meta.timestamp,
    devices,
    comDbMask,
    comPorts,
    registryAudits,
    services,
    driverPackages,
    eventLogs,
    backups: diskBackups,
    consoleLogs: nextLogs,
    securityPolicy,
    lastVerificationDiff: previousDiff,
    pairedMacs,
    scanError:
      meta.scanError ??
      (Array.isArray(raw.scanErrors) && raw.scanErrors.length > 0
        ? raw.scanErrors.join(' | ')
        : null),
  };
}
