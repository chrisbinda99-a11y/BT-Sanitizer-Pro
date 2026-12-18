// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Tiktakticus
// https://github.com/chrisbinda99-a11y/bt-sanitizer-pro

import { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  Bluetooth,
  BookOpen,
  Code2,
  Cpu,
  Download,
  FileSearch,
  FolderOpen,
  Layers,
  Menu,
  Monitor,
  RefreshCw,
  Shield,
  ShieldCheck,
  Wrench,
  X,
} from 'lucide-react';
import { ComAndWizardView, TroubleshooterOutcome } from './components/ComAndWizardView';
import { ConsoleDrawer } from './components/ConsoleDrawer';
import { DashboardView } from './components/DashboardView';
import { DevicesManagerView } from './components/DevicesManagerView';
import { ForensicsBackupsView } from './components/ForensicsBackupsView';
import { GuideHelpView } from './components/GuideHelpView';
import { PythonSourceView } from './components/PythonSourceView';
import { SecurityHardeningView } from './components/SecurityHardeningView';
import { StackHygieneView } from './components/StackHygieneView';
import {
  applySecurityHardening,
  applyTroubleshooterFix,
  buildTroubleshooterPlan,
  calculateHealthIndex,
  canCleanDevice,
  createBackupSnapshot,
  evaluateBluetoothSecurity,
  executeAutoFixChain,
  executeCleanup,
  exportAuditReport,
  removeDriverPackage,
  resetBluetoothStack,
  rollbackSecurityHardening,
  toggleServiceAction,
} from './engine/bluetoothLogic';
import { createScenarioState } from './engine/seedData';
import {
  BluetoothDevice,
  ConsoleLogEntry,
  DiagnosticScenarioId,
  ElectronBridgeApi,
  ElectronEnvironment,
  ElectronRepairAction,
  ElectronRepairResponse,
  RepairVerificationDiff,
  SecurityHardeningOptions,
  SystemState,
} from './engine/types';
import {
  mapWindowsScanToSystemState,
  RawWindowsScanPayload,
} from './engine/windowsLiveMapper';
import { triggerTextDownload } from './pythonSuite';
import { generateRepairPowerShellScript } from './utils/repairScriptGenerator';

type NavTab =
  | 'dashboard'
  | 'devices'
  | 'com_wizard'
  | 'stack'
  | 'security'
  | 'forensics'
  | 'guide'
  | 'python_suite';

const NAV_ITEMS: {
  id: NavTab;
  label: string;
  breadcrumb: string;
  icon: typeof Activity;
}[] = [
  {
    id: 'dashboard',
    label: 'Dashboard & Auto-Fix',
    breadcrumb: 'Übersicht & 1-Klick Live-Auto-Fix',
    icon: Activity,
  },
  {
    id: 'devices',
    label: 'Geräte, Audio & Ghosts',
    breadcrumb: 'Geräte-, Audio- & Ghost-Manager',
    icon: Cpu,
  },
  {
    id: 'com_wizard',
    label: 'COM-Ports & Assistent',
    breadcrumb: 'COM-Port-Matrix & Gerätefehler-Assistent',
    icon: Wrench,
  },
  {
    id: 'stack',
    label: 'Stack, Dienste & Treiber',
    breadcrumb: 'Stack-, Dienst- & Treiber-Hygiene',
    icon: Layers,
  },
  {
    id: 'security',
    label: 'Security-Hardening',
    breadcrumb: 'NIST SP 800-121 & Anti-KNOB Härtung',
    icon: Shield,
  },
  {
    id: 'forensics',
    label: 'Forensik & Backups',
    breadcrumb: 'Registry-Audit, Event-Log & Backups',
    icon: FileSearch,
  },
  {
    id: 'guide',
    label: 'Anleitung & Hilfe',
    breadcrumb: 'Anleitung, Autostart, Tray & Datenschutz',
    icon: BookOpen,
  },
  {
    id: 'python_suite',
    label: 'Python-Quellcode & Build',
    breadcrumb: 'Python 3.11+ / PySide6 Desktop-Suite & PyInstaller',
    icon: Code2,
  },
];

function getElectronBridge(): ElectronBridgeApi | undefined {
  return window.btSanitizer || window.btSanitizerElectron;
}

function createInitialLiveLoadingState(): SystemState {
  return {
    scenarioId: 'default_issues',
    scenarioLabel: 'Initialer Windows-Live-Scan läuft...',
    hasBluetoothAdapter: true,
    isElevatedAdmin: true,
    systemRestoreEnabled: true,
    lastScanTimestamp: 'Scan läuft...',
    devices: [],
    comDbMask: new Array(32).fill(0),
    comPorts: [],
    registryAudits: [],
    services: [],
    driverPackages: [],
    eventLogs: [],
    backups: [],
    consoleLogs: [],
    securityPolicy: {
      enableMinimumEncryptionKeySize: false,
      minimumEncryptionKeySize: 0,
      allowDiscoverableMode: true,
      allowAdvertising: true,
      allowPrepairing: true,
      allowPromptedProximalConnections: true,
      usbSelectiveSuspendOptimized: false,
      handsFreeScoDisabled: false,
    },
    lastVerificationDiff: null,
    pairedMacs: [],
    scanError: null,
  };
}

export default function App() {
  const [activeTab, setActiveTab] = useState<NavTab>('dashboard');
  const [scenarioId, setScenarioId] = useState<DiagnosticScenarioId>('default_issues');
  const [systemState, setSystemState] = useState<SystemState>(() =>
    getElectronBridge()
      ? createInitialLiveLoadingState()
      : createScenarioState('default_issues')
  );
  // LIVE-MODUS is always the default (dryRun = false)
  const [dryRun, setDryRun] = useState<boolean>(false);
  const [disableHandsFreeConflict, setDisableHandsFreeConflict] = useState<boolean>(false);
  const [unlockedWhitelistIds, setUnlockedWhitelistIds] = useState<string[]>([]);
  const [isScanning, setIsScanning] = useState<boolean>(() => Boolean(getElectronBridge()));
  const [consoleOpen, setConsoleOpen] = useState<boolean>(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState<boolean>(false);
  const [electronEnv, setElectronEnv] = useState<ElectronEnvironment | null>(null);
  const [autostartEnabled, setAutostartEnabled] = useState<boolean>(false);
  const [notice, setNotice] = useState<{
    tone: 'info' | 'success' | 'warn';
    text: string;
  } | null>(null);

  const isElectronWindows = Boolean(electronEnv?.isElectron && electronEnv?.isWindows);

  useEffect(() => {
    const bridge = getElectronBridge();
    if (!bridge) return;
    let cancelled = false;

    const unsubscribeTray =
      typeof bridge.onTrayAction === 'function'
        ? bridge.onTrayAction((action) => {
            if (action === 'open-guide') {
              setActiveTab('guide');
            } else if (action === 'refresh-scan') {
              void bridge.scanSystem().then((winScan) => {
                if (cancelled || !winScan.supported || !winScan.scanData) return;
                setSystemState((prev) =>
                  mapWindowsScanToSystemState(
                    {
                      isAdmin: winScan.isAdmin ?? prev.isElevatedAdmin,
                      timestamp: winScan.timestamp ?? prev.lastScanTimestamp,
                      scanData: winScan.scanData as RawWindowsScanPayload,
                      scanError: winScan.scanFailed ? winScan.reason || 'Scan fehlgeschlagen' : null,
                      log: winScan.log,
                    },
                    prev.consoleLogs,
                    prev.lastVerificationDiff
                  )
                );
              });
            }
          })
        : () => {};

    void bridge
      .getEnvironment()
      .then(async (env) => {
        if (cancelled) return;
        setElectronEnv(env);
        setAutostartEnabled(Boolean(env.autostartEnabled));
        if (env.isElectron && env.isWindows) {
          setIsScanning(true);
          try {
            const winScan = await bridge.scanSystem();
            if (cancelled) return;
            if (winScan.supported && winScan.scanData) {
              const liveState = mapWindowsScanToSystemState({
                isAdmin: winScan.isAdmin ?? env.isAdmin,
                timestamp: winScan.timestamp ?? new Date().toLocaleTimeString('de-DE'),
                scanData: winScan.scanData as RawWindowsScanPayload,
                scanError: winScan.scanFailed ? winScan.reason || 'Scan fehlgeschlagen' : null,
                log: winScan.log,
              });
              setSystemState(liveState);
              if (winScan.scanFailed && winScan.reason) {
                setNotice({ tone: 'warn', text: `Live-Scan-Fehler: ${winScan.reason}` });
              }
            } else {
              setSystemState((prev) => ({
                ...prev,
                isElevatedAdmin: env.isAdmin,
                scanError: winScan.reason ?? 'Windows-Scan lieferte keine Daten.',
              }));
            }
          } catch (err) {
            if (!cancelled) {
              const msg = err instanceof Error ? err.message : 'Unbekannter Scanner-Fehler';
              setSystemState((prev) => ({
                ...prev,
                isElevatedAdmin: env.isAdmin,
                scanError: msg,
              }));
            }
          } finally {
            if (!cancelled) setIsScanning(false);
          }
        } else {
          setSystemState(createScenarioState('default_issues'));
          setIsScanning(false);
        }
      })
      .catch(() => {
        if (!cancelled) {
          setSystemState(createScenarioState('default_issues'));
          setIsScanning(false);
        }
      });

    return () => {
      cancelled = true;
      unsubscribeTray();
    };
  }, []);

  const healthReport = useMemo(
    () => calculateHealthIndex(systemState),
    [systemState]
  );

  const activeNav = NAV_ITEMS.find((n) => n.id === activeTab) ?? NAV_ITEMS[0];
  const activeHidCount = systemState.devices.filter((d) => d.isActiveInputDevice).length;

  const showNotice = (tone: 'info' | 'success' | 'warn', text: string) => {
    setNotice({ tone, text });
  };

  const dispatchElectronRepair = async (
    reason: string,
    actions: ElectronRepairAction[],
    isDryRun: boolean
  ): Promise<{
    response: ElectronRepairResponse | null;
    rescanState: SystemState | null;
  }> => {
    const bridge = getElectronBridge();
    if (!bridge || !isElectronWindows || actions.length === 0) {
      return { response: null, rescanState: null };
    }
    setIsScanning(true);
    setConsoleOpen(true);
    try {
      const response = await bridge.runRepair({
        reason,
        dryRun: isDryRun,
        actions,
      });
      const ipcLogs: ConsoleLogEntry[] = (response.logs ?? []).map((entry, idx) => ({
        id: `win-ipc-${Date.now()}-${idx}`,
        timestamp: entry.timestamp,
        command: entry.command,
        returnCode: entry.returnCode,
        mode: entry.mode,
        output: entry.output,
      }));

      let rescanState: SystemState | null = null;
      if (!isDryRun) {
        const rescan = await bridge.scanSystem();
        if (rescan.supported && rescan.scanData) {
          rescanState = mapWindowsScanToSystemState(
            {
              isAdmin: rescan.isAdmin ?? systemState.isElevatedAdmin,
              timestamp: rescan.timestamp ?? new Date().toLocaleTimeString('de-DE'),
              scanData: rescan.scanData as RawWindowsScanPayload,
              scanError: rescan.scanFailed ? rescan.reason || 'Re-Scan fehlgeschlagen' : null,
              log: rescan.log,
            },
            [...systemState.consoleLogs, ...ipcLogs],
            systemState.lastVerificationDiff
          );
          setSystemState(rescanState);
        } else if (ipcLogs.length > 0) {
          setSystemState((prev) => ({
            ...prev,
            consoleLogs: [...prev.consoleLogs, ...ipcLogs],
          }));
        }
      } else if (ipcLogs.length > 0) {
        setSystemState((prev) => ({
          ...prev,
          consoleLogs: [...prev.consoleLogs, ...ipcLogs],
        }));
      }

      showNotice(
        isDryRun ? 'info' : response.success ? 'success' : 'warn',
        response.summary
      );
      return { response, rescanState };
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unbekannter IPC-Fehler';
      showNotice('warn', `Electron-Reparatur-Bridge meldete Fehler: ${msg}`);
      return { response: null, rescanState: null };
    } finally {
      setIsScanning(false);
    }
  };

  const handleScenarioChange = (nextScenario: DiagnosticScenarioId) => {
    if (isElectronWindows) return;
    setScenarioId(nextScenario);
    setSystemState(createScenarioState(nextScenario));
    setUnlockedWhitelistIds([]);
    showNotice('info', `Diagnose-Profil geladen: ${createScenarioState(nextScenario).scenarioLabel}`);
  };

  const handleDeepScan = async () => {
    setIsScanning(true);
    const bridge = getElectronBridge();
    if (isElectronWindows && bridge) {
      try {
        const winScan = await bridge.scanSystem();
        if (winScan.supported && winScan.scanData) {
          setSystemState((prev) =>
            mapWindowsScanToSystemState(
              {
                isAdmin: winScan.isAdmin ?? prev.isElevatedAdmin,
                timestamp: winScan.timestamp ?? new Date().toLocaleTimeString('de-DE'),
                scanData: winScan.scanData as RawWindowsScanPayload,
                scanError: winScan.scanFailed ? winScan.reason || 'Scan fehlgeschlagen' : null,
                log: winScan.log,
              },
              prev.consoleLogs,
              prev.lastVerificationDiff
            )
          );
          setIsScanning(false);
          showNotice(
            winScan.scanFailed ? 'warn' : 'success',
            winScan.scanFailed
              ? `Live-Scan mit Warnungen abgeschlossen: ${winScan.reason ?? 'Details im Log'}`
              : 'Live-Windows-Bluetooth-Systemscan abgeschlossen.'
          );
          return;
        }
      } catch {
        // Surface error cleanly below
      }
      setIsScanning(false);
      showNotice('warn', 'Live-Windows-Scan konnte nicht abgeschlossen werden.');
      return;
    }

    setTimeout(() => {
      setSystemState((prev) => ({
        ...prev,
        lastScanTimestamp: new Date().toLocaleTimeString('de-DE'),
        consoleLogs: [
          ...prev.consoleLogs,
          {
            id: `scan-${Date.now()}`,
            timestamp: new Date().toLocaleTimeString('de-DE'),
            command:
              'SetupDiGetClassDevsW(ALLCLASSES) + RegQueryValueExW(ComDB) + pnputil /enum-drivers',
            returnCode: prev.hasBluetoothAdapter ? 0 : 259,
            mode: 'SCAN',
            output: prev.hasBluetoothAdapter
              ? `Tiefenanalyse abgeschlossen: ${prev.devices.length} PnP-Instanzen, ${prev.comPorts.filter((c) => c.isOrphanedBlocked).length} blockierte BT-COM-Ports, Health Index ${calculateHealthIndex(prev).score}/100.`
              : 'Kein Bluetooth-Host-Controller erkannt.',
          },
        ],
      }));
      setIsScanning(false);
      showNotice('info', 'Tiefenanalyse erfolgreich aktualisiert (Read-Only).');
    }, 280);
  };

  const handleAutoFixAll = async () => {
    const bridge = getElectronBridge();
    if (isElectronWindows && bridge && typeof bridge.runAutoFix === 'function') {
      setIsScanning(true);
      setConsoleOpen(true);
      try {
        const beforeHealth = calculateHealthIndex(systemState).score;
        const beforeSecurity = evaluateBluetoothSecurity(
          systemState.securityPolicy,
          systemState.eventLogs
        ).score;

        const res = await bridge.runAutoFix({
          dryRun,
          keySize: 16,
          disableHandsFreeConflict,
        });

        const ipcLogs: ConsoleLogEntry[] = (res.logs ?? []).map((entry, idx) => ({
          id: `win-autofix-${Date.now()}-${idx}`,
          timestamp: entry.timestamp,
          command: entry.command,
          returnCode: entry.returnCode,
          mode: entry.mode,
          output: entry.output,
        }));

        if (!dryRun && res.afterScan?.supported && res.afterScan.scanData) {
          const mappedAfter = mapWindowsScanToSystemState(
            {
              isAdmin: res.afterScan.isAdmin ?? systemState.isElevatedAdmin,
              timestamp: res.afterScan.timestamp ?? new Date().toLocaleTimeString('de-DE'),
              scanData: res.afterScan.scanData as RawWindowsScanPayload,
              scanError: res.afterScan.scanFailed
                ? res.afterScan.reason || 'Re-Scan fehlgeschlagen'
                : null,
            },
            [...systemState.consoleLogs, ...ipcLogs]
          );
          const afterHealth = calculateHealthIndex(mappedAfter).score;
          const afterSecurity = evaluateBluetoothSecurity(
            mappedAfter.securityPolicy,
            mappedAfter.eventLogs
          ).score;

          const diff: RepairVerificationDiff = {
            timestamp: mappedAfter.lastScanTimestamp,
            reason: '1-Klick-Vollautomatischer-AutoFix (Windows Live)',
            beforeHealthScore: beforeHealth,
            afterHealthScore: afterHealth,
            beforeSecurityScore: beforeSecurity,
            afterSecurityScore: afterSecurity,
            removedDevicesCount: res.counts?.removedGhosts ?? 0,
            freedComPortsCount: res.counts?.freedComPorts ?? 0,
            removedDriversCount: res.counts?.removedDrivers ?? 0,
            hardenedPoliciesCount: res.counts?.hardenedPolicies ?? 6,
            backupFolder: res.backupFolder ?? 'Übersprungen (kein Registry-Eingriff)',
          };

          const liveDiagnostics =
            afterHealth < 100
              ? res.remainingDiagnostics && res.remainingDiagnostics.length > 0
                ? res.remainingDiagnostics
                : []
              : [];
          const diagNote =
            liveDiagnostics.length > 0 ? ` Blocker: ${liveDiagnostics[0]}` : '';

          setSystemState({
            ...mappedAfter,
            lastVerificationDiff: diff,
          });
          showNotice(
            res.success && afterHealth === 100 ? 'success' : 'warn',
            `Live-Auto-Fix abgeschlossen (${res.passesExecuted ?? 1} Durchlauf): Health Index ${beforeHealth} → ${afterHealth}, Security ${beforeSecurity} → ${afterSecurity}.${diagNote}`
          );
        } else {
          setSystemState((prev) => ({
            ...prev,
            consoleLogs: [...prev.consoleLogs, ...ipcLogs],
          }));
          showNotice(dryRun ? 'info' : 'warn', res.summary);
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Unbekannter IPC-Fehler';
        showNotice('warn', `Auto-Fix meldete Fehler: ${msg}`);
      } finally {
        setIsScanning(false);
      }
      return;
    }

    // Browser Mode (or unit-tested deterministic chain)
    const result = executeAutoFixChain(systemState, {
      keySize: 16,
      disableHandsFreeConflict,
      unlockedWhitelistIds,
      dryRun,
    });
    setSystemState(result.nextState);
    setConsoleOpen(true);
    showNotice(dryRun ? 'info' : 'success', result.summaryMessage);
  };

  const handlePreset = async (preset: 'pairing_loop' | 'audio_fix' | 'com_ports') => {
    if (isElectronWindows) {
      const actions: ElectronRepairAction[] = [];
      if (preset === 'pairing_loop') {
        systemState.devices
          .filter(
            (d) =>
              !d.isPresent &&
              !d.isActiveInputDevice &&
              (d.status === 'ghost' || d.hasPairingLoopArtifact) &&
              canCleanDevice(d, unlockedWhitelistIds)
          )
          .forEach((d) => actions.push({ type: 'remove_device', instanceId: d.instanceId }));
        actions.push({ type: 'clean_ble_cache' });
        actions.push({ type: 'service_restart', serviceName: 'bthserv' });
        actions.push({ type: 'service_restart', serviceName: 'DeviceAssociationService' });
        actions.push({ type: 'scan_devices' });
        actions.push({
          type: 'settle_pnp',
          delayMs: 3000,
          reason: 'Pairing- & BLE-Cache-Settle vor Re-Scan',
        });
      } else if (preset === 'audio_fix') {
        systemState.devices
          .filter((d) => d.isOrphanAudioEndpoint && canCleanDevice(d, unlockedWhitelistIds))
          .forEach((d) => actions.push({ type: 'remove_device', instanceId: d.instanceId }));
        if (disableHandsFreeConflict) {
          actions.push({ type: 'disable_hfp_sco' });
        } else if (systemState.securityPolicy.handsFreeScoDisabled) {
          actions.push({ type: 'enable_hfp_sco' });
        }
        actions.push({ type: 'service_restart', serviceName: 'bthserv' });
        actions.push({ type: 'service_restart', serviceName: 'BthAvctpSvc' });
        actions.push({ type: 'service_restart', serviceName: 'BTAGService' });
        actions.push({ type: 'service_restart', serviceName: 'Audiosrv' });
        actions.push({ type: 'scan_devices' });
        actions.push({
          type: 'settle_pnp',
          delayMs: 3000,
          reason: 'A2DP/AVRCP/HFP Handle-Settle vor Re-Scan',
        });
      } else if (preset === 'com_ports') {
        const ports = systemState.comPorts
          .filter((c) => c.isOrphanedBlocked)
          .map((c) => c.portNumber);
        if (ports.length > 0) actions.push({ type: 'clear_com_ports', ports });
        systemState.devices
          .filter(
            (d) =>
              !d.isPresent &&
              !d.isActiveInputDevice &&
              (d.enumerator === 'BTHMODEM' ||
                d.deviceClass === 'Ports' ||
                (d.comPort !== undefined && ports.includes(d.comPort)))
          )
          .forEach((d) => actions.push({ type: 'remove_device', instanceId: d.instanceId }));
        if (actions.length > 0) {
          actions.push({
            type: 'settle_pnp',
            delayMs: 1500,
            reason: 'ComDB & serielle PnP-Instanzen Settle',
          });
        }
      }

      if (actions.length === 0) {
        showNotice('info', 'Keine offenen Probleme für dieses Profil auf dem System erkannt.');
        return;
      }
      await dispatchElectronRepair(`Preset: ${preset}`, actions, dryRun);
      return;
    }

    const res = executeCleanup(systemState, {
      mode: preset,
      unlockedWhitelistIds,
      disableHandsFreeConflict: preset === 'audio_fix' ? disableHandsFreeConflict : false,
      dryRun,
    });
    setSystemState(res.nextState);
    setConsoleOpen(true);
    showNotice(dryRun ? 'info' : 'success', res.summaryMessage);
  };

  const handleCleanSelected = async (deviceIds: string[]) => {
    const selectedTargets = systemState.devices.filter(
      (d) => deviceIds.includes(d.id) && canCleanDevice(d, unlockedWhitelistIds)
    );

    if (isElectronWindows) {
      if (selectedTargets.length === 0) {
        showNotice(
          'warn',
          'Keine entfernbaren Geräte ausgewählt (aktive HID-Eingabegeräte sind geschützt).'
        );
        return;
      }
      const actions: ElectronRepairAction[] = [
        ...selectedTargets.map((d) => ({
          type: 'remove_device' as const,
          instanceId: d.instanceId,
        })),
        {
          type: 'settle_pnp',
          delayMs: 1500,
          reason: 'PnP-Geräteentfernung Settle vor Re-Scan',
        },
      ];
      await dispatchElectronRepair('Ausgewählte Geräte entfernen', actions, dryRun);
      return;
    }

    const res = executeCleanup(systemState, {
      mode: 'selected',
      selectedDeviceIds: deviceIds,
      unlockedWhitelistIds,
      dryRun,
    });
    setSystemState(res.nextState);
    setConsoleOpen(true);
    showNotice(dryRun ? 'info' : 'success', res.summaryMessage);
  };

  const handleSingleDeviceAction = async (
    device: BluetoothDevice,
    action: 'restart' | 'enable' | 'usb_power' | 'remove'
  ) => {
    if (action === 'remove' && !canCleanDevice(device, unlockedWhitelistIds)) {
      showNotice(
        'warn',
        `„${device.friendlyName}“ ist als aktives Eingabegerät geschützt. Erst Whitelist entsperren.`
      );
      return;
    }

    if (isElectronWindows) {
      const actions: ElectronRepairAction[] = [];
      if (action === 'restart') {
        actions.push({ type: 'restart_device', instanceId: device.instanceId });
        actions.push({ type: 'settle_pnp', delayMs: 2000, reason: 'Geräte-Neustart Settle' });
      } else if (action === 'enable') {
        actions.push({ type: 'enable_device', instanceId: device.instanceId });
        actions.push({ type: 'settle_pnp', delayMs: 2000, reason: 'Geräte-Aktivierung Settle' });
      } else if (action === 'usb_power') {
        actions.push({ type: 'disable_usb_selective_suspend', instanceId: device.instanceId });
        actions.push({ type: 'restart_device', instanceId: device.instanceId });
        actions.push({ type: 'settle_pnp', delayMs: 2500, reason: 'USB-Selective-Suspend-Reset' });
      } else if (action === 'remove') {
        actions.push({ type: 'remove_device', instanceId: device.instanceId });
        actions.push({ type: 'settle_pnp', delayMs: 1500, reason: 'Ghost-Entfernung Settle' });
      }
      await dispatchElectronRepair(
        `Geräteaktion (${action}): ${device.friendlyName}`,
        actions,
        dryRun
      );
      return;
    }

    // Browser Workbench mode
    if (action === 'remove') {
      await handleCleanSelected([device.id]);
      return;
    }
    const res = applyTroubleshooterFix(systemState, device.id, dryRun);
    const nextState: SystemState =
      action === 'usb_power' && !dryRun
        ? {
            ...res.nextState,
            securityPolicy: {
              ...res.nextState.securityPolicy,
              usbSelectiveSuspendOptimized: true,
            },
          }
        : res.nextState;
    setSystemState(nextState);
    setConsoleOpen(true);
    showNotice(dryRun ? 'info' : 'success', res.message);
  };

  const handleFreeComPorts = async (ports?: number[]) => {
    const targetPorts =
      ports && ports.length > 0
        ? ports
        : systemState.comPorts.filter((c) => c.isOrphanedBlocked).map((c) => c.portNumber);

    if (isElectronWindows) {
      const actions: ElectronRepairAction[] = [];
      if (targetPorts.length > 0) {
        actions.push({ type: 'clear_com_ports', ports: targetPorts });
      }
      systemState.devices
        .filter(
          (d) =>
            !d.isPresent &&
            !d.isActiveInputDevice &&
            d.comPort !== undefined &&
            targetPorts.includes(d.comPort)
        )
        .forEach((d) => actions.push({ type: 'remove_device', instanceId: d.instanceId }));

      if (actions.length === 0) {
        showNotice('info', 'Keine verwaisten Bluetooth-COM-Ports zum Freigeben gefunden.');
        return;
      }
      actions.push({
        type: 'settle_pnp',
        delayMs: 1500,
        reason: 'ComDB-Bereinigung Settle vor Re-Scan',
      });
      await dispatchElectronRepair('Verwaiste COM-Ports freigeben', actions, dryRun);
      return;
    }

    const res = executeCleanup(systemState, {
      mode: 'com_ports',
      selectedComPorts: ports,
      unlockedWhitelistIds,
      dryRun,
    });
    setSystemState(res.nextState);
    setConsoleOpen(true);
    showNotice(dryRun ? 'info' : 'success', res.summaryMessage);
  };

  const handleTroubleshooter = async (deviceId: string): Promise<TroubleshooterOutcome> => {
    const targetDevice = systemState.devices.find((d) => d.id === deviceId);
    if (!targetDevice) {
      return {
        success: false,
        message: 'Das ausgewählte Gerät ist im aktuellen Scan nicht mehr vorhanden.',
      };
    }

    if (isElectronWindows) {
      const plan = buildTroubleshooterPlan(targetDevice);
      const actions: ElectronRepairAction[] = [];
      if (plan.problemInfo.recommendedAction === 'remove_ghost') {
        actions.push({ type: 'remove_device', instanceId: targetDevice.instanceId });
        actions.push({ type: 'settle_pnp', delayMs: 1500, reason: 'Code 45 Ghost-Entfernung Settle' });
      } else if (plan.problemInfo.recommendedAction === 'enable_device') {
        actions.push({ type: 'enable_device', instanceId: targetDevice.instanceId });
        actions.push({ type: 'settle_pnp', delayMs: 2500, reason: 'Code 22 Geräte-Aktivierung Settle' });
      } else if (plan.problemInfo.recommendedAction === 'rescan_drivers') {
        actions.push({ type: 'scan_devices' });
        actions.push({ type: 'restart_device', instanceId: targetDevice.instanceId });
        actions.push({ type: 'service_start', serviceName: 'bthserv' });
        actions.push({ type: 'settle_pnp', delayMs: 3000, reason: 'Treiber-Rescan Settle' });
      } else if (plan.problemInfo.recommendedAction === 'restart_device') {
        if (targetDevice.problemCode === 10 || targetDevice.problemCode === 43) {
          actions.push({
            type: 'disable_usb_selective_suspend',
            instanceId: targetDevice.instanceId,
          });
        }
        actions.push({ type: 'restart_device', instanceId: targetDevice.instanceId });
        actions.push({ type: 'service_start', serviceName: 'bthserv' });
        actions.push({ type: 'settle_pnp', delayMs: 3000, reason: 'Code 10/43 Geräte-Neustart Settle' });
      } else {
        actions.push({ type: 'restart_device', instanceId: targetDevice.instanceId });
        actions.push({ type: 'settle_pnp', delayMs: 2000, reason: 'Geräte-Reset Settle' });
      }

      const { response, rescanState } = await dispatchElectronRepair(
        `Fehler-Assistent (${targetDevice.friendlyName})`,
        actions,
        dryRun
      );

      if (dryRun) {
        return {
          success: true,
          verifiedCode: targetDevice.problemCode,
          message: response?.summary ?? '[Dry-Run] Fehlerbehebungs-Playbook simuliert.',
        };
      }

      if (rescanState) {
        const afterDev = rescanState.devices.find(
          (d) => d.instanceId.toLowerCase() === targetDevice.instanceId.toLowerCase()
        );
        if (plan.problemInfo.recommendedAction === 'remove_ghost') {
          if (!afterDev) {
            return {
              success: true,
              verifiedCode: null,
              message: `Verifiziert: Ghost-Instanz „${targetDevice.friendlyName}“ wurde vollständig aus Windows entfernt.`,
            };
          }
          return {
            success: false,
            verifiedCode: afterDev.problemCode,
            message: `Windows listet „${targetDevice.friendlyName}“ nach Re-Scan weiterhin (Code ${afterDev.problemCode}). Details im Konsolenlog.`,
          };
        }

        if (!afterDev) {
          return {
            success: true,
            verifiedCode: null,
            message: `Verifiziert: Fehlerhafte Instanz „${targetDevice.friendlyName}“ tritt nach Windows-Re-Scan nicht mehr auf.`,
          };
        }
        if (afterDev.problemCode === 0) {
          return {
            success: true,
            verifiedCode: 0,
            message: `Verifiziert: „${targetDevice.friendlyName}“ meldet nach Windows-Re-Scan nun Code 0 (Fehlerfrei).`,
          };
        }
        return {
          success: false,
          verifiedCode: afterDev.problemCode,
          message: `Windows meldet nach Reparatur & Re-Scan weiterhin Code ${afterDev.problemCode} für „${targetDevice.friendlyName}“. Details im Konsolenlog (ggf. Hardware-Kaltstart oder Treiber-Neuinstallation erforderlich).`,
        };
      }

      return {
        success: Boolean(response?.success),
        verifiedCode: targetDevice.problemCode,
        message: response?.summary ?? 'Reparaturstatus konnte nicht per Re-Scan verifiziert werden.',
      };
    }

    const res = applyTroubleshooterFix(systemState, deviceId, dryRun);
    setSystemState(res.nextState);
    setConsoleOpen(true);
    showNotice(dryRun ? 'info' : 'success', res.message);
    const afterDev = res.nextState.devices.find((d) => d.id === deviceId);
    return {
      success: res.success,
      verifiedCode: afterDev ? afterDev.problemCode : null,
      message: res.message,
    };
  };

  const handleServiceAction = async (
    serviceName: string,
    action: 'start' | 'stop' | 'restart'
  ) => {
    if (isElectronWindows) {
      const actionType: ElectronRepairAction['type'] =
        action === 'start'
          ? 'service_start'
          : action === 'stop'
            ? 'service_stop'
            : 'service_restart';
      await dispatchElectronRepair(
        `Dienst ${serviceName} (${action})`,
        [
          { type: actionType, serviceName },
          { type: 'settle_pnp', delayMs: 1200, reason: `Dienststatus ${serviceName} verifizieren` },
        ],
        dryRun
      );
      return;
    }

    const next = toggleServiceAction(systemState, serviceName, action, dryRun);
    setSystemState(next);
    setConsoleOpen(true);
    showNotice(
      dryRun ? 'info' : 'success',
      `${dryRun ? '[Dry-Run] ' : ''}Dienst ${serviceName}: Aktion „${action}“ ausgeführt.`
    );
  };

  const handleResetStack = async () => {
    if (isElectronWindows) {
      const hostAdapters = systemState.devices.filter(
        (d) =>
          d.isPresent &&
          !d.isActiveInputDevice &&
          d.deviceClass === 'Bluetooth' &&
          d.enumerator === 'USB'
      );
      const actions: ElectronRepairAction[] = [
        { type: 'service_restart', serviceName: 'bthserv' },
        { type: 'service_restart', serviceName: 'BthAvctpSvc' },
        { type: 'service_restart', serviceName: 'BTAGService' },
        { type: 'service_restart', serviceName: 'DeviceAssociationService' },
        { type: 'service_restart', serviceName: 'Audiosrv' },
        ...hostAdapters.map((d) => ({
          type: 'restart_device' as const,
          instanceId: d.instanceId,
        })),
        { type: 'scan_devices' },
        {
          type: 'settle_pnp',
          delayMs: 3000,
          reason: 'Bluetooth-Stack, Host-Adapter & Audio-Handle-Settle vor Re-Scan',
        },
      ];
      await dispatchElectronRepair('Bluetooth-Stack-Neustart', actions, dryRun);
      return;
    }

    const next = resetBluetoothStack(systemState, dryRun);
    setSystemState(next);
    setConsoleOpen(true);
    showNotice(
      dryRun ? 'info' : 'success',
      dryRun
        ? 'Dry-Run: Bluetooth-Stack-Neustartsequenz erfolgreich simuliert.'
        : 'Bluetooth-Stack & Dienste sauber neu gestartet und verifiziert.'
    );
  };

  const handleRemoveDriver = async (publishedName: string) => {
    const pkg = systemState.driverPackages.find((p) => p.publishedName === publishedName);
    if (isElectronWindows) {
      if (!pkg || pkg.inUse) {
        showNotice(
          'warn',
          `Treiberpaket ${publishedName} ist aktiv eingebunden und wird aus Sicherheitsgründen nicht gelöscht (kein /force).`
        );
        return;
      }
      await dispatchElectronRepair(
        `DriverStore-Hygiene (${publishedName})`,
        [{ type: 'delete_driver', publishedName }],
        dryRun
      );
      return;
    }

    const next = removeDriverPackage(systemState, publishedName, dryRun);
    setSystemState(next);
    setConsoleOpen(true);
    showNotice(
      dryRun ? 'info' : 'success',
      `${dryRun ? '[Dry-Run] ' : ''}Treiberpaket ${publishedName} sicher ohne /force verarbeitet.`
    );
  };

  const handleApplySecurityHardening = async (options: SecurityHardeningOptions) => {
    if (isElectronWindows) {
      await dispatchElectronRepair(
        'Security-Hardening (NIST/Anti-KNOB)',
        [
          {
            type: 'harden_security',
            keySize: options.keySize,
            disableDiscoverable: options.disableDiscoverable,
            disableAdvertising: options.disableAdvertising,
            disablePrepairing: options.disablePrepairing,
            disableProximal: options.disableProximal,
          },
        ],
        options.dryRun
      );
      return;
    }

    const res = applySecurityHardening(systemState, options);
    setSystemState(res.nextState);
    setConsoleOpen(true);
    showNotice(options.dryRun ? 'info' : 'success', res.message);
  };

  const handleRollbackSecurity = async () => {
    const bridge = getElectronBridge();
    if (isElectronWindows && bridge) {
      setIsScanning(true);
      setConsoleOpen(true);
      try {
        const ipcRes = await bridge.rollbackSecurity({ dryRun });
        const ipcLogs: ConsoleLogEntry[] = (ipcRes.logs ?? []).map((entry, idx) => ({
          ...entry,
          id: `win-rollback-${Date.now()}-${idx}`,
        }));

        if (!dryRun) {
          const rescan = await bridge.scanSystem();
          if (rescan.supported && rescan.scanData) {
            setSystemState((prev) =>
              mapWindowsScanToSystemState(
                {
                  isAdmin: rescan.isAdmin ?? prev.isElevatedAdmin,
                  timestamp: rescan.timestamp ?? new Date().toLocaleTimeString('de-DE'),
                  scanData: rescan.scanData as RawWindowsScanPayload,
                  scanError: rescan.scanFailed ? rescan.reason || 'Re-Scan fehlgeschlagen' : null,
                  log: rescan.log,
                },
                [...prev.consoleLogs, ...ipcLogs],
                prev.lastVerificationDiff
              )
            );
          } else if (ipcLogs.length > 0) {
            setSystemState((prev) => ({
              ...prev,
              consoleLogs: [...prev.consoleLogs, ...ipcLogs],
            }));
          }
        } else if (ipcLogs.length > 0) {
          setSystemState((prev) => ({
            ...prev,
            consoleLogs: [...prev.consoleLogs, ...ipcLogs],
          }));
        }

        showNotice(
          dryRun ? 'info' : ipcRes.success ? 'success' : 'warn',
          ipcRes.summary
        );
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Unbekannter IPC-Fehler';
        showNotice('warn', `Rollback fehlgeschlagen: ${msg}`);
      } finally {
        setIsScanning(false);
      }
      return;
    }

    const res = rollbackSecurityHardening(systemState, dryRun);
    setSystemState(res.nextState);
    setConsoleOpen(true);
    showNotice(dryRun ? 'info' : 'success', res.message);
  };

  const handleManualBackup = async () => {
    const bridge = getElectronBridge();
    if (isElectronWindows && bridge && typeof bridge.createBackup === 'function') {
      setIsScanning(true);
      setConsoleOpen(true);
      try {
        const res = await bridge.createBackup({
          reason: 'Manueller Sicherheits-Snapshot',
          dryRun,
        });
        const ipcLogs: ConsoleLogEntry[] = (res.logs ?? []).map((entry, idx) => ({
          ...entry,
          id: `win-bak-${Date.now()}-${idx}`,
        }));
        setSystemState((prev) => ({
          ...prev,
          backups: Array.isArray(res.backups) ? res.backups : prev.backups,
          consoleLogs: [...prev.consoleLogs, ...ipcLogs],
        }));
        showNotice(dryRun ? 'info' : res.ok ? 'success' : 'warn', res.summary);
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Backup-IPC-Fehler';
        showNotice('warn', `Backup konnte nicht erstellt werden: ${msg}`);
      } finally {
        setIsScanning(false);
      }
      return;
    }

    const bak = createBackupSnapshot(systemState, 'Manueller Sicherheits-Snapshot', false);
    setSystemState((prev) => ({
      ...prev,
      backups: [bak, ...prev.backups],
      consoleLogs: [
        ...prev.consoleLogs,
        {
          id: `bak-log-${Date.now()}`,
          timestamp: bak.timestamp,
          command: `reg.exe export COM Name Arbiter & BTHPORT -> ./${bak.folderName}/`,
          returnCode: 0,
          mode: 'BACKUP',
          output: `Manuelles Backup erfolgreich gesichert (${bak.sizeKb} KB).`,
        },
      ],
    }));
    showNotice('success', `Snapshot gespeichert unter ./${bak.folderName}/`);
  };

  const handleDownloadRepairScript = () => {
    const script = generateRepairPowerShellScript(systemState, {
      includeModule1Ghosts: true,
      includeModule2ComDb: true,
      includeModule3AudioAndPairing: true,
      includeModule4ProblemCodes: true,
      includeModule5DriverStore: true,
      includeModule6SecurityHardening: true,
      keySize: systemState.securityPolicy.minimumEncryptionKeySize === 7 ? 7 : 16,
      disableHandsFreeConflict,
      disableDiscoverable: true,
      disableAdvertising: true,
      disablePrepairing: true,
      disableProximal: true,
      unlockedHidIds: unlockedWhitelistIds,
    });
    triggerTextDownload('BT-Sanitizer-AutoFix.ps1', script, 'text/plain;charset=utf-8');
    showNotice(
      'success',
      'BT-Sanitizer-AutoFix.ps1 heruntergeladen. Startet unter Windows automatisch mit UAC-Elevation im Live-Modus.'
    );
  };

  const handleExportAuditReport = (format: 'markdown' | 'json' | 'csv') => {
    const content = exportAuditReport(systemState, format);
    const ext = format === 'markdown' ? 'md' : format;
    const mime =
      format === 'json'
        ? 'application/json'
        : format === 'csv'
          ? 'text/csv;charset=utf-8'
          : 'text/markdown;charset=utf-8';
    triggerTextDownload(`bt-sanitizer-audit-report.${ext}`, content, mime);
    showNotice('success', `Audit-Bericht (.${ext}) heruntergeladen.`);
  };

  const handleOpenBackupsFolder = (subfolder?: string) => {
    const bridge = getElectronBridge();
    if (bridge) {
      void bridge.openBackupsFolder(subfolder).then((res) => {
        if (!res.ok && res.error) {
          showNotice('warn', `Backup-Ordner konnte nicht geöffnet werden: ${res.error}`);
        }
      });
    } else {
      showNotice(
        'info',
        'In der Windows-Desktop-.exe öffnet diese Schaltfläche direkt %LOCALAPPDATA%\\Sanizer\\backups.'
      );
    }
  };

  const handleOpenLatestLog = () => {
    const bridge = getElectronBridge();
    if (bridge && typeof bridge.openLatestLog === 'function') {
      void bridge.openLatestLog();
    } else {
      setConsoleOpen(true);
      showNotice(
        'info',
        'Lokales Konsolenprotokoll geöffnet (in der Windows-.exe: %LOCALAPPDATA%\\Sanizer\\logs).'
      );
    }
  };

  const handleToggleAutostart = async (nextEnabled: boolean) => {
    const bridge = getElectronBridge();
    if (isElectronWindows && bridge && typeof bridge.setAutostart === 'function') {
      const res = await bridge.setAutostart(nextEnabled);
      setAutostartEnabled(Boolean(res.enabled));
      showNotice(res.ok ? 'success' : 'warn', res.message);
      return;
    }
    setAutostartEnabled(nextEnabled);
    showNotice(
      'info',
      nextEnabled
        ? 'Autostart (\\SanizerAutoGuard) vorgemerkt — wird in der Windows-.exe per Aufgabenplanung registriert.'
        : 'Autostart (\\SanizerAutoGuard) deaktiviert.'
    );
  };

  const handleUninstallCleanup = async (removeBackups: boolean) => {
    const bridge = getElectronBridge();
    if (isElectronWindows && bridge && typeof bridge.runUninstallCleanup === 'function') {
      const res = await bridge.runUninstallCleanup({ removeLogs: true, removeBackups });
      setAutostartEnabled(false);
      showNotice(res.ok ? 'success' : 'warn', res.summary);
      return;
    }
    setAutostartEnabled(false);
    setSystemState((prev) => ({
      ...prev,
      consoleLogs: [
        ...prev.consoleLogs,
        {
          id: `cleanup-${Date.now()}`,
          timestamp: new Date().toLocaleTimeString('de-DE'),
          command: 'sanizer.exe --uninstall-cleanup',
          returnCode: 0,
          mode: 'LIVE',
          output:
            'Task \\SanizerAutoGuard entfernt, App-Logs & Config bereinigt; Backups unter %LOCALAPPDATA%\\Sanizer\\backups bleiben erhalten.',
        },
      ],
    }));
    showNotice(
      'success',
      'Bereinigung (--uninstall-cleanup) ausgeführt: Autostart entfernt, Backups bleiben sicher erhalten.'
    );
  };

  const handleCopyConsole = async () => {
    const text = systemState.consoleLogs
      .map((l) => `[${l.timestamp}] [${l.mode}] RC=${l.returnCode} $ ${l.command}\n  ${l.output}`)
      .join('\n');
    try {
      await navigator.clipboard.writeText(text);
      showNotice('info', 'Konsolenprotokoll in die Zwischenablage kopiert.');
    } catch {
      showNotice('warn', 'Zwischenablage im Browser-Kontext nicht verfügbar.');
    }
  };

  const renderSidebarContent = () => (
    <div className="flex flex-col h-full">
      {/* Brand Header */}
      <div className="px-4 h-14 flex items-center justify-between border-b border-[#1A2334] shrink-0">
        <div className="flex items-center gap-2.5 min-w-0">
          <div className="w-7 h-7 rounded-md bg-[#192844] border border-[#2B4778] flex items-center justify-center shrink-0">
            <Bluetooth className="w-4 h-4 text-[#60A5FA]" aria-hidden="true" />
          </div>
          <span className="text-sm font-bold tracking-tight text-[#F4F7FC] whitespace-nowrap">
            BT-Sanitizer Pro
          </span>
        </div>
        <button
          type="button"
          onClick={() => setMobileMenuOpen(false)}
          aria-label="Navigation schließen"
          className="lg:hidden p-1 text-[#8B9BB6] hover:text-white"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      {/* Primary Navigation */}
      <nav aria-label="Hauptnavigation" className="p-3 space-y-1 flex-1 overflow-y-auto">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const isActive = activeTab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => {
                setActiveTab(item.id);
                setMobileMenuOpen(false);
              }}
              aria-current={isActive ? 'page' : undefined}
              className={`w-full flex items-center gap-2.5 px-3 py-2 rounded-md text-xs font-medium transition-colors whitespace-nowrap ${
                isActive
                  ? 'bg-[#192740] text-white'
                  : 'text-[#8F9FB8] hover:bg-[#141C2B] hover:text-[#E6ECF5]'
              }`}
            >
              <Icon
                className={`w-4 h-4 shrink-0 ${
                  isActive ? 'text-[#60A5FA]' : 'text-[#6F809C]'
                }`}
                aria-hidden="true"
              />
              <span className="truncate">{item.label}</span>
            </button>
          );
        })}
      </nav>

      {/* Bottom Controls: Live Status (EXE) or Workbench Profile (Browser) */}
      <div className="p-3.5 border-t border-[#1A2334] space-y-3 bg-[#0D131F]">
        {isElectronWindows ? (
          <div className="space-y-1">
            <div className="text-[11px] font-medium text-[#4ADE80]">
              Windows-Live-Diagnose (Echtdaten)
            </div>
            <div className="text-[11px] text-[#7C8CA8]">
              {systemState.devices.length} PnP-Instanzen · UAC:{' '}
              {systemState.isElevatedAdmin ? 'Admin' : 'Eingeschränkt'}
            </div>
          </div>
        ) : (
          <div className="space-y-1">
            <label
              htmlFor="scenario-select"
              className="text-[11px] font-medium text-[#7C8CA8] block"
            >
              Diagnose-Profil (Browser)
            </label>
            <select
              id="scenario-select"
              value={scenarioId}
              onChange={(e) =>
                handleScenarioChange(e.target.value as DiagnosticScenarioId)
              }
              className="w-full px-2.5 py-1.5 text-xs bg-[#0B0F17] border border-[#243148] rounded-md text-[#DCE4F2] focus:outline-none focus:border-[#2B7FFF]"
            >
              <option value="default_issues">Typisches Fehlerbild (Code 43)</option>
              <option value="heavy_fragmentation">Schwere COM- &amp; Audio-Fragmentierung</option>
              <option value="no_adapter">Randfall: Kein Adapter / Kein Admin</option>
            </select>
          </div>
        )}

        <div className="flex items-center justify-between text-[11px] text-[#8B9BB6]">
          <span className="flex items-center gap-1.5">
            <ShieldCheck className="w-3.5 h-3.5 text-[#4ADE80]" aria-hidden="true" />
            Ausführung
          </span>
          <button
            type="button"
            onClick={() => setDryRun((v) => !v)}
            title="Experten-Option: Dry-Run Testlauf umschalten"
            className={`font-mono font-semibold px-2 py-0.5 rounded border text-[10px] ${
              dryRun
                ? 'bg-[#271F10] text-[#FBBF24] border-[#4A3818]'
                : 'bg-[#12261E] text-[#4ADE80] border-[#1F4A36]'
            }`}
          >
            {dryRun ? 'DRY-RUN' : 'LIVE-MODUS'}
          </button>
        </div>
      </div>
    </div>
  );

  return (
    <div className="h-screen flex overflow-hidden bg-[#0B0F17] text-[#E6ECF5]">
      {/* Desktop Left Sidebar */}
      <aside className="hidden lg:block w-64 bg-[#101622] border-r border-[#1E283B] shrink-0">
        {renderSidebarContent()}
      </aside>

      {/* Mobile Slide-Over Sidebar */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="w-64 bg-[#101622] border-r border-[#1E283B] h-full shadow-2xl">
            {renderSidebarContent()}
          </div>
          <button
            type="button"
            aria-label="Menü-Hintergrund schließen"
            onClick={() => setMobileMenuOpen(false)}
            className="flex-1 bg-black/60"
          />
        </div>
      )}

      {/* Main Workspace Column */}
      <div className="flex-1 flex flex-col min-w-0 h-full overflow-hidden">
        {/* Top Bar (3-zone workspace header) */}
        <header className="h-14 px-4 lg:px-6 border-b border-[#1E283B] bg-[#0F1521] flex items-center justify-between gap-4 shrink-0">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Navigation öffnen"
              className="lg:hidden p-1.5 text-[#9AA8BF] hover:text-white bg-[#161E2E] rounded border border-[#243148]"
            >
              <Menu className="w-4 h-4" />
            </button>
            <div className="min-w-0">
              <h1 className="text-sm font-semibold text-[#F4F7FC] truncate">
                {activeNav.breadcrumb}
              </h1>
            </div>
          </div>

          <div className="hidden md:flex items-center gap-2 text-xs text-[#7C8CA8] font-mono tabular-nums whitespace-nowrap">
            <span>Health Index: {healthReport.score}/100</span>
            <span aria-hidden="true">·</span>
            <span>Letzter Scan: {systemState.lastScanTimestamp}</span>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={handleDeepScan}
              disabled={isScanning}
              className="px-3.5 py-1.5 text-xs font-semibold bg-[#2B7FFF] hover:bg-[#3A8BFF] disabled:opacity-50 text-white rounded-md transition-colors inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <RefreshCw
                className={`w-3.5 h-3.5 ${isScanning ? 'animate-spin' : ''}`}
                aria-hidden="true"
              />
              <span>Live-Scan</span>
            </button>
          </div>
        </header>

        {/* Action Feedback Banner */}
        {notice && (
          <div
            role="status"
            className={`px-4 lg:px-6 py-2 text-xs border-b flex items-center justify-between gap-3 shrink-0 ${
              notice.tone === 'success'
                ? 'bg-[#10221A] border-[#1E4735] text-[#86EFAC]'
                : notice.tone === 'warn'
                  ? 'bg-[#26161A] border-[#4E222B] text-[#FCA5A5]'
                  : 'bg-[#121D31] border-[#213860] text-[#93C5FD]'
            }`}
          >
            <span className="truncate">{notice.text}</span>
            <button
              type="button"
              aria-label="Hinweis schließen"
              onClick={() => setNotice(null)}
              className="text-current opacity-75 hover:opacity-100 shrink-0"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
        )}

        {/* Main Scrollable Viewport */}
        <main className="flex-1 overflow-y-auto p-4 lg:p-6">
          <div className="max-w-[1380px] mx-auto space-y-5">
            {/* Environment Execution Mode Banner */}
            <div
              data-testid="environment-mode-banner"
              className={`rounded-lg border px-4 py-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs ${
                isElectronWindows
                  ? 'bg-[#0E1E17] border-[#1E4735] text-[#D1F5E0]'
                  : 'bg-[#101827] border-[#21324F] text-[#CBD5E7]'
              }`}
            >
              <div className="flex items-start sm:items-center gap-2.5">
                <Monitor
                  className={`w-4 h-4 shrink-0 mt-0.5 sm:mt-0 ${
                    isElectronWindows ? 'text-[#4ADE80]' : 'text-[#60A5FA]'
                  }`}
                  aria-hidden="true"
                />
                <div>
                  <span className="font-semibold text-white">
                    {isElectronWindows
                      ? 'Windows Live-Systemeingriff aktiv (Echtdaten)'
                      : 'Browser-Modus'}
                  </span>
                  <span className="text-[#8B9BB6] ml-2">
                    {isElectronWindows
                      ? `Direkte Windows-Reparatur via contextBridge · UAC: ${electronEnv?.isAdmin ? 'Administrator' : 'Standardbenutzer'}`
                      : 'Für direkten Live-Systemeingriff die Windows-.exe starten – oder hier 1-Klick-AutoFix-Skript (BT-Sanitizer-AutoFix.ps1) herunterladen.'}
                  </span>
                </div>
              </div>

              <div className="flex items-center gap-2 shrink-0">
                {isElectronWindows ? (
                  <button
                    type="button"
                    onClick={() => handleOpenBackupsFolder()}
                    className="px-3 py-1.5 text-xs font-medium bg-[#142D22] hover:bg-[#1A3B2C] border border-[#265640] text-[#D5F5E3] rounded-md inline-flex items-center gap-1.5 whitespace-nowrap"
                  >
                    <FolderOpen className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Backup-Ordner</span>
                  </button>
                ) : (
                  <button
                    type="button"
                    onClick={handleDownloadRepairScript}
                    className="px-3 py-1.5 text-xs font-semibold bg-[#182844] hover:bg-[#21365C] border border-[#2C4775] text-[#DBEAFE] rounded-md inline-flex items-center gap-1.5 whitespace-nowrap"
                  >
                    <Download className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>BT-Sanitizer-AutoFix.ps1 laden</span>
                  </button>
                )}
              </div>
            </div>

            {activeTab === 'dashboard' && (
              <DashboardView
                state={systemState}
                health={healthReport}
                dryRun={dryRun}
                isScanning={isScanning}
                isElectronWindows={isElectronWindows}
                disableHandsFreeConflict={disableHandsFreeConflict}
                onToggleDryRun={setDryRun}
                onToggleHandsFreeConflict={setDisableHandsFreeConflict}
                onRunDeepScan={handleDeepScan}
                onRunAutoFixAll={handleAutoFixAll}
                onRunPreset={handlePreset}
                onDownloadRepairScript={handleDownloadRepairScript}
                onExportAuditReport={handleExportAuditReport}
                onNavigate={(t) => setActiveTab(t)}
              />
            )}

            {activeTab === 'devices' && (
              <DevicesManagerView
                devices={systemState.devices}
                dryRun={dryRun}
                unlockedWhitelistIds={unlockedWhitelistIds}
                onUnlockWhitelist={(id) =>
                  setUnlockedWhitelistIds((prev) =>
                    prev.includes(id) ? prev : [...prev, id]
                  )
                }
                onLockWhitelist={(id) =>
                  setUnlockedWhitelistIds((prev) => prev.filter((x) => x !== id))
                }
                onCleanSelected={handleCleanSelected}
                onDeviceAction={handleSingleDeviceAction}
                onRescan={handleDeepScan}
              />
            )}

            {activeTab === 'com_wizard' && (
              <ComAndWizardView
                comDbMask={systemState.comDbMask}
                comPorts={systemState.comPorts}
                devices={systemState.devices}
                dryRun={dryRun}
                onFreeComPorts={handleFreeComPorts}
                onExecuteTroubleshooter={handleTroubleshooter}
              />
            )}

            {activeTab === 'stack' && (
              <StackHygieneView
                services={systemState.services}
                driverPackages={systemState.driverPackages}
                activeHidCount={activeHidCount}
                dryRun={dryRun}
                onServiceAction={handleServiceAction}
                onResetStack={handleResetStack}
                onRemoveDriver={handleRemoveDriver}
              />
            )}

            {activeTab === 'security' && (
              <SecurityHardeningView
                policy={systemState.securityPolicy}
                eventLogs={systemState.eventLogs}
                dryRun={dryRun}
                onApplyHardening={handleApplySecurityHardening}
                onRollbackSecurity={handleRollbackSecurity}
              />
            )}

            {activeTab === 'forensics' && (
              <ForensicsBackupsView
                registryAudits={systemState.registryAudits}
                eventLogs={systemState.eventLogs}
                backups={systemState.backups}
                consoleLogs={systemState.consoleLogs}
                isElectronWindows={isElectronWindows}
                onCreateManualBackup={handleManualBackup}
                onExportAuditReport={handleExportAuditReport}
                onOpenBackupsFolder={handleOpenBackupsFolder}
              />
            )}

            {activeTab === 'guide' && (
              <GuideHelpView
                isElectronWindows={isElectronWindows}
                autostartEnabled={autostartEnabled}
                backupsPath={electronEnv?.backupsPath}
                logsPath={electronEnv?.logsPath}
                onToggleAutostart={(next) => {
                  void handleToggleAutostart(next);
                }}
                onOpenBackupsFolder={() => handleOpenBackupsFolder()}
                onOpenLatestLog={handleOpenLatestLog}
                onRunUninstallCleanup={(rmBak) => {
                  void handleUninstallCleanup(rmBak);
                }}
              />
            )}

            {activeTab === 'python_suite' && <PythonSourceView />}
          </div>
        </main>

        {/* Collapsible Real-Time Console Drawer */}
        <ConsoleDrawer
          logs={systemState.consoleLogs}
          isOpen={consoleOpen}
          onToggle={() => setConsoleOpen((v) => !v)}
          onClear={() =>
            setSystemState((prev) => ({ ...prev, consoleLogs: [] }))
          }
          onCopyAll={handleCopyConsole}
        />
      </div>
    </div>
  );
}
