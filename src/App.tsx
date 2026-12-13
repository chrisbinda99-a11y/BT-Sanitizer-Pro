import { useMemo, useState } from 'react';
import {
  Activity,
  Bluetooth,
  Code2,
  Cpu,
  FileSearch,
  Layers,
  Menu,
  RefreshCw,
  ShieldCheck,
  Wrench,
  X,
} from 'lucide-react';
import { ComAndWizardView } from './components/ComAndWizardView';
import { ConsoleDrawer } from './components/ConsoleDrawer';
import { DashboardView } from './components/DashboardView';
import { DevicesManagerView } from './components/DevicesManagerView';
import { ForensicsBackupsView } from './components/ForensicsBackupsView';
import { PythonSourceView } from './components/PythonSourceView';
import { StackHygieneView } from './components/StackHygieneView';
import {
  applyTroubleshooterFix,
  calculateHealthIndex,
  createBackupSnapshot,
  executeCleanup,
  removeDriverPackage,
  resetBluetoothStack,
  toggleServiceAction,
} from './engine/bluetoothLogic';
import { createScenarioState } from './engine/seedData';
import { DiagnosticScenarioId, SystemState } from './engine/types';

type NavTab =
  | 'dashboard'
  | 'devices'
  | 'com_wizard'
  | 'stack'
  | 'forensics'
  | 'python_suite';

const NAV_ITEMS: {
  id: NavTab;
  label: string;
  breadcrumb: string;
  icon: typeof Activity;
}[] = [
  {
    id: 'dashboard',
    label: 'Dashboard & Presets',
    breadcrumb: 'Übersicht & Problem-Presets',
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
    id: 'forensics',
    label: 'Forensik & Backups',
    breadcrumb: 'Registry-Audit, Event-Log & Backups',
    icon: FileSearch,
  },
  {
    id: 'python_suite',
    label: 'Python-Quellcode & Build',
    breadcrumb: 'Python 3.11+ / PySide6 Desktop-Suite & PyInstaller',
    icon: Code2,
  },
];

export default function App() {
  const [activeTab, setActiveTab] = useState<NavTab>('dashboard');
  const [scenarioId, setScenarioId] = useState<DiagnosticScenarioId>('default_issues');
  const [systemState, setSystemState] = useState<SystemState>(() =>
    createScenarioState('default_issues')
  );
  const [dryRun, setDryRun] = useState<boolean>(true);
  const [unlockedWhitelistIds, setUnlockedWhitelistIds] = useState<string[]>([]);
  const [isScanning, setIsScanning] = useState<boolean>(false);
  const [consoleOpen, setConsoleOpen] = useState<boolean>(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState<boolean>(false);
  const [notice, setNotice] = useState<{
    tone: 'info' | 'success' | 'warn';
    text: string;
  } | null>(null);

  const healthReport = useMemo(
    () => calculateHealthIndex(systemState),
    [systemState]
  );

  const activeNav = NAV_ITEMS.find((n) => n.id === activeTab) ?? NAV_ITEMS[0];
  const activeHidCount = systemState.devices.filter((d) => d.isActiveInputDevice).length;

  const showNotice = (tone: 'info' | 'success' | 'warn', text: string) => {
    setNotice({ tone, text });
  };

  const handleScenarioChange = (nextScenario: DiagnosticScenarioId) => {
    setScenarioId(nextScenario);
    setSystemState(createScenarioState(nextScenario));
    setUnlockedWhitelistIds([]);
    showNotice('info', `Diagnose-Profil geladen: ${createScenarioState(nextScenario).scenarioLabel}`);
  };

  const handleDeepScan = () => {
    setIsScanning(true);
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
    }, 320);
  };

  const handleRecommendedCleanup = () => {
    const res = executeCleanup(systemState, {
      mode: 'recommended',
      unlockedWhitelistIds,
      dryRun,
    });
    setSystemState(res.nextState);
    setConsoleOpen(true);
    showNotice(dryRun ? 'info' : 'success', res.summaryMessage);
  };

  const handlePreset = (preset: 'pairing_loop' | 'audio_fix' | 'com_ports') => {
    const res = executeCleanup(systemState, {
      mode: preset,
      unlockedWhitelistIds,
      dryRun,
    });
    setSystemState(res.nextState);
    setConsoleOpen(true);
    showNotice(dryRun ? 'info' : 'success', res.summaryMessage);
  };

  const handleCleanSelected = (deviceIds: string[]) => {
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

  const handleFreeComPorts = (ports?: number[]) => {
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

  const handleTroubleshooter = (deviceId: string) => {
    const res = applyTroubleshooterFix(systemState, deviceId, dryRun);
    setSystemState(res.nextState);
    setConsoleOpen(true);
    showNotice(dryRun ? 'info' : 'success', res.message);
    return { success: res.success, message: res.message };
  };

  const handleServiceAction = (
    serviceName: string,
    action: 'start' | 'stop' | 'restart'
  ) => {
    const next = toggleServiceAction(systemState, serviceName, action, dryRun);
    setSystemState(next);
    setConsoleOpen(true);
    showNotice(
      dryRun ? 'info' : 'success',
      `${dryRun ? '[Dry-Run] ' : ''}Dienst ${serviceName}: Aktion „${action}“ ausgeführt.`
    );
  };

  const handleResetStack = () => {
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

  const handleRemoveDriver = (publishedName: string) => {
    const next = removeDriverPackage(systemState, publishedName, dryRun);
    setSystemState(next);
    setConsoleOpen(true);
    showNotice(
      dryRun ? 'info' : 'success',
      `${dryRun ? '[Dry-Run] ' : ''}Treiberpaket ${publishedName} sicher ohne /force verarbeitet.`
    );
  };

  const handleManualBackup = () => {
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

      {/* Bottom Controls: Scenario Selector & Safeguard Status */}
      <div className="p-3.5 border-t border-[#1A2334] space-y-3 bg-[#0D131F]">
        <div className="space-y-1">
          <label
            htmlFor="scenario-select"
            className="text-[11px] font-medium text-[#7C8CA8] block"
          >
            Test-Szenario (Workbench)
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
            <option value="heavy_fragmentation">Schwere COM- & Audio-Fragmentierung</option>
            <option value="no_adapter">Randfall: Kein Adapter / Kein Admin</option>
          </select>
        </div>

        <div className="flex items-center justify-between text-[11px] text-[#8B9BB6]">
          <span className="flex items-center gap-1.5">
            <ShieldCheck className="w-3.5 h-3.5 text-[#60A5FA]" aria-hidden="true" />
            Dry-Run
          </span>
          <button
            type="button"
            onClick={() => setDryRun((v) => !v)}
            className={`font-mono font-semibold px-2 py-0.5 rounded border text-[10px] ${
              dryRun
                ? 'bg-[#271F10] text-[#FBBF24] border-[#4A3818]'
                : 'bg-[#12261E] text-[#4ADE80] border-[#1F4A36]'
            }`}
          >
            {dryRun ? 'SIMULATION' : 'LIVE-MODUS'}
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
              <span>Tiefenanalyse</span>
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
          <div className="max-w-[1380px] mx-auto">
            {activeTab === 'dashboard' && (
              <DashboardView
                state={systemState}
                health={healthReport}
                dryRun={dryRun}
                isScanning={isScanning}
                onToggleDryRun={setDryRun}
                onRunDeepScan={handleDeepScan}
                onRunRecommendedCleanup={handleRecommendedCleanup}
                onRunPreset={handlePreset}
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

            {activeTab === 'forensics' && (
              <ForensicsBackupsView
                registryAudits={systemState.registryAudits}
                eventLogs={systemState.eventLogs}
                backups={systemState.backups}
                consoleLogs={systemState.consoleLogs}
                onCreateManualBackup={handleManualBackup}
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
