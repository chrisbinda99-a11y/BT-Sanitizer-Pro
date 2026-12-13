import {
  AlertTriangle,
  ArrowRight,
  Headphones,
  RefreshCw,
  ShieldCheck,
  Usb,
} from 'lucide-react';
import { HealthReport, SystemState } from '../engine/types';
import { HealthGauge } from './HealthGauge';

interface DashboardViewProps {
  state: SystemState;
  health: HealthReport;
  dryRun: boolean;
  isScanning: boolean;
  onToggleDryRun: (next: boolean) => void;
  onRunDeepScan: () => void;
  onRunRecommendedCleanup: () => void;
  onRunPreset: (preset: 'pairing_loop' | 'audio_fix' | 'com_ports') => void;
  onNavigate: (tab: 'devices' | 'com_wizard' | 'stack' | 'forensics') => void;
}

export function DashboardView({
  state,
  health,
  dryRun,
  isScanning,
  onToggleDryRun,
  onRunDeepScan,
  onRunRecommendedCleanup,
  onRunPreset,
  onNavigate,
}: DashboardViewProps) {
  const activeCount = state.devices.filter(
    (d) => d.status === 'active' || d.status === 'protected_hid'
  ).length;
  const ghostCount = state.devices.filter((d) => d.status === 'ghost').length;
  const blockedComCount = state.comPorts.filter((c) => c.isOrphanedBlocked).length;
  const audioCacheCount =
    state.devices.filter((d) => d.isOrphanAudioEndpoint).length +
    state.registryAudits.reduce((sum, r) => sum + r.orphanedEntries, 0);
  const errorAndEventsCount =
    state.devices.filter((d) => d.problemCode !== 0 && d.problemCode !== 45).length +
    state.eventLogs.filter((e) => e.level === 'Fehler').length;
  const protectedHidCount = state.devices.filter((d) => d.isActiveInputDevice).length;
  const pairingLoopCount = state.devices.filter((d) => d.hasPairingLoopArtifact).length;

  const kpis = [
    {
      id: 'active',
      label: 'Aktive Geräte',
      value: activeCount,
      sub: `${protectedHidCount} Eingabegeräte geschützt`,
      tone: 'text-[#4ADE80]',
      target: 'devices' as const,
    },
    {
      id: 'ghosts',
      label: 'Ghost-/Unplugged-Geräte',
      value: ghostCount,
      sub: 'Nicht-präsente PnP-Instanzen',
      tone: ghostCount > 0 ? 'text-[#F87171]' : 'text-[#4ADE80]',
      target: 'devices' as const,
    },
    {
      id: 'com',
      label: 'Blockierte COM-Ports',
      value: blockedComCount,
      sub: 'Verwaiste BT-SPP ComDB-Bits',
      tone: blockedComCount > 0 ? 'text-[#FBBF24]' : 'text-[#4ADE80]',
      target: 'com_wizard' as const,
    },
    {
      id: 'audio',
      label: 'Audio-/Cache-Reste',
      value: audioCacheCount,
      sub: 'MMDevices, SDP & GATT-Cache',
      tone: audioCacheCount > 0 ? 'text-[#FBBF24]' : 'text-[#4ADE80]',
      target: 'forensics' as const,
    },
    {
      id: 'errors',
      label: 'Gerätefehler / Event-Logs',
      value: errorAndEventsCount,
      sub: 'Problemcodes & System-Fehler',
      tone: errorAndEventsCount > 0 ? 'text-[#F87171]' : 'text-[#4ADE80]',
      target: 'com_wizard' as const,
    },
  ];

  return (
    <div className="space-y-6">
      {/* Edge-Case / System Safeguard Warnings */}
      {(!state.hasBluetoothAdapter || !state.isElevatedAdmin) && (
        <div
          role="alert"
          className="bg-[#231519] border border-[#4D242E] rounded-lg p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
        >
          <div className="flex items-start gap-3">
            <AlertTriangle className="w-5 h-5 text-[#F87171] shrink-0 mt-0.5" aria-hidden="true" />
            <div className="text-sm">
              <p className="font-semibold text-[#FCA5A5]">
                {!state.hasBluetoothAdapter
                  ? 'Kein aktiver Bluetooth-Host-Controller erkannt'
                  : 'Eingeschränkter Benutzerkontext (UAC-Elevation fehlt)'}
              </p>
              <p className="text-xs text-[#D1A3AE] mt-1">
                {!state.hasBluetoothAdapter
                  ? 'SetupAPI meldet keinen aktiven Bluetooth-Adapter. Prüfen Sie BIOS/UEFI, Hardware-Schalter oder führen Sie im Gerätefehler-Assistent einen Hardware-Rescan aus.'
                  : 'Schreibende Bereinigungen erfordern Administratorrechte. Aktivieren Sie den Dry-Run-Modus zur gefahrlosen Simulation oder starten Sie mit UAC-Elevation neu.'}
              </p>
            </div>
          </div>
        </div>
      )}

      {/* Top Grid: Health Index + Primary Action Panel */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-stretch">
        <div className="xl:col-span-8">
          <HealthGauge report={health} isScanning={isScanning} />
        </div>

        <div className="xl:col-span-4 bg-[#111723] border border-[#1E283B] rounded-lg p-5 flex flex-col justify-between gap-4">
          <div>
            <h2 className="text-sm font-semibold text-[#E6ECF5]">
              Steuerung & Sicherheits-Layer
            </h2>
            <p className="text-xs text-[#8B9BB6] mt-1 leading-relaxed">
              Vor jeder Schreibaktion werden automatisch Registry-Exporte (.reg), ein JSON-Snapshot und ein Systemwiederherstellungspunkt erstellt.
            </p>

            {/* Dry-Run Toggle */}
            <div className="mt-4 pt-3.5 border-t border-[#1C2537] flex items-center justify-between gap-3">
              <div>
                <label
                  htmlFor="dashboard-dry-run-toggle"
                  className="text-xs font-medium text-[#E6ECF5] block"
                >
                  Dry-Run-Modus (Simulation)
                </label>
                <span className="text-[11px] text-[#7C8CA8]">
                  {dryRun
                    ? 'Aktiv — keine Änderungen am System'
                    : 'Aus — Live-Bereinigung mit Auto-Backup'}
                </span>
              </div>
              <button
                id="dashboard-dry-run-toggle"
                type="button"
                role="switch"
                aria-checked={dryRun}
                onClick={() => onToggleDryRun(!dryRun)}
                className={`relative inline-flex h-6 w-11 shrink-0 rounded-full border transition-colors ${
                  dryRun
                    ? 'bg-[#2B7FFF] border-[#3B8BFF]'
                    : 'bg-[#1D2638] border-[#2E3C56]'
                }`}
              >
                <span className="sr-only">Dry-Run-Modus umschalten</span>
                <span
                  className={`pointer-events-none inline-block h-4 w-4 rounded-full bg-white transform transition-transform mt-[3px] ${
                    dryRun ? 'translate-x-5' : 'translate-x-1'
                  }`}
                />
              </button>
            </div>

            <div className="mt-3 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-[#8B9BB6]">
              <span>UAC: {state.isElevatedAdmin ? 'Administrator' : 'Standardbenutzer'}</span>
              <span aria-hidden="true">·</span>
              <span>HID-Schutz: {protectedHidCount} gesperrt</span>
              <span aria-hidden="true">·</span>
              <span>
                Computerschutz: {state.systemRestoreEnabled ? 'Aktiv' : 'Deaktiviert (Fallback)'}
              </span>
            </div>
          </div>

          <div className="space-y-2.5">
            <button
              type="button"
              onClick={onRunRecommendedCleanup}
              disabled={!state.hasBluetoothAdapter || isScanning}
              className="w-full py-2.5 px-4 bg-[#2B7FFF] hover:bg-[#3A8BFF] disabled:opacity-45 text-white text-xs font-semibold rounded-md transition-colors flex items-center justify-center gap-2 whitespace-nowrap"
            >
              <ShieldCheck className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>
                {dryRun
                  ? 'Empfohlene Tiefenbereinigung simulieren'
                  : 'Empfohlene Tiefenbereinigung ausführen'}
              </span>
            </button>

            <button
              type="button"
              onClick={onRunDeepScan}
              disabled={isScanning}
              className="w-full py-2 px-4 bg-[#161E2E] hover:bg-[#1E2940] border border-[#26334B] text-[#DCE4F2] text-xs font-medium rounded-md transition-colors flex items-center justify-center gap-2 whitespace-nowrap"
            >
              <RefreshCw
                className={`w-3.5 h-3.5 shrink-0 ${isScanning ? 'animate-spin' : ''}`}
                aria-hidden="true"
              />
              <span>{isScanning ? 'Tiefenanalyse läuft...' : 'Tiefenanalyse starten'}</span>
            </button>
          </div>
        </div>
      </div>

      {/* 5 KPI Cards Row */}
      <section aria-label="Subsystem Kennzahlen">
        <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-5 gap-3.5">
          {kpis.map((kpi) => (
            <button
              key={kpi.id}
              type="button"
              onClick={() => onNavigate(kpi.target)}
              className="text-left bg-[#111723] hover:bg-[#151D2C] border border-[#1E283B] rounded-lg p-4 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#2B7FFF]"
            >
              <div className="text-xs text-[#8B9BB6] font-medium">{kpi.label}</div>
              <div
                data-testid={`kpi-${kpi.id}`}
                className={`text-2xl font-bold font-mono tabular-nums mt-2 ${kpi.tone}`}
              >
                {kpi.value}
              </div>
              <div className="text-[11px] text-[#6F809C] mt-1 truncate">{kpi.sub}</div>
            </button>
          ))}
        </div>
      </section>

      {/* 3 Symptom-based Quick-Repair Presets */}
      <section aria-label="Symptom-basierte Schnell-Reparatur-Presets">
        <div className="flex items-baseline justify-between mb-3">
          <div>
            <h2 className="text-sm font-semibold text-[#E6ECF5]">
              Schnell-Reparatur-Presets (Symptom-basiert)
            </h2>
            <p className="text-xs text-[#7C8CA8] mt-0.5">
              Deterministische Fach-Playbooks mit Vorher-Snapshot — respektieren den aktiven Dry-Run-Status.
            </p>
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <div className="bg-[#111723] border border-[#1E283B] rounded-lg p-4 flex flex-col justify-between gap-4">
            <div>
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-sm font-semibold text-[#E6ECF5]">
                  Pairing-Schleifen lösen
                </h3>
                <ShieldCheck className="w-4 h-4 text-[#60A5FA] shrink-0" aria-hidden="true" />
              </div>
              <p className="text-xs text-[#8B9BB6] mt-2 leading-relaxed">
                Entfernt inkonsistente Einträge aus BTHPORT\Parameters\Devices sowie BLE-GATT-Caches und startet den DeviceAssociationService (DAF) sauber neu.
              </p>
              <p className="text-[11px] font-mono tabular-nums text-[#7C8CA8] mt-3">
                Erkannte Artefakte: {pairingLoopCount} · Betroffener Dienst: DAF
              </p>
            </div>
            <button
              type="button"
              onClick={() => onRunPreset('pairing_loop')}
              disabled={!state.hasBluetoothAdapter || isScanning}
              className="w-full py-2 px-3 bg-[#161E2E] hover:bg-[#1E2A42] disabled:opacity-45 border border-[#26334B] text-[#E6ECF5] text-xs font-medium rounded-md transition-colors flex items-center justify-between"
            >
              <span>{dryRun ? 'Pairing-Fix simulieren' : 'Pairing-Schleifen bereinigen'}</span>
              <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          </div>

          <div className="bg-[#111723] border border-[#1E283B] rounded-lg p-4 flex flex-col justify-between gap-4">
            <div>
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-sm font-semibold text-[#E6ECF5]">
                  Audio-Aussetzer & Doppel-Profile bereinigen
                </h3>
                <Headphones className="w-4 h-4 text-[#60A5FA] shrink-0" aria-hidden="true" />
              </div>
              <p className="text-xs text-[#8B9BB6] mt-2 leading-relaxed">
                Löscht verwaiste Bluetooth-Audio-Endpunkte (Status: Not Present) in MMDevices und startet BTAGService + bthserv zur Wiederherstellung von A2DP-Stereo neu.
              </p>
              <p className="text-[11px] font-mono tabular-nums text-[#7C8CA8] mt-3">
                Verwaiste Audio-Endpunkte:{' '}
                {state.devices.filter((d) => d.isOrphanAudioEndpoint).length} · Dienste: BTAGService, bthserv
              </p>
            </div>
            <button
              type="button"
              onClick={() => onRunPreset('audio_fix')}
              disabled={!state.hasBluetoothAdapter || isScanning}
              className="w-full py-2 px-3 bg-[#161E2E] hover:bg-[#1E2A42] disabled:opacity-45 border border-[#26334B] text-[#E6ECF5] text-xs font-medium rounded-md transition-colors flex items-center justify-between"
            >
              <span>{dryRun ? 'Audio-Fix simulieren' : 'Audio-Endpunkte bereinigen'}</span>
              <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          </div>

          <div className="bg-[#111723] border border-[#1E283B] rounded-lg p-4 flex flex-col justify-between gap-4">
            <div>
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-sm font-semibold text-[#E6ECF5]">
                  Blockierte virtuelle COM-Ports freigeben
                </h3>
                <Usb className="w-4 h-4 text-[#60A5FA] shrink-0" aria-hidden="true" />
              </div>
              <p className="text-xs text-[#8B9BB6] mt-2 leading-relaxed">
                Setzt ausschließlich verifizierte, verwaiste BT-SPP-Bits in der ComDB-Bitmaske zurück und entfernt zugehörige BTHENUM-Serial-Instanzen. Aktive Ports bleiben strikt geschützt.
              </p>
              <p className="text-[11px] font-mono tabular-nums text-[#7C8CA8] mt-3">
                Blockierte BT-COM-Ports: {blockedComCount} · Aktive Hardware-Ports geschützt
              </p>
            </div>
            <button
              type="button"
              onClick={() => onRunPreset('com_ports')}
              disabled={!state.hasBluetoothAdapter || isScanning}
              className="w-full py-2 px-3 bg-[#161E2E] hover:bg-[#1E2A42] disabled:opacity-45 border border-[#26334B] text-[#E6ECF5] text-xs font-medium rounded-md transition-colors flex items-center justify-between"
            >
              <span>{dryRun ? 'COM-Freigabe simulieren' : 'COM-Ports freigeben'}</span>
              <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          </div>
        </div>
      </section>
    </div>
  );
}
