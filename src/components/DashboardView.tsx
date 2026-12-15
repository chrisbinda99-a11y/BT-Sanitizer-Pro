// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Tiktakticus
// https://github.com/chrisbinda99-a11y/bt-sanitizer-pro

import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Download,
  FileCode2,
  Headphones,
  RefreshCw,
  ShieldCheck,
  Terminal,
  Usb,
  Zap,
} from 'lucide-react';
import { assessSystemState, evaluateBluetoothSecurity } from '../engine/bluetoothLogic';
import { HealthReport, SystemState } from '../engine/types';
import { HealthGauge } from './HealthGauge';

interface DashboardViewProps {
  state: SystemState;
  health: HealthReport;
  dryRun: boolean;
  isScanning: boolean;
  isElectronWindows: boolean;
  disableHandsFreeConflict: boolean;
  onToggleDryRun: (next: boolean) => void;
  onToggleHandsFreeConflict: (next: boolean) => void;
  onRunDeepScan: () => void;
  onRunAutoFixAll: () => void;
  onRunPreset: (preset: 'pairing_loop' | 'audio_fix' | 'com_ports') => void;
  onDownloadRepairScript: () => void;
  onExportAuditReport: (format: 'markdown' | 'json' | 'csv') => void;
  onNavigate: (tab: 'devices' | 'com_wizard' | 'stack' | 'security' | 'forensics' | 'guide') => void;
}

export function DashboardView({
  state,
  health,
  dryRun,
  isScanning,
  isElectronWindows,
  disableHandsFreeConflict,
  onToggleDryRun,
  onToggleHandsFreeConflict,
  onRunDeepScan,
  onRunAutoFixAll,
  onRunPreset,
  onDownloadRepairScript,
  onExportAuditReport,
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

  const secAudit = evaluateBluetoothSecurity(state.securityPolicy, state.eventLogs);
  const assessment = assessSystemState(state, {
    keySize: state.securityPolicy.minimumEncryptionKeySize === 7 ? 7 : 16,
  });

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
      label: 'Gerätefehler / Security',
      value: errorAndEventsCount,
      sub: `Security Score: ${secAudit.score}/100`,
      tone: errorAndEventsCount > 0 ? 'text-[#F87171]' : 'text-[#4ADE80]',
      target: 'security' as const,
    },
  ];

  return (
    <div className="space-y-6">
      {/* Explicit Scan-Error Banner (Paket 1: never silently swallow scanner errors) */}
      {state.scanError && (
        <div
          role="alert"
          data-testid="scan-error-alert"
          className="bg-[#231519] border border-[#5A2935] rounded-lg p-4 flex items-start gap-3 text-xs"
        >
          <AlertTriangle className="w-5 h-5 text-[#F87171] shrink-0 mt-0.5" aria-hidden="true" />
          <div>
            <p className="font-semibold text-[#FCA5A5]">
              Windows-Scanner meldete einen expliziten Auslesefehler
            </p>
            <p className="font-mono text-[11px] text-[#E5B4BE] mt-1 break-all">
              {state.scanError}
            </p>
          </div>
        </div>
      )}

      {/* Edge-Case / System Safeguard Warnings */}
      {(!state.hasBluetoothAdapter || (!state.isElevatedAdmin && !dryRun)) && (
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
                  : 'Für direkte Schreibzugriffe auf Registry, PnP und Dienste bitte die Windows-.exe mit UAC-Administratorrechten starten.'}
              </p>
            </div>
          </div>
        </div>
      )}

      {/* Top Grid: Health Index + 1-Click Auto-Fix Control Panel */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-stretch">
        <div className="xl:col-span-8">
          <HealthGauge report={health} isScanning={isScanning} />
        </div>

        <div className="xl:col-span-4 bg-[#111723] border border-[#1E283B] rounded-lg p-5 flex flex-col justify-between gap-4">
          <div>
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-sm font-semibold text-[#E6ECF5]">
                1-Klick Live-Auto-Fix
              </h2>
              <span
                className={`font-mono text-[10px] font-semibold px-2 py-0.5 rounded border ${
                  dryRun
                    ? 'bg-[#271F10] text-[#FBBF24] border-[#4A3818]'
                    : 'bg-[#10261D] text-[#4ADE80] border-[#1E4735]'
                }`}
              >
                {dryRun ? 'DRY-RUN' : 'LIVE-MODUS'}
              </span>
            </div>

            <p className="text-xs text-[#8B9BB6] mt-1.5 leading-relaxed">
              {isElectronWindows
                ? 'Behebt vollautomatisch alle erkannten Windows-Bluetooth-Fehler in einer Kette (Pflicht-Backup → Ghosts → COM-Ports → Audio/HFP → Problemcodes → Treiber → Anti-KNOB-Härtung → Re-Scan).'
                : 'Führt die vollständige 7-Module-Reparaturkette inkl. Pflicht-Backup, HID-Schutz und NIST-Hardening aus (lokaler Windows-Eingriff via .exe oder BT-Sanitizer-AutoFix.ps1).'}
            </p>

            <div className="mt-3 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-[#8B9BB6]">
              <span>UAC: {state.isElevatedAdmin ? 'Administrator' : 'Standardbenutzer'}</span>
              <span aria-hidden="true">·</span>
              <span>HID-Schutz: {protectedHidCount} gesperrt</span>
              <span aria-hidden="true">·</span>
              <span>Security: {secAudit.score}/100</span>
            </div>

            {/* Unobtrusive Expert Dry-Run Checkbox (Default OFF = Live Mode) */}
            <label className="mt-3.5 pt-3 border-t border-[#1C2537] flex items-center gap-2 text-[11px] text-[#7C8CA8] hover:text-[#CBD5E7] cursor-pointer select-none">
              <input
                id="dashboard-dry-run-toggle"
                type="checkbox"
                checked={dryRun}
                onChange={(e) => onToggleDryRun(e.target.checked)}
                className="w-3.5 h-3.5 accent-[#2B7FFF] rounded"
              />
              <span>Experten-Option: Nur Testlauf (Dry-Run)</span>
            </label>
          </div>

          <div className="space-y-2">
            <button
              type="button"
              data-testid="auto-fix-all-button"
              onClick={onRunAutoFixAll}
              disabled={!state.hasBluetoothAdapter || isScanning}
              className="w-full py-2.5 px-3.5 bg-[#2B7FFF] hover:bg-[#3A8BFF] disabled:opacity-45 text-white text-xs font-bold tracking-wide rounded-md transition-colors flex items-center justify-center gap-2"
            >
              <Zap className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span className="text-center">
                {dryRun
                  ? 'AUTO-FIX-KETTE SIMULIEREN (DRY-RUN)'
                  : 'ALLE FEHLER JETZT AUTOMATISCH REPARIEREN'}
              </span>
            </button>

            <div className="grid grid-cols-2 gap-2">
              <button
                type="button"
                onClick={onRunDeepScan}
                disabled={isScanning}
                className="py-2 px-3 bg-[#161E2E] hover:bg-[#1E2940] border border-[#26334B] text-[#DCE4F2] text-xs font-medium rounded-md transition-colors flex items-center justify-center gap-1.5 whitespace-nowrap"
              >
                <RefreshCw
                  className={`w-3.5 h-3.5 shrink-0 ${isScanning ? 'animate-spin' : ''}`}
                  aria-hidden="true"
                />
                <span>{isScanning ? 'Scan läuft...' : 'Live-Scan'}</span>
              </button>

              <button
                type="button"
                onClick={onDownloadRepairScript}
                className="py-2 px-3 bg-[#161E2E] hover:bg-[#1E2940] border border-[#26334B] text-[#93C5FD] text-xs font-medium rounded-md transition-colors flex items-center justify-center gap-1.5 whitespace-nowrap"
              >
                <FileCode2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                <span>AutoFix.ps1</span>
              </button>
            </div>
          </div>
        </div>
      </div>

      {/* Paket 3: Scientific Evaluate -> Decide -> Act Classification Strip */}
      <section
        aria-label="Auto-Engine Klassifizierung"
        data-testid="assessment-summary-strip"
        className="bg-[#111723] border border-[#1E283B] rounded-lg p-4 space-y-3"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-xs">
            <span className="font-semibold text-[#E6ECF5]">
              Auto-Engine (Evaluate → Decide → Act)
            </span>
            <span className="text-[#7C8CA8]">·</span>
            <span className="font-mono text-[11px] text-[#9AA8BF]">
              {assessment.safeAutoCount === 0
                ? 'System optimal (0 SAFE_AUTO ausstehend — idempotent)'
                : `${assessment.safeAutoCount} SAFE_AUTO · ${assessment.warnManualCount} WARN_MANUAL · ${assessment.keepCount} KEEP`}
            </span>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('guide')}
            className="text-[11px] text-[#60A5FA] hover:text-[#93C5FD]"
          >
            Klassifizierungs-Regeln in Anleitung &amp; Hilfe →
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
          <div className="bg-[#0E1E17] border border-[#1E4735] rounded-md p-3 flex items-center justify-between">
            <div>
              <div className="font-mono text-[11px] font-bold text-[#4ADE80]">SAFE_AUTO</div>
              <div className="text-[11px] text-[#9FD6BA] mt-0.5">
                Sicher &amp; automatisch behebbar
              </div>
            </div>
            <div
              data-testid="assessment-safe-auto-count"
              className="font-mono text-xl font-bold text-[#4ADE80] tabular-nums"
            >
              {assessment.safeAutoCount}
            </div>
          </div>

          <div className="bg-[#231B0E] border border-[#4D3A18] rounded-md p-3 flex items-center justify-between">
            <div>
              <div className="font-mono text-[11px] font-bold text-[#FBBF24]">WARN_MANUAL</div>
              <div className="text-[11px] text-[#E8D5B5] mt-0.5">
                {assessment.hasEvent48
                  ? 'EventID 48 aktiv / Treiber prüfen'
                  : 'Veraltete OEM-Treiber (ohne /force)'}
              </div>
            </div>
            <div
              data-testid="assessment-warn-manual-count"
              className="font-mono text-xl font-bold text-[#FBBF24] tabular-nums"
            >
              {assessment.warnManualCount}
            </div>
          </div>

          <div className="bg-[#101827] border border-[#24344F] rounded-md p-3 flex items-center justify-between">
            <div>
              <div className="font-mono text-[11px] font-bold text-[#93C5FD]">KEEP</div>
              <div className="text-[11px] text-[#9AA8BF] mt-0.5">
                Aktiv, gekoppelt (BTHPORT) &amp; HID geschützt
              </div>
            </div>
            <div
              data-testid="assessment-keep-count"
              className="font-mono text-xl font-bold text-[#93C5FD] tabular-nums"
            >
              {assessment.keepCount}
            </div>
          </div>
        </div>
      </section>

      {/* Live Before-After Verification Diff Card (Module 7) */}
      {state.lastVerificationDiff && (
        <section
          aria-label="Vorher-Nachher-Verifikation"
          data-testid="verification-diff-card"
          className="bg-[#0E1E17] border border-[#1E4735] rounded-lg p-4 space-y-3"
        >
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
            <div className="flex items-center gap-2 text-xs font-semibold text-[#4ADE80]">
              <CheckCircle2 className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>
                Vorher-Nachher-Verifikation: {state.lastVerificationDiff.reason}
              </span>
            </div>
            <span className="font-mono text-[11px] text-[#8FC7AB] tabular-nums">
              {state.lastVerificationDiff.timestamp} · Backup: ./{state.lastVerificationDiff.backupFolder}/
            </span>
          </div>

          <div className="grid grid-cols-2 md:grid-cols-5 gap-3 text-xs font-mono tabular-nums">
            <div className="bg-[#0B1712] border border-[#1B3D2D] rounded p-2.5">
              <div className="text-[11px] text-[#8FC7AB]">Health Index</div>
              <div className="text-sm font-bold text-white mt-0.5">
                {state.lastVerificationDiff.beforeHealthScore} → {state.lastVerificationDiff.afterHealthScore}
              </div>
            </div>
            <div className="bg-[#0B1712] border border-[#1B3D2D] rounded p-2.5">
              <div className="text-[11px] text-[#8FC7AB]">Security Score</div>
              <div className="text-sm font-bold text-white mt-0.5">
                {state.lastVerificationDiff.beforeSecurityScore} → {state.lastVerificationDiff.afterSecurityScore}
              </div>
            </div>
            <div className="bg-[#0B1712] border border-[#1B3D2D] rounded p-2.5">
              <div className="text-[11px] text-[#8FC7AB]">Entfernte Ghosts</div>
              <div className="text-sm font-bold text-white mt-0.5">
                {state.lastVerificationDiff.removedDevicesCount}
              </div>
            </div>
            <div className="bg-[#0B1712] border border-[#1B3D2D] rounded p-2.5">
              <div className="text-[11px] text-[#8FC7AB]">Freie COM-Ports</div>
              <div className="text-sm font-bold text-white mt-0.5">
                {state.lastVerificationDiff.freedComPortsCount}
              </div>
            </div>
            <div className="bg-[#0B1712] border border-[#1B3D2D] rounded p-2.5">
              <div className="text-[11px] text-[#8FC7AB]">Policies / Treiber</div>
              <div className="text-sm font-bold text-white mt-0.5">
                {state.lastVerificationDiff.hardenedPoliciesCount} / {state.lastVerificationDiff.removedDriversCount}
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 pt-1 text-xs">
            <span className="text-[#9FD6BA]">
              Wissenschaftlichen Audit-Bericht für diese Verifikation exportieren:
            </span>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => onExportAuditReport('markdown')}
                className="px-2.5 py-1 text-[11px] bg-[#132B20] hover:bg-[#193B2C] border border-[#265640] text-[#D5F5E3] rounded inline-flex items-center gap-1"
              >
                <Download className="w-3 h-3" aria-hidden="true" />
                Markdown (.md)
              </button>
              <button
                type="button"
                onClick={() => onExportAuditReport('json')}
                className="px-2.5 py-1 text-[11px] bg-[#132B20] hover:bg-[#193B2C] border border-[#265640] text-[#D5F5E3] rounded inline-flex items-center gap-1"
              >
                <Download className="w-3 h-3" aria-hidden="true" />
                JSON (.json)
              </button>
              <button
                type="button"
                onClick={() => onExportAuditReport('csv')}
                className="px-2.5 py-1 text-[11px] bg-[#132B20] hover:bg-[#193B2C] border border-[#265640] text-[#D5F5E3] rounded inline-flex items-center gap-1"
              >
                <Download className="w-3 h-3" aria-hidden="true" />
                CSV (.csv)
              </button>
            </div>
          </div>
        </section>
      )}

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
        <div className="flex flex-wrap items-baseline justify-between gap-2 mb-3">
          <div>
            <h2 className="text-sm font-semibold text-[#E6ECF5]">
              Gezielte Symptom-Reparaturen (Mit Pflicht-Backup)
            </h2>
            <p className="text-xs text-[#7C8CA8] mt-0.5">
              Führt gezielte Einzel-Playbooks sofort mit automatischem .reg- &amp; JSON-Snapshot aus.
            </p>
          </div>

          <button
            type="button"
            onClick={onDownloadRepairScript}
            className="text-xs text-[#60A5FA] hover:text-[#93C5FD] inline-flex items-center gap-1.5"
          >
            <Terminal className="w-3.5 h-3.5" aria-hidden="true" />
            <span>1-Klick-AutoFix-Skript exportieren (BT-Sanitizer-AutoFix.ps1)</span>
          </button>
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
                  Audio-Aussetzer &amp; Doppel-Profile bereinigen
                </h3>
                <Headphones className="w-4 h-4 text-[#60A5FA] shrink-0" aria-hidden="true" />
              </div>
              <p className="text-xs text-[#8B9BB6] mt-2 leading-relaxed">
                Löscht verwaiste Bluetooth-Audio-Endpunkte (Status: Not Present) in MMDevices und startet bthserv → BthAvctpSvc → BTAGService mit aktivem WaitForStatus(&apos;Running&apos;, 10s) + 3s Settle-Phase neu.
              </p>
              <label className="mt-3 flex items-center gap-2 text-[11px] text-[#CBD5E7] cursor-pointer">
                <input
                  type="checkbox"
                  checked={disableHandsFreeConflict}
                  onChange={(e) => onToggleHandsFreeConflict(e.target.checked)}
                  className="w-3.5 h-3.5 accent-[#2B7FFF]"
                />
                <span>Optional: HFP/SCO-Konflikt deaktivieren (SCOEnabled=0)</span>
              </label>
              <p className="text-[11px] font-mono tabular-nums text-[#7C8CA8] mt-2">
                Verwaiste Audio-Endpunkte:{' '}
                {state.devices.filter((d) => d.isOrphanAudioEndpoint).length} · Reihenfolge: bthserv → BthAvctpSvc → BTAGService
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
