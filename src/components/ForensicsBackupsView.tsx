// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Tiktakticus
// https://github.com/chrisbinda99-a11y/bt-sanitizer-pro

import { useMemo, useState } from 'react';
import {
  Download,
  FileCode2,
  FileJson,
  FolderOpen,
  Lock,
  ShieldCheck,
} from 'lucide-react';
import { BackupRecord, ConsoleLogEntry, EventLogEntry, RegistryNodeAudit } from '../engine/types';
import { triggerTextDownload } from '../pythonSuite';

interface ForensicsBackupsViewProps {
  registryAudits: RegistryNodeAudit[];
  eventLogs: EventLogEntry[];
  backups: BackupRecord[];
  consoleLogs: ConsoleLogEntry[];
  isElectronWindows: boolean;
  onCreateManualBackup: () => void;
  onExportAuditReport: (format: 'markdown' | 'json' | 'csv') => void;
  onOpenBackupsFolder?: (subfolder?: string) => void;
}

export function ForensicsBackupsView({
  registryAudits,
  eventLogs,
  backups,
  consoleLogs,
  isElectronWindows,
  onCreateManualBackup,
  onExportAuditReport,
  onOpenBackupsFolder,
}: ForensicsBackupsViewProps) {
  const [sourceFilter, setSourceFilter] = useState<string>('ALL');

  const filteredEvents = useMemo(
    () =>
      eventLogs.filter((e) => sourceFilter === 'ALL' || e.source === sourceFilter),
    [eventLogs, sourceFilter]
  );

  const exportAuditTxt = () => {
    const lines = [
      'BT-Sanitizer Pro — Wissenschaftliches Audit- & Konsolenprotokoll',
      `Exportiert: ${new Date().toISOString()}`,
      '========================================================================',
      '',
      '--- AUSGEFÜHRTE BEFEHLE ---',
      ...consoleLogs.map(
        (l) => `[${l.timestamp}] [${l.mode}] RC=${l.returnCode} $ ${l.command}\n    ${l.output}`
      ),
      '',
      '--- WINDOWS EVENT-LOG (BLUETOOTH) ---',
      ...eventLogs.map(
        (e) =>
          `[${e.timestamp}] ${e.source} (Event-ID ${e.eventId}, ${e.level}): ${e.message}\n    Erklärung: ${e.plainExplanation}`
      ),
    ];
    triggerTextDownload('bt-sanitizer-audit-log.txt', lines.join('\n'));
  };

  return (
    <div className="space-y-6">
      {/* Registry, Cache & MMDevices Audit */}
      <section
        aria-label="Bluetooth-Registry- und Cache-Inspektor"
        className="bg-[#111723] border border-[#1E283B] rounded-lg p-5 space-y-4"
      >
        <div>
          <h2 className="text-sm font-semibold text-[#E6ECF5]">
            Registry-, BLE-Cache- &amp; Audio-Endpunkt-Inspektor (Read-Only Audit)
          </h2>
          <p className="text-xs text-[#8B9BB6] mt-0.5">
            SYSTEM-geschützte Schlüssel (z. B. kryptografische Link-Keys) werden niemals unsicher manipuliert, sondern transparent ausgewiesen.
          </p>
        </div>

        <div className="divide-y divide-[#1A2334] border border-[#1C2537] rounded-md">
          {registryAudits.map((node) => (
            <div key={node.id} className="p-3.5 bg-[#0D131F] space-y-1.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono text-xs text-[#E6ECF5] break-all">
                  {node.path}
                </span>
                {node.accessStatus === 'protected_system' ? (
                  <span className="inline-flex items-center gap-1 px-2 py-0.5 text-[11px] rounded-[4px] border bg-[#271F10] text-[#FBBF24] border-[#4A3818] whitespace-nowrap">
                    <Lock className="w-3 h-3" aria-hidden="true" />
                    Geschützt (SYSTEM-Kontext)
                  </span>
                ) : node.accessStatus === 'missing' ? (
                  <span className="inline-flex px-2 py-0.5 text-[11px] rounded-[4px] border bg-[#1C2333] text-[#9AA8BF] border-[#2C374F]">
                    Nicht vorhanden
                  </span>
                ) : (
                  <span className="font-mono tabular-nums text-[11px] text-[#9AA8BF]">
                    Gesamt: {node.totalEntries} · Verwaist:{' '}
                    <span className={node.orphanedEntries > 0 ? 'text-[#F87171]' : 'text-[#4ADE80]'}>
                      {node.orphanedEntries}
                    </span>
                  </span>
                )}
              </div>
              <p className="text-xs text-[#9AA8BF]">{node.purpose}</p>
              <p className="text-[11px] text-[#7C8CA8] leading-relaxed">{node.explanation}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Backups & Snapshots */}
      <section
        aria-label="Sicherungen und Audit-Export"
        className="bg-[#111723] border border-[#1E283B] rounded-lg p-5 space-y-4"
      >
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-[#E6ECF5]">
              Automatische Backups (.reg &amp; JSON-Snapshots) &amp; Audit-Export
            </h2>
            <p className="text-xs text-[#8B9BB6] mt-0.5">
              Jede Live-Bereinigung legt automatisch einen datierten Wiederherstellungsordner an.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={onCreateManualBackup}
              className="px-3 py-1.5 text-xs font-semibold bg-[#2B7FFF] hover:bg-[#3A8BFF] text-white rounded-md transition-colors inline-flex items-center gap-1.5 whitespace-nowrap"
            >
              <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Snapshot jetzt erstellen</span>
            </button>
            {isElectronWindows && onOpenBackupsFolder && (
              <button
                type="button"
                onClick={() => onOpenBackupsFolder()}
                className="px-3 py-1.5 text-xs font-medium bg-[#161E2E] hover:bg-[#1F2C45] border border-[#26334B] text-[#DCE4F2] rounded-md inline-flex items-center gap-1.5 whitespace-nowrap"
              >
                <FolderOpen className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Backup-Ordner öffnen</span>
              </button>
            )}
            <button
              type="button"
              onClick={() => onExportAuditReport('markdown')}
              className="px-3 py-1.5 text-xs font-medium bg-[#161E2E] hover:bg-[#1F2C45] border border-[#26334B] text-[#DCE4F2] rounded-md inline-flex items-center gap-1.5 whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Bericht (.md)</span>
            </button>
            <button
              type="button"
              onClick={() => onExportAuditReport('json')}
              className="px-3 py-1.5 text-xs font-medium bg-[#161E2E] hover:bg-[#1F2C45] border border-[#26334B] text-[#DCE4F2] rounded-md inline-flex items-center gap-1.5 whitespace-nowrap"
            >
              <FileJson className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Bericht (.json)</span>
            </button>
            <button
              type="button"
              onClick={() => onExportAuditReport('csv')}
              className="px-3 py-1.5 text-xs font-medium bg-[#161E2E] hover:bg-[#1F2C45] border border-[#26334B] text-[#DCE4F2] rounded-md inline-flex items-center gap-1.5 whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Geräte (.csv)</span>
            </button>
            <button
              type="button"
              onClick={exportAuditTxt}
              className="px-3 py-1.5 text-xs font-medium bg-[#161E2E] hover:bg-[#1F2C45] border border-[#26334B] text-[#DCE4F2] rounded-md inline-flex items-center gap-1.5 whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Konsole (.txt)</span>
            </button>
          </div>
        </div>

        {backups.length === 0 ? (
          <div className="p-6 bg-[#0D131F] border border-[#1C2537] rounded-md text-center text-xs text-[#7C8CA8]">
            Noch keine Sicherungen in dieser Sitzung erstellt. Führen Sie eine Live-Bereinigung aus oder klicken Sie auf „Snapshot jetzt erstellen“.
          </div>
        ) : (
          <div className="divide-y divide-[#1A2334] border border-[#1C2537] rounded-md">
            {backups.map((bak) => (
              <div
                key={bak.id}
                className="p-3.5 bg-[#0D131F] flex flex-col lg:flex-row lg:items-center justify-between gap-3 text-xs"
              >
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono font-semibold text-[#E6ECF5]">
                      ./{bak.folderName}/
                    </span>
                    <span className="text-[#6F809C]">·</span>
                    <span className="font-mono tabular-nums text-[#8B9BB6]">
                      {bak.timestamp}
                    </span>
                    <span className="text-[#6F809C]">·</span>
                    <span className="font-mono tabular-nums text-[#8B9BB6]">
                      {bak.sizeKb} KB ({bak.deviceCountBefore} Geräte)
                    </span>
                  </div>
                  <div className="text-[#9AA8BF]">
                    {bak.reason} · Wiederherstellungspunkt:{' '}
                    <span
                      className={
                        bak.restorePointStatus === 'created'
                          ? 'text-[#4ADE80]'
                          : 'text-[#FBBF24]'
                      }
                    >
                      {bak.restorePointStatus === 'created'
                        ? 'Erstellt (Checkpoint-Computer)'
                        : 'Computerschutz deaktiviert (Fallback aktiv)'}
                    </span>
                  </div>
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  {isElectronWindows && onOpenBackupsFolder && (
                    <button
                      type="button"
                      onClick={() => onOpenBackupsFolder(bak.folderName)}
                      className="px-2.5 py-1 text-[11px] bg-[#161E2E] hover:bg-[#1F2C45] border border-[#26334B] text-[#DCE4F2] rounded inline-flex items-center gap-1"
                    >
                      <FolderOpen className="w-3 h-3" aria-hidden="true" />
                      Ordner
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() =>
                      triggerTextDownload(
                        `${bak.folderName.replace('/', '_')}_backup.reg`,
                        bak.regFileContent
                      )
                    }
                    className="px-2.5 py-1 text-[11px] bg-[#161E2E] hover:bg-[#1F2C45] border border-[#26334B] text-[#DCE4F2] rounded inline-flex items-center gap-1"
                  >
                    <FileCode2 className="w-3 h-3" aria-hidden="true" />
                    .reg laden
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      triggerTextDownload(
                        `${bak.folderName.replace('/', '_')}_devices.json`,
                        bak.jsonSnapshotContent,
                        'application/json'
                      )
                    }
                    className="px-2.5 py-1 text-[11px] bg-[#161E2E] hover:bg-[#1F2C45] border border-[#26334B] text-[#DCE4F2] rounded inline-flex items-center gap-1"
                  >
                    <FileJson className="w-3 h-3" aria-hidden="true" />
                    JSON laden
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Windows Event-Log Viewer (Bluetooth Events) */}
      <section
        aria-label="Windows-Ereignisprotokoll Bluetooth"
        className="bg-[#111723] border border-[#1E283B] rounded-lg p-5 space-y-4"
      >
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-[#E6ECF5]">
              Windows-Ereignisprotokoll (Letzte {eventLogs.length} Bluetooth-Ereignisse)
            </h2>
            <p className="text-xs text-[#8B9BB6] mt-0.5">
              Quellen: BTHUSB (inkl. Event-ID 49), BTHPORT, BTHLE, DeviceSetupManager — inkl. Klartext-Erklärung.
            </p>
          </div>

          <div
            role="tablist"
            aria-label="Event-Log Quelle filtern"
            className="flex flex-wrap items-center gap-1 p-1 bg-[#0C111B] border border-[#1B2436] rounded-md"
          >
            {['ALL', 'BTHUSB', 'BTHPORT', 'BTHLE', 'DeviceSetupManager'].map((src) => (
              <button
                key={src}
                type="button"
                role="tab"
                aria-selected={sourceFilter === src}
                onClick={() => setSourceFilter(src)}
                className={`px-2.5 py-1 text-[11px] font-medium rounded whitespace-nowrap ${
                  sourceFilter === src
                    ? 'bg-[#1C2942] text-white'
                    : 'text-[#8B9BB6] hover:text-white'
                }`}
              >
                {src === 'ALL' ? 'Alle Quellen' : src}
              </button>
            ))}
          </div>
        </div>

        {filteredEvents.length === 0 ? (
          <div className="p-6 bg-[#0D131F] border border-[#1C2537] rounded-md text-center text-xs text-[#7C8CA8]">
            Keine Bluetooth-Ereigniseinträge für diesen Filter vorhanden.
          </div>
        ) : (
          <div className="divide-y divide-[#1A2334] border border-[#1C2537] rounded-md max-h-[420px] overflow-y-auto">
            {filteredEvents.map((ev) => (
              <div key={ev.id} className="p-3.5 bg-[#0D131F] space-y-1 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2 font-mono">
                    <span
                      className={`px-1.5 py-0.5 text-[10px] rounded-[3px] border ${
                        ev.level === 'Fehler'
                          ? 'bg-[#2A1419] text-[#F87171] border-[#52222B]'
                          : ev.level === 'Warnung'
                            ? 'bg-[#271F10] text-[#FBBF24] border-[#4A3818]'
                            : 'bg-[#122038] text-[#60A5FA] border-[#213B66]'
                      }`}
                    >
                      {ev.level}
                    </span>
                    <span className="text-[#E6ECF5] font-semibold">{ev.source}</span>
                    <span className="text-[#7C8CA8]">Event-ID {ev.eventId}</span>
                  </div>
                  <span className="font-mono tabular-nums text-[11px] text-[#7C8CA8]">
                    {ev.timestamp}
                  </span>
                </div>
                <p className="text-[#CBD5E7] leading-relaxed">{ev.message}</p>
                <p className="text-[11px] text-[#8B9BB6]">
                  <span className="text-[#60A5FA] font-medium">Klartext:</span>{' '}
                  {ev.plainExplanation}
                </p>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
