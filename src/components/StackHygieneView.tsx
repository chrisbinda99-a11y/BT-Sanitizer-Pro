// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Tiktakticus
// https://github.com/chrisbinda99-a11y/bt-sanitizer-pro

import { useState } from 'react';
import {
  AlertTriangle,
  Play,
  RefreshCw,
  Square,
  Trash2,
} from 'lucide-react';
import { DriverPackage, ServiceEntry } from '../engine/types';

interface StackHygieneViewProps {
  services: ServiceEntry[];
  driverPackages: DriverPackage[];
  activeHidCount: number;
  dryRun: boolean;
  onServiceAction: (serviceName: string, action: 'start' | 'stop' | 'restart') => void;
  onResetStack: () => void;
  onRemoveDriver: (publishedName: string) => void;
}

export function StackHygieneView({
  services,
  driverPackages,
  activeHidCount,
  dryRun,
  onServiceAction,
  onResetStack,
  onRemoveDriver,
}: StackHygieneViewProps) {
  const [confirmStackReset, setConfirmStackReset] = useState(false);

  return (
    <div className="space-y-6">
      {/* Bluetooth Services Live Overview */}
      <section
        aria-label="Bluetooth-Systemdienste"
        className="bg-[#111723] border border-[#1E283B] rounded-lg p-5 space-y-4"
      >
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-[#E6ECF5]">
              Kritische Windows-Bluetooth- & Audio-Dienste
            </h2>
            <p className="text-xs text-[#8B9BB6] mt-0.5">
              Deterministische Steuerung in Reihenfolge bthserv → BthAvctpSvc → BTAGService (+ DAF &amp; Audiosrv) mit aktivem WaitForStatus(&apos;Running&apos;, 10s).
            </p>
          </div>

          <button
            type="button"
            onClick={() => setConfirmStackReset(true)}
            className="px-4 py-2 text-xs font-semibold bg-[#2B7FFF] hover:bg-[#3A8BFF] text-white rounded-md transition-colors flex items-center gap-2 whitespace-nowrap shrink-0"
          >
            <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
            <span>
              {dryRun
                ? 'Bluetooth-Stack-Neustart simulieren'
                : 'Bluetooth-Stack sauber neu starten'}
            </span>
          </button>
        </div>

        <div className="overflow-x-auto border border-[#1C2537] rounded-md">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-[#0D131F] border-b border-[#1C2537] text-[11px] font-semibold text-[#8B9BB6]">
                <th className="py-2.5 px-3">Dienstname</th>
                <th className="py-2.5 px-3">Starttyp</th>
                <th className="py-2.5 px-3">Status & PID</th>
                <th className="py-2.5 px-3 text-right">Steuerung</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1A2334] text-xs">
              {services.map((svc) => (
                <tr key={svc.name} className="hover:bg-[#141C2B]">
                  <td className="py-3 px-3">
                    <div className="font-medium text-[#E6ECF5]">
                      {svc.displayName}{' '}
                      <span className="font-mono text-[#7C8CA8]">({svc.name})</span>
                    </div>
                    <div className="text-[11px] text-[#7C8CA8] mt-0.5">
                      {svc.description}
                    </div>
                  </td>
                  <td className="py-3 px-3 font-mono text-[11px] text-[#B4C2D9] whitespace-nowrap">
                    {svc.startType}
                  </td>
                  <td className="py-3 px-3 font-mono tabular-nums whitespace-nowrap">
                    <span
                      className={`inline-flex items-center px-2 py-0.5 text-[11px] rounded-[4px] border ${
                        svc.state === 'RUNNING'
                          ? 'bg-[#12261E] text-[#4ADE80] border-[#1F4A36]'
                          : 'bg-[#2A1419] text-[#F87171] border-[#52222B]'
                      }`}
                    >
                      {svc.state}
                    </span>
                    {svc.pid && (
                      <span className="text-[#7C8CA8] ml-2 text-[11px]">
                        PID {svc.pid}
                      </span>
                    )}
                  </td>
                  <td className="py-3 px-3 text-right whitespace-nowrap">
                    <div className="inline-flex items-center gap-1.5">
                      <button
                        type="button"
                        aria-label={`${svc.name} starten`}
                        onClick={() => onServiceAction(svc.name, 'start')}
                        disabled={svc.state === 'RUNNING' && !dryRun}
                        className="px-2.5 py-1 text-[11px] bg-[#161E2E] hover:bg-[#1F2C45] disabled:opacity-40 border border-[#26334B] text-[#DCE4F2] rounded inline-flex items-center gap-1"
                      >
                        <Play className="w-3 h-3" aria-hidden="true" />
                        Start
                      </button>
                      <button
                        type="button"
                        aria-label={`${svc.name} stoppen`}
                        onClick={() => onServiceAction(svc.name, 'stop')}
                        disabled={svc.state === 'STOPPED' && !dryRun}
                        className="px-2.5 py-1 text-[11px] bg-[#161E2E] hover:bg-[#1F2C45] disabled:opacity-40 border border-[#26334B] text-[#DCE4F2] rounded inline-flex items-center gap-1"
                      >
                        <Square className="w-3 h-3" aria-hidden="true" />
                        Stopp
                      </button>
                      <button
                        type="button"
                        aria-label={`${svc.name} neu starten`}
                        onClick={() => onServiceAction(svc.name, 'restart')}
                        className="px-2.5 py-1 text-[11px] bg-[#161E2E] hover:bg-[#1F2C45] border border-[#26334B] text-[#DCE4F2] rounded inline-flex items-center gap-1"
                      >
                        <RefreshCw className="w-3 h-3" aria-hidden="true" />
                        Neustart
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Installed Bluetooth OEM Driver Packages (.inf) */}
      <section
        aria-label="Installierte Bluetooth-OEM-Treiberpakete"
        className="bg-[#111723] border border-[#1E283B] rounded-lg p-5 space-y-4"
      >
        <div>
          <h2 className="text-sm font-semibold text-[#E6ECF5]">
            Windows Driver Store — Installierte Bluetooth-OEM-Treiberpakete (.inf)
          </h2>
          <p className="text-xs text-[#8B9BB6] mt-0.5">
            Abgefragt via <span className="font-mono text-[#B4C2D9]">pnputil /enum-drivers</span>. Veraltete Duplikate werden strikt ohne <span className="font-mono">/force</span> entfernt, sodass aktive Treiber niemals beschädigt werden.
          </p>
        </div>

        {driverPackages.length === 0 ? (
          <div className="p-6 bg-[#0D131F] border border-[#1C2537] rounded-md text-xs text-[#7C8CA8] text-center">
            Keine OEM-Bluetooth-Treiberpakete im Driver Store gefunden.
          </div>
        ) : (
          <div className="overflow-x-auto border border-[#1C2537] rounded-md">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="bg-[#0D131F] border-b border-[#1C2537] text-[11px] font-semibold text-[#8B9BB6]">
                  <th className="py-2.5 px-3">Veröffentlicht</th>
                  <th className="py-2.5 px-3">Original-INF & Anbieter</th>
                  <th className="py-2.5 px-3">Version & Datum</th>
                  <th className="py-2.5 px-3">Status</th>
                  <th className="py-2.5 px-3 text-right">Hygiene-Aktion</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1A2334] text-xs">
                {driverPackages.map((pkg) => (
                  <tr key={pkg.publishedName} className="hover:bg-[#141C2B]">
                    <td className="py-2.5 px-3 font-mono font-semibold text-[#E6ECF5] whitespace-nowrap">
                      {pkg.publishedName}
                    </td>
                    <td className="py-2.5 px-3">
                      <div className="font-mono text-[#CBD5E7]">{pkg.originalName}</div>
                      <div className="text-[11px] text-[#7C8CA8]">{pkg.provider}</div>
                    </td>
                    <td className="py-2.5 px-3 font-mono tabular-nums text-[#B4C2D9] whitespace-nowrap">
                      {pkg.version} · {pkg.date}
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      {pkg.inUse ? (
                        <span className="inline-flex px-2 py-0.5 text-[11px] rounded-[4px] border bg-[#12261E] text-[#4ADE80] border-[#1F4A36]">
                          Aktiv in Verwendung
                        </span>
                      ) : pkg.isOutdatedDuplicate ? (
                        <span className="inline-flex px-2 py-0.5 text-[11px] rounded-[4px] border bg-[#271F10] text-[#FBBF24] border-[#4A3818]">
                          Veraltetes Duplikat ({pkg.supersededBy})
                        </span>
                      ) : (
                        <span className="text-[#8B9BB6]">Bereit</span>
                      )}
                    </td>
                    <td className="py-2.5 px-3 text-right whitespace-nowrap">
                      <button
                        type="button"
                        disabled={pkg.inUse}
                        onClick={() => onRemoveDriver(pkg.publishedName)}
                        className="px-2.5 py-1 text-[11px] font-medium bg-[#161E2E] hover:bg-[#2A1820] hover:border-[#632934] hover:text-[#FCA5A5] disabled:opacity-35 border border-[#26334B] text-[#CBD5E7] rounded inline-flex items-center gap-1 transition-colors"
                      >
                        <Trash2 className="w-3 h-3" aria-hidden="true" />
                        <span>
                          {pkg.inUse ? 'Geschützt (Aktiv)' : 'Ohne /force entfernen'}
                        </span>
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Stack Reset Confirmation Modal */}
      {confirmStackReset && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="stack-reset-title"
          className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4"
        >
          <div className="bg-[#111723] border border-[#354461] rounded-lg max-w-md w-full p-5 space-y-4">
            <div className="flex items-start gap-3">
              <AlertTriangle className="w-5 h-5 text-[#FBBF24] shrink-0 mt-0.5" aria-hidden="true" />
              <div>
                <h3 id="stack-reset-title" className="text-sm font-semibold text-white">
                  Bluetooth-Stack sauber neu starten
                </h3>
                <p className="text-xs text-[#9AA8BF] mt-1.5 leading-relaxed">
                  {activeHidCount > 0
                    ? `Warnung: Es sind aktuell ${activeHidCount} aktive Bluetooth-Eingabegeräte (Maus/Tastatur) verbunden. Während des Neustarts in Reihenfolge bthserv → BthAvctpSvc → BTAGService (+ DAF/Audiosrv & Host-Controller) wird die Verbindung für ca. 4–6 Sekunden unterbrochen und nach einer 3s Settle-Phase automatisch verifiziert.`
                    : 'bthserv, BthAvctpSvc, BTAGService, DeviceAssociationService und Audiosrv werden deterministisch neu gestartet (WaitForStatus Running, 10s) und nach einer 3s Settle-Phase verifiziert.'}
                </p>
              </div>
            </div>

            <div className="flex items-center justify-end gap-2.5 pt-2">
              <button
                type="button"
                onClick={() => setConfirmStackReset(false)}
                className="px-3.5 py-1.5 text-xs font-medium bg-[#161E2E] hover:bg-[#1E2A42] border border-[#26334B] text-[#DCE4F2] rounded-md"
              >
                Abbrechen
              </button>
              <button
                type="button"
                onClick={() => {
                  onResetStack();
                  setConfirmStackReset(false);
                }}
                className="px-3.5 py-1.5 text-xs font-semibold bg-[#2B7FFF] hover:bg-[#3A8BFF] text-white rounded-md"
              >
                {dryRun ? 'Stack-Neustart simulieren' : 'Jetzt sauber neu starten'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
