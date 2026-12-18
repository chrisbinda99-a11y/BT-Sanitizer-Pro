// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Tiktakticus
// https://github.com/chrisbinda99-a11y/bt-sanitizer-pro

import { useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronRight,
  Play,
  RotateCcw,
  ShieldCheck,
  Wrench,
} from 'lucide-react';
import {
  buildTroubleshooterPlan,
  formatComDbHex,
} from '../engine/bluetoothLogic';
import { getProblemCodeInfo } from '../engine/problemCodes';
import { BluetoothDevice, ComPortEntry } from '../engine/types';

export interface TroubleshooterOutcome {
  success: boolean;
  message: string;
  verifiedCode?: number | null;
}

interface ComAndWizardViewProps {
  comDbMask: number[];
  comPorts: ComPortEntry[];
  devices: BluetoothDevice[];
  dryRun: boolean;
  onFreeComPorts: (ports?: number[]) => void;
  onExecuteTroubleshooter: (
    deviceId: string
  ) => TroubleshooterOutcome | Promise<TroubleshooterOutcome>;
}

export function ComAndWizardView({
  comDbMask,
  comPorts,
  devices,
  dryRun,
  onFreeComPorts,
  onExecuteTroubleshooter,
}: ComAndWizardViewProps) {
  const [selectedPort, setSelectedPort] = useState<ComPortEntry | null>(
    comPorts.find((c) => c.isOrphanedBlocked) ?? comPorts[0] ?? null
  );

  const faultyDevices = useMemo(
    () => devices.filter((d) => d.problemCode !== 0),
    [devices]
  );

  const [wizardStep, setWizardStep] = useState<1 | 2 | 3>(1);
  const [wizardDeviceId, setWizardDeviceId] = useState<string>(
    faultyDevices[0]?.id ?? ''
  );
  const [wizardRunning, setWizardRunning] = useState(false);
  const [wizardOutcome, setWizardOutcome] = useState<{
    deviceName: string;
    oldCode: number;
    verifiedCode?: number | null;
    success: boolean;
    message: string;
    wasDryRun: boolean;
  } | null>(null);

  const activeSelectedPort =
    (selectedPort && comPorts.find((c) => c.portNumber === selectedPort.portNumber)) ??
    comPorts[0] ??
    null;

  const blockedPorts = comPorts.filter((c) => c.isOrphanedBlocked);
  const activePorts = comPorts.filter((c) => c.isActiveHardware);

  const wizardDevice =
    faultyDevices.find((d) => d.id === wizardDeviceId) ?? faultyDevices[0] ?? null;
  const wizardPlan = wizardDevice ? buildTroubleshooterPlan(wizardDevice) : null;

  const handleRunWizardFix = async () => {
    if (!wizardDevice || wizardRunning) return;
    const oldCode = wizardDevice.problemCode;
    const name = wizardDevice.friendlyName;
    setWizardRunning(true);
    try {
      const res = await onExecuteTroubleshooter(wizardDevice.id);
      setWizardOutcome({
        deviceName: name,
        oldCode,
        verifiedCode: res.verifiedCode,
        success: res.success,
        message: res.message,
        wasDryRun: dryRun,
      });
      setWizardStep(3);
    } finally {
      setWizardRunning(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Section 1: COM-Port-Matrix (COM1-COM64) */}
      <section
        aria-label="COM-Port-Matrix und ComDB-Forensik"
        className="bg-[#111723] border border-[#1E283B] rounded-lg p-5 space-y-4"
      >
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-[#E6ECF5]">
              COM-Port-Matrix (COM1–COM64) & ComDB-Bitmasken-Forensik
            </h2>
            <p className="text-xs text-[#8B9BB6] mt-0.5">
              Abgleich von <span className="font-mono text-[#B4C2D9]">HKLM\...\COM Name Arbiter\ComDB</span> gegen aktive Ports in <span className="font-mono text-[#B4C2D9]">HARDWARE\DEVICEMAP\SERIALCOMM</span>.
            </p>
          </div>

          <button
            type="button"
            onClick={() => onFreeComPorts()}
            disabled={blockedPorts.length === 0}
            className="px-4 py-2 text-xs font-semibold bg-[#2B7FFF] hover:bg-[#3A8BFF] disabled:opacity-45 text-white rounded-md transition-colors whitespace-nowrap shrink-0"
          >
            {dryRun
              ? `Alle blockierten BT-Ports simulieren (${blockedPorts.length})`
              : `Alle blockierten BT-Ports freigeben (${blockedPorts.length})`}
          </button>
        </div>

        {/* Legend & Live Hex Mask */}
        <div className="flex flex-wrap items-center justify-between gap-3 py-2.5 px-3 bg-[#0C111B] border border-[#1B2436] rounded-md text-xs">
          <div className="flex flex-wrap items-center gap-4">
            <span className="flex items-center gap-1.5 text-[#9AA8BF]">
              <span className="w-3 h-3 rounded-[3px] bg-[#161E2E] border border-[#2A3750]" aria-hidden="true" />
              Frei
            </span>
            <span className="flex items-center gap-1.5 text-[#4ADE80]">
              <span className="w-3 h-3 rounded-[3px] bg-[#122D21] border border-[#225C41]" aria-hidden="true" />
              Aktiv belegt / Geschützt ({activePorts.length})
            </span>
            <span className="flex items-center gap-1.5 text-[#F87171]">
              <span className="w-3 h-3 rounded-[3px] bg-[#36161C] border border-[#732835]" aria-hidden="true" />
              Verwaist blockiert BT-SPP ({blockedPorts.length})
            </span>
          </div>
          <div className="font-mono tabular-nums text-[11px] text-[#93A4BE]">
            ComDB (Bytes 0–7):{' '}
            <span data-testid="comdb-hex" className="text-[#E6ECF5]">
              {formatComDbHex(comDbMask, 8)}
            </span>
          </div>
        </div>

        {/* Matrix Grid */}
        <div className="grid grid-cols-4 sm:grid-cols-8 lg:grid-cols-16 gap-1.5">
          {comPorts.map((port) => {
            const isSelected = activeSelectedPort?.portNumber === port.portNumber;
            let cellStyle =
              'bg-[#141C2B] border-[#222F47] text-[#7C8CA8] hover:border-[#3A4D70]';
            if (port.isOrphanedBlocked) {
              cellStyle =
                'bg-[#33151B] border-[#752734] text-[#FCA5A5] hover:border-[#EF4444] font-semibold';
            } else if (port.isActiveHardware) {
              cellStyle =
                'bg-[#112A1F] border-[#215A40] text-[#4ADE80] hover:border-[#22C55E] font-semibold';
            } else if (port.isReservedInComDb) {
              cellStyle =
                'bg-[#2C2111] border-[#61471E] text-[#FBBF24]';
            }

            return (
              <button
                key={port.portNumber}
                type="button"
                onClick={() => setSelectedPort(port)}
                aria-label={`${port.portName} ${
                  port.isOrphanedBlocked
                    ? 'Verwaist blockiert'
                    : port.isActiveHardware
                      ? 'Aktiv belegt geschützt'
                      : 'Frei'
                }`}
                className={`py-2 px-1 text-[11px] font-mono tabular-nums rounded border transition-colors ${cellStyle} ${
                  isSelected ? 'ring-2 ring-[#2B7FFF] ring-offset-1 ring-offset-[#111723]' : ''
                }`}
              >
                COM{port.portNumber}
              </button>
            );
          })}
        </div>

        {/* Selected Port Details */}
        {activeSelectedPort && (
          <div className="bg-[#0D131F] border border-[#1C2537] rounded-md p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs">
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono font-semibold text-[#F4F7FC]">
                  {activeSelectedPort.portName}
                </span>
                <span className="text-[#6F809C]">·</span>
                <span className="text-[#B4C2D9]">
                  {activeSelectedPort.ownerDeviceName ?? 'Nicht belegt (Bit = 0)'}
                </span>
                <span className="text-[#6F809C]">·</span>
                <span className="font-mono text-[#7C8CA8]">
                  Byte {Math.floor((activeSelectedPort.portNumber - 1) / 8)}, Bit{' '}
                  {(activeSelectedPort.portNumber - 1) % 8}
                </span>
              </div>
              {activeSelectedPort.instanceId && (
                <div className="font-mono text-[11px] text-[#7C8CA8] break-all">
                  {activeSelectedPort.instanceId}
                </div>
              )}
            </div>

            {activeSelectedPort.isOrphanedBlocked ? (
              <button
                type="button"
                onClick={() => onFreeComPorts([activeSelectedPort.portNumber])}
                className="px-3 py-1.5 text-xs font-medium bg-[#2B7FFF] hover:bg-[#3A8BFF] text-white rounded-md transition-colors whitespace-nowrap shrink-0"
              >
                {dryRun
                  ? `${activeSelectedPort.portName} Freigabe simulieren`
                  : `${activeSelectedPort.portName} einzeln freigeben`}
              </button>
            ) : activeSelectedPort.isActiveHardware ? (
              <span className="text-[#4ADE80] font-medium flex items-center gap-1.5 whitespace-nowrap">
                <ShieldCheck className="w-4 h-4" aria-hidden="true" />
                Aktiver Port — strikt geschützt
              </span>
            ) : (
              <span className="text-[#7C8CA8] whitespace-nowrap">Port ist frei verfügbar</span>
            )}
          </div>
        )}
      </section>

      {/* Section 2: 3-Step Guided Gerätefehler-Assistent */}
      <section
        aria-label="Geführter Gerätefehler-Assistent"
        className="bg-[#111723] border border-[#1E283B] rounded-lg p-5 space-y-5"
      >
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-[#E6ECF5] flex items-center gap-2">
              <Wrench className="w-4 h-4 text-[#60A5FA]" aria-hidden="true" />
              Gerätefehler-Assistent (Automatisierte Problemcode-Heilung)
            </h2>
            <p className="text-xs text-[#8B9BB6] mt-0.5">
              Spezialisierte Playbooks für Code 10, Code 22, Code 28, Code 31, Code 43 und Code 45.
            </p>
          </div>

          {/* 3-Step Progress Indicator */}
          <div className="flex items-center gap-2 text-xs">
            {[
              { step: 1 as const, label: '1. Diagnose' },
              { step: 2 as const, label: '2. Reparaturplan' },
              { step: 3 as const, label: '3. Verifikation' },
            ].map((s, idx) => (
              <div key={s.step} className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => {
                    if (s.step === 1 || (s.step === 2 && wizardDevice)) {
                      setWizardStep(s.step);
                    }
                  }}
                  className={`px-2.5 py-1 rounded text-xs font-medium whitespace-nowrap ${
                    wizardStep === s.step
                      ? 'bg-[#1D2D4A] text-white border border-[#34548A]'
                      : 'text-[#7C8CA8] hover:text-[#CBD5E7]'
                  }`}
                >
                  {s.label}
                </button>
                {idx < 2 && (
                  <ChevronRight className="w-3.5 h-3.5 text-[#495773]" aria-hidden="true" />
                )}
              </div>
            ))}
          </div>
        </div>

        {/* Step 1: Diagnose */}
        {wizardStep === 1 && (
          <div className="space-y-4">
            {faultyDevices.length === 0 ? (
              <div className="p-6 bg-[#0D131F] border border-[#1C2537] rounded-md text-center space-y-2">
                <CheckCircle2 className="w-6 h-6 text-[#4ADE80] mx-auto" aria-hidden="true" />
                <p className="text-sm font-medium text-[#E6ECF5]">
                  Keine Gerätefehler (Code 10/22/28/31/43/45) im System erkannt.
                </p>
                <p className="text-xs text-[#7C8CA8]">
                  Alle Bluetooth-Adapter und verbundenen PnP-Instanzen melden ProblemCode 0.
                </p>
              </div>
            ) : (
              <>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  {faultyDevices.map((dev) => {
                    const info = getProblemCodeInfo(dev.problemCode);
                    const active = wizardDevice?.id === dev.id;
                    return (
                      <button
                        key={dev.id}
                        type="button"
                        onClick={() => setWizardDeviceId(dev.id)}
                        className={`text-left p-3.5 rounded-md border transition-colors ${
                          active
                            ? 'bg-[#162238] border-[#2B7FFF]'
                            : 'bg-[#0D131F] border-[#1C2537] hover:border-[#2E3E5C]'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-xs font-semibold text-[#F4F7FC] truncate">
                            {dev.friendlyName}
                          </span>
                          <span className="font-mono text-[11px] font-semibold text-[#F87171] shrink-0">
                            Code {dev.problemCode}
                          </span>
                        </div>
                        <p className="text-[11px] text-[#8B9BB6] mt-1">{info.shortLabel}</p>
                        <p className="text-[11px] text-[#7C8CA8] mt-1.5 line-clamp-2">
                          {info.cause}
                        </p>
                      </button>
                    );
                  })}
                </div>

                <div className="flex justify-end">
                  <button
                    type="button"
                    disabled={!wizardDevice}
                    onClick={() => setWizardStep(2)}
                    className="px-4 py-2 text-xs font-semibold bg-[#2B7FFF] hover:bg-[#3A8BFF] disabled:opacity-45 text-white rounded-md transition-colors flex items-center gap-1.5"
                  >
                    <span>Reparaturplan prüfen</span>
                    <ChevronRight className="w-3.5 h-3.5" aria-hidden="true" />
                  </button>
                </div>
              </>
            )}
          </div>
        )}

        {/* Step 2: Review Repair Plan */}
        {wizardStep === 2 && wizardPlan && (
          <div className="space-y-4">
            <div className="bg-[#0D131F] border border-[#1C2537] rounded-md p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h3 className="text-sm font-semibold text-[#F4F7FC]">
                    {wizardPlan.device.friendlyName}
                  </h3>
                  <p className="text-xs text-[#F87171] mt-0.5">
                    {wizardPlan.problemInfo.title}
                  </p>
                </div>
                <span className="text-xs font-mono text-[#8B9BB6] tabular-nums">
                  Geschätzte Dauer: ~{wizardPlan.estimatedSeconds}s
                </span>
              </div>

              <p className="text-xs text-[#A8B7CE] leading-relaxed">
                {wizardPlan.problemInfo.playbookSummary}
              </p>

              <div className="space-y-1.5 pt-2">
                <div className="text-[11px] font-semibold text-[#8B9BB6]">
                  Deterministische Befehlssequenz
                </div>
                <div className="bg-[#080C13] border border-[#1A2334] rounded p-3 font-mono text-[11px] text-[#D4E0F5] space-y-1.5">
                  {wizardPlan.commands.map((cmd, idx) => (
                    <div key={idx} className="break-all">
                      <span className="text-[#60A5FA] mr-2">{idx + 1}.</span>
                      {cmd}
                    </div>
                  ))}
                </div>
              </div>

              <p className="text-xs text-[#FBBF24]">{wizardPlan.safetyNote}</p>
            </div>

            <div className="flex items-center justify-between gap-3">
              <button
                type="button"
                onClick={() => setWizardStep(1)}
                className="px-3.5 py-2 text-xs font-medium bg-[#161E2E] hover:bg-[#1E2A42] border border-[#26334B] text-[#DCE4F2] rounded-md"
              >
                Zurück zur Diagnose
              </button>
              <button
                type="button"
                disabled={wizardRunning}
                onClick={() => void handleRunWizardFix()}
                className="px-4 py-2 text-xs font-semibold bg-[#2B7FFF] hover:bg-[#3A8BFF] disabled:opacity-50 text-white rounded-md flex items-center gap-1.5"
              >
                <Play className="w-3.5 h-3.5" aria-hidden="true" />
                <span>
                  {wizardRunning
                    ? 'Führe Windows-Reparatur & Re-Scan aus...'
                    : dryRun
                      ? 'Playbook im Dry-Run simulieren'
                      : 'Playbook ausführen & verifizieren'}
                </span>
              </button>
            </div>
          </div>
        )}

        {/* Step 3: Verification Result */}
        {wizardStep === 3 && wizardOutcome && (
          <div className="space-y-4">
            <div
              className={`border rounded-md p-4 space-y-2 ${
                wizardOutcome.success
                  ? 'bg-[#0E1E17] border-[#1E4735]'
                  : 'bg-[#26161A] border-[#5A2935]'
              }`}
            >
              <div
                className={`flex items-center gap-2 text-sm font-semibold ${
                  wizardOutcome.success ? 'text-[#4ADE80]' : 'text-[#F87171]'
                }`}
              >
                {wizardOutcome.success ? (
                  <CheckCircle2 className="w-4 h-4" aria-hidden="true" />
                ) : (
                  <AlertTriangle className="w-4 h-4" aria-hidden="true" />
                )}
                <span>
                  {wizardOutcome.wasDryRun
                    ? 'Dry-Run-Simulation abgeschlossen'
                    : wizardOutcome.success
                      ? 'Reparatur real ausgeführt & Zielzustand verifiziert'
                      : 'Reparatur ausgeführt — Problem besteht laut Windows noch'}
                </span>
              </div>
              <p className="text-xs text-[#D5E9DF]">{wizardOutcome.message}</p>
              <p className="text-xs font-mono text-[#8FC7AB] tabular-nums">
                Gerät: {wizardOutcome.deviceName} · Vorher: Code {wizardOutcome.oldCode} →{' '}
                {wizardOutcome.wasDryRun
                  ? `Code ${wizardOutcome.oldCode} (Dry-Run unverändert)`
                  : wizardOutcome.verifiedCode === 0
                    ? 'Code 0 (DN_STARTED — verifiziert)'
                    : wizardOutcome.verifiedCode === null
                      ? 'Entfernt / Bereinigt (verifiziert)'
                      : typeof wizardOutcome.verifiedCode === 'number'
                        ? `Code ${wizardOutcome.verifiedCode} (weiterhin aktiv — Hardware/Treiber prüfen)`
                        : wizardOutcome.success
                          ? 'Code 0 (DN_STARTED) / Bereinigt'
                          : 'Nicht behoben (Details im Konsolenprotokoll)'}
              </p>
            </div>

            <div className="flex justify-end">
              <button
                type="button"
                onClick={() => {
                  setWizardStep(1);
                  setWizardOutcome(null);
                }}
                className="px-4 py-2 text-xs font-medium bg-[#161E2E] hover:bg-[#1E2A42] border border-[#26334B] text-[#E6ECF5] rounded-md flex items-center gap-1.5"
              >
                <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Weiteres Gerät diagnostizieren</span>
              </button>
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
