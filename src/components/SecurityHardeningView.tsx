// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Tiktakticus
// https://github.com/chrisbinda99-a11y/bt-sanitizer-pro

import { useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Lock,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { evaluateBluetoothSecurity } from '../engine/bluetoothLogic';
import {
  BluetoothSecurityPolicy,
  EventLogEntry,
  SecurityHardeningOptions,
} from '../engine/types';

interface SecurityHardeningViewProps {
  policy: BluetoothSecurityPolicy;
  eventLogs: EventLogEntry[];
  dryRun: boolean;
  onApplyHardening: (options: SecurityHardeningOptions) => void;
  onRollbackSecurity: () => void;
}

export function SecurityHardeningView({
  policy,
  eventLogs,
  dryRun,
  onApplyHardening,
  onRollbackSecurity,
}: SecurityHardeningViewProps) {
  const [keySize, setKeySize] = useState<7 | 16>(
    policy.minimumEncryptionKeySize === 7 ? 7 : 16
  );
  const [disableDiscoverable, setDisableDiscoverable] = useState<boolean>(true);
  const [disableAdvertising, setDisableAdvertising] = useState<boolean>(true);
  const [disablePrepairing, setDisablePrepairing] = useState<boolean>(true);
  const [disableProximal, setDisableProximal] = useState<boolean>(true);

  const audit = evaluateBluetoothSecurity(policy, eventLogs);

  const scoreTone =
    audit.score >= 90
      ? 'text-[#4ADE80]'
      : audit.score >= 65
        ? 'text-[#60A5FA]'
        : audit.score >= 35
          ? 'text-[#FBBF24]'
          : 'text-[#F87171]';

  return (
    <div className="space-y-6">
      {/* Top Overview: Security Score + Anti-KNOB Event Indicator */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-stretch">
        <div className="xl:col-span-7 min-w-0 bg-[#111723] border border-[#1E283B] rounded-lg p-5 flex flex-col justify-between gap-4">
          <div className="flex flex-wrap items-start justify-between gap-4 min-w-0">
            <div className="min-w-0 flex-1">
              <h2 className="text-sm font-semibold text-[#E6ECF5] flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-[#60A5FA] shrink-0" aria-hidden="true" />
                <span>Wissenschaftliches Bluetooth Security-Hardening</span>
              </h2>
              <p className="text-xs text-[#8B9BB6] mt-1 leading-relaxed break-words">
                Kryptografische &amp; Policy-Härtung für{' '}
                <span className="font-mono text-[#CBD5E7] break-all">
                  HKLM\SYSTEM\CurrentControlSet\Policies\Hardware\Bluetooth
                </span>{' '}
                nach NIST SP 800-121 Rev. 2, Anti-KNOB (CVE-2019-9506) und Microsoft BTVS.
              </p>
            </div>

            <div className="text-right shrink-0">
              <div className="text-[11px] text-[#7C8CA8]">Security Score</div>
              <div
                data-testid="security-score-value"
                className={`text-3xl font-bold font-mono tabular-nums ${scoreTone}`}
              >
                {audit.score}
                <span className="text-sm text-[#7C8CA8] font-normal"> / 100</span>
              </div>
              <div className="text-xs font-medium text-[#CBD5E7]">{audit.grade}</div>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-3 border-t border-[#1C2537] text-xs">
            <div className="bg-[#0D131F] border border-[#1C2537] rounded-md p-3">
              <div className="text-[#7C8CA8]">BTHUSB Event-ID 49 (KNOB)</div>
              <div className="font-mono tabular-nums text-base font-semibold text-[#F4F7FC] mt-1">
                {audit.knobBlockedCount} abgelehnt
              </div>
            </div>
            <div
              data-testid="event48-watchdog-card"
              className={`border rounded-md p-3 ${
                audit.event48Count > 0
                  ? 'bg-[#261B0D] border-[#6B4A14]'
                  : 'bg-[#0D131F] border-[#1C2537]'
              }`}
            >
              <div className="text-[#7C8CA8]">Event-ID 48 (Kompatibilitäts-Wächter)</div>
              <div
                className={`font-mono tabular-nums text-base font-semibold mt-1 ${
                  audit.event48Count > 0 ? 'text-[#FBBF24]' : 'text-[#4ADE80]'
                }`}
              >
                {audit.event48Count > 0
                  ? `${audit.event48Count}× Altgerät abgelehnt`
                  : '0 Konflikte (Frei)'}
              </div>
            </div>
            <div className="bg-[#0D131F] border border-[#1C2537] rounded-md p-3">
              <div className="text-[#7C8CA8]">Aktive Schlüssellänge</div>
              <div className="font-mono tabular-nums text-base font-semibold text-[#F4F7FC] mt-1">
                {policy.enableMinimumEncryptionKeySize
                  ? `${policy.minimumEncryptionKeySize} Bytes (${policy.minimumEncryptionKeySize * 8}-Bit)`
                  : 'Standard (0)'}
              </div>
            </div>
          </div>

          {audit.event48Count > 0 && (
            <div
              role="alert"
              className="bg-[#231B0E] border border-[#5A4216] rounded-md p-3 text-xs text-[#FDE68A] flex items-start gap-2"
            >
              <AlertTriangle className="w-4 h-4 text-[#FBBF24] shrink-0 mt-0.5" aria-hidden="true" />
              <span>
                Kompatibilitäts-Wächter aktiv: Windows meldete BTHUSB Event-ID 48. Die Auto-Engine
                pausiert blindes Weiterhärten — wechseln Sie unten bei Bedarf auf 7 Bytes (56-Bit)
                oder nutzen Sie den 1-Klick-Rollback.
              </span>
            </div>
          )}
        </div>

        {/* Action Panel: Hardening Controls & 1-Click Rollback */}
        <div className="xl:col-span-5 bg-[#111723] border border-[#1E283B] rounded-lg p-5 flex flex-col justify-between gap-4">
          <div className="space-y-3.5">
            <h3 className="text-sm font-semibold text-[#E6ECF5]">
              Policy-Konfiguration &amp; Rollback
            </h3>

            {/* Encryption Key Size Radio */}
            <fieldset className="space-y-2">
              <legend className="text-xs font-medium text-[#B4C2D9]">
                MinimumEncryptionKeySize (Anti-KNOB)
              </legend>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                <label
                  className={`flex items-start gap-2 p-2.5 rounded-md border text-xs cursor-pointer ${
                    keySize === 16
                      ? 'bg-[#16233A] border-[#2B7FFF] text-white'
                      : 'bg-[#0D131F] border-[#1E283B] text-[#9AA8BF]'
                  }`}
                >
                  <input
                    type="radio"
                    name="knob-key-size"
                    value="16"
                    checked={keySize === 16}
                    onChange={() => setKeySize(16)}
                    className="mt-0.5 accent-[#2B7FFF]"
                  />
                  <div>
                    <div className="font-semibold">16 Bytes (128-Bit)</div>
                    <div className="text-[11px] text-[#8B9BB6]">NIST SP 800-121 Standard</div>
                  </div>
                </label>

                <label
                  className={`flex items-start gap-2 p-2.5 rounded-md border text-xs cursor-pointer ${
                    keySize === 7
                      ? 'bg-[#16233A] border-[#2B7FFF] text-white'
                      : 'bg-[#0D131F] border-[#1E283B] text-[#9AA8BF]'
                  }`}
                >
                  <input
                    type="radio"
                    name="knob-key-size"
                    value="7"
                    checked={keySize === 7}
                    onChange={() => setKeySize(7)}
                    className="mt-0.5 accent-[#2B7FFF]"
                  />
                  <div>
                    <div className="font-semibold">7 Bytes (56-Bit)</div>
                    <div className="text-[11px] text-[#8B9BB6]">Kompatibilität (Altgeräte)</div>
                  </div>
                </label>
              </div>
            </fieldset>

            {/* Hardening Toggles */}
            <div className="space-y-2 text-xs">
              <label className="flex items-center justify-between gap-2 p-2 bg-[#0D131F] border border-[#1C2537] rounded">
                <span className="text-[#CBD5E7]">AllowDiscoverableMode = 0 (Keine Dauersichtbarkeit)</span>
                <input
                  type="checkbox"
                  checked={disableDiscoverable}
                  onChange={(e) => setDisableDiscoverable(e.target.checked)}
                  className="w-4 h-4 accent-[#2B7FFF]"
                />
              </label>
              <label className="flex items-center justify-between gap-2 p-2 bg-[#0D131F] border border-[#1C2537] rounded">
                <span className="text-[#CBD5E7]">AllowAdvertising = 0 (BLE-Tracking-Schutz)</span>
                <input
                  type="checkbox"
                  checked={disableAdvertising}
                  onChange={(e) => setDisableAdvertising(e.target.checked)}
                  className="w-4 h-4 accent-[#2B7FFF]"
                />
              </label>
              <label className="flex items-center justify-between gap-2 p-2 bg-[#0D131F] border border-[#1C2537] rounded">
                <span className="text-[#CBD5E7]">AllowPrepairing = 0 &amp; Proximal = 0 (Swift-Pair-Schutz)</span>
                <input
                  type="checkbox"
                  checked={disablePrepairing && disableProximal}
                  onChange={(e) => {
                    setDisablePrepairing(e.target.checked);
                    setDisableProximal(e.target.checked);
                  }}
                  className="w-4 h-4 accent-[#2B7FFF]"
                />
              </label>
            </div>
          </div>

          <div className="flex flex-col sm:flex-row gap-2 pt-2">
            <button
              type="button"
              onClick={() =>
                onApplyHardening({
                  keySize,
                  disableDiscoverable,
                  disableAdvertising,
                  disablePrepairing,
                  disableProximal,
                  dryRun,
                })
              }
              className="flex-1 py-2 px-3.5 bg-[#2B7FFF] hover:bg-[#3A8BFF] text-white text-xs font-semibold rounded-md transition-colors inline-flex items-center justify-center gap-1.5"
            >
              <Lock className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{dryRun ? 'Hardening simulieren' : 'Security-Hardening anwenden'}</span>
            </button>

            <button
              type="button"
              onClick={onRollbackSecurity}
              className="py-2 px-3.5 bg-[#161E2E] hover:bg-[#1E2A42] border border-[#2A3852] text-[#DCE4F2] text-xs font-medium rounded-md transition-colors inline-flex items-center justify-center gap-1.5"
            >
              <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
              <span>1-Klick-Rollback</span>
            </button>
          </div>
        </div>
      </div>

      {/* Detailed Check Matrix */}
      <section
        aria-label="Sicherheits-Audit-Matrix"
        className="bg-[#111723] border border-[#1E283B] rounded-lg p-5 space-y-4"
      >
        <div>
          <h3 className="text-sm font-semibold text-[#E6ECF5]">
            Policy-Prüfpunkte &amp; Kryptografie-Audit
          </h3>
          <p className="text-xs text-[#8B9BB6] mt-0.5">
            Alle Änderungen schreiben vorab ein automatisches Registry-Backup und lassen sich per 1-Klick-Rollback zurücksetzen.
          </p>
        </div>

        <div className="divide-y divide-[#1A2334] border border-[#1C2537] rounded-md">
          {audit.checks.map((chk) => (
            <div key={chk.id} className="p-3.5 bg-[#0D131F] space-y-1.5 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  {chk.passed ? (
                    <CheckCircle2 className="w-4 h-4 text-[#4ADE80] shrink-0" aria-hidden="true" />
                  ) : chk.severity === 'critical' ? (
                    <ShieldAlert className="w-4 h-4 text-[#F87171] shrink-0" aria-hidden="true" />
                  ) : (
                    <AlertTriangle className="w-4 h-4 text-[#FBBF24] shrink-0" aria-hidden="true" />
                  )}
                  <span className="font-semibold text-[#F4F7FC]">{chk.title}</span>
                </div>
                <span className="font-mono text-[11px] text-[#7C8CA8]">{chk.standard}</span>
              </div>

              <div className="flex flex-wrap items-center gap-4 pl-6 text-[11px] font-mono tabular-nums">
                <span className={chk.passed ? 'text-[#4ADE80]' : 'text-[#FBBF24]'}>
                  Ist: {chk.currentValue}
                </span>
                <span className="text-[#7C8CA8]">Ziel: {chk.targetValue}</span>
              </div>

              <p className="pl-6 text-[#8B9BB6] leading-relaxed">{chk.explanation}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Firmware Limits & External Verification Benchmarks */}
      <section
        aria-label="Peripherie-Firmware-Grenzen und Verifikationsstandards"
        className="bg-[#111723] border border-[#1E283B] rounded-lg p-5 space-y-3 text-xs"
      >
        <h3 className="text-sm font-semibold text-[#E6ECF5]">
          Wissenschaftliche Grenzen &amp; externe Verifikationsstandards
        </h3>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-[#9AA8BF] leading-relaxed">
          <div className="bg-[#0D131F] border border-[#1C2537] rounded-md p-3.5 space-y-1.5">
            <div className="font-semibold text-[#E6ECF5]">
              Grenzen der Host-Härtung (Peripherie-Firmware)
            </div>
            <p>
              Windows-Host-Policies härten den lokalen Bluetooth-Stack, können jedoch keine Firmware-Schwachstellen in externen Kopfhörern oder Eingabegeräten (z. B. Airoha-SoC-Lücken oder WhisperPair-Implikationen) patchen. Für Peripherie bleibt das Firmware-Update des jeweiligen Herstellers maßgeblich.
            </p>
          </div>
          <div className="bg-[#0D131F] border border-[#1C2537] rounded-md p-3.5 space-y-1.5">
            <div className="font-semibold text-[#E6ECF5]">
              Verifikation mit BlueToolkit, BTVS &amp; Wireshark
            </div>
            <p>
              Die Einhaltung der 16-Byte-Schlüsselentropie und des HCI-Events zur Link-Key-Größe lässt sich unter Windows über{' '}
              <span className="font-mono text-[#CBD5E7]">BTHUSB Event-ID 49</span> sowie extern über das Microsoft Bluetooth Virtual Sniffer / Test Suite (BTVS), BlueToolkit oder USBPcap/Wireshark-HCI-Logs auditieren.
            </p>
          </div>
        </div>
      </section>
    </div>
  );
}
