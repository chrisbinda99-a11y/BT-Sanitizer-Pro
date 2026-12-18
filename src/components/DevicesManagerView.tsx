// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Tiktakticus
// https://github.com/chrisbinda99-a11y/bt-sanitizer-pro

import { useMemo, useState } from 'react';
import {
  AlertTriangle,
  Lock,
  Power,
  RefreshCw,
  Search,
  ShieldAlert,
  Trash2,
  Unlock,
  Zap,
} from 'lucide-react';
import {
  canCleanDevice,
  DeviceFilter,
  filterDevices,
} from '../engine/bluetoothLogic';
import { getProblemCodeInfo } from '../engine/problemCodes';
import { BluetoothDevice } from '../engine/types';
import { StatusTag } from './StatusTag';

interface DevicesManagerViewProps {
  devices: BluetoothDevice[];
  dryRun: boolean;
  unlockedWhitelistIds: string[];
  onUnlockWhitelist: (deviceId: string) => void;
  onLockWhitelist: (deviceId: string) => void;
  onCleanSelected: (deviceIds: string[]) => void;
  onDeviceAction?: (
    device: BluetoothDevice,
    action: 'restart' | 'enable' | 'usb_power' | 'remove'
  ) => void;
  onRescan: () => void;
}

const FILTER_TABS: { id: DeviceFilter; label: string }[] = [
  { id: 'all', label: 'Alle' },
  { id: 'ghost', label: 'Ghost / Unplugged' },
  { id: 'audio', label: 'Audio-Endpunkte' },
  { id: 'error', label: 'Fehlerhaft' },
  { id: 'protected', label: 'Geschützt' },
];

export function DevicesManagerView({
  devices,
  dryRun,
  unlockedWhitelistIds,
  onUnlockWhitelist,
  onLockWhitelist,
  onCleanSelected,
  onDeviceAction,
  onRescan,
}: DevicesManagerViewProps) {
  const [filter, setFilter] = useState<DeviceFilter>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedIds, setSelectedIds] = useState<string[]>(() =>
    devices.filter((d) => d.status === 'ghost').map((d) => d.id)
  );
  const [inspectedId, setInspectedId] = useState<string | null>(
    devices[0]?.id ?? null
  );
  const [pendingUnlockDevice, setPendingUnlockDevice] =
    useState<BluetoothDevice | null>(null);

  const filteredDevices = useMemo(
    () => filterDevices(devices, filter, searchQuery),
    [devices, filter, searchQuery]
  );

  // Clean out removed IDs from selection
  const existingSet = useMemo(() => new Set(devices.map((d) => d.id)), [devices]);
  const validSelectedIds = useMemo(
    () => selectedIds.filter((id) => existingSet.has(id)),
    [selectedIds, existingSet]
  );

  const inspectedDevice =
    devices.find((d) => d.id === inspectedId) ?? filteredDevices[0] ?? null;
  const problemInfo = inspectedDevice
    ? getProblemCodeInfo(inspectedDevice.problemCode)
    : null;

  const toggleSelect = (dev: BluetoothDevice) => {
    if (!canCleanDevice(dev, unlockedWhitelistIds)) {
      setPendingUnlockDevice(dev);
      return;
    }
    setSelectedIds((prev) =>
      prev.includes(dev.id) ? prev.filter((id) => id !== dev.id) : [...prev, dev.id]
    );
  };

  const selectAllGhosts = () => {
    const ghostIds = devices
      .filter((d) => d.status === 'ghost' && canCleanDevice(d, unlockedWhitelistIds))
      .map((d) => d.id);
    setSelectedIds(ghostIds);
  };

  return (
    <div className="space-y-4">
      {/* Toolbar: Row 1 (Single-line Filter Tabs + Search) & Row 2 (Selection Summary + Actions) */}
      <div className="bg-[#111723] border border-[#1E283B] rounded-lg p-3.5 space-y-3">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div
            role="tablist"
            aria-label="Gerätefilter"
            className="flex items-center gap-1 p-1 bg-[#0C111B] border border-[#1B2436] rounded-md overflow-x-auto max-w-full"
          >
            {FILTER_TABS.map((tab) => (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={filter === tab.id}
                onClick={() => setFilter(tab.id)}
                className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                  filter === tab.id
                    ? 'bg-[#1C2942] text-white'
                    : 'text-[#8B9BB6] hover:text-[#E6ECF5]'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <div className="relative w-full lg:w-72 shrink-0">
            <label htmlFor="device-search-input" className="sr-only">
              Geräte durchsuchen
            </label>
            <Search
              className="w-3.5 h-3.5 text-[#6F809C] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
              aria-hidden="true"
            />
            <input
              id="device-search-input"
              type="search"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Name, MAC, Instance-ID oder Code..."
              className="w-full pl-8 pr-3 py-1.5 text-xs bg-[#0C111B] border border-[#243148] rounded-md text-[#E6ECF5] placeholder:text-[#637390] focus:outline-none focus:border-[#2B7FFF]"
            />
          </div>
        </div>

        <div className="pt-2.5 border-t border-[#1A2334] flex flex-wrap items-center justify-between gap-2.5">
          <span className="text-xs text-[#8B9BB6] font-mono tabular-nums">
            Angezeigt: {filteredDevices.length} von {devices.length} Instanzen · Ausgewählt: {validSelectedIds.length}
          </span>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={selectAllGhosts}
              className="px-3 py-1.5 text-xs font-medium bg-[#161E2E] hover:bg-[#1E2A42] border border-[#26334B] text-[#CBD5E7] rounded-md transition-colors whitespace-nowrap"
            >
              Alle Ghosts markieren
            </button>

            <button
              type="button"
              onClick={() => onCleanSelected(validSelectedIds)}
              disabled={validSelectedIds.length === 0}
              className="px-3.5 py-1.5 text-xs font-semibold bg-[#2B7FFF] hover:bg-[#3A8BFF] disabled:opacity-45 text-white rounded-md transition-colors flex items-center gap-1.5 whitespace-nowrap"
            >
              <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
              <span>
                {dryRun ? 'Markierte simulieren' : 'Markierte bereinigen'} ({validSelectedIds.length})
              </span>
            </button>
          </div>
        </div>
      </div>

      {/* Main Split: Table (Left) + Technical Detail Inspector (Right) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
        <div className="xl:col-span-8 bg-[#111723] border border-[#1E283B] rounded-lg overflow-hidden">
          {filteredDevices.length === 0 ? (
            <div className="p-10 text-center space-y-3">
              <p className="text-sm font-medium text-[#CBD5E7]">
                {devices.length === 0
                  ? 'Keine Bluetooth-PnP-Geräte im Scan gefunden.'
                  : 'Keine Geräte entsprechen dem aktuellen Filter oder Suchbegriff.'}
              </p>
              <p className="text-xs text-[#7C8CA8]">
                {devices.length === 0
                  ? 'Prüfen Sie den Bluetooth-Adapter oder starten Sie eine erneute Tiefenanalyse.'
                  : 'Setzen Sie Filter oder Suchbegriff zurück, um alle erkannten Instanzen anzuzeigen.'}
              </p>
              <button
                type="button"
                onClick={() => {
                  if (devices.length === 0) {
                    onRescan();
                  } else {
                    setFilter('all');
                    setSearchQuery('');
                  }
                }}
                className="px-3.5 py-1.5 text-xs font-medium bg-[#161E2E] hover:bg-[#1F2C45] border border-[#26334B] text-[#E6ECF5] rounded-md transition-colors"
              >
                {devices.length === 0 ? 'Tiefenanalyse wiederholen' : 'Filter zurücksetzen'}
              </button>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-[#1E283B] bg-[#0D131F] text-[11px] font-semibold text-[#8B9BB6]">
                    <th className="py-2.5 px-3 w-10">Wahl</th>
                    <th className="py-2.5 px-3">Gerätename & Klasse</th>
                    <th className="py-2.5 px-3">MAC-Adresse</th>
                    <th className="py-2.5 px-3">Status</th>
                    <th className="py-2.5 px-3 text-right">Problemcode</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1A2334] text-xs">
                  {filteredDevices.map((dev) => {
                    const isLocked = !canCleanDevice(dev, unlockedWhitelistIds);
                    const isChecked = validSelectedIds.includes(dev.id);
                    const isInspected = inspectedDevice?.id === dev.id;

                    return (
                      <tr
                        key={dev.id}
                        onClick={() => setInspectedId(dev.id)}
                        className={`transition-colors cursor-pointer ${
                          isInspected
                            ? 'bg-[#172338]'
                            : 'hover:bg-[#141C2B]'
                        }`}
                      >
                        <td
                          className="py-2.5 px-3"
                          onClick={(e) => e.stopPropagation()}
                        >
                          {isLocked ? (
                            <button
                              type="button"
                              aria-label={`Eingabegeräte-Sperre für ${dev.friendlyName} entsperren`}
                              onClick={() => setPendingUnlockDevice(dev)}
                              title="Durch Eingabegeräte-Lockout-Schutz gesperrt — Klicken zum Entsperren"
                              className="p-1 text-[#60A5FA] hover:text-white rounded hover:bg-[#1F2F4C]"
                            >
                              <Lock className="w-3.5 h-3.5" />
                            </button>
                          ) : (
                            <input
                              type="checkbox"
                              aria-label={`${dev.friendlyName} für Bereinigung auswählen`}
                              checked={isChecked}
                              onChange={() => toggleSelect(dev)}
                              className="w-4 h-4 accent-[#2B7FFF] rounded bg-[#0C111B] border-[#2E3C56]"
                            />
                          )}
                        </td>
                        <td className="py-2.5 px-3">
                          <div className="font-medium text-[#E6ECF5] leading-snug">
                            {dev.friendlyName}
                          </div>
                          <div className="text-[11px] text-[#7C8CA8] mt-0.5 flex items-center gap-1.5">
                            <span>{dev.deviceClass}</span>
                            <span aria-hidden="true">·</span>
                            <span className="font-mono">{dev.enumerator}</span>
                            {dev.isDuplicateMac && (
                              <>
                                <span aria-hidden="true">·</span>
                                <span className="text-[#FBBF24]">MAC-Duplikat</span>
                              </>
                            )}
                          </div>
                        </td>
                        <td className="py-2.5 px-3 font-mono tabular-nums text-[#B4C2D9] whitespace-nowrap">
                          {dev.macAddress}
                        </td>
                        <td className="py-2.5 px-3 whitespace-nowrap">
                          <StatusTag status={dev.status} />
                        </td>
                        <td className="py-2.5 px-3 text-right font-mono tabular-nums whitespace-nowrap">
                          <span
                            className={
                              dev.problemCode === 0
                                ? 'text-[#4ADE80]'
                                : dev.problemCode === 45
                                  ? 'text-[#FBBF24]'
                                  : 'text-[#F87171] font-semibold'
                            }
                          >
                            Code {dev.problemCode}
                          </span>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Detail Inspector Side Panel */}
        <aside
          aria-label="Technischer Detail-Inspektor"
          className="xl:col-span-4 xl:sticky xl:top-0 bg-[#111723] border border-[#1E283B] rounded-lg p-4 space-y-4"
        >
          {inspectedDevice && problemInfo ? (
            <>
              <div className="flex items-start justify-between gap-2 pb-3 border-b border-[#1C2537]">
                <div className="min-w-0">
                  <h3 className="text-sm font-semibold text-[#F4F7FC] break-words">
                    {inspectedDevice.friendlyName}
                  </h3>
                  <p className="text-xs text-[#7C8CA8] mt-0.5">
                    {inspectedDevice.deviceClass} · {inspectedDevice.lastSeen}
                  </p>
                </div>
                <StatusTag status={inspectedDevice.status} />
              </div>

              {/* Lockout Protection Control for Active HID */}
              {inspectedDevice.isActiveInputDevice && (
                <div className="bg-[#121D31] border border-[#233A63] rounded-md p-3 text-xs space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-[#93C5FD] flex items-center gap-1.5">
                      <ShieldAlert className="w-3.5 h-3.5" aria-hidden="true" />
                      Eingabegeräte-Lockout-Schutz
                    </span>
                    {unlockedWhitelistIds.includes(inspectedDevice.id) ? (
                      <button
                        type="button"
                        onClick={() => onLockWhitelist(inspectedDevice.id)}
                        className="px-2 py-0.5 text-[11px] bg-[#1B2B47] hover:bg-[#23385C] text-[#93C5FD] rounded flex items-center gap-1"
                      >
                        <Lock className="w-3 h-3" aria-hidden="true" />
                        Wieder sperren
                      </button>
                    ) : (
                      <button
                        type="button"
                        onClick={() => setPendingUnlockDevice(inspectedDevice)}
                        className="px-2 py-0.5 text-[11px] bg-[#2C1A1E] hover:bg-[#3D2228] text-[#FCA5A5] border border-[#5B2934] rounded flex items-center gap-1"
                      >
                        <Unlock className="w-3 h-3" aria-hidden="true" />
                        Whitelist entsperren
                      </button>
                    )}
                  </div>
                  <p className="text-[#9DB4D6] leading-relaxed">
                    {unlockedWhitelistIds.includes(inspectedDevice.id)
                      ? 'Manuell entsperrt — Entfernen dieses Geräts trennt sofort Ihre aktive Maus/Tastatur.'
                      : 'Aktiv verbundenes Bluetooth-Eingabegerät. Automatisch vor Entfernung geschützt, um Selbst-Aussperrung zu verhindern.'}
                  </p>
                </div>
              )}

              {/* Raw Technical Fields */}
              <dl className="space-y-2.5 text-xs">
                <div>
                  <dt className="text-[#7C8CA8]">Instance-ID (PnP)</dt>
                  <dd className="font-mono text-[11px] text-[#DCE4F2] break-all mt-0.5 bg-[#0C111B] p-2 rounded border border-[#1B2436]">
                    {inspectedDevice.instanceId}
                  </dd>
                </div>
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <dt className="text-[#7C8CA8]">MAC-Adresse</dt>
                    <dd className="font-mono tabular-nums text-[#E6ECF5] mt-0.5">
                      {inspectedDevice.macAddress}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-[#7C8CA8]">Treiberversion</dt>
                    <dd className="font-mono tabular-nums text-[#E6ECF5] mt-0.5">
                      {inspectedDevice.driverVersion}
                    </dd>
                  </div>
                </div>
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <dt className="text-[#7C8CA8]">Treiberdatum / INF</dt>
                    <dd className="font-mono tabular-nums text-[#CBD5E7] mt-0.5">
                      {inspectedDevice.driverDate} · {inspectedDevice.driverInf}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-[#7C8CA8]">Registry-Zugriff</dt>
                    <dd className="mt-0.5">
                      {inspectedDevice.registryAccess === 'protected_system' ? (
                        <span className="text-[#FBBF24] font-medium">
                          Geschützt (SYSTEM-Kontext)
                        </span>
                      ) : (
                        <span className="text-[#4ADE80]">Lesbar (Read-Only)</span>
                      )}
                    </dd>
                  </div>
                </div>
                <div>
                  <dt className="text-[#7C8CA8]">Hardware-ID</dt>
                  <dd className="font-mono text-[11px] text-[#B4C2D9] break-all mt-0.5">
                    {inspectedDevice.hardwareId}
                  </dd>
                </div>
                <div>
                  <dt className="text-[#7C8CA8]">DevNode-Statusflags (CfgMgr32)</dt>
                  <dd className="font-mono text-[11px] text-[#B4C2D9] mt-0.5">
                    {inspectedDevice.devNodeStatusFlags}
                  </dd>
                </div>
              </dl>

              {/* Problem Code Plaintext */}
              <div className="pt-3 border-t border-[#1C2537] space-y-1.5 text-xs">
                <div className="font-semibold text-[#E6ECF5]">{problemInfo.title}</div>
                <p className="text-[#8B9BB6] leading-relaxed">{problemInfo.cause}</p>
                <p className="text-[#A8B7CE] leading-relaxed pt-1">
                  <span className="text-[#60A5FA] font-medium">Analyse-Hinweis:</span>{' '}
                  {inspectedDevice.notes}
                </p>
              </div>

              {/* Direct System Repair Actions for Inspected Device */}
              {onDeviceAction && (
                <div className="pt-3 border-t border-[#1C2537] space-y-2">
                  <div className="text-[11px] font-semibold text-[#8B9BB6]">
                    Direkte System-Aktionen (pnputil / Registry)
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {inspectedDevice.isPresent && (
                      <button
                        type="button"
                        onClick={() => onDeviceAction(inspectedDevice, 'restart')}
                        className="px-2.5 py-1.5 text-[11px] font-medium bg-[#161E2E] hover:bg-[#1F2C45] border border-[#26334B] text-[#DCE4F2] rounded inline-flex items-center gap-1"
                      >
                        <RefreshCw className="w-3 h-3" aria-hidden="true" />
                        <span>Gerät neu starten</span>
                      </button>
                    )}
                    {inspectedDevice.problemCode === 22 && (
                      <button
                        type="button"
                        onClick={() => onDeviceAction(inspectedDevice, 'enable')}
                        className="px-2.5 py-1.5 text-[11px] font-semibold bg-[#132B20] hover:bg-[#193B2C] border border-[#265640] text-[#86EFAC] rounded inline-flex items-center gap-1"
                      >
                        <Power className="w-3 h-3" aria-hidden="true" />
                        <span>Aktivieren (Code 22)</span>
                      </button>
                    )}
                    {(inspectedDevice.enumerator === 'USB' ||
                      inspectedDevice.problemCode === 10 ||
                      inspectedDevice.problemCode === 43) && (
                      <button
                        type="button"
                        onClick={() => onDeviceAction(inspectedDevice, 'usb_power')}
                        className="px-2.5 py-1.5 text-[11px] font-medium bg-[#162238] hover:bg-[#1F3152] border border-[#2A426D] text-[#93C5FD] rounded inline-flex items-center gap-1"
                      >
                        <Zap className="w-3 h-3" aria-hidden="true" />
                        <span>USB-Energiesparen aus</span>
                      </button>
                    )}
                    {inspectedDevice.status === 'ghost' &&
                      canCleanDevice(inspectedDevice, unlockedWhitelistIds) && (
                        <button
                          type="button"
                          onClick={() => onDeviceAction(inspectedDevice, 'remove')}
                          className="px-2.5 py-1.5 text-[11px] font-semibold bg-[#2A1419] hover:bg-[#3A1C23] border border-[#5B2934] text-[#FCA5A5] rounded inline-flex items-center gap-1"
                        >
                          <Trash2 className="w-3 h-3" aria-hidden="true" />
                          <span>Ghost entfernen</span>
                        </button>
                      )}
                  </div>
                </div>
              )}
            </>
          ) : (
            <p className="text-xs text-[#7C8CA8]">
              Wählen Sie ein Gerät aus der Tabelle, um Rohdaten, Instance-ID und Problemcode-Analyse zu prüfen.
            </p>
          )}
        </aside>
      </div>

      {/* Explicit Warning Confirmation Modal for HID Lockout Unlock */}
      {pendingUnlockDevice && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="unlock-hid-title"
          className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4"
        >
          <div className="bg-[#111723] border border-[#354461] rounded-lg max-w-md w-full p-5 space-y-4">
            <div className="flex items-start gap-3">
              <AlertTriangle className="w-5 h-5 text-[#FBBF24] shrink-0 mt-0.5" aria-hidden="true" />
              <div>
                <h3 id="unlock-hid-title" className="text-sm font-semibold text-white">
                  Warnung: Aktives Eingabegerät entsperren
                </h3>
                <p className="text-xs text-[#9AA8BF] mt-1.5 leading-relaxed">
                  Das Gerät <strong className="text-white">{pendingUnlockDevice.friendlyName}</strong> ist aktuell als Bluetooth-Eingabegerät (Maus/Tastatur) verbunden. Wenn Sie die Whitelist-Sperre aufheben und dieses Gerät bereinigen, können Sie die Steuerung Ihres Systems verlieren, bis eine USB-Maus oder USB-Tastatur angeschlossen wird.
                </p>
              </div>
            </div>

            <div className="flex items-center justify-end gap-2.5 pt-2">
              <button
                type="button"
                onClick={() => setPendingUnlockDevice(null)}
                className="px-3.5 py-1.5 text-xs font-medium bg-[#161E2E] hover:bg-[#1E2A42] border border-[#26334B] text-[#DCE4F2] rounded-md"
              >
                Abbrechen (Geschützt lassen)
              </button>
              <button
                type="button"
                onClick={() => {
                  onUnlockWhitelist(pendingUnlockDevice.id);
                  setPendingUnlockDevice(null);
                }}
                className="px-3.5 py-1.5 text-xs font-semibold bg-[#DC2626] hover:bg-[#EF4444] text-white rounded-md"
              >
                Risiko verstanden & entsperren
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
