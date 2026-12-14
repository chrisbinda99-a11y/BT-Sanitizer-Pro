// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Tiktakticus
// https://github.com/chrisbinda99-a11y/bt-sanitizer-pro

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  applySecurityHardening,
  applyTroubleshooterFix,
  assessSystemState,
  buildTroubleshooterPlan,
  calculateHealthIndex,
  canCleanDevice,
  clearComDbBits,
  computePolicyChanges,
  evaluateBluetoothSecurity,
  executeAutoFixChain,
  executeCleanup,
  exportAuditReport,
  filterDevices,
  parseComDbBitmask,
  removeDriverPackage,
  rollbackSecurityHardening,
  sanitizeComPortNumber,
  sanitizeOemInfName,
  sanitizePnpInstanceId,
} from './bluetoothLogic';
import { createScenarioState } from './seedData';
import { mapWindowsScanToSystemState } from './windowsLiveMapper';
import { generateRepairPowerShellScript } from '../utils/repairScriptGenerator';

test('parseComDbBitmask & clearComDbBits accurately handle COM1..COM256 bits and protect active ports', () => {
  const state = createScenarioState('default_issues');
  const reserved = parseComDbBitmask(state.comDbMask);
  assert.ok(reserved.includes(1), 'COM1 should be reserved');
  assert.ok(reserved.includes(3), 'COM3 should be reserved');
  assert.ok(reserved.includes(4), 'COM4 (orphan BT-SPP) should be reserved');
  assert.ok(reserved.includes(8), 'COM8 (orphan BT-SPP) should be reserved');

  const activePorts = new Set([1, 3, 11]);
  const { nextMask, clearedPorts, skippedProtected } = clearComDbBits(
    state.comDbMask,
    [1, 3, 4, 8, 11, 19],
    activePorts
  );

  assert.deepEqual(skippedProtected.sort((a, b) => a - b), [1, 3, 11]);
  assert.deepEqual(clearedPorts.sort((a, b) => a - b), [4, 8, 19]);

  const remaining = parseComDbBitmask(nextMask);
  assert.ok(remaining.includes(1), 'Active COM1 must never be cleared');
  assert.ok(remaining.includes(3), 'Active COM3 must never be cleared');
  assert.ok(remaining.includes(11), 'Active COM11 must never be cleared');
  assert.ok(!remaining.includes(4), 'Orphan COM4 must be cleared');
  assert.ok(!remaining.includes(8), 'Orphan COM8 must be cleared');
  assert.ok(!remaining.includes(19), 'Orphan COM19 must be cleared');
});

test('calculateHealthIndex computes transparent score, populates verification diff, and improves after cleanup', () => {
  const initial = createScenarioState('default_issues');
  const beforeReport = calculateHealthIndex(initial);
  assert.ok(beforeReport.score > 0 && beforeReport.score < 70, `Expected degraded score, got ${beforeReport.score}`);
  const sumDeductions = beforeReport.breakdown.reduce((acc, b) => acc + b.deduction, 0);
  assert.equal(beforeReport.totalDeduction, sumDeductions);
  assert.equal(beforeReport.score, Math.max(0, 100 - sumDeductions));

  const cleaned = executeCleanup(initial, {
    mode: 'recommended',
    unlockedWhitelistIds: [],
    disableHandsFreeConflict: true,
    dryRun: false,
  });
  const afterReport = calculateHealthIndex(cleaned.nextState);
  assert.ok(afterReport.score > beforeReport.score, 'Health score must rise after recommended cleanup');
  assert.ok(cleaned.nextState.lastVerificationDiff, 'Verification diff must be recorded in live mode');
  assert.equal(cleaned.nextState.lastVerificationDiff.beforeHealthScore, beforeReport.score);
  assert.equal(cleaned.nextState.lastVerificationDiff.afterHealthScore, afterReport.score);
  assert.equal(cleaned.nextState.securityPolicy.handsFreeScoDisabled, true);
});

test('Dry-Run mode never mutates devices, ComDB, or backups while logging simulated commands', () => {
  const initial = createScenarioState('default_issues');
  const dryResult = executeCleanup(initial, {
    mode: 'recommended',
    unlockedWhitelistIds: [],
    dryRun: true,
  });

  assert.equal(dryResult.nextState.devices.length, initial.devices.length);
  assert.deepEqual(dryResult.nextState.comDbMask, initial.comDbMask);
  assert.equal(dryResult.nextState.backups.length, 0);
  assert.equal(dryResult.nextState.lastVerificationDiff, null);
  assert.ok(dryResult.removedDevicesCount > 0, 'Dry-Run should report how many devices would be removed');
  assert.ok(
    dryResult.nextState.consoleLogs.some((l) => l.mode === 'DRY-RUN'),
    'Dry-Run must log simulated commands'
  );
});

test('Critical Input Lockout Safety blocks active BT HID mouse/keyboard unless explicitly unlocked', () => {
  const state = createScenarioState('default_issues');
  const mouse = state.devices.find((d) => d.id === 'dev-hid-mouse')!;
  assert.equal(mouse.isActiveInputDevice, true);
  assert.equal(canCleanDevice(mouse, []), false);
  assert.equal(canCleanDevice(mouse, ['dev-hid-mouse']), true);

  const attemptLocked = executeCleanup(state, {
    mode: 'selected',
    selectedDeviceIds: ['dev-hid-mouse'],
    unlockedWhitelistIds: [],
    dryRun: false,
  });
  assert.equal(attemptLocked.skippedProtectedCount, 1);
  assert.ok(
    attemptLocked.nextState.devices.some((d) => d.id === 'dev-hid-mouse'),
    'Locked HID device must not be removed'
  );
});

test('Troubleshooter generates playbooks and heals Code 43, Code 22, Code 28, Code 10 devices', () => {
  let state = createScenarioState('default_issues');
  for (const id of ['dev-host-ax211', 'dev-pan-disabled', 'dev-ble-sensor-c28', 'dev-modem-c10']) {
    const dev = state.devices.find((d) => d.id === id)!;
    const plan = buildTroubleshooterPlan(dev);
    assert.ok(plan.commands.length >= 2);

    const res = applyTroubleshooterFix(state, id, false);
    assert.equal(res.success, true);
    state = res.nextState;
    const healed = state.devices.find((d) => d.id === id)!;
    assert.equal(healed.problemCode, 0);
    assert.equal(healed.status, 'active');
  }
});

test('Driver package removal refuses in-use packages and safely removes outdated duplicates', () => {
  const state = createScenarioState('default_issues');
  const afterRefuse = removeDriverPackage(state, 'oem68.inf', false);
  assert.equal(afterRefuse.driverPackages.length, state.driverPackages.length);

  const afterRemove = removeDriverPackage(state, 'oem42.inf', false);
  assert.equal(afterRemove.driverPackages.length, state.driverPackages.length - 1);
});

test('Edge-case no_adapter scenario handles missing adapter and non-elevated UAC cleanly', () => {
  const noAdapter = createScenarioState('no_adapter');
  const report = calculateHealthIndex(noAdapter);
  assert.equal(report.score, 0);
  assert.equal(report.grade, 'Kritisch');

  const filtered = filterDevices(noAdapter.devices, 'all', 'sony');
  assert.equal(filtered.length, 0);

  const blocked = executeCleanup(noAdapter, {
    mode: 'recommended',
    unlockedWhitelistIds: [],
    dryRun: false,
  });
  assert.ok(blocked.summaryMessage.includes('Administratorrechte'));
});

test('Input sanitizers accept valid Windows IDs and strictly reject command-injection payloads', () => {
  assert.equal(
    sanitizePnpInstanceId('USB\\VID_8087&PID_0033\\5&2F81A90C&0&10'),
    'USB\\VID_8087&PID_0033\\5&2F81A90C&0&10'
  );
  assert.equal(
    sanitizePnpInstanceId('SWD\\MMDEVAPI\\{0.0.0.00000000}.{f91c22aa}'),
    'SWD\\MMDEVAPI\\{0.0.0.00000000}.{f91c22aa}'
  );

  for (const badId of [
    '',
    'USB\\VID_8087; calc.exe',
    'BTHENUM\\DEV$(whoami)',
    'BTHENUM\\DEV`id`',
    'BTHENUM\\DEV|powershell',
    'BTHENUM\\..\\SYSTEM',
    'BTHENUM\\DEV\nrm -rf',
  ]) {
    assert.throws(() => sanitizePnpInstanceId(badId), /Ungültige/);
  }

  assert.equal(sanitizeOemInfName('OEM42.INF'), 'oem42.inf');
  assert.throws(() => sanitizeOemInfName('oem42.inf /force'));
  assert.throws(() => sanitizeOemInfName('evil.exe'));

  assert.equal(sanitizeComPortNumber(8), 8);
  assert.throws(() => sanitizeComPortNumber(1));
  assert.throws(() => sanitizeComPortNumber(2));
  assert.throws(() => sanitizeComPortNumber(300));
});

test('Module 6 Security-Hardening evaluates NIST SP 800-121 / Anti-KNOB policies, detects Event-ID 49, and supports 1-click rollback', () => {
  const initial = createScenarioState('default_issues');
  const beforeAudit = evaluateBluetoothSecurity(initial.securityPolicy, initial.eventLogs);
  assert.ok(beforeAudit.knobBlockedCount >= 1, 'Should detect BTHUSB Event-ID 49');
  assert.ok(beforeAudit.score < 50, `Expected vulnerable initial security score, got ${beforeAudit.score}`);

  const hardened = applySecurityHardening(initial, {
    keySize: 16,
    disableDiscoverable: true,
    disableAdvertising: true,
    disablePrepairing: true,
    disableProximal: true,
    dryRun: false,
  });
  const afterAudit = evaluateBluetoothSecurity(
    hardened.nextState.securityPolicy,
    hardened.nextState.eventLogs
  );
  assert.equal(afterAudit.score, 100);
  assert.equal(afterAudit.grade, 'Gehärtet');
  assert.equal(hardened.nextState.lastVerificationDiff?.afterSecurityScore, 100);

  const compat = applySecurityHardening(initial, {
    keySize: 7,
    disableDiscoverable: true,
    disableAdvertising: true,
    disablePrepairing: true,
    disableProximal: true,
    dryRun: false,
  });
  const compatAudit = evaluateBluetoothSecurity(
    compat.nextState.securityPolicy,
    compat.nextState.eventLogs
  );
  assert.equal(compatAudit.score, 88);
  assert.equal(compatAudit.grade, 'Solide');

  const rolledBack = rollbackSecurityHardening(hardened.nextState, false);
  assert.equal(rolledBack.nextState.securityPolicy.enableMinimumEncryptionKeySize, false);
  assert.equal(rolledBack.nextState.securityPolicy.minimumEncryptionKeySize, 0);
  assert.equal(rolledBack.nextState.securityPolicy.allowDiscoverableMode, true);
});

test('PowerShell AutoFix Script generator emits UAC self-elevation, live default, USB Selective Suspend fix, -DryRun, and -RollbackSecurity', () => {
  const state = createScenarioState('default_issues');
  const script = generateRepairPowerShellScript(state, {
    includeModule1Ghosts: true,
    includeModule2ComDb: true,
    includeModule3AudioAndPairing: true,
    includeModule4ProblemCodes: true,
    includeModule5DriverStore: true,
    includeModule6SecurityHardening: true,
    keySize: 16,
    disableHandsFreeConflict: true,
    disableDiscoverable: true,
    disableAdvertising: true,
    disablePrepairing: true,
    disableProximal: true,
  });

  assert.ok(script.includes('WindowsBuiltInRole]::Administrator'));
  assert.ok(script.includes("Start-Process -FilePath 'powershell.exe' -ArgumentList $ArgList -Verb RunAs"));
  assert.ok(script.includes('BT-Sanitizer-AutoFix.ps1'));
  assert.ok(script.includes('[switch]$DryRun'));
  assert.ok(script.includes('[switch]$RollbackSecurity'));
  assert.ok(script.includes('AllowIdleIrpInD3'));
  assert.ok(script.includes('Checkpoint-Computer'));
  assert.ok(script.includes('SCOEnabled /t REG_DWORD /d 0 /f'));
  assert.ok(script.includes('MinimumEncryptionKeySize'));
  assert.ok(script.includes('oem42.inf'));
  assert.equal(/\/delete-driver[^\r\n]*\/force/i.test(script), false, 'Script must never pass /force to pnputil /delete-driver');
});

test('executeAutoFixChain executes Modules 1-7 live in one pass, keeps outdated drivers WARN_MANUAL, and is strictly idempotent on re-run', () => {
  const initial = createScenarioState('default_issues');
  const res = executeAutoFixChain(initial, {
    keySize: 16,
    disableHandsFreeConflict: true,
    unlockedWhitelistIds: [],
    dryRun: false,
  });

  assert.ok(res.diff, 'Verification diff must be created on first pass');
  assert.equal(res.diff.afterHealthScore, 100, `Expected full health 100 after Auto-Fix, got ${res.diff.afterHealthScore}`);
  assert.equal(res.diff.afterSecurityScore, 100, `Expected full security 100 after Auto-Fix, got ${res.diff.afterSecurityScore}`);
  assert.ok(res.removedDevicesCount > 0, 'Must remove ghost devices');
  assert.ok(res.freedComPortsCount > 0, 'Must free orphan COM ports');
  assert.ok(res.healedProblemCodesCount > 0, 'Must heal active problem codes');
  assert.equal(res.removedDriversCount, 0, 'Outdated unused OEM drivers must stay WARN_MANUAL (manual confirmation only)');
  assert.equal(res.nextState.backups.length, 1, 'Must create mandatory backup on first pass');
  assert.ok(
    res.nextState.devices.some((d) => d.id === 'dev-hid-mouse' && d.isActiveInputDevice),
    'Active BT HID mouse must remain protected'
  );
  assert.equal(res.nextState.securityPolicy.handsFreeScoDisabled, true);

  // Paket 2 & 3 strict idempotency: second run must execute 0 writes and 0 backups
  const second = executeAutoFixChain(res.nextState, {
    keySize: 16,
    disableHandsFreeConflict: true,
    unlockedWhitelistIds: [],
    dryRun: false,
  });
  assert.equal(second.diff, null, 'Second Auto-Fix run must not emit a diff when already optimal');
  assert.equal(second.nextState.backups.length, 1, 'Second Auto-Fix run must not create a redundant backup');
  assert.equal(second.removedDevicesCount, 0);
  assert.equal(second.freedComPortsCount, 0);
  assert.equal(second.healedProblemCodesCount, 0);
  assert.ok(second.summaryMessage.includes('System optimal'));
});

test('applySecurityHardening is strictly idempotent and computePolicyChanges detects only differing keys', () => {
  const initial = createScenarioState('default_issues');
  const first = applySecurityHardening(initial, {
    keySize: 16,
    disableDiscoverable: true,
    disableAdvertising: true,
    disablePrepairing: true,
    disableProximal: true,
    dryRun: false,
  });
  assert.equal(first.nextState.backups.length, 1);

  const pendingAfterFirst = computePolicyChanges(first.nextState.securityPolicy, {
    keySize: 16,
    disableDiscoverable: true,
    disableAdvertising: true,
    disablePrepairing: true,
    disableProximal: true,
  });
  assert.equal(pendingAfterFirst.length, 0, 'Zero differing policy keys must remain');

  const second = applySecurityHardening(first.nextState, {
    keySize: 16,
    disableDiscoverable: true,
    disableAdvertising: true,
    disablePrepairing: true,
    disableProximal: true,
    dryRun: false,
  });
  assert.equal(second.nextState.backups.length, 1, 'Idempotent security hardening must not create redundant backups');
  assert.ok(second.message.includes('System optimal'));
});

test('assessSystemState classifies SAFE_AUTO / WARN_MANUAL / KEEP and EventID 48 pauses automatic policy writes', () => {
  const initial = createScenarioState('default_issues');
  const normalSummary = assessSystemState(initial);
  assert.ok(normalSummary.safeAutoCount > 0);
  assert.ok(normalSummary.warnManualCount > 0, 'Outdated unused OEM driver packages must be WARN_MANUAL');
  assert.ok(normalSummary.keepCount > 0, 'Active HID and paired devices must be KEEP');
  assert.equal(normalSummary.hasEvent48, false);

  const withEvent48 = {
    ...initial,
    eventLogs: [
      ...initial.eventLogs,
      {
        id: 9999,
        timestamp: '2026-12-14 09:00:00',
        source: 'BTHUSB' as const,
        eventId: 48,
        level: 'Warnung' as const,
        message: 'Bluetooth device rejected due to minimum encryption key size policy.',
        plainExplanation: 'Kompatibilitäts-Konflikt durch Event-ID 48.',
      },
    ],
  };
  const guardedSummary = assessSystemState(withEvent48);
  assert.equal(guardedSummary.hasEvent48, true);
  const policyDecision = guardedSummary.decisions.find((d) => d.module === 'policy' && d.category === 'WARN_MANUAL');
  assert.ok(policyDecision, 'EventID 48 guard decision must downgrade policy hardening to WARN_MANUAL');
});

test('mapWindowsScanToSystemState converts real Windows scan data, honors pairedMacs whitelist, and propagates scanError', () => {
  const mapped = mapWindowsScanToSystemState({
    isAdmin: true,
    timestamp: '10:22:00',
    scanData: {
      pnp: [
        {
          friendlyName: 'Intel(R) Wireless Bluetooth(R)',
          instanceId: 'USB\\VID_8087&PID_0033\\5&2F81A90C&0&10',
          deviceClass: 'Bluetooth',
          status: 'Error',
          present: true,
          problemCode: 43,
          driverProvider: 'Intel Corporation',
          driverVersion: '23.90.0.8',
          driverInf: 'oem68.inf',
        },
        {
          friendlyName: 'Logitech MX Master 3S HID',
          instanceId: 'BTHLEDEVICE\\DEV_D4F5139A8B01_CHAR\\8&192A',
          deviceClass: 'HIDClass',
          status: 'OK',
          present: true,
          problemCode: 0,
        },
        {
          friendlyName: 'Sony WH-1000XM5 Stereo',
          instanceId: 'BTHENUM\\DEV_94DB56A14C10\\7&1A2B&0',
          deviceClass: 'AudioEndpoint',
          status: 'Unknown',
          present: false,
          problemCode: 45,
        },
        {
          friendlyName: 'Bose QC45 (Offline Gekoppelt)',
          instanceId: 'BTHENUM\\DEV_AABBCCDDEEFF\\7&99AA&0',
          deviceClass: 'Bluetooth',
          status: 'Unknown',
          present: false,
          problemCode: 45,
        },
      ],
      pairedMacs: ['AA:BB:CC:DD:EE:FF'],
      activePorts: [{ port: 3, friendlyName: 'USB Serial Port (COM3)', instanceId: 'USB\\VID_0403' }],
      comdb: [0x85, 0x00], // COM1, COM3, COM8
      serialMap: { COM3: '\\Device\\VCP0' },
      services: [
        { name: 'bthserv', status: 'Running', startType: 'Automatic' },
        { name: 'BTAGService', status: 'Stopped', startType: 'Manual' },
      ],
      events: [
        {
          timestamp: '2026-12-13 10:15:00',
          source: 'BTHUSB',
          eventId: 49,
          level: 'Warnung',
          message: 'Encryption key size too short',
        },
      ],
      driverPackages: [
        {
          publishedName: 'oem68.inf',
          originalName: 'ibtusb.inf',
          provider: 'Intel',
          className: 'Bluetooth',
          version: '23.90.0.8',
          date: '2026-01-10',
          signer: 'Microsoft',
          inUse: true,
          isOutdatedDuplicate: false,
          supersededBy: null,
        },
      ],
      systemRestoreEnabled: true,
      handsFreeScoDisabled: false,
      policy: {
        enableMinimumEncryptionKeySize: 0,
        minimumEncryptionKeySize: 0,
        allowDiscoverableMode: 1,
        allowAdvertising: 1,
        allowPrepairing: 1,
        allowPromptedProximalConnections: 1,
      },
    },
  });

  assert.equal(mapped.hasBluetoothAdapter, true);
  assert.equal(mapped.isElevatedAdmin, true);
  assert.equal(mapped.devices.length, 4);
  assert.equal(mapped.devices[0].problemCode, 43);
  assert.equal(mapped.devices[1].isActiveInputDevice, true);
  assert.equal(mapped.devices[1].status, 'protected_hid');
  assert.equal(mapped.devices[1].macAddress, 'D4:F5:13:9A:8B:01');
  assert.equal(mapped.devices[2].status, 'ghost');
  assert.equal(mapped.devices[2].isOrphanAudioEndpoint, true);
  assert.equal(mapped.devices[3].status, 'absent_paired', 'Offline device in BTHPORT pairedMacs must be protected as absent_paired');
  assert.equal(mapped.devices[3].isPaired, true);

  const com3 = mapped.comPorts.find((c) => c.portNumber === 3)!;
  const com8 = mapped.comPorts.find((c) => c.portNumber === 8)!;
  assert.equal(com3.isActiveHardware, true);
  assert.equal(com3.isOrphanedBlocked, false);
  assert.equal(com8.isOrphanedBlocked, true);

  const sec = evaluateBluetoothSecurity(mapped.securityPolicy, mapped.eventLogs);
  assert.equal(sec.knobBlockedCount, 1);
  assert.equal(sec.score, 0);

  const failedScan = mapWindowsScanToSystemState({
    isAdmin: true,
    timestamp: '10:25:00',
    scanError: 'PowerShell JSON-Fehler',
    scanData: {
      scanErrors: ['PowerShell JSON-Fehler'],
      pnp: [],
      driverPackages: [],
    },
  });
  assert.ok(failedScan.scanError?.includes('PowerShell JSON-Fehler'));
});

test('exportAuditReport produces valid Markdown, JSON, and CSV audit reports', () => {
  const state = createScenarioState('default_issues');
  const md = exportAuditReport(state, 'markdown');
  assert.ok(md.includes('BT-Sanitizer Pro'));
  assert.ok(md.includes('NIST SP 800-121'));

  const json = JSON.parse(exportAuditReport(state, 'json'));
  assert.equal(json.tool, 'BT-Sanitizer Pro');
  assert.ok(Array.isArray(json.devices));

  const csv = exportAuditReport(state, 'csv');
  assert.ok(csv.startsWith('Typ,Name,Instanz_oder_Port,Status,Problemcode,Hinweis'));
});

