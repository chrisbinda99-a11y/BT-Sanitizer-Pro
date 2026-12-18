// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Tiktakticus
// https://github.com/chrisbinda99-a11y/bt-sanitizer-pro

import test from 'node:test';
import assert from 'node:assert/strict';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
import {
  applySecurityHardening,
  applyTroubleshooterFix,
  assessSystemState,
  BT_AUDIO_SERVICE_SEQUENCE,
  buildTroubleshooterPlan,
  calculateHealthIndex,
  canCleanDevice,
  clearComDbBits,
  computePolicyChanges,
  diagnoseHealthDeficits,
  evaluateBluetoothSecurity,
  executeAutoFixChain,
  executeCleanup,
  exportAuditReport,
  filterDevices,
  MAX_CONVERGENCE_PASSES,
  parseComDbBitmask,
  PNP_SETTLE_DELAY_MS,
  removeDriverPackage,
  rollbackSecurityHardening,
  sanitizeComPortNumber,
  sanitizeOemInfName,
  sanitizePnpInstanceId,
} from './bluetoothLogic';
import { createScenarioState } from './seedData';
import { mapWindowsScanToSystemState } from './windowsLiveMapper';
import { generateRepairPowerShellScript } from '../utils/repairScriptGenerator';

const requireCjs = createRequire(import.meta.url);
const repairEngine = requireCjs('../../electron/repairEngine.cjs');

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

test('Fix 1-4 (TypeScript engine + PS1 script): deterministic bthserv -> BthAvctpSvc -> BTAGService order, WaitForStatus(10s), 3000ms settle, bounded retries, stall-breaker, and <100% diagnostics', () => {
  assert.deepEqual([...BT_AUDIO_SERVICE_SEQUENCE], ['bthserv', 'BthAvctpSvc', 'BTAGService']);
  assert.equal(PNP_SETTLE_DELAY_MS, 3000);
  assert.equal(MAX_CONVERGENCE_PASSES, 3);

  // Heavy fragmentation has stopped BthAvctpSvc & BTAGService plus orphaned A2DP/HFP handles
  const heavy = createScenarioState('heavy_fragmentation');
  const deficitsBefore = diagnoseHealthDeficits(heavy);
  assert.ok(deficitsBefore.some((d) => d.includes('BthAvctpSvc') && d.includes('STOPPED')));
  assert.ok(deficitsBefore.some((d) => d.includes('BTAGService') && d.includes('STOPPED')));
  assert.ok(deficitsBefore.some((d) => d.includes('Verwaister Audio-Handle')));

  const assessment = assessSystemState(heavy);
  assert.deepEqual(assessment.safeAutoServices, ['BthAvctpSvc', 'BTAGService']);

  // 1-click Auto-Fix converges heavy_fragmentation to 100/100 in 1 pass with deterministic wait + settle logs
  const res = executeAutoFixChain(heavy, { keySize: 16, dryRun: false });
  assert.equal(res.diff?.afterHealthScore, 100);
  assert.equal(res.convergedToOptimal, true);
  assert.equal(res.stalled, false);
  assert.equal(res.remainingDiagnostics.length, 0);
  assert.equal(res.nextState.backups.length, 1);

  const svcLogIdxBth = res.nextState.consoleLogs.findIndex((l) =>
    l.command.includes('Start-Service bthserv') && l.command.includes("WaitForStatus('Running'")
  );
  const svcLogIdxAvctp = res.nextState.consoleLogs.findIndex((l) =>
    l.command.includes('Start-Service BthAvctpSvc') && l.command.includes("WaitForStatus('Running'")
  );
  const svcLogIdxBtag = res.nextState.consoleLogs.findIndex((l) =>
    l.command.includes('Start-Service BTAGService') && l.command.includes("WaitForStatus('Running'")
  );
  const settleIdx = res.nextState.consoleLogs.findIndex((l) =>
    l.command.includes('Start-Sleep -Milliseconds 3000')
  );
  assert.ok(svcLogIdxBth >= 0 && svcLogIdxAvctp > svcLogIdxBth && svcLogIdxBtag > svcLogIdxAvctp);
  assert.ok(settleIdx > svcLogIdxBtag, '3000ms settle pause must happen after deterministic service startup');

  // Multi-pass convergence (Pass 1 leaves lingering stopped BTAGService -> Pass 2 resolves -> 2 passes, 1 backup)
  const twoPassRes = executeAutoFixChain(heavy, {
    keySize: 16,
    dryRun: false,
    onPassVerify: (afterState, pass) => {
      if (pass === 1) {
        return {
          ...afterState,
          services: afterState.services.map((s) =>
            s.name === 'BTAGService' ? { ...s, state: 'STOPPED', pid: null } : s
          ),
        };
      }
      return afterState;
    },
  });
  assert.equal(twoPassRes.passesExecuted, 2);
  assert.equal(twoPassRes.convergedToOptimal, true);
  assert.equal(twoPassRes.stalled, false);
  assert.equal(twoPassRes.nextState.backups.length, 1, 'Retries must NOT create redundant backups');

  // Hard Stall-Breaker: if BTAGService remains permanently stuck across passes, stops early & logs exact blocker
  const onlyBtagStopped = {
    ...res.nextState,
    services: res.nextState.services.map((s) =>
      s.name === 'BTAGService' ? { ...s, state: 'STOPPED' as const, pid: null } : s
    ),
  };
  const stalledRes = executeAutoFixChain(onlyBtagStopped, {
    keySize: 16,
    dryRun: false,
    onPassVerify: (afterState) => ({
      ...afterState,
      services: afterState.services.map((s) =>
        s.name === 'BTAGService' ? { ...s, state: 'STOPPED' as const, pid: null } : s
      ),
    }),
  });
  assert.equal(stalledRes.stalled, true);
  assert.equal(stalledRes.passesExecuted, 1, 'Stall-breaker must stop immediately when open count does not drop');
  assert.ok(
    stalledRes.remainingDiagnostics.some((d) => d.includes('BTAGService') && d.includes('STOPPED')),
    'Must explicitly diagnose blocking BTAGService when score < 100'
  );

  // PowerShell script must enforce bthserv -> BthAvctpSvc -> BTAGService, WaitForStatus, and 3000ms settle
  const ps1 = generateRepairPowerShellScript(heavy);
  assert.ok(ps1.includes("@('bthserv', 'BthAvctpSvc', 'BTAGService', 'DeviceAssociationService', 'Audiosrv')"));
  assert.ok(ps1.includes("WaitForStatus('Running', [TimeSpan]::FromSeconds(10))"));
  assert.ok(ps1.includes('Start-Sleep -Milliseconds 3000'));
});

test('Fix 1-4 (Electron repairEngine.cjs): deterministic service wait script, settle action, bounded convergence passes, and stall-breaker', async () => {
  assert.deepEqual(repairEngine.BT_AUDIO_SERVICE_ORDER, ['bthserv', 'BthAvctpSvc', 'BTAGService']);
  assert.equal(repairEngine.PNP_SETTLE_DELAY_MS, 3000);
  assert.equal(repairEngine.MAX_CONVERGENCE_PASSES, 3);
  assert.equal(repairEngine.SERVICE_WAIT_TIMEOUT_SEC, 10);

  // Fix 1: Verify PowerShell deterministic start script waits actively for Running with 10s timeout
  const psScript = repairEngine.buildDeterministicServiceStartScript('BTAGService', true, 10);
  assert.ok(psScript.includes("WaitForStatus('Running', $timeout)"));
  assert.ok(psScript.includes('[TimeSpan]::FromSeconds(10)'));
  assert.ok(psScript.includes("WaitForStatus('Stopped', $timeout)"));

  // Helper to build synthetic scan payloads
  const makeScan = (opts: {
    ghosts?: { friendlyName: string; instanceId: string; deviceClass?: string }[];
    services?: { name: string; status: string; startType?: string }[];
    policyOptimal?: boolean;
  }) => ({
    supported: true,
    isAdmin: true,
    timestamp: '10:00:00',
    scanData: {
      pnp: [
        {
          friendlyName: 'Intel Wireless Bluetooth',
          instanceId: 'USB\\VID_8087&PID_0033\\5&2F81A90C&0&10',
          deviceClass: 'Bluetooth',
          status: 'OK',
          present: true,
          problemCode: 0,
        },
        ...(opts.ghosts ?? []).map((g) => ({
          friendlyName: g.friendlyName,
          instanceId: g.instanceId,
          deviceClass: g.deviceClass ?? 'AudioEndpoint',
          status: 'Unknown',
          present: false,
          problemCode: 45,
        })),
      ],
      pairedMacs: [],
      comdb: [0x03],
      serialMap: { COM1: '\\Device\\Serial0', COM2: '\\Device\\Serial1' },
      activePorts: [],
      services: opts.services ?? [
        { name: 'bthserv', status: 'Running', startType: 'Manual' },
        { name: 'BthAvctpSvc', status: 'Running', startType: 'Manual' },
        { name: 'BTAGService', status: 'Running', startType: 'Manual' },
        { name: 'DeviceAssociationService', status: 'Running', startType: 'Automatic' },
        { name: 'Audiosrv', status: 'Running', startType: 'Automatic' },
      ],
      driverPackages: [],
      events: [],
      policy: opts.policyOptimal === false
        ? {
            enableMinimumEncryptionKeySize: 0,
            minimumEncryptionKeySize: 0,
            allowDiscoverableMode: 1,
            allowAdvertising: 1,
            allowPrepairing: 1,
            allowPromptedProximalConnections: 1,
          }
        : {
            enableMinimumEncryptionKeySize: 1,
            minimumEncryptionKeySize: 16,
            allowDiscoverableMode: 0,
            allowAdvertising: 0,
            allowPrepairing: 0,
            allowPromptedProximalConnections: 0,
          },
    },
  });

  // Verify buildAutoFixPassActions enforces bthserv -> BthAvctpSvc -> BTAGService + settle_pnp(3000)
  const initialScan = makeScan({
    ghosts: [{ friendlyName: 'WH-1000XM5 Hands-Free AG', instanceId: 'SWD\\MMDEVAPI\\{0.0.0.00000000}.{aaaa}' }],
    services: [
      { name: 'bthserv', status: 'Stopped', startType: 'Manual' },
      { name: 'BthAvctpSvc', status: 'Stopped', startType: 'Manual' },
      { name: 'BTAGService', status: 'Stopped', startType: 'Manual' },
      { name: 'DeviceAssociationService', status: 'Running', startType: 'Automatic' },
      { name: 'Audiosrv', status: 'Running', startType: 'Automatic' },
    ],
  });
  const eval1 = repairEngine.evaluateSystemFindings(initialScan.scanData, { keySize: 16 });
  const passPlan = repairEngine.buildAutoFixPassActions(initialScan.scanData, eval1, { keySize: 16, settleDelayMs: 3000 });
  const svcNames = passPlan.actions
    .filter((a: { type: string }) => a.type === 'service_restart' || a.type === 'service_start')
    .map((a: { serviceName: string }) => a.serviceName);
  assert.deepEqual(svcNames.slice(0, 3), ['bthserv', 'BthAvctpSvc', 'BTAGService']);
  const settleAct = passPlan.actions.find((a: { type: string }) => a.type === 'settle_pnp');
  assert.equal(settleAct?.delayMs, 3000);

  // Case A: Pass 1 removes ghost, Pass 2 catches lingering stopped BTAGService -> converges in 2 passes with ONLY 1 backup
  const scanSequenceA = [
    initialScan,
    makeScan({
      ghosts: [],
      services: [
        { name: 'bthserv', status: 'Running', startType: 'Manual' },
        { name: 'BthAvctpSvc', status: 'Running', startType: 'Manual' },
        { name: 'BTAGService', status: 'Stopped', startType: 'Manual' },
        { name: 'DeviceAssociationService', status: 'Running', startType: 'Automatic' },
        { name: 'Audiosrv', status: 'Running', startType: 'Automatic' },
      ],
    }),
    makeScan({ ghosts: [] }),
  ];
  let idxA = 0;
  const skipBackupFlagsA: boolean[] = [];
  const resA = await repairEngine.runConvergencePasses({
    keySize: 16,
    maxPasses: 3,
    settleDelayMs: 0,
    scanFn: async () => scanSequenceA[Math.min(idxA++, scanSequenceA.length - 1)],
    executeBatchFn: async ({ skipBackup }: { skipBackup: boolean }) => {
      skipBackupFlagsA.push(skipBackup);
      return {
        success: true,
        backupFolder: skipBackup ? undefined : 'C:\\Sanizer\\backups\\pass1',
        restorePointStatus: 'created',
        logs: [],
      };
    },
  });
  assert.equal(resA.passesExecuted, 2);
  assert.equal(resA.convergedToOptimal, true);
  assert.equal(resA.stalled, false);
  assert.deepEqual(skipBackupFlagsA, [false, true], 'Backup must be created ONLY on pass 1');
  assert.equal(resA.remainingDiagnostics.length, 0);

  // Case B: Stall-breaker — open count stays unchanged (1 -> 1) -> stops after Pass 1 & logs exact blocking BTAGService
  const stuckScan = makeScan({
    services: [
      { name: 'bthserv', status: 'Running', startType: 'Manual' },
      { name: 'BthAvctpSvc', status: 'Running', startType: 'Manual' },
      { name: 'BTAGService', status: 'Stopped', startType: 'Disabled' },
      { name: 'DeviceAssociationService', status: 'Running', startType: 'Automatic' },
      { name: 'Audiosrv', status: 'Running', startType: 'Automatic' },
    ],
  });
  const resB = await repairEngine.runConvergencePasses({
    keySize: 16,
    maxPasses: 3,
    settleDelayMs: 0,
    scanFn: async () => stuckScan,
    executeBatchFn: async () => ({ success: false, logs: [] }),
  });
  assert.equal(resB.passesExecuted, 1, 'Stall-breaker must halt immediately when open count does not decrease');
  assert.equal(resB.stalled, true);
  assert.equal(resB.convergedToOptimal, false);
  assert.ok(
    resB.remainingDiagnostics.some((d: string) => d.includes('BTAGService') && d.includes('Disabled')),
    'Must explicitly diagnose blocking BTAGService with Status & StartType'
  );

  // Case C: Hard cap at max 3 passes when open count shrinks 4 -> 3 -> 2 -> 1
  const shrinkingStart = makeScan({
    ghosts: [
      { friendlyName: 'A2DP Ghost 1', instanceId: 'SWD\\MMDEVAPI\\{1}' },
      { friendlyName: 'A2DP Ghost 2', instanceId: 'SWD\\MMDEVAPI\\{2}' },
      { friendlyName: 'A2DP Ghost 3', instanceId: 'SWD\\MMDEVAPI\\{3}' },
      { friendlyName: 'A2DP Ghost 4', instanceId: 'SWD\\MMDEVAPI\\{4}' },
    ],
  });
  const shrinkingSeq = [
    shrinkingStart,
    makeScan({
      ghosts: [
        { friendlyName: 'A2DP Ghost 2', instanceId: 'SWD\\MMDEVAPI\\{2}' },
        { friendlyName: 'A2DP Ghost 3', instanceId: 'SWD\\MMDEVAPI\\{3}' },
        { friendlyName: 'A2DP Ghost 4', instanceId: 'SWD\\MMDEVAPI\\{4}' },
      ],
    }),
    makeScan({
      ghosts: [
        { friendlyName: 'A2DP Ghost 3', instanceId: 'SWD\\MMDEVAPI\\{3}' },
        { friendlyName: 'A2DP Ghost 4', instanceId: 'SWD\\MMDEVAPI\\{4}' },
      ],
    }),
    makeScan({
      ghosts: [{ friendlyName: 'A2DP Ghost 4', instanceId: 'SWD\\MMDEVAPI\\{4}' }],
    }),
  ];
  let idxC = 0;
  const resC = await repairEngine.runConvergencePasses({
    keySize: 16,
    maxPasses: 3,
    settleDelayMs: 0,
    scanFn: async () => shrinkingSeq[Math.min(idxC++, shrinkingSeq.length - 1)],
    executeBatchFn: async () => ({ success: true, logs: [] }),
  });
  assert.equal(resC.passesExecuted, 3, 'Must never exceed max 3 convergence passes');
  assert.equal(resC.stalled, false);
  assert.equal(resC.convergedToOptimal, false);
  assert.ok(
    resC.remainingDiagnostics.some((d: string) => d.includes('A2DP Ghost 4') && d.includes('SWD\\MMDEVAPI\\{4}')),
    'Must explicitly log remaining A2DP/HFP handle with InstanceId when score < 100'
  );

  // Case D: Already optimal system -> 0 passes, 0 writes, 0 backups
  let execCallsD = 0;
  const resD = await repairEngine.runConvergencePasses({
    keySize: 16,
    maxPasses: 3,
    settleDelayMs: 0,
    scanFn: async () => makeScan({}),
    executeBatchFn: async () => {
      execCallsD++;
      return { success: true, logs: [] };
    },
  });
  assert.equal(resD.passesExecuted, 0);
  assert.equal(execCallsD, 0);
  assert.equal(resD.convergedToOptimal, true);
});

test('Live-Fix 1-3: StopPending isolated svchost recovery, %LOCALAPPDATA%\\Sanizer backups path, and service-only backup skip', () => {
  // 1. StopPending deadlock recovery PowerShell script (isolated svchost kill + shared-host WARN_MANUAL guard)
  const psStart = repairEngine.buildDeterministicServiceStartScript('BTAGService', 'start', 10);
  assert.ok(psStart.includes('ServiceControllerStatus]::StopPending'));
  assert.ok(psStart.includes('[TimeSpan]::FromSeconds(5)'));
  assert.ok(psStart.includes('Get-CimInstance Win32_Service -Filter'));
  assert.ok(psStart.includes('ProcessId'));
  assert.ok(psStart.includes('$sharedSvcs.Count -eq 1'));
  assert.ok(psStart.includes('Stop-Process -Id $svcPid -Force'));
  assert.ok(psStart.includes('Start-Sleep -Milliseconds 1500'));
  assert.ok(psStart.includes('$sharedSvcs.Count -gt 1'));
  assert.ok(psStart.includes('hängt in geteiltem svchost — Neustart erforderlich'));
  assert.equal(/\$pid\s*=/i.test(psStart), false, 'PowerShell script must NEVER assign to read-only built-in $PID');

  // Verify StopPending mapping & diagnostics in TypeScript
  const mappedPending = mapWindowsScanToSystemState({
    isAdmin: true,
    timestamp: '11:00:00',
    scanData: {
      pnp: [
        {
          friendlyName: 'Realtek Bluetooth 5.3 Adapter',
          instanceId: 'USB\\VID_0BDA&PID_C829\\00E04C000001',
          deviceClass: 'Bluetooth',
          status: 'OK',
          present: true,
          problemCode: 0,
        },
      ],
      services: [
        { name: 'bthserv', status: 'Running', startType: 'Manual' },
        { name: 'BthAvctpSvc', status: 'Running', startType: 'Manual' },
        { name: 'BTAGService', status: 'StopPending', startType: 'Manual' },
      ],
      policy: {
        enableMinimumEncryptionKeySize: 1,
        minimumEncryptionKeySize: 16,
        allowDiscoverableMode: 0,
        allowAdvertising: 0,
        allowPrepairing: 0,
        allowPromptedProximalConnections: 0,
      },
    },
  });
  const btagSvc = mappedPending.services.find((s) => s.name === 'BTAGService');
  assert.equal(btagSvc?.state, 'STOP_PENDING');
  const pendingDiags = diagnoseHealthDeficits(mappedPending);
  assert.ok(pendingDiags.some((d) => d.includes('BTAGService') && d.includes('StopPending-Deadlock')));

  // 2. Backup & log paths ALWAYS resolve under %LOCALAPPDATA%\Sanizer (never under <exe-dir> / Program Files)
  const expectedBase =
    process.env.LOCALAPPDATA ||
    (process.platform === 'win32'
      ? path.join(os.homedir(), 'AppData', 'Local')
      : path.join(os.homedir(), '.local', 'share'));
  const expectedBackups = path.resolve(expectedBase, 'Sanizer', 'backups');
  const expectedLogs = path.resolve(expectedBase, 'Sanizer', 'logs');
  assert.equal(repairEngine.resolveBackupsRoot(), expectedBackups);
  assert.equal(repairEngine.resolveBackupsRoot('C:\\Program Files\\Sanizer'), expectedBackups);
  assert.equal(repairEngine.resolveLogsRoot('D:\\PortableApps\\Sanizer'), expectedLogs);

  // 3. Service-only backup skip in Electron repairEngine.cjs
  assert.equal(
    repairEngine.requiresSystemBackup([
      { type: 'service_start', serviceName: 'BTAGService' },
      { type: 'service_restart', serviceName: 'BthAvctpSvc' },
      { type: 'settle_pnp', delayMs: 3000 },
    ]),
    false,
    'Pure service start/restart + settle must NOT trigger reg.exe export or Checkpoint-Computer'
  );
  for (const mutAct of [
    { type: 'harden_security', keySize: 16 },
    { type: 'remove_device', instanceId: 'BTHENUM\\DEV_1' },
    { type: 'clear_com_ports', ports: [8] },
    { type: 'disable_usb_selective_suspend', instanceId: 'USB\\VID_0BDA&PID_C829\\1' },
    { type: 'disable_hfp_sco' },
    { type: 'delete_driver', publishedName: 'oem42.inf' },
  ]) {
    assert.equal(
      repairEngine.requiresSystemBackup([mutAct]),
      true,
      `Mutating action ${mutAct.type} must require system backup`
    );
  }

  // 3b. Service-only Auto-Fix in TypeScript skips backup creation and logs [INFO] Kein Registry-Eingriff — Backup übersprungen
  const serviceOnlyFix = executeAutoFixChain(mappedPending, { keySize: 16, dryRun: false });
  assert.equal(serviceOnlyFix.convergedToOptimal, true);
  assert.equal(serviceOnlyFix.diff?.afterHealthScore, 100);
  assert.equal(serviceOnlyFix.nextState.backups.length, 0, 'Service-only fix must create 0 backups');
  assert.equal(serviceOnlyFix.diff?.backupFolder, 'Übersprungen (reiner Dienst-Eingriff)');
  assert.ok(
    serviceOnlyFix.nextState.consoleLogs.some((l) =>
      l.output.includes('[INFO] Kein Registry-Eingriff — Backup übersprungen')
    )
  );

  // 3c. PS1 script uses %LOCALAPPDATA%\Sanizer\backups and StopPending isolated svchost guard
  const ps1 = generateRepairPowerShellScript(mappedPending);
  assert.ok(ps1.includes("Join-Path $env:LOCALAPPDATA 'Sanizer'"));
  assert.ok(ps1.includes('ServiceControllerStatus]::StopPending'));
  assert.ok(ps1.includes('Get-CimInstance Win32_Service'));
  assert.ok(ps1.includes('$SharedSvcs.Count -eq 1'));
  assert.ok(ps1.includes('Start-Sleep -Milliseconds 1500'));
  assert.ok(ps1.includes('hängt in geteiltem svchost'));
});

test('Real System Access: deterministic service stop, Get-WindowsDriver store merging, disk backup listing, and real PID/registry/backup mapping', async () => {
  const fs = await import('node:fs');

  // 1. Deterministic service stop script & dryRun execution
  const psStop = repairEngine.buildDeterministicServiceStopScript('BTAGService', 10);
  assert.ok(psStop.includes('Stop-Service -Name $svcName -Force'));
  assert.ok(psStop.includes("WaitForStatus('Stopped', $timeout)"));
  assert.ok(psStop.includes('$sharedSvcs.Count -eq 1'));
  assert.equal(/\$pid\s*=/i.test(psStop), false);

  const dryStop = await repairEngine.stopServiceDeterministic('BTAGService', { dryRun: true });
  assert.equal(dryStop.ok, true);
  assert.equal(dryStop.log.mode, 'DRY-RUN');
  assert.ok(dryStop.log.command.includes('Stop-Service BTAGService'));

  // 2. normalizeCimDriverPackages merges Get-WindowsDriver -Online store packages & flags outdated unused duplicates
  const activeSet = new Set(['USB\\VID_0BDA&PID_C829\\00E04C000001']);
  const cimDrivers = [
    {
      DeviceID: 'USB\\VID_0BDA&PID_C829\\00E04C000001',
      InfName: 'oem68.inf',
      DeviceClass: 'Bluetooth',
      DriverProviderName: 'Realtek Semiconductor Corp.',
      DriverVersion: '1.10.1060.3001',
      DriverDate: '2026-01-10',
      Signer: 'Microsoft Windows Hardware Compatibility Publisher',
    },
  ];
  const storeDrivers = [
    {
      Driver: 'oem68.inf',
      OriginalFileName: 'C:\\Windows\\System32\\DriverStore\\FileRepository\\rtkbt.inf\\rtkbt.inf',
      ProviderName: 'Realtek Semiconductor Corp.',
      ClassName: 'Bluetooth',
      Version: '1.10.1060.3001',
      Date: '2026-01-10',
    },
    {
      Driver: 'oem42.inf',
      OriginalFileName: 'C:\\Windows\\System32\\DriverStore\\FileRepository\\rtkbt_old.inf\\rtkbt.inf',
      ProviderName: 'Realtek Semiconductor Corp.',
      ClassName: 'Bluetooth',
      Version: '1.9.1051.3000',
      Date: '2024-06-15',
    },
  ];
  const pkgs = repairEngine.normalizeCimDriverPackages(cimDrivers, activeSet, storeDrivers);
  assert.equal(pkgs.length, 2);
  const activePkg = pkgs.find((p: { publishedName: string }) => p.publishedName === 'oem68.inf');
  const oldPkg = pkgs.find((p: { publishedName: string }) => p.publishedName === 'oem42.inf');
  assert.equal(activePkg.inUse, true);
  assert.equal(activePkg.isOutdatedDuplicate, false);
  assert.equal(oldPkg.inUse, false);
  assert.equal(oldPkg.isOutdatedDuplicate, true);
  assert.ok(oldPkg.supersededBy.startsWith('oem68.inf'));

  // 3. listBackupRecords reads real backup directories under %LOCALAPPDATA%\Sanizer\backups with UTF-16LE .reg & JSON snapshot
  const tmpLocalAppData = fs.mkdtempSync(path.join(os.tmpdir(), 'bt-san-bak-test-'));
  const prevLocalAppData = process.env.LOCALAPPDATA;
  try {
    process.env.LOCALAPPDATA = tmpLocalAppData;
    const snapDir = path.join(tmpLocalAppData, 'Sanizer', 'backups', '2026-12-18_12-00-00');
    fs.mkdirSync(snapDir, { recursive: true });
    const regContent = 'Windows Registry Editor Version 5.00\r\n[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\COM Name Arbiter]\r\n';
    fs.writeFileSync(path.join(snapDir, 'COM_Name_Arbiter.reg'), Buffer.from('\uFEFF' + regContent, 'utf16le'));
    fs.writeFileSync(
      path.join(snapDir, 'pre_repair_snapshot.json'),
      JSON.stringify({
        exportedAt: '2026-12-18T12:00:00.000Z',
        reason: 'Manueller Sicherheits-Snapshot',
        restorePointStatus: 'created',
        deviceCountBefore: 14,
      }),
      'utf8'
    );
    const records = repairEngine.listBackupRecords();
    assert.equal(records.length, 1);
    assert.equal(records[0].folderName, '2026-12-18_12-00-00');
    assert.equal(records[0].reason, 'Manueller Sicherheits-Snapshot');
    assert.equal(records[0].deviceCountBefore, 14);
    assert.ok(records[0].regFileContent.includes('COM Name Arbiter'));
    assert.ok(records[0].sizeKb >= 1);
  } finally {
    if (prevLocalAppData === undefined) {
      delete process.env.LOCALAPPDATA;
    } else {
      process.env.LOCALAPPDATA = prevLocalAppData;
    }
    fs.rmSync(tmpLocalAppData, { recursive: true, force: true });
  }

  // 4. mapWindowsScanToSystemState uses real service PIDs (never fake 1000), real USB power status, real registry stats, and real disk backups
  const liveMapped = mapWindowsScanToSystemState({
    isAdmin: true,
    timestamp: '12:05:00',
    scanData: {
      pnp: [
        {
          friendlyName: 'Realtek Bluetooth 5.3 Adapter',
          instanceId: 'USB\\VID_0BDA&PID_C829\\00E04C000001',
          deviceClass: 'Bluetooth',
          status: 'OK',
          present: true,
          problemCode: 0,
        },
      ],
      services: [
        { name: 'bthserv', status: 'Running', startType: 'Manual', pid: 4824 },
        { name: 'BTAGService', status: 'Running', startType: 'Manual', pid: null },
        { name: 'BthAvctpSvc', status: 'Stopped', startType: 'Manual', pid: 0 },
      ],
      usbSelectiveSuspendOptimized: true,
      registryStats: {
        comDbExists: true,
        bthportExists: true,
        bthleCount: 0,
        mmAudioRenderCount: 3,
        policyExists: false,
      },
      backups: [
        {
          id: 'disk-bak-2026-12-18_12-00-00',
          timestamp: '2026-12-18T12:00:00.000Z',
          folderName: '2026-12-18_12-00-00',
          reason: 'Echtes Disk-Backup',
          restorePointStatus: 'created',
          deviceCountBefore: 12,
          regFileContent: 'Windows Registry Editor Version 5.00',
          jsonSnapshotContent: '{}',
          sizeKb: 18,
        },
      ],
    },
  });

  const bthSvc = liveMapped.services.find((s) => s.name === 'bthserv');
  const btagSvc = liveMapped.services.find((s) => s.name === 'BTAGService');
  const avctpSvc = liveMapped.services.find((s) => s.name === 'BthAvctpSvc');
  assert.equal(bthSvc?.pid, 4824, 'Must map real Win32_Service ProcessId');
  assert.equal(btagSvc?.pid, null, 'Missing PID must stay null (never fake 1000)');
  assert.equal(avctpSvc?.pid, null, 'Stopped service PID 0 must map to null');
  assert.equal(liveMapped.securityPolicy.usbSelectiveSuspendOptimized, true);
  assert.equal(liveMapped.backups.length, 1);
  assert.equal(liveMapped.backups[0].reason, 'Echtes Disk-Backup');
  const audioAudit = liveMapped.registryAudits.find((r) => r.id === 'reg-mmdevices');
  assert.equal(audioAudit?.totalEntries, 3);
  const policyAudit = liveMapped.registryAudits.find((r) => r.id === 'reg-bt-policies');
  assert.equal(policyAudit?.accessStatus, 'missing');
});




