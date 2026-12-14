// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Tiktakticus
// https://github.com/chrisbinda99-a11y/bt-sanitizer-pro

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  applySecurityHardening,
  applyTroubleshooterFix,
  buildTroubleshooterPlan,
  calculateHealthIndex,
  canCleanDevice,
  clearComDbBits,
  evaluateBluetoothSecurity,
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

test('PowerShell Repair Script generator emits sanitized Modules 1-7 with UAC check, -DryRun, and -RollbackSecurity', () => {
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
  assert.ok(script.includes('[switch]$DryRun'));
  assert.ok(script.includes('[switch]$RollbackSecurity'));
  assert.ok(script.includes('Checkpoint-Computer'));
  assert.ok(script.includes('SCOEnabled /t REG_DWORD /d 0 /f'));
  assert.ok(script.includes('MinimumEncryptionKeySize'));
  assert.ok(script.includes('oem42.inf'));
  assert.equal(/\/delete-driver[^\r\n]*\/force/i.test(script), false, 'Script must never pass /force to pnputil /delete-driver');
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
