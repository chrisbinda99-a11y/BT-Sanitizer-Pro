import test from 'node:test';
import assert from 'node:assert/strict';
import {
  applyTroubleshooterFix,
  buildTroubleshooterPlan,
  calculateHealthIndex,
  canCleanDevice,
  clearComDbBits,
  executeCleanup,
  filterDevices,
  parseComDbBitmask,
  removeDriverPackage,
} from './bluetoothLogic';
import { createScenarioState } from './seedData';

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

test('calculateHealthIndex computes transparent score and improves after cleanup', () => {
  const initial = createScenarioState('default_issues');
  const beforeReport = calculateHealthIndex(initial);
  assert.ok(beforeReport.score > 0 && beforeReport.score < 70, `Expected degraded score, got ${beforeReport.score}`);
  const sumDeductions = beforeReport.breakdown.reduce((acc, b) => acc + b.deduction, 0);
  assert.equal(beforeReport.totalDeduction, sumDeductions);
  assert.equal(beforeReport.score, Math.max(0, 100 - sumDeductions));

  const cleaned = executeCleanup(initial, {
    mode: 'recommended',
    unlockedWhitelistIds: [],
    dryRun: false,
  });
  const afterReport = calculateHealthIndex(cleaned.nextState);
  assert.ok(afterReport.score > beforeReport.score, 'Health score must rise after recommended cleanup');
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
