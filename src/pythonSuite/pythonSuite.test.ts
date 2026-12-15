// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Tiktakticus
// https://github.com/chrisbinda99-a11y/bt-sanitizer-pro

import test from 'node:test';
import assert from 'node:assert/strict';
import JSZip from 'jszip';
import { createPythonProjectZip, PYTHON_PROJECT_FILES } from './index';

test('pythonSuite includes complete turnkey .exe build pipeline and all core/ui modules', () => {
  const paths = new Set(PYTHON_PROJECT_FILES.map((f) => f.path));
  const required = [
    'build_exe.bat',
    'build_exe.ps1',
    'bt_sanitizer_pro.spec',
    'requirements.txt',
    'main.py',
    'uac_manifest.xml',
    'README_BUILD.md',
    'core/models.py',
    'core/scanner.py',
    'core/cleaner.py',
    'core/troubleshooter.py',
    'core/exe_builder.py',
    'ui/styles.py',
    'ui/main_window.py',
  ];

  for (const req of required) {
    assert.ok(paths.has(req), `Expected ${req} in PYTHON_PROJECT_FILES`);
  }
});

test('bt_sanitizer_pro.spec bundles all modules and embeds uac_manifest.xml without CLI conflict', () => {
  const spec = PYTHON_PROJECT_FILES.find((f) => f.path === 'bt_sanitizer_pro.spec')?.content ?? '';
  assert.ok(spec.includes('["main.py"]'));
  assert.ok(spec.includes('name="BT-Sanitizer-Pro"'));
  assert.ok(spec.includes('manifest="uac_manifest.xml"'));
  assert.ok(spec.includes('console=False'));
  for (const mod of [
    'core.models',
    'core.scanner',
    'core.cleaner',
    'core.troubleshooter',
    'core.exe_builder',
    'ui.styles',
    'ui.main_window',
  ]) {
    assert.ok(spec.includes(`"${mod}"`), `Spec missing hiddenimport ${mod}`);
  }
});

test('build_exe.bat and build_exe.ps1 compile via bt_sanitizer_pro.spec cleanly', () => {
  const bat = PYTHON_PROJECT_FILES.find((f) => f.path === 'build_exe.bat')?.content ?? '';
  const ps1 = PYTHON_PROJECT_FILES.find((f) => f.path === 'build_exe.ps1')?.content ?? '';

  assert.ok(bat.includes('bt_sanitizer_pro.spec'));
  assert.ok(bat.includes('dist\\BT-Sanitizer-Pro.exe'));
  assert.equal(bat.includes('--uac-admin'), false);

  assert.ok(ps1.includes('bt_sanitizer_pro.spec'));
  assert.ok(ps1.includes('dist\\BT-Sanitizer-Pro.exe'));
  assert.equal(ps1.includes('--uac-admin'), false);
});

test('core/scanner.py uses UTF-8 PowerShell preamble, CIM Win32_PnPSignedDriver, and preserves valid raw strings', () => {
  const scanner = PYTHON_PROJECT_FILES.find((f) => f.path === 'core/scanner.py')?.content ?? '';
  assert.ok(scanner.includes('r"\\(COM(\\d+)\\)"'));
  assert.ok(scanner.includes('r"SYSTEM\\CurrentControlSet\\Control\\COM Name Arbiter"'));
  assert.ok(scanner.includes('Win32_PnPSignedDriver'));
  assert.ok(scanner.includes('[Console]::OutputEncoding = [System.Text.Encoding]::UTF8'));
  assert.ok(scanner.includes('scan_paired_bthport_macs'));
  assert.ok(scanner.includes('BthAvctpSvc'));
  assert.equal(scanner.includes('r"\\\\(COM'), false);

  const cleaner = PYTHON_PROJECT_FILES.find((f) => f.path === 'core/cleaner.py')?.content ?? '';
  assert.ok(cleaner.includes('evaluate_decide_act'));
  assert.ok(cleaner.includes('enforce_bt_policies_idempotent'));
  assert.ok(cleaner.includes('run_uninstall_cleanup'));
  assert.ok(cleaner.includes('SanizerAutoGuard'));
  assert.ok(cleaner.includes('BT_AUDIO_SERVICE_ORDER'));
  assert.ok(cleaner.includes('WaitForStatus'));
  assert.ok(cleaner.includes('PNP_SETTLE_DELAY_SEC'));
  assert.ok(cleaner.includes('MAX_CONVERGENCE_PASSES'));
  assert.ok(cleaner.includes('diagnose_remaining_issues'));

  const mainPy = PYTHON_PROJECT_FILES.find((f) => f.path === 'main.py')?.content ?? '';
  assert.ok(mainPy.includes('CreateMutexW'));
  assert.ok(mainPy.includes('--uninstall-cleanup'));
  assert.ok(mainPy.includes('--tray'));

  const mainWin = PYTHON_PROJECT_FILES.find((f) => f.path === 'ui/main_window.py')?.content ?? '';
  assert.ok(mainWin.includes('QSystemTrayIcon'));
  assert.ok(mainWin.includes('Anleitung & Hilfe'));

  const manifest = PYTHON_PROJECT_FILES.find((f) => f.path === 'uac_manifest.xml')?.content ?? '';
  assert.ok(manifest.includes('PerMonitorV2'));
  assert.ok(manifest.includes('requireAdministrator'));
});

test('createPythonProjectZip bundles package __init__.py files and all .exe build assets', async () => {
  const zip = createPythonProjectZip();
  const buf = await zip.generateAsync({ type: 'nodebuffer' });
  const loaded = await JSZip.loadAsync(buf);

  assert.ok(loaded.file('bt-sanitizer-pro/core/__init__.py'));
  assert.ok(loaded.file('bt-sanitizer-pro/ui/__init__.py'));
  assert.ok(loaded.file('bt-sanitizer-pro/build_exe.bat'));
  assert.ok(loaded.file('bt-sanitizer-pro/build_exe.ps1'));
  assert.ok(loaded.file('bt-sanitizer-pro/bt_sanitizer_pro.spec'));
  assert.ok(loaded.file('bt-sanitizer-pro/core/exe_builder.py'));
  assert.ok(loaded.file('bt-sanitizer-pro/uac_manifest.xml'));
  assert.ok(loaded.file('bt-sanitizer-pro/main.py'));
});
